import { getCommerceState, getSubscriptionState, retryAmbiguousPaymentSession, retryStoredStripeEvent } from "./commerce.js";
import { BUILD_PROVENANCE } from "./build-provenance.js";
import { REQUIRED_COMMERCE_CONTROLS, configuredPolicyEvidenceRef, decryptText, encryptText, hasConfiguredBusinessContact, httpError, jsonResponse, lookupHmacKeyForVersion, piiKeyForVersion, randomToken, readJson, sha256 } from "./lib.js";
import { processCommerceOutbox } from "./notifications.js";
import {
  NOTIFICATION_RESOLVED_ACTION,
  NOTIFICATION_TERMINAL_ACTION,
  notificationIncidentId,
  notificationObjectRef,
  notificationResolutionId,
  terminalNotificationIncidentStatement
} from "./notification-incidents.js";
import { paymentAdapter } from "./payments/index.js";
import {
  STRIPE_WEBHOOK_PROBE_NAME,
  STRIPE_WEBHOOK_PROBE_TTL_MS,
  evaluateStripeWebhookEndpoint,
  getStripeWebhookProbeState,
  providerConfigurationDigest,
  stripeWebhookProbeConfigurationIssues
} from "./provider-readiness.js";
import { POLICY_RELEASE } from "./policy-release.js";

const ACTIVE_ORDER_STATUSES = ["paid_pending_review", "paid_exception", "scheduled", "out_for_delivery", "failed_delivery"];
const ALL_ORDER_STATUSES = new Set([
  ...ACTIVE_ORDER_STATUSES, "paid_exception", "delivered", "cancelled", "refunded", "disputed"
]);
const ID_TYPES = new Set(["driver_license", "state_id", "passport", "military_id"]);
const FAILURE_REASONS = new Set(["recipient_unavailable", "id_failed", "address_mismatch", "safety_refusal", "other"]);
const OPERATING_HORIZON_MS = 14 * 24 * 60 * 60 * 1000;
const DELIVERY_RECORD_RETENTION_MS = 400 * 24 * 60 * 60 * 1000;
const ORDER_STATUS_TOKEN_TTL_MS = 90 * 24 * 60 * 60 * 1000;
const SUBSCRIPTION_MANAGE_TOKEN_TTL_MS = 400 * 24 * 60 * 60 * 1000;

export async function createWaitlistCampaign(request, env) {
  await requireOperator(request, env);
  if (env.WAITLIST_ENABLED !== "true") {
    throw httpError(503, "campaign_switch_disabled", "Drop campaigns are disabled by the Snus List emergency switch.");
  }
  const input = await readJson(request);
  const campaignId = String(input?.campaignId || "").trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9._:-]{7,79}$/.test(campaignId)) {
    throw httpError(400, "invalid_campaign_id", "Use an 8–80 character campaign reference with letters, numbers, dots, dashes, colons, or underscores.");
  }
  const title = campaignText(input?.title, 4, 80, "campaign title");
  const message = campaignText(input?.message, 10, 500, "campaign message");
  const cadence = String(input?.cadence || "").trim();
  const lane = String(input?.lane || "").trim();
  if (!new Set(["drops", "monthly"]).has(cadence)) throw httpError(400, "invalid_campaign_cadence", "Choose the member update preference for this campaign.");
  if (!new Set(["all", "mint", "citrus", "botanical", "coffee"]).has(lane)) throw httpError(400, "invalid_campaign_lane", "Choose a valid flavor audience.");
  const publicOrigin = validatedPublicOrigin(env.PUBLIC_ORIGIN);
  const launchUrl = validatedCampaignLaunchUrl(input?.launchPath, publicOrigin);
  const currentKeyVersion = Number(env.PII_KEY_VERSION);
  if (
    !env.PII_ENCRYPTION_KEY || !env.CHECKOUT_HMAC_KEY || !Number.isInteger(currentKeyVersion) || currentKeyVersion < 1 || !configuredPolicyEvidenceRef(env) ||
    !env.EMAIL_PROVIDER_TOKEN || !isHttpsUrl(env.EMAIL_PROVIDER_ENDPOINT) || env.WORKERS_PAID_PLAN_CONFIRMED !== "true" ||
    !hasConfiguredBusinessContact(env)
  ) {
    throw httpError(503, "campaign_unconfigured", "Drop campaigns are not fully configured.");
  }
  const now = Date.now();
  const [maintenance, existing, audience, keyVersions, finalPolicies] = await Promise.all([
    env.DB.prepare("SELECT status, started_at, last_success_at FROM maintenance_state WHERE id = 1").first(),
    env.DB.prepare(`
      SELECT CASE WHEN
        EXISTS (SELECT 1 FROM waitlist_outbox WHERE campaign_id = ?)
        OR EXISTS (SELECT 1 FROM audit_events WHERE action = 'waitlist.campaign_queued' AND object_type = 'waitlist_campaign' AND object_ref = ?)
      THEN 1 ELSE 0 END AS count
    `).bind(campaignId, campaignId).first(),
    env.DB.prepare(`
      SELECT COUNT(*) AS active_count,
        COALESCE(SUM(CASE WHEN unsubscribe_token_cipher IS NULL OR unsubscribe_token_iv IS NULL OR pii_aad_version != 1 THEN 1 ELSE 0 END), 0) AS legacy_count,
        COALESCE(SUM(CASE WHEN consent_version != settings.marketing_consent_version THEN 1 ELSE 0 END), 0) AS stale_consent_count,
        COALESCE(SUM(CASE WHEN unsubscribe_token_cipher IS NULL OR unsubscribe_token_iv IS NULL OR pii_aad_version != 1
          OR consent_version != settings.marketing_consent_version THEN 1 ELSE 0 END), 0) AS ineligible_count
      FROM waitlist_members, site_settings settings
      WHERE settings.id = 1 AND status = 'active' AND cadence = ?
        AND (? = 'all' OR EXISTS (SELECT 1 FROM json_each(waitlist_members.lanes_json) WHERE value = ?))
    `).bind(cadence, lane, lane).first(),
    env.DB.prepare(`
      SELECT DISTINCT pii_key_version
      FROM waitlist_members
      WHERE status = 'active' AND cadence = ?
        AND unsubscribe_token_cipher IS NOT NULL AND unsubscribe_token_iv IS NOT NULL AND pii_aad_version = 1
        AND consent_version = (SELECT marketing_consent_version FROM site_settings WHERE id = 1)
        AND (? = 'all' OR EXISTS (SELECT 1 FROM json_each(waitlist_members.lanes_json) WHERE value = ?))
      ORDER BY pii_key_version
    `).bind(cadence, lane, lane).all(),
    env.DB.prepare(`
      SELECT control.evidence_ref, settings.privacy_policy_version, settings.terms_version
      FROM compliance_controls control, site_settings settings
      WHERE control.control = 'final_policies' AND control.approved = 1
        AND length(trim(control.evidence_ref)) >= 8
        AND control.approved_at <= ? AND (control.expires_at IS NULL OR control.expires_at > ?)
        AND settings.id = 1
    `).bind(now, now).first()
  ]);
  if (
    finalPolicies?.evidence_ref !== configuredPolicyEvidenceRef(env) ||
    !isFinalPolicyVersion(finalPolicies.privacy_policy_version) ||
    !isFinalPolicyVersion(finalPolicies.terms_version)
  ) throw httpError(503, "campaign_policies_unapproved", "Finalize the approved privacy notice and terms before sending a drop campaign.");
  try {
    for (const row of keyVersions.results || []) piiKeyForVersion(env, row.pii_key_version);
  } catch {
    throw httpError(503, "campaign_key_unavailable", "Restore every active member encryption key before sending a drop.");
  }
  if (Number(existing?.count || 0) > 0) {
    return jsonResponse({ campaignId, duplicate: true, queued: 0, existing: Number(existing.count) });
  }
  const maintenanceHealthy = ["succeeded", "running"].includes(maintenance?.status)
    && Number(maintenance.last_success_at || 0) >= now - 15 * 60 * 1000
    && (maintenance.status !== "running" || Number(maintenance.started_at || 0) >= now - 15 * 60 * 1000);
  if (!maintenanceHealthy) throw httpError(503, "campaign_maintenance_unavailable", "Restore the maintenance heartbeat before sending a drop.");
  const activeAudience = Number(audience?.active_count || 0);
  const legacyIneligible = Number(audience?.legacy_count || 0);
  const staleConsent = Number(audience?.stale_consent_count || 0);
  const ineligibleAudience = Number(audience?.ineligible_count || 0);
  const eligibleAudience = activeAudience - ineligibleAudience;
  if (eligibleAudience < 1) throw httpError(409, "campaign_audience_empty", "No confirmed campaign recipients match those preferences.");
  if (input?.dryRun === true) {
    return jsonResponse({
      campaignId,
      preview: true,
      eligibleAudience: Math.min(eligibleAudience, 100),
      activeAudience,
      legacyIneligible,
      staleConsent,
      cadence,
      lane,
      capped: eligibleAudience > 100
    });
  }

  const encryptedCampaign = await encryptText(JSON.stringify({
    template: "snus-drop-invite",
    campaignId,
    title,
    message,
    launchUrl,
    cadence,
    lane
  }), piiKeyForVersion(env, currentKeyVersion), `waitlist-campaign:${campaignId}`);
  const statements = [env.DB.prepare(`
    INSERT INTO waitlist_outbox (
      id, member_id, kind, campaign_id, payload_cipher, payload_iv, pii_key_version,
      status, attempts, next_attempt_at, created_at
    )
    SELECT
      lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-' || lower(hex(randomblob(2))) || '-' ||
        lower(hex(randomblob(2))) || '-' || lower(hex(randomblob(6))),
      id, 'drop_invite', ?, ?, ?, ?, 'pending', 0, ?, ?
    FROM waitlist_members
    WHERE status = 'active' AND cadence = ?
      AND unsubscribe_token_cipher IS NOT NULL AND unsubscribe_token_iv IS NOT NULL AND pii_aad_version = 1
      AND consent_version = (SELECT marketing_consent_version FROM site_settings WHERE id = 1)
      AND (? = 'all' OR EXISTS (SELECT 1 FROM json_each(waitlist_members.lanes_json) WHERE value = ?))
    ORDER BY created_at, id LIMIT 100
  `).bind(
    campaignId, encryptedCampaign.cipher, encryptedCampaign.iv, currentKeyVersion, now, now,
    cadence, lane, lane
  ), env.DB.prepare(`
    INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
    SELECT ?, 'operator:route-desk', 'waitlist.campaign_queued', 'waitlist_campaign', ?, ?, ?
    WHERE EXISTS (SELECT 1 FROM waitlist_outbox WHERE campaign_id = ?)
  `).bind(crypto.randomUUID(), campaignId, JSON.stringify({
    requested: Math.min(eligibleAudience, 100),
    activeAudience,
    legacyIneligible,
    staleConsent,
    cadence,
    lane,
    launchUrl
  }), now, campaignId)];
  let results;
  try {
    results = await env.DB.batch(statements);
  } catch (error) {
    const concurrent = await env.DB.prepare(`
      SELECT CASE WHEN
        EXISTS (SELECT 1 FROM waitlist_outbox WHERE campaign_id = ?)
        OR EXISTS (SELECT 1 FROM audit_events WHERE action = 'waitlist.campaign_queued' AND object_type = 'waitlist_campaign' AND object_ref = ?)
      THEN 1 ELSE 0 END AS count
    `).bind(campaignId, campaignId).first();
    if (Number(concurrent?.count || 0) > 0) {
      return jsonResponse({ campaignId, duplicate: true, queued: 0, existing: Number(concurrent.count) });
    }
    throw error;
  }
  const queued = Number(results[0]?.meta?.changes || 0);
  if (queued < 1) throw httpError(409, "campaign_audience_changed", "The campaign audience changed. Preview it again before queueing.");
  return jsonResponse({
    campaignId,
    duplicate: false,
    queued,
    activeAudience,
    legacyIneligible,
    staleConsent,
    cadence,
    lane,
    capped: eligibleAudience > 100
  }, 201);
}

export async function getOperationsReadiness(request, env, { authorization = "operator" } = {}) {
  if (authorization === "deployment_admin") await requireDeploymentAdmin(request, env);
  else await requireOperator(request, env);
  const now = Date.now();
  const routeEmployeeRefs = String(env.DELIVERY_EMPLOYEE_REFS || "").split(",")
    .map((value) => value.trim()).filter((value) => /^[A-Za-z0-9._:-]{2,80}$/.test(value));
  const routeEmployeeBindings = routeEmployeeRefs.length ? routeEmployeeRefs : ["__no_active_driver__"];
  const previewEnv = { ...env, LIVE_CHECKOUT_ENABLED: "true" };
  const [commerce, commercePreflight, providerProbe, providerConfigDigest, settings, controls, catalogState, stock, mediaExceptions, queues, orders, subscriptions, exceptions, maintenance, notificationFailures, waitlistKeyVersions, checkoutRecoveries, paymentEventRecoveries, paidExceptionCheckouts] = await Promise.all([
    getCommerceState(env, now),
    getCommerceState(previewEnv, now, now, null, { ignoreOperatorPause: true }),
    getStripeWebhookProbeState(env, now),
    providerConfigurationDigest(env),
    env.DB.prepare(`
      SELECT waitlist_open, waitlist_capacity, commerce_paused, privacy_policy_version, terms_version, subscription_terms_version,
        (SELECT COUNT(*) FROM waitlist_members WHERE status = 'pending') AS waitlist_pending,
        (SELECT COUNT(*) FROM waitlist_members WHERE status = 'active') AS waitlist_active,
        (SELECT COUNT(*) FROM waitlist_members WHERE status = 'active'
          AND (unsubscribe_token_cipher IS NULL OR unsubscribe_token_iv IS NULL OR pii_aad_version != 1)) AS waitlist_legacy,
        (SELECT COUNT(*) FROM waitlist_members WHERE status = 'active'
          AND consent_version != site_settings.marketing_consent_version) AS waitlist_stale_consent
      FROM site_settings WHERE id = 1
    `).first(),
    env.DB.prepare(`
      SELECT control, approved, jurisdiction, evidence_ref, approved_at, last_reviewed_at, expires_at
      FROM compliance_controls WHERE control IN (${REQUIRED_COMMERCE_CONTROLS.map(() => "?").join(",")})
      ORDER BY control
    `).bind(...REQUIRED_COMMERCE_CONTROLS).all(),
    env.DB.prepare(`
      SELECT sku.sku, sku.display_name, sku.brand, sku.country_of_manufacture, sku.product_class,
        sku.flavor, sku.format, sku.strength_mg, sku.pouches_per_can, sku.max_quantity,
        sku.marketing_authority_ref, sku.authority_checked_at, sku.authority_review_expires_at,
        sku.authority_review_id, authority.official_record_ref, authority.official_record_url,
        authority.evidence_digest AS authority_evidence_digest, sku.distributor_sku, sku.tax_class,
        sku.product_media_ref, sku.product_media_review_expires_at
      FROM catalog_skus sku
      LEFT JOIN current_catalog_authority authority
        ON authority.sku = sku.sku AND authority.review_id = sku.authority_review_id
      WHERE sku.active = 1
      ORDER BY sku.sku
    `).all(),
    env.DB.prepare(`
      SELECT COUNT(DISTINCT sku.sku) AS sku_count, COALESCE(SUM(lot.quantity_available), 0) AS units
      FROM catalog_skus sku
      JOIN current_catalog_authority authority ON authority.sku = sku.sku AND authority.review_id = sku.authority_review_id
      JOIN catalog_prices price ON price.sku = sku.sku AND price.provider = ? AND price.mode = 'one_time'
        AND price.active = 1 AND price.currency = 'usd' AND price.unit_amount > 0
      JOIN inventory_lots lot ON lot.sku = sku.sku AND lot.quantity_available > 0
      JOIN inventory_lot_receipts receipt ON receipt.lot_id = lot.id
      WHERE sku.active = 1 AND sku.authority_review_expires_at > ?
        AND sku.product_media_review_expires_at > ?
        AND (lot.expires_at IS NULL OR lot.expires_at > ?)
        AND length(trim(sku.marketing_authority_ref)) > 0
        AND length(trim(sku.product_media_ref)) >= 8
        AND length(trim(sku.distributor_sku)) > 0
        AND length(trim(lot.supplier_invoice_ref)) > 0
        AND length(trim(lot.lot_code)) > 0
    `).bind(env.PAYMENT_PROVIDER, now + OPERATING_HORIZON_MS, now + OPERATING_HORIZON_MS, now + OPERATING_HORIZON_MS).first(),
    env.DB.prepare(`
      SELECT sku, display_name,
        CASE
          WHEN length(trim(COALESCE(product_media_ref, ''))) < 8 THEN 'missing_evidence'
          WHEN product_media_review_expires_at IS NULL OR product_media_review_expires_at <= ? THEN 'expired_evidence'
          ELSE 'ready'
        END AS status,
        product_media_ref, product_media_review_expires_at
      FROM catalog_skus
      WHERE active = 1 AND (
        length(trim(COALESCE(product_media_ref, ''))) < 8
        OR product_media_review_expires_at IS NULL
        OR product_media_review_expires_at <= ?
      )
      ORDER BY display_name
    `).bind(now + OPERATING_HORIZON_MS, now + OPERATING_HORIZON_MS).all(),
    env.DB.prepare(`
      SELECT
        (SELECT COUNT(*) FROM waitlist_outbox WHERE status IN ('pending', 'sending')) AS waitlist_pending,
        (SELECT COUNT(*) FROM waitlist_outbox
          WHERE status IN ('pending', 'sending') AND (attempts >= 3 OR created_at <= ?)) AS waitlist_degraded,
        (SELECT COUNT(*) FROM audit_events incident
          WHERE incident.action = 'notification.delivery_terminal'
            AND json_extract(incident.metadata_json, '$.queue') = 'waitlist'
            AND NOT EXISTS (
              SELECT 1 FROM audit_events resolution
              WHERE resolution.id = 'notification:resolution:' || incident.object_ref
                AND resolution.action = 'notification.delivery_resolved'
            )) +
          (SELECT COUNT(*) FROM waitlist_outbox outbox
            WHERE outbox.status = 'failed'
              AND NOT EXISTS (
                SELECT 1 FROM audit_events incident
                WHERE incident.id = 'notification:terminal:waitlist:' || outbox.id
                  AND incident.action = 'notification.delivery_terminal'
              )) AS waitlist_failed,
        (SELECT COUNT(*) FROM commerce_outbox WHERE status IN ('pending', 'sending')) AS commerce_pending,
        (SELECT COUNT(*) FROM commerce_outbox
          WHERE status IN ('pending', 'sending') AND (attempts >= 3 OR created_at <= ?)) AS commerce_degraded,
        (SELECT COUNT(*) FROM audit_events incident
          WHERE incident.action = 'notification.delivery_terminal'
            AND json_extract(incident.metadata_json, '$.queue') = 'commerce'
            AND NOT EXISTS (
              SELECT 1 FROM audit_events resolution
              WHERE resolution.id = 'notification:resolution:' || incident.object_ref
                AND resolution.action = 'notification.delivery_resolved'
            )) +
          (SELECT COUNT(*) FROM commerce_outbox outbox
            WHERE outbox.status = 'failed'
              AND NOT EXISTS (
                SELECT 1 FROM audit_events incident
                WHERE incident.id = 'notification:terminal:commerce:' || outbox.id
                  AND incident.action = 'notification.delivery_terminal'
              )) AS commerce_failed
    `).bind(now - 15 * 60 * 1000, now - 15 * 60 * 1000).first(),
    env.DB.prepare(`
      SELECT
        COUNT(*) AS total,
        COALESCE(SUM(CASE WHEN status = 'paid_exception' THEN 1 ELSE 0 END), 0) AS paid_exceptions,
        COALESCE(SUM(CASE WHEN status IN ('paid_pending_review', 'scheduled', 'out_for_delivery', 'failed_delivery') THEN 1 ELSE 0 END), 0) AS active
      FROM orders
    `).first(),
    env.DB.prepare(`
      SELECT COUNT(*) AS total,
        COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0) AS active
      FROM subscriptions
    `).first(),
    env.DB.prepare(`
      SELECT
        (SELECT COUNT(*) FROM subscription_renewal_claims claim
          WHERE claim.status = 'paid_exception' AND claim.financial_status NOT IN ('refunded', 'resolved')
            AND NOT EXISTS (
              SELECT 1 FROM orders
              WHERE orders.provider_invoice_ref = claim.provider_invoice_ref
                OR orders.provider_payment_ref = claim.provider_payment_ref
            )) AS renewal_paid_exceptions,
        (SELECT COUNT(*) FROM checkout_attempts checkout
          LEFT JOIN checkout_exception_financials financial ON financial.checkout_id = checkout.id
          WHERE checkout.status IN ('paid_exception', 'refunded', 'disputed')
            AND NOT EXISTS (SELECT 1 FROM orders WHERE orders.checkout_id = checkout.id)
            AND (financial.checkout_id IS NULL OR financial.resolution_state NOT IN ('fully_refunded', 'dispute_lost'))
        ) AS unmaterialized_paid_exceptions,
        (SELECT COUNT(*) FROM checkout_attempts
          WHERE status = 'creating' AND provider_session_id IS NULL
            AND (provider_session_attempts > 0 OR provider_session_phase IN ('session_dispatching', 'session_ambiguous'))
            AND updated_at < ?) AS stale_checkout_sessions,
        (SELECT COUNT(*) FROM checkout_attempts
          WHERE status = 'creating' AND provider_session_id IS NULL
            AND (provider_session_attempts > 0 OR provider_session_phase IN ('session_dispatching', 'session_ambiguous'))
            AND updated_at >= ?) AS retrying_checkout_sessions,
        (SELECT COUNT(*) FROM payment_events
          WHERE (status = 'failed' AND (attempts >= 24 OR error_code = 'webhook_attempts_exhausted' OR COALESCE(last_attempt_at, received_at) < ?))
            OR (status = 'processing' AND COALESCE(last_attempt_at, received_at) < ?)
            OR (status = 'received' AND received_at < ?)) AS stale_payment_events,
        (SELECT COUNT(*) FROM payment_events
          WHERE status = 'failed' AND attempts < 24 AND COALESCE(error_code, '') != 'webhook_attempts_exhausted'
            AND COALESCE(last_attempt_at, received_at) >= ?) AS retrying_payment_events,
        (SELECT COUNT(*) FROM subscriptions
          WHERE status = 'active' AND collection_guarded != 1) AS unguarded_active_subscriptions,
        (SELECT COUNT(*) FROM subscription_renewal_attempts
          WHERE status NOT IN ('fulfilled', 'voided', 'paid_exception') AND updated_at < ?) AS stale_renewal_attempts,
        (SELECT COUNT(*) FROM subscription_renewal_attempts
          WHERE status IN ('paid', 'materializing') AND updated_at < ?) AS paid_unmaterialized_renewals,
        (SELECT COUNT(*) FROM delivery_route_reservations reservation
          JOIN delivery_route_slots slot ON slot.id = reservation.slot_id
          WHERE reservation.renewal_attempt_id IS NOT NULL AND reservation.status = 'held'
            AND slot.cutoff_at <= ?) AS renewal_holds_past_cutoff,
        (SELECT COUNT(*) FROM subscriptions
          WHERE payment_provider = 'stripe' AND status = 'active' AND collection_guarded = 1
            AND cancel_at IS NULL AND next_charge_at > ? AND next_charge_at <= ?
            AND (renewal_scan_at IS NULL OR renewal_scan_at < ?)) AS upcoming_unscanned_renewals,
        (SELECT COUNT(*) FROM subscriptions
          WHERE payment_provider = 'stripe' AND status = 'active' AND collection_guarded = 1
            AND cancel_at IS NULL AND (next_charge_at IS NULL OR next_charge_at <= ?)
            AND (renewal_scan_at IS NULL OR renewal_scan_at < ?)) AS overdue_unscanned_renewals
    `).bind(
      now - 5 * 60 * 1000, now - 5 * 60 * 1000,
      now - 15 * 60 * 1000, now - 5 * 60 * 1000, now - 5 * 60 * 1000, now - 15 * 60 * 1000,
      now - 5 * 60 * 1000, now - 5 * 60 * 1000, now,
      now, now + 15 * 60 * 1000, now - 15 * 60 * 1000,
      now, now - 15 * 60 * 1000
    ).first(),
    env.DB.prepare("SELECT status, started_at, completed_at, last_success_at, last_error_code FROM maintenance_state WHERE id = 1").first(),
    env.DB.prepare(`
      WITH current_outbox AS (
        SELECT 'commerce' AS queue, id, kind, status, attempts, last_error_code, created_at
        FROM commerce_outbox
        UNION ALL
        SELECT 'waitlist' AS queue, id, kind, status, attempts, last_error_code, created_at
        FROM waitlist_outbox
      ), unresolved AS (
        SELECT
          json_extract(incident.metadata_json, '$.queue') AS queue,
          json_extract(incident.metadata_json, '$.outboxRef') AS id,
          json_extract(incident.metadata_json, '$.kind') AS kind,
          CAST(json_extract(incident.metadata_json, '$.attempts') AS INTEGER) AS attempts,
          json_extract(incident.metadata_json, '$.errorCode') AS last_error_code,
          CAST(json_extract(incident.metadata_json, '$.queuedAt') AS INTEGER) AS created_at,
          incident.occurred_at AS terminal_at,
          incident.id AS incident_id,
          CASE WHEN current.status = 'failed' THEN 1 ELSE 0 END AS retry_available,
          CASE WHEN current.id IS NULL THEN 0 ELSE 1 END AS outbox_present
        FROM audit_events incident
        LEFT JOIN current_outbox current
          ON current.queue = json_extract(incident.metadata_json, '$.queue')
          AND current.id = json_extract(incident.metadata_json, '$.outboxRef')
        WHERE incident.action = 'notification.delivery_terminal'
          AND NOT EXISTS (
            SELECT 1 FROM audit_events resolution
            WHERE resolution.id = 'notification:resolution:' || incident.object_ref
              AND resolution.action = 'notification.delivery_resolved'
          )
      ), legacy AS (
        SELECT current.queue, current.id, current.kind, current.attempts, current.last_error_code,
          current.created_at, current.created_at AS terminal_at, NULL AS incident_id,
          1 AS retry_available, 1 AS outbox_present
        FROM current_outbox current
        WHERE current.status = 'failed'
          AND NOT EXISTS (
            SELECT 1 FROM audit_events incident
            WHERE incident.id = 'notification:terminal:' || current.queue || ':' || current.id
              AND incident.action = 'notification.delivery_terminal'
          )
      )
      SELECT * FROM unresolved
      UNION ALL
      SELECT * FROM legacy
      ORDER BY terminal_at DESC LIMIT 20
    `).all(),
    env.DB.prepare(`
      SELECT 'pii' AS kind, pii_key_version AS version FROM (
        SELECT pii_key_version FROM waitlist_members WHERE status IN ('pending', 'active')
        UNION SELECT pii_key_version FROM waitlist_outbox WHERE status IN ('pending', 'sending', 'failed')
        UNION SELECT pii_key_version FROM payment_events WHERE payload_cipher IS NOT NULL
      )
      UNION
      SELECT 'lookup' AS kind, lookup_key_version AS version FROM waitlist_members
      WHERE status IN ('pending', 'active', 'unsubscribed')
      ORDER BY kind, version
    `).all(),
    env.DB.prepare(`
      SELECT id, provider_session_phase, provider_session_attempts, provider_session_ambiguous,
        provider_last_error_code, provider_session_request, updated_at, expires_at
      FROM checkout_attempts
      WHERE status = 'creating' AND provider_session_id IS NULL
        AND (provider_session_attempts > 0 OR provider_session_phase IN ('session_dispatching', 'session_ambiguous'))
      ORDER BY updated_at ASC LIMIT 20
    `).all(),
    env.DB.prepare(`
      SELECT event_id, event_type, object_ref, status, attempts, error_code, received_at,
        last_attempt_at, next_attempt_at, pii_key_version,
        CASE WHEN payload_cipher IS NOT NULL AND payload_iv IS NOT NULL THEN 1 ELSE 0 END AS replay_available
      FROM payment_events
      WHERE provider = 'stripe' AND status NOT IN ('processed', 'ignored')
      ORDER BY COALESCE(next_attempt_at, last_attempt_at, received_at) ASC LIMIT 20
    `).all(),
    env.DB.prepare(`
      SELECT checkout.id, checkout.status AS checkout_status, checkout.provider_session_id,
        checkout.provider_payment_ref, checkout.updated_at,
        financial.provider_charge_ref, financial.provider_currency, financial.amount_total,
        financial.amount_authority, financial.refunded_amount, financial.refund_status,
        financial.provider_dispute_ref, financial.dispute_status, financial.financial_status,
        financial.resolution_state, financial.claims_released_at, financial.last_event_id,
        (SELECT COUNT(*) FROM checkout_exception_financial_events event
          WHERE event.checkout_id = checkout.id) AS financial_event_count,
        (SELECT event.event_type FROM checkout_exception_financial_events event
          WHERE event.checkout_id = checkout.id ORDER BY event.recorded_at DESC, event.id DESC LIMIT 1) AS latest_event_type,
        (SELECT COUNT(*) FROM inventory_reservations reservation
          WHERE reservation.checkout_id = checkout.id AND reservation.status IN ('reserved', 'consumed')) AS inventory_claims_held,
        (SELECT COUNT(*) FROM inventory_reservations reservation
          WHERE reservation.checkout_id = checkout.id AND reservation.status IN ('released', 'expired')) AS inventory_claims_released,
        (SELECT COUNT(*) FROM delivery_route_reservations reservation
          WHERE reservation.checkout_id = checkout.id AND reservation.status = 'held') AS route_claims_held,
        (SELECT COUNT(*) FROM delivery_route_reservations reservation
          WHERE reservation.checkout_id = checkout.id AND reservation.status IN ('released', 'expired')) AS route_claims_released
      FROM checkout_attempts checkout
      LEFT JOIN checkout_exception_financials financial ON financial.checkout_id = checkout.id
      WHERE checkout.status IN ('paid_exception', 'refunded', 'disputed')
        AND NOT EXISTS (SELECT 1 FROM orders WHERE orders.checkout_id = checkout.id)
      ORDER BY CASE WHEN financial.resolution_state IN ('fully_refunded', 'dispute_lost') THEN 1 ELSE 0 END,
        checkout.updated_at DESC
      LIMIT 20
    `).all()
  ]);
  const subscription = await getSubscriptionState(env, commerce, now, commerce.available ? commerce.operationalThrough : now);
  const routeCapacity = await env.DB.prepare(`
    SELECT
      (SELECT COUNT(*) FROM delivery_route_slots slot
        JOIN delivery_zones zone ON zone.id = slot.zone_id
        JOIN retail_locations location ON location.id = zone.retail_location_id
        WHERE slot.status = 'open' AND slot.cutoff_at >= ? AND slot.starts_at > ? AND slot.ends_at <= ?
          AND slot.assigned_employee_ref IN (${routeEmployeeBindings.map(() => "?").join(",")})
          AND zone.status = 'active' AND zone.effective_at <= slot.starts_at
          AND (zone.expires_at IS NULL OR zone.expires_at > slot.ends_at)
          AND location.status = 'active' AND location.license_expires_at > slot.ends_at
          AND location.delivery_permit_expires_at > slot.ends_at
          AND EXISTS (
            SELECT 1
            FROM delivery_employee_eligibility_reviews employee
            JOIN retail_location_authority_reviews license ON license.id = slot.retail_license_evidence_id
            JOIN retail_location_authority_reviews permit ON permit.id = slot.delivery_permit_evidence_id
            WHERE employee.id = slot.employee_eligibility_id
              AND employee.employee_ref = slot.assigned_employee_ref AND employee.role IN ('owner', 'employee')
              AND employee.age_21_verified_at <= slot.starts_at
              AND employee.valid_from <= slot.starts_at AND employee.valid_through > slot.ends_at
              AND NOT EXISTS (SELECT 1 FROM delivery_employee_eligibility_revocations revoked
                WHERE revoked.eligibility_review_id = employee.id AND revoked.revoked_at <= slot.ends_at)
              AND license.retail_location_id = location.id AND license.authority_kind = 'retail_license'
              AND license.authority_ref = location.license_ref
              AND license.valid_from <= slot.starts_at AND license.valid_through > slot.ends_at
              AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
                WHERE revoked.authority_review_id = license.id AND revoked.revoked_at <= slot.ends_at)
              AND permit.retail_location_id = location.id AND permit.authority_kind = 'delivery_permit'
              AND permit.authority_ref = location.delivery_permit_ref
              AND permit.valid_from <= slot.starts_at AND permit.valid_through > slot.ends_at
              AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
                WHERE revoked.authority_review_id = permit.id AND revoked.revoked_at <= slot.ends_at)
          )
          AND (SELECT COUNT(*) FROM delivery_route_reservations reservation
            WHERE reservation.slot_id = slot.id AND reservation.status IN ('held', 'confirmed')) < slot.stop_capacity) AS available_slots,
      (SELECT COUNT(*) FROM delivery_route_slots slot
        WHERE slot.status IN ('open', 'closed', 'in_progress')
          AND (SELECT COUNT(*) FROM delivery_route_reservations reservation
          WHERE reservation.slot_id = slot.id AND reservation.status IN ('held', 'confirmed')) > slot.stop_capacity) AS over_capacity_slots,
      (SELECT COUNT(*) FROM delivery_route_slots left_slot
        JOIN delivery_route_slots right_slot ON right_slot.id > left_slot.id
          AND right_slot.assigned_employee_ref = left_slot.assigned_employee_ref
          AND right_slot.status IN ('open', 'closed', 'in_progress') AND left_slot.status IN ('open', 'closed', 'in_progress')
          AND left_slot.starts_at < right_slot.ends_at AND left_slot.ends_at > right_slot.starts_at) AS driver_conflicts,
      (SELECT COUNT(*) FROM delivery_route_slots slot
        JOIN delivery_zones zone ON zone.id = slot.zone_id
        JOIN retail_locations location ON location.id = zone.retail_location_id
        WHERE slot.status IN ('open', 'closed', 'in_progress')
          AND (
            zone.status != 'active'
            OR zone.effective_at > slot.starts_at
            OR (zone.expires_at IS NOT NULL AND zone.expires_at <= slot.ends_at)
            OR location.status != 'active'
            OR location.license_expires_at <= slot.ends_at
            OR location.delivery_permit_expires_at <= slot.ends_at
            OR slot.assigned_employee_ref NOT IN (${routeEmployeeBindings.map(() => "?").join(",")})
            OR NOT EXISTS (
              SELECT 1
              FROM delivery_employee_eligibility_reviews employee
              JOIN retail_location_authority_reviews license ON license.id = slot.retail_license_evidence_id
              JOIN retail_location_authority_reviews permit ON permit.id = slot.delivery_permit_evidence_id
              WHERE employee.id = slot.employee_eligibility_id
                AND employee.employee_ref = slot.assigned_employee_ref AND employee.role IN ('owner', 'employee')
                AND employee.age_21_verified_at <= slot.starts_at
                AND employee.valid_from <= slot.starts_at AND employee.valid_through > slot.ends_at
                AND NOT EXISTS (SELECT 1 FROM delivery_employee_eligibility_revocations revoked
                  WHERE revoked.eligibility_review_id = employee.id AND revoked.revoked_at <= slot.ends_at)
                AND license.retail_location_id = location.id AND license.authority_kind = 'retail_license'
                AND license.authority_ref = location.license_ref
                AND license.valid_from <= slot.starts_at AND license.valid_through > slot.ends_at
                AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
                  WHERE revoked.authority_review_id = license.id AND revoked.revoked_at <= slot.ends_at)
                AND permit.retail_location_id = location.id AND permit.authority_kind = 'delivery_permit'
                AND permit.authority_ref = location.delivery_permit_ref
                AND permit.valid_from <= slot.starts_at AND permit.valid_through > slot.ends_at
                AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
                  WHERE revoked.authority_review_id = permit.id AND revoked.revoked_at <= slot.ends_at)
            )
          )
          AND EXISTS (
            SELECT 1 FROM delivery_route_reservations reservation
            WHERE reservation.slot_id = slot.id AND reservation.status IN ('held', 'confirmed')
          )) AS ineligible_booked_routes,
      (SELECT COUNT(*) FROM delivery_route_reservations reservation
        WHERE reservation.status = 'held' AND reservation.hold_expires_at <= ?) AS stale_holds
  `).bind(
    now + 60 * 60 * 1000, now + 60 * 60 * 1000, now + OPERATING_HORIZON_MS,
    ...routeEmployeeBindings, ...routeEmployeeBindings, now
  ).first();
  const employeeEligibilityState = await env.DB.prepare(`
    SELECT slot.id AS route_slot_id, slot.status AS route_status, slot.assigned_employee_ref,
      slot.starts_at, slot.ends_at, slot.employee_eligibility_id,
      employee.role, employee.age_21_verified_at, employee.evidence_ref,
      employee.reviewer_ref, employee.valid_from, employee.valid_through, employee.recorded_at,
      revocation.id AS revocation_id, revocation.revoked_at, revocation.reason_code AS revocation_reason_code,
      revocation.evidence_ref AS revocation_evidence_ref,
      revocation.recorded_by_ref AS revocation_recorded_by_ref, revocation.recorded_at AS revocation_recorded_at
    FROM delivery_route_slots slot
    LEFT JOIN delivery_employee_eligibility_reviews employee ON employee.id = slot.employee_eligibility_id
    LEFT JOIN delivery_employee_eligibility_revocations revocation ON revocation.eligibility_review_id = employee.id
    WHERE slot.status IN ('open', 'closed', 'in_progress')
    ORDER BY slot.id
  `).all();
  const deliveryRecovery = await env.DB.prepare(`
    SELECT
      COALESCE(SUM(CASE
        WHEN delivery.status IN ('pending', 'scheduled')
          AND (slot.id IS NULL OR slot.ends_at <= ?)
        THEN 1 ELSE 0 END), 0) AS missed_undispatched,
      COALESCE(SUM(CASE
        WHEN delivery.status = 'out_for_delivery' AND slot.ends_at <= ?
        THEN 1 ELSE 0 END), 0) AS stale_in_flight,
      COALESCE(SUM(CASE WHEN delivery.status = 'failed' THEN 1 ELSE 0 END), 0) AS failed_attempts,
      COALESCE(SUM(CASE
        WHEN delivery.status IN ('pending', 'scheduled') AND NOT EXISTS (
          SELECT 1 FROM delivery_route_reservations reservation
          WHERE reservation.delivery_id = delivery.id
            AND reservation.order_id = delivery.order_id
            AND reservation.slot_id = delivery.route_slot_id
            AND reservation.status = 'confirmed'
        )
        THEN 1 ELSE 0 END), 0) AS missing_route_claims,
      COALESCE(SUM(CASE
        WHEN (delivery.status IN ('pending', 'scheduled') AND (slot.id IS NULL OR slot.ends_at <= ?))
          OR (delivery.status = 'out_for_delivery' AND slot.ends_at <= ?)
          OR delivery.status = 'failed'
          OR (delivery.status IN ('pending', 'scheduled') AND NOT EXISTS (
            SELECT 1 FROM delivery_route_reservations reservation
            WHERE reservation.delivery_id = delivery.id
              AND reservation.order_id = delivery.order_id
              AND reservation.slot_id = delivery.route_slot_id
              AND reservation.status = 'confirmed'
          ))
        THEN 1 ELSE 0 END), 0) AS issue_deliveries
    FROM deliveries delivery
    JOIN orders ON orders.id = delivery.order_id
    LEFT JOIN delivery_route_slots slot ON slot.id = delivery.route_slot_id
    WHERE orders.status IN ('paid_pending_review', 'scheduled', 'out_for_delivery', 'failed_delivery')
  `).bind(now, now - 60 * 60 * 1000, now, now - 60 * 60 * 1000).first();
  const inventoryCustody = await env.DB.prepare(`
    SELECT
      (SELECT COUNT(*) FROM (
        SELECT orders.id, item.lot_id, SUM(item.quantity) AS allocated_quantity,
          COALESCE((SELECT SUM(movement.quantity) FROM inventory_custody_movements movement
            WHERE movement.order_id = orders.id AND movement.lot_id = item.lot_id AND movement.from_bucket = 'allocated'), 0) AS resolved_quantity
        FROM orders
        JOIN deliveries delivery ON delivery.order_id = orders.id
        JOIN order_items item ON item.order_id = orders.id
        WHERE orders.status IN ('paid_exception', 'cancelled', 'refunded', 'disputed')
          AND delivery.status != 'delivered'
        GROUP BY orders.id, item.lot_id
        HAVING resolved_quantity < allocated_quantity
      )) AS unresolved_allocations,
      (SELECT COUNT(*) FROM (
        SELECT incoming.order_id, incoming.lot_id, MIN(incoming.recorded_at) AS opened_at
        FROM inventory_custody_movements incoming
        WHERE incoming.to_bucket = 'quarantine'
          AND (
            SELECT COALESCE(SUM(prior.quantity), 0)
            FROM inventory_custody_movements prior
            WHERE prior.order_id = incoming.order_id AND prior.lot_id = incoming.lot_id
              AND prior.to_bucket = 'quarantine'
              AND (prior.recorded_at < incoming.recorded_at OR (prior.recorded_at = incoming.recorded_at AND prior.id <= incoming.id))
          ) > (
            SELECT COALESCE(SUM(outgoing.quantity), 0)
            FROM inventory_custody_movements outgoing
            WHERE outgoing.order_id = incoming.order_id AND outgoing.lot_id = incoming.lot_id
              AND outgoing.from_bucket = 'quarantine'
          )
        GROUP BY incoming.order_id, incoming.lot_id
        HAVING opened_at <= ?
      )) AS stale_quarantine,
      (SELECT COUNT(*) FROM inventory_lots
        WHERE quantity_available > 0 AND expires_at IS NOT NULL AND expires_at <= ?) AS expired_available_lots,
      (SELECT COUNT(*) FROM inventory_lots lot
        WHERE lot.quantity_available > 0 AND NOT EXISTS (
          SELECT 1 FROM inventory_lot_receipts receipt WHERE receipt.lot_id = lot.id
        )) AS unreceipted_lots
  `).bind(now - 24 * 60 * 60 * 1000, now).first();
  const paymentMode = env.PAYMENT_EXPECT_LIVEMODE === "true" ? "live" : env.PAYMENT_EXPECT_LIVEMODE === "false" ? "test" : "unconfigured";
  const employeeRosterDigest = await sha256(JSON.stringify({
    schemaVersion: 2,
    environmentEmployeeRefs: [...routeEmployeeRefs].sort(),
    operationalRouteEligibility: (employeeEligibilityState.results || []).map((row) => ({
      routeSlotId: row.route_slot_id,
      routeStatus: row.route_status,
      assignedEmployeeRef: row.assigned_employee_ref,
      environmentEligible: routeEmployeeRefs.includes(row.assigned_employee_ref),
      startsAt: Number(row.starts_at),
      endsAt: Number(row.ends_at),
      eligibilityReviewId: row.employee_eligibility_id,
      role: row.role,
      age21VerifiedAt: row.age_21_verified_at == null ? null : Number(row.age_21_verified_at),
      evidenceRef: row.evidence_ref,
      reviewerRef: row.reviewer_ref,
      validFrom: row.valid_from == null ? null : Number(row.valid_from),
      validThrough: row.valid_through == null ? null : Number(row.valid_through),
      recordedAt: row.recorded_at == null ? null : Number(row.recorded_at),
      revocation: row.revocation_id ? {
        id: row.revocation_id,
        revokedAt: Number(row.revoked_at),
        reasonCode: row.revocation_reason_code,
        evidenceRef: row.revocation_evidence_ref,
        recordedByRef: row.revocation_recorded_by_ref,
        recordedAt: Number(row.revocation_recorded_at)
      } : null
    }))
  }));
  const catalogStateDigest = await sha256(JSON.stringify({
    schemaVersion: 1,
    skus: (catalogState.results || []).map((row) => ({
      sku: row.sku,
      displayName: row.display_name,
      brand: row.brand,
      countryOfManufacture: row.country_of_manufacture,
      productClass: row.product_class,
      flavor: row.flavor,
      format: row.format,
      strengthMg: Number(row.strength_mg),
      pouchesPerCan: Number(row.pouches_per_can),
      maxQuantity: Number(row.max_quantity),
      marketingAuthorityRef: row.marketing_authority_ref,
      authorityCheckedAt: Number(row.authority_checked_at),
      authorityReviewExpiresAt: Number(row.authority_review_expires_at),
      authorityReviewId: row.authority_review_id,
      authorityOfficialRecordRef: row.official_record_ref,
      authorityOfficialRecordUrl: row.official_record_url,
      authorityEvidenceDigest: row.authority_evidence_digest,
      distributorSku: row.distributor_sku,
      taxClass: row.tax_class,
      productMediaRef: row.product_media_ref,
      productMediaReviewExpiresAt: Number(row.product_media_review_expires_at)
    }))
  }));
  const webhookRotation = webhookRotationReadiness(env, now);
  const configuredControls = new Map((controls.results || []).map((row) => [row.control, row]));
  const missingControls = REQUIRED_COMMERCE_CONTROLS.filter((control) => {
    const row = configuredControls.get(control);
    const evidenceReady = control === "final_policies"
      ? row?.evidence_ref === configuredPolicyEvidenceRef(env)
      : Boolean(row?.evidence_ref);
    return !row || row.approved !== 1 || !evidenceReady || row.approved_at > now || (row.expires_at && row.expires_at <= now + OPERATING_HORIZON_MS);
  });
  const failedNotifications = Number(queues?.waitlist_failed || 0) + Number(queues?.commerce_failed || 0);
  const degradedNotifications = Number(queues?.waitlist_degraded || 0) + Number(queues?.commerce_degraded || 0);
  const pendingNotifications = Number(queues?.waitlist_pending || 0) + Number(queues?.commerce_pending || 0);
  const paidExceptions = Number(orders?.paid_exceptions || 0)
    + Number(exceptions?.renewal_paid_exceptions || 0)
    + Number(exceptions?.unmaterialized_paid_exceptions || 0);
  const stalePaymentEvents = Number(exceptions?.stale_payment_events || 0);
  const retryingPaymentEvents = Number(exceptions?.retrying_payment_events || 0);
  const staleCheckoutSessions = Number(exceptions?.stale_checkout_sessions || 0);
  const retryingCheckoutSessions = Number(exceptions?.retrying_checkout_sessions || 0);
  const renewalRecoveryIssues = Number(exceptions?.unguarded_active_subscriptions || 0)
    + Number(exceptions?.stale_renewal_attempts || 0)
    + Number(exceptions?.paid_unmaterialized_renewals || 0)
    + Number(exceptions?.renewal_holds_past_cutoff || 0);
  const upcomingUnscannedRenewals = Number(exceptions?.upcoming_unscanned_renewals || 0);
  const overdueUnscannedRenewals = Number(exceptions?.overdue_unscanned_renewals || 0);
  const deliveryRecoveryIssues = Number(deliveryRecovery?.issue_deliveries || 0);
  const maintenanceHealthy = ["succeeded", "running"].includes(maintenance?.status)
    && Number(maintenance.last_success_at || 0) >= now - 15 * 60 * 1000
    && (maintenance.status !== "running" || Number(maintenance.started_at || 0) >= now - 15 * 60 * 1000);
  let waitlistKeysAvailable = true;
  try {
    for (const row of waitlistKeyVersions.results || []) {
      if (row.kind === "lookup") lookupHmacKeyForVersion(env, row.version);
      else piiKeyForVersion(env, row.version);
    }
    piiKeyForVersion(env, Number(env.PII_KEY_VERSION));
    lookupHmacKeyForVersion(env, Number(env.PII_KEY_VERSION));
  } catch {
    waitlistKeysAvailable = false;
  }
  const waitlistRuntimeConfigured = env.WAITLIST_ENABLED === "true"
    && Boolean(env.PII_ENCRYPTION_KEY && env.PII_LOOKUP_HMAC_KEY && env.RATE_LIMIT_HMAC_KEY && env.EMAIL_PROVIDER_TOKEN)
    && Number.isInteger(Number(env.PII_KEY_VERSION)) && Number(env.PII_KEY_VERSION) > 0
    && isHttpsUrl(env.EMAIL_PROVIDER_ENDPOINT) && isHttpsUrl(env.PUBLIC_ORIGIN)
    && hasConfiguredBusinessContact(env)
    && String(env.MAINTENANCE_TOKEN || "").length >= 32
    && Boolean(configuredPolicyEvidenceRef(env))
    && env.WORKERS_PAID_PLAN_CONFIRMED === "true"
    && waitlistKeysAvailable
    && env.REQUIRE_TURNSTILE === "true"
    && Boolean(env.TURNSTILE_SITE_KEY && env.TURNSTILE_SECRET_KEY);
  const waitlistPolicyReady = !missingControls.includes("final_policies")
    && isFinalPolicyVersion(settings?.privacy_policy_version)
    && isFinalPolicyVersion(settings?.terms_version);
  const waitlistEffectiveOpen = settings?.waitlist_open === 1 && waitlistRuntimeConfigured && maintenanceHealthy
    && waitlistPolicyReady
    && Number(settings?.waitlist_legacy || 0) === 0 && Number(settings?.waitlist_stale_consent || 0) === 0
    && failedNotifications === 0 && degradedNotifications === 0
    && Number(settings?.waitlist_active || 0) < Math.min(100, Number(settings?.waitlist_capacity || 0));
  const checks = [
    readinessCheck(
      "deployment_admin_resume",
      "Controlled checkout restart",
      String(env.DEPLOYMENT_ADMIN_TOKEN || "").length >= 32 ? "ready" : "blocked",
      String(env.DEPLOYMENT_ADMIN_TOKEN || "").length >= 32
        ? "A separate deployment-admin credential is configured for audited checkout restart."
        : "The separate deployment-admin restart credential is not configured.",
      String(env.DEPLOYMENT_ADMIN_TOKEN || "").length >= 32
        ? "Keep this credential out of the route desk and rotate it under the incident-access procedure."
        : "Configure a unique deployment-admin token before any controlled launch."
    ),
    readinessCheck("operator_pause", "Emergency checkout pause", settings?.commerce_paused === 1 ? "waiting" : "ready", settings?.commerce_paused === 1 ? "New checkout is paused in the durable operator latch." : "The operator latch permits new checkout when the deployment switch and every readiness gate also pass.", settings?.commerce_paused === 1 ? "Keep paused until the controlled launch is approved; resume only through the deployment-admin procedure." : "Use the pause control immediately if payment, inventory, licensing, identity, or delivery state becomes uncertain."),
    readinessCheck("checkout_switch", "Checkout switch", commerce.available ? "ready" : commercePreflight.available ? "waiting" : "blocked", commerce.available ? "Customer checkout is available." : commercePreflight.available ? "Preflight passes; the final switch remains off." : `Preflight is blocked: ${reasonLabel(commercePreflight.reason)}.`, commercePreflight.available ? "Enable only for a controlled launch window after final owner approval." : "Clear the preflight blocker before enabling checkout."),
    readinessCheck("payment_mode", "Payment mode", paymentMode === "live" ? "ready" : paymentMode === "test" ? "waiting" : "blocked", paymentMode === "live" ? "The payment adapter expects live Stripe objects." : paymentMode === "test" ? "Stripe sandbox mode is active; no production launch is permitted." : "Stripe mode is not configured.", paymentMode === "live" ? "Confirm written processor approval still covers this business and delivery model." : "Complete sandbox testing, then intentionally configure approved live credentials."),
    readinessCheck(
      "provider_probe",
      "Stripe webhook endpoint",
      providerProbe.ready ? "ready" : "blocked",
      providerProbe.ready
        ? `The endpoint configuration and a current-secret Stripe delivery were verified; this probe expires ${new Date(providerProbe.validUntil).toISOString()}.`
        : `The configuration probe is ${reasonLabel(providerProbe.status)}${providerProbe.details?.issues?.length ? `: ${providerProbe.details.issues.map(reasonLabel).join(", ")}` : "."}`,
      providerProbe.ready
        ? "Re-run the configuration probe and send a Stripe Workbench test event after any endpoint or secret change and before it expires."
        : providerProbe.status === "awaiting_signed_event"
          ? "Send a test event from Stripe Workbench to prove the configured signing secret and endpoint delivery path."
          : "Run the authenticated read-only Stripe probe from this desk."
    ),
    readinessCheck("webhook_rotation", "Webhook secret rotation", webhookRotation.status, webhookRotation.detail, webhookRotation.action),
    readinessCheck("controls", "Compliance evidence", missingControls.length ? "blocked" : "ready", missingControls.length ? `${missingControls.length} required control${missingControls.length === 1 ? "" : "s"} need current evidence.` : "All required controls have current evidence through the operating horizon.", missingControls.length ? `Review: ${missingControls.map(reasonLabel).join(", ")}.` : "Re-review before any evidence expires."),
    readinessCheck("inventory", "Verified inventory", Number(stock?.sku_count || 0) > 0 && Number(stock?.units || 0) > 0 ? "ready" : "blocked", `${Number(stock?.sku_count || 0)} saleable SKU${Number(stock?.sku_count || 0) === 1 ? "" : "s"}; ${Number(stock?.units || 0)} verified unit${Number(stock?.units || 0) === 1 ? "" : "s"}.`, "Keep supplier invoice, lot, authority, product-media approval, price, and expiry records current."),
    readinessCheck(
      "inventory_custody",
      "Inventory custody",
      Number(inventoryCustody?.unresolved_allocations || 0) === 0 && Number(inventoryCustody?.stale_quarantine || 0) === 0 && Number(inventoryCustody?.expired_available_lots || 0) === 0 && Number(inventoryCustody?.unreceipted_lots || 0) === 0 ? "ready" : "blocked",
      `${Number(inventoryCustody?.unresolved_allocations || 0)} unresolved terminal allocation${Number(inventoryCustody?.unresolved_allocations || 0) === 1 ? "" : "s"}; ${Number(inventoryCustody?.stale_quarantine || 0)} quarantine case${Number(inventoryCustody?.stale_quarantine || 0) === 1 ? "" : "s"} older than 24 hours; ${Number(inventoryCustody?.expired_available_lots || 0)} expired lot${Number(inventoryCustody?.expired_available_lots || 0) === 1 ? "" : "s"} still marked available; ${Number(inventoryCustody?.unreceipted_lots || 0)} unreceipted available lot${Number(inventoryCustody?.unreceipted_lots || 0) === 1 ? "" : "s"}.`,
      "Record lot-specific custody evidence. Returned product must enter quarantine before any inspected restock."
    ),
    readinessCheck(
      "route_capacity",
      "Attended route capacity",
      Number(routeCapacity?.available_slots || 0) > 0 && Number(routeCapacity?.over_capacity_slots || 0) === 0 && Number(routeCapacity?.driver_conflicts || 0) === 0 && Number(routeCapacity?.ineligible_booked_routes || 0) === 0 && Number(routeCapacity?.stale_holds || 0) === 0 ? "ready" : "blocked",
      `${Number(routeCapacity?.available_slots || 0)} open route slot${Number(routeCapacity?.available_slots || 0) === 1 ? "" : "s"} with room; ${Number(routeCapacity?.over_capacity_slots || 0)} over capacity; ${Number(routeCapacity?.driver_conflicts || 0)} driver conflict${Number(routeCapacity?.driver_conflicts || 0) === 1 ? "" : "s"}; ${Number(routeCapacity?.ineligible_booked_routes || 0)} booked route${Number(routeCapacity?.ineligible_booked_routes || 0) === 1 ? " has" : "s have"} inactive zone, location, roster, or exact evidence; ${Number(routeCapacity?.stale_holds || 0)} stale hold${Number(routeCapacity?.stale_holds || 0) === 1 ? "" : "s"}.`,
      Number(routeCapacity?.ineligible_booked_routes || 0)
        ? "Stop new checkout. Move every paid pre-dispatch stop to an eligible Boulder route; preserve the assigned roster reference for any in-flight stop until its evidenced handoff or failure is recorded."
        : "Open an evidenced Boulder route with an eligible driver and clear every capacity or hold exception before checkout."
    ),
    readinessCheck(
      "delivery_recovery",
      "Post-payment delivery recovery",
      deliveryRecoveryIssues ? "blocked" : "ready",
      deliveryRecoveryIssues
        ? `${Number(deliveryRecovery?.missed_undispatched || 0)} paid stop${Number(deliveryRecovery?.missed_undispatched || 0) === 1 ? " has" : "s have"} missed its route without dispatch; ${Number(deliveryRecovery?.stale_in_flight || 0)} stop${Number(deliveryRecovery?.stale_in_flight || 0) === 1 ? " is" : "s are"} still out for delivery more than one hour after the route; ${Number(deliveryRecovery?.failed_attempts || 0)} failed attempt${Number(deliveryRecovery?.failed_attempts || 0) === 1 ? " awaits" : "s await"} review; ${Number(deliveryRecovery?.missing_route_claims || 0)} paid stop${Number(deliveryRecovery?.missing_route_claims || 0) === 1 ? " lacks" : "s lack"} a confirmed capacity claim.`
        : "Every active paid stop has current route capacity and no missed, stale, or failed delivery needs recovery.",
      deliveryRecoveryIssues
        ? "Pause new checkout if capacity is uncertain. Move an undispatched missed stop to an evidenced future route, finish or fail stale in-flight stops from driver evidence, and rebook failed attempts only after review."
        : "Review this check before each route and after the final attended stop."
    ),
    readinessCheck("product_media", "Product photography", (mediaExceptions.results || []).length ? "blocked" : "ready", (mediaExceptions.results || []).length ? `${mediaExceptions.results.length} active SKU${mediaExceptions.results.length === 1 ? " needs" : "s need"} current product-specific photo authorization.` : "Every active SKU has current product-specific photo authorization through the operating horizon.", (mediaExceptions.results || []).length ? "Review the affected SKU records before enabling checkout." : "Re-review each authorization before it expires."),
    readinessCheck("notifications", "Notification delivery", failedNotifications || degradedNotifications ? "blocked" : pendingNotifications ? "warning" : "ready", failedNotifications ? `${failedNotifications} notification${failedNotifications === 1 ? "" : "s"} exhausted delivery attempts.` : degradedNotifications ? `${degradedNotifications} notification${degradedNotifications === 1 ? " has" : "s have"} reached three attempts or remained unsent for more than 15 minutes.` : pendingNotifications ? `${pendingNotifications} notification${pendingNotifications === 1 ? "" : "s"} waiting to send.` : "No delayed or terminal notifications.", failedNotifications || degradedNotifications ? "Restore email delivery and clear the degraded queue before accepting more signups or orders." : "Monitor during every live drop."),
    readinessCheck("paid_exceptions", "Payment exceptions", paidExceptions ? "blocked" : "ready", paidExceptions
      ? `${paidExceptions} unresolved payment exception${paidExceptions === 1 ? "" : "s"}: ${Number(orders?.paid_exceptions || 0)} orders, ${Number(exceptions?.renewal_paid_exceptions || 0)} renewals, ${Number(exceptions?.unmaterialized_paid_exceptions || 0)} unmaterialized checkouts.`
      : "No payments are stranded outside fulfillment.", paidExceptions ? "Reconcile every exception before launch." : "Treat any future payment exception as launch-stopping."),
    readinessCheck("payment_events", "Payment event recovery", stalePaymentEvents ? "blocked" : retryingPaymentEvents ? "warning" : "ready",
      stalePaymentEvents ? `${stalePaymentEvents} failed payment event${stalePaymentEvents === 1 ? " is" : "s are"} stale or exhausted.` : retryingPaymentEvents ? `${retryingPaymentEvents} payment event${retryingPaymentEvents === 1 ? " is" : "s are"} waiting for provider retry.` : "No failed payment events are awaiting recovery.",
      stalePaymentEvents ? "Replay the verified encrypted event from this desk before launch." : "Scheduled recovery will retry the encrypted event until it is processed or escalated."),
    readinessCheck("checkout_recovery", "Checkout-session recovery", staleCheckoutSessions ? "blocked" : retryingCheckoutSessions ? "warning" : "ready",
      staleCheckoutSessions ? `${staleCheckoutSessions} checkout session${staleCheckoutSessions === 1 ? " has" : "s have"} an unresolved provider outcome.` : retryingCheckoutSessions ? `${retryingCheckoutSessions} checkout session${retryingCheckoutSessions === 1 ? " is" : "s are"} inside the recovery window.` : "No checkout sessions have an ambiguous provider outcome.",
      staleCheckoutSessions ? "Reconcile the saved Stripe request before releasing inventory or accepting more orders." : "Retry with the saved request until the provider session is recorded."),
    readinessCheck(
      "subscription_recovery",
      "Renewal pre-charge recovery",
      renewalRecoveryIssues ? "blocked" : "ready",
      renewalRecoveryIssues
        ? `${Number(exceptions?.unguarded_active_subscriptions || 0)} unguarded active subscription${Number(exceptions?.unguarded_active_subscriptions || 0) === 1 ? "" : "s"}; ${Number(exceptions?.stale_renewal_attempts || 0)} stale renewal attempt${Number(exceptions?.stale_renewal_attempts || 0) === 1 ? "" : "s"}; ${Number(exceptions?.paid_unmaterialized_renewals || 0)} paid renewal${Number(exceptions?.paid_unmaterialized_renewals || 0) === 1 ? "" : "s"} awaiting an order; ${Number(exceptions?.renewal_holds_past_cutoff || 0)} route hold${Number(exceptions?.renewal_holds_past_cutoff || 0) === 1 ? "" : "s"} past cutoff.`
        : "Every active monthly subscription is provider-guarded and no renewal claim is stale, past cutoff, or paid without an order.",
      renewalRecoveryIssues ? "Reconcile Stripe state before enabling or continuing monthly renewal." : "Keep the one-minute reconciler and exact webhook event set active."
    ),
    readinessCheck(
      "renewal_discovery",
      "Renewal discovery",
      overdueUnscannedRenewals ? "blocked" : upcomingUnscannedRenewals ? "warning" : "ready",
      overdueUnscannedRenewals
        ? `${overdueUnscannedRenewals} overdue or anomalous renewal${overdueUnscannedRenewals === 1 ? " has" : "s have"} not been scanned in the last 15 minutes.`
        : upcomingUnscannedRenewals
          ? `${upcomingUnscannedRenewals} renewal${upcomingUnscannedRenewals === 1 ? " is" : "s are"} due within 15 minutes and waiting for discovery.`
          : "Every renewal due within 15 minutes has a recent discovery scan.",
      overdueUnscannedRenewals ? "Restore the discovery worker before accepting new commerce." : "Keep the one-minute scheduler active so the warning clears before charge time."
    ),
    readinessCheck("maintenance", "Maintenance heartbeat", maintenanceHealthy ? "ready" : "blocked", maintenanceHealthy ? `Last succeeded ${relativeMinutes(now, maintenance.last_success_at)}.` : maintenance?.status === "failed" ? `The last maintenance run failed (${reasonLabel(maintenance.last_error_code)}).` : "No successful maintenance run was recorded in the last 15 minutes.", maintenanceHealthy ? "Keep the one-minute schedule and alert if this check ages out." : "Restore the scheduled worker before opening the list or checkout."),
    readinessCheck("waitlist", "Snus List", waitlistEffectiveOpen ? "ready" : settings?.waitlist_open === 1 ? "blocked" : "waiting",
      `${Number(settings?.waitlist_active || 0)} confirmed, ${Number(settings?.waitlist_pending || 0)} pending confirmation, ${Math.max(0, Math.min(100, Number(settings?.waitlist_capacity || 0)) - Number(settings?.waitlist_active || 0))} of 100 confirmed places remaining; ${Number(settings?.waitlist_legacy || 0)} legacy token and ${Number(settings?.waitlist_stale_consent || 0)} stale-consent record${Number(settings?.waitlist_legacy || 0) + Number(settings?.waitlist_stale_consent || 0) === 1 ? "" : "s"}; public signup is ${waitlistEffectiveOpen ? "open" : "closed"}.`,
      waitlistEffectiveOpen ? "Monitor confirmation delivery while the list is open." : settings?.waitlist_open === 1 ? "Restore the runtime, maintenance, and email prerequisites or close the database switch." : "Open only after the effective runtime check passes."),
    readinessCheck("subscriptions", "Monthly renewal", subscription.available ? "ready" : "waiting", subscription.available ? `${Number(subscriptions?.active || 0)} active renewal${Number(subscriptions?.active || 0) === 1 ? "" : "s"}.` : `Unavailable: ${reasonLabel(subscription.reason)}.`, "Launch one-time checkout first; enable renewal after a complete portal and renewal test.")
  ];
  const blockerCount = checks.filter((check) => check.status === "blocked").length;
  return jsonResponse({
    generatedAt: now,
    summary: {
      checkoutAvailable: commerce.available,
      preflightAvailable: commercePreflight.available,
      commercePaused: settings?.commerce_paused !== 0,
      readyToEnable: commercePreflight.available && paymentMode === "live" && blockerCount === 0,
      sandboxReady: commercePreflight.available && paymentMode === "test" && blockerCount === 0,
      paymentMode,
      blockerCount,
      warningCount: checks.filter((check) => check.status === "warning").length,
      activeOrders: Number(orders?.active || 0),
      paidExceptions,
      stalePaymentEvents,
      retryingPaymentEvents,
      staleCheckoutSessions,
      retryingCheckoutSessions,
      renewalRecoveryIssues,
      upcomingUnscannedRenewals,
      overdueUnscannedRenewals,
      degradedNotifications,
      deliveryRecoveryIssues,
      ineligibleBookedRoutes: Number(routeCapacity?.ineligible_booked_routes || 0),
      activeSubscriptions: Number(subscriptions?.active || 0)
    },
    releaseBinding: {
      buildGitCommit: BUILD_PROVENANCE.gitCommit,
      buildDirty: BUILD_PROVENANCE.gitDirty,
      buildTimestamp: BUILD_PROVENANCE.builtAt,
      migrationHead: BUILD_PROVENANCE.migrationHead,
      publicOrigin: String(env.PUBLIC_ORIGIN || "").trim(),
      supportEmail: String(env.SUPPORT_EMAIL || "").trim(),
      businessName: String(env.BUSINESS_NAME || "").trim(),
      sourceRetailLocationId: String(env.SOURCE_RETAIL_LOCATION_ID || "").trim(),
      paymentMode,
      providerConfigDigest,
      employeeRosterDigest,
      catalogStateDigest,
      providerVersionId: String(env.DEPLOYED_SITE_VERSION_ID || "").trim(),
      providerArchiveSha256: String(env.DEPLOYED_SITE_ARCHIVE_SHA256 || "").trim().toLowerCase(),
      policySha256: POLICY_RELEASE.sha256,
      policyEvidenceRef: configuredPolicyEvidenceRef(env),
      policyStatus: POLICY_RELEASE.status,
      switches: {
        waitlistEnabled: env.WAITLIST_ENABLED === "true",
        liveCheckoutEnabled: env.LIVE_CHECKOUT_ENABLED === "true",
        promotionsEnabled: env.PROMOTIONS_ENABLED === "true",
        subscriptionsEnabled: env.SUBSCRIPTIONS_ENABLED === "true",
        allowTestCheckout: env.ALLOW_TEST_CHECKOUT === "true",
        commercePaused: settings?.commerce_paused !== 0
      }
    },
    controlEvidence: (controls.results || []).map((row) => ({
      control: row.control,
      approved: row.approved === 1,
      jurisdiction: row.jurisdiction,
      evidenceRef: row.evidence_ref,
      approvedAt: Number(row.approved_at),
      lastReviewedAt: Number(row.last_reviewed_at),
      expiresAt: row.expires_at == null ? null : Number(row.expires_at)
    })),
    checks,
    providerProbe: {
      ready: providerProbe.ready,
      status: providerProbe.status,
      checkedAt: providerProbe.checkedAt,
      validUntil: providerProbe.validUntil,
      signatureVerifiedAt: providerProbe.signatureVerifiedAt,
      signatureEventType: providerProbe.signatureEventType || null,
      details: providerProbe.details
    },
    productMediaExceptions: (mediaExceptions.results || []).map((row) => ({
      sku: row.sku,
      displayName: row.display_name,
      status: row.status,
      evidenceRef: row.product_media_ref || null,
      reviewExpiresAt: row.product_media_review_expires_at || null
    })),
    notificationFailures: (notificationFailures.results || []).map((row) => ({
      queue: row.queue,
      id: row.id,
      incidentId: row.incident_id || notificationIncidentId(row.queue, row.id),
      kind: row.kind,
      attempts: Number(row.attempts || 0),
      errorCode: row.last_error_code || "unknown",
      createdAt: row.created_at,
      terminalAt: row.terminal_at || row.created_at,
      retryAvailable: row.retry_available === 1,
      outboxPresent: row.outbox_present === 1
    })),
    checkoutRecoveries: (checkoutRecoveries.results || []).map((row) => ({
      reference: publicOrderReference(row.id),
      lookupRef: row.id,
      phase: row.provider_session_phase,
      attempts: Number(row.provider_session_attempts || 0),
      ambiguous: row.provider_session_ambiguous === 1,
      blocking: Number(row.updated_at || 0) < now - 5 * 60 * 1000,
      replayAvailable: Boolean(row.provider_session_request),
      errorCode: row.provider_last_error_code || null,
      updatedAt: row.updated_at,
      expiresAt: row.expires_at
    })),
    checkoutRecoveryTotal: staleCheckoutSessions + retryingCheckoutSessions,
    checkoutRecoveriesTruncated: staleCheckoutSessions + retryingCheckoutSessions > (checkoutRecoveries.results || []).length,
    paymentEventRecoveries: (paymentEventRecoveries.results || []).map((row) => ({
      eventId: row.event_id,
      eventType: row.event_type,
      objectRef: row.object_ref,
      status: row.status,
      attempts: Number(row.attempts || 0),
      errorCode: row.error_code || null,
      replayAvailable: row.replay_available === 1,
      keyVersion: row.pii_key_version || null,
      receivedAt: row.received_at,
      lastAttemptAt: row.last_attempt_at,
      nextAttemptAt: row.next_attempt_at
    })),
    paymentEventRecoveryTotal: stalePaymentEvents + retryingPaymentEvents,
    paymentEventRecoveriesTruncated: stalePaymentEvents + retryingPaymentEvents > (paymentEventRecoveries.results || []).length,
    paidExceptionCheckouts: (paidExceptionCheckouts.results || []).map((row) => {
      const resolutionState = row.resolution_state || "provider_state_missing";
      const blocking = !["fully_refunded", "dispute_lost"].includes(resolutionState);
      const action = resolutionState === "provider_state_missing"
        ? "Look up the full checkout and PaymentIntent references in Stripe, then replay the signature-verified refund or dispute event. Preserve inventory until provider state is authoritative."
        : resolutionState === "dispute_open"
          ? "Monitor the Stripe dispute. Claims are released and this checkout must never be delivered or converted into an order."
          : ["fully_refunded", "dispute_lost"].includes(resolutionState)
            ? "Financial lifecycle is terminal. Verify all claims are released and retain the immutable Stripe event evidence."
            : "Complete the remaining refund in Stripe or follow the approved financial-exception procedure. Delivery stays disabled and no order may be fabricated.";
      return {
        reference: publicOrderReference(row.id),
        checkoutId: row.id,
        checkoutStatus: row.checkout_status,
        providerSessionRef: row.provider_session_id || null,
        providerPaymentRef: row.provider_payment_ref || null,
        providerChargeRef: row.provider_charge_ref || null,
        providerDisputeRef: row.provider_dispute_ref || null,
        currency: row.provider_currency || null,
        amountTotal: row.amount_total == null ? null : Number(row.amount_total),
        amountAuthority: row.amount_authority || "unavailable",
        refundedAmount: Number(row.refunded_amount || 0),
        refundStatus: row.refund_status || "unknown",
        disputeStatus: row.dispute_status || "unknown",
        financialStatus: row.financial_status || "unknown",
        resolutionState,
        blocking,
        claimsReleasedAt: row.claims_released_at || null,
        inventoryClaimsHeld: Number(row.inventory_claims_held || 0),
        inventoryClaimsReleased: Number(row.inventory_claims_released || 0),
        routeClaimsHeld: Number(row.route_claims_held || 0),
        routeClaimsReleased: Number(row.route_claims_released || 0),
        financialEventCount: Number(row.financial_event_count || 0),
        latestEventType: row.latest_event_type || null,
        lastEventId: row.last_event_id || null,
        action,
        updatedAt: row.updated_at
      };
    }),
    paidExceptionCheckoutsTruncated: Number(exceptions?.unmaterialized_paid_exceptions || 0) > (paidExceptionCheckouts.results || []).filter((row) => !["fully_refunded", "dispute_lost"].includes(row.resolution_state)).length
  });
}

export async function pauseOperationsCommerce(request, env) {
  await requireOperator(request, env);
  const input = await readJson(request);
  const reason = String(input?.reason || "").trim();
  const evidenceRef = String(input?.evidenceRef || "").trim();
  if (input?.confirmed !== true || input?.confirmation !== "PAUSE NEW CHECKOUT") {
    throw httpError(400, "commerce_pause_confirmation_required", "Confirm the exact emergency checkout pause before continuing.");
  }
  if (reason.length < 10 || reason.length > 500) {
    throw httpError(400, "invalid_commerce_pause_reason", "Enter a 10–500 character incident reason.");
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9 ._:/#-]{7,199}$/.test(evidenceRef)) {
    throw httpError(400, "invalid_commerce_pause_evidence", "Enter an 8–200 character incident or evidence reference.");
  }
  const now = Date.now();
  const eventId = crypto.randomUUID();
  const results = await env.DB.batch([
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      SELECT ?, 'operator:route-desk', 'commerce.checkout_paused', 'site_settings', '1', ?, ?
      WHERE EXISTS (SELECT 1 FROM site_settings WHERE id = 1 AND commerce_paused = 0)
    `).bind(eventId, JSON.stringify({ reason, evidenceRef }), now),
    env.DB.prepare(`
      UPDATE site_settings SET commerce_paused = 1, updated_at = ?
      WHERE id = 1 AND commerce_paused = 0
    `).bind(now)
  ]);
  const changed = Number(results[1]?.meta?.changes || 0) === 1;
  return jsonResponse({ paused: true, duplicate: !changed, pausedAt: changed ? now : null, evidenceRef }, changed ? 201 : 200);
}

export async function resumeDeploymentAdminCommerce(request, env) {
  const input = await readJson(request);
  const reason = String(input?.reason || "").trim();
  const evidenceRef = String(input?.evidenceRef || "").trim();
  const approvalRef = String(input?.approvalRef || "").trim();
  const idempotencyKey = String(input?.idempotencyKey || "").trim();
  if (input?.confirmed !== true || input?.confirmation !== "RESUME NEW CHECKOUT") {
    throw httpError(400, "commerce_resume_confirmation_required", "Confirm the exact controlled checkout restart before continuing.");
  }
  if (reason.length < 10 || reason.length > 500) {
    throw httpError(400, "invalid_commerce_resume_reason", "Enter a 10â€“500 character restart reason.");
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9 ._:/#-]{7,199}$/.test(evidenceRef)) {
    throw httpError(400, "invalid_commerce_resume_evidence", "Enter an 8â€“200 character incident or evidence reference.");
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9 ._:/#-]{7,199}$/.test(approvalRef)) {
    throw httpError(400, "invalid_commerce_resume_approval", "Enter an 8â€“200 character restart approval reference.");
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{11,99}$/.test(idempotencyKey)) {
    throw httpError(400, "invalid_commerce_resume_idempotency", "Enter a unique 12â€“100 character idempotency key.");
  }

  const readinessResponse = await getOperationsReadiness(request, env, { authorization: "deployment_admin" });
  const readiness = await readinessResponse.json();
  if (!readiness?.summary?.preflightAvailable || Number(readiness?.summary?.blockerCount || 0) !== 0) {
    const blockers = (readiness?.checks || []).filter((check) => check.status === "blocked").map((check) => check.id);
    throw httpError(409, "commerce_resume_preflight_blocked", `Checkout restart is blocked${blockers.length ? ` by: ${blockers.join(", ")}` : "."}`);
  }

  const requestDigest = await sha256(JSON.stringify({ reason, evidenceRef, approvalRef, idempotencyKey }));
  const eventId = `commerce-resume:${await sha256(idempotencyKey)}`;
  const [existing, settings] = await Promise.all([
    env.DB.prepare("SELECT metadata_json FROM audit_events WHERE id = ? AND action = 'commerce.checkout_resumed'").bind(eventId).first(),
    env.DB.prepare("SELECT commerce_paused FROM site_settings WHERE id = 1").first()
  ]);
  if (existing) {
    const metadata = parseJson(existing.metadata_json);
    if (metadata?.requestDigest !== requestDigest) {
      throw httpError(409, "commerce_resume_idempotency_conflict", "That restart idempotency key is already associated with different evidence.");
    }
    if (settings?.commerce_paused !== 0) {
      throw httpError(409, "commerce_resume_idempotency_reused", "That restart approval was already used before a later pause. Use a new approval and idempotency key.");
    }
    return jsonResponse({ resumed: true, duplicate: true, resumedAt: null, evidenceRef, approvalRef }, 200);
  }
  if (settings?.commerce_paused !== 1) {
    throw httpError(409, "commerce_resume_state_unexpected", "Checkout is not paused and no matching restart audit event exists. Investigate before changing commerce state.");
  }

  const now = Date.now();
  const metadata = JSON.stringify({
    reason,
    evidenceRef,
    approvalRef,
    requestDigest,
    readinessGeneratedAt: readiness.generatedAt,
    releaseBinding: readiness.releaseBinding
  });
  const results = await env.DB.batch([
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      SELECT ?, 'deployment-admin', 'commerce.checkout_resumed', 'site_settings', '1', ?, ?
      WHERE EXISTS (SELECT 1 FROM site_settings WHERE id = 1 AND commerce_paused = 1)
        AND NOT EXISTS (SELECT 1 FROM audit_events WHERE id = ?)
    `).bind(eventId, metadata, now, eventId),
    env.DB.prepare(`
      UPDATE site_settings SET commerce_paused = 0, updated_at = ?
      WHERE id = 1 AND commerce_paused = 1
        AND EXISTS (
          SELECT 1 FROM audit_events
          WHERE id = ? AND action = 'commerce.checkout_resumed' AND object_type = 'site_settings' AND object_ref = '1'
        )
    `).bind(now, eventId)
  ]);
  const recorded = Number(results[0]?.meta?.changes || 0) === 1;
  const changed = Number(results[1]?.meta?.changes || 0) === 1;
  if (!recorded || !changed) {
    throw httpError(409, "commerce_resume_state_changed", "Checkout pause state changed during restart. Re-run readiness and use a new approval if commerce is paused again.");
  }
  return jsonResponse({ resumed: true, duplicate: false, resumedAt: now, evidenceRef, approvalRef }, 201);
}

export async function runStripeWebhookProbe(request, env) {
  await requireOperator(request, env);
  const input = await readJson(request);
  if (input?.confirmed !== true) {
    throw httpError(400, "provider_probe_confirmation_required", "Confirm the read-only provider check before running it.");
  }
  const configurationIssues = stripeWebhookProbeConfigurationIssues(env);
  if (configurationIssues.length) {
    throw httpError(503, "provider_probe_unconfigured", "Complete the Stripe endpoint configuration before running the probe.");
  }

  const now = Date.now();
  const validUntil = now + STRIPE_WEBHOOK_PROBE_TTL_MS;
  const configDigest = await providerConfigurationDigest(env);
  let evaluation;
  try {
    const endpoint = await paymentAdapter(env).retrieveWebhookEndpoint(env.STRIPE_WEBHOOK_ENDPOINT_ID);
    evaluation = evaluateStripeWebhookEndpoint(endpoint, env);
  } catch (error) {
    const providerErrorCode = /^[A-Za-z0-9._:-]{3,100}$/.test(String(error?.code || ""))
      ? String(error.code)
      : "provider_request_failed";
    evaluation = {
      status: "failed",
      details: { issues: ["provider_retrieval_failed"], providerErrorCode }
    };
  }

  const id = crypto.randomUUID();
  const detailsJson = JSON.stringify(evaluation.details);
  await env.DB.batch([
    env.DB.prepare(`
      INSERT INTO provider_probe_results (
        id, probe_name, config_digest, status, details_json, actor_ref, checked_at, valid_until
      ) VALUES (?, ?, ?, ?, ?, 'operator:route-desk', ?, ?)
    `).bind(id, STRIPE_WEBHOOK_PROBE_NAME, configDigest, evaluation.status, detailsJson, now, validUntil),
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      VALUES (?, 'operator:route-desk', 'provider.stripe_webhook_probed', 'provider_webhook_endpoint', ?, ?, ?)
    `).bind(crypto.randomUUID(), env.STRIPE_WEBHOOK_ENDPOINT_ID, JSON.stringify({
      probeId: id,
      status: evaluation.status,
      configDigest,
      issues: evaluation.details.issues || [],
      validUntil
    }), now)
  ]);
  const providerProbe = await getStripeWebhookProbeState(env, now);
  return jsonResponse({
    probe: {
      ready: providerProbe.ready,
      status: providerProbe.status,
      checkedAt: providerProbe.checkedAt,
      validUntil: providerProbe.validUntil,
      signatureVerifiedAt: providerProbe.signatureVerifiedAt,
      details: providerProbe.details
    }
  }, 201);
}

export async function retryOperationsCheckoutRecovery(request, env, checkoutId) {
  await requireOperator(request, env);
  validateId(checkoutId, "checkout");
  const recovery = await retryAmbiguousPaymentSession(env, checkoutId);
  return jsonResponse({ recovered: true, ...recovery });
}

export async function retryOperationsPaymentEvent(request, env, eventId, ctx) {
  await requireOperator(request, env);
  const recovery = await retryStoredStripeEvent(env, eventId, ctx);
  return jsonResponse({ recovered: recovery.status === "processed" || recovery.status === "ignored", ...recovery });
}

function readinessCheck(id, label, status, detail, action) {
  return { id, label, status, detail, action };
}

function webhookRotationReadiness(env, now) {
  const maximumOverlap = 7 * 24 * 60 * 60 * 1000;
  const configurations = [
    ["Stripe", env.PAYMENT_WEBHOOK_SECRET, env.PAYMENT_WEBHOOK_SECRET_PREVIOUS, env.PAYMENT_WEBHOOK_SECRET_PREVIOUS_EXPIRES_AT],
    ["Age verification", env.AGE_VERIFICATION_WEBHOOK_SECRET, env.AGE_VERIFICATION_WEBHOOK_SECRET_PREVIOUS, env.AGE_VERIFICATION_WEBHOOK_SECRET_PREVIOUS_EXPIRES_AT]
  ];
  const active = [];
  const invalid = [];
  for (const [label, current, previousValue, expiryValue] of configurations) {
    const previous = String(previousValue || "");
    const expiryText = String(expiryValue || "").trim();
    if (!previous && !expiryText) continue;
    const numeric = Number(expiryText);
    const expiresAt = expiryText ? (Number.isFinite(numeric) ? numeric : Date.parse(expiryText)) : NaN;
    if (!previous || !expiryText || previous === String(current || "") || !Number.isFinite(expiresAt) || expiresAt <= now || expiresAt > now + maximumOverlap) {
      invalid.push(label);
    } else {
      active.push(`${label} until ${new Date(expiresAt).toISOString()}`);
    }
  }
  if (invalid.length) return {
    status: "blocked",
    detail: `Invalid or expired overlap configuration: ${invalid.join(", ")}.`,
    action: "Set a distinct previous secret with a future expiry no more than seven days away, or remove both previous-secret fields."
  };
  if (active.length) return {
    status: "warning",
    detail: `Rotation overlap active: ${active.join("; ")}.`,
    action: "Remove the previous secret and its expiry immediately after the overlap window."
  };
  return {
    status: "ready",
    detail: "No previous webhook secret is retained.",
    action: "Use a short, explicitly expiring overlap for the next planned rotation."
  };
}

function reasonLabel(value) {
  return String(value || "configuration").replaceAll("_", " ");
}

function relativeMinutes(now, value) {
  const minutes = Math.max(0, Math.floor((now - Number(value || 0)) / 60000));
  return minutes === 0 ? "less than a minute ago" : `${minutes} minute${minutes === 1 ? "" : "s"} ago`;
}

function isHttpsUrl(value) {
  try { return new URL(value).protocol === "https:"; } catch { return false; }
}

function validatedPublicOrigin(value) {
  try {
    const url = new URL(value);
    if (url.protocol !== "https:") throw new Error("not_https");
    return url.origin;
  } catch {
    throw httpError(503, "campaign_origin_unconfigured", "The public campaign origin is not configured.");
  }
}

function validatedCampaignLaunchUrl(value, publicOrigin) {
  const path = String(value || "").trim();
  if (!path.startsWith("/") || path.startsWith("//") || /[\\\u0000-\u001F\u007F]/.test(path) || path.length > 300) {
    throw httpError(400, "invalid_campaign_path", "Use a same-site path for the drop link.");
  }
  const url = new URL(path, publicOrigin);
  if (url.origin !== publicOrigin) throw httpError(400, "invalid_campaign_path", "Use a same-site path for the drop link.");
  return url.href;
}

function isFinalPolicyVersion(value) {
  const version = String(value || "").trim();
  return version.length >= 6 && !/^(?:preview|draft)[-_:]/i.test(version);
}

function campaignText(value, minimum, maximum, label) {
  const text = String(value || "").trim();
  if (text.length < minimum || text.length > maximum || /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(text)) {
    throw httpError(400, "invalid_campaign_copy", `Enter a ${label} between ${minimum} and ${maximum} characters.`);
  }
  return text;
}

async function runWithConcurrency(rows, limit, task) {
  let index = 0;
  await Promise.all(Array.from({ length: Math.min(limit, rows.length) }, async () => {
    while (index < rows.length) {
      const row = rows[index];
      index += 1;
      await task(row);
    }
  }));
}

export async function retryOperationsNotification(request, env, queue, outboxId) {
  await requireOperator(request, env);
  validateId(outboxId, "notification");
  if (!new Set(["commerce", "waitlist"]).has(queue)) throw httpError(400, "invalid_notification_queue", "Invalid notification queue.");
  const table = queue === "commerce" ? "commerce_outbox" : "waitlist_outbox";
  const row = await env.DB.prepare(`SELECT id, kind, attempts, last_error_code, created_at FROM ${table} WHERE id = ? AND status = 'failed'`)
    .bind(outboxId).first();
  if (!row) throw httpError(404, "notification_not_found", "That failed notification is no longer available.");
  const now = Date.now();
  if (queue === "commerce") {
    const capability = await env.DB.prepare(`
      SELECT outbox.capability_kind,
        token.delivery_pending, token.revoked_at AS order_revoked_at, token.expires_at,
        reissue.status AS reissue_status, reissue.candidate_expires_at,
        subscription.status AS subscription_status
      FROM commerce_outbox outbox
      LEFT JOIN order_status_tokens token
        ON outbox.capability_kind = 'order_status' AND token.id = outbox.capability_token_id
      LEFT JOIN subscription_manage_token_reissues reissue
        ON outbox.capability_kind = 'subscription_manage' AND reissue.id = outbox.capability_token_id
      LEFT JOIN subscriptions subscription ON subscription.id = reissue.subscription_id
      WHERE outbox.id = ? AND outbox.capability_token_id IS NOT NULL
    `).bind(outboxId).first();
    if (capability?.capability_kind === "order_status" && (
      Number(capability.delivery_pending) !== 1 || capability.order_revoked_at || Number(capability.expires_at) <= now
    )) {
      throw httpError(409, "status_access_reissue_inactive", "That replacement link can no longer be delivered. Issue a new email link instead.");
    }
    if (capability?.capability_kind === "subscription_manage" && (
      capability.reissue_status !== "pending" || Number(capability.candidate_expires_at) <= now ||
      !["active", "paused", "past_due"].includes(capability.subscription_status)
    )) {
      throw httpError(409, "subscription_manage_reissue_inactive", "That subscription-management link can no longer be delivered. Review the subscription before issuing another link.");
    }
  }
  const incidentId = notificationIncidentId(queue, outboxId);
  const resolutionId = notificationResolutionId(queue, outboxId);
  const result = await env.DB.batch([
    terminalNotificationIncidentStatement(env.DB, {
      queue, outboxId, kind: row.kind, attempts: row.attempts,
      errorCode: row.last_error_code || "legacy_terminal_failure",
      queuedAt: row.created_at, terminalAt: now
    }),
    env.DB.prepare(`
      UPDATE ${table} SET status = 'pending', attempts = 0, next_attempt_at = ?, last_error_code = NULL
      WHERE id = ? AND status = 'failed'
        AND EXISTS (SELECT 1 FROM audit_events WHERE id = ? AND action = ?)
        AND NOT EXISTS (SELECT 1 FROM audit_events WHERE id = ? AND action = ?)
    `).bind(now, outboxId, incidentId, NOTIFICATION_TERMINAL_ACTION, resolutionId, NOTIFICATION_RESOLVED_ACTION),
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      SELECT ?, 'operator:route-desk', 'notification.retry_queued', 'notification', ?, ?, ?
      WHERE EXISTS (SELECT 1 FROM ${table} WHERE id = ? AND status = 'pending' AND next_attempt_at = ?)
      ON CONFLICT(id) DO NOTHING
    `).bind(
      `notification:retry:${notificationObjectRef(queue, outboxId)}`,
      notificationObjectRef(queue, outboxId),
      JSON.stringify({ queue, kind: row.kind, outboxRef: outboxId, previousAttempts: Number(row.attempts || 0), previousErrorCode: row.last_error_code || null }),
      now, outboxId, now
    )
  ]);
  if (Number(result[1]?.meta?.changes || 0) !== 1) {
    const resolved = await env.DB.prepare("SELECT 1 AS found FROM audit_events WHERE id = ? AND action = ?")
      .bind(resolutionId, NOTIFICATION_RESOLVED_ACTION).first();
    if (resolved) throw httpError(409, "notification_already_resolved", "That incident already has durable resolution evidence and cannot be retried.");
    throw httpError(409, "notification_changed", "That notification changed. Refresh the desk.");
  }
  return jsonResponse({ queued: true, queue, id: outboxId });
}

export async function resolveOperationsNotification(request, env, queue, outboxId) {
  await requireOperator(request, env);
  validateId(outboxId, "notification");
  if (!new Set(["commerce", "waitlist"]).has(queue)) throw httpError(400, "invalid_notification_queue", "Invalid notification queue.");
  const input = await readJson(request);
  const reason = String(input?.reason || "").trim();
  const evidenceRef = String(input?.evidenceRef || "").trim();
  const allowedReasons = new Set([
    "customer_contact_confirmed",
    "delivery_not_required",
    "duplicate_notification",
    "provider_reconciled_out_of_band",
    "approved_operational_exception"
  ]);
  if (input?.confirmed !== true || input?.confirmation !== "RESOLVE NOTIFICATION") {
    throw httpError(400, "notification_resolution_confirmation_required", "Confirm that the incident has external resolution evidence before closing it.");
  }
  if (!allowedReasons.has(reason)) {
    throw httpError(400, "invalid_notification_resolution_reason", "Choose a bounded notification-resolution reason.");
  }
  if (!/^(?:INC|TICKET|CASE|RUNBOOK|PROVIDER-EVENT|OPS-LOG)-[A-Za-z0-9._/#-]{4,160}$/.test(evidenceRef)) {
    throw httpError(400, "invalid_notification_resolution_evidence", "Use a non-secret evidence reference such as INC-2026-1042 or PROVIDER-EVENT-abc123.");
  }
  const table = queue === "commerce" ? "commerce_outbox" : "waitlist_outbox";
  const row = await env.DB.prepare(`
    SELECT id, kind, status, attempts, last_error_code, created_at FROM ${table} WHERE id = ?
  `).bind(outboxId).first();
  if (row && row.status !== "failed") {
    throw httpError(409, "notification_retry_in_progress", "Wait for the queued delivery attempt to finish before recording a manual resolution.");
  }
  const now = Date.now();
  const incidentId = notificationIncidentId(queue, outboxId);
  const resolutionId = notificationResolutionId(queue, outboxId);
  const existingIncident = await env.DB.prepare(`
    SELECT metadata_json FROM audit_events WHERE id = ? AND action = ?
  `).bind(incidentId, NOTIFICATION_TERMINAL_ACTION).first();
  if (!row && !existingIncident) {
    throw httpError(404, "notification_incident_not_found", "That terminal notification incident has no durable evidence to resolve.");
  }
  let incidentKind = row?.kind || "unknown";
  if (!row && existingIncident) {
    try {
      incidentKind = String(JSON.parse(existingIncident.metadata_json)?.kind || "unknown").slice(0, 100);
    } catch {
      incidentKind = "unknown";
    }
  }
  const statements = [];
  if (row?.status === "failed") {
    statements.push(terminalNotificationIncidentStatement(env.DB, {
      queue, outboxId, kind: row.kind, attempts: row.attempts,
      errorCode: row.last_error_code || "legacy_terminal_failure",
      queuedAt: row.created_at, terminalAt: now
    }));
  }
  const resolutionIndex = statements.length;
  statements.push(env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      SELECT ?, 'operator:route-desk', ?, 'notification', ?, ?, ?
      WHERE EXISTS (SELECT 1 FROM audit_events WHERE id = ? AND action = ?)
        AND (
          NOT EXISTS (SELECT 1 FROM ${table} WHERE id = ?)
          OR EXISTS (SELECT 1 FROM ${table} WHERE id = ? AND status = 'failed')
        )
      ON CONFLICT(id) DO NOTHING
    `).bind(
      resolutionId,
      NOTIFICATION_RESOLVED_ACTION,
      notificationObjectRef(queue, outboxId),
      JSON.stringify({
        incidentId,
        queue,
        kind: incidentKind,
        outboxRef: outboxId,
        resolution: "operator_evidenced",
        reason,
        evidenceRef,
        resolvedAt: now
      }),
      now,
      incidentId,
      NOTIFICATION_TERMINAL_ACTION,
      outboxId,
      outboxId
    ));
  const results = await env.DB.batch(statements);
  const changed = Number(results[resolutionIndex]?.meta?.changes || 0) === 1;
  if (!changed) {
    const existing = await env.DB.prepare("SELECT 1 AS found FROM audit_events WHERE id = ? AND action = ?")
      .bind(resolutionId, NOTIFICATION_RESOLVED_ACTION).first();
    if (existing) return jsonResponse({ resolved: true, duplicate: true, queue, id: outboxId, evidenceRef });
    const incident = await env.DB.prepare("SELECT 1 AS found FROM audit_events WHERE id = ? AND action = ?")
      .bind(incidentId, NOTIFICATION_TERMINAL_ACTION).first();
    if (!incident) throw httpError(404, "notification_incident_not_found", "That terminal notification incident has no durable evidence to resolve.");
    throw httpError(409, "notification_changed", "That notification changed. Refresh the desk.");
  }
  return jsonResponse({ resolved: true, duplicate: false, queue, id: outboxId, evidenceRef }, 201);
}

export async function listDeliveryRouteSlots(request, env, url) {
  await requireOperator(request, env);
  const now = Date.now();
  const activeEmployeeRefs = new Set(String(env.DELIVERY_EMPLOYEE_REFS || "").split(",")
    .map((value) => value.trim()).filter((value) => /^[A-Za-z0-9._:-]{2,80}$/.test(value)));
  const through = clampInteger(url.searchParams.get("through"), now, now + 30 * 24 * 60 * 60 * 1000, now + OPERATING_HORIZON_MS);
  const [rows, zones] = await Promise.all([env.DB.prepare(`
    SELECT slot.id, slot.zone_id, zone.locality, zone.postal_code,
      zone.status AS zone_status, zone.effective_at AS zone_effective_at, zone.expires_at AS zone_expires_at,
      location.status AS location_status, location.license_expires_at, location.delivery_permit_expires_at,
      slot.starts_at, slot.ends_at, slot.cutoff_at, slot.stop_capacity, slot.status,
      slot.assigned_employee_ref, slot.employee_eligibility_id, slot.retail_license_evidence_id,
      slot.delivery_permit_evidence_id, slot.evidence_ref, slot.created_at, slot.updated_at,
      CASE WHEN EXISTS (
        SELECT 1
        FROM delivery_employee_eligibility_reviews employee
        JOIN retail_location_authority_reviews license ON license.id = slot.retail_license_evidence_id
        JOIN retail_location_authority_reviews permit ON permit.id = slot.delivery_permit_evidence_id
        JOIN retail_locations location ON location.id = zone.retail_location_id
        WHERE employee.id = slot.employee_eligibility_id
          AND employee.employee_ref = slot.assigned_employee_ref AND employee.role IN ('owner', 'employee')
          AND employee.age_21_verified_at <= slot.starts_at
          AND employee.valid_from <= slot.starts_at AND employee.valid_through > slot.ends_at
          AND NOT EXISTS (SELECT 1 FROM delivery_employee_eligibility_revocations revoked
            WHERE revoked.eligibility_review_id = employee.id AND revoked.revoked_at <= slot.ends_at)
          AND license.retail_location_id = location.id AND license.authority_kind = 'retail_license'
          AND license.authority_ref = location.license_ref
          AND license.valid_from <= slot.starts_at AND license.valid_through > slot.ends_at
          AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
            WHERE revoked.authority_review_id = license.id AND revoked.revoked_at <= slot.ends_at)
          AND permit.retail_location_id = location.id AND permit.authority_kind = 'delivery_permit'
          AND permit.authority_ref = location.delivery_permit_ref
          AND permit.valid_from <= slot.starts_at AND permit.valid_through > slot.ends_at
          AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
            WHERE revoked.authority_review_id = permit.id AND revoked.revoked_at <= slot.ends_at)
      ) THEN 1 ELSE 0 END AS exact_evidence_valid,
      COALESCE(SUM(CASE WHEN reservation.status IN ('held', 'confirmed') THEN 1 ELSE 0 END), 0) AS reserved_stops,
      COALESCE(SUM(CASE WHEN reservation.status = 'held' THEN 1 ELSE 0 END), 0) AS held_stops,
      COALESCE(SUM(CASE WHEN reservation.status = 'confirmed' THEN 1 ELSE 0 END), 0) AS confirmed_stops
    FROM delivery_route_slots slot
    JOIN delivery_zones zone ON zone.id = slot.zone_id
    JOIN retail_locations location ON location.id = zone.retail_location_id
    LEFT JOIN delivery_route_reservations reservation ON reservation.slot_id = slot.id
    WHERE slot.ends_at >= ? AND slot.starts_at <= ?
    GROUP BY slot.id
    ORDER BY slot.starts_at, slot.id
  `).bind(now - 24 * 60 * 60 * 1000, through).all(), env.DB.prepare(`
    SELECT zone.id, zone.locality, zone.postal_code
    FROM delivery_zones zone JOIN retail_locations location ON location.id = zone.retail_location_id
    WHERE zone.status = 'active' AND zone.effective_at <= ?
      AND zone.postal_code GLOB '803[0-9][0-9]'
      AND (zone.expires_at IS NULL OR zone.expires_at > ?)
      AND location.status = 'active' AND location.license_expires_at > ? AND location.delivery_permit_expires_at > ?
    ORDER BY zone.locality, zone.postal_code
  `).bind(now, through, through, through).all()]);
  return jsonResponse({
    generatedAt: now,
    zones: (zones.results || []).map((zone) => ({ id: zone.id, locality: zone.locality, postalCode: zone.postal_code })),
    slots: (rows.results || []).map((row) => {
      const reservedStops = Number(row.reserved_stops);
      const eligibilityIssues = deliveryRouteEligibilityIssues(row, activeEmployeeRefs);
      const routeEligible = eligibilityIssues.length === 0;
      const availableActions = [];
      if (row.status === "open") availableActions.push("close");
      if (["open", "closed"].includes(row.status) && reservedStops === 0) availableActions.push("cancel");
      return {
        id: row.id,
        zoneId: row.zone_id,
        locality: row.locality,
        postalCode: row.postal_code,
        startsAt: row.starts_at,
        endsAt: row.ends_at,
        cutoffAt: row.cutoff_at,
        stopCapacity: Number(row.stop_capacity),
        reservedStops,
        heldStops: Number(row.held_stops),
        confirmedStops: Number(row.confirmed_stops),
        remainingStops: Math.max(0, Number(row.stop_capacity) - reservedStops),
        status: row.status,
        availableActions,
        assignedEmployeeRef: row.assigned_employee_ref,
        assignedEmployeeEligible: routeEligible,
        routeEligible,
        eligibilityIssues,
        exactEvidenceValid: row.exact_evidence_valid === 1,
        employeeEligibilityId: row.employee_eligibility_id,
        retailLicenseEvidenceId: row.retail_license_evidence_id,
        deliveryPermitEvidenceId: row.delivery_permit_evidence_id,
        evidenceRef: row.evidence_ref,
        createdAt: row.created_at,
        updatedAt: row.updated_at
      };
    })
  });
}

function deliveryRouteEligibilityIssues(row, activeEmployeeRefs) {
  const issues = [];
  if (!activeEmployeeRefs.has(row.assigned_employee_ref)) issues.push("employee_not_in_active_roster");
  if (row.zone_status !== "active") issues.push("zone_inactive");
  if (Number(row.zone_effective_at) > Number(row.starts_at)) issues.push("zone_not_effective_at_route_start");
  if (row.zone_expires_at != null && Number(row.zone_expires_at) <= Number(row.ends_at)) issues.push("zone_expires_before_route_end");
  if (row.location_status !== "active") issues.push("retail_location_inactive");
  if (Number(row.license_expires_at) <= Number(row.ends_at)) issues.push("retail_license_expires_before_route_end");
  if (Number(row.delivery_permit_expires_at) <= Number(row.ends_at)) issues.push("delivery_permit_expires_before_route_end");
  if (row.exact_evidence_valid !== 1) issues.push("exact_route_evidence_invalid");
  return issues;
}

export async function createDeliveryRouteSlot(request, env) {
  await requireOperator(request, env);
  const input = await readJson(request);
  if (input?.confirmed !== true) {
    throw httpError(400, "route_slot_confirmation_required", "Confirm the attended route, employee assignment, capacity, and exact evidence before opening it.");
  }
  const now = Date.now();
  const zoneId = String(input?.zoneId || "").trim();
  if (!/^[A-Za-z0-9._:-]{2,80}$/.test(zoneId)) throw httpError(400, "invalid_zone_id", "Enter a valid active delivery-zone reference.");
  const startsAt = parseMountainRouteTimestamp(input?.startsAtLocal, input?.timeZone);
  const endsAt = parseMountainRouteTimestamp(input?.endsAtLocal, input?.timeZone);
  const cutoffAt = parseMountainRouteTimestamp(input?.cutoffAtLocal, input?.timeZone);
  const stopCapacity = Number(input?.stopCapacity);
  const employeeRef = validateEmployeeRef(input?.employeeRef, env);
  const employeeEligibilityId = validateEvidenceId(input?.employeeEligibilityId, "employee_eligibility");
  const retailLicenseEvidenceId = validateEvidenceId(input?.retailLicenseEvidenceId, "retail_license_evidence");
  const deliveryPermitEvidenceId = validateEvidenceId(input?.deliveryPermitEvidenceId, "delivery_permit_evidence");
  const evidenceRef = String(input?.evidenceRef || "").trim();
  const idempotencyKey = String(input?.idempotencyKey || "").trim().toLowerCase();
  if (startsAt < now + 60 * 60 * 1000 || startsAt > now + OPERATING_HORIZON_MS) {
    throw httpError(400, "route_slot_start_invalid", "Start the route between one hour and 14 days from now.");
  }
  if (endsAt < startsAt + 30 * 60 * 1000 || endsAt > startsAt + 12 * 60 * 60 * 1000) {
    throw httpError(400, "route_slot_end_invalid", "Use a route window between 30 minutes and 12 hours.");
  }
  if (cutoffAt < now + 15 * 60 * 1000 || cutoffAt > startsAt - 15 * 60 * 1000) {
    throw httpError(400, "route_slot_cutoff_invalid", "Set a future cutoff at least 15 minutes before the route starts.");
  }
  if (!Number.isInteger(stopCapacity) || stopCapacity < 1 || stopCapacity > 100) {
    throw httpError(400, "route_slot_capacity_invalid", "Route capacity must be between 1 and 100 attended stops.");
  }
  if (evidenceRef.length < 8 || evidenceRef.length > 200) throw httpError(400, "route_slot_evidence_required", "Attach the reviewed route evidence reference.");
  if (!/^[a-z0-9][a-z0-9._:-]{11,99}$/.test(idempotencyKey)) throw httpError(400, "route_slot_idempotency_required", "Use a stable 12–100 character idempotency key.");
  const zone = await env.DB.prepare(`
    SELECT zone.id FROM delivery_zones zone
    JOIN retail_locations location ON location.id = zone.retail_location_id
    JOIN delivery_employee_eligibility_reviews employee ON employee.id = ?
    JOIN retail_location_authority_reviews license ON license.id = ?
    JOIN retail_location_authority_reviews permit ON permit.id = ?
    WHERE zone.id = ? AND zone.status = 'active' AND zone.effective_at <= ?
      AND zone.postal_code GLOB '803[0-9][0-9]'
      AND (zone.expires_at IS NULL OR zone.expires_at > ?)
      AND location.status = 'active' AND location.license_expires_at > ? AND location.delivery_permit_expires_at > ?
      AND employee.employee_ref = ? AND employee.role IN ('owner', 'employee')
      AND employee.age_21_verified_at <= ? AND employee.valid_from <= ? AND employee.valid_through > ?
      AND NOT EXISTS (SELECT 1 FROM delivery_employee_eligibility_revocations revoked WHERE revoked.eligibility_review_id = employee.id AND revoked.revoked_at <= ?)
      AND license.retail_location_id = location.id AND license.authority_kind = 'retail_license'
      AND license.authority_ref = location.license_ref AND license.valid_from <= ? AND license.valid_through > ?
      AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked WHERE revoked.authority_review_id = license.id AND revoked.revoked_at <= ?)
      AND permit.retail_location_id = location.id AND permit.authority_kind = 'delivery_permit'
      AND permit.authority_ref = location.delivery_permit_ref AND permit.valid_from <= ? AND permit.valid_through > ?
      AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked WHERE revoked.authority_review_id = permit.id AND revoked.revoked_at <= ?)
  `).bind(
    employeeEligibilityId, retailLicenseEvidenceId, deliveryPermitEvidenceId,
    zoneId, now, endsAt, endsAt, endsAt,
    employeeRef, startsAt, startsAt, endsAt, endsAt,
    startsAt, endsAt, endsAt,
    startsAt, endsAt, endsAt
  ).first();
  if (!zone) throw httpError(409, "route_compliance_evidence_unavailable", "That zone, employee, retail-license, or delivery-permit evidence is not valid through the route.");
  const existing = await env.DB.prepare("SELECT * FROM delivery_route_slots WHERE idempotency_key = ?").bind(idempotencyKey).first();
  if (existing) {
    if (
      existing.zone_id !== zoneId || Number(existing.starts_at) !== startsAt || Number(existing.ends_at) !== endsAt ||
      Number(existing.cutoff_at) !== cutoffAt || Number(existing.stop_capacity) !== stopCapacity ||
      existing.assigned_employee_ref !== employeeRef || existing.employee_eligibility_id !== employeeEligibilityId ||
      existing.retail_license_evidence_id !== retailLicenseEvidenceId || existing.delivery_permit_evidence_id !== deliveryPermitEvidenceId ||
      existing.evidence_ref !== evidenceRef
    ) throw httpError(409, "route_slot_idempotency_conflict", "That idempotency key already describes a different route slot.");
    return jsonResponse({ created: false, duplicate: true, slotId: existing.id, status: existing.status });
  }
  const slotId = crypto.randomUUID();
  try {
    await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO delivery_route_slots (
          id, zone_id, starts_at, ends_at, cutoff_at, stop_capacity, status,
          assigned_employee_ref, employee_eligibility_id, retail_license_evidence_id, delivery_permit_evidence_id,
          evidence_ref, idempotency_key, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(
        slotId, zoneId, startsAt, endsAt, cutoffAt, stopCapacity, employeeRef,
        employeeEligibilityId, retailLicenseEvidenceId, deliveryPermitEvidenceId,
        evidenceRef, idempotencyKey, now, now
      ),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'operator:route-desk', 'route.slot_opened', 'delivery_route_slot', ?, ?, ?)
      `).bind(crypto.randomUUID(), slotId, JSON.stringify({
        zoneId, startsAt, endsAt, cutoffAt, stopCapacity, employeeRef,
        employeeEligibilityId, retailLicenseEvidenceId, deliveryPermitEvidenceId, evidenceRef,
        operatorConfirmed: true
      }), now)
    ]);
  } catch (error) {
    if (/delivery_route_slots\.idempotency_key|uq_route_slots_idempotency/i.test(String(error?.message || error))) {
      const raced = await env.DB.prepare("SELECT * FROM delivery_route_slots WHERE idempotency_key = ?").bind(idempotencyKey).first();
      if (
        raced && raced.zone_id === zoneId && Number(raced.starts_at) === startsAt && Number(raced.ends_at) === endsAt &&
        Number(raced.cutoff_at) === cutoffAt && Number(raced.stop_capacity) === stopCapacity &&
        raced.assigned_employee_ref === employeeRef && raced.employee_eligibility_id === employeeEligibilityId &&
        raced.retail_license_evidence_id === retailLicenseEvidenceId && raced.delivery_permit_evidence_id === deliveryPermitEvidenceId &&
        raced.evidence_ref === evidenceRef
      ) return jsonResponse({ created: false, duplicate: true, slotId: raced.id, status: raced.status });
      throw httpError(409, "route_slot_idempotency_conflict", "That idempotency key already describes a different route slot.");
    }
    if (/route_driver_overlap/i.test(String(error?.message || error))) {
      throw httpError(409, "route_driver_overlap", "That driver already has an overlapping active route.");
    }
    if (/route_compliance_evidence_unavailable/i.test(String(error?.message || error))) {
      throw httpError(409, "route_compliance_evidence_unavailable", "The exact employee, retail-license, or delivery-permit evidence changed before the route could be opened.");
    }
    throw error;
  }
  return jsonResponse({ created: true, duplicate: false, slotId, status: "open" }, 201);
}

export async function transitionDeliveryRouteSlot(request, env, slotId) {
  await requireOperator(request, env);
  if (!/^[A-Za-z0-9._:-]{2,80}$/.test(String(slotId || ""))) throw httpError(400, "invalid_route_slot_id", "Choose a valid route slot.");
  const input = await readJson(request);
  const action = String(input?.action || "").trim().toLowerCase();
  const requestedToStatus = { close: "closed", cancel: "cancelled" }[action];
  if (!requestedToStatus) throw httpError(400, "route_slot_action_invalid", "Choose close or cancel for this route slot.");
  const reasonCode = String(input?.reasonCode || "").trim().toLowerCase();
  const evidenceRef = String(input?.evidenceRef || "").trim();
  const idempotencyKey = String(input?.idempotencyKey || "").trim().toLowerCase();
  const recordedAt = Date.now();
  const existing = await env.DB.prepare(`
    SELECT id, payload_digest, slot_id, from_status, to_status, occurred_at, recorded_at
    FROM delivery_route_slot_transitions WHERE idempotency_key = ?
  `).bind(idempotencyKey).first();
  if (!/^[a-z0-9][a-z0-9._:-]{2,79}$/.test(reasonCode)) throw httpError(400, "route_slot_reason_invalid", "Enter a stable route reason code between 3 and 80 characters.");
  if (evidenceRef.length < 8 || evidenceRef.length > 200) throw httpError(400, "route_slot_evidence_required", "Attach the closure or cancellation evidence reference.");
  if (!/^[a-z0-9][a-z0-9._:-]{11,99}$/.test(idempotencyKey)) throw httpError(400, "route_slot_idempotency_required", "Use a stable 12–100 character idempotency key.");
  const occurredAt = input?.occurredAt == null ? Number(existing?.occurred_at || recordedAt) : parseTimestamp(input.occurredAt);
  if (!existing && (occurredAt < recordedAt - 30 * 24 * 60 * 60 * 1000 || occurredAt > recordedAt + 5 * 60 * 1000)) {
    throw httpError(400, "route_slot_occurrence_invalid", "The route event must be within the last 30 days and not in the future.");
  }
  let fromStatus;
  if (existing) {
    fromStatus = existing.from_status;
    if (existing.slot_id !== slotId || existing.to_status !== requestedToStatus) {
      throw httpError(409, "route_slot_idempotency_conflict", "That idempotency key already records a different route event.");
    }
  } else {
    const slot = await env.DB.prepare("SELECT status FROM delivery_route_slots WHERE id = ?").bind(slotId).first();
    if (!slot) throw httpError(404, "route_slot_not_found", "That route slot no longer exists.");
    fromStatus = slot.status;
    if ((action === "close" && fromStatus !== "open") || (action === "cancel" && !["open", "closed"].includes(fromStatus))) {
      throw httpError(409, "route_slot_transition_unavailable", "That route is no longer in a state where this action is allowed.");
    }
  }
  const canonical = JSON.stringify({ slotId, fromStatus, toStatus: requestedToStatus, reasonCode, evidenceRef, occurredAt });
  const payloadDigest = await sha256(canonical);
  if (existing) {
    if (existing.payload_digest !== payloadDigest) throw httpError(409, "route_slot_idempotency_conflict", "That idempotency key already records a different route event.");
    return jsonResponse({ recorded: false, duplicate: true, transitionId: existing.id, slotId, status: existing.to_status, recordedAt: existing.recorded_at });
  }
  const transitionId = crypto.randomUUID();
  try {
    await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO delivery_route_slot_transitions (
          id, idempotency_key, payload_digest, slot_id, from_status, to_status,
          reason_code, evidence_ref, actor_ref, occurred_at, recorded_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'operator:route-desk', ?, ?)
      `).bind(transitionId, idempotencyKey, payloadDigest, slotId, fromStatus, requestedToStatus, reasonCode, evidenceRef, occurredAt, recordedAt),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'operator:route-desk', ?, 'delivery_route_slot', ?, ?, ?)
      `).bind(crypto.randomUUID(), `route.slot_${requestedToStatus}`, slotId, JSON.stringify({ transitionId, fromStatus, toStatus: requestedToStatus, reasonCode, evidenceRef }), recordedAt)
    ]);
  } catch (error) {
    if (/delivery_route_slot_transitions\.idempotency_key|uq_route_slot_transition_idempotency/i.test(String(error?.message || error))) {
      const raced = await env.DB.prepare(`
        SELECT id, payload_digest, slot_id, to_status, recorded_at
        FROM delivery_route_slot_transitions WHERE idempotency_key = ?
      `).bind(idempotencyKey).first();
      if (raced?.payload_digest === payloadDigest && raced.slot_id === slotId && raced.to_status === requestedToStatus) {
        return jsonResponse({ recorded: false, duplicate: true, transitionId: raced.id, slotId, status: raced.to_status, recordedAt: raced.recorded_at });
      }
      throw httpError(409, "route_slot_idempotency_conflict", "That idempotency key already records a different route event.");
    }
    if (/route_slot_(transition_unavailable|has_active_bookings)/i.test(String(error?.message || error))) {
      throw httpError(409, "route_slot_transition_unavailable", "That route changed or still has active bookings. Refresh the desk before changing it.");
    }
    throw error;
  }
  return jsonResponse({ recorded: true, duplicate: false, transitionId, slotId, status: requestedToStatus, recordedAt }, 201);
}

export async function recordInventoryDisposition(request, env, orderId) {
  await requireOperator(request, env);
  validateId(orderId, "order");
  const input = await readJson(request);
  const lotId = String(input?.lotId || "").trim();
  const fromBucket = String(input?.fromBucket || "").trim().toLowerCase();
  const toBucket = String(input?.toBucket || "").trim().toLowerCase();
  const quantity = Number(input?.quantity);
  const reasonCode = String(input?.reasonCode || "").trim().toLowerCase();
  const evidenceRef = String(input?.evidenceRef || "").trim();
  const idempotencyKey = String(input?.idempotencyKey || "").trim().toLowerCase();
  const recordedAt = Date.now();
  const existing = await env.DB.prepare(`
    SELECT id, payload_digest, occurred_at, recorded_at FROM inventory_custody_movements WHERE idempotency_key = ?
  `).bind(idempotencyKey).first();
  const occurredAt = input?.occurredAt == null ? Number(existing?.occurred_at || recordedAt) : parseTimestamp(input.occurredAt);
  const transitions = new Set([
    "allocated:quarantine", "allocated:damaged", "allocated:destroyed", "allocated:returned_supplier", "allocated:not_recovered",
    "customer:quarantine",
    "quarantine:available", "quarantine:damaged", "quarantine:destroyed", "quarantine:returned_supplier",
    "damaged:destroyed"
  ]);
  if (!/^[A-Za-z0-9._:-]{2,100}$/.test(lotId)) throw httpError(400, "invalid_lot_id", "Choose a valid lot from this order.");
  if (!transitions.has(`${fromBucket}:${toBucket}`)) throw httpError(400, "inventory_transition_invalid", "Choose a permitted custody transition; returned product must enter quarantine before restock.");
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 100) throw httpError(400, "inventory_quantity_invalid", "Enter a whole-unit disposition quantity between 1 and 100.");
  if (!/^[a-z0-9][a-z0-9._:-]{2,79}$/.test(reasonCode)) throw httpError(400, "inventory_reason_invalid", "Enter a stable reason code between 3 and 80 characters.");
  if (evidenceRef.length < 8 || evidenceRef.length > 200) throw httpError(400, "inventory_evidence_required", "Attach the inspection, refund, or destruction evidence reference.");
  if (!/^[a-z0-9][a-z0-9._:-]{11,99}$/.test(idempotencyKey)) throw httpError(400, "inventory_idempotency_required", "Use a stable 12–100 character idempotency key.");
  if (!existing && (occurredAt < recordedAt - 30 * 24 * 60 * 60 * 1000 || occurredAt > recordedAt + 5 * 60 * 1000)) {
    throw httpError(400, "inventory_occurrence_invalid", "The custody event must be within the last 30 days and not in the future.");
  }
  const canonical = JSON.stringify({ orderId, lotId, fromBucket, toBucket, quantity, reasonCode, evidenceRef, occurredAt });
  const payloadDigest = await sha256(canonical);
  if (existing) {
    if (existing.payload_digest !== payloadDigest) throw httpError(409, "inventory_idempotency_conflict", "That idempotency key already records a different custody event.");
    return jsonResponse({ recorded: false, duplicate: true, movementId: existing.id, recordedAt: existing.recorded_at });
  }
  const movementId = crypto.randomUUID();
  try {
    await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO inventory_custody_movements (
          id, idempotency_key, payload_digest, order_id, lot_id, from_bucket, to_bucket,
          quantity, reason_code, evidence_ref, actor_ref, occurred_at, recorded_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'operator:route-desk', ?, ?)
      `).bind(movementId, idempotencyKey, payloadDigest, orderId, lotId, fromBucket, toBucket, quantity, reasonCode, evidenceRef, occurredAt, recordedAt),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'operator:route-desk', 'inventory.custody_recorded', 'order', ?, ?, ?)
      `).bind(crypto.randomUUID(), orderId, JSON.stringify({ movementId, lotId, fromBucket, toBucket, quantity, reasonCode, evidenceRef }), recordedAt)
    ]);
  } catch (error) {
    if (/inventory_custody_movements\.idempotency_key|uq_inventory_custody_idempotency/i.test(String(error?.message || error))) {
      const raced = await env.DB.prepare("SELECT id, payload_digest, recorded_at FROM inventory_custody_movements WHERE idempotency_key = ?")
        .bind(idempotencyKey).first();
      if (raced?.payload_digest === payloadDigest) {
        return jsonResponse({ recorded: false, duplicate: true, movementId: raced.id, recordedAt: raced.recorded_at });
      }
      throw httpError(409, "inventory_idempotency_conflict", "That idempotency key already records a different custody event.");
    }
    if (/inventory_custody_unavailable/i.test(String(error?.message || error))) {
      throw httpError(409, "inventory_custody_unavailable", "That quantity is not available in the selected custody bucket. Refresh the order and reconcile the earlier movement first.");
    }
    throw error;
  }
  return jsonResponse({ recorded: true, duplicate: false, movementId, recordedAt }, 201);
}

export async function listInventoryLots(request, env, url) {
  await requireOperator(request, env);
  const includeEmpty = url.searchParams.get("include_empty") === "true";
  const now = Date.now();
  const [rows, skus, unresolvedAllocations, staleQuarantine] = await Promise.all([env.DB.prepare(`
    SELECT lot.id, lot.sku, sku.display_name, lot.lot_code, lot.supplier_invoice_ref,
      lot.quantity_received, lot.quantity_available, lot.received_at, lot.expires_at, lot.updated_at,
      receipt.id AS receipt_id, receipt.evidence_ref AS receipt_evidence_ref,
      (SELECT COUNT(*) FROM inventory_reservations reservation
        WHERE reservation.lot_id = lot.id AND reservation.status = 'reserved') AS active_reservations,
      (SELECT COUNT(*) FROM inventory_lot_adjustments adjustment WHERE adjustment.lot_id = lot.id) AS adjustment_count
    FROM inventory_lots lot JOIN catalog_skus sku ON sku.sku = lot.sku
    LEFT JOIN inventory_lot_receipts receipt ON receipt.lot_id = lot.id
    WHERE (? = 1 OR lot.quantity_available > 0)
    ORDER BY CASE WHEN lot.expires_at IS NULL THEN 1 ELSE 0 END, lot.expires_at, sku.display_name, lot.lot_code
    LIMIT 250
  `).bind(includeEmpty ? 1 : 0).all(), env.DB.prepare(`
    SELECT sku.sku, sku.display_name, sku.distributor_sku
    FROM catalog_skus sku
    JOIN current_catalog_authority authority ON authority.sku = sku.sku AND authority.review_id = sku.authority_review_id
    WHERE sku.active = 1 AND sku.authority_review_expires_at > ? AND length(trim(sku.marketing_authority_ref)) >= 8
    ORDER BY sku.display_name, sku.sku
  `).bind(now).all(), env.DB.prepare(`
    SELECT orders.id AS order_id, orders.status AS order_status, delivery.status AS delivery_status,
      item.lot_id, MIN(orders.created_at) AS opened_at,
      SUM(item.quantity) AS allocated_quantity,
      COALESCE((SELECT SUM(movement.quantity) FROM inventory_custody_movements movement
        WHERE movement.order_id = orders.id AND movement.lot_id = item.lot_id
          AND movement.from_bucket = 'allocated'), 0) AS resolved_quantity
    FROM orders
    JOIN deliveries delivery ON delivery.order_id = orders.id
    JOIN order_items item ON item.order_id = orders.id
    WHERE orders.status IN ('paid_exception', 'cancelled', 'refunded', 'disputed')
      AND delivery.status != 'delivered'
    GROUP BY orders.id, orders.status, delivery.status, item.lot_id
    HAVING resolved_quantity < allocated_quantity
    ORDER BY opened_at, orders.id, item.lot_id
    LIMIT 100
  `).all(), env.DB.prepare(`
    SELECT unmatched.order_id, orders.status AS order_status, delivery.status AS delivery_status,
      unmatched.lot_id, unmatched.opened_at, unmatched.quantity
    FROM (
      SELECT incoming.order_id, incoming.lot_id, MIN(incoming.recorded_at) AS opened_at,
        (SELECT COALESCE(SUM(movement.quantity), 0) FROM inventory_custody_movements movement
          WHERE movement.order_id = incoming.order_id AND movement.lot_id = incoming.lot_id
            AND movement.to_bucket = 'quarantine') -
        (SELECT COALESCE(SUM(movement.quantity), 0) FROM inventory_custody_movements movement
          WHERE movement.order_id = incoming.order_id AND movement.lot_id = incoming.lot_id
            AND movement.from_bucket = 'quarantine') AS quantity
      FROM inventory_custody_movements incoming
      WHERE incoming.to_bucket = 'quarantine'
        AND (SELECT COALESCE(SUM(prior.quantity), 0) FROM inventory_custody_movements prior
          WHERE prior.order_id = incoming.order_id AND prior.lot_id = incoming.lot_id
            AND prior.to_bucket = 'quarantine'
            AND (prior.recorded_at < incoming.recorded_at OR
              (prior.recorded_at = incoming.recorded_at AND prior.id <= incoming.id))) >
          (SELECT COALESCE(SUM(outgoing.quantity), 0) FROM inventory_custody_movements outgoing
            WHERE outgoing.order_id = incoming.order_id AND outgoing.lot_id = incoming.lot_id
              AND outgoing.from_bucket = 'quarantine')
      GROUP BY incoming.order_id, incoming.lot_id
    ) unmatched
    JOIN orders ON orders.id = unmatched.order_id
    JOIN deliveries delivery ON delivery.order_id = unmatched.order_id
    WHERE unmatched.opened_at <= ? AND unmatched.quantity > 0
    ORDER BY unmatched.opened_at, unmatched.order_id, unmatched.lot_id
    LIMIT 100
  `).bind(now - 24 * 60 * 60 * 1000).all()]);
  return jsonResponse({
    generatedAt: now,
    skus: (skus.results || []).map((row) => ({ sku: row.sku, displayName: row.display_name, distributorSku: row.distributor_sku })),
    lots: (rows.results || []).map((row) => ({
      id: row.id,
      sku: row.sku,
      displayName: row.display_name,
      lotCode: row.lot_code,
      supplierInvoiceRef: row.supplier_invoice_ref,
      quantityReceived: Number(row.quantity_received),
      quantityAvailable: Number(row.quantity_available),
      receivedAt: row.received_at,
      expiresAt: row.expires_at,
      receiptVerified: Boolean(row.receipt_id),
      receiptEvidenceRef: row.receipt_evidence_ref,
      activeReservations: Number(row.active_reservations),
      adjustmentCount: Number(row.adjustment_count),
      updatedAt: row.updated_at
    })),
    custodyBlockers: [
      ...(unresolvedAllocations.results || []).map((row) => ({
        kind: "terminal_allocation_unresolved",
        orderId: row.order_id,
        orderReference: publicOrderReference(row.order_id),
        orderStatus: row.order_status,
        deliveryStatus: row.delivery_status,
        lotId: row.lot_id,
        quantity: Math.max(0, Number(row.allocated_quantity) - Number(row.resolved_quantity)),
        openedAt: Number(row.opened_at),
        ageMs: Math.max(0, now - Number(row.opened_at))
      })),
      ...(staleQuarantine.results || []).map((row) => ({
        kind: "stale_quarantine",
        orderId: row.order_id,
        orderReference: publicOrderReference(row.order_id),
        orderStatus: row.order_status,
        deliveryStatus: row.delivery_status,
        lotId: row.lot_id,
        quantity: Number(row.quantity),
        openedAt: Number(row.opened_at),
        ageMs: Math.max(0, now - Number(row.opened_at))
      }))
    ]
  });
}

export async function receiveInventoryLot(request, env) {
  await requireOperator(request, env);
  const input = await readJson(request);
  const sku = String(input?.sku || "").trim();
  const lotCode = String(input?.lotCode || "").trim();
  const supplierInvoiceRef = String(input?.supplierInvoiceRef || "").trim();
  const evidenceRef = String(input?.evidenceRef || "").trim();
  const quantityInvoiced = Number(input?.quantityInvoiced);
  const quantityCounted = Number(input?.quantityCounted);
  const quantityAccepted = Number(input?.quantityAccepted);
  const quantityRejected = Number(input?.quantityRejected);
  const varianceReason = input?.varianceReason == null || String(input.varianceReason).trim() === "" ? null : String(input.varianceReason).trim();
  const idempotencyKey = String(input?.idempotencyKey || "").trim().toLowerCase();
  const recordedAt = Date.now();
  const existing = await env.DB.prepare(`
    SELECT receipt.id, receipt.payload_digest, receipt.lot_id, receipt.occurred_at, receipt.recorded_at
    FROM inventory_lot_receipts receipt WHERE receipt.idempotency_key = ?
  `).bind(idempotencyKey).first();
  const receivedAt = input?.receivedAt == null ? Number(existing?.occurred_at || recordedAt) : parseTimestamp(input.receivedAt);
  const expiresAt = parseTimestamp(input?.expiresAt);
  if (!/^[A-Za-z0-9._:-]{2,100}$/.test(sku)) throw httpError(400, "inventory_sku_invalid", "Choose an approved catalog SKU.");
  if (!/^[A-Za-z0-9][A-Za-z0-9._:/-]{1,99}$/.test(lotCode)) throw httpError(400, "inventory_lot_code_invalid", "Enter the exact 2–100 character manufacturer lot code.");
  if (supplierInvoiceRef.length < 8 || supplierInvoiceRef.length > 200) throw httpError(400, "inventory_invoice_required", "Attach the supplier invoice reference.");
  if (evidenceRef.length < 8 || evidenceRef.length > 200) throw httpError(400, "inventory_evidence_required", "Attach the receiving record or invoice evidence reference.");
  if (
    !Number.isInteger(quantityInvoiced) || quantityInvoiced < 1 || quantityInvoiced > 10000 ||
    !Number.isInteger(quantityCounted) || quantityCounted < 0 || quantityCounted > 10000 ||
    !Number.isInteger(quantityAccepted) || quantityAccepted < 1 || quantityAccepted > 10000 ||
    !Number.isInteger(quantityRejected) || quantityRejected < 0 || quantityRejected > 10000 ||
    quantityCounted !== quantityAccepted + quantityRejected
  ) throw httpError(400, "inventory_quantity_invalid", "Counted units must equal accepted plus rejected units, with at least one accepted unit.");
  if ((quantityInvoiced !== quantityCounted || quantityRejected > 0) && (!varianceReason || varianceReason.length < 3 || varianceReason.length > 200)) {
    throw httpError(400, "inventory_variance_required", "Explain every invoice, count, or rejected-unit variance.");
  }
  if (quantityInvoiced === quantityCounted && quantityRejected === 0 && varianceReason) {
    throw httpError(400, "inventory_variance_unnecessary", "Remove the variance reason when the invoice and accepted count match exactly.");
  }
  if (!/^[a-z0-9][a-z0-9._:-]{11,99}$/.test(idempotencyKey)) throw httpError(400, "inventory_idempotency_required", "Use a stable 12–100 character idempotency key.");
  if (!existing && (receivedAt < recordedAt - 365 * 24 * 60 * 60 * 1000 || receivedAt > recordedAt + 5 * 60 * 1000)) {
    throw httpError(400, "inventory_received_at_invalid", "The receiving date must be within the last year and not in the future.");
  }
  if (expiresAt <= receivedAt + 24 * 60 * 60 * 1000 || expiresAt > receivedAt + 5 * 365 * 24 * 60 * 60 * 1000) {
    throw httpError(400, "inventory_expiry_invalid", "Enter the exact package expiry between one day and five years after receipt.");
  }
  const canonical = JSON.stringify({ sku, lotCode, supplierInvoiceRef, evidenceRef, quantityInvoiced, quantityCounted, quantityAccepted, quantityRejected, varianceReason, receivedAt, expiresAt });
  const payloadDigest = await sha256(canonical);
  if (existing) {
    if (existing.payload_digest !== payloadDigest) throw httpError(409, "inventory_idempotency_conflict", "That idempotency key already records a different inventory receipt.");
    return jsonResponse({ recorded: false, duplicate: true, receiptId: existing.id, lotId: existing.lot_id, recordedAt: existing.recorded_at });
  }
  const catalog = await env.DB.prepare(`
    SELECT sku.sku FROM catalog_skus sku
    JOIN current_catalog_authority authority ON authority.sku = sku.sku AND authority.review_id = sku.authority_review_id
    WHERE sku.sku = ? AND sku.active = 1 AND sku.authority_review_expires_at > ?
      AND length(trim(sku.marketing_authority_ref)) >= 8 AND length(trim(sku.distributor_sku)) > 0
  `).bind(sku, recordedAt).first();
  if (!catalog) throw httpError(409, "inventory_catalog_unavailable", "That SKU is not an active, currently reviewed catalog item.");
  const lotId = crypto.randomUUID();
  const receiptId = crypto.randomUUID();
  try {
    await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO inventory_lots (
          id, sku, lot_code, supplier_invoice_ref, quantity_received, quantity_available,
          received_at, expires_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(lotId, sku, lotCode, supplierInvoiceRef, quantityAccepted, quantityAccepted, receivedAt, expiresAt, recordedAt, recordedAt),
      env.DB.prepare(`
        INSERT INTO inventory_lot_receipts (
          id, idempotency_key, payload_digest, lot_id, supplier_invoice_ref, evidence_ref,
          quantity_invoiced, quantity_counted, quantity_accepted, quantity_rejected, variance_reason,
          actor_ref, occurred_at, recorded_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'operator:route-desk', ?, ?)
      `).bind(receiptId, idempotencyKey, payloadDigest, lotId, supplierInvoiceRef, evidenceRef, quantityInvoiced, quantityCounted, quantityAccepted, quantityRejected, varianceReason, receivedAt, recordedAt),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'operator:route-desk', 'inventory.lot_received', 'inventory_lot', ?, ?, ?)
      `).bind(crypto.randomUUID(), lotId, JSON.stringify({ receiptId, sku, lotCode, supplierInvoiceRef, evidenceRef, quantityInvoiced, quantityCounted, quantityAccepted, quantityRejected, varianceReason, receivedAt, expiresAt }), recordedAt)
    ]);
  } catch (error) {
    if (/inventory_lot_receipts\.idempotency_key|uq_inventory_lot_receipt_idempotency/i.test(String(error?.message || error))) {
      const raced = await env.DB.prepare("SELECT id, payload_digest, lot_id, recorded_at FROM inventory_lot_receipts WHERE idempotency_key = ?")
        .bind(idempotencyKey).first();
      if (raced?.payload_digest === payloadDigest) {
        return jsonResponse({ recorded: false, duplicate: true, receiptId: raced.id, lotId: raced.lot_id, recordedAt: raced.recorded_at });
      }
      throw httpError(409, "inventory_idempotency_conflict", "That idempotency key already records a different inventory receipt.");
    }
    if (/UNIQUE constraint failed: inventory_lots\.sku, inventory_lots\.lot_code, inventory_lots\.supplier_invoice_ref/i.test(String(error?.message || error))) {
      throw httpError(409, "inventory_lot_exists", "That exact invoice line, SKU, and manufacturer lot code already exists. Refresh before recording another receipt.");
    }
    if (/inventory_receipt_invalid/i.test(String(error?.message || error))) {
      throw httpError(409, "inventory_receipt_invalid", "The receipt no longer matches the catalog lot. Refresh and reconcile before retrying.");
    }
    throw error;
  }
  return jsonResponse({ recorded: true, duplicate: false, receiptId, lotId, recordedAt }, 201);
}

export async function recordInventoryLotAdjustment(request, env, lotId) {
  await requireOperator(request, env);
  const input = await readJson(request);
  const kind = String(input?.kind || "").trim().toLowerCase();
  const quantity = Number(input?.quantity);
  const reasonCode = String(input?.reasonCode || "").trim().toLowerCase();
  const evidenceRef = String(input?.evidenceRef || "").trim();
  const idempotencyKey = String(input?.idempotencyKey || "").trim().toLowerCase();
  const recordedAt = Date.now();
  const existing = await env.DB.prepare("SELECT id, payload_digest, occurred_at, recorded_at FROM inventory_lot_adjustments WHERE idempotency_key = ?")
    .bind(idempotencyKey).first();
  const occurredAt = input?.occurredAt == null ? Number(existing?.occurred_at || recordedAt) : parseTimestamp(input.occurredAt);
  if (!/^[A-Za-z0-9._:-]{2,100}$/.test(lotId)) throw httpError(400, "invalid_lot_id", "Choose a valid inventory lot.");
  if (!new Set(["damage", "destroy", "expire", "count_decrease", "count_increase"]).has(kind)) throw httpError(400, "inventory_adjustment_kind_invalid", "Choose damage, destroy, expire, or a witnessed count correction.");
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 1000) throw httpError(400, "inventory_quantity_invalid", "Enter a whole-unit adjustment quantity between 1 and 1,000.");
  if (!/^[a-z0-9][a-z0-9._:-]{2,79}$/.test(reasonCode)) throw httpError(400, "inventory_reason_invalid", "Enter a stable reason code between 3 and 80 characters.");
  if (evidenceRef.length < 8 || evidenceRef.length > 200) throw httpError(400, "inventory_evidence_required", "Attach the count sheet, damage, destruction, or expiry evidence reference.");
  if (!/^[a-z0-9][a-z0-9._:-]{11,99}$/.test(idempotencyKey)) throw httpError(400, "inventory_idempotency_required", "Use a stable 12–100 character idempotency key.");
  if (!existing && (occurredAt < recordedAt - 30 * 24 * 60 * 60 * 1000 || occurredAt > recordedAt + 5 * 60 * 1000)) {
    throw httpError(400, "inventory_occurrence_invalid", "The inventory event must be within the last 30 days and not in the future.");
  }
  const canonical = JSON.stringify({ lotId, kind, quantity, reasonCode, evidenceRef, occurredAt });
  const payloadDigest = await sha256(canonical);
  if (existing) {
    if (existing.payload_digest !== payloadDigest) throw httpError(409, "inventory_idempotency_conflict", "That idempotency key already records a different lot adjustment.");
    return jsonResponse({ recorded: false, duplicate: true, adjustmentId: existing.id, recordedAt: existing.recorded_at });
  }
  const adjustmentId = crypto.randomUUID();
  try {
    await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO inventory_lot_adjustments (
          id, idempotency_key, payload_digest, lot_id, kind, quantity, reason_code,
          evidence_ref, actor_ref, occurred_at, recorded_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'operator:route-desk', ?, ?)
      `).bind(adjustmentId, idempotencyKey, payloadDigest, lotId, kind, quantity, reasonCode, evidenceRef, occurredAt, recordedAt),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'operator:route-desk', 'inventory.lot_adjusted', 'inventory_lot', ?, ?, ?)
      `).bind(crypto.randomUUID(), lotId, JSON.stringify({ adjustmentId, kind, quantity, reasonCode, evidenceRef }), recordedAt)
    ]);
  } catch (error) {
    if (/inventory_lot_adjustments\.idempotency_key|uq_inventory_lot_adjustment_idempotency/i.test(String(error?.message || error))) {
      const raced = await env.DB.prepare("SELECT id, payload_digest, recorded_at FROM inventory_lot_adjustments WHERE idempotency_key = ?")
        .bind(idempotencyKey).first();
      if (raced?.payload_digest === payloadDigest) {
        return jsonResponse({ recorded: false, duplicate: true, adjustmentId: raced.id, recordedAt: raced.recorded_at });
      }
      throw httpError(409, "inventory_idempotency_conflict", "That idempotency key already records a different lot adjustment.");
    }
    if (/inventory_adjustment_unavailable/i.test(String(error?.message || error))) {
      throw httpError(409, "inventory_adjustment_unavailable", "That adjustment is not valid for the lot's current available balance or expiry evidence.");
    }
    throw error;
  }
  return jsonResponse({ recorded: true, duplicate: false, adjustmentId, recordedAt }, 201);
}

export async function listOperationsOrders(request, env, url) {
  await requireOperator(request, env);
  const requested = url.searchParams.getAll("status").filter((status) => ALL_ORDER_STATUSES.has(status));
  const statuses = requested.length ? [...new Set(requested)] : ACTIVE_ORDER_STATUSES;
  const includePartialRefunds = url.searchParams.get("refunded") === "partial";
  const limit = clampInteger(url.searchParams.get("limit"), 1, 100, 50);
  const before = clampInteger(url.searchParams.get("before"), 1, Number.MAX_SAFE_INTEGER, Date.now() + 1);
  const beforeId = /^[0-9a-f-]{36}$/i.test(String(url.searchParams.get("before_id") || ""))
    ? String(url.searchParams.get("before_id")).toLowerCase()
    : "~";
  const placeholders = statuses.map(() => "?").join(",");
  const rows = await env.DB.prepare(`
    SELECT orders.id AS order_id, orders.status AS order_status, orders.created_at, orders.total_amount, orders.refunded_amount, orders.currency,
      orders.service_zip, orders.checkout_id, orders.subscription_id, delivery.id AS delivery_id, delivery.invoice_number, delivery.status AS delivery_status,
      delivery.scheduled_at, zone.delivery_day, location.display_name AS retail_location,
      COALESCE(SUM(item.quantity), 0) AS item_count
    FROM orders
    JOIN deliveries delivery ON delivery.order_id = orders.id
    LEFT JOIN checkout_attempts checkout ON checkout.id = orders.checkout_id
    LEFT JOIN subscriptions subscription ON subscription.id = orders.subscription_id
    JOIN delivery_zones zone ON zone.id = COALESCE(checkout.delivery_zone_id, subscription.delivery_zone_id)
    JOIN retail_locations location ON location.id = orders.source_retail_location_id
    LEFT JOIN order_items item ON item.order_id = orders.id
    WHERE (orders.status IN (${placeholders}) OR (? = 1 AND orders.refunded_amount > 0 AND orders.refunded_amount < orders.total_amount))
      AND (orders.created_at < ? OR (orders.created_at = ? AND orders.id < ?))
    GROUP BY orders.id, delivery.id
    ORDER BY orders.created_at DESC
    LIMIT ?
  `).bind(...statuses, includePartialRefunds ? 1 : 0, before, before, beforeId, limit).all();
  const orders = (rows.results || []).map((row) => ({
    id: row.order_id,
    reference: publicOrderReference(row.order_id),
    orderStatus: row.order_status,
    createdAt: row.created_at,
    totalAmount: row.total_amount,
    refundedAmount: row.refunded_amount,
    currency: row.currency,
    serviceZip: row.service_zip,
    deliveryId: row.delivery_id,
    invoiceNumber: row.invoice_number,
    deliveryStatus: row.delivery_status,
    scheduledAt: row.scheduled_at,
    deliveryDay: row.delivery_day,
    retailLocation: row.retail_location,
    itemCount: row.item_count,
    orderSource: row.subscription_id ? (row.checkout_id ? "subscription_initial" : "subscription_renewal") : "one_time"
  }));
  return jsonResponse({
    orders,
    nextCursor: orders.length === limit ? { before: orders.at(-1).createdAt, beforeId: orders.at(-1).id } : null
  });
}

export async function getOperationsOrder(request, env, orderId) {
  await requireOperator(request, env);
  validateId(orderId, "order");
  const row = await env.DB.prepare(`
    SELECT orders.*, delivery.id AS delivery_id, delivery.invoice_number, delivery.status AS delivery_status,
      delivery.assigned_employee_ref, delivery.scheduled_at, delivery.delivered_at, delivery.id_type_checked,
      delivery.recipient_age_checked_at, delivery.address_verified_at, delivery.failed_reason,
      delivery.route_slot_id, slot.starts_at AS route_starts_at, slot.ends_at AS route_ends_at, slot.cutoff_at AS route_cutoff_at,
      subscription.status AS subscription_status,
      subscription.manage_token_issued_at, subscription.manage_token_expires_at,
      subscription.manage_token_revoked_at, subscription.manage_token_last_used_at,
      (SELECT reissue.id FROM subscription_manage_token_reissues reissue
        WHERE reissue.subscription_id = subscription.id AND reissue.status = 'pending' LIMIT 1) AS subscription_reissue_id,
      (SELECT outbox.status FROM subscription_manage_token_reissues reissue
        JOIN commerce_outbox outbox ON outbox.capability_token_id = reissue.id
          AND outbox.capability_kind = 'subscription_manage'
        WHERE reissue.subscription_id = subscription.id AND reissue.status = 'pending' LIMIT 1) AS subscription_reissue_outbox_status,
      zone.id AS zone_id, zone.locality, zone.delivery_day, zone.order_cutoff, location.display_name AS retail_location
    FROM orders
    JOIN deliveries delivery ON delivery.order_id = orders.id
    LEFT JOIN checkout_attempts checkout ON checkout.id = orders.checkout_id
    LEFT JOIN subscriptions subscription ON subscription.id = orders.subscription_id
    JOIN delivery_zones zone ON zone.id = COALESCE(checkout.delivery_zone_id, subscription.delivery_zone_id)
    LEFT JOIN delivery_route_slots slot ON slot.id = delivery.route_slot_id
    JOIN retail_locations location ON location.id = orders.source_retail_location_id
    WHERE orders.id = ?
  `).bind(orderId).first();
  if (!row) throw httpError(404, "order_not_found", "Order not found.");

  const [recipientName, email, phone, addressText] = await Promise.all([
    decryptOptional(row.recipient_name_cipher, row.recipient_name_iv, piiKeyForVersion(env, row.pii_key_version), `order:${orderId}:recipient-name`),
    decryptOptional(row.customer_email_cipher, row.customer_email_iv, piiKeyForVersion(env, row.pii_key_version), `order:${orderId}:email`),
    decryptOptional(row.customer_phone_cipher, row.customer_phone_iv, piiKeyForVersion(env, row.pii_key_version), `order:${orderId}:phone`),
    decryptOptional(row.delivery_address_cipher, row.delivery_address_iv, piiKeyForVersion(env, row.pii_key_version), `order:${orderId}:address`)
  ]);
  const [items, events, routeSlots, custodyMovements] = await Promise.all([
    env.DB.prepare(`
      SELECT sku, product_name, quantity, unit_amount, lot_id
      FROM order_items WHERE order_id = ? ORDER BY product_name
    `).bind(orderId).all(),
    env.DB.prepare(`
      SELECT action, actor_ref, metadata_json, occurred_at
      FROM audit_events WHERE object_ref = ? OR object_ref = ? ORDER BY occurred_at
    `).bind(orderId, row.subscription_id || "").all(),
    env.DB.prepare(`
      SELECT slot.id, slot.starts_at, slot.ends_at, slot.cutoff_at, slot.stop_capacity,
        slot.assigned_employee_ref,
        (SELECT COUNT(*) FROM delivery_route_reservations reservation
          WHERE reservation.slot_id = slot.id AND reservation.status IN ('held', 'confirmed')) AS reserved_stops
      FROM delivery_route_slots slot
      WHERE slot.zone_id = ? AND slot.status = 'open' AND slot.cutoff_at > ?
        AND slot.starts_at >= ? AND slot.ends_at <= ?
        AND (SELECT COUNT(*) FROM delivery_route_reservations reservation
          WHERE reservation.slot_id = slot.id AND reservation.status IN ('held', 'confirmed')) < slot.stop_capacity
      ORDER BY slot.starts_at LIMIT 20
    `).bind(row.zone_id, Date.now() + 15 * 60 * 1000, Date.now() + 15 * 60 * 1000, Date.now() + OPERATING_HORIZON_MS).all(),
    env.DB.prepare(`
      SELECT id, lot_id, from_bucket, to_bucket, quantity, reason_code, evidence_ref, actor_ref, occurred_at, recorded_at
      FROM inventory_custody_movements WHERE order_id = ? ORDER BY recorded_at, id
    `).bind(orderId).all()
  ]);
  await env.DB.prepare(`
    INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
    VALUES (?, 'operator:route-desk', 'operations.order_viewed', 'order', ?, '{}', ?)
  `).bind(crypto.randomUUID(), orderId, Date.now()).run();
  return jsonResponse({
    id: row.id,
    reference: publicOrderReference(row.id),
    status: row.status,
    orderSource: row.subscription_id ? (row.checkout_id ? "subscription_initial" : "subscription_renewal") : "one_time",
    createdAt: row.created_at,
    recipient: { name: recipientName, email, phone },
    address: parseJson(addressText),
    serviceZip: row.service_zip,
    ageVerificationRef: row.age_verification_ref,
    retailLocation: row.retail_location,
    subscription: row.subscription_id ? {
      id: row.subscription_id,
      status: row.subscription_status,
      accessState: row.manage_token_revoked_at
        ? "revoked"
        : Number(row.manage_token_expires_at) <= Date.now() ? "expired" : "active",
      issuedAt: row.manage_token_issued_at,
      expiresAt: row.manage_token_expires_at,
      revokedAt: row.manage_token_revoked_at,
      lastUsedAt: row.manage_token_last_used_at,
      reissuePending: Boolean(row.subscription_reissue_id),
      reissueDeliveryStatus: row.subscription_reissue_outbox_status || null,
      reissueAllowed: ["active", "paused", "past_due"].includes(row.subscription_status)
    } : null,
    route: {
      locality: row.locality,
      deliveryDay: row.delivery_day,
      orderCutoff: row.order_cutoff,
      slotId: row.route_slot_id,
      startsAt: row.route_starts_at,
      endsAt: row.route_ends_at,
      cutoffAt: row.route_cutoff_at
    },
    availableRouteSlots: (routeSlots.results || []).filter((slot) => new Set(String(env.DELIVERY_EMPLOYEE_REFS || "").split(",").map((value) => value.trim()).filter(Boolean)).has(slot.assigned_employee_ref)).map((slot) => ({
      id: slot.id,
      startsAt: slot.starts_at,
      endsAt: slot.ends_at,
      cutoffAt: slot.cutoff_at,
      stopCapacity: Number(slot.stop_capacity),
      reservedStops: Number(slot.reserved_stops),
      remainingStops: Math.max(0, Number(slot.stop_capacity) - Number(slot.reserved_stops)),
      assignedEmployeeRef: slot.assigned_employee_ref
    })),
    totals: {
      breakdownAvailable: row.payment_breakdown_authority !== "unavailable",
      breakdownAuthority: row.payment_breakdown_authority || null,
      subtotalAmount: row.payment_breakdown_authority === "unavailable" ? null : row.subtotal_amount,
      discountAmount: row.payment_breakdown_authority === "unavailable" ? null : row.discount_amount,
      deliveryAmount: row.payment_breakdown_authority === "unavailable" ? null : row.delivery_amount,
      taxAmount: row.payment_breakdown_authority === "unavailable" ? null : row.tax_amount,
      totalAmount: row.total_amount,
      refundedAmount: row.refunded_amount,
      currency: row.currency
    },
    items: items.results || [],
    inventoryCustody: (custodyMovements.results || []).map((movement) => ({
      id: movement.id,
      lotId: movement.lot_id,
      fromBucket: movement.from_bucket,
      toBucket: movement.to_bucket,
      quantity: Number(movement.quantity),
      reasonCode: movement.reason_code,
      evidenceRef: movement.evidence_ref,
      actorRef: movement.actor_ref,
      occurredAt: movement.occurred_at,
      recordedAt: movement.recorded_at
    })),
    delivery: {
      id: row.delivery_id,
      invoiceNumber: row.invoice_number,
      status: row.delivery_status,
      assignedEmployeeRef: row.assigned_employee_ref,
      scheduledAt: row.scheduled_at,
      deliveredAt: row.delivered_at,
      idTypeChecked: row.id_type_checked,
      recipientAgeCheckedAt: row.recipient_age_checked_at,
      addressVerifiedAt: row.address_verified_at,
      failedReason: row.failed_reason
    },
    events: (events.results || []).map((event) => ({
      action: event.action,
      actorRef: event.actor_ref,
      metadata: parseJson(event.metadata_json),
      occurredAt: event.occurred_at
    }))
  });
}

export async function manageOperationsOrderStatusAccess(request, env, orderId, ctx) {
  await requireOperator(request, env);
  validateId(orderId, "order");
  const input = await readJson(request);
  const action = String(input?.action || "").trim().toLowerCase();
  const purpose = String(input?.purpose || "all").trim().toLowerCase();
  if (!new Set(["revoke", "reissue"]).has(action)) {
    throw httpError(400, "invalid_status_access_action", "Choose revoke or reissue.");
  }
  if (!new Set(["all", "email", "browser"]).has(purpose)) {
    throw httpError(400, "invalid_status_access_purpose", "Choose all, email, or browser access.");
  }
  if (action === "reissue" && purpose !== "email") {
    throw httpError(400, "invalid_status_access_reissue_purpose", "Reissue supports email access only. Revoke browser access separately when containment is required.");
  }
  const now = Date.now();
  const order = await env.DB.prepare(`
    SELECT id, customer_email_cipher, customer_email_iv, pii_key_version, retention_delete_at
    FROM orders WHERE id = ?
  `).bind(orderId).first();
  if (!order) throw httpError(404, "order_not_found", "Order not found.");

  if (action === "revoke") {
    const purposePredicate = purpose === "all" ? "" : " AND purpose = ?";
    const purposeBindings = purpose === "all" ? [] : [purpose];
    const revokeStatement = purpose === "all"
      ? env.DB.prepare(`
          UPDATE order_status_tokens SET revoked_at = ?
          WHERE order_id = ? AND revoked_at IS NULL AND delivery_pending = 0
        `).bind(now, orderId)
      : env.DB.prepare(`
          UPDATE order_status_tokens SET revoked_at = ?
          WHERE order_id = ? AND purpose = ? AND revoked_at IS NULL AND delivery_pending = 0
        `).bind(now, orderId, purpose);
    const revokeStatements = [
      env.DB.prepare(`
        DELETE FROM commerce_outbox
        WHERE capability_token_id IN (
          SELECT id FROM order_status_tokens
          WHERE order_id = ? AND delivery_pending = 1${purposePredicate}
        )
      `).bind(orderId, ...purposeBindings),
      env.DB.prepare(`
        DELETE FROM order_status_tokens
        WHERE order_id = ? AND delivery_pending = 1${purposePredicate}
      `).bind(orderId, ...purposeBindings),
      revokeStatement
    ];
    if (["all", "browser"].includes(purpose)) {
      revokeStatements.push(env.DB.prepare(`
        UPDATE orders SET browser_status_access_disabled_at = ?
        WHERE id = ? AND browser_status_access_disabled_at IS NULL
      `).bind(now, orderId));
    }
    revokeStatements.push(
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'operator:route-desk', 'order.status_access_revoked', 'order', ?, ?, ?)
      `).bind(crypto.randomUUID(), orderId, JSON.stringify({ purpose }), now)
    );
    const revoked = await env.DB.batch(revokeStatements);
    const cancelledPending = Number(revoked[1]?.meta?.changes || 0);
    const count = Number(revoked[2]?.meta?.changes || 0);
    return jsonResponse({ orderId, action, purpose, revoked: count, cancelledPending });
  }

  let pendingReissue = await env.DB.prepare(`
    SELECT token.id AS token_id, token.expires_at, outbox.id AS outbox_id, outbox.status AS outbox_status,
      outbox.kind AS outbox_kind, outbox.attempts AS outbox_attempts,
      outbox.last_error_code AS outbox_error_code, outbox.created_at AS outbox_created_at
    FROM order_status_tokens token
    LEFT JOIN commerce_outbox outbox ON outbox.capability_token_id = token.id
    WHERE token.order_id = ? AND token.purpose = 'email'
      AND token.delivery_pending = 1 AND token.revoked_at IS NULL
    ORDER BY token.issued_at DESC LIMIT 1
  `).bind(orderId).first();
  if (pendingReissue && (Number(pendingReissue.expires_at) <= now || !pendingReissue.outbox_id)) {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM commerce_outbox WHERE capability_token_id = ?").bind(pendingReissue.token_id),
      env.DB.prepare("DELETE FROM order_status_tokens WHERE id = ? AND delivery_pending = 1").bind(pendingReissue.token_id)
    ]);
    pendingReissue = null;
  }
  if (pendingReissue) {
    let requeued = false;
    if (pendingReissue.outbox_status === "failed") {
      const incidentId = notificationIncidentId("commerce", pendingReissue.outbox_id);
      const resolutionId = notificationResolutionId("commerce", pendingReissue.outbox_id);
      const retry = await env.DB.batch([
        terminalNotificationIncidentStatement(env.DB, {
          queue: "commerce",
          outboxId: pendingReissue.outbox_id,
          kind: pendingReissue.outbox_kind,
          attempts: pendingReissue.outbox_attempts,
          errorCode: pendingReissue.outbox_error_code || "legacy_terminal_failure",
          queuedAt: pendingReissue.outbox_created_at,
          terminalAt: now
        }),
        env.DB.prepare(`
          UPDATE commerce_outbox
          SET status = 'pending', attempts = 0, next_attempt_at = ?, last_error_code = NULL
          WHERE id = ? AND capability_token_id = ? AND status = 'failed'
            AND EXISTS (SELECT 1 FROM audit_events WHERE id = ? AND action = ?)
            AND NOT EXISTS (SELECT 1 FROM audit_events WHERE id = ? AND action = ?)
        `).bind(
          now, pendingReissue.outbox_id, pendingReissue.token_id,
          incidentId, NOTIFICATION_TERMINAL_ACTION, resolutionId, NOTIFICATION_RESOLVED_ACTION
        ),
        env.DB.prepare(`
          INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
          SELECT ?, 'operator:route-desk', 'order.status_access_reissue_retry_queued', 'order', ?, ?, ?
          WHERE EXISTS (SELECT 1 FROM commerce_outbox WHERE id = ? AND status = 'pending' AND next_attempt_at = ?)
          ON CONFLICT(id) DO NOTHING
        `).bind(
          `order:status-reissue-retry:${pendingReissue.outbox_id}`,
          orderId,
          JSON.stringify({ purpose: "email", outboxId: pendingReissue.outbox_id }),
          now,
          pendingReissue.outbox_id,
          now
        )
      ]);
      requeued = Number(retry[1]?.meta?.changes || 0) === 1;
      if (!requeued) {
        const resolved = await env.DB.prepare("SELECT 1 AS found FROM audit_events WHERE id = ? AND action = ?")
          .bind(resolutionId, NOTIFICATION_RESOLVED_ACTION).first();
        if (resolved) throw httpError(409, "notification_already_resolved", "That delivery incident was manually resolved. Revoke the staged link before issuing another.");
        throw httpError(409, "notification_changed", "That staged delivery changed. Refresh the desk.");
      }
    }
    if (pendingReissue.outbox_status === "pending" || requeued) {
      ctx?.waitUntil(processCommerceOutbox(env, pendingReissue.outbox_id));
    }
    return jsonResponse({
      orderId,
      action,
      purpose: "email",
      expiresAt: Number(pendingReissue.expires_at),
      customerNotificationQueued: true,
      duplicate: true
    });
  }

  const email = await decryptOptional(
    order.customer_email_cipher,
    order.customer_email_iv,
    piiKeyForVersion(env, order.pii_key_version),
    `order:${orderId}:email`
  );
  if (!email) throw httpError(409, "order_email_unavailable", "The retained customer email is unavailable; revoke access and contact the customer through an approved channel.");
  const expiresAt = Math.min(now + ORDER_STATUS_TOKEN_TTL_MS, Number(order.retention_delete_at || now));
  if (expiresAt <= now) throw httpError(410, "order_status_expired", "This order is no longer available online.");
  const token = `ost_${randomToken()}`;
  const tokenId = crypto.randomUUID();
  const outboxId = crypto.randomUUID();
  const publicOrigin = validatedPublicOrigin(env.PUBLIC_ORIGIN);
  const orderReference = publicOrderReference(orderId);
  const statusUrl = `${publicOrigin}/order-confirmation.html?ref=${encodeURIComponent(orderReference)}#token=${encodeURIComponent(token)}`;
  const payload = await encryptText(JSON.stringify({
    template: "snus-order-status-link",
    email,
    orderReference,
    statusUrl,
    message: "A new secure order-status link was issued by support. The prior email link stops working after this message is accepted for delivery."
  }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${outboxId}`);
  let results;
  try {
    results = await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO order_status_tokens (
          id, order_id, token_hash, purpose, issued_at, expires_at, delivery_pending
        ) VALUES (?, ?, ?, 'email', ?, ?, 1)
      `).bind(tokenId, orderId, await sha256(token), now, expiresAt),
      env.DB.prepare(`
        INSERT INTO commerce_outbox (
          id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version,
          status, attempts, next_attempt_at, created_at, capability_token_id, capability_kind
        ) VALUES (?, ?, 'order_confirmation', ?, ?, ?, 'pending', 0, ?, ?, ?, 'order_status')
      `).bind(
        outboxId, `${orderId}:status-reissue:${outboxId}`, payload.cipher, payload.iv,
        Number(env.PII_KEY_VERSION || 1), now, now, tokenId
      ),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'operator:route-desk', 'order.status_access_reissue_queued', 'order', ?, ?, ?)
      `).bind(crypto.randomUUID(), orderId, JSON.stringify({ purpose: "email", expiresAt, outboxId }), now)
    ]);
  } catch (error) {
    const concurrent = await env.DB.prepare(`
      SELECT token.expires_at, outbox.id AS outbox_id
      FROM order_status_tokens token JOIN commerce_outbox outbox ON outbox.capability_token_id = token.id
      WHERE token.order_id = ? AND token.purpose = 'email' AND token.delivery_pending = 1
        AND token.revoked_at IS NULL AND token.expires_at > ?
      LIMIT 1
    `).bind(orderId, now).first();
    if (!concurrent) throw error;
    return jsonResponse({
      orderId,
      action,
      purpose: "email",
      expiresAt: Number(concurrent.expires_at),
      customerNotificationQueued: true,
      duplicate: true
    });
  }
  if (Number(results[0]?.meta?.changes || 0) !== 1 || Number(results[1]?.meta?.changes || 0) !== 1) {
    throw httpError(409, "order_status_reissue_raced", "Status access changed. Refresh before trying again.");
  }
  ctx?.waitUntil(processCommerceOutbox(env, outboxId));
  return jsonResponse({ orderId, action, purpose: "email", expiresAt, customerNotificationQueued: true, duplicate: false });
}

export async function manageOperationsSubscriptionAccess(request, env, subscriptionId, ctx) {
  await requireOperator(request, env);
  validateId(subscriptionId, "subscription");
  const input = await readJson(request);
  const action = String(input?.action || "").trim().toLowerCase();
  if (!new Set(["reissue", "revoke"]).has(action)) {
    throw httpError(400, "invalid_subscription_access_action", "Choose reissue or revoke.");
  }
  const now = Date.now();
  const subscription = await env.DB.prepare(`
    SELECT id, status, manage_token_hash, manage_token_issued_at, manage_token_expires_at,
      manage_token_revoked_at, customer_email_cipher, customer_email_iv, pii_key_version
    FROM subscriptions WHERE id = ?
  `).bind(subscriptionId).first();
  if (!subscription) throw httpError(404, "subscription_not_found", "Subscription not found.");

  if (action === "revoke") {
    const results = await env.DB.batch([
      env.DB.prepare(`
        UPDATE commerce_outbox
        SET status = 'cancelled', next_attempt_at = ?, last_error_code = 'subscription_manage_reissue_revoked'
        WHERE capability_kind = 'subscription_manage'
          AND capability_token_id IN (
            SELECT id FROM subscription_manage_token_reissues
            WHERE subscription_id = ? AND status = 'pending'
          ) AND status IN ('pending', 'sending', 'failed')
      `).bind(now, subscriptionId),
      env.DB.prepare(`
        UPDATE subscription_manage_token_reissues
        SET status = 'revoked', revoked_at = ?, updated_at = ?
        WHERE subscription_id = ? AND status = 'pending'
      `).bind(now, now, subscriptionId),
      env.DB.prepare(`
        UPDATE subscriptions SET manage_token_revoked_at = ?, updated_at = ?
        WHERE id = ? AND manage_token_revoked_at IS NULL
      `).bind(now, now, subscriptionId),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'operator:route-desk', 'subscription.manage_access_revoked', 'subscription', ?, ?, ?)
      `).bind(crypto.randomUUID(), subscriptionId, JSON.stringify({
        subscriptionStatus: subscription.status,
        pendingDeliveryCancelled: true,
        secretExposed: false
      }), now)
    ]);
    return jsonResponse({
      subscriptionId,
      action,
      revoked: Number(results[2]?.meta?.changes || 0),
      cancelledPending: Number(results[1]?.meta?.changes || 0)
    });
  }

  if (!["active", "paused", "past_due"].includes(subscription.status)) {
    throw httpError(409, "subscription_manage_reissue_forbidden", "Management access cannot be reissued for a cancelled or ended subscription.");
  }
  let pending = await env.DB.prepare(`
    SELECT reissue.id, reissue.candidate_expires_at, outbox.id AS outbox_id,
      outbox.status AS outbox_status, outbox.kind AS outbox_kind,
      outbox.attempts AS outbox_attempts, outbox.last_error_code AS outbox_error_code,
      outbox.created_at AS outbox_created_at
    FROM subscription_manage_token_reissues reissue
    LEFT JOIN commerce_outbox outbox ON outbox.capability_token_id = reissue.id
      AND outbox.capability_kind = 'subscription_manage'
    WHERE reissue.subscription_id = ? AND reissue.status = 'pending'
    LIMIT 1
  `).bind(subscriptionId).first();
  if (pending && (Number(pending.candidate_expires_at) <= now || !pending.outbox_id)) {
    await env.DB.batch([
      env.DB.prepare(`
        UPDATE commerce_outbox SET status = 'cancelled', last_error_code = 'subscription_manage_reissue_expired'
        WHERE capability_kind = 'subscription_manage' AND capability_token_id = ?
          AND status IN ('pending', 'sending', 'failed')
      `).bind(pending.id),
      env.DB.prepare(`
        UPDATE subscription_manage_token_reissues
        SET status = 'expired', revoked_at = ?, updated_at = ?
        WHERE id = ? AND status = 'pending'
      `).bind(now, now, pending.id)
    ]);
    pending = null;
  }
  if (pending) {
    let requeued = false;
    if (pending.outbox_status === "failed") {
      const incidentId = notificationIncidentId("commerce", pending.outbox_id);
      const resolutionId = notificationResolutionId("commerce", pending.outbox_id);
      const retry = await env.DB.batch([
        terminalNotificationIncidentStatement(env.DB, {
          queue: "commerce",
          outboxId: pending.outbox_id,
          kind: pending.outbox_kind,
          attempts: pending.outbox_attempts,
          errorCode: pending.outbox_error_code || "legacy_terminal_failure",
          queuedAt: pending.outbox_created_at,
          terminalAt: now
        }),
        env.DB.prepare(`
          UPDATE commerce_outbox SET status = 'pending', attempts = 0, next_attempt_at = ?, last_error_code = NULL
          WHERE id = ? AND capability_token_id = ? AND capability_kind = 'subscription_manage'
            AND status = 'failed'
            AND EXISTS (SELECT 1 FROM audit_events WHERE id = ? AND action = ?)
            AND NOT EXISTS (SELECT 1 FROM audit_events WHERE id = ? AND action = ?)
        `).bind(
          now, pending.outbox_id, pending.id,
          incidentId, NOTIFICATION_TERMINAL_ACTION, resolutionId, NOTIFICATION_RESOLVED_ACTION
        ),
        env.DB.prepare(`
          INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
          SELECT ?, 'operator:route-desk', 'subscription.manage_access_reissue_retry_queued', 'subscription', ?, ?, ?
          WHERE EXISTS (SELECT 1 FROM commerce_outbox WHERE id = ? AND status = 'pending' AND next_attempt_at = ?)
          ON CONFLICT(id) DO NOTHING
        `).bind(
          `subscription:manage-reissue-retry:${pending.outbox_id}`,
          subscriptionId,
          JSON.stringify({ outboxId: pending.outbox_id, secretExposed: false }),
          now,
          pending.outbox_id,
          now
        )
      ]);
      requeued = Number(retry[1]?.meta?.changes || 0) === 1;
      if (!requeued) {
        const resolved = await env.DB.prepare("SELECT 1 AS found FROM audit_events WHERE id = ? AND action = ?")
          .bind(resolutionId, NOTIFICATION_RESOLVED_ACTION).first();
        if (resolved) throw httpError(409, "notification_already_resolved", "That delivery incident was manually resolved. Revoke the staged link before issuing another.");
        throw httpError(409, "notification_changed", "That staged delivery changed. Refresh the desk.");
      }
    }
    if (pending.outbox_status === "pending" || requeued) ctx?.waitUntil(processCommerceOutbox(env, pending.outbox_id));
    return jsonResponse({
      subscriptionId,
      action,
      expiresAt: Number(pending.candidate_expires_at),
      customerNotificationQueued: true,
      duplicate: true
    });
  }

  const email = await decryptText(
    subscription.customer_email_cipher,
    subscription.customer_email_iv,
    piiKeyForVersion(env, subscription.pii_key_version),
    `subscription:${subscriptionId}:email`
  );
  if (!email || email === "redacted@example.invalid") {
    throw httpError(409, "subscription_email_unavailable", "The retained subscription email is unavailable. Do not issue a replacement link.");
  }
  const candidateToken = `smt_${randomToken()}`;
  const candidateId = crypto.randomUUID();
  const outboxId = crypto.randomUUID();
  const candidateExpiresAt = now + SUBSCRIPTION_MANAGE_TOKEN_TTL_MS;
  const publicOrigin = validatedPublicOrigin(env.PUBLIC_ORIGIN);
  const manageUrl = `${publicOrigin}/subscription.html#token=${encodeURIComponent(candidateToken)}`;
  const payload = await encryptText(JSON.stringify({
    template: "snus-subscription-management-link",
    email,
    subscriptionReference: `MONTHLY-${subscriptionId.replace(/-/g, "").slice(0, 10).toUpperCase()}`,
    manageUrl,
    message: "A replacement subscription-management link was requested by support. Your previous link remains unchanged until this message is accepted for delivery."
  }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${outboxId}`);
  try {
    const results = await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO subscription_manage_token_reissues (
          id, subscription_id, prior_token_hash, prior_issued_at, prior_expires_at,
          prior_revoked_at, candidate_token_hash, candidate_issued_at,
          candidate_expires_at, status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
      `).bind(
        candidateId, subscriptionId, subscription.manage_token_hash,
        subscription.manage_token_issued_at, subscription.manage_token_expires_at,
        subscription.manage_token_revoked_at, await sha256(candidateToken), now,
        candidateExpiresAt, now, now
      ),
      env.DB.prepare(`
        INSERT INTO commerce_outbox (
          id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version,
          status, attempts, next_attempt_at, created_at, capability_token_id, capability_kind
        ) VALUES (?, ?, 'subscription_manage_link', ?, ?, ?, 'pending', 0, ?, ?, ?, 'subscription_manage')
      `).bind(
        outboxId, `${subscriptionId}:manage-reissue:${outboxId}`,
        payload.cipher, payload.iv, Number(env.PII_KEY_VERSION || 1), now, now, candidateId
      ),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'operator:route-desk', 'subscription.manage_access_reissue_queued', 'subscription', ?, ?, ?)
      `).bind(crypto.randomUUID(), subscriptionId, JSON.stringify({
        outboxId,
        expiresAt: candidateExpiresAt,
        priorAccessState: subscription.manage_token_revoked_at ? "revoked" : Number(subscription.manage_token_expires_at) <= now ? "expired" : "active",
        secretExposed: false
      }), now)
    ]);
    if (Number(results[0]?.meta?.changes || 0) !== 1 || Number(results[1]?.meta?.changes || 0) !== 1) {
      throw httpError(409, "subscription_manage_reissue_raced", "Management access changed. Refresh before trying again.");
    }
  } catch (error) {
    const concurrent = await env.DB.prepare(`
      SELECT reissue.candidate_expires_at, outbox.id AS outbox_id
      FROM subscription_manage_token_reissues reissue
      JOIN commerce_outbox outbox ON outbox.capability_token_id = reissue.id
        AND outbox.capability_kind = 'subscription_manage'
      WHERE reissue.subscription_id = ? AND reissue.status = 'pending'
      LIMIT 1
    `).bind(subscriptionId).first();
    if (!concurrent) throw error;
    return jsonResponse({
      subscriptionId,
      action,
      expiresAt: Number(concurrent.candidate_expires_at),
      customerNotificationQueued: true,
      duplicate: true
    });
  }
  ctx?.waitUntil(processCommerceOutbox(env, outboxId));
  return jsonResponse({
    subscriptionId,
    action,
    expiresAt: candidateExpiresAt,
    customerNotificationQueued: true,
    duplicate: false
  });
}

export async function reassignDeliveryRoute(request, env, deliveryId, ctx) {
  await requireOperator(request, env);
  validateId(deliveryId, "delivery");
  const input = await readJson(request);
  const toSlotId = String(input?.toSlotId || "").trim();
  const reasonCode = String(input?.reasonCode || "").trim().toLowerCase();
  const evidenceRef = String(input?.evidenceRef || "").trim();
  const nonEventEvidenceRef = String(input?.nonEventEvidenceRef || "").trim();
  const idempotencyKey = String(input?.idempotencyKey || "").trim().toLowerCase();
  if (input?.confirmed !== true) {
    throw httpError(400, "route_reassignment_confirmation_required", "Confirm the evidenced route move before continuing.");
  }
  if (!/^[A-Za-z0-9._:-]{2,80}$/.test(toSlotId)) {
    throw httpError(400, "route_reassignment_slot_invalid", "Choose a valid replacement route slot.");
  }
  if (!/^[a-z0-9][a-z0-9._:-]{2,79}$/.test(reasonCode)) {
    throw httpError(400, "route_reassignment_reason_invalid", "Enter a stable route-unavailability reason code between 3 and 80 characters.");
  }
  if (evidenceRef.length < 8 || evidenceRef.length > 200) {
    throw httpError(400, "route_reassignment_evidence_required", "Attach the reviewed route-unavailability evidence reference.");
  }
  if (!/^[a-z0-9][a-z0-9._:-]{11,99}$/.test(idempotencyKey)) {
    throw httpError(400, "route_reassignment_idempotency_required", "Use a stable 12–100 character route-move idempotency key.");
  }

  const recordedAt = Date.now();
  const existing = await env.DB.prepare(`
    SELECT id, payload_digest, delivery_id, from_slot_id, to_slot_id, occurred_at, recorded_at
    FROM delivery_route_reassignments WHERE idempotency_key = ?
  `).bind(idempotencyKey).first();
  const occurredAt = input?.occurredAt == null ? Number(existing?.occurred_at || recordedAt) : parseTimestamp(input.occurredAt);
  if (!existing && (occurredAt < recordedAt - 24 * 60 * 60 * 1000 || occurredAt > recordedAt + 5 * 60 * 1000)) {
    throw httpError(400, "route_reassignment_occurrence_invalid", "Record the route move within 24 hours of the operational event and not in the future.");
  }
  const canonical = JSON.stringify({
    deliveryId, toSlotId, reasonCode, evidenceRef, occurredAt,
    nonEventConfirmed: input?.nonEventConfirmed === true,
    nonEventEvidenceRef
  });
  const payloadDigest = await sha256(canonical);
  if (existing) {
    if (existing.delivery_id !== deliveryId || existing.to_slot_id !== toSlotId || existing.payload_digest !== payloadDigest) {
      throw httpError(409, "route_reassignment_idempotency_conflict", "That idempotency key already records a different route move.");
    }
    return jsonResponse({
      recorded: false,
      duplicate: true,
      reassignmentId: existing.id,
      deliveryId,
      fromSlotId: existing.from_slot_id,
      toSlotId: existing.to_slot_id,
      recordedAt: existing.recorded_at
    });
  }

  const current = await env.DB.prepare(`
    SELECT delivery.id, delivery.order_id, delivery.status AS delivery_status,
      delivery.route_slot_id, delivery.assigned_employee_ref, delivery.scheduled_at,
      delivery.delivery_address_cipher, delivery.delivery_address_iv, delivery.pii_key_version AS delivery_pii_key_version,
      orders.status AS order_status, orders.checkout_id, orders.subscription_id,
      orders.recipient_name_cipher, orders.recipient_name_iv,
      orders.customer_email_cipher, orders.customer_email_iv, orders.pii_key_version,
      checkout.delivery_zone_id AS checkout_zone_id,
      subscription.delivery_zone_id AS subscription_zone_id,
      source_slot.status AS source_slot_status, source_slot.starts_at AS source_starts_at,
      source_reservation.id AS source_reservation_id, source_reservation.checkout_id AS reservation_checkout_id,
      source_reservation.renewal_attempt_id AS reservation_renewal_attempt_id
    FROM deliveries delivery
    JOIN orders ON orders.id = delivery.order_id
    LEFT JOIN checkout_attempts checkout ON checkout.id = orders.checkout_id
    LEFT JOIN subscriptions subscription ON subscription.id = orders.subscription_id
    JOIN delivery_route_slots source_slot ON source_slot.id = delivery.route_slot_id
    JOIN delivery_route_reservations source_reservation
      ON source_reservation.delivery_id = delivery.id
      AND source_reservation.order_id = orders.id
      AND source_reservation.slot_id = source_slot.id
      AND source_reservation.status = 'confirmed'
    WHERE delivery.id = ?
  `).bind(deliveryId).first();
  if (!current) {
    throw httpError(409, "route_reassignment_unavailable", "This delivery no longer has one confirmed route reservation to move.");
  }
  const statePairAllowed =
    (current.delivery_status === "pending" && current.order_status === "paid_pending_review") ||
    (current.delivery_status === "scheduled" && current.order_status === "scheduled");
  if (!statePairAllowed || !["open", "closed", "in_progress"].includes(current.source_slot_status)) {
    throw httpError(409, "route_reassignment_unavailable", "Only a paid, pre-dispatch delivery on an open, closed, or in-progress route can be moved.");
  }
  if (current.route_slot_id === toSlotId) {
    throw httpError(409, "route_reassignment_same_slot", "Choose a different replacement route slot.");
  }
  const zoneId = current.checkout_zone_id || current.subscription_zone_id;
  if (!zoneId) throw httpError(409, "route_reassignment_zone_unavailable", "The paid delivery has no authoritative service zone.");
  const target = await env.DB.prepare(`
    SELECT slot.id, slot.zone_id, slot.starts_at, slot.ends_at, slot.cutoff_at,
      slot.assigned_employee_ref, slot.employee_eligibility_id, slot.retail_license_evidence_id,
      slot.delivery_permit_evidence_id, slot.stop_capacity, zone.delivery_day
    FROM delivery_route_slots slot
    JOIN delivery_zones zone ON zone.id = slot.zone_id
    JOIN retail_locations location ON location.id = zone.retail_location_id
    JOIN delivery_employee_eligibility_reviews employee ON employee.id = slot.employee_eligibility_id
    JOIN retail_location_authority_reviews license ON license.id = slot.retail_license_evidence_id
    JOIN retail_location_authority_reviews permit ON permit.id = slot.delivery_permit_evidence_id
    WHERE slot.id = ? AND slot.zone_id = ? AND slot.status = 'open'
      AND zone.postal_code GLOB '803[0-9][0-9]'
      AND slot.cutoff_at > ? AND slot.starts_at > ? AND slot.ends_at <= ?
      AND zone.status = 'active' AND zone.effective_at <= ?
      AND (zone.expires_at IS NULL OR zone.expires_at > slot.ends_at)
      AND location.status = 'active' AND location.license_expires_at > slot.ends_at
      AND location.delivery_permit_expires_at > slot.ends_at
      AND employee.employee_ref = slot.assigned_employee_ref
      AND employee.valid_from <= slot.starts_at AND employee.valid_through > slot.ends_at
      AND NOT EXISTS (SELECT 1 FROM delivery_employee_eligibility_revocations revoked WHERE revoked.eligibility_review_id = employee.id AND revoked.revoked_at <= slot.ends_at)
      AND license.retail_location_id = location.id AND license.authority_kind = 'retail_license'
      AND license.authority_ref = location.license_ref AND license.valid_from <= slot.starts_at AND license.valid_through > slot.ends_at
      AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked WHERE revoked.authority_review_id = license.id AND revoked.revoked_at <= slot.ends_at)
      AND permit.retail_location_id = location.id AND permit.authority_kind = 'delivery_permit'
      AND permit.authority_ref = location.delivery_permit_ref AND permit.valid_from <= slot.starts_at AND permit.valid_through > slot.ends_at
      AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked WHERE revoked.authority_review_id = permit.id AND revoked.revoked_at <= slot.ends_at)
      AND (SELECT COUNT(*) FROM compliance_controls control
        WHERE control.control IN ('state_retail_license', 'delivery_permit', 'service_zone', 'delivery_employee_eligibility', 'non_event_delivery')
          AND control.approved = 1 AND control.approved_at <= slot.starts_at
          AND (control.expires_at IS NULL OR control.expires_at > slot.ends_at)) = 5
      AND (SELECT COUNT(*) FROM delivery_route_reservations reservation
        WHERE reservation.slot_id = slot.id AND reservation.status IN ('held', 'confirmed')) < slot.stop_capacity
  `).bind(
    toSlotId, zoneId,
    recordedAt + 15 * 60 * 1000, recordedAt + 15 * 60 * 1000,
    recordedAt + OPERATING_HORIZON_MS, recordedAt
  ).first();
  if (!target) {
    throw httpError(409, "route_reassignment_target_unavailable", "Choose an open, compatible future Boulder route with available capacity.");
  }
  const targetEmployeeRef = validateEmployeeRef(target.assigned_employee_ref, env);
  if (current.delivery_status === "scheduled" && (input?.nonEventConfirmed !== true || nonEventEvidenceRef.length < 8 || nonEventEvidenceRef.length > 200)) {
    throw httpError(400, "non_event_review_required", "Confirm the replacement address is not an event and attach the reviewed evidence reference.");
  }
  const nonEventReviewId = current.delivery_status === "scheduled" ? crypto.randomUUID() : null;
  const addressEvidenceDigest = current.delivery_status === "scheduled" ? await deliveryAddressEvidenceDigest({
    id: deliveryId,
    delivery_address_cipher: current.delivery_address_cipher,
    delivery_address_iv: current.delivery_address_iv,
    pii_key_version: current.delivery_pii_key_version
  }) : null;

  let outboxId = null;
  let outboxSubjectRef = null;
  let encryptedNotification = null;
  const currentKeyVersion = Number(env.PII_KEY_VERSION);
  if (current.delivery_status === "scheduled") {
    const orderKey = piiKeyForVersion(env, current.pii_key_version);
    const [recipientName, email] = await Promise.all([
      decryptOptional(current.recipient_name_cipher, current.recipient_name_iv, orderKey, `order:${current.order_id}:recipient-name`),
      decryptOptional(current.customer_email_cipher, current.customer_email_iv, orderKey, `order:${current.order_id}:email`)
    ]);
    if (!recipientName || !email) {
      throw httpError(409, "delivery_contact_unavailable", "Customer contact details are unavailable. Reconcile this order before moving its scheduled route.");
    }
    outboxId = crypto.randomUUID();
    outboxSubjectRef = `${deliveryId}:route-reassigned:${idempotencyKey}`;
    encryptedNotification = await encryptText(JSON.stringify({
      template: "snus-delivery-update",
      email,
      recipientName,
      orderReference: publicOrderReference(current.order_id),
      deliveryStatus: "scheduled",
      scheduledAt: Number(target.starts_at),
      deliveryDay: target.delivery_day || null,
      message: `Your attended delivery was moved to ${new Intl.DateTimeFormat("en-US", { timeZone: "America/Denver", dateStyle: "full", timeStyle: "short" }).format(new Date(Number(target.starts_at)))} Mountain Time. The verified recipient must be present with government ID.`
    }), piiKeyForVersion(env, currentKeyVersion), `commerce-outbox:${outboxId}`);
  }

  const reassignmentId = crypto.randomUUID();
  const replacementReservationId = crypto.randomUUID();
  const statements = [
    env.DB.prepare(`
      UPDATE delivery_route_reservations SET status = 'cancelled', updated_at = ?
      WHERE id = ? AND delivery_id = ? AND order_id = ? AND slot_id = ? AND status = 'confirmed'
    `).bind(recordedAt, current.source_reservation_id, deliveryId, current.order_id, current.route_slot_id),
    env.DB.prepare(`
      INSERT INTO delivery_route_reservations (
        id, slot_id, checkout_id, renewal_attempt_id, order_id, delivery_id,
        status, hold_expires_at, created_at, updated_at
      )
      SELECT ?, ?, checkout_id, renewal_attempt_id, order_id, delivery_id,
        'confirmed', ?, ?, ?
      FROM delivery_route_reservations
      WHERE id = ? AND status = 'cancelled' AND order_id = ? AND delivery_id = ?
    `).bind(
      replacementReservationId, target.id, Number(target.starts_at), recordedAt, recordedAt,
      current.source_reservation_id, current.order_id, deliveryId
    ),
  ];
  if (nonEventReviewId) {
    statements.push(env.DB.prepare(`
      INSERT INTO delivery_non_event_reviews (
        id, delivery_id, route_slot_id, decision, evidence_ref, address_evidence_digest,
        reviewed_by_ref, reviewed_at, valid_through, recorded_at
      ) VALUES (?, ?, ?, 'non_event', ?, ?, 'operator:route-desk', ?, ?, ?)
    `).bind(
      nonEventReviewId, deliveryId, target.id, nonEventEvidenceRef, addressEvidenceDigest,
      recordedAt, Number(target.ends_at), recordedAt
    ));
  }
  const deliveryUpdateIndex = statements.length;
  statements.push(
    env.DB.prepare(`
      UPDATE deliveries
      SET route_slot_id = ?,
        assigned_employee_ref = CASE WHEN status = 'scheduled' THEN ? ELSE NULL END,
        scheduled_at = CASE WHEN status = 'scheduled' THEN ? ELSE NULL END,
        non_event_review_id = CASE WHEN status = 'scheduled' THEN ? ELSE NULL END,
        updated_at = ?
      WHERE id = ? AND order_id = ? AND route_slot_id = ? AND status = ?
        AND EXISTS (
          SELECT 1 FROM delivery_route_reservations reservation
          WHERE reservation.id = ? AND reservation.delivery_id = deliveries.id
            AND reservation.slot_id = ? AND reservation.status = 'confirmed'
        )
    `).bind(
      target.id, targetEmployeeRef, Number(target.starts_at), nonEventReviewId, recordedAt,
      deliveryId, current.order_id, current.route_slot_id, current.delivery_status,
      replacementReservationId, target.id
    )
  );
  const reassignmentIndex = statements.length;
  statements.push(
    env.DB.prepare(`
      INSERT INTO delivery_route_reassignments (
        id, idempotency_key, payload_digest, order_id, delivery_id,
        from_reservation_id, to_reservation_id, from_slot_id, to_slot_id,
        reason_code, evidence_ref, actor_ref, occurred_at, recorded_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'operator:route-desk', ?, ?)
    `).bind(
      reassignmentId, idempotencyKey, payloadDigest, current.order_id, deliveryId,
      current.source_reservation_id, replacementReservationId, current.route_slot_id, target.id,
      reasonCode, evidenceRef, occurredAt, recordedAt
    ),
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      VALUES (?, 'operator:route-desk', 'delivery.route_reassigned', 'order', ?, ?, ?)
    `).bind(crypto.randomUUID(), current.order_id, JSON.stringify({
      reassignmentId,
      deliveryId,
      fromSlotId: current.route_slot_id,
      toSlotId: target.id,
      fromEmployeeRef: current.assigned_employee_ref || null,
      toEmployeeRef: targetEmployeeRef,
      reasonCode,
      evidenceRef,
      nonEventReviewId,
      nonEventEvidenceRef: nonEventReviewId ? nonEventEvidenceRef : null,
      scheduledAt: current.delivery_status === "scheduled" ? Number(target.starts_at) : null
    }), recordedAt),
    env.DB.prepare(`
      UPDATE delivery_route_slots SET status = 'completed', updated_at = ?
      WHERE id = ? AND status = 'in_progress'
        AND NOT EXISTS (
          SELECT 1 FROM delivery_route_reservations reservation
          WHERE reservation.slot_id = delivery_route_slots.id
            AND reservation.status IN ('held', 'confirmed')
        )
    `).bind(recordedAt, current.route_slot_id)
  );
  if (outboxId && outboxSubjectRef && encryptedNotification) {
    statements.push(env.DB.prepare(`
      INSERT INTO commerce_outbox (
        id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version,
        status, attempts, next_attempt_at, created_at
      ) VALUES (?, ?, 'delivery_update', ?, ?, ?, 'pending', 0, ?, ?)
    `).bind(
      outboxId, outboxSubjectRef, encryptedNotification.cipher, encryptedNotification.iv,
      currentKeyVersion, recordedAt, recordedAt
    ));
  }

  try {
    const results = await env.DB.batch(statements);
    if (
      Number(results[0]?.meta?.changes || 0) !== 1 ||
      Number(results[1]?.meta?.changes || 0) !== 1 ||
      Number(results[deliveryUpdateIndex]?.meta?.changes || 0) !== 1 ||
      Number(results[reassignmentIndex]?.meta?.changes || 0) !== 1
    ) {
      throw httpError(409, "route_reassignment_changed", "The route assignment changed. Refresh the route desk before trying again.");
    }
  } catch (error) {
    if (/delivery_route_reassignments\.idempotency_key|uq_route_reassignment_idempotency/i.test(String(error?.message || error))) {
      const raced = await env.DB.prepare(`
        SELECT id, payload_digest, delivery_id, from_slot_id, to_slot_id, recorded_at
        FROM delivery_route_reassignments WHERE idempotency_key = ?
      `).bind(idempotencyKey).first();
      if (raced?.payload_digest === payloadDigest && raced.delivery_id === deliveryId && raced.to_slot_id === toSlotId) {
        return jsonResponse({
          recorded: false,
          duplicate: true,
          reassignmentId: raced.id,
          deliveryId,
          fromSlotId: raced.from_slot_id,
          toSlotId: raced.to_slot_id,
          recordedAt: raced.recorded_at
        });
      }
      throw httpError(409, "route_reassignment_idempotency_conflict", "That idempotency key already records a different route move.");
    }
    if (/route_capacity_unavailable|uq_active_route_reservation|uq_route_reservation_(?:checkout|renewal)_slot/i.test(String(error?.message || error))) {
      throw httpError(409, "route_reassignment_target_unavailable", "The replacement route changed or no longer has capacity. Refresh and choose another route.");
    }
    if (/route_reassignment_invalid|route_reservation_transition_invalid/i.test(String(error?.message || error))) {
      throw httpError(409, "route_reassignment_changed", "The route assignment changed. Refresh the route desk before trying again.");
    }
    if (/route_compliance_evidence_unavailable|delivery_reassignment_compliance_evidence_unavailable|non_event_review_invalid/i.test(String(error?.message || error))) {
      throw httpError(409, "delivery_compliance_evidence_unavailable", "The replacement route's employee, authority, or non-event evidence changed before reassignment completed.");
    }
    throw error;
  }

  if (outboxId) ctx?.waitUntil(processCommerceOutbox(env, outboxId));
  return jsonResponse({
    recorded: true,
    duplicate: false,
    reassignmentId,
    deliveryId,
    fromSlotId: current.route_slot_id,
    toSlotId: target.id,
    assignedEmployeeRef: current.delivery_status === "scheduled" ? targetEmployeeRef : null,
    scheduledAt: current.delivery_status === "scheduled" ? Number(target.starts_at) : null,
    customerNotificationQueued: Boolean(outboxId),
    recordedAt
  }, 201);
}

export async function transitionDelivery(request, env, deliveryId, ctx) {
  await requireOperator(request, env);
  validateId(deliveryId, "delivery");
  const input = await readJson(request);
  const action = String(input?.action || "");
  const now = Date.now();
  const delivery = await env.DB.prepare(`
    SELECT delivery.*, orders.id AS order_id, orders.status AS order_status,
      orders.checkout_id, orders.subscription_id, orders.source_retail_location_id,
      orders.recipient_name_cipher, orders.recipient_name_iv, orders.customer_email_cipher, orders.customer_email_iv,
      orders.pii_key_version AS order_pii_key_version,
      zone.status AS zone_status, zone.effective_at AS zone_effective_at, zone.expires_at AS zone_expires_at,
      zone.id AS zone_id, zone.delivery_day,
      slot.id AS route_slot_id, slot.starts_at AS route_starts_at, slot.ends_at AS route_ends_at,
      slot.status AS route_slot_status, slot.assigned_employee_ref AS route_employee_ref,
      slot.employee_eligibility_id AS route_employee_eligibility_id,
      slot.retail_license_evidence_id AS route_retail_license_evidence_id,
      slot.delivery_permit_evidence_id AS route_delivery_permit_evidence_id,
      location.status AS location_status, location.license_ref, location.license_expires_at,
      location.delivery_permit_ref, location.delivery_permit_expires_at
    FROM deliveries delivery
    JOIN orders ON orders.id = delivery.order_id
    LEFT JOIN checkout_attempts checkout ON checkout.id = orders.checkout_id
    LEFT JOIN subscriptions subscription ON subscription.id = orders.subscription_id
    JOIN delivery_zones zone ON zone.id = COALESCE(checkout.delivery_zone_id, subscription.delivery_zone_id)
    LEFT JOIN delivery_route_slots slot ON slot.id = delivery.route_slot_id
    JOIN retail_locations location ON location.id = orders.source_retail_location_id
    WHERE delivery.id = ?
  `).bind(deliveryId).first();
  if (!delivery) throw httpError(404, "delivery_not_found", "Delivery not found.");
  if (!["paid_pending_review", "scheduled", "out_for_delivery", "failed_delivery"].includes(delivery.order_status)) {
    throw httpError(409, "order_not_delivery_eligible", "This order is no longer eligible for delivery. Reconcile its payment state first.");
  }

  let statement;
  let notificationScheduledAt = delivery.scheduled_at;
  const beforeTransition = [];
  const afterTransition = [];
  let requiredRouteLifecycleOffset = null;
  if (action === "schedule") {
    if (!["pending", "failed"].includes(delivery.status)) throw invalidTransition();
    const requestedSlotId = delivery.status === "failed" ? String(input.routeSlotId || "").trim() : delivery.route_slot_id;
    if (!/^[A-Za-z0-9._:-]{2,80}$/.test(String(requestedSlotId || ""))) {
      throw httpError(400, "route_slot_required", "Choose an available attended route slot.");
    }
    const routeSlot = await env.DB.prepare(`
      SELECT slot.* FROM delivery_route_slots slot
      WHERE slot.id = ? AND slot.zone_id = ?
        AND slot.status IN (${delivery.status === "failed" ? "'open'" : "'open', 'closed'"})
        AND (? != 'failed' OR slot.cutoff_at > ?)
        AND slot.starts_at >= ? AND slot.ends_at <= ?
    `).bind(
      requestedSlotId, delivery.zone_id, delivery.status, now + 15 * 60 * 1000,
      now + 15 * 60 * 1000, now + OPERATING_HORIZON_MS
    ).first();
    if (!routeSlot) throw httpError(409, "route_slot_unavailable", "That attended route is no longer available for this delivery.");
    const employeeRef = validateEmployeeRef(routeSlot.assigned_employee_ref, env);
    const scheduledAt = Number(routeSlot.starts_at);
    notificationScheduledAt = scheduledAt;
    await requireDeliveryAuthorization(delivery, env, scheduledAt);
    await requireStoredRouteComplianceEvidence(env, routeSlot.id, employeeRef, now, Number(routeSlot.ends_at));
    const nonEventEvidenceRef = String(input?.nonEventEvidenceRef || "").trim();
    if (input?.nonEventConfirmed !== true || nonEventEvidenceRef.length < 8 || nonEventEvidenceRef.length > 200) {
      throw httpError(400, "non_event_review_required", "Confirm the delivery address is not an event and attach the reviewed evidence reference.");
    }
    const nonEventReviewId = crypto.randomUUID();
    const addressEvidenceDigest = await deliveryAddressEvidenceDigest(delivery);
    beforeTransition.push(env.DB.prepare(`
      INSERT INTO delivery_non_event_reviews (
        id, delivery_id, route_slot_id, decision, evidence_ref, address_evidence_digest,
        reviewed_by_ref, reviewed_at, valid_through, recorded_at
      ) VALUES (?, ?, ?, 'non_event', ?, ?, 'operator:route-desk', ?, ?, ?)
    `).bind(
      nonEventReviewId, deliveryId, routeSlot.id, nonEventEvidenceRef, addressEvidenceDigest,
      now, Number(routeSlot.ends_at), now
    ));
    if (delivery.status === "failed") {
      beforeTransition.push(env.DB.prepare(`
        INSERT INTO delivery_route_reservations (
          id, slot_id, checkout_id, renewal_attempt_id, order_id, delivery_id,
          status, hold_expires_at, created_at, updated_at
        ) SELECT ?, ?, orders.checkout_id, attempt.id, orders.id, delivery.id, 'confirmed', ?, ?, ?
        FROM deliveries delivery
        JOIN orders ON orders.id = delivery.order_id
        LEFT JOIN subscription_renewal_attempts attempt
          ON attempt.subscription_id = orders.subscription_id AND attempt.provider_invoice_ref = orders.provider_invoice_ref
        WHERE delivery.id = ? AND delivery.status = 'failed'
          AND ((orders.checkout_id IS NOT NULL AND attempt.id IS NULL) OR (orders.checkout_id IS NULL AND attempt.id IS NOT NULL))
      `).bind(crypto.randomUUID(), routeSlot.id, Number(routeSlot.starts_at), now, now, deliveryId));
    }
    statement = env.DB.prepare(`
      UPDATE deliveries
      SET status = 'scheduled', route_slot_id = ?, assigned_employee_ref = ?, scheduled_at = ?, delivered_at = NULL,
        id_type_checked = NULL, recipient_age_checked_at = NULL, address_verified_at = NULL,
        non_event_review_id = ?, failed_reason = NULL, updated_at = ?
      WHERE id = ? AND status IN ('pending', 'failed')
        AND EXISTS (SELECT 1 FROM orders WHERE orders.id = deliveries.order_id AND orders.status IN ('paid_pending_review', 'failed_delivery'))
        AND EXISTS (
          SELECT 1 FROM delivery_route_reservations reservation
          JOIN orders ON orders.id = deliveries.order_id
          WHERE reservation.order_id = orders.id
            AND reservation.slot_id = ? AND reservation.delivery_id = deliveries.id
            AND reservation.status = 'confirmed'
        )
    `).bind(routeSlot.id, employeeRef, scheduledAt, nonEventReviewId, now, deliveryId, routeSlot.id);
  } else if (action === "start") {
    assertAssignedEmployee(delivery, input.employeeRef, env);
    if (delivery.status !== "scheduled") throw invalidTransition();
    if (!delivery.route_slot_id || now < Number(delivery.route_starts_at) - 60 * 60 * 1000 || now >= Number(delivery.route_ends_at)) {
      throw httpError(409, "route_dispatch_window_closed", "Begin this attended route no earlier than one hour before its assigned window and before it ends.");
    }
    const dispatch = await env.DB.prepare(`
      SELECT slot.status, slot.cutoff_at,
        (SELECT COUNT(*) FROM delivery_route_reservations reservation
          WHERE reservation.slot_id = slot.id AND reservation.status = 'held') AS held_stops,
        (SELECT COUNT(*) FROM delivery_route_reservations reservation
          JOIN deliveries booked_delivery ON booked_delivery.id = reservation.delivery_id
          WHERE reservation.slot_id = slot.id AND reservation.status = 'confirmed'
            AND booked_delivery.status NOT IN ('scheduled', 'out_for_delivery')) AS unscheduled_stops,
        (SELECT COUNT(*) FROM delivery_route_reservations reservation
          WHERE reservation.slot_id = slot.id AND reservation.delivery_id = ?
            AND reservation.status = 'confirmed') AS current_reservation
      FROM delivery_route_slots slot WHERE slot.id = ?
    `).bind(deliveryId, delivery.route_slot_id).first();
    if (
      !dispatch || !["open", "closed", "in_progress"].includes(dispatch.status) ||
      now < Number(dispatch.cutoff_at) || Number(dispatch.held_stops) !== 0 ||
      Number(dispatch.unscheduled_stops) !== 0 || Number(dispatch.current_reservation) !== 1
    ) {
      throw httpError(409, "route_dispatch_not_ready", "Close booking and schedule every confirmed stop before dispatching this route.");
    }
    await requireDeliveryAuthorization(delivery, env, now);
    await requireStoredRouteComplianceEvidence(env, delivery.route_slot_id, delivery.assigned_employee_ref, now, Math.max(now, Number(delivery.route_ends_at)));
    statement = env.DB.prepare(`
      UPDATE deliveries SET status = 'out_for_delivery', updated_at = ?
      WHERE id = ? AND status = 'scheduled'
        AND EXISTS (SELECT 1 FROM orders WHERE orders.id = deliveries.order_id AND orders.status = 'scheduled')
        AND EXISTS (
          SELECT 1 FROM delivery_route_slots slot
          JOIN delivery_route_reservations current_reservation
            ON current_reservation.slot_id = slot.id AND current_reservation.delivery_id = deliveries.id
          WHERE slot.id = deliveries.route_slot_id
            AND slot.status IN ('open', 'closed', 'in_progress') AND slot.cutoff_at <= ?
            AND slot.starts_at <= ? + 3600000 AND slot.ends_at > ?
            AND slot.assigned_employee_ref = deliveries.assigned_employee_ref
            AND current_reservation.status = 'confirmed'
            AND NOT EXISTS (
              SELECT 1 FROM delivery_route_reservations held
              WHERE held.slot_id = slot.id AND held.status = 'held'
            )
            AND NOT EXISTS (
              SELECT 1 FROM delivery_route_reservations booked
              JOIN deliveries booked_delivery ON booked_delivery.id = booked.delivery_id
              WHERE booked.slot_id = slot.id AND booked.status = 'confirmed'
                AND booked_delivery.status NOT IN ('scheduled', 'out_for_delivery')
            )
        )
    `)
      .bind(now, deliveryId, now, now, now);
    requiredRouteLifecycleOffset = afterTransition.length;
    afterTransition.push(env.DB.prepare(`
      UPDATE delivery_route_slots SET status = 'in_progress', updated_at = ?
      WHERE id = ? AND status IN ('open', 'closed', 'in_progress')
    `).bind(now, delivery.route_slot_id));
  } else if (action === "delivered") {
    assertAssignedEmployee(delivery, input.employeeRef, env);
    if (delivery.status !== "out_for_delivery") throw invalidTransition();
    await requireDeliveryAuthorization(delivery, env, now);
    await requireStoredRouteComplianceEvidence(env, delivery.route_slot_id, delivery.assigned_employee_ref, now, now);
    const idType = String(input.idTypeChecked || "");
    const handoffNonEventEvidenceRef = String(input.handoffNonEventEvidenceRef || "").trim();
    if (
      !ID_TYPES.has(idType) || input.recipientAgeConfirmed !== true || input.addressConfirmed !== true ||
      input.handoffNonEventConfirmed !== true || handoffNonEventEvidenceRef.length < 8 || handoffNonEventEvidenceRef.length > 200
    ) {
      throw httpError(400, "handoff_checks_required", "Record the accepted ID type, adult recipient check, address check, and evidenced non-event confirmation.");
    }
    const addressEvidenceDigest = await deliveryAddressEvidenceDigest(delivery);
    const complianceSnapshotId = crypto.randomUUID();
    beforeTransition.push(env.DB.prepare(`
      INSERT INTO delivery_compliance_snapshots (
        id, delivery_id, order_id, route_slot_id, origin_retail_location_id,
        order_received_channel, order_received_at, invoice_number,
        retail_license_evidence_id, delivery_permit_evidence_id, employee_eligibility_id,
        scheduled_non_event_review_id, handoff_employee_ref, handoff_non_event_confirmed_at,
        handoff_non_event_evidence_ref, delivered_at, id_type_checked,
        address_evidence_digest, address_pii_key_version, recorded_by_ref, recorded_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'operator:route-desk', ?)
    `).bind(
      complianceSnapshotId, deliveryId, delivery.order_id, delivery.route_slot_id, delivery.source_retail_location_id,
      delivery.checkout_id ? "web_checkout" : "subscription_renewal", Number(delivery.order_received_at), delivery.invoice_number,
      delivery.route_retail_license_evidence_id, delivery.route_delivery_permit_evidence_id, delivery.route_employee_eligibility_id,
      delivery.non_event_review_id, delivery.assigned_employee_ref, now,
      handoffNonEventEvidenceRef, now, idType,
      addressEvidenceDigest, Number(delivery.pii_key_version), now
    ));
    statement = env.DB.prepare(`
      UPDATE deliveries
      SET status = 'delivered', delivered_at = ?, id_type_checked = ?, recipient_age_checked_at = ?,
        address_verified_at = ?, failed_reason = NULL,
        retention_delete_at = MAX(retention_delete_at, ?), updated_at = ?
      WHERE id = ? AND status = 'out_for_delivery'
        AND EXISTS (SELECT 1 FROM orders WHERE orders.id = deliveries.order_id AND orders.status = 'out_for_delivery')
    `).bind(now, idType, now, now, now + DELIVERY_RECORD_RETENTION_MS, now, deliveryId);
    afterTransition.push(env.DB.prepare(`
      UPDATE orders
      SET retention_delete_at = MAX(retention_delete_at, ?), updated_at = MAX(updated_at, ?)
      WHERE id = ?
    `).bind(now + DELIVERY_RECORD_RETENTION_MS, now, delivery.order_id));
    afterTransition.push(env.DB.prepare(`
      UPDATE delivery_route_reservations SET status = 'completed', updated_at = ?
      WHERE delivery_id = ? AND slot_id = ? AND status = 'confirmed'
    `).bind(now, deliveryId, delivery.route_slot_id));
    afterTransition.push(env.DB.prepare(`
      UPDATE delivery_route_slots SET status = 'completed', updated_at = ?
      WHERE id = ? AND status = 'in_progress'
        AND NOT EXISTS (
          SELECT 1 FROM delivery_route_reservations reservation
          WHERE reservation.slot_id = delivery_route_slots.id AND reservation.status IN ('held', 'confirmed')
        )
    `).bind(now, delivery.route_slot_id));
  } else if (action === "failed") {
    assertAssignedEmployee(delivery, input.employeeRef, env);
    if (delivery.status !== "out_for_delivery") throw invalidTransition();
    await requireDeliveryAuthorization(delivery, env, now);
    await requireStoredRouteComplianceEvidence(env, delivery.route_slot_id, delivery.assigned_employee_ref, now, now);
    const reason = String(input.failureReason || "");
    if (!FAILURE_REASONS.has(reason)) throw httpError(400, "failure_reason_required", "Choose a valid failed-delivery reason.");
    statement = env.DB.prepare(`
      UPDATE deliveries SET status = 'failed', failed_reason = ?, updated_at = ?
      WHERE id = ? AND status = 'out_for_delivery'
        AND EXISTS (SELECT 1 FROM orders WHERE orders.id = deliveries.order_id AND orders.status = 'out_for_delivery')
    `).bind(reason, now, deliveryId);
    afterTransition.push(env.DB.prepare(`
      UPDATE delivery_route_reservations SET status = 'failed', updated_at = ?
      WHERE delivery_id = ? AND slot_id = ? AND status = 'confirmed'
    `).bind(now, deliveryId, delivery.route_slot_id));
    afterTransition.push(env.DB.prepare(`
      UPDATE delivery_route_slots SET status = 'completed', updated_at = ?
      WHERE id = ? AND status = 'in_progress'
        AND NOT EXISTS (
          SELECT 1 FROM delivery_route_reservations reservation
          WHERE reservation.slot_id = delivery_route_slots.id AND reservation.status IN ('held', 'confirmed')
        )
    `).bind(now, delivery.route_slot_id));
  } else {
    throw httpError(400, "invalid_delivery_action", "Choose a valid delivery action.");
  }

  const nextStatus = { schedule: "scheduled", start: "out_for_delivery", delivered: "delivered", failed: "failed" }[action];
  const key = piiKeyForVersion(env, delivery.order_pii_key_version);
  const currentKeyVersion = Number(env.PII_KEY_VERSION);
  const currentKey = piiKeyForVersion(env, currentKeyVersion);
  const [recipientName, email] = await Promise.all([
    decryptOptional(delivery.recipient_name_cipher, delivery.recipient_name_iv, key, `order:${delivery.order_id}:recipient-name`),
    decryptOptional(delivery.customer_email_cipher, delivery.customer_email_iv, key, `order:${delivery.order_id}:email`)
  ]);
  if (!recipientName || !email) throw httpError(409, "delivery_contact_unavailable", "Customer contact details are unavailable. Reconcile this order before changing its route status.");
  const outboxId = crypto.randomUUID();
  const subjectRef = `${delivery.id}:${nextStatus}:${now}`;
  const scheduledAt = notificationScheduledAt;
  const encrypted = await encryptText(JSON.stringify({
    template: "snus-delivery-update",
    email,
    recipientName,
    orderReference: publicOrderReference(delivery.order_id),
    deliveryStatus: nextStatus,
    scheduledAt: scheduledAt || null,
    deliveryDay: delivery.delivery_day || null,
    message: deliveryUpdateMessage(nextStatus, scheduledAt)
  }), currentKey, `commerce-outbox:${outboxId}`);
  const transitionIndex = beforeTransition.length;
  let results;
  try {
    results = await env.DB.batch([
      ...beforeTransition,
      statement,
      ...afterTransition,
      env.DB.prepare(`
        INSERT INTO commerce_outbox (
          id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version,
          status, attempts, next_attempt_at, created_at
        )
        SELECT ?, ?, 'delivery_update', ?, ?, ?, 'pending', 0, ?, ?
        FROM deliveries WHERE id = ? AND status = ? AND updated_at = ?
        ON CONFLICT(subject_ref, kind) DO NOTHING
      `).bind(outboxId, subjectRef, encrypted.cipher, encrypted.iv, currentKeyVersion, now, now, deliveryId, nextStatus, now)
    ]);
  } catch (error) {
    if (/delivery_compliance|route_compliance|non_event_review|employee_eligibility|location_authority/i.test(String(error?.message || error))) {
      throw httpError(409, "delivery_compliance_evidence_unavailable", "The employee, authority, non-event, or handoff evidence changed before the delivery transition completed.");
    }
    throw error;
  }
  if (Number(results[transitionIndex]?.meta?.changes || 0) !== 1) throw httpError(409, "delivery_changed", "The delivery changed. Refresh before trying again.");
  if (
    requiredRouteLifecycleOffset !== null &&
    Number(results[transitionIndex + 1 + requiredRouteLifecycleOffset]?.meta?.changes || 0) !== 1
  ) throw httpError(409, "route_dispatch_changed", "The attended route changed while dispatch was starting. Stop and refresh the route desk.");
  const stored = await env.DB.prepare("SELECT id FROM commerce_outbox WHERE subject_ref = ? AND kind = 'delivery_update'")
    .bind(subjectRef).first();
  if (stored?.id) ctx?.waitUntil(processCommerceOutbox(env, stored.id));
  return jsonResponse({ updated: true, deliveryId, action, customerNotificationQueued: Boolean(stored?.id) });
}

function deliveryUpdateMessage(status, scheduledAt) {
  if (status === "scheduled") return `Your attended delivery is scheduled for ${new Intl.DateTimeFormat("en-US", { timeZone: "America/Denver", dateStyle: "full", timeStyle: "short" }).format(new Date(scheduledAt))} Mountain Time. The verified recipient must be present with government ID.`;
  if (status === "out_for_delivery") return "Your order is out for attended delivery. The verified recipient must be present with government ID; no unattended handoff is permitted.";
  if (status === "delivered") return "Your attended delivery was recorded as complete.";
  return "The delivery attempt could not be completed. The route team will review the order before another attempt is scheduled.";
}

async function requireOperator(request, env) {
  if (String(env.OPS_API_TOKEN || "").length < 32) throw httpError(503, "operations_unconfigured", "Operations access is unavailable.");
  const token = String(request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  if (!token) throw httpError(401, "operator_unauthorized", "Operator authorization required.");
  const [actual, expected] = await Promise.all([sha256(token), sha256(env.OPS_API_TOKEN)]);
  if (!constantTimeEqual(actual, expected)) throw httpError(401, "operator_unauthorized", "Operator authorization required.");
}

async function requireDeploymentAdmin(request, env) {
  if (String(env.DEPLOYMENT_ADMIN_TOKEN || "").length < 32) {
    throw httpError(503, "deployment_admin_unconfigured", "Deployment administration is unavailable.");
  }
  const token = String(request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  if (!token) throw httpError(401, "deployment_admin_unauthorized", "Deployment administrator authorization required.");
  const [actual, expected] = await Promise.all([sha256(token), sha256(env.DEPLOYMENT_ADMIN_TOKEN)]);
  if (!constantTimeEqual(actual, expected)) {
    throw httpError(401, "deployment_admin_unauthorized", "Deployment administrator authorization required.");
  }
}

async function decryptOptional(cipher, iv, key, aad) {
  if (!cipher || !iv) return null;
  return decryptText(cipher, iv, key, aad);
}

function validateId(value, kind) {
  if (!/^[0-9a-f-]{36}$/i.test(String(value || ""))) throw httpError(400, `invalid_${kind}_id`, `Invalid ${kind} reference.`);
}

function validateEmployeeRef(value, env) {
  const ref = String(value || "").trim();
  if (!/^[A-Za-z0-9._:-]{2,80}$/.test(ref)) throw httpError(400, "employee_required", "Enter a valid employee reference.");
  const eligible = new Set(String(env.DELIVERY_EMPLOYEE_REFS || "").split(",").map((item) => item.trim()).filter(Boolean));
  if (!eligible.has(ref)) throw httpError(403, "employee_ineligible", "That employee is not on the active delivery roster.");
  return ref;
}

function validateEvidenceId(value, kind) {
  const id = String(value || "").trim();
  if (!/^[A-Za-z0-9._:-]{4,100}$/.test(id)) {
    throw httpError(400, `${kind}_required`, `Enter a valid ${kind.replaceAll("_", " ")} version reference.`);
  }
  return id;
}

async function deliveryAddressEvidenceDigest(delivery) {
  return sha256(JSON.stringify({
    deliveryId: delivery.id,
    cipher: String(delivery.delivery_address_cipher || ""),
    iv: String(delivery.delivery_address_iv || ""),
    piiKeyVersion: Number(delivery.pii_key_version)
  }));
}

async function requireStoredRouteComplianceEvidence(env, slotId, employeeRef, at, validThrough) {
  const evidence = await env.DB.prepare(`
    SELECT slot.id
    FROM delivery_route_slots slot
    JOIN delivery_zones zone ON zone.id = slot.zone_id
    JOIN retail_locations location ON location.id = zone.retail_location_id
    JOIN delivery_employee_eligibility_reviews employee ON employee.id = slot.employee_eligibility_id
    JOIN retail_location_authority_reviews license ON license.id = slot.retail_license_evidence_id
    JOIN retail_location_authority_reviews permit ON permit.id = slot.delivery_permit_evidence_id
    WHERE slot.id = ? AND slot.assigned_employee_ref = ?
      AND employee.employee_ref = slot.assigned_employee_ref AND employee.role IN ('owner', 'employee')
      AND employee.age_21_verified_at <= ? AND employee.valid_from <= ? AND employee.valid_through > ?
      AND NOT EXISTS (SELECT 1 FROM delivery_employee_eligibility_revocations revoked WHERE revoked.eligibility_review_id = employee.id AND revoked.revoked_at <= ?)
      AND license.retail_location_id = location.id AND license.authority_kind = 'retail_license'
      AND license.authority_ref = location.license_ref AND license.valid_from <= ? AND license.valid_through > ?
      AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked WHERE revoked.authority_review_id = license.id AND revoked.revoked_at <= ?)
      AND permit.retail_location_id = location.id AND permit.authority_kind = 'delivery_permit'
      AND permit.authority_ref = location.delivery_permit_ref AND permit.valid_from <= ? AND permit.valid_through > ?
      AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked WHERE revoked.authority_review_id = permit.id AND revoked.revoked_at <= ?)
  `).bind(
    slotId, employeeRef,
    at, at, validThrough, validThrough,
    at, validThrough, validThrough,
    at, validThrough, validThrough
  ).first();
  if (!evidence) {
    throw httpError(409, "delivery_compliance_evidence_unavailable", "The assigned employee or exact retail-license and delivery-permit evidence is missing, expired, or revoked.");
  }
  return evidence;
}

function assertAssignedEmployee(delivery, value, env) {
  const ref = validateEmployeeRef(value, env);
  if (ref !== delivery.assigned_employee_ref) throw httpError(403, "employee_mismatch", "The assigned employee reference does not match.");
}

function parseTimestamp(value) {
  const timestamp = typeof value === "number" ? value : Date.parse(String(value || ""));
  if (!Number.isFinite(timestamp)) throw httpError(400, "invalid_schedule", "Enter a valid delivery time.");
  return Math.trunc(timestamp);
}

export function parseMountainRouteTimestamp(value, timeZone) {
  if (String(timeZone || "").trim() !== "America/Denver") {
    throw httpError(400, "route_slot_timezone_invalid", "Route times must use America/Denver Mountain Time.");
  }
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(String(value || "").trim());
  if (!match) throw httpError(400, "route_slot_time_invalid", "Enter a complete Mountain Time route date and time.");
  const [, yearText, monthText, dayText, hourText, minuteText, secondText = "00"] = match;
  const expected = {
    year: Number(yearText),
    month: Number(monthText),
    day: Number(dayText),
    hour: Number(hourText),
    minute: Number(minuteText),
    second: Number(secondText)
  };
  const calendarCheck = new Date(Date.UTC(expected.year, expected.month - 1, expected.day, expected.hour, expected.minute, expected.second));
  if (
    expected.year < 2020 || expected.year > 2100 ||
    calendarCheck.getUTCFullYear() !== expected.year || calendarCheck.getUTCMonth() !== expected.month - 1 ||
    calendarCheck.getUTCDate() !== expected.day || calendarCheck.getUTCHours() !== expected.hour ||
    calendarCheck.getUTCMinutes() !== expected.minute || calendarCheck.getUTCSeconds() !== expected.second
  ) {
    throw httpError(400, "route_slot_time_invalid", "Enter a valid Mountain Time route date and time.");
  }
  const formatter = new Intl.DateTimeFormat("en-US", {
    timeZone: "America/Denver",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23"
  });
  const localAsUtc = calendarCheck.getTime();
  const matches = [6, 7].map((offsetHours) => localAsUtc + offsetHours * 60 * 60 * 1000).filter((candidate) => {
    const actual = Object.fromEntries(formatter.formatToParts(candidate).filter((part) => part.type !== "literal").map((part) => [part.type, Number(part.value)]));
    return Object.entries(expected).every(([key, part]) => actual[key] === part);
  });
  if (matches.length === 0) {
    throw httpError(400, "route_slot_time_nonexistent", "That Mountain Time does not exist because the clocks move forward. Choose another time.");
  }
  if (matches.length > 1) {
    throw httpError(400, "route_slot_time_ambiguous", "That Mountain Time occurs twice because the clocks move back. Choose another time.");
  }
  return matches[0];
}

function clampInteger(value, minimum, maximum, fallback) {
  const number = Number(value);
  return Number.isInteger(number) && number >= minimum && number <= maximum ? number : fallback;
}

function publicOrderReference(id) {
  return `SS-${String(id).replace(/-/g, "").slice(0, 12).toUpperCase()}`;
}

function invalidTransition() {
  return httpError(409, "invalid_delivery_transition", "That delivery action is not valid for the current status.");
}

async function requireDeliveryAuthorization(delivery, env, at) {
  if (
    delivery.zone_status !== "active" ||
    Number(delivery.zone_effective_at) > at ||
    (delivery.zone_expires_at !== null && Number(delivery.zone_expires_at) <= at) ||
    delivery.location_status !== "active" ||
    Number(delivery.license_expires_at) <= at ||
    Number(delivery.delivery_permit_expires_at) <= at
  ) {
    throw httpError(409, "delivery_authorization_inactive", "The route or retail delivery authorization is not active for that time.");
  }
  const controls = await env.DB.prepare(`
    SELECT COUNT(*) AS count FROM compliance_controls
    WHERE control IN ('state_retail_license', 'delivery_permit', 'service_zone', 'delivery_employee_eligibility', 'non_event_delivery')
      AND approved = 1 AND approved_at <= ? AND (expires_at IS NULL OR expires_at > ?)
  `).bind(at, at).first();
  if (Number(controls?.count) !== 5) {
    throw httpError(409, "delivery_controls_inactive", "Licensing, employee-eligibility, non-event, or service-zone evidence is not active for that time.");
  }
}

function parseJson(value) {
  try { return JSON.parse(value); } catch { return null; }
}

function constantTimeEqual(left, right) {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  return difference === 0;
}
