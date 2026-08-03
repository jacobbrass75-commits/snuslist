import { getCommerceState, getSubscriptionState, retryAmbiguousPaymentSession, retryStoredStripeEvent } from "./commerce.js";
import { REQUIRED_COMMERCE_CONTROLS, configuredPolicyEvidenceRef, decryptText, encryptText, hasConfiguredBusinessContact, httpError, jsonResponse, lookupHmacKeyForVersion, piiKeyForVersion, randomToken, readJson, sha256 } from "./lib.js";
import { processCommerceOutbox } from "./notifications.js";
import { paymentAdapter } from "./payments/index.js";
import {
  STRIPE_WEBHOOK_PROBE_NAME,
  STRIPE_WEBHOOK_PROBE_TTL_MS,
  evaluateStripeWebhookEndpoint,
  getStripeWebhookProbeState,
  providerConfigurationDigest,
  stripeWebhookProbeConfigurationIssues
} from "./provider-readiness.js";

const ACTIVE_ORDER_STATUSES = ["paid_pending_review", "paid_exception", "scheduled", "out_for_delivery", "failed_delivery"];
const ALL_ORDER_STATUSES = new Set([
  ...ACTIVE_ORDER_STATUSES, "paid_exception", "delivered", "cancelled", "refunded", "disputed"
]);
const ID_TYPES = new Set(["driver_license", "state_id", "passport", "military_id"]);
const FAILURE_REASONS = new Set(["recipient_unavailable", "id_failed", "address_mismatch", "safety_refusal", "other"]);
const OPERATING_HORIZON_MS = 14 * 24 * 60 * 60 * 1000;
const ORDER_STATUS_TOKEN_TTL_MS = 90 * 24 * 60 * 60 * 1000;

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

export async function getOperationsReadiness(request, env) {
  await requireOperator(request, env);
  const now = Date.now();
  const routeEmployeeRefs = String(env.DELIVERY_EMPLOYEE_REFS || "").split(",")
    .map((value) => value.trim()).filter((value) => /^[A-Za-z0-9._:-]{2,80}$/.test(value));
  const routeEmployeeBindings = routeEmployeeRefs.length ? routeEmployeeRefs : ["__no_active_driver__"];
  const previewEnv = { ...env, LIVE_CHECKOUT_ENABLED: "true" };
  const [commerce, commercePreflight, providerProbe, settings, controls, stock, mediaExceptions, queues, orders, subscriptions, exceptions, maintenance, notificationFailures, waitlistKeyVersions, checkoutRecoveries, paymentEventRecoveries] = await Promise.all([
    getCommerceState(env, now),
    getCommerceState(previewEnv, now, now, null, { ignoreOperatorPause: true }),
    getStripeWebhookProbeState(env, now),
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
      SELECT control, approved, evidence_ref, approved_at, expires_at
      FROM compliance_controls WHERE control IN (${REQUIRED_COMMERCE_CONTROLS.map(() => "?").join(",")})
      ORDER BY control
    `).bind(...REQUIRED_COMMERCE_CONTROLS).all(),
    env.DB.prepare(`
      SELECT COUNT(DISTINCT sku.sku) AS sku_count, COALESCE(SUM(lot.quantity_available), 0) AS units
      FROM catalog_skus sku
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
        (SELECT COUNT(*) FROM waitlist_outbox WHERE status = 'failed') AS waitlist_failed,
        (SELECT COUNT(*) FROM commerce_outbox WHERE status IN ('pending', 'sending')) AS commerce_pending,
        (SELECT COUNT(*) FROM commerce_outbox WHERE status = 'failed') AS commerce_failed
    `).first(),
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
          WHERE checkout.status = 'paid_exception'
            AND NOT EXISTS (SELECT 1 FROM orders WHERE orders.checkout_id = checkout.id)) AS unmaterialized_paid_exceptions,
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
            AND slot.cutoff_at <= ?) AS renewal_holds_past_cutoff
    `).bind(
      now - 5 * 60 * 1000, now - 5 * 60 * 1000,
      now - 15 * 60 * 1000, now - 5 * 60 * 1000, now - 5 * 60 * 1000, now - 15 * 60 * 1000,
      now - 5 * 60 * 1000, now - 5 * 60 * 1000, now
    ).first(),
    env.DB.prepare("SELECT status, started_at, completed_at, last_success_at, last_error_code FROM maintenance_state WHERE id = 1").first(),
    env.DB.prepare(`
      SELECT 'commerce' AS queue, id, kind, attempts, last_error_code, created_at
      FROM commerce_outbox WHERE status = 'failed'
      UNION ALL
      SELECT 'waitlist' AS queue, id, kind, attempts, last_error_code, created_at
      FROM waitlist_outbox WHERE status = 'failed'
      ORDER BY created_at DESC LIMIT 20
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
      (SELECT COUNT(*) FROM delivery_route_reservations reservation
        WHERE reservation.status = 'held' AND reservation.hold_expires_at <= ?) AS stale_holds
  `).bind(
    now + 60 * 60 * 1000, now + 60 * 60 * 1000, now + OPERATING_HORIZON_MS,
    ...routeEmployeeBindings, now
  ).first();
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
    && (env.REQUIRE_TURNSTILE !== "true" || Boolean(env.TURNSTILE_SITE_KEY && env.TURNSTILE_SECRET_KEY));
  const waitlistPolicyReady = !missingControls.includes("final_policies")
    && isFinalPolicyVersion(settings?.privacy_policy_version)
    && isFinalPolicyVersion(settings?.terms_version);
  const waitlistEffectiveOpen = settings?.waitlist_open === 1 && waitlistRuntimeConfigured && maintenanceHealthy
    && waitlistPolicyReady
    && Number(settings?.waitlist_legacy || 0) === 0 && Number(settings?.waitlist_stale_consent || 0) === 0
    && Number(queues?.waitlist_failed || 0) === 0
    && Number(settings?.waitlist_active || 0) + Number(settings?.waitlist_pending || 0) < Math.min(100, Number(settings?.waitlist_capacity || 0));
  const checks = [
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
      Number(routeCapacity?.available_slots || 0) > 0 && Number(routeCapacity?.over_capacity_slots || 0) === 0 && Number(routeCapacity?.driver_conflicts || 0) === 0 && Number(routeCapacity?.stale_holds || 0) === 0 ? "ready" : "blocked",
      `${Number(routeCapacity?.available_slots || 0)} open route slot${Number(routeCapacity?.available_slots || 0) === 1 ? "" : "s"} with room; ${Number(routeCapacity?.over_capacity_slots || 0)} over capacity; ${Number(routeCapacity?.driver_conflicts || 0)} driver conflict${Number(routeCapacity?.driver_conflicts || 0) === 1 ? "" : "s"}; ${Number(routeCapacity?.stale_holds || 0)} stale hold${Number(routeCapacity?.stale_holds || 0) === 1 ? "" : "s"}.`,
      "Open an evidenced Boulder route with an eligible driver and clear every capacity or hold exception before checkout."
    ),
    readinessCheck("product_media", "Product photography", (mediaExceptions.results || []).length ? "blocked" : "ready", (mediaExceptions.results || []).length ? `${mediaExceptions.results.length} active SKU${mediaExceptions.results.length === 1 ? " needs" : "s need"} current product-specific photo authorization.` : "Every active SKU has current product-specific photo authorization through the operating horizon.", (mediaExceptions.results || []).length ? "Review the affected SKU records before enabling checkout." : "Re-review each authorization before it expires."),
    readinessCheck("notifications", "Notification delivery", failedNotifications ? "blocked" : pendingNotifications ? "warning" : "ready", failedNotifications ? `${failedNotifications} notification${failedNotifications === 1 ? "" : "s"} exhausted delivery attempts.` : pendingNotifications ? `${pendingNotifications} notification${pendingNotifications === 1 ? "" : "s"} waiting to send.` : "No delayed or terminal notifications.", failedNotifications ? "Resolve terminal email failures before accepting more orders." : "Monitor during every live drop."),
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
    readinessCheck("maintenance", "Maintenance heartbeat", maintenanceHealthy ? "ready" : "blocked", maintenanceHealthy ? `Last succeeded ${relativeMinutes(now, maintenance.last_success_at)}.` : maintenance?.status === "failed" ? `The last maintenance run failed (${reasonLabel(maintenance.last_error_code)}).` : "No successful maintenance run was recorded in the last 15 minutes.", maintenanceHealthy ? "Keep the one-minute schedule and alert if this check ages out." : "Restore the scheduled worker before opening the list or checkout."),
    readinessCheck("waitlist", "Snus List", waitlistEffectiveOpen ? "ready" : settings?.waitlist_open === 1 ? "blocked" : "waiting",
      `${Number(settings?.waitlist_active || 0)} confirmed, ${Number(settings?.waitlist_pending || 0)} pending, ${Math.max(0, Math.min(100, Number(settings?.waitlist_capacity || 0)) - Number(settings?.waitlist_active || 0) - Number(settings?.waitlist_pending || 0))} of 100 maximum places remaining; ${Number(settings?.waitlist_legacy || 0)} legacy token and ${Number(settings?.waitlist_stale_consent || 0)} stale-consent record${Number(settings?.waitlist_legacy || 0) + Number(settings?.waitlist_stale_consent || 0) === 1 ? "" : "s"}; public signup is ${waitlistEffectiveOpen ? "open" : "closed"}.`,
      waitlistEffectiveOpen ? "Monitor confirmation delivery while the list is open." : settings?.waitlist_open === 1 ? "Restore the runtime, maintenance, and email prerequisites or close the database switch." : "Open only after the effective runtime check passes."),
    readinessCheck("subscriptions", "Monthly renewal", subscription.available ? "ready" : "waiting", subscription.available ? `${Number(subscriptions?.active || 0)} active renewal${Number(subscriptions?.active || 0) === 1 ? "" : "s"}.` : `Unavailable: ${reasonLabel(subscription.reason)}.`, "Launch one-time checkout first; enable renewal after a complete portal and renewal test.")
  ];
  const blockerCount = checks.filter((check) => check.status === "blocked").length;
  return jsonResponse({
    generatedAt: now,
    summary: {
      checkoutAvailable: commerce.available,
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
      activeSubscriptions: Number(subscriptions?.active || 0)
    },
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
      kind: row.kind,
      attempts: Number(row.attempts || 0),
      errorCode: row.last_error_code || "unknown",
      createdAt: row.created_at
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
    paymentEventRecoveriesTruncated: stalePaymentEvents + retryingPaymentEvents > (paymentEventRecoveries.results || []).length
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
  const row = await env.DB.prepare(`SELECT id, kind, attempts, last_error_code FROM ${table} WHERE id = ? AND status = 'failed'`)
    .bind(outboxId).first();
  if (!row) throw httpError(404, "notification_not_found", "That failed notification is no longer available.");
  const now = Date.now();
  const result = await env.DB.prepare(`
    UPDATE ${table} SET status = 'pending', attempts = 0, next_attempt_at = ?, last_error_code = NULL
    WHERE id = ? AND status = 'failed'
  `).bind(now, outboxId).run();
  if (Number(result.meta?.changes || 0) !== 1) throw httpError(409, "notification_changed", "That notification changed. Refresh the desk.");
  await env.DB.prepare(`
    INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
    VALUES (?, 'operator:route-desk', 'notification.retry_queued', 'notification', ?, ?, ?)
  `).bind(crypto.randomUUID(), outboxId, JSON.stringify({ queue, kind: row.kind, previousAttempts: Number(row.attempts || 0), previousErrorCode: row.last_error_code || null }), now).run();
  return jsonResponse({ queued: true, queue, id: outboxId });
}

export async function listDeliveryRouteSlots(request, env, url) {
  await requireOperator(request, env);
  const now = Date.now();
  const through = clampInteger(url.searchParams.get("through"), now, now + 30 * 24 * 60 * 60 * 1000, now + OPERATING_HORIZON_MS);
  const [rows, zones] = await Promise.all([env.DB.prepare(`
    SELECT slot.id, slot.zone_id, zone.locality, zone.postal_code,
      slot.starts_at, slot.ends_at, slot.cutoff_at, slot.stop_capacity, slot.status,
      slot.assigned_employee_ref, slot.evidence_ref, slot.created_at, slot.updated_at,
      COALESCE(SUM(CASE WHEN reservation.status IN ('held', 'confirmed') THEN 1 ELSE 0 END), 0) AS reserved_stops,
      COALESCE(SUM(CASE WHEN reservation.status = 'held' THEN 1 ELSE 0 END), 0) AS held_stops,
      COALESCE(SUM(CASE WHEN reservation.status = 'confirmed' THEN 1 ELSE 0 END), 0) AS confirmed_stops
    FROM delivery_route_slots slot
    JOIN delivery_zones zone ON zone.id = slot.zone_id
    LEFT JOIN delivery_route_reservations reservation ON reservation.slot_id = slot.id
    WHERE slot.ends_at >= ? AND slot.starts_at <= ?
    GROUP BY slot.id
    ORDER BY slot.starts_at, slot.id
  `).bind(now - 24 * 60 * 60 * 1000, through).all(), env.DB.prepare(`
    SELECT zone.id, zone.locality, zone.postal_code
    FROM delivery_zones zone JOIN retail_locations location ON location.id = zone.retail_location_id
    WHERE zone.status = 'active' AND zone.effective_at <= ?
      AND (zone.expires_at IS NULL OR zone.expires_at > ?)
      AND location.status = 'active' AND location.license_expires_at > ? AND location.delivery_permit_expires_at > ?
    ORDER BY zone.locality, zone.postal_code
  `).bind(now, through, through, through).all()]);
  return jsonResponse({
    generatedAt: now,
    zones: (zones.results || []).map((zone) => ({ id: zone.id, locality: zone.locality, postalCode: zone.postal_code })),
    slots: (rows.results || []).map((row) => {
      const reservedStops = Number(row.reserved_stops);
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
        evidenceRef: row.evidence_ref,
        createdAt: row.created_at,
        updatedAt: row.updated_at
      };
    })
  });
}

export async function createDeliveryRouteSlot(request, env) {
  await requireOperator(request, env);
  const input = await readJson(request);
  const now = Date.now();
  const zoneId = String(input?.zoneId || "").trim();
  if (!/^[A-Za-z0-9._:-]{2,80}$/.test(zoneId)) throw httpError(400, "invalid_zone_id", "Enter a valid active delivery-zone reference.");
  const startsAt = parseMountainRouteTimestamp(input?.startsAtLocal, input?.timeZone);
  const endsAt = parseMountainRouteTimestamp(input?.endsAtLocal, input?.timeZone);
  const cutoffAt = parseMountainRouteTimestamp(input?.cutoffAtLocal, input?.timeZone);
  const stopCapacity = Number(input?.stopCapacity);
  const employeeRef = validateEmployeeRef(input?.employeeRef, env);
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
    WHERE zone.id = ? AND zone.status = 'active' AND zone.effective_at <= ?
      AND (zone.expires_at IS NULL OR zone.expires_at > ?)
      AND location.status = 'active' AND location.license_expires_at > ? AND location.delivery_permit_expires_at > ?
  `).bind(zoneId, now, endsAt, endsAt, endsAt).first();
  if (!zone) throw httpError(409, "route_slot_zone_unavailable", "That zone is not authorized through the end of this route.");
  const existing = await env.DB.prepare("SELECT * FROM delivery_route_slots WHERE idempotency_key = ?").bind(idempotencyKey).first();
  if (existing) {
    if (
      existing.zone_id !== zoneId || Number(existing.starts_at) !== startsAt || Number(existing.ends_at) !== endsAt ||
      Number(existing.cutoff_at) !== cutoffAt || Number(existing.stop_capacity) !== stopCapacity ||
      existing.assigned_employee_ref !== employeeRef || existing.evidence_ref !== evidenceRef
    ) throw httpError(409, "route_slot_idempotency_conflict", "That idempotency key already describes a different route slot.");
    return jsonResponse({ created: false, duplicate: true, slotId: existing.id, status: existing.status });
  }
  const slotId = crypto.randomUUID();
  try {
    await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO delivery_route_slots (
          id, zone_id, starts_at, ends_at, cutoff_at, stop_capacity, status,
          assigned_employee_ref, evidence_ref, idempotency_key, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?)
      `).bind(slotId, zoneId, startsAt, endsAt, cutoffAt, stopCapacity, employeeRef, evidenceRef, idempotencyKey, now, now),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'operator:route-desk', 'route.slot_opened', 'delivery_route_slot', ?, ?, ?)
      `).bind(crypto.randomUUID(), slotId, JSON.stringify({ zoneId, startsAt, endsAt, cutoffAt, stopCapacity, employeeRef, evidenceRef }), now)
    ]);
  } catch (error) {
    if (/delivery_route_slots\.idempotency_key|uq_route_slots_idempotency/i.test(String(error?.message || error))) {
      const raced = await env.DB.prepare("SELECT * FROM delivery_route_slots WHERE idempotency_key = ?").bind(idempotencyKey).first();
      if (
        raced && raced.zone_id === zoneId && Number(raced.starts_at) === startsAt && Number(raced.ends_at) === endsAt &&
        Number(raced.cutoff_at) === cutoffAt && Number(raced.stop_capacity) === stopCapacity &&
        raced.assigned_employee_ref === employeeRef && raced.evidence_ref === evidenceRef
      ) return jsonResponse({ created: false, duplicate: true, slotId: raced.id, status: raced.status });
      throw httpError(409, "route_slot_idempotency_conflict", "That idempotency key already describes a different route slot.");
    }
    if (/route_driver_overlap/i.test(String(error?.message || error))) {
      throw httpError(409, "route_driver_overlap", "That driver already has an overlapping active route.");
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
  const [rows, skus] = await Promise.all([env.DB.prepare(`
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
    SELECT sku, display_name, distributor_sku
    FROM catalog_skus
    WHERE active = 1 AND authority_review_expires_at > ? AND length(trim(marketing_authority_ref)) >= 8
    ORDER BY display_name, sku
  `).bind(now).all()]);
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
    }))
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
    SELECT sku FROM catalog_skus
    WHERE sku = ? AND active = 1 AND authority_review_expires_at > ?
      AND length(trim(marketing_authority_ref)) >= 8 AND length(trim(distributor_sku)) > 0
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
      FROM audit_events WHERE object_ref = ? ORDER BY occurred_at
    `).bind(orderId).all(),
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
    const revokeStatement = purpose === "all"
      ? env.DB.prepare(`
          UPDATE order_status_tokens SET revoked_at = ?
          WHERE order_id = ? AND revoked_at IS NULL
        `).bind(now, orderId)
      : env.DB.prepare(`
          UPDATE order_status_tokens SET revoked_at = ?
          WHERE order_id = ? AND purpose = ? AND revoked_at IS NULL
        `).bind(now, orderId, purpose);
    const revokeStatements = [revokeStatement];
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
    const count = Number(revoked[0]?.meta?.changes || 0);
    return jsonResponse({ orderId, action, purpose, revoked: count });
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
    message: "A new secure order-status link was issued by support. The prior email link no longer works."
  }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${outboxId}`);
  const results = await env.DB.batch([
    env.DB.prepare(`
      UPDATE order_status_tokens SET revoked_at = ?
      WHERE order_id = ? AND purpose = 'email' AND revoked_at IS NULL
    `).bind(now, orderId),
    env.DB.prepare(`
      INSERT INTO order_status_tokens (id, order_id, token_hash, purpose, issued_at, expires_at)
      VALUES (?, ?, ?, 'email', ?, ?)
    `).bind(tokenId, orderId, await sha256(token), now, expiresAt),
    env.DB.prepare(`
      INSERT INTO commerce_outbox (
        id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version,
        status, attempts, next_attempt_at, created_at
      ) VALUES (?, ?, 'order_confirmation', ?, ?, ?, 'pending', 0, ?, ?)
    `).bind(
      outboxId, `${orderId}:status-reissue:${outboxId}`, payload.cipher, payload.iv,
      Number(env.PII_KEY_VERSION || 1), now, now
    ),
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      VALUES (?, 'operator:route-desk', 'order.status_access_reissued', 'order', ?, ?, ?)
    `).bind(crypto.randomUUID(), orderId, JSON.stringify({ purpose: "email", expiresAt }), now)
  ]);
  if (Number(results[1]?.meta?.changes || 0) !== 1) {
    throw httpError(409, "order_status_reissue_raced", "Status access changed. Refresh before trying again.");
  }
  ctx?.waitUntil(processCommerceOutbox(env, outboxId));
  return jsonResponse({ orderId, action, purpose: "email", expiresAt, customerNotificationQueued: true });
}

export async function transitionDelivery(request, env, deliveryId, ctx) {
  await requireOperator(request, env);
  validateId(deliveryId, "delivery");
  const input = await readJson(request);
  const action = String(input?.action || "");
  const now = Date.now();
  const delivery = await env.DB.prepare(`
    SELECT delivery.*, orders.id AS order_id, orders.status AS order_status,
      orders.recipient_name_cipher, orders.recipient_name_iv, orders.customer_email_cipher, orders.customer_email_iv,
      orders.pii_key_version AS order_pii_key_version,
      zone.status AS zone_status, zone.effective_at AS zone_effective_at, zone.expires_at AS zone_expires_at,
      zone.id AS zone_id, zone.delivery_day,
      slot.id AS route_slot_id, slot.starts_at AS route_starts_at, slot.ends_at AS route_ends_at,
      slot.status AS route_slot_status, slot.assigned_employee_ref AS route_employee_ref,
      location.status AS location_status, location.license_expires_at, location.delivery_permit_expires_at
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
        failed_reason = NULL, updated_at = ?
      WHERE id = ? AND status IN ('pending', 'failed')
        AND EXISTS (SELECT 1 FROM orders WHERE orders.id = deliveries.order_id AND orders.status IN ('paid_pending_review', 'failed_delivery'))
        AND EXISTS (
          SELECT 1 FROM delivery_route_reservations reservation
          JOIN orders ON orders.id = deliveries.order_id
          WHERE reservation.order_id = orders.id
            AND reservation.slot_id = ? AND reservation.delivery_id = deliveries.id
            AND reservation.status = 'confirmed'
        )
    `).bind(routeSlot.id, employeeRef, scheduledAt, now, deliveryId, routeSlot.id);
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
    const idType = String(input.idTypeChecked || "");
    if (!ID_TYPES.has(idType) || input.recipientAgeConfirmed !== true || input.addressConfirmed !== true) {
      throw httpError(400, "handoff_checks_required", "Record the accepted ID type, adult recipient check, and address check.");
    }
    statement = env.DB.prepare(`
      UPDATE deliveries
      SET status = 'delivered', delivered_at = ?, id_type_checked = ?, recipient_age_checked_at = ?,
        address_verified_at = ?, failed_reason = NULL, updated_at = ?
      WHERE id = ? AND status = 'out_for_delivery'
        AND EXISTS (SELECT 1 FROM orders WHERE orders.id = deliveries.order_id AND orders.status = 'out_for_delivery')
    `).bind(now, idType, now, now, now, deliveryId);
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
  const results = await env.DB.batch([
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
    WHERE control IN ('state_retail_license', 'delivery_permit', 'service_zone')
      AND approved = 1 AND approved_at <= ? AND (expires_at IS NULL OR expires_at > ?)
  `).bind(at, at).first();
  if (Number(controls?.count) !== 3) {
    throw httpError(409, "delivery_controls_inactive", "A required delivery control is not active for that time.");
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
