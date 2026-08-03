import {
  API_PREFIX,
  REQUIRED_COMMERCE_CONTROLS,
  configuredPolicyEvidenceRef,
  hasConfiguredBusinessContact,
  SUBSCRIPTION_CONTROL,
  decryptText,
  encryptText,
  hmac,
  httpError,
  jsonResponse,
  lookupHmacKeyForVersion,
  piiKeyForVersion,
  policyReleaseVersionsMatch,
  randomToken,
  readBoundedResponseJson,
  readJson,
  readRawBody,
  sha256,
  validateCart,
  validateDeliveryDetails,
  verifyTimedSignature
} from "./lib.js";
import { paymentAdapter } from "./payments/index.js";
import { getStripeWebhookProbeState, providerConfigurationDigest } from "./provider-readiness.js";
import { processCommerceOutbox } from "./notifications.js";
import { resolveAutomaticOffer } from "./offers.js";
import {
  fulfillSubscriptionRenewal,
  prepareSubscriptionRenewal,
  reconcileSubscriptionRenewalVoid,
  recordSubscriptionPaymentFailure,
  updateSubscriptionFromWebhook
} from "./subscriptions.js";

const FLOW_COOKIE = "__Host-snus_flow";
const FLOW_TTL_MS = 90 * 60 * 1000;
// Stripe measures its 30-minute minimum from provider-side Session creation.
// Keep a 15-minute network/DB margin so the absolute timestamp remains valid
// after local validation, reservation, Customer creation, and clock rounding.
const SESSION_TTL_MS = 45 * 60 * 1000;
const RESERVATION_GRACE_MS = 15 * 60 * 1000;
const DELIVERY_OPERATING_HORIZON_MS = 14 * 24 * 60 * 60 * 1000;
const MAINTENANCE_HEARTBEAT_MAX_AGE_MS = 15 * 60 * 1000;
const FULFILLMENT_CLAIM_LEASE_MS = 5 * 60 * 1000;
const PROVIDER_SESSION_CLAIM_LEASE_MS = 5 * 60 * 1000;
const RETENTION_MS = 400 * 24 * 60 * 60 * 1000;
const PAYMENT_EVENT_PAYLOAD_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const ORDER_STATUS_TOKEN_TTL_MS = 90 * 24 * 60 * 60 * 1000;
const WEBHOOK_ROTATION_MAX_OVERLAP_MS = 7 * 24 * 60 * 60 * 1000;
const DELIVERY_PROVIDER_ATTEMPT_LIMIT = 6;
const AGE_PROVIDER_ATTEMPT_LIMIT = 6;
const AGE_PROVIDER_DISPATCH_LEASE_MS = 10 * 60 * 1000;
const AGE_PROVIDER_MEMBER_WINDOW_MS = 24 * 60 * 60 * 1000;

function validWebhookRotation(currentSecret, previousSecret, previousExpiresAt, now = Date.now()) {
  const previous = String(previousSecret || "");
  const expiryConfigured = String(previousExpiresAt || "").trim();
  if (!previous && !expiryConfigured) return true;
  if (!previous || !expiryConfigured || previous === String(currentSecret || "")) return false;
  const expiresAt = parseWebhookRotationExpiry(expiryConfigured);
  return Number.isFinite(expiresAt) && expiresAt > now && expiresAt <= now + WEBHOOK_ROTATION_MAX_OVERLAP_MS;
}

async function verifyRotatingTimedSignature(payload, signatureHeader, currentSecret, previousSecret, previousExpiresAt) {
  if (currentSecret && await verifyTimedSignature(payload, signatureHeader, currentSecret)) return "current";
  const now = Date.now();
  if (!currentSecret || !validWebhookRotation(currentSecret, previousSecret, previousExpiresAt, now)) return null;
  const previous = String(previousSecret || "");
  const expiresAt = parseWebhookRotationExpiry(previousExpiresAt);
  if (!Number.isFinite(expiresAt) || expiresAt <= now || expiresAt > now + WEBHOOK_ROTATION_MAX_OVERLAP_MS) return null;
  return await verifyTimedSignature(payload, signatureHeader, previous) ? "previous" : null;
}

function parseWebhookRotationExpiry(value) {
  const text = String(value || "").trim();
  if (!text) return NaN;
  const numeric = Number(text);
  return Number.isFinite(numeric) ? numeric : Date.parse(text);
}

export async function getCommerceState(env, now = Date.now(), requiredThrough = now, reservedCheckoutId = null, { ignoreOperatorPause = false } = {}) {
  const operationalThrough = Math.max(requiredThrough, now + DELIVERY_OPERATING_HORIZON_MS);
  const requiredEnv = [
    "PAYMENT_PROVIDER", "PAYMENT_PROVIDER_SECRET", "PAYMENT_PROVIDER_API_VERSION", "PAYMENT_WEBHOOK_SECRET", "PAYMENT_EXPECT_LIVEMODE",
    "STRIPE_WEBHOOK_ENDPOINT_ID",
    "STRIPE_DELIVERY_TAX_CODE",
    "AGE_VERIFICATION_PROVIDER", "AGE_VERIFICATION_PROVIDER_ENDPOINT", "AGE_VERIFICATION_PROVIDER_SECRET", "AGE_VERIFICATION_WEBHOOK_SECRET",
    "AGE_VERIFICATION_REDIRECT_ORIGINS",
    "DELIVERY_VERIFICATION_PROVIDER", "DELIVERY_VERIFICATION_PROVIDER_ENDPOINT", "DELIVERY_VERIFICATION_PROVIDER_SECRET",
    "PII_ENCRYPTION_KEY", "PII_LOOKUP_HMAC_KEY", "PII_KEY_VERSION", "CHECKOUT_HMAC_KEY", "RATE_LIMIT_HMAC_KEY", "MAINTENANCE_TOKEN", "OPS_API_TOKEN",
    "EMAIL_PROVIDER_ENDPOINT", "EMAIL_PROVIDER_TOKEN", "OPERATIONS_EMAIL", "PUBLIC_ORIGIN", "SOURCE_RETAIL_LOCATION_ID",
    "DELIVERY_EMPLOYEE_REFS", "WORKERS_PAID_PLAN_CONFIRMED", "BUSINESS_NAME", "BUSINESS_POSTAL_ADDRESS", "SUPPORT_EMAIL",
    "POLICY_DOCUMENT_DIGEST"
  ];
  if (env.LIVE_CHECKOUT_ENABLED !== "true") return { available: false, reason: "kill_switch" };
  if (!ignoreOperatorPause) {
    const operatorState = await env.DB.prepare("SELECT commerce_paused FROM site_settings WHERE id = 1").first();
    if (operatorState?.commerce_paused !== 0) return { available: false, reason: "operator_pause" };
  }
  if (requiredEnv.some((key) => !env[key])) return { available: false, reason: "adapter_configuration" };
  if (env.REQUIRE_TURNSTILE !== "true" || !env.TURNSTILE_SITE_KEY || !env.TURNSTILE_SECRET_KEY) {
    return { available: false, reason: "bot_protection" };
  }
  if (
    !validWebhookRotation(env.PAYMENT_WEBHOOK_SECRET, env.PAYMENT_WEBHOOK_SECRET_PREVIOUS, env.PAYMENT_WEBHOOK_SECRET_PREVIOUS_EXPIRES_AT, now) ||
    !validWebhookRotation(env.AGE_VERIFICATION_WEBHOOK_SECRET, env.AGE_VERIFICATION_WEBHOOK_SECRET_PREVIOUS, env.AGE_VERIFICATION_WEBHOOK_SECRET_PREVIOUS_EXPIRES_AT, now)
  ) return { available: false, reason: "webhook_secret_rotation" };
  if (env.PAYMENT_PROVIDER !== "stripe") return { available: false, reason: "unsupported_payment_provider" };
  const expectedMode = env.PAYMENT_EXPECT_LIVEMODE === "true" ? "live" : env.PAYMENT_EXPECT_LIVEMODE === "false" ? "test" : null;
  if (expectedMode === "test" && env.ALLOW_TEST_CHECKOUT !== "true") return { available: false, reason: "test_checkout_switch" };
  if (
    !expectedMode ||
    !new RegExp(`^(?:sk|rk)_${expectedMode}_`).test(env.PAYMENT_PROVIDER_SECRET) ||
    !/^\d{4}-\d{2}-\d{2}\.[a-z]+$/.test(String(env.PAYMENT_PROVIDER_API_VERSION)) ||
    !String(env.PAYMENT_WEBHOOK_SECRET).startsWith("whsec_") ||
    !/^we_[A-Za-z0-9]+$/.test(env.STRIPE_WEBHOOK_ENDPOINT_ID) ||
    !/^txcd_[A-Za-z0-9]+$/.test(env.STRIPE_DELIVERY_TAX_CODE) ||
    !isHttpsUrl(env.PUBLIC_ORIGIN) ||
    !isHttpsUrl(env.AGE_VERIFICATION_PROVIDER_ENDPOINT) ||
    !configuredHttpsOrigins(env.AGE_VERIFICATION_REDIRECT_ORIGINS).length ||
    !isHttpsUrl(env.DELIVERY_VERIFICATION_PROVIDER_ENDPOINT) ||
    !isHttpsUrl(env.EMAIL_PROVIDER_ENDPOINT) ||
    !isEmail(env.OPERATIONS_EMAIL) ||
    !hasConfiguredBusinessContact(env) ||
    String(env.AGE_VERIFICATION_WEBHOOK_SECRET).length < 32 ||
    String(env.MAINTENANCE_TOKEN).length < 32 ||
    String(env.OPS_API_TOKEN).length < 32 ||
    !Number.isInteger(Number(env.PII_KEY_VERSION)) || Number(env.PII_KEY_VERSION) < 1 ||
    !deliveryEmployeeRefs(env).length || env.WORKERS_PAID_PLAN_CONFIRMED !== "true"
  ) return { available: false, reason: "adapter_configuration" };
  try {
    await Promise.all([
      hmac("commerce-config-check", env.CHECKOUT_HMAC_KEY),
      hmac("commerce-rate-limit-check", env.RATE_LIMIT_HMAC_KEY),
      encryptText("commerce-config-check", env.PII_ENCRYPTION_KEY, "commerce-config-check")
    ]);
  } catch {
    return { available: false, reason: "crypto_configuration" };
  }

  try {
    const providerProbe = await getStripeWebhookProbeState(env, now);
    if (!providerProbe.ready) return { available: false, reason: "provider_probe" };
  } catch {
    return { available: false, reason: "provider_probe" };
  }

  const [maintenance, keyVersions] = await Promise.all([
    env.DB.prepare("SELECT status, started_at, last_success_at FROM maintenance_state WHERE id = 1").first(),
    env.DB.prepare(`
      SELECT pii_key_version FROM (
        SELECT pii_key_version FROM waitlist_members WHERE email_cipher IS NOT NULL OR first_name_cipher IS NOT NULL
        UNION SELECT pii_key_version FROM waitlist_outbox WHERE payload_cipher IS NOT NULL
        UNION SELECT pii_key_version FROM commerce_outbox WHERE payload_cipher IS NOT NULL
        UNION SELECT pii_key_version FROM payment_events WHERE payload_cipher IS NOT NULL
        UNION SELECT pii_key_version FROM orders
          WHERE delivery_address_cipher IS NOT NULL OR customer_email_cipher IS NOT NULL OR recipient_name_cipher IS NOT NULL OR customer_phone_cipher IS NOT NULL
        UNION SELECT pii_key_version FROM deliveries WHERE delivery_address_cipher IS NOT NULL
        UNION SELECT pii_key_version FROM subscriptions
          WHERE delivery_address_cipher IS NOT NULL OR customer_email_cipher IS NOT NULL OR recipient_name_cipher IS NOT NULL OR customer_phone_cipher IS NOT NULL
        UNION SELECT payload_key_version AS pii_key_version FROM verification_grants WHERE payload_cipher IS NOT NULL
      ) ORDER BY pii_key_version
    `).all()
  ]);
  if (
    !["succeeded", "running"].includes(maintenance?.status) ||
    Number(maintenance.last_success_at || 0) < now - MAINTENANCE_HEARTBEAT_MAX_AGE_MS ||
    (maintenance.status === "running" && Number(maintenance.started_at || 0) < now - MAINTENANCE_HEARTBEAT_MAX_AGE_MS)
  ) {
    return { available: false, reason: "maintenance_heartbeat" };
  }
  try {
    for (const row of keyVersions.results || []) piiKeyForVersion(env, row.pii_key_version);
  } catch {
    return { available: false, reason: "crypto_key_history" };
  }

  const settings = await env.DB.prepare(`
    SELECT privacy_policy_version, terms_version, subscription_terms_version
    FROM site_settings WHERE id = 1
  `).first();
  if (
    !isFinalPolicyVersion(settings?.privacy_policy_version) ||
    !isFinalPolicyVersion(settings?.terms_version) ||
    !policyReleaseVersionsMatch(settings.privacy_policy_version, settings.terms_version)
  ) {
    return { available: false, reason: "policy_versions" };
  }

  const placeholders = REQUIRED_COMMERCE_CONTROLS.map(() => "?").join(",");
  const controls = await env.DB.prepare(`
    SELECT control, evidence_ref FROM compliance_controls
    WHERE control IN (${placeholders})
      AND approved = 1
      AND length(trim(evidence_ref)) >= 8
      AND approved_at <= ?
      AND (expires_at IS NULL OR expires_at > ?)
  `).bind(...REQUIRED_COMMERCE_CONTROLS, now, operationalThrough).all();
  const approved = new Map((controls.results || []).map((row) => [row.control, row]));
  if (!REQUIRED_COMMERCE_CONTROLS.every((control) => {
    const evidence = String(approved.get(control)?.evidence_ref || "").trim();
    return control === "final_policies" ? evidence === configuredPolicyEvidenceRef(env) : evidence.length >= 8;
  })) {
    return { available: false, reason: "controls" };
  }

  const location = await env.DB.prepare(`
    SELECT id, display_name FROM retail_locations
    WHERE id = ? AND status = 'active' AND license_expires_at > ? AND delivery_permit_expires_at > ?
  `).bind(env.SOURCE_RETAIL_LOCATION_ID, operationalThrough, operationalThrough).first();
  if (!location) return { available: false, reason: "retail_location" };

  const employeeRefs = deliveryEmployeeRefs(env);
  const route = await env.DB.prepare(`
    SELECT zone.id, slot.id AS route_slot_id, slot.starts_at, slot.ends_at, slot.cutoff_at
    FROM delivery_zones zone
    JOIN delivery_route_slots slot ON slot.zone_id = zone.id
    JOIN retail_locations route_location ON route_location.id = zone.retail_location_id
    JOIN delivery_employee_eligibility_reviews employee ON employee.id = slot.employee_eligibility_id
    JOIN retail_location_authority_reviews license ON license.id = slot.retail_license_evidence_id
    JOIN retail_location_authority_reviews permit ON permit.id = slot.delivery_permit_evidence_id
    WHERE zone.retail_location_id = ? AND zone.status = 'active' AND zone.effective_at <= ?
      AND (zone.expires_at IS NULL OR zone.expires_at > ?)
      AND slot.ends_at <= ? AND slot.assigned_employee_ref IN (${employeeRefs.map(() => "?").join(",")})
      AND employee.employee_ref = slot.assigned_employee_ref AND employee.role IN ('owner', 'employee')
      AND employee.age_21_verified_at <= slot.starts_at
      AND employee.valid_from <= slot.starts_at AND employee.valid_through > slot.ends_at
      AND NOT EXISTS (SELECT 1 FROM delivery_employee_eligibility_revocations revoked
        WHERE revoked.eligibility_review_id = employee.id AND revoked.revoked_at <= slot.ends_at)
      AND license.retail_location_id = route_location.id AND license.authority_kind = 'retail_license'
      AND license.authority_ref = route_location.license_ref
      AND license.valid_from <= slot.starts_at AND license.valid_through > slot.ends_at
      AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
        WHERE revoked.authority_review_id = license.id AND revoked.revoked_at <= slot.ends_at)
      AND permit.retail_location_id = route_location.id AND permit.authority_kind = 'delivery_permit'
      AND permit.authority_ref = route_location.delivery_permit_ref
      AND permit.valid_from <= slot.starts_at AND permit.valid_through > slot.ends_at
      AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
        WHERE revoked.authority_review_id = permit.id AND revoked.revoked_at <= slot.ends_at)
      AND (
        (? IS NOT NULL AND EXISTS (
          SELECT 1 FROM delivery_route_reservations reservation
          WHERE reservation.checkout_id = ? AND reservation.slot_id = slot.id
            AND reservation.status IN ('held', 'confirmed')
        ))
        OR (
          slot.status = 'open' AND slot.cutoff_at >= ? AND slot.starts_at > ?
          AND (SELECT COUNT(*) FROM delivery_route_reservations reservation
            WHERE reservation.slot_id = slot.id AND reservation.status IN ('held', 'confirmed')) < slot.stop_capacity
        )
      )
    ORDER BY slot.starts_at LIMIT 1
  `).bind(
    location.id, now, operationalThrough, operationalThrough,
    ...employeeRefs, reservedCheckoutId, reservedCheckoutId,
    now + SESSION_TTL_MS + RESERVATION_GRACE_MS, now + SESSION_TTL_MS + RESERVATION_GRACE_MS
  ).first();
  if (!route) return { available: false, reason: "service_zone" };

  const saleable = await env.DB.prepare(`
    SELECT sku.sku
    FROM catalog_skus sku
    JOIN current_catalog_authority authority ON authority.sku = sku.sku AND authority.review_id = sku.authority_review_id
    JOIN catalog_prices price ON price.sku = sku.sku
      AND price.provider = ? AND price.mode = 'one_time' AND price.active = 1
      AND price.currency = 'usd' AND price.unit_amount > 0
    JOIN inventory_lots lot ON lot.sku = sku.sku AND (
      lot.quantity_available > 0 OR (
        ? IS NOT NULL AND EXISTS (
          SELECT 1 FROM inventory_reservations reservation
          JOIN checkout_lines line ON line.checkout_id = reservation.checkout_id AND line.sku = lot.sku
          WHERE reservation.checkout_id = ? AND reservation.lot_id = lot.id
            AND reservation.status = 'reserved' AND reservation.expires_at > ?
        )
      )
    )
      AND (lot.expires_at IS NULL OR lot.expires_at > ?)
    JOIN inventory_lot_receipts receipt ON receipt.lot_id = lot.id
    WHERE sku.active = 1 AND sku.authority_review_expires_at > ?
      AND sku.product_media_review_expires_at > ?
      AND length(trim(sku.marketing_authority_ref)) > 0
      AND length(trim(sku.product_media_ref)) >= 8
      AND length(trim(sku.distributor_sku)) > 0
      AND length(trim(lot.supplier_invoice_ref)) > 0
      AND length(trim(lot.lot_code)) > 0
    LIMIT 1
  `).bind(
    env.PAYMENT_PROVIDER, reservedCheckoutId, reservedCheckoutId, now,
    operationalThrough, operationalThrough, operationalThrough
  ).first();
  if (!saleable) return { available: false, reason: "catalog_inventory" };

  try {
    const incidentState = await env.DB.prepare(`
      SELECT (
        (SELECT COUNT(*) FROM orders WHERE status = 'paid_exception')
        + (SELECT COUNT(*) FROM waitlist_outbox
            WHERE status IN ('pending', 'sending') AND (attempts >= 3 OR created_at <= ?))
        + (SELECT COUNT(*) FROM commerce_outbox
            WHERE status IN ('pending', 'sending') AND (attempts >= 3 OR created_at <= ?))
        + (SELECT COUNT(*) FROM (
            SELECT orders.id, item.lot_id, SUM(item.quantity) AS allocated_quantity,
              COALESCE((SELECT SUM(movement.quantity) FROM inventory_custody_movements movement
                WHERE movement.order_id = orders.id AND movement.lot_id = item.lot_id
                  AND movement.from_bucket = 'allocated'), 0) AS resolved_quantity
            FROM orders
            JOIN deliveries delivery ON delivery.order_id = orders.id
            JOIN order_items item ON item.order_id = orders.id
            WHERE orders.status IN ('paid_exception', 'cancelled', 'refunded', 'disputed')
              AND delivery.status != 'delivered'
            GROUP BY orders.id, item.lot_id
            HAVING resolved_quantity < allocated_quantity))
        + (SELECT COUNT(*) FROM (
            SELECT incoming.order_id, incoming.lot_id, MIN(incoming.recorded_at) AS opened_at
            FROM inventory_custody_movements incoming
            WHERE incoming.to_bucket = 'quarantine'
              AND (SELECT COALESCE(SUM(prior.quantity), 0)
                FROM inventory_custody_movements prior
                WHERE prior.order_id = incoming.order_id AND prior.lot_id = incoming.lot_id
                  AND prior.to_bucket = 'quarantine'
                  AND (prior.recorded_at < incoming.recorded_at
                    OR (prior.recorded_at = incoming.recorded_at AND prior.id <= incoming.id)))
                > (SELECT COALESCE(SUM(outgoing.quantity), 0)
                  FROM inventory_custody_movements outgoing
                  WHERE outgoing.order_id = incoming.order_id AND outgoing.lot_id = incoming.lot_id
                    AND outgoing.from_bucket = 'quarantine')
            GROUP BY incoming.order_id, incoming.lot_id
            HAVING opened_at <= ?))
        + (SELECT COUNT(*) FROM inventory_lots
            WHERE quantity_available > 0 AND expires_at IS NOT NULL AND expires_at <= ?)
        + (SELECT COUNT(*) FROM inventory_lots lot
            WHERE lot.quantity_available > 0 AND NOT EXISTS (
              SELECT 1 FROM inventory_lot_receipts receipt WHERE receipt.lot_id = lot.id))
        + (SELECT COUNT(*) FROM checkout_attempts checkout
            LEFT JOIN checkout_exception_financials financial ON financial.checkout_id = checkout.id
            WHERE checkout.status IN ('paid_exception', 'refunded', 'disputed')
              AND NOT EXISTS (SELECT 1 FROM orders WHERE orders.checkout_id = checkout.id)
              AND (financial.checkout_id IS NULL OR financial.resolution_state NOT IN ('fully_refunded', 'dispute_lost')))
        + (SELECT COUNT(*) FROM checkout_attempts
            WHERE status = 'creating' AND provider_session_id IS NULL
              AND (provider_session_attempts > 0 OR provider_session_phase IN ('session_dispatching', 'session_ambiguous'))
              AND updated_at < ?)
        + (SELECT COUNT(*) FROM payment_events
            WHERE (status = 'failed' AND (attempts >= 24 OR error_code = 'webhook_attempts_exhausted' OR COALESCE(last_attempt_at, received_at) < ?))
              OR (status = 'processing' AND COALESCE(last_attempt_at, received_at) < ?)
              OR (status = 'received' AND received_at < ?))
        + (SELECT COUNT(*) FROM subscriptions WHERE status = 'active' AND collection_guarded != 1)
        + (SELECT COUNT(*) FROM subscriptions
            WHERE payment_provider = 'stripe' AND status = 'active' AND collection_guarded = 1
              AND cancel_at IS NULL AND (next_charge_at IS NULL OR next_charge_at <= ?)
              AND (renewal_scan_at IS NULL OR renewal_scan_at < ?))
        + (SELECT COUNT(*) FROM subscription_renewal_claims claim
            WHERE claim.status = 'paid_exception' AND claim.financial_status NOT IN ('refunded', 'resolved')
              AND NOT EXISTS (SELECT 1 FROM orders
                WHERE orders.provider_invoice_ref = claim.provider_invoice_ref
                  OR orders.provider_payment_ref = claim.provider_payment_ref))
        + (SELECT COUNT(*) FROM subscription_renewal_attempts
            WHERE status NOT IN ('fulfilled', 'voided', 'paid_exception') AND updated_at < ?)
        + (SELECT COUNT(*) FROM subscription_renewal_attempts
            WHERE status IN ('paid', 'materializing') AND updated_at < ?)
        + (SELECT COUNT(*) FROM delivery_route_reservations reservation
            JOIN delivery_route_slots slot ON slot.id = reservation.slot_id
            WHERE reservation.renewal_attempt_id IS NOT NULL AND reservation.status = 'held'
              AND slot.cutoff_at <= ?)
        + (SELECT COUNT(*) FROM deliveries delivery
            JOIN orders ON orders.id = delivery.order_id
            LEFT JOIN delivery_route_slots slot ON slot.id = delivery.route_slot_id
            WHERE orders.status IN ('paid_pending_review', 'scheduled', 'out_for_delivery', 'failed_delivery')
              AND ((delivery.status IN ('pending', 'scheduled') AND (slot.id IS NULL OR slot.ends_at <= ?))
                OR (delivery.status = 'out_for_delivery' AND slot.ends_at <= ?)
                OR delivery.status = 'failed'
                OR (delivery.status IN ('pending', 'scheduled') AND NOT EXISTS (
                  SELECT 1 FROM delivery_route_reservations reservation
                  WHERE reservation.delivery_id = delivery.id
                    AND reservation.order_id = delivery.order_id
                    AND reservation.slot_id = delivery.route_slot_id
                    AND reservation.status = 'confirmed'))))
        + (SELECT COUNT(*) FROM audit_events incident
            WHERE incident.action = 'notification.delivery_terminal'
              AND json_extract(incident.metadata_json, '$.queue') IN ('commerce', 'waitlist')
              AND NOT EXISTS (SELECT 1 FROM audit_events resolution
                WHERE resolution.id = 'notification:resolution:' || incident.object_ref
                  AND resolution.action = 'notification.delivery_resolved'))
        + (SELECT COUNT(*) FROM commerce_outbox outbox
            WHERE outbox.status = 'failed'
              AND NOT EXISTS (SELECT 1 FROM audit_events incident
                WHERE incident.id = 'notification:terminal:commerce:' || outbox.id
                  AND incident.action = 'notification.delivery_terminal'))
        + (SELECT COUNT(*) FROM waitlist_outbox outbox
            WHERE outbox.status = 'failed'
              AND NOT EXISTS (SELECT 1 FROM audit_events incident
                WHERE incident.id = 'notification:terminal:waitlist:' || outbox.id
                  AND incident.action = 'notification.delivery_terminal'))
        + (SELECT COUNT(*) FROM delivery_route_slots slot
            WHERE slot.status IN ('open', 'closed', 'in_progress')
              AND (SELECT COUNT(*) FROM delivery_route_reservations reservation
                WHERE reservation.slot_id = slot.id AND reservation.status IN ('held', 'confirmed')) > slot.stop_capacity)
        + (SELECT COUNT(*) FROM delivery_route_slots left_slot
            JOIN delivery_route_slots right_slot ON right_slot.id > left_slot.id
              AND right_slot.assigned_employee_ref = left_slot.assigned_employee_ref
              AND right_slot.status IN ('open', 'closed', 'in_progress')
              AND left_slot.status IN ('open', 'closed', 'in_progress')
              AND left_slot.starts_at < right_slot.ends_at AND left_slot.ends_at > right_slot.starts_at)
        + (SELECT COUNT(*) FROM delivery_route_slots slot
            JOIN delivery_zones zone ON zone.id = slot.zone_id
            JOIN retail_locations booked_location ON booked_location.id = zone.retail_location_id
            WHERE slot.status IN ('open', 'closed', 'in_progress')
              AND EXISTS (SELECT 1 FROM delivery_route_reservations reservation
                WHERE reservation.slot_id = slot.id AND reservation.status IN ('held', 'confirmed'))
              AND (zone.status != 'active'
                OR zone.effective_at > slot.starts_at
                OR (zone.expires_at IS NOT NULL AND zone.expires_at <= slot.ends_at)
                OR booked_location.status != 'active'
                OR booked_location.license_expires_at <= slot.ends_at
                OR booked_location.delivery_permit_expires_at <= slot.ends_at
                OR slot.assigned_employee_ref NOT IN (${employeeRefs.map(() => "?").join(",")})
                OR NOT EXISTS (
                  SELECT 1 FROM delivery_employee_eligibility_reviews employee
                  JOIN retail_location_authority_reviews license ON license.id = slot.retail_license_evidence_id
                  JOIN retail_location_authority_reviews permit ON permit.id = slot.delivery_permit_evidence_id
                  WHERE employee.id = slot.employee_eligibility_id
                    AND employee.employee_ref = slot.assigned_employee_ref AND employee.role IN ('owner', 'employee')
                    AND employee.age_21_verified_at <= slot.starts_at
                    AND employee.valid_from <= slot.starts_at AND employee.valid_through > slot.ends_at
                    AND NOT EXISTS (SELECT 1 FROM delivery_employee_eligibility_revocations revoked
                      WHERE revoked.eligibility_review_id = employee.id AND revoked.revoked_at <= slot.ends_at)
                    AND license.retail_location_id = booked_location.id AND license.authority_kind = 'retail_license'
                    AND license.authority_ref = booked_location.license_ref
                    AND license.valid_from <= slot.starts_at AND license.valid_through > slot.ends_at
                    AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
                      WHERE revoked.authority_review_id = license.id AND revoked.revoked_at <= slot.ends_at)
                    AND permit.retail_location_id = booked_location.id AND permit.authority_kind = 'delivery_permit'
                    AND permit.authority_ref = booked_location.delivery_permit_ref
                    AND permit.valid_from <= slot.starts_at AND permit.valid_through > slot.ends_at
                    AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
                      WHERE revoked.authority_review_id = permit.id AND revoked.revoked_at <= slot.ends_at))))
        + (SELECT COUNT(*) FROM delivery_route_reservations reservation
            WHERE reservation.status = 'held' AND reservation.hold_expires_at <= ?)
      ) AS commerce_blocking_incidents
    `).bind(
      now - 15 * 60 * 1000,
      now - 15 * 60 * 1000,
      now - 24 * 60 * 60 * 1000,
      now,
      now - 5 * 60 * 1000,
      now - 15 * 60 * 1000,
      now - 5 * 60 * 1000,
      now - 5 * 60 * 1000,
      now,
      now - 15 * 60 * 1000,
      now - 5 * 60 * 1000,
      now - 5 * 60 * 1000,
      now,
      now,
      now - 60 * 60 * 1000,
      ...employeeRefs,
      now
    ).first();
    if (Number(incidentState?.commerce_blocking_incidents || 0) > 0) {
      return { available: false, reason: "operational_incident" };
    }
  } catch {
    return { available: false, reason: "incident_state" };
  }

  return {
    available: true,
    reason: "ready",
    location,
    route,
    saleableSku: saleable.sku,
    operationalThrough,
    privacyPolicyVersion: settings.privacy_policy_version,
    termsVersion: settings.terms_version,
    subscriptionTermsVersion: settings.subscription_terms_version
  };
}

function deliveryEmployeeRefs(env) {
  const refs = String(env.DELIVERY_EMPLOYEE_REFS || "").split(",").map((value) => value.trim()).filter(Boolean);
  return refs.length && refs.every((ref) => /^[A-Za-z0-9._:-]{2,80}$/.test(ref)) ? refs : [];
}

export async function getSubscriptionState(env, commerce, now = Date.now(), validThrough = now, reservedCheckoutId = null) {
  if (!commerce?.available || env.SUBSCRIPTIONS_ENABLED !== "true") return { available: false, reason: "kill_switch" };
  if (!/^bpc_[A-Za-z0-9]+$/.test(String(env.STRIPE_BILLING_PORTAL_CONFIGURATION_ID || ""))) {
    return { available: false, reason: "portal_configuration" };
  }
  if (!isFinalPolicyVersion(commerce.subscriptionTermsVersion)) return { available: false, reason: "subscription_terms" };
  const control = await env.DB.prepare(`
    SELECT control FROM compliance_controls
    WHERE control = ? AND approved = 1 AND approved_at <= ?
      AND (expires_at IS NULL OR expires_at > ?)
  `).bind(SUBSCRIPTION_CONTROL, now, validThrough).first();
  if (!control) return { available: false, reason: "subscription_control" };
  const pricing = await env.DB.prepare(`
    SELECT sku.sku
    FROM catalog_skus sku
    JOIN current_catalog_authority authority ON authority.sku = sku.sku AND authority.review_id = sku.authority_review_id
    JOIN catalog_prices price ON price.sku = sku.sku
      AND price.provider = ? AND price.mode = 'subscription' AND price.active = 1
      AND price.currency = 'usd' AND price.unit_amount > 0
    JOIN inventory_lots lot ON lot.sku = sku.sku AND (
      lot.quantity_available > 0 OR (
        ? IS NOT NULL AND EXISTS (
          SELECT 1 FROM inventory_reservations reservation
          JOIN checkout_lines line ON line.checkout_id = reservation.checkout_id AND line.sku = lot.sku
          WHERE reservation.checkout_id = ? AND reservation.lot_id = lot.id
            AND reservation.status = 'reserved' AND reservation.expires_at > ?
        )
      )
    )
      AND (lot.expires_at IS NULL OR lot.expires_at > ?)
    JOIN inventory_lot_receipts receipt ON receipt.lot_id = lot.id
    WHERE sku.active = 1 AND sku.authority_review_expires_at > ?
      AND sku.product_media_review_expires_at > ?
      AND length(trim(sku.marketing_authority_ref)) > 0
      AND length(trim(sku.product_media_ref)) >= 8
      AND length(trim(sku.distributor_sku)) > 0
    LIMIT 1
  `).bind(
    env.PAYMENT_PROVIDER, reservedCheckoutId, reservedCheckoutId, now,
    validThrough, validThrough, validThrough
  ).first();
  const deliveryPrice = await env.DB.prepare(`
    SELECT id FROM delivery_zones
    WHERE retail_location_id = ? AND status = 'active' AND effective_at <= ?
      AND (expires_at IS NULL OR expires_at > ?)
      AND subscription_delivery_price_ref GLOB 'price_*'
    LIMIT 1
  `).bind(commerce.location.id, now, validThrough).first();
  if (!pricing || !deliveryPrice) return { available: false, reason: "subscription_pricing" };
  return {
    available: true,
    reason: "ready",
    cadenceDays: 30,
    termsVersion: commerce.subscriptionTermsVersion
  };
}

export async function createCheckoutFlow(input, env) {
  const now = Date.now();
  const commerce = await requireCommerce(env, now, now + FLOW_TTL_MS);
  const member = await activeMemberForInvite(input?.memberInvite, env, now);
  if (!member) {
    throw httpError(403, "member_invite_required", "Open checkout from your current Snus List member invite.");
  }
  const existingFlow = await env.DB.prepare(`
    SELECT id FROM checkout_flows WHERE member_id = ? AND status = 'active' AND expires_at > ? LIMIT 1
  `).bind(member.id, now).first();
  if (existingFlow) {
    throw httpError(409, "member_flow_active", "This membership already has a secure checkout open. Resume it or wait for it to expire.");
  }
  const id = crypto.randomUUID();
  const secret = randomToken();
  const secretHash = await sha256(secret);
  const expiresAt = now + FLOW_TTL_MS;
  try {
    await env.DB.prepare(`
      INSERT INTO checkout_flows (id, member_id, cookie_secret_hash, status, created_at, last_seen_at, expires_at)
      VALUES (?, ?, ?, 'active', ?, ?, ?)
    `).bind(id, member.id, secretHash, now, now, expiresAt).run();
  } catch (error) {
    if (/uq_checkout_member_active|checkout_flows\.member_id/i.test(String(error?.message || error))) {
      throw httpError(409, "member_flow_active", "This membership already has a secure checkout open. Resume it or wait for it to expire.");
    }
    throw error;
  }
  return jsonResponse({
    expiresAt,
    privacyPolicyVersion: commerce.privacyPolicyVersion,
    termsVersion: commerce.termsVersion
  }, 201, { "Set-Cookie": await flowCookie(id, secret, expiresAt, env) });
}

export async function memberInviteStatus(input, env) {
  const member = await activeMemberForInvite(input?.memberInvite, env, Date.now());
  return jsonResponse({ valid: Boolean(member) });
}

async function activeMemberForInvite(value, env, now) {
  const invite = String(value || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(invite)) return null;
  const inviteCodeHmac = await hmac(`member-invite:${invite}`, env.CHECKOUT_HMAC_KEY);
  return env.DB.prepare(`
    SELECT member.id
    FROM waitlist_members member, site_settings settings
    WHERE member.invite_code_hmac = ? AND member.status = 'active' AND member.confirmed_at IS NOT NULL
      AND member.postal_code GLOB '803[0-9][0-9]'
      AND member.invite_expires_at > ? AND member.consent_version = settings.marketing_consent_version
      AND settings.id = 1
    LIMIT 1
  `).bind(inviteCodeHmac, now).first();
}

export async function createDeliveryGrant(request, env) {
  const now = Date.now();
  const commerce = await requireCommerce(env, now, now + SESSION_TTL_MS);
  const flow = await requireFlow(request, env, now);
  const member = await requirePurchasingMember(flow, env, now);
  const details = validateDeliveryDetails(await readJson(request), commerce);
  let emailLookupHmac;
  try {
    emailLookupHmac = await hmac(details.email, lookupHmacKeyForVersion(env, member.lookup_key_version));
  } catch {
    throw httpError(503, "member_identity_unavailable", "Member checkout is temporarily unavailable during a privacy-key rotation.");
  }
  if (emailLookupHmac !== member.email_lookup_hmac) {
    throw httpError(403, "member_email_mismatch", "Use the email address confirmed for this Snus List membership.");
  }
  const inputDigest = await hmac(
    `delivery-input:${flow.id}:${JSON.stringify(details)}`,
    env.CHECKOUT_HMAC_KEY
  );
  const employeeRefs = deliveryEmployeeRefs(env);
  const reusableGrant = await env.DB.prepare(`
    SELECT grant.*, slot.starts_at AS route_starts_at, slot.ends_at AS route_ends_at
    FROM verification_grants grant
    JOIN delivery_route_slots slot ON slot.id = grant.route_slot_id
    JOIN delivery_zones route_zone ON route_zone.id = slot.zone_id AND route_zone.id = grant.zone_id
    JOIN retail_locations location ON location.id = route_zone.retail_location_id AND location.id = grant.retail_location_id
    JOIN delivery_employee_eligibility_reviews employee ON employee.id = slot.employee_eligibility_id
    JOIN retail_location_authority_reviews license ON license.id = slot.retail_license_evidence_id
    JOIN retail_location_authority_reviews permit ON permit.id = slot.delivery_permit_evidence_id
    WHERE grant.flow_id = ? AND grant.kind = 'delivery' AND grant.status = 'verified'
      AND grant.input_digest = ? AND grant.expires_at > ?
      AND slot.assigned_employee_ref IN (${employeeRefs.map(() => "?").join(",")})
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
    ORDER BY grant.verified_at DESC, grant.rowid DESC LIMIT 1
  `).bind(flow.id, inputDigest, now + SESSION_TTL_MS, ...employeeRefs).first();
  if (reusableGrant) {
    const verifiedDelivery = JSON.parse(await decryptText(
      reusableGrant.payload_cipher,
      reusableGrant.payload_iv,
      piiKeyForVersion(env, reusableGrant.payload_key_version),
      grantAad(flow.id, reusableGrant.id, "delivery")
    ));
    return jsonResponse(deliveryGrantResponse(
      normalizeProviderAddress(verifiedDelivery.address),
      reusableGrant,
      reusableGrant.expires_at
    ));
  }
  const reservedAttempt = await env.DB.prepare(`
    UPDATE checkout_flows
    SET delivery_provider_attempts = delivery_provider_attempts + 1
    WHERE id = ? AND member_id = ? AND status = 'active' AND expires_at > ?
      AND delivery_provider_attempts < ?
    RETURNING delivery_provider_attempts
  `).bind(flow.id, member.id, now, DELIVERY_PROVIDER_ATTEMPT_LIMIT).first();
  if (!reservedAttempt) {
    const currentFlow = await env.DB.prepare(`
      SELECT status, expires_at, delivery_provider_attempts FROM checkout_flows WHERE id = ? AND member_id = ?
    `).bind(flow.id, member.id).first();
    if (
      currentFlow?.status === "active" && Number(currentFlow.expires_at) > now &&
      Number(currentFlow.delivery_provider_attempts) >= DELIVERY_PROVIDER_ATTEMPT_LIMIT
    ) {
      throw httpError(429, "delivery_verification_limit", "Too many delivery-address verification attempts. Resume the verified address or wait for this secure checkout to expire.");
    }
    throw httpError(409, "checkout_flow_changed", "This secure checkout can no longer start delivery verification. Start again from your current member invite.");
  }
  const adapterResult = await callDeliveryAdapter(details, flow, env);
  if (adapterResult.verified !== true) throw httpError(422, "address_unverified", "We could not verify that delivery address.");
  const normalized = normalizeProviderAddress(adapterResult.normalizedAddress);

  const zone = await env.DB.prepare(`
    SELECT zone.id, zone.locality, zone.delivery_day, zone.order_cutoff, zone.delivery_fee_amount,
      zone.subscription_delivery_price_ref, zone.retail_location_id
    FROM delivery_zones zone
    JOIN retail_locations location ON location.id = zone.retail_location_id
    WHERE zone.postal_code = ? AND zone.status = 'active' AND zone.effective_at <= ?
      AND (zone.expires_at IS NULL OR zone.expires_at > ?)
      AND location.id = ? AND location.status = 'active'
      AND location.license_expires_at > ? AND location.delivery_permit_expires_at > ?
    ORDER BY zone.effective_at DESC LIMIT 1
  `).bind(
    normalized.postalCode, now, commerce.operationalThrough, commerce.location.id,
    commerce.operationalThrough, commerce.operationalThrough
  ).first();
  if (!zone) throw httpError(422, "outside_service_area", "That address is not in an active delivery route.");

  const grantId = crypto.randomUUID();
  const providerExpiresAt = Number(adapterResult.expiresAt);
  if (!Number.isFinite(providerExpiresAt)) {
    throw httpError(502, "delivery_grant_expiry_missing", "Address verification returned incomplete validity evidence. Try again.");
  }
  const expiresAt = Math.min(providerExpiresAt, flow.expires_at);
  if (expiresAt <= now + SESSION_TTL_MS) throw httpError(502, "delivery_grant_too_short", "Address verification did not remain valid long enough. Try again.");
  const routeSlots = await env.DB.prepare(`
    SELECT slot.id, slot.starts_at, slot.ends_at, slot.cutoff_at, slot.assigned_employee_ref
    FROM delivery_route_slots slot
    JOIN delivery_zones route_zone ON route_zone.id = slot.zone_id
    JOIN retail_locations location ON location.id = route_zone.retail_location_id
    JOIN delivery_employee_eligibility_reviews employee ON employee.id = slot.employee_eligibility_id
    JOIN retail_location_authority_reviews license ON license.id = slot.retail_license_evidence_id
    JOIN retail_location_authority_reviews permit ON permit.id = slot.delivery_permit_evidence_id
    WHERE slot.zone_id = ? AND slot.status = 'open'
      AND slot.cutoff_at >= ? AND slot.starts_at > ?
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
      AND (SELECT COUNT(*) FROM delivery_route_reservations reservation
        WHERE reservation.slot_id = slot.id AND reservation.status IN ('held', 'confirmed')) < slot.stop_capacity
    ORDER BY slot.starts_at LIMIT 12
  `).bind(zone.id, expiresAt + RESERVATION_GRACE_MS, expiresAt + RESERVATION_GRACE_MS).all();
  const eligibleEmployees = new Set(employeeRefs);
  const routeSlot = (routeSlots.results || []).find((slot) => eligibleEmployees.has(slot.assigned_employee_ref));
  if (!routeSlot) throw httpError(409, "route_capacity_unavailable", "No attended Boulder route has capacity inside this checkout window. Try again later.");
  const payload = { ...details, address: normalized };
  const encrypted = await encryptText(JSON.stringify(payload), env.PII_ENCRYPTION_KEY, grantAad(flow.id, grantId, "delivery"));
  const providerRef = boundedProviderRef(adapterResult.reference);
  await env.DB.batch([
    env.DB.prepare("UPDATE verification_grants SET status = 'expired' WHERE flow_id = ? AND kind = 'delivery' AND status IN ('pending', 'verified')")
      .bind(flow.id),
    env.DB.prepare(`
      INSERT INTO verification_grants (
        id, flow_id, kind, provider, provider_ref, status, zone_id, route_slot_id, payload_key_version, payload_cipher, payload_iv,
        result_digest, verified_at, expires_at, input_digest, delivery_locality, delivery_day, order_cutoff,
        delivery_fee_amount, subscription_delivery_price_ref, retail_location_id
      ) VALUES (?, ?, 'delivery', ?, ?, 'verified', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      grantId, flow.id, env.DELIVERY_VERIFICATION_PROVIDER, providerRef, zone.id, routeSlot.id,
      Number(env.PII_KEY_VERSION || 1), encrypted.cipher, encrypted.iv,
      await sha256(JSON.stringify({
        reference: providerRef,
        address: normalized,
        routeSlotId: routeSlot.id,
        deliveryFeeAmount: Number(zone.delivery_fee_amount),
        subscriptionDeliveryPriceRef: zone.subscription_delivery_price_ref || null
      })),
      now, expiresAt, inputDigest, zone.locality, zone.delivery_day, zone.order_cutoff,
      Number(zone.delivery_fee_amount), zone.subscription_delivery_price_ref || null, zone.retail_location_id
    ),
    env.DB.prepare("INSERT INTO consents (id, subject_ref, purpose, policy_version, granted_at) VALUES (?, ?, 'privacy_terms', ?, ?)")
      .bind(crypto.randomUUID(), flow.id, `${commerce.privacyPolicyVersion}|${commerce.termsVersion}`, now)
  ]);

  return jsonResponse(deliveryGrantResponse(normalized, {
    delivery_locality: zone.locality,
    delivery_day: zone.delivery_day,
    order_cutoff: zone.order_cutoff,
    route_starts_at: routeSlot.starts_at,
    route_ends_at: routeSlot.ends_at,
    delivery_fee_amount: zone.delivery_fee_amount
  }, expiresAt), 201);
}

function deliveryGrantResponse(normalizedAddress, grant, expiresAt) {
  return {
    verified: true,
    normalizedAddress,
    route: {
      locality: grant.delivery_locality,
      deliveryDay: grant.delivery_day,
      orderCutoff: grant.order_cutoff,
      scheduledStart: grant.route_starts_at,
      scheduledEnd: grant.route_ends_at,
      deliveryFeeAmount: grant.delivery_fee_amount,
      currency: "usd"
    },
    expiresAt: Number(expiresAt)
  };
}

export async function createAgeGrant(request, env) {
  const now = Date.now();
  const commerce = await requireCommerce(env, now, now + SESSION_TTL_MS);
  const flow = await requireFlow(request, env, now);
  await requirePurchasingMember(flow, env, now);
  const deliveryGrant = await env.DB.prepare(`
    SELECT id, payload_cipher, payload_iv, payload_key_version
    FROM verification_grants
    WHERE flow_id = ? AND kind = 'delivery' AND status = 'verified' AND expires_at > ?
    ORDER BY verified_at DESC, rowid DESC LIMIT 1
  `).bind(flow.id, now + SESSION_TTL_MS).first();
  if (!deliveryGrant?.payload_cipher || !deliveryGrant?.payload_iv) {
    throw httpError(428, "delivery_verification_required", "Verify the named recipient and delivery address before identity verification.");
  }
  const verifiedDelivery = JSON.parse(await decryptText(
    deliveryGrant.payload_cipher,
    deliveryGrant.payload_iv,
    piiKeyForVersion(env, deliveryGrant.payload_key_version),
    grantAad(flow.id, deliveryGrant.id, "delivery")
  ));
  const expectedRecipientName = String(verifiedDelivery.recipientName || "").trim().replace(/\s+/g, " ");
  if (expectedRecipientName.length < 2) throw httpError(428, "delivery_verification_required", "Verify the named recipient before identity verification.");
  const subjectBinding = await hmac(
    `age-subject:${flow.id}:${deliveryGrant.id}:${expectedRecipientName.toLowerCase()}`,
    env.CHECKOUT_HMAC_KEY
  );
  const intent = validateCart(await readJson(request));
  if (intent.mode === "subscription") {
    const subscription = await getSubscriptionState(env, commerce, now, now + SESSION_TTL_MS);
    if (!subscription.available || intent.subscriptionTermsVersion !== subscription.termsVersion) {
      throw httpError(409, "subscription_terms_changed", "Monthly renewal terms changed. Review the current terms before continuing.");
    }
  }
  const inputDigest = await hmac(
    `age-input:${flow.id}:${deliveryGrant.id}:${subjectBinding}:${JSON.stringify(intent)}`,
    env.CHECKOUT_HMAC_KEY
  );
  const pending = await env.DB.prepare(`
    SELECT provider_ref, expires_at, input_digest FROM verification_grants
    WHERE flow_id = ? AND kind = 'age' AND status = 'pending' AND expires_at > ?
    ORDER BY expires_at DESC LIMIT 1
  `).bind(flow.id, now).first();
  if (pending) {
    throw httpError(409, "age_verification_pending", "Your current identity verification is still processing. Check its status instead of starting another one.");
  }
  const stateToken = randomToken();
  const stateHash = await sha256(stateToken);
  const grantId = crypto.randomUUID();
  const dispatchProviderRef = `dispatch:${grantId}`;
  const dispatchExpiresAt = Math.min(Number(flow.expires_at), now + AGE_PROVIDER_DISPATCH_LEASE_MS);
  const encryptedIntent = await encryptText(
    JSON.stringify(intent),
    env.PII_ENCRYPTION_KEY,
    grantAad(flow.id, grantId, "age-intent")
  );
  const claim = await env.DB.prepare(`
    INSERT INTO verification_grants (
      id, flow_id, kind, provider, provider_ref, callback_state_hash, status,
      payload_key_version, payload_cipher, payload_iv, expires_at, delivery_grant_id,
      subject_binding_digest, input_digest
    )
    SELECT ?, flow.id, 'age', ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?
    FROM checkout_flows flow
    WHERE flow.id = ? AND flow.status = 'active' AND flow.expires_at > ?
      AND EXISTS (
        SELECT 1 FROM waitlist_members member, site_settings settings
        WHERE member.id = flow.member_id AND member.status = 'active'
          AND member.confirmed_at IS NOT NULL AND member.postal_code GLOB '803[0-9][0-9]'
          AND member.consent_version = settings.marketing_consent_version AND settings.id = 1
      )
      AND EXISTS (
        SELECT 1 FROM verification_grants delivery
        WHERE delivery.id = ? AND delivery.flow_id = flow.id AND delivery.kind = 'delivery'
          AND delivery.status = 'verified' AND delivery.expires_at > ?
      )
      AND NOT EXISTS (
        SELECT 1 FROM verification_grants active
        WHERE active.flow_id = flow.id AND active.kind = 'age'
          AND active.status = 'pending' AND active.expires_at > ?
      )
      AND (
        SELECT COUNT(*) FROM verification_grants attempted
        JOIN checkout_flows attempted_flow ON attempted_flow.id = attempted.flow_id
        WHERE attempted_flow.member_id = flow.member_id AND attempted.kind = 'age'
          AND attempted_flow.created_at > ?
      ) < ?
  `).bind(
    grantId,
    env.AGE_VERIFICATION_PROVIDER,
    dispatchProviderRef,
    stateHash,
    Number(env.PII_KEY_VERSION || 1),
    encryptedIntent.cipher,
    encryptedIntent.iv,
    dispatchExpiresAt,
    deliveryGrant.id,
    subjectBinding,
    inputDigest,
    flow.id,
    now,
    deliveryGrant.id,
    now + SESSION_TTL_MS,
    now,
    now - AGE_PROVIDER_MEMBER_WINDOW_MS,
    AGE_PROVIDER_ATTEMPT_LIMIT
  ).run();
  if (Number(claim.meta?.changes || 0) !== 1) {
    const state = await env.DB.prepare(`
      SELECT
        EXISTS (
          SELECT 1 FROM verification_grants
          WHERE flow_id = ? AND kind = 'age' AND status = 'pending' AND expires_at > ?
        ) AS pending,
        (
          SELECT COUNT(*) FROM verification_grants attempted
          JOIN checkout_flows attempted_flow ON attempted_flow.id = attempted.flow_id
          WHERE attempted.kind = 'age'
            AND attempted_flow.member_id = (SELECT member_id FROM checkout_flows WHERE id = ?)
            AND attempted_flow.created_at > ?
        ) AS attempts
    `).bind(flow.id, now, flow.id, now - AGE_PROVIDER_MEMBER_WINDOW_MS).first();
    if (Number(state?.pending || 0) === 1) {
      throw httpError(409, "age_verification_pending", "Your current identity verification is still processing. Check its status instead of starting another one.");
    }
    if (Number(state?.attempts || 0) >= AGE_PROVIDER_ATTEMPT_LIMIT) {
      throw httpError(429, "age_verification_limit", "Too many identity-verification attempts. Try again later or contact support.");
    }
    throw httpError(409, "checkout_flow_changed", "This secure checkout can no longer start identity verification. Start again from your current member invite.");
  }
  const publicOrigin = new URL(env.PUBLIC_ORIGIN).origin;
  let response;
  try {
    response = await fetch(env.AGE_VERIFICATION_PROVIDER_ENDPOINT, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.AGE_VERIFICATION_PROVIDER_SECRET}`,
        "Content-Type": "application/json",
        "Idempotency-Key": grantId
      },
      signal: AbortSignal.timeout(10_000),
      body: JSON.stringify({
        flowReference: flow.id,
        idempotencyKey: grantId,
        state: stateToken,
        expectedRecipientName,
        subjectBinding,
        returnUrl: `${publicOrigin}/?verification=complete#shop`,
        cancelUrl: `${publicOrigin}/?verification=cancelled#shop`,
        webhookUrl: `${publicOrigin}${API_PREFIX}/webhooks/age-verification`
      })
    });
  } catch {
    await env.DB.prepare(`
      UPDATE verification_grants SET failure_code = 'provider_dispatch_ambiguous'
      WHERE id = ? AND status = 'pending' AND provider_ref = ?
    `).bind(grantId, dispatchProviderRef).run();
    throw httpError(503, "age_provider_reconciliation_pending", "Identity verification is still being prepared. Check its status before trying again.");
  }
  let payload;
  try { payload = await readBoundedResponseJson(response); } catch { payload = {}; }
  if (!response.ok) {
    if (response.status >= 500) {
      await env.DB.prepare(`
        UPDATE verification_grants SET failure_code = ?
        WHERE id = ? AND status = 'pending' AND provider_ref = ?
      `).bind(`provider_http_${response.status}`, grantId, dispatchProviderRef).run();
      throw httpError(503, "age_provider_reconciliation_pending", "Identity verification is still being prepared. Check its status before trying again.");
    } else {
      await env.DB.prepare(`
        UPDATE verification_grants SET status = 'failed', failure_code = ?
        WHERE id = ? AND status = 'pending' AND provider_ref = ?
      `).bind(`provider_http_${response.status}`, grantId, dispatchProviderRef).run();
    }
    throw httpError(422, "age_provider_unavailable", "Identity verification could not be started.");
  }
  let providerUrl;
  let providerRef;
  let expiresAt;
  try {
    providerUrl = safeProviderRedirectUrl(payload.url, env.AGE_VERIFICATION_REDIRECT_ORIGINS);
    providerRef = boundedProviderRef(payload.reference);
    const providerExpiresAt = Number(payload.expiresAt);
    if (!Number.isFinite(providerExpiresAt) || providerExpiresAt <= now) {
      throw httpError(502, "age_intent_expiry_invalid", "Identity verification returned incomplete validity evidence. Try again.");
    }
    expiresAt = Math.min(providerExpiresAt, Number(flow.expires_at));
  } catch (error) {
    await env.DB.prepare(`
      UPDATE verification_grants SET failure_code = 'provider_response_invalid'
      WHERE id = ? AND status = 'pending' AND provider_ref = ?
    `).bind(grantId, dispatchProviderRef).run();
    throw httpError(503, "age_provider_reconciliation_pending", "Identity verification is still being prepared. Check its status before trying again.");
  }
  await env.DB.batch([
    env.DB.prepare(`
      UPDATE verification_grants SET provider_ref = ?, expires_at = ?, failure_code = NULL
      WHERE id = ? AND status = 'pending' AND provider_ref = ?
    `).bind(providerRef, expiresAt, grantId, dispatchProviderRef),
    env.DB.prepare(`
      UPDATE verification_grants SET status = 'expired'
      WHERE flow_id = ? AND kind = 'age' AND status = 'verified' AND id != ?
    `).bind(flow.id, grantId)
  ]);
  const stored = await env.DB.prepare(`
    SELECT provider_ref, status, expires_at FROM verification_grants WHERE id = ?
  `).bind(grantId).first();
  if (
    stored?.provider_ref !== providerRef || !["pending", "verified"].includes(stored?.status) ||
    Number(stored.expires_at || 0) <= now
  ) {
    throw httpError(503, "age_provider_reconciliation_pending", "Identity verification is still being prepared. Check its status before trying again.");
  }
  return jsonResponse({ url: providerUrl, expiresAt: Number(stored.expires_at) }, 201);
}

export async function handleAgeWebhook(request, env) {
  if (!env.AGE_VERIFICATION_WEBHOOK_SECRET) throw httpError(503, "webhook_unconfigured", "Webhook unavailable.");
  const rawBody = await readRawBody(request);
  const signature = request.headers.get("X-Snus-Signature");
  if (!await verifyRotatingTimedSignature(
    rawBody,
    signature,
    env.AGE_VERIFICATION_WEBHOOK_SECRET,
    env.AGE_VERIFICATION_WEBHOOK_SECRET_PREVIOUS,
    env.AGE_VERIFICATION_WEBHOOK_SECRET_PREVIOUS_EXPIRES_AT
  )) {
    throw httpError(400, "invalid_webhook_signature", "Invalid signature.");
  }
  let event;
  try { event = JSON.parse(rawBody); } catch { throw httpError(400, "invalid_json", "Invalid webhook payload."); }
  const providerRef = boundedProviderRef(event.providerRef);
  const stateHash = await sha256(String(event.state || ""));
  const grant = await env.DB.prepare(`
    SELECT grant.id, grant.flow_id, grant.provider_ref, grant.expires_at, grant.subject_binding_digest,
      flow.created_at AS flow_created_at, flow.expires_at AS flow_expires_at
    FROM verification_grants grant JOIN checkout_flows flow ON flow.id = grant.flow_id
    WHERE grant.kind = 'age' AND grant.provider = ? AND grant.callback_state_hash = ?
      AND (grant.provider_ref = ? OR grant.provider_ref = 'dispatch:' || grant.id)
  `).bind(env.AGE_VERIFICATION_PROVIDER, stateHash, providerRef).first();
  if (!grant) throw httpError(400, "unknown_verification", "Unknown verification event.");
  const now = Date.now();
  const providerVerifiedAt = Number(event.verifiedAt);
  const providerExpiresAt = Number(event.expiresAt);
  const timestampEvidenceValid = Number.isFinite(providerVerifiedAt)
    && providerVerifiedAt >= Number(grant.flow_created_at) - 5 * 60 * 1000
    && providerVerifiedAt <= now + 5 * 60 * 1000
    && Number.isFinite(providerExpiresAt);
  const verifiedExpiry = timestampEvidenceValid
    ? Math.min(providerExpiresAt, Number(grant.flow_expires_at || 0))
    : Number(grant.expires_at);
  const subjectEvidenceValid = event.subjectMatch === true
    && typeof event.subjectBinding === "string"
    && event.subjectBinding === grant.subject_binding_digest;
  const verified = event.status === "verified" && event.over21 === true && subjectEvidenceValid && timestampEvidenceValid
    && Number(grant.expires_at) > now && verifiedExpiry > now + SESSION_TTL_MS;
  await env.DB.prepare(`
    UPDATE verification_grants
    SET provider_ref = ?, status = ?, verified_at = ?, expires_at = ?, failure_code = ?, result_digest = ?
    WHERE id = ? AND status = 'pending'
  `).bind(
    providerRef,
    verified ? "verified" : "failed",
    verified ? providerVerifiedAt : null,
    verified ? verifiedExpiry : grant.expires_at,
    verified ? null : boundedCode(event.failureCode || "not_verified"),
    await sha256(rawBody),
    grant.id
  ).run();
  return jsonResponse({ received: true });
}

export async function checkoutFlowStatus(request, env) {
  const now = Date.now();
  const flow = await requireFlow(request, env, now);
  if (flow.status === "active") await requirePurchasingMember(flow, env, now);
  const grants = await env.DB.prepare(`
    SELECT grant.id, grant.kind, grant.status, grant.expires_at,
      grant.payload_cipher, grant.payload_iv, grant.payload_key_version,
      grant.delivery_locality AS locality, grant.delivery_day, grant.order_cutoff, grant.delivery_fee_amount,
      slot.starts_at AS route_starts_at, slot.ends_at AS route_ends_at
    FROM verification_grants grant
    LEFT JOIN delivery_route_slots slot ON slot.id = grant.route_slot_id
    WHERE grant.flow_id = ? AND grant.status IN ('pending', 'verified', 'failed', 'expired')
    ORDER BY grant.rowid DESC
  `).bind(flow.id).all();
  const latest = {};
  for (const grant of grants.results || []) if (!latest[grant.kind]) latest[grant.kind] = grant;
  const delivery = publicGrantStatus(latest.delivery, now);
  if (latest.delivery?.status === "verified" && latest.delivery.payload_cipher && latest.delivery.payload_iv) {
    const payload = JSON.parse(await decryptText(
      latest.delivery.payload_cipher,
      latest.delivery.payload_iv,
      piiKeyForVersion(env, latest.delivery.payload_key_version),
      grantAad(flow.id, latest.delivery.id, "delivery")
    ));
    delivery.normalizedAddress = normalizeProviderAddress(payload.address);
  }
  const age = publicGrantStatus(latest.age, now);
  let checkoutIntent = null;
  if (latest.age?.payload_cipher && latest.age.payload_iv && latest.age.payload_key_version) {
    checkoutIntent = JSON.parse(await decryptText(
      latest.age.payload_cipher,
      latest.age.payload_iv,
      piiKeyForVersion(env, latest.age.payload_key_version),
      grantAad(flow.id, latest.age.id, "age-intent")
    ));
  }
  const attempt = await findReservedCheckoutAttempt(flow.id, env, now);
  if (attempt) {
    const lines = await env.DB.prepare(`
      SELECT sku, quantity FROM checkout_lines WHERE checkout_id = ? ORDER BY sku
    `).bind(attempt.id).all();
    checkoutIntent = {
      mode: attempt.mode,
      items: (lines.results || []).map((line) => ({ sku: line.sku, quantity: Number(line.quantity) })),
      recurringConsent: attempt.mode === "subscription" && Number(attempt.recurring_consent_at || 0) > 0,
      subscriptionTermsVersion: attempt.mode === "subscription" ? attempt.subscription_terms_version : null
    };
  }
  return jsonResponse({
    flowStatus: flow.status,
    delivery,
    age,
    checkoutIntent,
    payment: { state: publicPaymentState(attempt) }
  });
}

export async function storefrontCheckoutContext(request, env, now = Date.now()) {
  let flow;
  try {
    flow = await requireFlow(request, env, now);
  } catch (error) {
    if (Number(error?.status) === 401) return null;
    throw error;
  }
  const attempt = await findReservedCheckoutAttempt(flow.id, env, now);
  return attempt ? { checkoutId: attempt.id, mode: attempt.mode } : null;
}

export async function hasAuthenticCheckoutFlowCookie(request, env, now = Date.now()) {
  return Boolean(await authenticFlowCookie(request, env, now));
}

export async function createPaymentSession(request, env) {
  const now = Date.now();
  const flow = await requireFlow(request, env, now);
  if (flow.status === "active") await requirePurchasingMember(flow, env, now);
  const idempotencyKey = request.headers.get("Idempotency-Key") || "";
  if (!/^[A-Za-z0-9._:-]{16,200}$/.test(idempotencyKey)) throw httpError(400, "idempotency_key_required", "Refresh your cart and try again.");
  const cart = validateCart(await readJson(request));
  const idempotencyHash = await hmac(`${flow.id}:${idempotencyKey}`, env.CHECKOUT_HMAC_KEY);
  let attempt = await env.DB.prepare("SELECT * FROM checkout_attempts WHERE idempotency_hash = ?").bind(idempotencyHash).first();
  if (!attempt) attempt = await findReservedCheckoutAttempt(flow.id, env, now);
  if (attempt && attempt.mode !== cart.mode) throw httpError(409, "idempotency_conflict", "Your checkout option changed. Refresh it and try again.");
  if (attempt && Number(attempt.expires_at || 0) <= now) throw httpError(409, "checkout_attempt_expired", "This checkout attempt expired. Start again.");
  let persistedCatalog = null;
  if (attempt) {
    await assertPersistedCartAuthorization(attempt.id, env, Math.max(Number(attempt.expires_at), now + DELIVERY_OPERATING_HORIZON_MS));
    persistedCatalog = await loadPersistedCart(attempt.id, cart.items, env);
    if (attempt.mode === "subscription" && attempt.subscription_terms_version !== cart.subscriptionTermsVersion) {
      throw httpError(409, "idempotency_conflict", "Your checkout option changed. Refresh it and try again.");
    }
    if (attempt.status === "created" && attempt.provider_session_url) {
      return jsonResponse({ url: attempt.provider_session_url, expiresAt: attempt.expires_at }, 200);
    }
    if (attempt.status !== "creating") throw httpError(409, "checkout_attempt_closed", "Start a new checkout attempt.");
    if (attempt.provider_session_request && attempt.provider_session_idempotency_key && attempt.provider_customer_ref) {
      const session = await dispatchPreparedPaymentSession(attempt.id, env, { actorRef: "payment:checkout" });
      return jsonResponse({ url: session.url, expiresAt: session.expiresAt }, 200);
    }
    if (attempt.provider_session_phase === "session_ambiguous") {
      throw httpError(503, "checkout_manual_reconciliation_required", "This payment session requires operator review. Do not start another payment.");
    }
  }
  const sessionExpiresAt = attempt ? Number(attempt.expires_at) : now + SESSION_TTL_MS;
  const commerce = await requireCommerce(env, now, sessionExpiresAt, attempt?.id || null);
  const subscriptionState = cart.mode === "subscription"
    ? await getSubscriptionState(env, commerce, now, sessionExpiresAt, attempt?.id || null)
    : { available: false };
  if (cart.mode === "subscription" && !subscriptionState.available) {
    throw httpError(409, "subscription_unavailable", "Monthly renewal is not available for this checkout.");
  }
  if (cart.mode === "subscription" && cart.subscriptionTermsVersion !== subscriptionState.termsVersion) {
    throw httpError(409, "subscription_terms_changed", "The monthly renewal terms changed. Refresh and review them again.");
  }
  const grants = await requireVerifiedGrants(flow.id, env, sessionExpiresAt, commerce.operationalThrough);
  if (cart.mode === "subscription" && !/^price_[A-Za-z0-9]+$/.test(String(grants.delivery.subscription_delivery_price_ref || ""))) {
    throw httpError(409, "subscription_route_unavailable", "Monthly renewal is not available on this delivery route.");
  }
  const delivery = JSON.parse(await decryptText(
    grants.delivery.payload_cipher,
    grants.delivery.payload_iv,
    piiKeyForVersion(env, grants.delivery.payload_key_version),
    grantAad(flow.id, grants.delivery.id, "delivery")
  ));
  const deliveryAmount = Number(grants.delivery.delivery_fee_amount || 0);
  const catalog = attempt
    ? persistedCatalog
    : await loadServerCart(cart.items, cart.mode, env, commerce.operationalThrough);
  const promotion = attempt?.promotion_id ? {
    id: attempt.promotion_id,
    code: attempt.promotion_code,
    stripeCouponRef: attempt.promotion_coupon_ref,
    configurationDigest: attempt.promotion_config_digest,
    discountAmount: Number(attempt.discount_amount)
  } : attempt || cart.mode === "subscription" ? null : await resolveAutomaticOffer(catalog, env, now, sessionExpiresAt);
  const subtotalAmount = catalog.reduce((sum, line) => sum + line.unitAmount * line.quantity, 0);
  const discountAmount = Number(promotion?.discountAmount || 0);
  const totalAmount = subtotalAmount - discountAmount + deliveryAmount;
  const fingerprint = await sha256(JSON.stringify({
    mode: cart.mode,
    items: cart.items,
    promotionId: promotion?.id || null,
    promotionConfigurationDigest: promotion?.configurationDigest || null,
    subscriptionTermsVersion: cart.subscriptionTermsVersion,
    ageGrantId: grants.age.id,
    deliveryGrantId: grants.delivery.id,
    deliveryZoneId: grants.delivery.zone_id,
    routeSlotId: grants.delivery.route_slot_id,
    privacyPolicyVersion: commerce.privacyPolicyVersion,
    termsVersion: commerce.termsVersion
  }));
  if (attempt && attempt.request_fingerprint !== fingerprint) throw httpError(409, "idempotency_conflict", "Your cart or offer changed. Refresh it and try again.");
  if (attempt && (
    attempt.subtotal_amount !== subtotalAmount ||
    attempt.discount_amount !== discountAmount ||
    attempt.delivery_amount !== deliveryAmount ||
    attempt.total_amount !== totalAmount
  )) throw httpError(409, "checkout_attempt_changed", "The checkout details changed. Start again.");

  if (!attempt) {
    const otherMemberAttempt = await env.DB.prepare(`
      SELECT id FROM checkout_attempts
      WHERE member_id = ? AND status IN ('creating', 'created')
      LIMIT 1
    `).bind(flow.member_id).first();
    if (otherMemberAttempt) {
      throw httpError(409, "member_checkout_active", "This membership already has a payment checkout in progress. Resume it or wait for payment reconciliation to finish.");
    }
    attempt = {
      id: crypto.randomUUID(),
      member_id: flow.member_id,
      flow_id: flow.id,
      age_grant_id: grants.age.id,
      delivery_grant_id: grants.delivery.id,
      delivery_zone_id: grants.delivery.zone_id,
      route_slot_id: grants.delivery.route_slot_id,
      retail_location_id: grants.delivery.retail_location_id,
      idempotency_hash: idempotencyHash,
      request_fingerprint: fingerprint,
      status: "creating",
      created_at: now,
      expires_at: sessionExpiresAt
    };
    const statements = [env.DB.prepare(`
      INSERT INTO checkout_attempts (
        id, member_id, flow_id, age_grant_id, delivery_grant_id, delivery_zone_id, route_slot_id, retail_location_id,
        idempotency_hash, request_fingerprint, promotion_id, promotion_code, promotion_coupon_ref,
        promotion_config_digest, recurring_consent_at, subscription_terms_version, payment_provider, status, mode,
        subtotal_amount, discount_amount, delivery_amount, tax_amount, total_amount, currency,
        privacy_policy_version, terms_version, created_at, updated_at, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'creating', ?, ?, ?, ?, 0, ?, 'usd', ?, ?, ?, ?, ?)
    `).bind(
      attempt.id, flow.member_id, flow.id, grants.age.id, grants.delivery.id, grants.delivery.zone_id, grants.delivery.route_slot_id, grants.delivery.retail_location_id,
      idempotencyHash, fingerprint, promotion?.id || null, promotion?.code || null, promotion?.stripeCouponRef || null,
      promotion?.configurationDigest || null, cart.mode === "subscription" ? now : null, cart.subscriptionTermsVersion,
      env.PAYMENT_PROVIDER, cart.mode, subtotalAmount, discountAmount,
      deliveryAmount, totalAmount,
      commerce.privacyPolicyVersion, commerce.termsVersion, now, now, sessionExpiresAt
    ), env.DB.prepare(`
      INSERT INTO delivery_route_reservations (
        id, slot_id, checkout_id, status, hold_expires_at, created_at, updated_at
      ) VALUES (?, ?, ?, 'held', ?, ?, ?)
    `).bind(
      crypto.randomUUID(), grants.delivery.route_slot_id, attempt.id,
      sessionExpiresAt + RESERVATION_GRACE_MS, now, now
    )];
    for (const line of catalog) {
      statements.push(env.DB.prepare(`
        INSERT INTO checkout_lines (checkout_id, sku, quantity, unit_amount, price_ref) VALUES (?, ?, ?, ?, ?)
      `).bind(attempt.id, line.sku, line.quantity, line.unitAmount, line.priceRef));
      for (const allocation of line.allocations) {
        statements.push(env.DB.prepare(`
          INSERT INTO inventory_reservations (id, checkout_id, lot_id, quantity, status, created_at, expires_at)
          VALUES (?, ?, ?, ?, 'reserved', ?, ?)
        `).bind(crypto.randomUUID(), attempt.id, allocation.lotId, allocation.quantity, now, sessionExpiresAt + RESERVATION_GRACE_MS));
      }
    }
    if (cart.mode === "subscription") {
      statements.push(env.DB.prepare(`
        INSERT INTO consents (id, subject_ref, purpose, policy_version, granted_at)
        VALUES (?, ?, 'recurring_charge', ?, ?)
      `).bind(crypto.randomUUID(), flow.id, cart.subscriptionTermsVersion, now));
    }
    try {
      await env.DB.batch(statements);
    } catch (error) {
      const message = String(error?.message || error);
      if (/inventory_unavailable/i.test(message)) {
        throw httpError(409, "inventory_changed", "An item just sold out. Refresh your cart.");
      }
      if (/route_capacity_unavailable/i.test(message)) {
        throw httpError(409, "route_capacity_unavailable", "That attended route just filled. Verify the delivery address again for another route.");
      }
      if (/route_compliance_evidence_unavailable/i.test(message)) {
        throw httpError(409, "route_compliance_evidence_unavailable", "That attended route's employee, retail-license, or delivery-permit evidence changed. Verify the delivery address again.");
      }
      if (/uq_checkout_member_payable|checkout_attempts\.member_id/i.test(message)) {
        throw httpError(409, "member_checkout_active", "This membership already has a payment checkout in progress. Resume it or wait for payment reconciliation to finish.");
      }
      if (!/checkout_attempts\.flow_id|uq_checkout_flow/i.test(message)) throw error;
      const winningAttempt = await findReservedCheckoutAttempt(flow.id, env, now);
      if (!winningAttempt) throw error;
      await assertPersistedCartAuthorization(winningAttempt.id, env, Math.max(Number(winningAttempt.expires_at), now + DELIVERY_OPERATING_HORIZON_MS));
      await loadPersistedCart(winningAttempt.id, cart.items, env);
      if (
        winningAttempt.mode !== cart.mode ||
        Number(winningAttempt.expires_at || 0) <= now ||
        winningAttempt.request_fingerprint !== fingerprint ||
        Number(winningAttempt.subtotal_amount) !== subtotalAmount ||
        Number(winningAttempt.discount_amount) !== discountAmount ||
        Number(winningAttempt.delivery_amount) !== deliveryAmount ||
        Number(winningAttempt.total_amount) !== totalAmount ||
        (winningAttempt.mode === "subscription" && winningAttempt.subscription_terms_version !== cart.subscriptionTermsVersion)
      ) {
        throw httpError(409, "idempotency_conflict", "Your cart or checkout option changed. Refresh it and try again.");
      }
      if (winningAttempt.status === "created" && winningAttempt.provider_session_url) {
        return jsonResponse({ url: winningAttempt.provider_session_url, expiresAt: winningAttempt.expires_at }, 200);
      }
      if (winningAttempt.status !== "creating") throw httpError(409, "checkout_attempt_closed", "Start a new checkout attempt.");
      if (winningAttempt.provider_session_phase === "session_ambiguous") {
        throw httpError(503, "checkout_manual_reconciliation_required", "This payment session requires operator review. Do not start another payment.");
      }
      attempt = winningAttempt;
    }
  }

  const adapter = paymentAdapter(env);
  attempt = await env.DB.prepare("SELECT * FROM checkout_attempts WHERE id = ?").bind(attempt.id).first();
  let prepared;
  if (attempt.provider_session_request && attempt.provider_session_idempotency_key && attempt.provider_customer_ref) {
    prepared = preparedSessionFromAttempt(attempt);
  } else {
    const preparationStartedAt = Date.now();
    const preparationClaim = await env.DB.prepare(`
      UPDATE checkout_attempts
      SET provider_session_phase = 'session_preparing', provider_last_error_code = NULL, updated_at = ?
      WHERE id = ? AND status = 'creating' AND provider_session_request IS NULL
        AND (
          provider_session_phase = 'not_prepared' OR
          (provider_session_phase = 'session_preparing' AND updated_at < ?)
        )
      RETURNING id
    `).bind(preparationStartedAt, attempt.id, preparationStartedAt - PROVIDER_SESSION_CLAIM_LEASE_MS).first();
    if (!preparationClaim) {
      throw httpError(503, "checkout_reconciliation_pending", "The payment session is already being prepared. Retry this checkout shortly.");
    }
    try {
      prepared = await adapter.prepareSession({
        checkoutId: attempt.id,
        flowId: flow.id,
        providerIdempotencyKey: attempt.idempotency_hash,
        publicOrigin: new URL(env.PUBLIC_ORIGIN).origin,
        expiresAt: Number(attempt.expires_at),
        delivery,
        deliveryAmount,
        subtotalAmount,
        discountAmount,
        promotionCouponRef: promotion?.stripeCouponRef || null,
        mode: cart.mode,
        subscriptionTermsVersion: cart.subscriptionTermsVersion,
        subscriptionDeliveryPriceRef: grants.delivery.subscription_delivery_price_ref,
        lines: catalog
      });
    } catch (error) {
      const reconcile = Boolean(error?.retryable || error?.ambiguous);
      if (reconcile) {
        await env.DB.prepare(`
          UPDATE checkout_attempts
          SET provider_session_phase = 'not_prepared', provider_last_error_code = ?, updated_at = ?
          WHERE id = ? AND status = 'creating' AND provider_session_phase = 'session_preparing'
            AND provider_session_request IS NULL AND updated_at = ?
        `).bind(boundedCode(error?.code || "provider_preparation_failed"), Date.now(), attempt.id, preparationStartedAt).run();
        throw httpError(503, "checkout_reconciliation_pending", "The payment session is still being prepared. Retry this checkout; no second customer or session will be created.");
      }
      const failedAt = Date.now();
      const errorCode = boundedCode(error?.code || "provider_preparation_failed");
      await env.DB.batch([
        env.DB.prepare(`
          UPDATE checkout_attempts
          SET status = 'failed', provider_session_phase = 'not_prepared', provider_last_error_code = ?, updated_at = ?
          WHERE id = ? AND status = 'creating' AND provider_session_phase = 'session_preparing'
            AND provider_session_request IS NULL AND provider_session_attempts = 0 AND updated_at = ?
        `).bind(errorCode, failedAt, attempt.id, preparationStartedAt),
        env.DB.prepare(`
          UPDATE inventory_reservations SET status = 'released', released_at = ?
          WHERE checkout_id = ? AND status = 'reserved' AND EXISTS (
            SELECT 1 FROM checkout_attempts
            WHERE id = ? AND status = 'failed' AND provider_last_error_code = ? AND updated_at = ?
          )
        `).bind(failedAt, attempt.id, attempt.id, errorCode, failedAt),
        env.DB.prepare(`
          UPDATE delivery_route_reservations SET status = 'released', updated_at = ?
          WHERE checkout_id = ? AND status = 'held' AND EXISTS (
            SELECT 1 FROM checkout_attempts
            WHERE id = ? AND status = 'failed' AND provider_last_error_code = ? AND updated_at = ?
          )
        `).bind(failedAt, attempt.id, attempt.id, errorCode, failedAt),
        env.DB.prepare(`
          UPDATE checkout_flows SET status = 'cancelled', last_seen_at = ?
          WHERE id = ? AND status = 'active' AND EXISTS (
            SELECT 1 FROM checkout_attempts
            WHERE id = ? AND status = 'failed' AND provider_last_error_code = ? AND updated_at = ?
          )
        `).bind(failedAt, flow.id, attempt.id, errorCode, failedAt)
      ]);
      throw httpError(502, error?.code || "payment_session_failed", "The payment provider rejected this checkout. No payment was made.");
    }
    try {
      await env.DB.prepare(`
        UPDATE checkout_attempts
        SET provider_customer_ref = ?, provider_session_request = ?, provider_session_idempotency_key = ?,
          provider_session_phase = 'session_ready', provider_last_error_code = NULL, updated_at = ?
        WHERE id = ? AND status = 'creating' AND provider_session_phase = 'session_preparing'
          AND provider_session_request IS NULL AND updated_at = ?
      `).bind(
        prepared.customerRef, prepared.requestBody, prepared.idempotencyKey, Date.now(), attempt.id, preparationStartedAt
      ).run();
      attempt = await env.DB.prepare("SELECT * FROM checkout_attempts WHERE id = ?").bind(attempt.id).first();
      if (!attempt?.provider_session_request || !attempt?.provider_session_idempotency_key || !attempt?.provider_customer_ref) {
        throw codedError("checkout_provider_snapshot_missing");
      }
      prepared = preparedSessionFromAttempt(attempt);
    } catch {
      throw httpError(503, "checkout_reconciliation_pending", "The payment session is still being prepared. Retry this checkout; no second customer or session will be created.");
    }
  }

  const session = await dispatchPreparedPaymentSession(attempt.id, env, { actorRef: "payment:checkout" });
  return jsonResponse({ url: session.url, expiresAt: session.expiresAt }, 201);
}

function preparedSessionFromAttempt(attempt) {
  return {
    provider: "stripe",
    checkoutId: attempt.id,
    flowId: attempt.flow_id,
    mode: attempt.mode,
    customerRef: attempt.provider_customer_ref,
    requestBody: attempt.provider_session_request,
    idempotencyKey: attempt.provider_session_idempotency_key,
    requestedExpiresAt: Number(attempt.expires_at),
    subtotalAmount: Number(attempt.subtotal_amount),
    discountAmount: Number(attempt.discount_amount),
    deliveryAmount: Number(attempt.delivery_amount)
  };
}

async function findReservedCheckoutAttempt(flowId, env, now) {
  return env.DB.prepare(`
    SELECT checkout.*
    FROM checkout_attempts checkout
    WHERE checkout.flow_id = ?
      AND checkout.status IN ('creating', 'created')
      AND checkout.expires_at > ?
      AND EXISTS (
        SELECT 1 FROM inventory_reservations reservation
        WHERE reservation.checkout_id = checkout.id
          AND reservation.status = 'reserved'
          AND reservation.expires_at > ?
      )
    ORDER BY checkout.created_at DESC, checkout.rowid DESC
    LIMIT 1
  `).bind(flowId, now, now).first();
}

function publicPaymentState(attempt) {
  if (!attempt) return "not_started";
  if (attempt.status === "created" && attempt.provider_session_url) return "resumable";
  if (
    attempt.status === "created" ||
    attempt.provider_session_phase === "session_dispatching" ||
    attempt.provider_session_phase === "session_ambiguous"
  ) return "reconciling";
  return "preparing";
}

export async function retryAmbiguousPaymentSession(env, checkoutId) {
  const attempt = await env.DB.prepare("SELECT * FROM checkout_attempts WHERE id = ?").bind(checkoutId).first();
  if (!attempt || attempt.status !== "creating" || attempt.provider_session_id) {
    throw httpError(409, "checkout_recovery_closed", "That checkout no longer needs provider-session recovery.");
  }
  if (!attempt.provider_session_request || !attempt.provider_session_idempotency_key || !attempt.provider_customer_ref) {
    throw httpError(409, "checkout_recovery_manual_lookup", "This legacy checkout has no saved provider request. Reconcile it in Stripe using the full checkout lookup reference.");
  }
  await assertPersistedCartAuthorization(
    attempt.id,
    env,
    Math.max(Number(attempt.expires_at), Date.now() + DELIVERY_OPERATING_HORIZON_MS)
  );
  const session = await dispatchPreparedPaymentSession(checkoutId, env, {
    actorRef: "operator:route-desk",
    operatorInitiated: true
  });
  return {
    checkoutId,
    reference: publicOrderReference(checkoutId),
    providerSessionRef: session.sessionId,
    expiresAt: session.expiresAt
  };
}

async function dispatchPreparedPaymentSession(checkoutId, env, options = {}) {
  const attempt = await env.DB.prepare("SELECT * FROM checkout_attempts WHERE id = ?").bind(checkoutId).first();
  if (!attempt || attempt.status !== "creating" || attempt.provider_session_id) {
    if (attempt?.status === "created" && attempt.provider_session_url) {
      return {
        sessionId: attempt.provider_session_id,
        url: attempt.provider_session_url,
        expiresAt: Number(attempt.expires_at)
      };
    }
    throw httpError(409, "checkout_recovery_closed", "That checkout no longer needs provider-session recovery.");
  }
  await assertPersistedCartAuthorization(
    attempt.id,
    env,
    Math.max(Number(attempt.expires_at), Date.now() + DELIVERY_OPERATING_HORIZON_MS)
  );
  const prepared = preparedSessionFromAttempt(attempt);
  const claimAt = Date.now();
  const staleDispatch = attempt.provider_session_phase === "session_dispatching"
    && Number(attempt.updated_at || 0) < claimAt - PROVIDER_SESSION_CLAIM_LEASE_MS;
  if (!["session_ready", "session_ambiguous"].includes(attempt.provider_session_phase) && !staleDispatch) {
    throw httpError(503, "checkout_reconciliation_pending", "The payment session is already being reconciled. Retry shortly.");
  }
  const hadPriorAmbiguity = Number(attempt.provider_session_ambiguous || 0) === 1
    || attempt.provider_session_phase === "session_ambiguous"
    || staleDispatch;
  const claimed = await env.DB.prepare(`
    UPDATE checkout_attempts
    SET provider_session_phase = 'session_dispatching',
      provider_session_attempts = provider_session_attempts + 1,
      provider_last_error_code = NULL, updated_at = ?
    WHERE id = ? AND status = 'creating' AND provider_session_id IS NULL
      AND provider_session_attempts < 100
      AND provider_session_phase = ? AND updated_at = ?
      AND provider_session_request = ? AND provider_session_idempotency_key = ?
    RETURNING provider_session_attempts
  `).bind(
    claimAt, checkoutId, attempt.provider_session_phase, attempt.updated_at,
    prepared.requestBody, prepared.idempotencyKey
  ).first();
  if (!claimed) {
    console.error("checkout_session_claim_failed", checkoutId, boundedCode(attempt.provider_session_phase), Number(attempt.provider_session_attempts || 0));
    const raced = await env.DB.prepare("SELECT status, provider_session_id, provider_session_url, expires_at FROM checkout_attempts WHERE id = ?")
      .bind(checkoutId).first();
    if (raced?.status === "created" && raced.provider_session_url) {
      return { sessionId: raced.provider_session_id, url: raced.provider_session_url, expiresAt: Number(raced.expires_at) };
    }
    throw httpError(503, "checkout_reconciliation_pending", "The payment session is already being reconciled. Retry shortly.");
  }
  const sessionAttempt = Number(claimed.provider_session_attempts);
  if (options.operatorInitiated) {
    await env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      VALUES (?, ?, 'checkout.provider_session_replay_requested', 'checkout', ?, ?, ?)
    `).bind(
      crypto.randomUUID(), options.actorRef || "operator:route-desk", checkoutId,
      JSON.stringify({ sessionAttempt, previousPhase: attempt.provider_session_phase }), claimAt
    ).run();
  }

  let session;
  try {
    session = await paymentAdapter(env).dispatchSession(prepared);
  } catch (error) {
    const failedAt = Date.now();
    const errorCode = boundedCode(error?.code || "provider_session_failed");
    console.error("checkout_session_dispatch_failed", checkoutId, errorCode);
    if (error?.ambiguous || hadPriorAmbiguity) {
      await env.DB.batch([
        env.DB.prepare(`
          UPDATE checkout_attempts
          SET provider_session_phase = 'session_ambiguous', provider_session_ambiguous = 1,
            provider_last_error_code = ?, updated_at = ?
          WHERE id = ? AND status = 'creating' AND provider_session_id IS NULL
            AND provider_session_phase = 'session_dispatching' AND provider_session_attempts = ?
        `).bind(errorCode, failedAt, checkoutId, sessionAttempt),
        env.DB.prepare(`
          INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
          SELECT ?, ?, 'checkout.provider_session_ambiguous', 'checkout', ?, ?, ?
          WHERE EXISTS (
            SELECT 1 FROM checkout_attempts
            WHERE id = ? AND status = 'creating' AND provider_session_phase = 'session_ambiguous'
              AND provider_session_attempts = ?
          ) AND NOT EXISTS (
            SELECT 1 FROM audit_events
            WHERE action = 'checkout.provider_session_ambiguous' AND object_type = 'checkout' AND object_ref = ?
          )
        `).bind(
          crypto.randomUUID(), options.actorRef || "payment:checkout", checkoutId,
          JSON.stringify({ errorCode, sessionAttempts: sessionAttempt }), failedAt,
          checkoutId, sessionAttempt, checkoutId
        )
      ]);
      throw httpError(503, "checkout_reconciliation_pending", "The payment session has an uncertain provider result. The exact saved request remains quarantined for recovery.");
    }
    if (error?.retryable) {
      await env.DB.prepare(`
        UPDATE checkout_attempts
        SET provider_session_phase = 'session_ready', provider_session_ambiguous = 0,
          provider_last_error_code = ?, updated_at = ?
        WHERE id = ? AND status = 'creating' AND provider_session_id IS NULL
          AND provider_session_phase = 'session_dispatching' AND provider_session_attempts = ?
      `).bind(errorCode, failedAt, checkoutId, sessionAttempt).run();
      throw httpError(503, "checkout_provider_retryable", "The payment provider is busy. Retry this checkout; the same saved request will be used.");
    }

    await env.DB.batch([
      env.DB.prepare(`
        UPDATE checkout_attempts
        SET status = 'failed', provider_session_phase = 'session_ready',
          provider_session_ambiguous = 0, provider_last_error_code = ?, updated_at = ?
        WHERE id = ? AND status = 'creating' AND provider_session_id IS NULL
          AND provider_session_phase = 'session_dispatching' AND provider_session_attempts = ?
      `).bind(errorCode, failedAt, checkoutId, sessionAttempt),
      env.DB.prepare(`
        UPDATE inventory_reservations SET status = 'released', released_at = ?
        WHERE checkout_id = ? AND status = 'reserved' AND EXISTS (
          SELECT 1 FROM checkout_attempts
          WHERE id = ? AND status = 'failed' AND provider_last_error_code = ? AND updated_at = ?
        )
      `).bind(failedAt, checkoutId, checkoutId, errorCode, failedAt),
      env.DB.prepare(`
        UPDATE delivery_route_reservations SET status = 'released', updated_at = ?
        WHERE checkout_id = ? AND status = 'held' AND EXISTS (
          SELECT 1 FROM checkout_attempts
          WHERE id = ? AND status = 'failed' AND provider_last_error_code = ? AND updated_at = ?
        )
      `).bind(failedAt, checkoutId, checkoutId, errorCode, failedAt),
      env.DB.prepare(`
        UPDATE checkout_flows SET status = 'cancelled', last_seen_at = ?
        WHERE id = ? AND status = 'active' AND EXISTS (
          SELECT 1 FROM checkout_attempts
          WHERE id = ? AND status = 'failed' AND provider_last_error_code = ? AND updated_at = ?
        )
      `).bind(failedAt, attempt.flow_id, checkoutId, errorCode, failedAt)
    ]);
    throw httpError(502, error?.code || "payment_session_failed", "The payment provider rejected this checkout. No payment was made.");
  }

  const completedAt = Date.now();
  try {
    const persisted = await env.DB.batch([
      env.DB.prepare(`
        UPDATE checkout_attempts
        SET provider_session_id = ?, provider_session_url = ?, provider_customer_ref = ?, provider_payment_ref = ?,
          provider_session_phase = 'session_created', provider_session_ambiguous = 0, provider_last_error_code = NULL,
          status = 'created', updated_at = ?, expires_at = ?
        WHERE id = ? AND status = 'creating' AND provider_session_id IS NULL
          AND provider_session_phase = 'session_dispatching' AND provider_session_attempts = ?
      `).bind(
        session.sessionId, session.url, session.customerRef, session.paymentRef,
        completedAt, session.expiresAt, checkoutId, sessionAttempt
      ),
      env.DB.prepare(`
        UPDATE checkout_flows SET status = 'checkout_created', last_seen_at = ?
        WHERE id = ? AND status = 'active'
          AND EXISTS (SELECT 1 FROM checkout_attempts WHERE id = ? AND status = 'created')
      `).bind(completedAt, attempt.flow_id, checkoutId),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        SELECT ?, ?, 'checkout.provider_session_recovered', 'checkout', ?, ?, ?
        WHERE ? = 1 AND EXISTS (
          SELECT 1 FROM checkout_attempts WHERE id = ? AND status = 'created' AND provider_session_id = ?
        ) AND NOT EXISTS (
          SELECT 1 FROM audit_events
          WHERE action = 'checkout.provider_session_recovered' AND object_type = 'checkout' AND object_ref = ?
        )
      `).bind(
        crypto.randomUUID(), options.actorRef || "payment:checkout", checkoutId,
        JSON.stringify({ sessionRef: session.sessionId, priorAmbiguity: true, operatorInitiated: Boolean(options.operatorInitiated) }),
        completedAt, hadPriorAmbiguity ? 1 : 0, checkoutId, session.sessionId, checkoutId
      )
    ]);
    if (Number(persisted[0]?.meta?.changes || 0) !== 1) {
      const raced = await env.DB.prepare("SELECT status, provider_session_id FROM checkout_attempts WHERE id = ?").bind(checkoutId).first();
      if (raced?.status !== "created" || raced.provider_session_id !== session.sessionId) throw codedError("checkout_persistence_raced");
    }
  } catch (error) {
    console.error("checkout_session_persistence_failed", checkoutId, boundedCode(error?.code || error?.message || "unknown"));
    try {
      await env.DB.prepare(`
        UPDATE checkout_attempts
        SET provider_session_phase = 'session_ambiguous', provider_session_ambiguous = 1,
          provider_last_error_code = 'checkout_persistence_pending', updated_at = ?
        WHERE id = ? AND status = 'creating' AND provider_session_id IS NULL
          AND provider_session_phase = 'session_dispatching' AND provider_session_attempts = ?
      `).bind(Date.now(), checkoutId, sessionAttempt).run();
    } catch {
      // A database outage can prevent recording the ambiguity. The exclusive
      // dispatch phase remains fail-closed until its lease can be recovered.
    }
    throw httpError(503, "checkout_reconciliation_pending", "The payment session is still being recorded. Retry; no second session will be created.");
  }
  return session;
}

export async function handleStripeWebhook(request, env, ctx) {
  if (!env.PAYMENT_WEBHOOK_SECRET) throw httpError(503, "webhook_unconfigured", "Webhook unavailable.");
  const rawBody = await readRawBody(request);
  const signatureSource = await verifyRotatingTimedSignature(
    rawBody,
    request.headers.get("Stripe-Signature"),
    env.PAYMENT_WEBHOOK_SECRET,
    env.PAYMENT_WEBHOOK_SECRET_PREVIOUS,
    env.PAYMENT_WEBHOOK_SECRET_PREVIOUS_EXPIRES_AT
  );
  if (!signatureSource) {
    throw httpError(400, "invalid_webhook_signature", "Invalid signature.");
  }
  let event;
  try { event = JSON.parse(rawBody); } catch { throw httpError(400, "invalid_json", "Invalid webhook payload."); }
  if (!/^evt_[A-Za-z0-9]+$/.test(event.id || "") || !/^[a-z0-9._]{3,100}$/.test(event.type || "") || typeof event.data?.object?.id !== "string") {
    throw httpError(400, "invalid_webhook_event", "Invalid webhook event.");
  }
  const object = event.data.object;
  const payloadHash = await sha256(rawBody);
  const expectedLivemode = env.PAYMENT_EXPECT_LIVEMODE === "true";
  if (typeof event.livemode !== "boolean" || event.livemode !== expectedLivemode) throw httpError(400, "webhook_livemode_mismatch", "Invalid webhook mode.");

  const receivedAt = Date.now();
  const keyVersion = Number(env.PII_KEY_VERSION);
  if (!Number.isInteger(keyVersion) || keyVersion < 1) {
    throw httpError(503, "webhook_recovery_unconfigured", "Webhook recovery is not configured.");
  }
  let encryptedPayload;
  try {
    encryptedPayload = await encryptText(rawBody, piiKeyForVersion(env, keyVersion), `payment-event:${event.id}`);
  } catch {
    throw httpError(503, "webhook_recovery_unconfigured", "Webhook recovery is not configured.");
  }

  const paymentEventInsert = env.DB.prepare(`
    INSERT INTO payment_events (
      provider, event_id, event_type, checkout_id, object_ref, livemode, payload_hash, status, received_at, attempts,
      payload_cipher, payload_iv, pii_key_version, payload_delete_at, next_attempt_at
    ) VALUES ('stripe', ?, ?, NULL, ?, ?, ?, 'received', ?, 0, ?, ?, ?, ?, ?)
    ON CONFLICT(provider, event_id) DO NOTHING
  `).bind(
    event.id, event.type, object.id, event.livemode ? 1 : 0, payloadHash, receivedAt,
    encryptedPayload.cipher, encryptedPayload.iv, keyVersion, receivedAt + PAYMENT_EVENT_PAYLOAD_RETENTION_MS, receivedAt
  );
  let insert;
  if (signatureSource === "current") {
    const configDigest = await providerConfigurationDigest(env);
    const writes = await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO provider_webhook_signature_verifications (
          id, provider, event_id, event_type, config_digest, signature_source, verified_at
        ) VALUES (?, 'stripe', ?, ?, ?, 'current', ?)
        ON CONFLICT(provider, event_id, config_digest) DO NOTHING
      `).bind(crypto.randomUUID(), event.id, event.type, configDigest, receivedAt),
      paymentEventInsert
    ]);
    insert = writes[1];
  } else {
    insert = await paymentEventInsert.run();
  }
  if (!insert.meta?.changes) {
    const existing = await env.DB.prepare(`
      SELECT payload_hash, status, payload_cipher, received_at
      FROM payment_events WHERE provider = 'stripe' AND event_id = ?
    `).bind(event.id).first();
    if (existing?.payload_hash !== payloadHash) throw httpError(400, "webhook_payload_conflict", "Conflicting webhook payload.");
    if (["processed", "ignored"].includes(existing?.status)) return jsonResponse({ received: true });
    if (!existing.payload_cipher) {
      await env.DB.prepare(`
        UPDATE payment_events SET payload_cipher = ?, payload_iv = ?, pii_key_version = ?, payload_delete_at = ?
        WHERE provider = 'stripe' AND event_id = ? AND payload_hash = ? AND payload_cipher IS NULL
          AND status NOT IN ('processed', 'ignored')
      `).bind(
        encryptedPayload.cipher, encryptedPayload.iv, keyVersion,
        Number(existing.received_at) + PAYMENT_EVENT_PAYLOAD_RETENTION_MS, event.id, payloadHash
      ).run();
    }
    await env.DB.prepare(`
      UPDATE payment_events SET next_attempt_at = ?
      WHERE provider = 'stripe' AND event_id = ? AND status NOT IN ('processed', 'ignored')
    `).bind(receivedAt, event.id).run();
  }

  return processStripeEvent(event, env, ctx);
}

async function processStripeEvent(event, env, ctx) {
  const claimAt = Date.now();
  const claim = await env.DB.prepare(`
    UPDATE payment_events SET status = 'processing', attempts = attempts + 1, last_attempt_at = ?, next_attempt_at = NULL
    WHERE provider = 'stripe' AND event_id = ?
      AND (status IN ('received', 'failed') OR (status = 'processing' AND last_attempt_at < ?))
      AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
      AND attempts < 24
    RETURNING event_id, attempts
  `).bind(claimAt, event.id, claimAt - 5 * 60 * 1000, claimAt).first();
  if (!claim) return rejectUnclaimedPaymentEvent(event, env, ctx);

  try {
    let outboxIds = [];
    if (["checkout.session.completed", "checkout.session.async_payment_succeeded"].includes(event.type)) {
      outboxIds = await fulfillStripeCheckout(event, env);
    } else if (["invoice.created", "invoice.finalized", "invoice.finalization_failed"].includes(event.type)) {
      outboxIds = await prepareSubscriptionRenewal(event, env);
    } else if (event.type === "invoice.paid") {
      outboxIds = await fulfillSubscriptionRenewal(event, env);
    } else if (["invoice.payment_failed", "invoice.payment_action_required"].includes(event.type)) {
      outboxIds = await recordSubscriptionPaymentFailure(event, env);
    } else if (event.type === "invoice.voided") {
      outboxIds = await reconcileSubscriptionRenewalVoid(event, env);
    } else if (["customer.subscription.updated", "customer.subscription.deleted"].includes(event.type)) {
      outboxIds = await updateSubscriptionFromWebhook(event, env);
    } else if (["checkout.session.expired", "checkout.session.async_payment_failed"].includes(event.type)) {
      await closeFailedCheckout(event, env);
    } else if (event.type === "charge.refunded") {
      await updateOrderFromCharge(event, env, "refunded");
    } else if (event.type === "charge.dispute.created") {
      await updateOrderFromCharge(event, env, "disputed");
    } else if (event.type === "charge.dispute.closed") {
      await closeStripeDispute(event, env);
    } else {
      await env.DB.prepare("UPDATE payment_events SET status = 'ignored', processed_at = ? WHERE provider = 'stripe' AND event_id = ?")
        .bind(Date.now(), event.id).run();
    }
    if (outboxIds.length) ctx?.waitUntil(Promise.all(outboxIds.map((id) => processCommerceOutbox(env, id))));
    return jsonResponse({ received: true });
  } catch (error) {
    const delay = Math.min(6 * 60 * 60 * 1000, 30 * 1000 * (2 ** Math.max(0, Number(claim.attempts || 1) - 1)));
    await env.DB.prepare(`
      UPDATE payment_events SET status = 'failed', error_code = ?, next_attempt_at = ?
      WHERE provider = 'stripe' AND event_id = ? AND status = 'processing' AND attempts = ? AND last_attempt_at = ?
    `).bind(
      boundedCode(error?.code || "processing_failed"), Date.now() + delay,
      event.id, Number(claim.attempts), claimAt
    ).run();
    if (Number(claim.attempts || 0) >= 24) return rejectUnclaimedPaymentEvent(event, env, ctx);
    throw error;
  }
}

export async function retryStoredStripeEvent(env, eventId, ctx) {
  if (!/^evt_[A-Za-z0-9]+$/.test(eventId || "")) throw httpError(400, "invalid_payment_event", "Invalid payment event reference.");
  const current = await env.DB.prepare(`
    SELECT status, last_attempt_at FROM payment_events WHERE provider = 'stripe' AND event_id = ?
  `).bind(eventId).first();
  if (!current) throw httpError(404, "payment_event_not_found", "Payment event not found.");
  if (["processed", "ignored"].includes(current.status)) {
    return { eventId, status: current.status, alreadyComplete: true };
  }
  const now = Date.now();
  const staleBefore = now - 5 * 60 * 1000;
  if (current.status === "processing" && Number(current.last_attempt_at || 0) >= staleBefore) {
    throw httpError(409, "payment_event_processing", "This payment event is already being processed.");
  }
  const { row, event } = await loadVerifiedStoredStripeEvent(env, eventId);
  const rearmed = await env.DB.batch([
    env.DB.prepare(`
      UPDATE payment_events SET status = 'received', attempts = 0, last_attempt_at = NULL, processed_at = NULL,
        error_code = NULL, next_attempt_at = ?
      WHERE provider = 'stripe' AND event_id = ?
        AND (status IN ('received', 'failed') OR (status = 'processing' AND COALESCE(last_attempt_at, 0) < ?))
    `).bind(now, eventId, staleBefore),
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      SELECT ?, 'operator:route-desk', 'payment.webhook_recovery_started', 'payment_event', ?, ?, ?
      WHERE EXISTS (
        SELECT 1 FROM payment_events
        WHERE provider = 'stripe' AND event_id = ? AND status = 'received'
          AND attempts = 0 AND next_attempt_at = ?
      )
    `).bind(crypto.randomUUID(), eventId, JSON.stringify({
      eventType: row.event_type,
      objectRef: row.object_ref,
      priorAttempts: Number(row.attempts || 0),
      priorErrorCode: row.error_code || null
    }), now, eventId, now)
  ]);
  if (Number(rearmed[0]?.meta?.changes || 0) !== 1) {
    const raced = await env.DB.prepare("SELECT status FROM payment_events WHERE provider = 'stripe' AND event_id = ?")
      .bind(eventId).first();
    if (["processed", "ignored"].includes(raced?.status)) {
      return { eventId, status: raced.status, alreadyComplete: true };
    }
    throw httpError(409, "payment_event_processing", "This payment event is already being processed.");
  }
  await processStripeEvent(event, env, ctx);
  const recovered = await env.DB.prepare("SELECT status, attempts, error_code FROM payment_events WHERE provider = 'stripe' AND event_id = ?")
    .bind(eventId).first();
  return {
    eventId,
    status: recovered?.status || "unknown",
    attempts: Number(recovered?.attempts || 0),
    errorCode: recovered?.error_code || null,
    alreadyComplete: false
  };
}

export async function processDueStripeEvents(env, ctx, limit = 4) {
  const now = Date.now();
  const due = await env.DB.prepare(`
    SELECT event_id, event_type, object_ref, status, attempts, last_attempt_at FROM payment_events
    WHERE provider = 'stripe' AND payload_cipher IS NOT NULL AND attempts <= 24
      AND COALESCE(error_code, '') != 'webhook_attempts_exhausted'
      AND (
        (status IN ('received', 'failed') AND COALESCE(next_attempt_at, received_at) <= ?)
        OR (status = 'processing' AND COALESCE(last_attempt_at, received_at) < ?)
      )
    ORDER BY COALESCE(next_attempt_at, received_at), received_at LIMIT ?
  `).bind(now, now - 5 * 60 * 1000, limit).all();
  let processed = 0;
  let failures = 0;
  for (const candidate of due.results || []) {
    try {
      const { event } = await loadVerifiedStoredStripeEvent(env, candidate.event_id);
      await processStripeEvent(event, env, ctx);
      processed += 1;
    } catch (error) {
      failures += 1;
      await recordStoredPaymentEventRecoveryFailure(env, candidate, error, now, ctx);
    }
  }
  return { processed, failures };
}

async function recordStoredPaymentEventRecoveryFailure(env, candidate, error, now, ctx) {
  const nextAttempts = Math.min(24, Number(candidate.attempts || 0) + 1);
  const terminal = nextAttempts >= 24;
  const errorCode = terminal ? "webhook_attempts_exhausted" : boundedCode(error?.code || "stored_event_recovery_failed");
  const staleBefore = now - 5 * 60 * 1000;
  const statements = [
    env.DB.prepare(`
      UPDATE payment_events SET status = 'failed', attempts = CASE WHEN attempts < 24 THEN attempts + 1 ELSE attempts END,
        error_code = ?, next_attempt_at = ?
      WHERE provider = 'stripe' AND event_id = ? AND attempts = ? AND (
        (status IN ('received', 'failed') AND (next_attempt_at IS NULL OR next_attempt_at <= ?))
        OR (status = 'processing' AND last_attempt_at = ? AND last_attempt_at < ?)
      )
    `).bind(
      errorCode, terminal ? null : now + 6 * 60 * 60 * 1000,
      candidate.event_id, Number(candidate.attempts || 0), now, candidate.last_attempt_at, staleBefore
    )
  ];
  let alert = null;
  if (terminal) {
    alert = await prepareWebhookExhaustionAlert({
      id: candidate.event_id,
      type: candidate.event_type,
      data: { object: { id: candidate.object_ref } }
    }, { ...candidate, attempts: nextAttempts }, env);
    statements.push(env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      SELECT ?, 'payment:webhook', 'payment.webhook_attempts_exhausted', 'payment_event', ?, ?, ?
      WHERE EXISTS (
        SELECT 1 FROM payment_events
        WHERE provider = 'stripe' AND event_id = ? AND status = 'failed'
          AND error_code = 'webhook_attempts_exhausted' AND attempts >= 24
      ) AND NOT EXISTS (
        SELECT 1 FROM audit_events
        WHERE action = 'payment.webhook_attempts_exhausted' AND object_type = 'payment_event' AND object_ref = ?
      )
    `).bind(
      crypto.randomUUID(), candidate.event_id, JSON.stringify({
        eventType: candidate.event_type,
        objectRef: candidate.object_ref,
        attempts: 24,
        recoveryPayloadUnavailable: true
      }), now, candidate.event_id, candidate.event_id
    ));
    if (alert) {
      statements.push(env.DB.prepare(`
        INSERT INTO commerce_outbox (
          id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version,
          status, attempts, next_attempt_at, created_at
        )
        SELECT ?, ?, 'operator_paid_exception', ?, ?, ?, 'pending', 0, ?, ?
        WHERE EXISTS (
          SELECT 1 FROM payment_events
          WHERE provider = 'stripe' AND event_id = ? AND status = 'failed'
            AND error_code = 'webhook_attempts_exhausted' AND attempts >= 24
        )
        ON CONFLICT(subject_ref, kind) DO NOTHING
      `).bind(
        alert.id, alert.subjectRef, alert.payload.cipher, alert.payload.iv,
        Number(env.PII_KEY_VERSION || 1), now, now, candidate.event_id
      ));
    }
  }
  const results = await env.DB.batch(statements);
  if (Number(results[0]?.meta?.changes || 0) !== 1 || !alert) return;
  const stored = await env.DB.prepare("SELECT id, status FROM commerce_outbox WHERE subject_ref = ? AND kind = 'operator_paid_exception'")
    .bind(alert.subjectRef).first();
  if (stored?.id && ["pending", "failed"].includes(stored.status)) ctx?.waitUntil(processCommerceOutbox(env, stored.id));
}

async function loadVerifiedStoredStripeEvent(env, eventId) {
  const row = await env.DB.prepare(`
    SELECT event_id, event_type, object_ref, livemode, payload_hash, payload_cipher, payload_iv,
      pii_key_version, payload_delete_at, status, attempts, error_code
    FROM payment_events WHERE provider = 'stripe' AND event_id = ?
  `).bind(eventId).first();
  if (!row) throw httpError(404, "payment_event_not_found", "Payment event not found.");
  if (!row.payload_cipher || !row.payload_iv || !row.pii_key_version ||
    (["processed", "ignored"].includes(row.status) && Number(row.payload_delete_at || 0) <= Date.now())) {
    throw httpError(409, "payment_event_replay_unavailable", "The verified event payload is no longer available for replay.");
  }
  let rawBody;
  try {
    rawBody = await decryptText(
      row.payload_cipher, row.payload_iv, piiKeyForVersion(env, row.pii_key_version), `payment-event:${eventId}`
    );
  } catch {
    throw httpError(409, "payment_event_replay_unavailable", "The verified event payload is no longer available for replay.");
  }
  if (await sha256(rawBody) !== row.payload_hash) {
    throw httpError(409, "payment_event_payload_invalid", "The stored event payload failed integrity validation.");
  }
  let event;
  try { event = JSON.parse(rawBody); } catch { throw httpError(409, "payment_event_payload_invalid", "The stored event payload is invalid."); }
  if (
    event.id !== row.event_id || event.type !== row.event_type || event.data?.object?.id !== row.object_ref ||
    Boolean(event.livemode) !== Boolean(row.livemode) || Boolean(event.livemode) !== (env.PAYMENT_EXPECT_LIVEMODE === "true")
  ) {
    throw httpError(409, "payment_event_payload_invalid", "The stored event payload does not match its verified record.");
  }
  return { row, event };
}

async function rejectUnclaimedPaymentEvent(event, env, ctx) {
  const row = await env.DB.prepare(`
    SELECT status, attempts, last_attempt_at, error_code, event_type, object_ref
    FROM payment_events WHERE provider = 'stripe' AND event_id = ?
  `).bind(event.id).first();
  if (["processed", "ignored"].includes(row?.status)) return jsonResponse({ received: true });
  const now = Date.now();
  const leaseExpiresBefore = now - 5 * 60 * 1000;
  if (
    Number(row?.attempts || 0) < 24 ||
    (row?.status === "processing" && Number(row?.last_attempt_at || 0) >= leaseExpiresBefore)
  ) {
    throw httpError(503, "webhook_processing_pending", "Webhook processing is still in progress.");
  }

  const code = "webhook_attempts_exhausted";
  const metadata = JSON.stringify({
    eventType: row?.event_type || event.type,
    objectRef: row?.object_ref || event.data?.object?.id || null,
    attempts: Number(row?.attempts || 24)
  });
  const alert = await prepareWebhookExhaustionAlert(event, row, env);
  const statements = [
    env.DB.prepare(`
      UPDATE payment_events SET status = 'failed', error_code = ?
      WHERE provider = 'stripe' AND event_id = ? AND attempts >= 24
        AND (
          status IN ('received', 'failed') OR
          (status = 'processing' AND COALESCE(last_attempt_at, 0) < ?)
        )
    `).bind(code, event.id, leaseExpiresBefore),
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      SELECT ?, 'payment:webhook', 'payment.webhook_attempts_exhausted', 'payment_event', ?, ?, ?
      WHERE EXISTS (
        SELECT 1 FROM payment_events
        WHERE provider = 'stripe' AND event_id = ?
          AND status = 'failed' AND error_code = ? AND attempts >= 24
      ) AND NOT EXISTS (
        SELECT 1 FROM audit_events
        WHERE action = 'payment.webhook_attempts_exhausted' AND object_type = 'payment_event' AND object_ref = ?
      )
    `).bind(crypto.randomUUID(), event.id, metadata, now, event.id, code, event.id)
  ];
  if (alert) {
    statements.push(env.DB.prepare(`
      INSERT INTO commerce_outbox (
        id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version,
        status, attempts, next_attempt_at, created_at
      )
      SELECT ?, ?, 'operator_paid_exception', ?, ?, ?, 'pending', 0, ?, ?
      WHERE EXISTS (
        SELECT 1 FROM payment_events
        WHERE provider = 'stripe' AND event_id = ?
          AND status = 'failed' AND error_code = ? AND attempts >= 24
      )
      ON CONFLICT(subject_ref, kind) DO NOTHING
    `).bind(
      alert.id, alert.subjectRef, alert.payload.cipher, alert.payload.iv,
      Number(env.PII_KEY_VERSION || 1), now, now, event.id, code
    ));
  }
  await env.DB.batch(statements);
  const finalState = await env.DB.prepare(`
    SELECT status, error_code FROM payment_events WHERE provider = 'stripe' AND event_id = ?
  `).bind(event.id).first();
  if (["processed", "ignored"].includes(finalState?.status)) return jsonResponse({ received: true });
  if (finalState?.status !== "failed" || finalState?.error_code !== code) {
    throw httpError(503, "webhook_processing_pending", "Webhook processing is still in progress.");
  }
  if (alert) {
    const stored = await env.DB.prepare("SELECT id, status FROM commerce_outbox WHERE subject_ref = ? AND kind = 'operator_paid_exception'")
      .bind(alert.subjectRef).first();
    if (stored?.id && ["pending", "failed"].includes(stored.status)) ctx?.waitUntil(processCommerceOutbox(env, stored.id));
  }
  throw httpError(503, code, "Webhook processing requires operator review.");
}

async function prepareWebhookExhaustionAlert(event, row, env) {
  if (!env.PII_ENCRYPTION_KEY || !env.OPERATIONS_EMAIL || !isHttpsUrl(env.PUBLIC_ORIGIN)) return null;
  const id = crypto.randomUUID();
  const subjectRef = `payment-event:${event.id}`;
  const payload = await encryptText(JSON.stringify({
    template: "snus-operator-webhook-exhausted",
    email: env.OPERATIONS_EMAIL,
    eventId: event.id,
    eventType: row?.event_type || event.type,
    objectRef: row?.object_ref || event.data?.object?.id || null,
    attempts: Number(row?.attempts || 24),
    operationsUrl: `${new URL(env.PUBLIC_ORIGIN).origin}/ops.html`
  }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${id}`);
  return { id, subjectRef, payload };
}

export async function orderStatus(request, env, url) {
  const now = Date.now();
  const bearerToken = orderStatusBearerToken(request);
  let order;
  if (bearerToken) {
    const tokenHash = await sha256(bearerToken);
    order = await env.DB.prepare(`
      SELECT
        checkout.id AS checkout_id, checkout.status AS checkout_status, checkout.mode AS checkout_mode,
        checkout.subtotal_amount AS checkout_subtotal_amount, checkout.discount_amount AS checkout_discount_amount,
        checkout.delivery_amount AS checkout_delivery_amount, checkout.tax_amount AS checkout_tax_amount,
        checkout.total_amount AS checkout_total_amount, checkout.currency AS checkout_currency,
        orders.id AS order_id, orders.status AS order_status, orders.subtotal_amount AS order_subtotal_amount,
        orders.discount_amount AS order_discount_amount, orders.delivery_amount AS order_delivery_amount,
        orders.tax_amount AS order_tax_amount, orders.total_amount AS order_total_amount,
        orders.currency AS order_currency, orders.payment_amount_authority, orders.browser_status_access_disabled_at,
        COALESCE(orders.refunded_amount, 0) AS refunded_amount,
        deliveries.status AS delivery_status, deliveries.scheduled_at,
        zone.delivery_day, token.id AS status_token_id, token.purpose AS status_token_purpose,
        CASE WHEN checkout.id IS NULL THEN 'subscription_renewal' ELSE checkout.mode END AS mode
      FROM order_status_tokens token
      JOIN orders ON orders.id = token.order_id
      LEFT JOIN checkout_attempts checkout ON checkout.id = orders.checkout_id
      LEFT JOIN subscriptions subscription ON subscription.id = orders.subscription_id
      LEFT JOIN deliveries ON deliveries.order_id = orders.id
      LEFT JOIN delivery_zones zone ON zone.id = COALESCE(checkout.delivery_zone_id, subscription.delivery_zone_id)
      WHERE token.token_hash = ? AND token.revoked_at IS NULL AND token.delivery_pending = 0 AND token.expires_at > ?
        AND (token.purpose <> 'browser' OR orders.browser_status_access_disabled_at IS NULL)
    `).bind(tokenHash, now).first();
    if (order?.status_token_id) {
      await env.DB.prepare("UPDATE order_status_tokens SET last_used_at = ? WHERE id = ? AND revoked_at IS NULL AND delivery_pending = 0 AND expires_at > ?")
        .bind(now, order.status_token_id, now).run();
    }
  } else {
    const flow = await requireFlow(request, env, now, ["active", "checkout_created", "closed"]);
    const sessionId = url.searchParams.get("session_id") || "";
    if (!/^cs_(?:test_|live_)?[A-Za-z0-9]+$/.test(sessionId)) throw httpError(400, "invalid_session", "Invalid order reference.");
    order = await env.DB.prepare(`
      SELECT
        checkout.id AS checkout_id, checkout.status AS checkout_status, checkout.mode AS checkout_mode,
        checkout.subtotal_amount AS checkout_subtotal_amount, checkout.discount_amount AS checkout_discount_amount,
        checkout.delivery_amount AS checkout_delivery_amount, checkout.tax_amount AS checkout_tax_amount,
        checkout.total_amount AS checkout_total_amount, checkout.currency AS checkout_currency,
        orders.id AS order_id, orders.status AS order_status, orders.subtotal_amount AS order_subtotal_amount,
        orders.discount_amount AS order_discount_amount, orders.delivery_amount AS order_delivery_amount,
        orders.tax_amount AS order_tax_amount, orders.total_amount AS order_total_amount,
        orders.currency AS order_currency, orders.payment_amount_authority, orders.browser_status_access_disabled_at,
        COALESCE(orders.refunded_amount, 0) AS refunded_amount,
        deliveries.status AS delivery_status, deliveries.scheduled_at,
        zone.delivery_day, checkout.mode AS mode
      FROM checkout_attempts checkout
      LEFT JOIN orders ON orders.checkout_id = checkout.id
      LEFT JOIN deliveries ON deliveries.order_id = orders.id
      LEFT JOIN delivery_zones zone ON zone.id = checkout.delivery_zone_id
      WHERE checkout.flow_id = ? AND checkout.payment_provider = 'stripe' AND checkout.provider_session_id = ?
    `).bind(flow.id, sessionId).first();
  }
  if (!order && bearerToken) throw httpError(401, "order_status_unauthorized", "This order-status link is invalid or expired.");
  if (!order) throw httpError(404, "order_not_found", "We could not find that order status.");
  if (!bearerToken && order.order_id && order.browser_status_access_disabled_at) {
    throw httpError(403, "order_status_browser_disabled", "Browser access for this order was revoked. Use the latest secure email link or contact support.");
  }
  const lines = order.order_id
    ? await env.DB.prepare(`
        SELECT sku, product_name AS display_name, SUM(quantity) AS quantity, unit_amount
        FROM order_items WHERE order_id = ? GROUP BY sku, product_name, unit_amount ORDER BY product_name
      `).bind(order.order_id).all()
    : await env.DB.prepare(`
        SELECT line.sku, sku.display_name, line.quantity, line.unit_amount
        FROM checkout_lines line JOIN catalog_skus sku ON sku.sku = line.sku
        WHERE line.checkout_id = ? ORDER BY sku.display_name
      `).bind(order.checkout_id).all();
  const financialState = publicFinancialState(order);
  const hasFinalBreakdown = ["final", "refunded", "disputed"].includes(financialState);
  const isEstimate = financialState === "estimate";
  const chargedAmount = hasFinalBreakdown ? Number(order.order_total_amount) : null;
  const reportedChargedAmount = financialState === "exception" && order.order_id && order.payment_amount_authority === "provider_reported"
    ? Number(order.order_total_amount)
    : null;
  const refundedAmount = order.order_id ? Number(order.refunded_amount || 0) : 0;
  const netBasis = chargedAmount ?? reportedChargedAmount;
  return jsonResponse({
    reference: order.order_id ? publicOrderReference(order.order_id) : publicOrderReference(order.checkout_id),
    referenceType: order.order_id ? "order" : "checkout",
    mode: order.mode,
    paymentStatus: publicOrderPaymentStatus(order),
    financialState,
    orderStatus: order.order_status,
    deliveryStatus: order.delivery_status,
    scheduledAt: order.scheduled_at,
    deliveryDay: order.delivery_day,
    supportEmail: env.SUPPORT_EMAIL,
    totals: {
      subtotalAmount: hasFinalBreakdown ? Number(order.order_subtotal_amount) : isEstimate ? Number(order.checkout_subtotal_amount) : null,
      discountAmount: hasFinalBreakdown ? Number(order.order_discount_amount) : isEstimate ? Number(order.checkout_discount_amount) : null,
      deliveryAmount: hasFinalBreakdown ? Number(order.order_delivery_amount) : isEstimate ? Number(order.checkout_delivery_amount) : null,
      taxAmount: hasFinalBreakdown ? Number(order.order_tax_amount) : null,
      totalAmount: chargedAmount,
      chargedAmount,
      reportedChargedAmount,
      estimatedBeforeTaxAmount: isEstimate ? Number(order.checkout_total_amount) : null,
      refundedAmount,
      netPaidAmount: netBasis == null ? null : Math.max(0, netBasis - refundedAmount),
      currency: order.order_currency || order.checkout_currency || "usd"
    },
    items: financialState === "exception" ? [] : (lines.results || [])
  });
}

export async function createOrderStatusAccess(request, env) {
  const now = Date.now();
  const flow = await requireFlow(request, env, now, ["active", "checkout_created", "closed"]);
  const input = await readJson(request);
  const sessionId = String(input?.sessionId || "");
  if (!/^cs_(?:test_|live_)?[A-Za-z0-9]+$/.test(sessionId)) throw httpError(400, "invalid_session", "Invalid order reference.");
  const order = await env.DB.prepare(`
    SELECT orders.id, orders.retention_delete_at, orders.browser_status_access_disabled_at
    FROM checkout_attempts checkout JOIN orders ON orders.checkout_id = checkout.id
    WHERE checkout.flow_id = ? AND checkout.payment_provider = 'stripe' AND checkout.provider_session_id = ?
  `).bind(flow.id, sessionId).first();
  if (!order) throw httpError(409, "order_not_ready", "The order record is not ready yet.");
  if (order.browser_status_access_disabled_at) {
    throw httpError(403, "order_status_browser_disabled", "Browser access for this order was revoked. Use the latest secure email link or contact support.");
  }
  const token = `ost_${randomToken()}`;
  const tokenHash = await sha256(token);
  const expiresAt = Math.min(now + ORDER_STATUS_TOKEN_TTL_MS, Number(order.retention_delete_at || now + ORDER_STATUS_TOKEN_TTL_MS));
  if (expiresAt <= now) throw httpError(410, "order_status_expired", "This order is no longer available online.");
  const issuedResults = await env.DB.batch([
    env.DB.prepare(`
      UPDATE order_status_tokens SET revoked_at = ?
      WHERE order_id = ? AND purpose = 'browser' AND revoked_at IS NULL
    `).bind(now, order.id),
    env.DB.prepare(`
      INSERT INTO order_status_tokens (id, order_id, token_hash, purpose, issued_at, expires_at)
      SELECT ?, id, ?, 'browser', ?, ? FROM orders
      WHERE id = ? AND browser_status_access_disabled_at IS NULL
    `).bind(crypto.randomUUID(), tokenHash, now, expiresAt, order.id)
  ]);
  if (Number(issuedResults[1]?.meta?.changes || 0) !== 1) {
    throw httpError(403, "order_status_browser_disabled", "Browser access for this order was revoked. Use the latest secure email link or contact support.");
  }
  return jsonResponse({ token, expiresAt, reference: publicOrderReference(order.id) });
}

function orderStatusBearerToken(request) {
  const authorization = String(request.headers.get("Authorization") || "");
  if (!authorization) return null;
  const token = authorization.replace(/^Bearer\s+/i, "");
  if (!/^ost_[A-Za-z0-9_-]{40,100}$/.test(token)) {
    throw httpError(401, "order_status_unauthorized", "This order-status link is invalid or expired.");
  }
  return token;
}

function publicFinancialState(order) {
  if (order.checkout_status === "paid_exception" || order.order_status === "paid_exception") return "exception";
  if (!order.order_id) return "estimate";
  if (order.checkout_status === "disputed" || order.order_status === "disputed") return "disputed";
  if (Number(order.refunded_amount || 0) > 0 || order.checkout_status === "refunded" || order.order_status === "refunded") return "refunded";
  return "final";
}

function publicOrderPaymentStatus(order) {
  if (order.checkout_status === "paid_exception" || order.order_status === "paid_exception") return "paid_exception";
  if (order.checkout_status === "refunded" || order.order_status === "refunded") return "refunded";
  if (order.checkout_status === "disputed" || order.order_status === "disputed") return "disputed";
  if (order.order_id) return "confirmed";
  return publicPaymentStatus(order.checkout_status);
}

async function fulfillStripeCheckout(event, env) {
  const webhookSession = event.data.object;
  const adapter = paymentAdapter(env);
  const session = await adapter.retrieveSession(webhookSession.id);
  const checkoutId = session.metadata?.checkout_id || session.client_reference_id;
  if (session.payment_status !== "paid") throw codedError("payment_not_fulfillable");
  let attempt = await env.DB.prepare(`
    SELECT checkout.*, age.provider_ref AS age_provider_ref,
      delivery.payload_cipher AS delivery_payload_cipher, delivery.payload_iv AS delivery_payload_iv,
      delivery.payload_key_version AS delivery_payload_key_version,
      delivery.zone_id AS grant_zone_id
    FROM checkout_attempts checkout
    JOIN verification_grants age ON age.id = checkout.age_grant_id
    JOIN verification_grants delivery ON delivery.id = checkout.delivery_grant_id
    WHERE checkout.payment_provider = 'stripe' AND checkout.provider_session_id = ?
  `).bind(session.id).first();
  if (!attempt && /^[0-9a-f-]{36}$/i.test(String(checkoutId || ""))) {
    const candidate = await env.DB.prepare(`
      SELECT checkout.*, age.provider_ref AS age_provider_ref,
        delivery.payload_cipher AS delivery_payload_cipher, delivery.payload_iv AS delivery_payload_iv,
        delivery.payload_key_version AS delivery_payload_key_version,
        delivery.zone_id AS grant_zone_id
      FROM checkout_attempts checkout
      JOIN verification_grants age ON age.id = checkout.age_grant_id
      JOIN verification_grants delivery ON delivery.id = checkout.delivery_grant_id
      WHERE checkout.payment_provider = 'stripe' AND checkout.id = ?
        AND checkout.status IN ('creating', 'created', 'expired', 'failed')
    `).bind(checkoutId).first();
    const sessionCustomer = providerString(session.customer);
    if (
      candidate && checkoutId === session.client_reference_id && session.metadata?.checkout_id === checkoutId &&
      session.metadata?.flow_id === candidate.flow_id && /^cus_[A-Za-z0-9]+$/.test(String(sessionCustomer || "")) &&
      (!candidate.provider_session_id || candidate.provider_session_id === session.id) &&
      (!candidate.provider_customer_ref || candidate.provider_customer_ref === sessionCustomer) &&
      Boolean(session.livemode) === (env.PAYMENT_EXPECT_LIVEMODE === "true")
    ) {
      const now = Date.now();
      const paymentRef = providerString(session.payment_intent);
      const recoverable = ["creating", "created"].includes(candidate.status);
      const recovered = await env.DB.prepare(`
        UPDATE checkout_attempts
        SET provider_session_id = ?, provider_customer_ref = ?, provider_payment_ref = COALESCE(?, provider_payment_ref),
          provider_session_url = COALESCE(?, provider_session_url),
          provider_session_phase = 'session_created', provider_last_error_code = NULL,
          status = CASE WHEN status IN ('creating', 'created') THEN 'created' ELSE status END,
          updated_at = ?
        WHERE id = ? AND status IN ('creating', 'created', 'expired', 'failed')
          AND (provider_session_id IS NULL OR provider_session_id = ?)
          AND (provider_customer_ref IS NULL OR provider_customer_ref = ?)
      `).bind(
        session.id, sessionCustomer, paymentRef,
        /^https:\/\/checkout\.stripe\.com\//.test(String(session.url || "")) ? session.url : null,
        now, candidate.id, session.id, sessionCustomer
      ).run();
      if (Number(recovered.meta?.changes || 0) === 1) {
        if (recoverable) {
          await env.DB.prepare("UPDATE checkout_flows SET status = 'checkout_created', last_seen_at = ? WHERE id = ? AND status = 'active'")
            .bind(now, candidate.flow_id).run();
        }
        attempt = {
          ...candidate,
          provider_session_id: session.id,
          provider_customer_ref: sessionCustomer,
          provider_payment_ref: paymentRef,
          status: recoverable ? "created" : candidate.status,
          updated_at: now
        };
      }
    }
  }
  if (!attempt) throw codedError("checkout_not_found");
  if (attempt.status !== "created") {
    const materialized = await env.DB.prepare("SELECT id, status FROM orders WHERE checkout_id = ?").bind(attempt.id).first();
    if (materialized) {
      await env.DB.prepare(`
        UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ?, error_code = 'already_materialized'
        WHERE provider = 'stripe' AND event_id = ?
      `).bind(attempt.id, Date.now(), event.id).run();
      return [];
    }
    return markPaidException(attempt.id, event.id, "payment_after_local_checkout_expiry", env, session);
  }
  const isSubscription = attempt.mode === "subscription";
  const subscriptionRef = typeof session.subscription === "string" ? session.subscription : "";
  const invoiceRef = typeof session.invoice === "string" ? session.invoice : "";
  let paymentIntentRef = providerString(session.payment_intent) || "";
  if (isSubscription && !/^pi_[A-Za-z0-9]+$/.test(paymentIntentRef) && /^in_[A-Za-z0-9]+$/.test(invoiceRef)) {
    const invoice = await adapter.retrieveInvoice(invoiceRef);
    const invoicePaymentRef = providerString(invoice.payment_intent) || "";
    if (
      invoice.id === invoiceRef && invoice.status === "paid" && invoice.paid === true &&
      providerString(invoice.subscription) === subscriptionRef && providerString(invoice.customer) === session.customer &&
      invoice.currency === "usd" && Number(invoice.total) === Number(session.amount_total) &&
      Boolean(invoice.livemode) === (env.PAYMENT_EXPECT_LIVEMODE === "true") && /^pi_[A-Za-z0-9]+$/.test(invoicePaymentRef)
    ) paymentIntentRef = invoicePaymentRef;
  }
  const paymentRef = paymentIntentRef;
  if (
    !checkoutId || checkoutId !== session.client_reference_id || checkoutId !== attempt.id ||
    session.metadata?.flow_id !== attempt.flow_id ||
    session.customer !== attempt.provider_customer_ref ||
    session.mode !== (isSubscription ? "subscription" : "payment") ||
    session.status !== "complete" ||
    session.automatic_tax?.enabled !== true ||
    session.automatic_tax?.status !== "complete" ||
    Boolean(session.livemode) !== (env.PAYMENT_EXPECT_LIVEMODE === "true") ||
    !(isSubscription
      ? /^sub_[A-Za-z0-9]+$/.test(subscriptionRef) && /^in_[A-Za-z0-9]+$/.test(invoiceRef) && /^pi_[A-Za-z0-9]+$/.test(paymentRef)
      : /^pi_[A-Za-z0-9]+$/.test(paymentRef))
  ) {
    return markPaidException(attempt.id, event.id, "payment_identity_mismatch", env, session);
  }
  const sessionSubtotal = Number(session.amount_subtotal || 0);
  const discountAmount = Number(session.total_details?.amount_discount || 0);
  const taxAmount = Number(session.total_details?.amount_tax || 0);
  const totalAmount = Number(session.amount_total || 0);
  if (
    session.currency !== "usd" ||
    sessionSubtotal !== attempt.subtotal_amount + attempt.delivery_amount ||
    discountAmount !== attempt.discount_amount ||
    totalAmount !== attempt.subtotal_amount - discountAmount + attempt.delivery_amount + taxAmount
  ) {
    return markPaidException(attempt.id, event.id, "payment_amount_mismatch", env, session);
  }

  let collectionGuardedAt = null;
  if (isSubscription) {
    const guardedSubscription = await adapter.guardSubscriptionCollection({
      subscriptionRef,
      idempotencyKey: `subscription-collection-guard:${attempt.id}`
    });
    if (
      guardedSubscription.id !== subscriptionRef || providerString(guardedSubscription.customer) !== session.customer ||
      guardedSubscription.pause_collection?.behavior !== "keep_as_draft" ||
      Boolean(guardedSubscription.livemode) !== (env.PAYMENT_EXPECT_LIVEMODE === "true")
    ) throw codedError("subscription_collection_guard_unconfirmed");
    collectionGuardedAt = Date.now();
  }

  const existingException = await env.DB.prepare("SELECT id FROM orders WHERE checkout_id = ? AND status = 'paid_exception'")
    .bind(attempt.id).first();
  if (existingException) {
    await env.DB.prepare(`
      UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ?, error_code = 'existing_paid_exception'
      WHERE provider = 'stripe' AND event_id = ?
    `).bind(attempt.id, Date.now(), event.id).run();
    return [];
  }

  const paymentIdentityClaim = await env.DB.prepare(`
    UPDATE checkout_attempts SET provider_payment_ref = ?, updated_at = ?
    WHERE id = ? AND status = 'created'
      AND (provider_payment_ref IS NULL OR provider_payment_ref = ?)
    RETURNING id
  `).bind(paymentRef, Date.now(), attempt.id, paymentRef).first();
  if (!paymentIdentityClaim) {
    return markPaidException(attempt.id, event.id, "payment_identity_raced", env, session);
  }
  attempt.provider_payment_ref = paymentRef;

  if (!await checkoutFulfillmentStillAllowed(attempt, env, Date.now())) {
    return markPaidException(attempt.id, event.id, "fulfillment_compliance_changed", env, session);
  }

  const claimNow = Date.now();
  const fulfillmentClaim = await env.DB.prepare(`
    INSERT INTO fulfillment_claims (checkout_id, event_id, provider_payment_ref, claimed_at)
    SELECT id, ?, ?, ? FROM checkout_attempts
    WHERE id = ? AND status = 'created'
    ON CONFLICT(checkout_id) DO UPDATE SET
      event_id = excluded.event_id,
      provider_payment_ref = excluded.provider_payment_ref,
      claimed_at = excluded.claimed_at
    WHERE fulfillment_claims.claimed_at < ?
      AND fulfillment_claims.provider_payment_ref = excluded.provider_payment_ref
    RETURNING checkout_id
  `).bind(event.id, paymentRef, claimNow, attempt.id, claimNow - FULFILLMENT_CLAIM_LEASE_MS).first();
  if (!fulfillmentClaim) {
    const materialized = await env.DB.prepare("SELECT id FROM orders WHERE checkout_id = ?").bind(attempt.id).first();
    if (materialized) {
      await env.DB.prepare(`
        UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ?, error_code = 'already_materialized'
        WHERE provider = 'stripe' AND event_id = ?
      `).bind(attempt.id, Date.now(), event.id).run();
      return [];
    }
    throw httpError(503, "checkout_fulfillment_in_progress", "Payment fulfillment is already being reconciled.");
  }

  const delivery = JSON.parse(await decryptText(
    attempt.delivery_payload_cipher,
    attempt.delivery_payload_iv,
    piiKeyForVersion(env, attempt.delivery_payload_key_version),
    grantAad(attempt.flow_id, attempt.delivery_grant_id, "delivery")
  ));
  const orderId = crypto.randomUUID();
  const deliveryId = crypto.randomUUID();
  const subscriptionId = isSubscription ? crypto.randomUUID() : null;
  const manageToken = isSubscription ? randomToken() : null;
  const manageTokenHash = isSubscription ? await sha256(manageToken) : null;
  const now = Date.now();
  const statusToken = `ost_${randomToken()}`;
  const statusTokenHash = await sha256(statusToken);
  const statusTokenId = crypto.randomUUID();
  const statusTokenExpiresAt = now + ORDER_STATUS_TOKEN_TTL_MS;
  const customerEmail = session.customer_details?.email || delivery.email;
  const manifest = await env.DB.prepare(`
    SELECT line.sku, sku.display_name, line.quantity, line.unit_amount
    FROM checkout_lines line JOIN catalog_skus sku ON sku.sku = line.sku
    WHERE line.checkout_id = ? ORDER BY sku.display_name
  `).bind(attempt.id).all();
  const orderReference = publicOrderReference(orderId);
  const operationsUrl = `${new URL(env.PUBLIC_ORIGIN).origin}/ops.html`;
  const manageUrl = isSubscription ? `${new URL(env.PUBLIC_ORIGIN).origin}/subscription.html#token=${encodeURIComponent(manageToken)}` : null;
  const statusUrl = `${new URL(env.PUBLIC_ORIGIN).origin}/order-confirmation.html?ref=${encodeURIComponent(orderReference)}#token=${encodeURIComponent(statusToken)}`;
  const confirmationOutboxId = crypto.randomUUID();
  const operatorOutboxId = crypto.randomUUID();
  const confirmationPayload = {
    template: "snus-order-confirmation",
    email: customerEmail,
    recipientName: delivery.recipientName,
    orderReference,
    items: (manifest.results || []).map((line) => ({
      sku: line.sku,
      name: line.display_name,
      quantity: Number(line.quantity),
      unitAmount: Number(line.unit_amount)
    })),
    totals: {
      subtotalAmount: attempt.subtotal_amount,
      discountAmount,
      deliveryAmount: attempt.delivery_amount,
      taxAmount,
      totalAmount,
      currency: "usd"
    },
    mode: attempt.mode,
    cadenceDays: isSubscription ? 30 : null,
    manageUrl,
    statusUrl,
    message: "Payment is confirmed. Delivery is not scheduled until the route team completes its review."
  };
  const operatorPayload = {
    template: "snus-operator-new-order",
    email: env.OPERATIONS_EMAIL,
    orderReference,
    serviceZip: delivery.address.postalCode,
    itemCount: (manifest.results || []).reduce((sum, line) => sum + Number(line.quantity), 0),
    totalAmount,
    currency: "usd",
    mode: attempt.mode,
    operationsUrl
  };
  const [
    recipientNameEncrypted,
    emailEncrypted,
    phoneEncrypted,
    addressEncrypted,
    confirmationEncrypted,
    operatorEncrypted
  ] = await Promise.all([
    encryptText(delivery.recipientName, env.PII_ENCRYPTION_KEY, `order:${orderId}:recipient-name`),
    encryptText(customerEmail, env.PII_ENCRYPTION_KEY, `order:${orderId}:email`),
    encryptText(delivery.phone, env.PII_ENCRYPTION_KEY, `order:${orderId}:phone`),
    encryptText(JSON.stringify(delivery.address), env.PII_ENCRYPTION_KEY, `order:${orderId}:address`),
    encryptText(JSON.stringify(confirmationPayload), env.PII_ENCRYPTION_KEY, `commerce-outbox:${confirmationOutboxId}`),
    encryptText(JSON.stringify(operatorPayload), env.PII_ENCRYPTION_KEY, `commerce-outbox:${operatorOutboxId}`)
  ]);
  const subscriptionEncrypted = isSubscription ? await Promise.all([
    encryptText(delivery.recipientName, env.PII_ENCRYPTION_KEY, `subscription:${subscriptionId}:recipient-name`),
    encryptText(customerEmail, env.PII_ENCRYPTION_KEY, `subscription:${subscriptionId}:email`),
    encryptText(delivery.phone, env.PII_ENCRYPTION_KEY, `subscription:${subscriptionId}:phone`),
    encryptText(JSON.stringify(delivery.address), env.PII_ENCRYPTION_KEY, `subscription:${subscriptionId}:address`)
  ]) : null;
  const invoiceNumber = `SS-${orderId.replace(/-/g, "").slice(0, 12).toUpperCase()}`;
  try {
    const statements = [
      env.DB.prepare("UPDATE checkout_attempts SET provider_payment_ref = ?, tax_amount = ?, total_amount = ?, updated_at = ? WHERE id = ? AND status = 'created'")
        .bind(paymentRef, taxAmount, totalAmount, now, attempt.id),
      env.DB.prepare(`
        INSERT INTO orders (
          id, checkout_id, subscription_id, payment_provider, provider_payment_ref, provider_invoice_ref,
          customer_email_cipher, customer_email_iv,
          recipient_name_cipher, recipient_name_iv, customer_phone_cipher, customer_phone_iv,
          delivery_address_cipher, delivery_address_iv, pii_key_version,
          service_zip, age_verification_ref, source_retail_location_id, status, payment_amount_authority,
          subtotal_amount, discount_amount, delivery_amount, tax_amount, total_amount, currency,
          privacy_policy_version, terms_version, created_at, updated_at, retention_delete_at
        ) VALUES (?, ?, ?, 'stripe', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'paid_pending_review', 'provider_reported', ?, ?, ?, ?, ?, 'usd', ?, ?, ?, ?, ?)
      `).bind(
        orderId, attempt.id, subscriptionId, paymentRef, isSubscription ? invoiceRef : null,
        emailEncrypted.cipher, emailEncrypted.iv,
        recipientNameEncrypted.cipher, recipientNameEncrypted.iv, phoneEncrypted.cipher, phoneEncrypted.iv,
        addressEncrypted.cipher, addressEncrypted.iv, Number(env.PII_KEY_VERSION || 1), delivery.address.postalCode,
        attempt.age_provider_ref, attempt.retail_location_id, attempt.subtotal_amount, discountAmount, attempt.delivery_amount,
        taxAmount, totalAmount, attempt.privacy_policy_version, attempt.terms_version, now, now, now + RETENTION_MS
      ),
      env.DB.prepare(`
        INSERT INTO order_items (order_id, sku, product_name, quantity, unit_amount, lot_id)
        SELECT ?, line.sku, sku.display_name, reservation.quantity, line.unit_amount, reservation.lot_id
        FROM checkout_lines line
        JOIN catalog_skus sku ON sku.sku = line.sku
        JOIN inventory_reservations reservation ON reservation.checkout_id = line.checkout_id
        JOIN inventory_lots lot ON lot.id = reservation.lot_id AND lot.sku = line.sku
        WHERE line.checkout_id = ? AND reservation.status = 'reserved'
      `).bind(orderId, attempt.id),
      env.DB.prepare(`
        INSERT INTO deliveries (
          id, order_id, invoice_number, order_received_at, route_slot_id, status, delivery_address_cipher, delivery_address_iv,
          pii_key_version, created_at, updated_at, retention_delete_at
        ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?)
      `).bind(
        deliveryId, orderId, invoiceNumber, attempt.created_at, attempt.route_slot_id, addressEncrypted.cipher, addressEncrypted.iv,
        Number(env.PII_KEY_VERSION || 1), now, now, now + RETENTION_MS
      ),
      env.DB.prepare(`
        UPDATE delivery_route_reservations
        SET status = 'confirmed', order_id = ?, delivery_id = ?, updated_at = ?
        WHERE checkout_id = ? AND slot_id = ? AND status = 'held'
      `).bind(orderId, deliveryId, now, attempt.id, attempt.route_slot_id),
      env.DB.prepare(`
        INSERT INTO order_status_tokens (id, order_id, token_hash, purpose, issued_at, expires_at)
        VALUES (?, ?, ?, 'email', ?, ?)
      `).bind(statusTokenId, orderId, statusTokenHash, now, statusTokenExpiresAt),
      env.DB.prepare("UPDATE inventory_reservations SET status = 'consumed', consumed_at = ? WHERE checkout_id = ? AND status = 'reserved'")
        .bind(now, attempt.id),
      env.DB.prepare("UPDATE verification_grants SET status = 'consumed', consumed_at = ?, payload_cipher = NULL, payload_iv = NULL WHERE id IN (?, ?) AND status = 'verified'")
        .bind(now, attempt.age_grant_id, attempt.delivery_grant_id),
      env.DB.prepare("UPDATE checkout_attempts SET status = 'paid', updated_at = ? WHERE id = ? AND status = 'created'")
        .bind(now, attempt.id),
      env.DB.prepare("UPDATE checkout_flows SET status = 'closed', last_seen_at = ? WHERE id = ?")
        .bind(now, attempt.flow_id),
      env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ?, error_code = NULL WHERE provider = 'stripe' AND event_id = ?")
        .bind(attempt.id, now, event.id),
      env.DB.prepare("INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at) VALUES (?, 'payment:webhook', 'order.created', 'order', ?, ?, ?)")
        .bind(crypto.randomUUID(), orderId, JSON.stringify({ checkoutId: attempt.id, eventId: event.id }), now),
      env.DB.prepare(`
        INSERT INTO commerce_outbox (
          id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version,
          status, attempts, next_attempt_at, created_at
        ) VALUES (?, ?, 'order_confirmation', ?, ?, ?, 'pending', 0, ?, ?)
      `).bind(
        confirmationOutboxId, orderId, confirmationEncrypted.cipher, confirmationEncrypted.iv,
        Number(env.PII_KEY_VERSION || 1), now, now
      ),
      env.DB.prepare(`
        INSERT INTO commerce_outbox (
          id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version,
          status, attempts, next_attempt_at, created_at
        ) VALUES (?, ?, 'operator_new_order', ?, ?, ?, 'pending', 0, ?, ?)
      `).bind(
        operatorOutboxId, orderId, operatorEncrypted.cipher, operatorEncrypted.iv,
        Number(env.PII_KEY_VERSION || 1), now, now
      )
    ];
    if (isSubscription) {
      statements.push(
        env.DB.prepare(`
          INSERT INTO subscriptions (
            id, order_id, payment_provider, provider_subscription_ref, provider_customer_ref, last_invoice_ref,
            status, cadence_days, terms_version, manage_token_hash,
            manage_token_issued_at, manage_token_expires_at, manage_token_revoked_at, manage_token_last_used_at,
            recipient_name_cipher, recipient_name_iv, customer_email_cipher, customer_email_iv,
            customer_phone_cipher, customer_phone_iv, delivery_address_cipher, delivery_address_iv, pii_key_version,
            service_zip, delivery_zone_id, source_retail_location_id, age_verification_ref,
            next_charge_at, cancel_at, collection_guarded, collection_guarded_at, created_at, updated_at
          ) VALUES (?, ?, 'stripe', ?, ?, ?, 'active', 30, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 1, ?, ?, ?)
        `).bind(
          subscriptionId, orderId, subscriptionRef, session.customer, invoiceRef,
          attempt.subscription_terms_version, manageTokenHash, now, now + RETENTION_MS,
          subscriptionEncrypted[0].cipher, subscriptionEncrypted[0].iv,
          subscriptionEncrypted[1].cipher, subscriptionEncrypted[1].iv,
          subscriptionEncrypted[2].cipher, subscriptionEncrypted[2].iv,
          subscriptionEncrypted[3].cipher, subscriptionEncrypted[3].iv,
          Number(env.PII_KEY_VERSION || 1), delivery.address.postalCode, attempt.delivery_zone_id,
          attempt.retail_location_id, attempt.age_provider_ref, collectionGuardedAt, now, now
        ),
        env.DB.prepare(`
          INSERT INTO subscription_items (subscription_id, sku, product_name, quantity, unit_amount, price_ref)
          SELECT ?, line.sku, sku.display_name, line.quantity, line.unit_amount, line.price_ref
          FROM checkout_lines line JOIN catalog_skus sku ON sku.sku = line.sku
          WHERE line.checkout_id = ?
        `).bind(subscriptionId, attempt.id)
      );
    }
    await env.DB.batch(statements);
    return [confirmationOutboxId, operatorOutboxId];
  } catch (error) {
    const existing = await env.DB.prepare("SELECT id FROM orders WHERE checkout_id = ?").bind(attempt.id).first();
    if (existing) {
      await env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ? WHERE provider = 'stripe' AND event_id = ?")
        .bind(attempt.id, Date.now(), event.id).run();
      return [];
    }
    await env.DB.prepare(`
      DELETE FROM fulfillment_claims
      WHERE checkout_id = ? AND event_id = ? AND provider_payment_ref = ?
    `).bind(attempt.id, event.id, paymentRef).run();
    return markPaidException(attempt.id, event.id, boundedCode(error?.message || "fulfillment_failed"), env, session);
  }
}

async function markPaidException(checkoutId, eventId, code, env, session = null) {
  const now = Date.now();
  const normalizedCode = boundedCode(code);
  const attempt = await env.DB.prepare(`
    SELECT checkout.*, age.provider_ref AS age_provider_ref,
      delivery.payload_cipher AS delivery_payload_cipher, delivery.payload_iv AS delivery_payload_iv,
      delivery.payload_key_version AS delivery_payload_key_version,
      zone.postal_code AS zone_postal_code
    FROM checkout_attempts checkout
    JOIN verification_grants age ON age.id = checkout.age_grant_id
    JOIN verification_grants delivery ON delivery.id = checkout.delivery_grant_id
    JOIN delivery_zones zone ON zone.id = checkout.delivery_zone_id
    WHERE checkout.id = ?
  `).bind(checkoutId).first();
  if (!attempt) throw codedError("checkout_not_found");

  const existingOrder = await env.DB.prepare("SELECT id, status FROM orders WHERE checkout_id = ?").bind(checkoutId).first();
  if (existingOrder) {
    await env.DB.prepare(`
      UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ?, error_code = ?
      WHERE provider = 'stripe' AND event_id = ?
    `).bind(checkoutId, now, existingOrder.status === "paid_exception" ? normalizedCode : "already_materialized", eventId).run();
    if (existingOrder.status !== "paid_exception") return [];
    const existingOutboxes = await env.DB.prepare(`
      SELECT id FROM commerce_outbox
      WHERE (subject_ref = ? AND kind = 'operator_paid_exception')
        OR (subject_ref = ? AND kind = 'order_confirmation')
    `).bind(checkoutId, existingOrder.id).all();
    return (existingOutboxes.results || []).map((row) => row.id);
  }

  await env.DB.prepare("DELETE FROM fulfillment_claims WHERE checkout_id = ? AND claimed_at < ?")
    .bind(checkoutId, now - FULFILLMENT_CLAIM_LEASE_MS).run();
  const inFlightFulfillment = await env.DB.prepare("SELECT event_id FROM fulfillment_claims WHERE checkout_id = ?")
    .bind(checkoutId).first();
  if (inFlightFulfillment) {
    throw httpError(503, "checkout_fulfillment_in_progress", "Payment fulfillment is already being reconciled.");
  }

  if (attempt.status !== "paid_exception") {
    const claimed = await env.DB.prepare(`
      UPDATE checkout_attempts SET status = 'paid_exception', updated_at = ?
      WHERE id = ? AND status IN ('creating', 'created', 'expired', 'failed')
        AND NOT EXISTS (SELECT 1 FROM orders WHERE checkout_id = ?)
        AND NOT EXISTS (SELECT 1 FROM fulfillment_claims WHERE checkout_id = ?)
      RETURNING id
    `).bind(now, checkoutId, checkoutId, checkoutId).first();
    if (!claimed) {
      const racedOrder = await env.DB.prepare("SELECT id, status FROM orders WHERE checkout_id = ?").bind(checkoutId).first();
      if (racedOrder) {
        await env.DB.prepare(`
          UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ?, error_code = 'already_materialized'
          WHERE provider = 'stripe' AND event_id = ?
        `).bind(checkoutId, now, eventId).run();
        return [];
      }
      throw httpError(503, "paid_exception_claim_pending", "The paid exception is already being reconciled.");
    }
  }

  let pausedSubscriptionRef = null;
  if (attempt.mode === "subscription") {
    const subscriptionRef = providerString(session?.subscription);
    const customerRef = providerString(session?.customer);
    if (!/^sub_[A-Za-z0-9]+$/.test(String(subscriptionRef || "")) || !/^cus_[A-Za-z0-9]+$/.test(String(customerRef || ""))) {
      throw codedError("paid_exception_subscription_reference_missing");
    }
    const paused = await paymentAdapter(env).pauseSubscriptionCollection({
      subscriptionRef,
      idempotencyKey: `paid-exception:${attempt.id}`
    });
    if (
      paused.id !== subscriptionRef || providerString(paused.customer) !== customerRef ||
      paused.pause_collection?.behavior !== "void" ||
      Boolean(paused.livemode) !== (env.PAYMENT_EXPECT_LIVEMODE === "true")
    ) throw codedError("paid_exception_subscription_pause_unconfirmed");
    pausedSubscriptionRef = subscriptionRef;
  }

  let delivery = null;
  if (attempt.delivery_payload_cipher && attempt.delivery_payload_iv && attempt.delivery_payload_key_version) {
    try {
      delivery = JSON.parse(await decryptText(
        attempt.delivery_payload_cipher,
        attempt.delivery_payload_iv,
        piiKeyForVersion(env, attempt.delivery_payload_key_version),
        grantAad(attempt.flow_id, attempt.delivery_grant_id, "delivery")
      ));
    } catch {
      delivery = null;
    }
  }

  const providerInvoiceRef = providerString(session?.invoice);
  let providerPaymentRef = providerString(session?.payment_intent) || providerString(attempt.provider_payment_ref);
  if (!/^pi_[A-Za-z0-9]+$/.test(String(providerPaymentRef || "")) && attempt.mode === "subscription" && /^in_[A-Za-z0-9]+$/.test(String(providerInvoiceRef || ""))) {
    const invoice = await paymentAdapter(env).retrieveInvoice(providerInvoiceRef);
    const invoicePaymentRef = providerString(invoice?.payment_intent);
    if (
      invoice?.id !== providerInvoiceRef || providerString(invoice?.subscription) !== providerString(session?.subscription) ||
      providerString(invoice?.customer) !== providerString(session?.customer) ||
      Boolean(invoice?.livemode) !== (env.PAYMENT_EXPECT_LIVEMODE === "true") ||
      !/^pi_[A-Za-z0-9]+$/.test(String(invoicePaymentRef || ""))
    ) throw codedError("paid_exception_invoice_identity_invalid");
    providerPaymentRef = invoicePaymentRef;
  }
  if (!/^pi_[A-Za-z0-9]+$/.test(String(providerPaymentRef || ""))) {
    throw codedError("paid_exception_payment_reference_missing");
  }
  const amounts = paidExceptionAmounts(session, attempt);
  const customerEmail = providerString(session?.customer_details?.email) || providerString(delivery?.email);
  const providerCurrency = String(session?.currency || attempt.currency || "usd").toLowerCase();
  if (providerCurrency !== "usd") {
    return recordUnmaterializedPaidException(
      attempt, eventId, normalizedCode, env, session, providerPaymentRef, providerInvoiceRef,
      providerCurrency, amounts, customerEmail, now
    );
  }

  const orderId = crypto.randomUUID();
  const deliveryId = crypto.randomUUID();
  const fallbackAddress = {
    nonRoutable: true,
    reason: "paid_exception_address_unavailable",
    postalCode: attempt.zone_postal_code
  };
  const address = delivery?.address || fallbackAddress;
  const recipientName = providerString(delivery?.recipientName);
  const customerPhone = providerString(delivery?.phone);
  const [addressEncrypted, recipientEncrypted, emailEncrypted, phoneEncrypted] = await Promise.all([
    encryptText(JSON.stringify(address), env.PII_ENCRYPTION_KEY, `order:${orderId}:address`),
    encryptOptional(recipientName, env.PII_ENCRYPTION_KEY, `order:${orderId}:recipient-name`),
    encryptOptional(customerEmail, env.PII_ENCRYPTION_KEY, `order:${orderId}:email`),
    encryptOptional(customerPhone, env.PII_ENCRYPTION_KEY, `order:${orderId}:phone`)
  ]);
  const orderReference = publicOrderReference(orderId);
  const outboxId = crypto.randomUUID();
  const payload = await encryptText(JSON.stringify({
    template: "snus-operator-paid-exception",
    email: env.OPERATIONS_EMAIL,
    checkoutReference: publicOrderReference(checkoutId),
    orderReference,
    eventId,
    code: normalizedCode,
    providerSessionRef: providerString(session?.id) || providerString(attempt.provider_session_id),
    providerPaymentRef,
    providerInvoiceRef,
    providerSubscriptionRef: pausedSubscriptionRef,
    providerSubscriptionPaused: Boolean(pausedSubscriptionRef),
    providerAmounts: amounts.raw,
    providerCurrency,
    operationsUrl: `${new URL(env.PUBLIC_ORIGIN).origin}/ops.html`
  }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${outboxId}`);
  const customerOutboxId = customerEmail ? crypto.randomUUID() : null;
  const statusToken = customerEmail ? `ost_${randomToken()}` : null;
  const statusTokenId = customerEmail ? crypto.randomUUID() : null;
  const statusTokenExpiresAt = Math.min(now + ORDER_STATUS_TOKEN_TTL_MS, now + RETENTION_MS);
  const statusUrl = statusToken
    ? `${new URL(env.PUBLIC_ORIGIN).origin}/order-confirmation.html?ref=${encodeURIComponent(orderReference)}#token=${encodeURIComponent(statusToken)}`
    : null;
  const customerPayload = customerOutboxId ? await encryptText(JSON.stringify({
    template: "snus-order-paid-exception",
    email: customerEmail,
    orderReference,
    statusUrl,
    paymentStatus: "paid_exception",
    message: "A charge was reported, but its totals require review. Do not pay again. Delivery is cancelled unless the operator resolves the exception and contacts you."
  }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${customerOutboxId}`) : null;
  const invoiceNumber = `SS-${orderId.replace(/-/g, "").slice(0, 12).toUpperCase()}`;
  const statements = [
    env.DB.prepare(`
      UPDATE checkout_attempts SET status = 'paid_exception', provider_payment_ref = ?, updated_at = ?
      WHERE id = ? AND status IN ('creating', 'created', 'expired', 'failed')
    `).bind(providerPaymentRef, now, checkoutId),
    env.DB.prepare("UPDATE inventory_reservations SET status = 'consumed', consumed_at = ? WHERE checkout_id = ? AND status = 'reserved'")
      .bind(now, checkoutId),
    env.DB.prepare(`
      UPDATE verification_grants
      SET status = 'consumed', consumed_at = ?, payload_cipher = NULL, payload_iv = NULL
      WHERE id IN (
        SELECT age_grant_id FROM checkout_attempts WHERE id = ?
        UNION SELECT delivery_grant_id FROM checkout_attempts WHERE id = ?
      ) AND status = 'verified'
    `).bind(now, checkoutId, checkoutId),
    env.DB.prepare(`
      UPDATE checkout_flows SET status = 'closed', last_seen_at = ?
      WHERE id = (SELECT flow_id FROM checkout_attempts WHERE id = ?)
    `).bind(now, checkoutId),
    env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ?, error_code = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind(checkoutId, now, normalizedCode, eventId),
    env.DB.prepare(`
      INSERT INTO orders (
        id, checkout_id, subscription_id, payment_provider, provider_payment_ref, provider_invoice_ref,
        customer_email_cipher, customer_email_iv,
        recipient_name_cipher, recipient_name_iv, customer_phone_cipher, customer_phone_iv,
        delivery_address_cipher, delivery_address_iv, pii_key_version,
        service_zip, age_verification_ref, source_retail_location_id, status, payment_amount_authority,
        subtotal_amount, discount_amount, delivery_amount, tax_amount, total_amount, currency,
        privacy_policy_version, terms_version, created_at, updated_at, retention_delete_at
      ) VALUES (?, ?, NULL, 'stripe', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'paid_exception', ?, ?, ?, ?, ?, ?, 'usd', ?, ?, ?, ?, ?)
    `).bind(
      orderId, checkoutId, providerPaymentRef, providerInvoiceRef,
      emailEncrypted?.cipher || null, emailEncrypted?.iv || null,
      recipientEncrypted?.cipher || null, recipientEncrypted?.iv || null,
      phoneEncrypted?.cipher || null, phoneEncrypted?.iv || null,
      addressEncrypted.cipher, addressEncrypted.iv, Number(env.PII_KEY_VERSION || 1),
      providerString(address?.postalCode) || attempt.zone_postal_code,
      attempt.age_provider_ref, attempt.retail_location_id,
      amounts.authority, amounts.subtotalAmount, amounts.discountAmount, amounts.deliveryAmount, amounts.taxAmount, amounts.totalAmount,
      attempt.privacy_policy_version, attempt.terms_version, now, now, now + RETENTION_MS
    ),
    env.DB.prepare(`
      INSERT INTO order_items (order_id, sku, product_name, quantity, unit_amount, lot_id)
      SELECT ?, line.sku, sku.display_name, reservation.quantity, line.unit_amount, reservation.lot_id
      FROM checkout_lines line
      JOIN catalog_skus sku ON sku.sku = line.sku
      JOIN inventory_reservations reservation ON reservation.checkout_id = line.checkout_id
      JOIN inventory_lots lot ON lot.id = reservation.lot_id AND lot.sku = line.sku
      WHERE line.checkout_id = ?
    `).bind(orderId, checkoutId),
    env.DB.prepare(`
      INSERT INTO deliveries (
        id, order_id, invoice_number, order_received_at, route_slot_id, status, failed_reason,
        delivery_address_cipher, delivery_address_iv, pii_key_version, created_at, updated_at, retention_delete_at
      ) VALUES (?, ?, ?, ?, ?, 'cancelled', ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      deliveryId, orderId, invoiceNumber, attempt.created_at, attempt.route_slot_id, normalizedCode,
      addressEncrypted.cipher, addressEncrypted.iv, Number(env.PII_KEY_VERSION || 1), now, now, now + RETENTION_MS
    ),
    env.DB.prepare(`
      UPDATE delivery_route_reservations
      SET status = 'cancelled', order_id = ?, delivery_id = ?, updated_at = ?
      WHERE checkout_id = ? AND slot_id = ? AND status = 'held'
    `).bind(orderId, deliveryId, now, checkoutId, attempt.route_slot_id),
    env.DB.prepare("INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at) VALUES (?, ?, 'checkout.paid_exception', 'checkout', ?, ?, ?)")
      .bind(crypto.randomUUID(), eventId ? "payment:webhook" : "system:maintenance", checkoutId, JSON.stringify({ eventId, code: normalizedCode, orderId }), now),
    env.DB.prepare("INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at) VALUES (?, ?, 'order.paid_exception', 'order', ?, ?, ?)")
      .bind(crypto.randomUUID(), eventId ? "payment:webhook" : "system:maintenance", orderId, JSON.stringify({
        checkoutId,
        eventId,
        code: normalizedCode,
        providerSessionRef: providerString(session?.id) || providerString(attempt.provider_session_id),
        providerPaymentRef,
        providerInvoiceRef,
        providerSubscriptionRef: pausedSubscriptionRef,
        providerSubscriptionPaused: Boolean(pausedSubscriptionRef),
        providerCurrency,
        providerAmounts: amounts.raw,
        deliveryStatus: "cancelled"
      }), now),
    env.DB.prepare(`
      INSERT INTO commerce_outbox (
        id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version,
        status, attempts, next_attempt_at, created_at
      ) VALUES (?, ?, 'operator_paid_exception', ?, ?, ?, 'pending', 0, ?, ?)
      ON CONFLICT(subject_ref, kind) DO NOTHING
    `).bind(outboxId, checkoutId, payload.cipher, payload.iv, Number(env.PII_KEY_VERSION || 1), now, now)
  ];
  if (statusToken && statusTokenId && customerOutboxId && customerPayload) {
    statements.push(
      env.DB.prepare(`
        INSERT INTO order_status_tokens (id, order_id, token_hash, purpose, issued_at, expires_at)
        VALUES (?, ?, ?, 'email', ?, ?)
      `).bind(statusTokenId, orderId, await sha256(statusToken), now, statusTokenExpiresAt),
      env.DB.prepare(`
        INSERT INTO commerce_outbox (
          id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version,
          status, attempts, next_attempt_at, created_at
        ) VALUES (?, ?, 'order_confirmation', ?, ?, ?, 'pending', 0, ?, ?)
        ON CONFLICT(subject_ref, kind) DO NOTHING
      `).bind(
        customerOutboxId, orderId, customerPayload.cipher, customerPayload.iv,
        Number(env.PII_KEY_VERSION || 1), now, now
      )
    );
  }
  await env.DB.batch(statements);
  const stored = await env.DB.prepare(`
    SELECT id FROM commerce_outbox
    WHERE (subject_ref = ? AND kind = 'operator_paid_exception')
      OR (subject_ref = ? AND kind = 'order_confirmation')
  `).bind(checkoutId, orderId).all();
  return (stored.results || []).map((row) => row.id);
}

async function recordUnmaterializedPaidException(
  attempt, eventId, code, env, session, providerPaymentRef, providerInvoiceRef, providerCurrency, amounts, customerEmail, now
) {
  const providerSessionRef = providerString(session?.id) || providerString(attempt.provider_session_id);
  const providerAmountTotal = nonnegativeInteger(amounts.raw?.amountTotal);
  const amountAuthority = providerAmountTotal && providerAmountTotal > 0 ? "provider_session" : "unavailable";
  if (attempt.provider_payment_ref && attempt.provider_payment_ref !== providerPaymentRef) {
    throw codedError("stripe_exception_payment_identity_invalid");
  }
  const ensurePaymentReferenceStatement = env.DB.prepare(`
    UPDATE checkout_attempts
    SET status = 'paid_exception', provider_payment_ref = ?, updated_at = ?
    WHERE id = ?
      AND status IN ('creating', 'created', 'expired', 'failed', 'paid_exception')
      AND (provider_payment_ref IS NULL OR provider_payment_ref = ?)
      AND NOT EXISTS (SELECT 1 FROM orders WHERE orders.checkout_id = checkout_attempts.id)
  `).bind(providerPaymentRef, now, attempt.id, providerPaymentRef);
  const initialFinancialStatement = env.DB.prepare(`
    INSERT INTO checkout_exception_financials (
      checkout_id, payment_provider, provider_session_ref, provider_payment_ref,
      provider_currency, amount_total, amount_authority, refunded_amount,
      refund_status, dispute_status, financial_status, resolution_state,
      created_at, updated_at
    ) SELECT id, 'stripe', ?, ?, ?, ?, ?, 0, 'none', 'none', 'paid', 'manual_review', ?, ?
    FROM checkout_attempts
    WHERE id = ? AND status = 'paid_exception'
      AND NOT EXISTS (SELECT 1 FROM orders WHERE orders.checkout_id = checkout_attempts.id)
    ON CONFLICT(checkout_id) DO NOTHING
  `).bind(
    providerSessionRef, providerPaymentRef, providerCurrency,
    amountAuthority === "provider_session" ? providerAmountTotal : null, amountAuthority,
    now, now, attempt.id
  );
  const existingOutboxes = await env.DB.prepare(`
    SELECT id, kind FROM commerce_outbox WHERE subject_ref = ?
      AND kind IN ('operator_paid_exception', 'order_confirmation')
  `).bind(attempt.id).all();
  if (attempt.status === "paid_exception" && (existingOutboxes.results || []).some((row) => row.kind === "operator_paid_exception")) {
    await env.DB.batch([
      ensurePaymentReferenceStatement,
      initialFinancialStatement,
      env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ?, error_code = ? WHERE provider = 'stripe' AND event_id = ?")
        .bind(attempt.id, now, code, eventId)
    ]);
    return (existingOutboxes.results || []).map((row) => row.id);
  }

  const outboxId = crypto.randomUUID();
  const payload = await encryptText(JSON.stringify({
    template: "snus-operator-paid-exception",
    email: env.OPERATIONS_EMAIL,
    checkoutReference: publicOrderReference(attempt.id),
    eventId,
    code,
    providerSessionRef: providerString(session?.id) || providerString(attempt.provider_session_id),
    providerPaymentRef,
    providerInvoiceRef,
    providerAmounts: amounts.raw,
    providerCurrency,
    operationsUrl: `${new URL(env.PUBLIC_ORIGIN).origin}/ops.html`,
    operatorNote: "This paid exception cannot be represented in the USD-only orders table. Review the audit record and Stripe immediately."
  }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${outboxId}`);
  const customerOutboxId = customerEmail ? crypto.randomUUID() : null;
  const customerPayload = customerOutboxId ? await encryptText(JSON.stringify({
    template: "snus-order-paid-exception",
    email: customerEmail,
    checkoutReference: publicOrderReference(attempt.id),
    paymentStatus: "paid_exception",
    message: "A charge was reported in an unexpected currency and requires manual review. Do not pay again or expect delivery. Reply to this notice or contact support with the case reference."
  }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${customerOutboxId}`) : null;
  const statements = [
    ensurePaymentReferenceStatement,
    initialFinancialStatement,
    env.DB.prepare("UPDATE inventory_reservations SET status = 'consumed', consumed_at = ? WHERE checkout_id = ? AND status = 'reserved'")
      .bind(now, attempt.id),
    env.DB.prepare("UPDATE delivery_route_reservations SET status = 'released', updated_at = ? WHERE checkout_id = ? AND status = 'held'")
      .bind(now, attempt.id),
    env.DB.prepare(`
      UPDATE verification_grants
      SET status = 'consumed', consumed_at = ?, payload_cipher = NULL, payload_iv = NULL
      WHERE id IN (?, ?) AND status = 'verified'
    `).bind(now, attempt.age_grant_id, attempt.delivery_grant_id),
    env.DB.prepare("UPDATE checkout_flows SET status = 'closed', last_seen_at = ? WHERE id = ?")
      .bind(now, attempt.flow_id),
    env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ?, error_code = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind(attempt.id, now, code, eventId),
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      VALUES (?, ?, 'checkout.paid_exception_unmaterialized', 'checkout', ?, ?, ?)
    `).bind(
      crypto.randomUUID(), eventId ? "payment:webhook" : "system:maintenance", attempt.id,
      JSON.stringify({
        eventId,
        code,
        reason: "orders_currency_constraint",
        providerSessionRef: providerString(session?.id) || providerString(attempt.provider_session_id),
        providerPaymentRef,
        providerInvoiceRef,
        providerCurrency,
        providerAmounts: amounts.raw
      }),
      now
    ),
    env.DB.prepare(`
      INSERT INTO commerce_outbox (
        id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version,
        status, attempts, next_attempt_at, created_at
      ) VALUES (?, ?, 'operator_paid_exception', ?, ?, ?, 'pending', 0, ?, ?)
      ON CONFLICT(subject_ref, kind) DO NOTHING
    `).bind(outboxId, attempt.id, payload.cipher, payload.iv, Number(env.PII_KEY_VERSION || 1), now, now)
  ];
  if (customerOutboxId && customerPayload) {
    statements.push(env.DB.prepare(`
      INSERT INTO commerce_outbox (
        id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version,
        status, attempts, next_attempt_at, created_at
      ) VALUES (?, ?, 'order_confirmation', ?, ?, ?, 'pending', 0, ?, ?)
      ON CONFLICT(subject_ref, kind) DO NOTHING
    `).bind(
      customerOutboxId, attempt.id, customerPayload.cipher, customerPayload.iv,
      Number(env.PII_KEY_VERSION || 1), now, now
    ));
  }
  await env.DB.batch(statements);
  const stored = await env.DB.prepare(`
    SELECT id FROM commerce_outbox WHERE subject_ref = ?
      AND kind IN ('operator_paid_exception', 'order_confirmation')
  `).bind(attempt.id).all();
  return (stored.results || []).map((row) => row.id);
}

async function encryptOptional(value, key, aad) {
  return value ? encryptText(value, key, aad) : null;
}

function providerString(value) {
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

function paidExceptionAmounts(session, attempt) {
  const raw = {
    amountSubtotal: nonnegativeInteger(session?.amount_subtotal),
    amountDiscount: nonnegativeInteger(session?.total_details?.amount_discount),
    amountTax: nonnegativeInteger(session?.total_details?.amount_tax),
    amountTotal: nonnegativeInteger(session?.amount_total)
  };
  if (
    raw.amountSubtotal !== null && raw.amountDiscount !== null && raw.amountTax !== null && raw.amountTotal !== null
    && raw.amountDiscount <= raw.amountSubtotal
    && raw.amountTotal === raw.amountSubtotal - raw.amountDiscount + raw.amountTax
  ) {
    const expectedDelivery = nonnegativeInteger(attempt.delivery_amount) || 0;
    const deliveryAmount = expectedDelivery <= raw.amountSubtotal ? expectedDelivery : 0;
    const subtotalAmount = raw.amountSubtotal - deliveryAmount;
    if (raw.amountDiscount <= subtotalAmount) {
      return { subtotalAmount, discountAmount: raw.amountDiscount, deliveryAmount, taxAmount: raw.amountTax, totalAmount: raw.amountTotal, authority: "provider_reported", raw };
    }
    return { subtotalAmount: raw.amountSubtotal, discountAmount: raw.amountDiscount, deliveryAmount: 0, taxAmount: raw.amountTax, totalAmount: raw.amountTotal, authority: "provider_reported", raw };
  }
  const actualTotal = raw.amountTotal ?? nonnegativeInteger(attempt.total_amount) ?? 0;
  return {
    subtotalAmount: actualTotal,
    discountAmount: 0,
    deliveryAmount: 0,
    taxAmount: 0,
    totalAmount: actualTotal,
    authority: raw.amountTotal === null ? "local_fallback" : "provider_reported",
    raw
  };
}

function nonnegativeInteger(value) {
  const number = Number(value);
  return Number.isInteger(number) && number >= 0 ? number : null;
}

export async function reconcileExpiredStripeCheckouts(env, now = Date.now()) {
  let failures = 0;
  const due = await env.DB.prepare(`
    SELECT checkout.id, checkout.flow_id, checkout.provider_session_id
    FROM checkout_attempts checkout
    WHERE checkout.payment_provider = 'stripe' AND checkout.status = 'created'
      AND checkout.provider_session_id IS NOT NULL
      AND EXISTS (
        SELECT 1 FROM inventory_reservations reservation
        WHERE reservation.checkout_id = checkout.id
          AND reservation.status = 'reserved' AND reservation.expires_at <= ?
      )
    ORDER BY checkout.expires_at
    LIMIT 25
  `).bind(now).all();
  const adapter = paymentAdapter(env);
  for (const attempt of due.results || []) {
    try {
      let session = await adapter.retrieveSession(attempt.provider_session_id);
      if (providerString(session?.id) !== attempt.provider_session_id) {
        throw codedError("expiry_reconciliation_session_mismatch");
      }

      if (session.payment_status === "paid") {
        await markPaidException(
          attempt.id,
          null,
          checkoutSessionIdentityMatches(session, attempt.id, env)
            ? "payment_confirmed_during_expiry_reconciliation"
            : "expiry_reconciliation_paid_identity_mismatch",
          env,
          session
        );
        continue;
      }
      if (!checkoutSessionIdentityMatches(session, attempt.id, env) || session.payment_status !== "unpaid") {
        throw codedError("expiry_reconciliation_not_releasable");
      }

      if (session.status === "open") {
        session = await adapter.expireSession(attempt.provider_session_id);
        if (session?.payment_status === "paid") {
          await markPaidException(attempt.id, null, "payment_confirmed_during_expiry_reconciliation", env, session);
          continue;
        }
      }
      if (
        providerString(session?.id) !== attempt.provider_session_id
        || !checkoutSessionIdentityMatches(session, attempt.id, env)
        || session.payment_status !== "unpaid"
        || session.status !== "expired"
      ) {
        throw codedError("expiry_reconciliation_not_releasable");
      }

      await env.DB.batch([
        env.DB.prepare("UPDATE inventory_reservations SET status = 'expired', released_at = ? WHERE checkout_id = ? AND status = 'reserved' AND expires_at <= ?")
          .bind(now, attempt.id, now),
        env.DB.prepare("UPDATE delivery_route_reservations SET status = 'expired', updated_at = ? WHERE checkout_id = ? AND status = 'held' AND hold_expires_at <= ?")
          .bind(now, attempt.id, now),
        env.DB.prepare("UPDATE checkout_attempts SET status = 'expired', updated_at = ? WHERE id = ? AND status = 'created'")
          .bind(now, attempt.id),
        env.DB.prepare("UPDATE checkout_flows SET status = 'expired', last_seen_at = ? WHERE id = ? AND status = 'checkout_created'")
          .bind(now, attempt.flow_id),
        env.DB.prepare(`
          INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
          VALUES (?, 'system:maintenance', 'checkout.provider_expiry_confirmed', 'checkout', ?, ?, ?)
        `).bind(
          crypto.randomUUID(), attempt.id,
          JSON.stringify({ providerSessionRef: attempt.provider_session_id, providerStatus: session.status, paymentStatus: session.payment_status }),
          now
        )
      ]);
    } catch (error) {
      failures += 1;
      console.error("checkout_expiry_reconciliation_failed", attempt.id, boundedCode(error?.code || error?.message || "unknown"));
    }
  }
  return { attempted: (due.results || []).length, failures };
}

export async function expireAbandonedCreatingCheckouts(env, now = Date.now()) {
  const due = await env.DB.prepare(`
    SELECT checkout.id, checkout.flow_id
    FROM checkout_attempts checkout
    WHERE checkout.payment_provider = 'stripe' AND checkout.status = 'creating'
      AND checkout.provider_session_id IS NULL
      AND checkout.provider_session_ambiguous = 0
      AND checkout.provider_session_phase IN ('not_prepared', 'session_preparing', 'session_ready')
      AND EXISTS (
        SELECT 1 FROM inventory_reservations reservation
        WHERE reservation.checkout_id = checkout.id
          AND reservation.status = 'reserved' AND reservation.expires_at <= ?
      )
    ORDER BY checkout.expires_at LIMIT 25
  `).bind(now).all();
  let expired = 0;
  for (const attempt of due.results || []) {
    const results = await env.DB.batch([
      env.DB.prepare(`
        UPDATE checkout_attempts
        SET status = 'expired', provider_last_error_code = 'local_creation_abandoned', updated_at = ?
        WHERE id = ? AND status = 'creating' AND provider_session_id IS NULL
          AND provider_session_ambiguous = 0
          AND provider_session_phase IN ('not_prepared', 'session_preparing', 'session_ready')
          AND EXISTS (
            SELECT 1 FROM inventory_reservations reservation
            WHERE reservation.checkout_id = checkout_attempts.id
              AND reservation.status = 'reserved' AND reservation.expires_at <= ?
          )
      `).bind(now, attempt.id, now),
      env.DB.prepare(`
        UPDATE inventory_reservations SET status = 'expired', released_at = ?
        WHERE checkout_id = ? AND status = 'reserved' AND expires_at <= ? AND EXISTS (
          SELECT 1 FROM checkout_attempts
          WHERE id = ? AND status = 'expired' AND provider_last_error_code = 'local_creation_abandoned' AND updated_at = ?
        )
      `).bind(now, attempt.id, now, attempt.id, now),
      env.DB.prepare(`
        UPDATE delivery_route_reservations SET status = 'expired', updated_at = ?
        WHERE checkout_id = ? AND status = 'held' AND hold_expires_at <= ? AND EXISTS (
          SELECT 1 FROM checkout_attempts
          WHERE id = ? AND status = 'expired' AND provider_last_error_code = 'local_creation_abandoned' AND updated_at = ?
        )
      `).bind(now, attempt.id, now, attempt.id, now),
      env.DB.prepare(`
        UPDATE checkout_flows SET status = 'expired', last_seen_at = ?
        WHERE id = ? AND status IN ('active', 'checkout_created') AND EXISTS (
          SELECT 1 FROM checkout_attempts
          WHERE id = ? AND status = 'expired' AND provider_last_error_code = 'local_creation_abandoned' AND updated_at = ?
        )
      `).bind(now, attempt.flow_id, attempt.id, now),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        SELECT ?, 'system:maintenance', 'checkout.local_creation_abandoned', 'checkout', ?, '{}', ?
        WHERE EXISTS (
          SELECT 1 FROM checkout_attempts
          WHERE id = ? AND status = 'expired' AND provider_last_error_code = 'local_creation_abandoned' AND updated_at = ?
        )
      `).bind(crypto.randomUUID(), attempt.id, now, attempt.id, now)
    ]);
    if (Number(results[0]?.meta?.changes || 0) === 1) expired += 1;
  }
  return { expired };
}

function checkoutSessionIdentityMatches(session, checkoutId, env) {
  return providerString(session?.id) !== null
    && session.client_reference_id === checkoutId
    && session.metadata?.checkout_id === checkoutId
    && Boolean(session.livemode) === (env.PAYMENT_EXPECT_LIVEMODE === "true");
}

async function closeFailedCheckout(event, env) {
  const eventSession = event.data.object;
  const session = await paymentAdapter(env).retrieveSession(eventSession.id);
  if (providerString(session?.id) !== eventSession.id) throw codedError("failed_checkout_session_mismatch");
  let attempt = await env.DB.prepare(`
    SELECT id, flow_id, provider_customer_ref, mode
    FROM checkout_attempts WHERE payment_provider = 'stripe' AND provider_session_id = ?
  `)
    .bind(session.id).first();
  if (!attempt) {
    const checkoutId = session.metadata?.checkout_id || session.client_reference_id;
    if (
      /^[0-9a-f-]{36}$/i.test(String(checkoutId || "")) &&
      checkoutId === session.client_reference_id && session.metadata?.checkout_id === checkoutId &&
      typeof session.metadata?.flow_id === "string"
    ) {
      const candidate = await env.DB.prepare(`
        SELECT id, flow_id, provider_session_id, provider_customer_ref, mode FROM checkout_attempts
        WHERE id = ? AND payment_provider = 'stripe' AND status IN ('creating', 'created')
      `).bind(checkoutId).first();
      const sessionCustomer = providerString(session.customer);
      if (
        candidate && candidate.flow_id === session.metadata.flow_id &&
        (!candidate.provider_session_id || candidate.provider_session_id === session.id) &&
        /^cus_[A-Za-z0-9]+$/.test(String(sessionCustomer || "")) &&
        (!candidate.provider_customer_ref || candidate.provider_customer_ref === sessionCustomer) &&
        session.mode === (candidate.mode === "subscription" ? "subscription" : "payment") &&
        session.currency === "usd" &&
        Boolean(session.livemode) === (env.PAYMENT_EXPECT_LIVEMODE === "true")
      ) {
        const recovered = await env.DB.prepare(`
          UPDATE checkout_attempts
          SET provider_session_id = ?, provider_customer_ref = COALESCE(provider_customer_ref, ?),
            provider_session_phase = 'session_created', provider_last_error_code = NULL, updated_at = ?
          WHERE id = ? AND status IN ('creating', 'created') AND (provider_session_id IS NULL OR provider_session_id = ?)
            AND (provider_customer_ref IS NULL OR provider_customer_ref = ?)
        `).bind(session.id, sessionCustomer, Date.now(), candidate.id, session.id, sessionCustomer).run();
        if (Number(recovered.meta?.changes || 0) === 1) attempt = { ...candidate, provider_customer_ref: sessionCustomer };
      }
    }
  }
  if (!attempt) {
    await env.DB.prepare("UPDATE payment_events SET status = 'ignored', processed_at = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind(Date.now(), event.id).run();
    return;
  }
  const sessionCustomer = providerString(session.customer);
  if (
    !checkoutSessionIdentityMatches(session, attempt.id, env) ||
    session.metadata?.flow_id !== attempt.flow_id ||
    !/^cus_[A-Za-z0-9]+$/.test(String(sessionCustomer || "")) ||
    sessionCustomer !== attempt.provider_customer_ref ||
    session.mode !== (attempt.mode === "subscription" ? "subscription" : "payment") ||
    session.currency !== "usd"
  ) throw codedError("failed_checkout_identity_mismatch");
  if (session.payment_status === "paid") {
    await markPaidException(attempt.id, event.id, "payment_confirmed_during_failure_reconciliation", env, session);
    return;
  }
  const expectedStatus = event.type === "checkout.session.expired" ? "expired" : "complete";
  if (session.payment_status !== "unpaid" || session.status !== expectedStatus) {
    throw codedError("failed_checkout_not_terminal");
  }
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare("UPDATE checkout_attempts SET status = ?, updated_at = ? WHERE id = ? AND status IN ('creating', 'created')")
      .bind(event.type === "checkout.session.expired" ? "expired" : "failed", now, attempt.id),
    env.DB.prepare("UPDATE inventory_reservations SET status = ?, released_at = ? WHERE checkout_id = ? AND status = 'reserved'")
      .bind(event.type === "checkout.session.expired" ? "expired" : "released", now, attempt.id),
    env.DB.prepare("UPDATE delivery_route_reservations SET status = ?, updated_at = ? WHERE checkout_id = ? AND status = 'held'")
      .bind(event.type === "checkout.session.expired" ? "expired" : "released", now, attempt.id),
    env.DB.prepare("UPDATE checkout_flows SET status = ?, last_seen_at = ? WHERE id = ? AND status IN ('active', 'checkout_created')")
      .bind(event.type === "checkout.session.expired" ? "expired" : "cancelled", now, attempt.flow_id),
    env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind(attempt.id, now, event.id)
  ]);
}

async function updateOrderFromCharge(event, env, status) {
  const object = event.data.object;
  let charge = object;
  if (status === "disputed") {
    const chargeRef = providerString(object.charge);
    if (!chargeRef || !/^ch_[A-Za-z0-9]+$/.test(chargeRef)) throw codedError("stripe_dispute_charge_reference_invalid");
    charge = await paymentAdapter(env).retrieveCharge(chargeRef);
    if (
      charge?.id !== chargeRef ||
      Boolean(charge?.livemode) !== (env.PAYMENT_EXPECT_LIVEMODE === "true") ||
      (providerString(object.payment_intent) && providerString(object.payment_intent) !== providerString(charge.payment_intent))
    ) throw codedError("stripe_dispute_charge_identity_invalid");
  }
  const paymentRef = providerString(charge.payment_intent);
  if (!paymentRef || !/^pi_[A-Za-z0-9]+$/.test(paymentRef)) {
    throw codedError("stripe_charge_payment_reference_invalid");
  }
  const order = await env.DB.prepare(`
    SELECT orders.id, orders.checkout_id, orders.subscription_id, orders.status,
      orders.total_amount, orders.refunded_amount,
      subscription.provider_subscription_ref, subscription.provider_customer_ref
    FROM orders
    LEFT JOIN subscriptions subscription ON subscription.id = orders.subscription_id
    WHERE orders.payment_provider = 'stripe' AND orders.provider_payment_ref = ?
  `)
    .bind(paymentRef).first();
  if (!order) {
    if (await reconcileUnmaterializedCheckoutException(event, env, charge, paymentRef, status, status === "disputed" ? object : null)) return;
    const exception = await env.DB.prepare(`
      SELECT provider_invoice_ref, subscription_id, financial_status, amount_total, refunded_amount
      FROM subscription_renewal_claims WHERE provider_payment_ref = ? AND status = 'paid_exception'
    `).bind(paymentRef).first();
    if (!exception) throw httpError(503, "payment_order_not_materialized", "The order is not ready for this payment event yet.");
    await updateRenewalExceptionFromCharge(event, env, status, paymentRef, exception);
    return;
  }
  const renewalException = order.subscription_id ? await env.DB.prepare(`
    SELECT provider_invoice_ref, subscription_id, financial_status, amount_total, refunded_amount
    FROM subscription_renewal_claims
    WHERE provider_payment_ref = ? AND subscription_id = ? AND status = 'paid_exception'
  `).bind(paymentRef, order.subscription_id).first() : null;
  const now = Date.now();
  if (status === "refunded") {
    const amount = Number(charge.amount);
    const amountRefunded = Number(charge.amount_refunded);
    const isFullRefund = charge.refunded === true && amountRefunded === amount;
    if (
      charge.currency !== "usd" || !Number.isSafeInteger(amount) || !Number.isSafeInteger(amountRefunded) ||
      amount < 0 || amountRefunded < 0 || amountRefunded > amount || amount !== Number(order.total_amount) ||
      (charge.refunded === true) !== (amountRefunded === amount) ||
      (renewalException && amount !== Number(renewalException.amount_total))
    ) throw codedError("stripe_charge_refund_amount_invalid");

    const previousRefunded = Number(order.refunded_amount || 0);
    const isStale = amountRefunded < previousRefunded;
    const subscriptionTargetStatus = !isStale && isFullRefund
      ? await pauseFinanciallyAffectedSubscription(order, env, "full-refund")
      : null;
    const statements = [
      env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ? WHERE provider = 'stripe' AND event_id = ?")
        .bind(order.checkout_id || null, now, event.id),
      env.DB.prepare("INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at) VALUES (?, 'payment:webhook', ?, 'order', ?, ?, ?)")
        .bind(
          crypto.randomUUID(),
          isStale ? "order.refund_snapshot_ignored" : isFullRefund ? "order.refunded" : "order.partial_refund",
          order.id,
          JSON.stringify({
            checkoutId: order.checkout_id || null,
            subscriptionId: order.subscription_id || null,
            eventId: event.id,
            paymentRef,
            amount,
            amountRefunded,
            previousRefunded,
            fullRefund: isFullRefund,
            stale: isStale
          }),
          now
        )
    ];
    if (renewalException) {
      const claimPreviousRefunded = Number(renewalException.refunded_amount || 0);
      const claimIsStale = amountRefunded < claimPreviousRefunded;
      if (!claimIsStale) {
        statements.push(env.DB.prepare(`
          UPDATE subscription_renewal_claims
          SET refunded_amount = ?, financial_status = ?, resolved_at = CASE WHEN ? = 1 THEN ? ELSE resolved_at END
          WHERE provider_invoice_ref = ? AND provider_payment_ref = ? AND subscription_id = ?
            AND status = 'paid_exception' AND refunded_amount <= ?
        `).bind(
          amountRefunded, isFullRefund ? "refunded" : "partially_refunded", isFullRefund ? 1 : 0, now,
          renewalException.provider_invoice_ref, paymentRef, renewalException.subscription_id, amountRefunded
        ));
      }
      statements.push(env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'payment:webhook', ?, 'subscription', ?, ?, ?)
      `).bind(
        crypto.randomUUID(),
        claimIsStale ? "subscription.renewal_refund_snapshot_ignored" : isFullRefund ? "subscription.renewal_refunded" : "subscription.renewal_partial_refund",
        renewalException.subscription_id,
        JSON.stringify({ eventId: event.id, invoiceRef: renewalException.provider_invoice_ref, paymentRef, amount, amountRefunded, previousRefunded: claimPreviousRefunded }),
        now
      ));
    }
    if (!isStale) {
      statements.unshift(
        env.DB.prepare(`
          UPDATE orders
          SET status = CASE WHEN ? = 1 THEN 'refunded' ELSE status END, refunded_amount = ?, updated_at = ?
          WHERE id = ? AND refunded_amount <= ?
        `).bind(isFullRefund ? 1 : 0, amountRefunded, now, order.id, amountRefunded)
      );
      if (isFullRefund) {
        if (order.checkout_id) {
          statements.push(env.DB.prepare("UPDATE checkout_attempts SET status = 'refunded', updated_at = ? WHERE id = ?")
            .bind(now, order.checkout_id));
        }
        statements.push(env.DB.prepare("UPDATE deliveries SET status = 'cancelled', updated_at = ? WHERE order_id = ? AND status IN ('pending', 'scheduled', 'out_for_delivery', 'failed')")
          .bind(now, order.id));
        statements.push(env.DB.prepare("UPDATE delivery_route_reservations SET status = 'cancelled', updated_at = ? WHERE order_id = ? AND status = 'confirmed'")
          .bind(now, order.id));
        statements.push(env.DB.prepare(`
          UPDATE delivery_route_slots SET status = 'completed', updated_at = ?
          WHERE status = 'in_progress'
            AND id IN (SELECT slot_id FROM delivery_route_reservations WHERE order_id = ?)
            AND NOT EXISTS (
              SELECT 1 FROM delivery_route_reservations reservation
              WHERE reservation.slot_id = delivery_route_slots.id AND reservation.status IN ('held', 'confirmed')
            )
        `).bind(now, order.id));
        if (subscriptionTargetStatus) {
          statements.push(env.DB.prepare("UPDATE subscriptions SET status = ?, next_charge_at = NULL, updated_at = ? WHERE id = ?")
            .bind(subscriptionTargetStatus, now, order.subscription_id));
        }
      }
    }
    await env.DB.batch(statements);
    return;
  }

  const subscriptionTargetStatus = await pauseFinanciallyAffectedSubscription(order, env, "dispute");
  const statements = [
    env.DB.prepare("UPDATE orders SET status = 'disputed', updated_at = ? WHERE id = ?").bind(now, order.id),
    env.DB.prepare("UPDATE deliveries SET status = 'cancelled', updated_at = ? WHERE order_id = ? AND status IN ('pending', 'scheduled', 'out_for_delivery', 'failed')")
      .bind(now, order.id),
    env.DB.prepare("UPDATE delivery_route_reservations SET status = 'cancelled', updated_at = ? WHERE order_id = ? AND status = 'confirmed'")
      .bind(now, order.id),
    env.DB.prepare(`
      UPDATE delivery_route_slots SET status = 'completed', updated_at = ?
      WHERE status = 'in_progress'
        AND id IN (SELECT slot_id FROM delivery_route_reservations WHERE order_id = ?)
        AND NOT EXISTS (
          SELECT 1 FROM delivery_route_reservations reservation
          WHERE reservation.slot_id = delivery_route_slots.id AND reservation.status IN ('held', 'confirmed')
        )
    `).bind(now, order.id),
    env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind(order.checkout_id || null, now, event.id),
    env.DB.prepare("INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at) VALUES (?, 'payment:webhook', ?, 'order', ?, ?, ?)")
      .bind(crypto.randomUUID(), "order.disputed", order.id, JSON.stringify({ checkoutId: order.checkout_id || null, subscriptionId: order.subscription_id || null, eventId: event.id, paymentRef }), now)
  ];
  if (renewalException) {
    statements.push(
      env.DB.prepare(`
        UPDATE subscription_renewal_claims SET financial_status = 'disputed', resolved_at = ?
        WHERE provider_invoice_ref = ? AND provider_payment_ref = ? AND subscription_id = ? AND status = 'paid_exception'
      `).bind(now, renewalException.provider_invoice_ref, paymentRef, renewalException.subscription_id),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'payment:webhook', 'subscription.renewal_disputed', 'subscription', ?, ?, ?)
      `).bind(
        crypto.randomUUID(), renewalException.subscription_id,
        JSON.stringify({ eventId: event.id, invoiceRef: renewalException.provider_invoice_ref, paymentRef }), now
      )
    );
  }
  if (order.checkout_id) {
    statements.push(env.DB.prepare("UPDATE checkout_attempts SET status = 'disputed', updated_at = ? WHERE id = ?").bind(now, order.checkout_id));
  }
  if (subscriptionTargetStatus) {
    statements.push(env.DB.prepare("UPDATE subscriptions SET status = ?, next_charge_at = NULL, updated_at = ? WHERE id = ?")
      .bind(subscriptionTargetStatus, now, order.subscription_id));
  }
  await env.DB.batch(statements);
}

async function reconcileUnmaterializedCheckoutException(event, env, charge, paymentRef, kind, dispute) {
  const checkout = await env.DB.prepare(`
    SELECT checkout.id, checkout.status, checkout.provider_session_id, checkout.provider_payment_ref,
      financial.provider_currency, financial.amount_total, financial.amount_authority,
      financial.provider_charge_ref, financial.provider_dispute_ref,
      financial.refunded_amount, financial.refund_status, financial.dispute_status,
      financial.financial_status, financial.resolution_state, financial.claims_released_at,
      financial.last_event_id
    FROM checkout_attempts checkout
    LEFT JOIN checkout_exception_financials financial ON financial.checkout_id = checkout.id
    WHERE checkout.payment_provider = 'stripe' AND checkout.provider_payment_ref = ?
      AND checkout.status IN ('paid_exception', 'refunded', 'disputed')
      AND NOT EXISTS (SELECT 1 FROM orders WHERE orders.checkout_id = checkout.id)
  `).bind(paymentRef).first();
  if (!checkout) return false;

  const chargeRef = providerString(charge?.id);
  const currency = String(charge?.currency || "").trim().toLowerCase();
  const amount = Number(charge?.amount);
  const snapshotRefundedAmount = Number(charge?.amount_refunded || 0);
  if (
    !/^ch_[A-Za-z0-9]+$/.test(String(chargeRef || "")) ||
    !/^[a-z]{3}$/.test(currency) || !Number.isSafeInteger(amount) || amount <= 0 ||
    !Number.isSafeInteger(snapshotRefundedAmount) || snapshotRefundedAmount < 0 || snapshotRefundedAmount > amount ||
    (typeof charge?.refunded === "boolean" && charge.refunded !== (snapshotRefundedAmount === amount))
  ) throw codedError("stripe_exception_charge_snapshot_invalid");

  if (!checkout.provider_currency) {
    await env.DB.prepare(`
      INSERT INTO checkout_exception_financials (
        checkout_id, payment_provider, provider_session_ref, provider_payment_ref,
        provider_currency, amount_total, amount_authority, refunded_amount,
        refund_status, dispute_status, financial_status, resolution_state,
        created_at, updated_at
      ) VALUES (?, 'stripe', ?, ?, ?, NULL, 'unavailable', 0,
        'none', 'none', 'paid', 'manual_review', ?, ?)
    `).bind(checkout.id, checkout.provider_session_id || null, paymentRef, currency, Date.now(), Date.now()).run();
  }

  const financial = await env.DB.prepare(`
    SELECT * FROM checkout_exception_financials WHERE checkout_id = ?
  `).bind(checkout.id).first();
  if (
    !financial || financial.provider_payment_ref !== paymentRef || financial.provider_currency !== currency ||
    (financial.amount_total !== null && Number(financial.amount_total) !== amount) ||
    (financial.provider_charge_ref && financial.provider_charge_ref !== chargeRef)
  ) throw codedError("stripe_exception_charge_identity_invalid");

  let snapshotDisputeStatus = "none";
  let providerDisputeRef = null;
  if (kind === "disputed") {
    providerDisputeRef = providerString(dispute?.id);
    if (!/^dp_[A-Za-z0-9]+$/.test(String(providerDisputeRef || ""))) {
      throw codedError("stripe_exception_dispute_reference_invalid");
    }
    snapshotDisputeStatus = "open";
  } else if (kind === "dispute_closed") {
    providerDisputeRef = providerString(dispute?.id);
    snapshotDisputeStatus = String(dispute?.status || "");
    if (!/^dp_[A-Za-z0-9]+$/.test(String(providerDisputeRef || "")) || !new Set(["won", "lost", "warning_closed"]).has(snapshotDisputeStatus)) {
      throw codedError("stripe_exception_dispute_reference_invalid");
    }
  }
  if (financial.provider_dispute_ref && providerDisputeRef && financial.provider_dispute_ref !== providerDisputeRef) {
    throw codedError("stripe_exception_dispute_identity_invalid");
  }

  const previousRefundedAmount = Number(financial.refunded_amount || 0);
  const previousDisputeStatus = financial.dispute_status || "none";
  const refundSnapshotStale = snapshotRefundedAmount < previousRefundedAmount;
  const resultRefundedAmount = Math.max(previousRefundedAmount, snapshotRefundedAmount);
  const resultRefundStatus = resultRefundedAmount === amount ? "full" : resultRefundedAmount > 0 ? "partial" : "none";
  let resultDisputeStatus = previousDisputeStatus;
  let disputeSnapshotStale = false;
  if (kind === "disputed") {
    if (["won", "lost", "warning_closed"].includes(previousDisputeStatus)) disputeSnapshotStale = true;
    else resultDisputeStatus = "open";
  } else if (kind === "dispute_closed") {
    if (["won", "lost", "warning_closed"].includes(previousDisputeStatus) && previousDisputeStatus !== snapshotDisputeStatus) {
      disputeSnapshotStale = true;
    } else {
      resultDisputeStatus = snapshotDisputeStatus;
    }
  }
  const staleSnapshot = refundSnapshotStale || disputeSnapshotStale;
  const result = unmaterializedExceptionResolution(resultRefundStatus, resultDisputeStatus);
  const claimsReleaseRequired = resultRefundStatus === "full" || resultDisputeStatus !== "none";
  const recordedAt = Date.now();
  const paymentEvent = await env.DB.prepare(`
    SELECT payload_hash, received_at FROM payment_events
    WHERE provider = 'stripe' AND event_id = ? AND status = 'processing'
  `).bind(event.id).first();
  if (!paymentEvent) throw codedError("stripe_exception_payment_event_unavailable");
  const financialEventId = crypto.randomUUID();
  const nextDisputeRef = financial.provider_dispute_ref || providerDisputeRef;
  const nextClaimsReleasedAt = financial.claims_released_at || (claimsReleaseRequired ? recordedAt : null);
  const nextCheckoutStatus = resultRefundStatus === "full"
    ? "refunded"
    : ["open", "lost"].includes(resultDisputeStatus) ? "disputed" : "paid_exception";
  const auditAction = staleSnapshot
    ? "checkout.exception_snapshot_ignored"
    : kind === "refunded"
      ? resultRefundStatus === "full" ? "checkout.exception_refunded" : "checkout.exception_partial_refund"
      : kind === "disputed"
        ? "checkout.exception_disputed"
        : resultDisputeStatus === "lost" ? "checkout.exception_dispute_lost" : "checkout.exception_dispute_reinstated";
  const statements = [
    env.DB.prepare(`
      INSERT INTO checkout_exception_financial_events (
        id, checkout_id, payment_event_id, payload_hash, event_type,
        provider_payment_ref, provider_charge_ref, provider_dispute_ref, provider_currency,
        charge_amount, snapshot_refunded_amount, snapshot_dispute_status,
        prior_refunded_amount, prior_dispute_status, prior_last_event_id,
        result_refunded_amount, result_refund_status, result_dispute_status,
        result_financial_status, result_resolution_state, stale_snapshot,
        claims_release_required, occurred_at, recorded_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      financialEventId, checkout.id, event.id, paymentEvent.payload_hash, event.type,
      paymentRef, chargeRef, nextDisputeRef, currency,
      amount, snapshotRefundedAmount, snapshotDisputeStatus,
      previousRefundedAmount, previousDisputeStatus, financial.last_event_id,
      resultRefundedAmount, resultRefundStatus, resultDisputeStatus,
      result.financialStatus, result.resolutionState, staleSnapshot ? 1 : 0,
      claimsReleaseRequired ? 1 : 0, Number(paymentEvent.received_at), recordedAt
    ),
    env.DB.prepare(`
      UPDATE checkout_exception_financials
      SET provider_charge_ref = COALESCE(provider_charge_ref, ?),
        amount_total = COALESCE(amount_total, ?),
        amount_authority = CASE WHEN amount_total IS NULL THEN 'provider_charge' ELSE amount_authority END,
        refunded_amount = ?, refund_status = ?,
        provider_dispute_ref = COALESCE(provider_dispute_ref, ?), dispute_status = ?,
        financial_status = ?, resolution_state = ?, claims_released_at = ?,
        last_event_id = ?, updated_at = ?
      WHERE checkout_id = ? AND last_event_id IS ?
        AND refunded_amount = ? AND dispute_status = ?
    `).bind(
      chargeRef, amount, resultRefundedAmount, resultRefundStatus,
      nextDisputeRef, resultDisputeStatus, result.financialStatus, result.resolutionState,
      nextClaimsReleasedAt, financialEventId, recordedAt,
      checkout.id, financial.last_event_id, previousRefundedAmount, previousDisputeStatus
    ),
    env.DB.prepare(`
      UPDATE checkout_attempts SET status = ?, updated_at = ?
      WHERE id = ? AND status IN ('paid_exception', 'refunded', 'disputed')
        AND NOT EXISTS (SELECT 1 FROM orders WHERE orders.checkout_id = checkout_attempts.id)
    `).bind(nextCheckoutStatus, recordedAt, checkout.id)
  ];
  if (claimsReleaseRequired) {
    statements.push(
      env.DB.prepare(`
        UPDATE inventory_reservations SET status = 'released', released_at = ?
        WHERE checkout_id = ? AND status IN ('reserved', 'consumed')
          AND NOT EXISTS (SELECT 1 FROM orders WHERE orders.checkout_id = inventory_reservations.checkout_id)
      `).bind(recordedAt, checkout.id),
      env.DB.prepare(`
        UPDATE delivery_route_reservations SET status = 'released', updated_at = ?
        WHERE checkout_id = ? AND status = 'held'
          AND NOT EXISTS (SELECT 1 FROM orders WHERE orders.checkout_id = delivery_route_reservations.checkout_id)
      `).bind(recordedAt, checkout.id)
    );
  }
  statements.push(
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      VALUES (?, 'payment:webhook', ?, 'checkout', ?, ?, ?)
    `).bind(crypto.randomUUID(), auditAction, checkout.id, JSON.stringify({
      paymentEventId: event.id,
      financialEventId,
      providerPaymentRef: paymentRef,
      providerChargeRef: chargeRef,
      providerDisputeRef,
      providerCurrency: currency,
      chargeAmount: amount,
      snapshotRefundedAmount,
      previousRefundedAmount,
      resultRefundedAmount,
      previousDisputeStatus,
      snapshotDisputeStatus,
      resultDisputeStatus,
      financialStatus: result.financialStatus,
      resolutionState: result.resolutionState,
      claimsReleaseRequired,
      claimsPreviouslyReleased: Boolean(financial.claims_released_at),
      staleSnapshot,
      orderMaterialized: false
    }), recordedAt),
    env.DB.prepare(`
      UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ?, error_code = NULL
      WHERE provider = 'stripe' AND event_id = ? AND status = 'processing'
    `).bind(checkout.id, recordedAt, event.id)
  );
  const results = await env.DB.batch(statements);
  if (Number(results[1]?.meta?.changes || 0) !== 1 || Number(results.at(-1)?.meta?.changes || 0) !== 1) {
    throw codedError("checkout_exception_financial_race");
  }
  return true;
}

function unmaterializedExceptionResolution(refundStatus, disputeStatus) {
  if (refundStatus === "full") return { financialStatus: "refunded", resolutionState: "fully_refunded" };
  if (disputeStatus === "open") return { financialStatus: "disputed", resolutionState: "dispute_open" };
  if (disputeStatus === "lost") return { financialStatus: "disputed", resolutionState: "dispute_lost" };
  if (disputeStatus === "won") return { financialStatus: refundStatus === "partial" ? "partially_refunded" : "paid", resolutionState: "dispute_won_review" };
  if (disputeStatus === "warning_closed") return { financialStatus: refundStatus === "partial" ? "partially_refunded" : "paid", resolutionState: "warning_closed_review" };
  if (refundStatus === "partial") return { financialStatus: "partially_refunded", resolutionState: "partial_refund_review" };
  return { financialStatus: "paid", resolutionState: "manual_review" };
}

async function pauseFinanciallyAffectedSubscription(order, env, reason) {
  if (!order.subscription_id) return null;
  const subscriptionRef = providerString(order.provider_subscription_ref);
  const customerRef = providerString(order.provider_customer_ref);
  if (!/^sub_[A-Za-z0-9]+$/.test(String(subscriptionRef || "")) || !/^cus_[A-Za-z0-9]+$/.test(String(customerRef || ""))) {
    throw codedError("financial_hold_subscription_reference_invalid");
  }
  const adapter = paymentAdapter(env);
  const current = await adapter.retrieveSubscription(subscriptionRef);
  if (
    current.id !== subscriptionRef || providerString(current.customer) !== customerRef ||
    Boolean(current.livemode) !== (env.PAYMENT_EXPECT_LIVEMODE === "true")
  ) throw codedError("financial_hold_subscription_identity_invalid");
  if (["canceled", "incomplete_expired"].includes(current.status)) return "cancelled";
  if (current.pause_collection?.behavior === "void") return "paused";
  const paused = await adapter.pauseSubscriptionCollection({
    subscriptionRef,
    idempotencyKey: `financial-hold:${reason}:${order.subscription_id}`
  });
  if (
    paused.id !== subscriptionRef || providerString(paused.customer) !== customerRef ||
    paused.pause_collection?.behavior !== "void" ||
    Boolean(paused.livemode) !== (env.PAYMENT_EXPECT_LIVEMODE === "true")
  ) throw codedError("financial_hold_subscription_pause_unconfirmed");
  return "paused";
}

async function closeStripeDispute(event, env) {
  const dispute = event.data.object;
  if (!new Set(["won", "lost", "warning_closed"]).has(dispute.status)) {
    throw codedError("stripe_dispute_closed_status_invalid");
  }
  const chargeRef = providerString(dispute.charge);
  if (!/^ch_[A-Za-z0-9]+$/.test(String(chargeRef || ""))) throw codedError("stripe_dispute_charge_reference_invalid");
  const charge = await paymentAdapter(env).retrieveCharge(chargeRef);
  const paymentRef = providerString(charge?.payment_intent);
  if (
    charge?.id !== chargeRef || !/^pi_[A-Za-z0-9]+$/.test(String(paymentRef || "")) ||
    Boolean(charge?.livemode) !== (env.PAYMENT_EXPECT_LIVEMODE === "true") ||
    (providerString(dispute.payment_intent) && providerString(dispute.payment_intent) !== paymentRef)
  ) throw codedError("stripe_dispute_charge_identity_invalid");

  const now = Date.now();
  const order = await env.DB.prepare(`
    SELECT id, checkout_id, subscription_id, status
    FROM orders WHERE payment_provider = 'stripe' AND provider_payment_ref = ?
  `).bind(paymentRef).first();
  const renewalException = await env.DB.prepare(`
    SELECT provider_invoice_ref, subscription_id
    FROM subscription_renewal_claims
    WHERE provider_payment_ref = ? AND status = 'paid_exception'
  `).bind(paymentRef).first();
  if (order) {
    const nextStatus = dispute.status === "lost" ? "disputed" : "paid_exception";
    const statements = [
      env.DB.prepare(`
        UPDATE orders SET status = CASE WHEN status = 'refunded' THEN status ELSE ? END, updated_at = ?
        WHERE id = ?
      `).bind(nextStatus, now, order.id),
      env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ?, error_code = NULL WHERE provider = 'stripe' AND event_id = ?")
        .bind(order.checkout_id || null, now, event.id),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'payment:webhook', ?, 'order', ?, ?, ?)
      `).bind(
        crypto.randomUUID(),
        dispute.status === "lost" ? "order.dispute_lost" : "order.dispute_financially_reinstated",
        order.id,
        JSON.stringify({ eventId: event.id, disputeId: dispute.id, disputeStatus: dispute.status, paymentRef }),
        now
      )
    ];
    if (renewalException) {
      statements.push(
        env.DB.prepare(`
          UPDATE subscription_renewal_claims
          SET financial_status = 'resolved', resolved_at = ?
          WHERE provider_invoice_ref = ? AND provider_payment_ref = ? AND status = 'paid_exception'
        `).bind(now, renewalException.provider_invoice_ref, paymentRef),
        env.DB.prepare(`
          INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
          VALUES (?, 'payment:webhook', ?, 'subscription', ?, ?, ?)
        `).bind(
          crypto.randomUUID(),
          dispute.status === "lost" ? "subscription.renewal_dispute_lost" : "subscription.renewal_dispute_financially_reinstated",
          renewalException.subscription_id,
          JSON.stringify({ eventId: event.id, disputeId: dispute.id, disputeStatus: dispute.status, invoiceRef: renewalException.provider_invoice_ref, paymentRef }),
          now
        )
      );
    }
    await env.DB.batch(statements);
    return;
  }

  if (await reconcileUnmaterializedCheckoutException(event, env, charge, paymentRef, "dispute_closed", dispute)) return;

  const exception = renewalException;
  if (!exception) throw httpError(503, "payment_order_not_materialized", "The order is not ready for this dispute event yet.");
  await env.DB.batch([
    env.DB.prepare(`
      UPDATE subscription_renewal_claims
      SET financial_status = 'resolved', resolved_at = ?
      WHERE provider_invoice_ref = ? AND provider_payment_ref = ? AND status = 'paid_exception'
    `).bind(now, exception.provider_invoice_ref, paymentRef),
    env.DB.prepare("UPDATE payment_events SET status = 'processed', processed_at = ?, error_code = NULL WHERE provider = 'stripe' AND event_id = ?")
      .bind(now, event.id),
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      VALUES (?, 'payment:webhook', ?, 'subscription', ?, ?, ?)
    `).bind(
      crypto.randomUUID(),
      dispute.status === "lost" ? "subscription.renewal_dispute_lost" : "subscription.renewal_dispute_financially_reinstated",
      exception.subscription_id,
      JSON.stringify({ eventId: event.id, disputeId: dispute.id, disputeStatus: dispute.status, invoiceRef: exception.provider_invoice_ref, paymentRef }),
      now
    )
  ]);
}

async function updateRenewalExceptionFromCharge(event, env, status, paymentRef, exception) {
  const charge = event.data.object;
  const now = Date.now();
  if (status === "refunded") {
    const amount = Number(charge.amount);
    const amountRefunded = Number(charge.amount_refunded);
    if (
      charge.currency !== "usd" || !Number.isSafeInteger(amount) || !Number.isSafeInteger(amountRefunded) ||
      amount !== Number(exception.amount_total) || amountRefunded < 0 || amountRefunded > amount ||
      (charge.refunded === true) !== (amountRefunded === amount)
    ) throw codedError("stripe_charge_refund_amount_invalid");
    const previousRefunded = Number(exception.refunded_amount || 0);
    const stale = amountRefunded < previousRefunded;
    await env.DB.batch([
      ...(stale ? [] : [env.DB.prepare(`
        UPDATE subscription_renewal_claims
        SET refunded_amount = ?, financial_status = ?, resolved_at = CASE WHEN ? = 1 THEN ? ELSE resolved_at END
        WHERE provider_invoice_ref = ? AND provider_payment_ref = ? AND status = 'paid_exception'
          AND refunded_amount <= ?
      `).bind(
        amountRefunded, amountRefunded === amount ? "refunded" : "partially_refunded",
        amountRefunded === amount ? 1 : 0, now, exception.provider_invoice_ref, paymentRef, amountRefunded
      )]),
      env.DB.prepare("UPDATE payment_events SET status = 'processed', processed_at = ?, error_code = NULL WHERE provider = 'stripe' AND event_id = ?")
        .bind(now, event.id),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'payment:webhook', ?, 'subscription', ?, ?, ?)
      `).bind(crypto.randomUUID(), stale ? "subscription.renewal_refund_snapshot_ignored" : amountRefunded === amount ? "subscription.renewal_refunded" : "subscription.renewal_partial_refund", exception.subscription_id, JSON.stringify({ eventId: event.id, invoiceRef: exception.provider_invoice_ref, paymentRef, amount, amountRefunded, previousRefunded }), now)
    ]);
    return;
  }
  await env.DB.batch([
    env.DB.prepare(`
      UPDATE subscription_renewal_claims SET financial_status = 'disputed', resolved_at = ?
      WHERE provider_invoice_ref = ? AND provider_payment_ref = ? AND status = 'paid_exception'
    `).bind(now, exception.provider_invoice_ref, paymentRef),
    env.DB.prepare("UPDATE payment_events SET status = 'processed', processed_at = ?, error_code = NULL WHERE provider = 'stripe' AND event_id = ?")
      .bind(now, event.id),
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      VALUES (?, 'payment:webhook', 'subscription.renewal_disputed', 'subscription', ?, ?, ?)
    `).bind(crypto.randomUUID(), exception.subscription_id, JSON.stringify({ eventId: event.id, invoiceRef: exception.provider_invoice_ref, paymentRef }), now)
  ]);
}

async function requireVerifiedGrants(flowId, env, grantValidThrough, operationalThrough) {
  const grants = await env.DB.prepare(`
    SELECT grant.*
    FROM verification_grants grant
    WHERE grant.flow_id = ? AND grant.status = 'verified' AND grant.expires_at > ?
    ORDER BY grant.verified_at DESC, grant.rowid DESC
  `).bind(flowId, grantValidThrough).all();
  const age = (grants.results || []).find((grant) => grant.kind === "age");
  const delivery = (grants.results || []).find((grant) => grant.kind === "delivery");
  if (
    !age || !delivery || !delivery.zone_id || !delivery.route_slot_id || !delivery.payload_cipher ||
    age.delivery_grant_id !== delivery.id ||
    !Number.isSafeInteger(Number(delivery.delivery_fee_amount)) || Number(delivery.delivery_fee_amount) < 0 ||
    !delivery.retail_location_id
  ) {
    throw httpError(428, "verification_required", "Complete address and identity verification before checkout.");
  }
  if (age.provider !== env.AGE_VERIFICATION_PROVIDER || delivery.provider !== env.DELIVERY_VERIFICATION_PROVIDER) {
    throw httpError(428, "verification_provider_changed", "Verification settings changed. Verify again.");
  }
  const employeeRefs = deliveryEmployeeRefs(env);
  if (!employeeRefs.length) throw httpError(428, "delivery_grant_expired", "The delivery route changed. Verify the address again.");
  const zone = await env.DB.prepare(`
    SELECT zone.id FROM delivery_zones zone
    JOIN retail_locations location ON location.id = zone.retail_location_id
    JOIN delivery_route_slots slot ON slot.id = ? AND slot.zone_id = zone.id
    JOIN delivery_employee_eligibility_reviews employee ON employee.id = slot.employee_eligibility_id
    JOIN retail_location_authority_reviews license ON license.id = slot.retail_license_evidence_id
    JOIN retail_location_authority_reviews permit ON permit.id = slot.delivery_permit_evidence_id
    WHERE zone.id = ? AND zone.status = 'active' AND zone.effective_at <= ?
      AND (zone.expires_at IS NULL OR zone.expires_at > ?)
      AND location.status = 'active' AND location.license_expires_at > ? AND location.delivery_permit_expires_at > ?
      AND slot.assigned_employee_ref IN (${employeeRefs.map(() => "?").join(",")})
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
      AND (
        EXISTS (
          SELECT 1 FROM checkout_attempts checkout
          JOIN delivery_route_reservations reservation ON reservation.checkout_id = checkout.id
          WHERE checkout.flow_id = ? AND checkout.route_slot_id = slot.id
            AND reservation.slot_id = slot.id AND reservation.status IN ('held', 'confirmed')
        )
        OR (
          slot.status = 'open' AND slot.cutoff_at >= ? AND slot.starts_at > ?
          AND (SELECT COUNT(*) FROM delivery_route_reservations reservation
            WHERE reservation.slot_id = slot.id AND reservation.status IN ('held', 'confirmed')) < slot.stop_capacity
        )
      )
  `).bind(
    delivery.route_slot_id, delivery.zone_id, Date.now(), operationalThrough, operationalThrough, operationalThrough,
    ...employeeRefs,
    flowId, grantValidThrough + RESERVATION_GRACE_MS, grantValidThrough + RESERVATION_GRACE_MS
  ).first();
  if (!zone) throw httpError(428, "delivery_grant_expired", "The delivery route changed. Verify the address again.");
  return { age, delivery };
}

async function loadPersistedCart(checkoutId, requestedItems, env) {
  const rows = await env.DB.prepare(`
    SELECT line.sku, sku.display_name, line.quantity, line.unit_amount, line.price_ref
    FROM checkout_lines line
    JOIN catalog_skus sku ON sku.sku = line.sku
    WHERE line.checkout_id = ?
    ORDER BY line.sku
  `).bind(checkoutId).all();
  const stored = (rows.results || []).map((row) => ({ sku: row.sku, quantity: row.quantity }));
  if (JSON.stringify(stored) !== JSON.stringify(requestedItems)) {
    throw httpError(409, "checkout_attempt_changed", "The checkout details changed. Start again.");
  }
  return (rows.results || []).map((row) => ({
    sku: row.sku,
    displayName: row.display_name,
    quantity: row.quantity,
    unitAmount: row.unit_amount,
    currency: "usd",
    priceRef: row.price_ref
  }));
}

async function assertPersistedCartAuthorization(checkoutId, env, validThrough) {
  const state = await env.DB.prepare(`
    SELECT COUNT(*) AS line_count,
      COALESCE(SUM(CASE WHEN
        sku.sku IS NULL OR authority.sku IS NULL OR sku.active != 1 OR sku.authority_review_expires_at <= ?
        OR sku.product_media_review_expires_at IS NULL OR sku.product_media_review_expires_at <= ?
        OR length(trim(COALESCE(sku.marketing_authority_ref, ''))) = 0
        OR length(trim(COALESCE(sku.product_media_ref, ''))) < 8
        OR length(trim(COALESCE(sku.distributor_sku, ''))) = 0
        THEN 1 ELSE 0 END), 0) AS invalid_count
    FROM checkout_lines line
    LEFT JOIN catalog_skus sku ON sku.sku = line.sku
    LEFT JOIN current_catalog_authority authority ON authority.sku = sku.sku AND authority.review_id = sku.authority_review_id
    WHERE line.checkout_id = ?
  `).bind(validThrough, validThrough, checkoutId).first();
  if (Number(state?.line_count || 0) < 1 || Number(state?.invalid_count || 0) > 0) {
    throw httpError(409, "catalog_changed", "An item is no longer authorized for checkout. Refresh your cart.");
  }
}

async function loadServerCart(items, mode, env, validThrough) {
  const placeholders = items.map(() => "?").join(",");
  const rows = await env.DB.prepare(`
    SELECT sku.sku, sku.display_name, sku.max_quantity, sku.authority_review_expires_at,
      price.unit_amount, price.currency, price.price_ref
    FROM catalog_skus sku
    JOIN current_catalog_authority authority ON authority.sku = sku.sku AND authority.review_id = sku.authority_review_id
    JOIN catalog_prices price ON price.sku = sku.sku
    WHERE sku.sku IN (${placeholders}) AND sku.active = 1 AND sku.authority_review_expires_at > ?
      AND sku.product_media_review_expires_at > ?
      AND length(trim(sku.marketing_authority_ref)) > 0 AND length(trim(sku.product_media_ref)) >= 8
      AND length(trim(sku.distributor_sku)) > 0
      AND price.provider = ? AND price.mode = ? AND price.active = 1 AND price.currency = 'usd'
  `).bind(...items.map((item) => item.sku), validThrough, validThrough, env.PAYMENT_PROVIDER, mode).all();
  if ((rows.results || []).length !== items.length) throw httpError(409, "catalog_changed", "An item is no longer available. Refresh your cart.");
  const bySku = new Map(rows.results.map((row) => [row.sku, row]));
  const result = [];
  for (const item of items) {
    const row = bySku.get(item.sku);
    if (!row || item.quantity > row.max_quantity) throw httpError(409, "quantity_limit", `The limit for ${row?.display_name || item.sku} changed.`);
    const lots = await env.DB.prepare(`
      SELECT id, quantity_available FROM inventory_lots
      WHERE sku = ? AND quantity_available > 0
        AND EXISTS (SELECT 1 FROM inventory_lot_receipts receipt WHERE receipt.lot_id = inventory_lots.id)
        AND length(trim(supplier_invoice_ref)) > 0 AND length(trim(lot_code)) > 0
        AND (expires_at IS NULL OR expires_at > ?)
      ORDER BY CASE WHEN expires_at IS NULL THEN 1 ELSE 0 END, expires_at ASC, received_at ASC
    `).bind(item.sku, validThrough + RESERVATION_GRACE_MS).all();
    let remaining = item.quantity;
    const allocations = [];
    for (const lot of lots.results || []) {
      if (remaining === 0) break;
      const quantity = Math.min(remaining, Number(lot.quantity_available));
      if (quantity > 0) allocations.push({ lotId: lot.id, quantity });
      remaining -= quantity;
    }
    if (remaining !== 0) throw httpError(409, "inventory_changed", `${row.display_name} is not available in that quantity.`);
    result.push({
      sku: item.sku,
      displayName: row.display_name,
      quantity: item.quantity,
      unitAmount: row.unit_amount,
      currency: row.currency,
      priceRef: row.price_ref,
      allocations
    });
  }
  return result;
}

async function checkoutFulfillmentStillAllowed(attempt, env, now) {
  if (!policyReleaseVersionsMatch(attempt.privacy_policy_version, attempt.terms_version)) return false;
  const operationalThrough = now + DELIVERY_OPERATING_HORIZON_MS;
  const placeholders = REQUIRED_COMMERCE_CONTROLS.map(() => "?").join(",");
  const employeeRefs = deliveryEmployeeRefs(env);
  if (!employeeRefs.length) return false;
  const [controls, checkout] = await Promise.all([
    env.DB.prepare(`
      SELECT control, evidence_ref
      FROM compliance_controls
      WHERE control IN (${placeholders}) AND approved = 1 AND approved_at <= ?
        AND length(trim(evidence_ref)) > 0
        AND (expires_at IS NULL OR expires_at > ?)
    `).bind(...REQUIRED_COMMERCE_CONTROLS, now, operationalThrough).all(),
    env.DB.prepare(`
      SELECT checkout.id
      FROM checkout_attempts checkout
      JOIN retail_locations location ON location.id = checkout.retail_location_id
      JOIN delivery_zones zone ON zone.id = checkout.delivery_zone_id
      JOIN delivery_route_reservations route_reservation ON route_reservation.checkout_id = checkout.id
        AND route_reservation.slot_id = checkout.route_slot_id
      JOIN delivery_route_slots route_slot ON route_slot.id = checkout.route_slot_id
        AND route_slot.zone_id = zone.id
      JOIN delivery_employee_eligibility_reviews employee ON employee.id = route_slot.employee_eligibility_id
      JOIN retail_location_authority_reviews license ON license.id = route_slot.retail_license_evidence_id
      JOIN retail_location_authority_reviews permit ON permit.id = route_slot.delivery_permit_evidence_id
      WHERE checkout.id = ? AND checkout.status = 'created'
        AND location.status = 'active'
        AND location.license_expires_at > ? AND location.delivery_permit_expires_at > ?
        AND zone.retail_location_id = location.id AND zone.status = 'active'
        AND zone.effective_at <= ? AND (zone.expires_at IS NULL OR zone.expires_at > ?)
        AND route_reservation.status = 'held' AND route_reservation.hold_expires_at >= ?
        AND route_slot.status IN ('open', 'closed') AND route_slot.starts_at > ?
        AND route_slot.assigned_employee_ref IN (${employeeRefs.map(() => "?").join(",")})
        AND employee.employee_ref = route_slot.assigned_employee_ref AND employee.role IN ('owner', 'employee')
        AND employee.age_21_verified_at <= route_slot.starts_at
        AND employee.valid_from <= route_slot.starts_at AND employee.valid_through > route_slot.ends_at
        AND NOT EXISTS (SELECT 1 FROM delivery_employee_eligibility_revocations revoked
          WHERE revoked.eligibility_review_id = employee.id AND revoked.revoked_at <= route_slot.ends_at)
        AND license.retail_location_id = location.id AND license.authority_kind = 'retail_license'
        AND license.authority_ref = location.license_ref
        AND license.valid_from <= route_slot.starts_at AND license.valid_through > route_slot.ends_at
        AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
          WHERE revoked.authority_review_id = license.id AND revoked.revoked_at <= route_slot.ends_at)
        AND permit.retail_location_id = location.id AND permit.authority_kind = 'delivery_permit'
        AND permit.authority_ref = location.delivery_permit_ref
        AND permit.valid_from <= route_slot.starts_at AND permit.valid_through > route_slot.ends_at
        AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
          WHERE revoked.authority_review_id = permit.id AND revoked.revoked_at <= route_slot.ends_at)
        AND EXISTS (SELECT 1 FROM checkout_lines WHERE checkout_id = checkout.id)
        AND NOT EXISTS (
          SELECT 1
          FROM checkout_lines line
          LEFT JOIN catalog_skus sku ON sku.sku = line.sku
          LEFT JOIN current_catalog_authority authority ON authority.sku = sku.sku AND authority.review_id = sku.authority_review_id
          WHERE line.checkout_id = checkout.id AND (
            sku.sku IS NULL OR authority.sku IS NULL OR sku.active != 1 OR sku.authority_review_expires_at <= ?
            OR sku.product_media_review_expires_at IS NULL OR sku.product_media_review_expires_at <= ?
            OR length(trim(sku.marketing_authority_ref)) = 0
            OR length(trim(COALESCE(sku.product_media_ref, ''))) < 8
            OR length(trim(sku.distributor_sku)) = 0
            OR NOT EXISTS (
              SELECT 1 FROM catalog_prices price
              WHERE price.sku = line.sku AND price.provider = checkout.payment_provider
                AND price.mode = checkout.mode AND price.price_ref = line.price_ref
                AND price.unit_amount = line.unit_amount AND price.currency = 'usd' AND price.active = 1
            )
            OR line.quantity != COALESCE((
               SELECT SUM(reservation.quantity)
               FROM inventory_reservations reservation
               JOIN inventory_lots lot ON lot.id = reservation.lot_id AND lot.sku = line.sku
               JOIN inventory_lot_receipts receipt ON receipt.lot_id = lot.id
               WHERE reservation.checkout_id = checkout.id AND reservation.status = 'reserved'
                AND length(trim(lot.supplier_invoice_ref)) > 0
                AND length(trim(lot.lot_code)) > 0
                AND (lot.expires_at IS NULL OR lot.expires_at > ?)
            ), 0)
          )
        )
    `).bind(
      attempt.id,
      operationalThrough, operationalThrough,
      now, operationalThrough, now, now,
      ...employeeRefs,
      operationalThrough, operationalThrough, operationalThrough
    ).first()
  ]);
  const approvedControls = new Map((controls.results || []).map((row) => [row.control, row.evidence_ref]));
  if (!REQUIRED_COMMERCE_CONTROLS.every((control) => {
    const evidence = String(approvedControls.get(control) || "").trim();
    return control === "final_policies" ? evidence === configuredPolicyEvidenceRef(env) : evidence.length > 0;
  }) || !checkout) return false;
  if (attempt.mode !== "subscription") return true;
  const subscriptionControl = await env.DB.prepare(`
    SELECT control FROM compliance_controls
    WHERE control = ? AND approved = 1 AND approved_at <= ?
      AND length(trim(evidence_ref)) > 0
      AND (expires_at IS NULL OR expires_at > ?)
  `).bind(SUBSCRIPTION_CONTROL, now, operationalThrough).first();
  return Boolean(subscriptionControl);
}

async function callDeliveryAdapter(details, flow, env) {
  const response = await fetch(env.DELIVERY_VERIFICATION_PROVIDER_ENDPOINT, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.DELIVERY_VERIFICATION_PROVIDER_SECRET}`, "Content-Type": "application/json" },
    signal: AbortSignal.timeout(10_000),
    body: JSON.stringify({ flowReference: flow.id, recipientName: details.recipientName, address: details.address })
  });
  let payload;
  try { payload = await readBoundedResponseJson(response); } catch { payload = {}; }
  if (!response.ok) throw httpError(response.status >= 500 ? 503 : 422, "address_provider_unavailable", "Address verification is temporarily unavailable.");
  return payload && typeof payload === "object" && !Array.isArray(payload) ? payload : {};
}

async function requireCommerce(env, now, requiredThrough, reservedCheckoutId = null) {
  const state = await getCommerceState(env, now, requiredThrough, reservedCheckoutId);
  if (!state.available) throw httpError(503, "checkout_unavailable", "Checkout is not available yet. No payment was made.");
  return state;
}

async function requireFlow(request, env, now, allowedStatuses = ["active", "checkout_created"]) {
  const authenticated = await authenticFlowCookie(request, env, now);
  if (!authenticated) throw httpError(401, "checkout_flow_required", "Start checkout again.");
  const { flowId, secret } = authenticated;
  const secretHash = await sha256(secret);
  const placeholders = allowedStatuses.map(() => "?").join(",");
  const flow = await env.DB.prepare(`
    SELECT * FROM checkout_flows
    WHERE id = ? AND cookie_secret_hash = ? AND status IN (${placeholders}) AND expires_at > ?
  `).bind(flowId, secretHash, ...allowedStatuses, now).first();
  if (!flow) throw httpError(401, "checkout_flow_expired", "Your checkout session expired. Start again.");
  await env.DB.prepare("UPDATE checkout_flows SET last_seen_at = ? WHERE id = ?").bind(now, flow.id).run();
  return flow;
}

async function requirePurchasingMember(flow, env, now) {
  if (!flow?.member_id) {
    throw httpError(403, "member_invite_required", "Open checkout from your current Snus List member invite.");
  }
  const member = await env.DB.prepare(`
    SELECT member.id, member.email_lookup_hmac, member.lookup_key_version
    FROM waitlist_members member, site_settings settings
    WHERE member.id = ? AND member.status = 'active' AND member.confirmed_at IS NOT NULL
      AND member.postal_code GLOB '803[0-9][0-9]'
      AND member.consent_version = settings.marketing_consent_version AND settings.id = 1
    LIMIT 1
  `).bind(flow.member_id).first();
  if (!member) {
    throw httpError(403, "member_access_inactive", "This Snus List membership is not active for checkout.");
  }
  return member;
}

export function normalizeProviderAddress(value) {
  const address = {
    line1: boundedProviderAddressText(value?.line1, 120),
    line2: boundedProviderAddressText(value?.line2, 80),
    city: boundedProviderAddressText(value?.city, 80),
    state: String(value?.state || "").trim().toUpperCase(),
    postalCode: String(value?.postalCode || "").trim(),
    country: String(value?.country || "US").trim().toUpperCase()
  };
  if (
    address.line1.length < 4 || /\bP\.?\s*O\.?\s*Box\b/i.test(address.line1) || address.city.length < 2 ||
    address.state !== "CO" || !/^803\d{2}$/.test(address.postalCode) || address.country !== "US"
  ) {
    throw httpError(422, "address_unverified", "We could not verify that Boulder-area delivery address.");
  }
  return address;
}

function boundedProviderAddressText(value, maximumLength) {
  const raw = String(value || "");
  if (/[\u0000-\u001f\u007f-\u009f]/.test(raw)) {
    throw httpError(502, "address_provider_response_invalid", "Address verification returned an invalid address.");
  }
  const text = raw.trim().replace(/\s+/g, " ");
  if (text.length > maximumLength) {
    throw httpError(502, "address_provider_response_invalid", "Address verification returned an invalid address.");
  }
  return text;
}

async function flowCookie(flowId, secret, expiresAt, env) {
  const unsigned = `${flowId}.${secret}.${expiresAt}`;
  const signature = await hmac(`flow-cookie:${unsigned}`, env.CHECKOUT_HMAC_KEY);
  const maxAgeSeconds = Math.max(0, Math.floor((expiresAt - Date.now()) / 1000));
  return `${FLOW_COOKIE}=${unsigned}.${signature}; Path=/; Max-Age=${maxAgeSeconds}; HttpOnly; Secure; SameSite=Lax`;
}

async function authenticFlowCookie(request, env, now) {
  if (!env.CHECKOUT_HMAC_KEY) return null;
  const cookieValue = parseCookies(request.headers.get("Cookie"))[FLOW_COOKIE] || "";
  const parts = cookieValue.split(".");
  if (parts.length !== 4) return null;
  const [flowId, secret, expiresAtText, signature] = parts;
  const expiresAt = Number(expiresAtText);
  if (
    !/^[0-9a-f-]{36}$/i.test(flowId) || secret.length < 32 || secret.length > 100 ||
    !/^[0-9]{13}$/.test(expiresAtText) || !Number.isSafeInteger(expiresAt) || expiresAt <= now ||
    expiresAt > now + FLOW_TTL_MS || !/^[0-9a-f]{64}$/.test(signature)
  ) return null;
  const expected = await hmac(`flow-cookie:${flowId}.${secret}.${expiresAtText}`, env.CHECKOUT_HMAC_KEY);
  return signature === expected ? { flowId, secret } : null;
}

function parseCookies(header) {
  return Object.fromEntries(String(header || "").split(";").map((part) => part.trim()).filter(Boolean).map((part) => {
    const index = part.indexOf("=");
    return [index < 0 ? part : part.slice(0, index), index < 0 ? "" : part.slice(index + 1)];
  }));
}

function grantAad(flowId, grantId, kind) {
  return `${flowId}:${grantId}:${kind}`;
}

function isFinalPolicyVersion(value) {
  return typeof value === "string" && value.length >= 6 && !value.startsWith("preview-");
}

function boundedProviderRef(value) {
  const ref = String(value || "").trim();
  if (!/^[A-Za-z0-9._:-]{6,200}$/.test(ref)) throw httpError(502, "provider_reference_invalid", "A verification provider returned an invalid reference.");
  return ref;
}

function boundedCode(value) {
  return String(value || "unknown").replace(/[^A-Za-z0-9._:-]/g, "_").slice(0, 100);
}

function safeProviderRedirectUrl(value, allowedOrigins) {
  try {
    const url = new URL(value);
    if (url.protocol !== "https:") throw new Error("not https");
    if (!configuredHttpsOrigins(allowedOrigins).includes(url.origin)) throw new Error("origin not allowed");
    return url.toString();
  } catch {
    throw httpError(502, "provider_url_invalid", "A verification provider returned an untrusted URL.");
  }
}

function configuredHttpsOrigins(value) {
  const origins = [];
  for (const entry of String(value || "").split(",").map((item) => item.trim()).filter(Boolean)) {
    try {
      const url = new URL(entry);
      if (url.protocol !== "https:" || url.origin !== entry.replace(/\/$/, "")) return [];
      origins.push(url.origin);
    } catch {
      return [];
    }
  }
  return [...new Set(origins)];
}

function isHttpsUrl(value) {
  try {
    return new URL(value).protocol === "https:";
  } catch {
    return false;
  }
}

function isEmail(value) {
  const email = String(value || "").trim();
  return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function numberOr(value, fallback) {
  const number = Number(value);
  return Number.isFinite(number) ? number : fallback;
}

function publicGrantStatus(grant, now) {
  if (!grant) return { status: "not_started", expiresAt: null };
  if (grant.expires_at <= now) return { status: "expired", expiresAt: grant.expires_at };
  return {
    status: grant.status,
    expiresAt: grant.expires_at,
    ...(grant.kind === "delivery" && grant.locality ? {
      route: {
        locality: grant.locality,
        deliveryDay: grant.delivery_day,
        orderCutoff: grant.order_cutoff,
        scheduledStart: grant.route_starts_at,
        scheduledEnd: grant.route_ends_at,
        deliveryFeeAmount: grant.delivery_fee_amount,
        currency: "usd"
      }
    } : {})
  };
}

function publicOrderReference(id) {
  return `SS-${String(id).replace(/-/g, "").slice(0, 12).toUpperCase()}`;
}

function publicPaymentStatus(status) {
  if (status === "paid") return "confirmed";
  if (["failed", "expired"].includes(status)) return status;
  if (["refunded", "disputed", "paid_exception"].includes(status)) return status;
  return "processing";
}

function codedError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}
