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
  piiKeyForVersion,
  policyReleaseVersionsMatch,
  randomToken,
  readJson,
  readRawBody,
  sha256,
  validateCart,
  validateDeliveryDetails,
  verifyTimedSignature
} from "./lib.js";
import { paymentAdapter } from "./payments/index.js";
import { processCommerceOutbox } from "./notifications.js";
import { resolveAutomaticOffer } from "./offers.js";
import {
  fulfillSubscriptionRenewal,
  recordSubscriptionPaymentFailure,
  updateSubscriptionFromWebhook
} from "./subscriptions.js";

const FLOW_COOKIE = "__Host-snooze_flow";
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

export async function getCommerceState(env, now = Date.now(), requiredThrough = now, reservedCheckoutId = null) {
  const operationalThrough = Math.max(requiredThrough, now + DELIVERY_OPERATING_HORIZON_MS);
  const requiredEnv = [
    "PAYMENT_PROVIDER", "PAYMENT_PROVIDER_SECRET", "PAYMENT_WEBHOOK_SECRET", "PAYMENT_EXPECT_LIVEMODE",
    "STRIPE_DELIVERY_TAX_CODE",
    "AGE_VERIFICATION_PROVIDER", "AGE_VERIFICATION_PROVIDER_ENDPOINT", "AGE_VERIFICATION_PROVIDER_SECRET", "AGE_VERIFICATION_WEBHOOK_SECRET",
    "AGE_VERIFICATION_REDIRECT_ORIGINS",
    "DELIVERY_VERIFICATION_PROVIDER", "DELIVERY_VERIFICATION_PROVIDER_ENDPOINT", "DELIVERY_VERIFICATION_PROVIDER_SECRET",
    "PII_ENCRYPTION_KEY", "PII_KEY_VERSION", "CHECKOUT_HMAC_KEY", "RATE_LIMIT_HMAC_KEY", "MAINTENANCE_TOKEN", "OPS_API_TOKEN",
    "EMAIL_PROVIDER_ENDPOINT", "EMAIL_PROVIDER_TOKEN", "OPERATIONS_EMAIL", "PUBLIC_ORIGIN", "SOURCE_RETAIL_LOCATION_ID",
    "DELIVERY_EMPLOYEE_REFS", "WORKERS_PAID_PLAN_CONFIRMED", "BUSINESS_NAME", "BUSINESS_POSTAL_ADDRESS", "SUPPORT_EMAIL",
    "POLICY_DOCUMENT_DIGEST"
  ];
  if (env.LIVE_CHECKOUT_ENABLED !== "true") return { available: false, reason: "kill_switch" };
  if (requiredEnv.some((key) => !env[key])) return { available: false, reason: "adapter_configuration" };
  if (env.PAYMENT_PROVIDER !== "stripe") return { available: false, reason: "unsupported_payment_provider" };
  const expectedMode = env.PAYMENT_EXPECT_LIVEMODE === "true" ? "live" : env.PAYMENT_EXPECT_LIVEMODE === "false" ? "test" : null;
  if (expectedMode === "test" && env.ALLOW_TEST_CHECKOUT !== "true") return { available: false, reason: "test_checkout_switch" };
  if (
    !expectedMode ||
    !new RegExp(`^(?:sk|rk)_${expectedMode}_`).test(env.PAYMENT_PROVIDER_SECRET) ||
    !String(env.PAYMENT_WEBHOOK_SECRET).startsWith("whsec_") ||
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

  const [maintenance, keyVersions] = await Promise.all([
    env.DB.prepare("SELECT status, started_at, last_success_at FROM maintenance_state WHERE id = 1").first(),
    env.DB.prepare(`
      SELECT pii_key_version FROM (
        SELECT pii_key_version FROM waitlist_members WHERE email_cipher IS NOT NULL OR first_name_cipher IS NOT NULL
        UNION SELECT pii_key_version FROM waitlist_outbox WHERE payload_cipher IS NOT NULL
        UNION SELECT pii_key_version FROM commerce_outbox WHERE payload_cipher IS NOT NULL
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

  const route = await env.DB.prepare(`
    SELECT id FROM delivery_zones
    WHERE retail_location_id = ? AND status = 'active' AND effective_at <= ?
      AND (expires_at IS NULL OR expires_at > ?)
    LIMIT 1
  `).bind(location.id, now, operationalThrough).first();
  if (!route) return { available: false, reason: "service_zone" };

  const saleable = await env.DB.prepare(`
    SELECT sku.sku
    FROM catalog_skus sku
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

export async function createCheckoutFlow(request, env) {
  const now = Date.now();
  const commerce = await requireCommerce(env, now, now + FLOW_TTL_MS);
  const id = crypto.randomUUID();
  const secret = randomToken();
  const secretHash = await sha256(secret);
  const expiresAt = now + FLOW_TTL_MS;
  await env.DB.prepare(`
    INSERT INTO checkout_flows (id, cookie_secret_hash, status, created_at, last_seen_at, expires_at)
    VALUES (?, ?, 'active', ?, ?, ?)
  `).bind(id, secretHash, now, now, expiresAt).run();
  return jsonResponse({
    expiresAt,
    privacyPolicyVersion: commerce.privacyPolicyVersion,
    termsVersion: commerce.termsVersion
  }, 201, { "Set-Cookie": flowCookie(id, secret, FLOW_TTL_MS) });
}

export async function createDeliveryGrant(request, env) {
  const now = Date.now();
  const commerce = await requireCommerce(env, now, now + SESSION_TTL_MS);
  const flow = await requireFlow(request, env, now);
  const details = validateDeliveryDetails(await readJson(request), commerce);
  const adapterResult = await callDeliveryAdapter(details, flow, env);
  if (adapterResult.verified !== true) throw httpError(422, "address_unverified", "We could not verify that delivery address.");
  const normalized = normalizeProviderAddress(adapterResult.normalizedAddress);

  const zone = await env.DB.prepare(`
    SELECT zone.id, zone.locality, zone.delivery_day, zone.order_cutoff, zone.delivery_fee_amount, zone.retail_location_id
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
  const expiresAt = Math.min(numberOr(adapterResult.expiresAt, now + FLOW_TTL_MS), flow.expires_at);
  if (expiresAt <= now + SESSION_TTL_MS) throw httpError(502, "delivery_grant_too_short", "Address verification did not remain valid long enough. Try again.");
  const payload = { ...details, address: normalized };
  const encrypted = await encryptText(JSON.stringify(payload), env.PII_ENCRYPTION_KEY, grantAad(flow.id, grantId, "delivery"));
  const providerRef = boundedProviderRef(adapterResult.reference);
  await env.DB.batch([
    env.DB.prepare("UPDATE verification_grants SET status = 'expired' WHERE flow_id = ? AND kind = 'delivery' AND status IN ('pending', 'verified')")
      .bind(flow.id),
    env.DB.prepare(`
      INSERT INTO verification_grants (
        id, flow_id, kind, provider, provider_ref, status, zone_id, payload_key_version, payload_cipher, payload_iv,
        result_digest, verified_at, expires_at
      ) VALUES (?, ?, 'delivery', ?, ?, 'verified', ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      grantId, flow.id, env.DELIVERY_VERIFICATION_PROVIDER, providerRef, zone.id,
      Number(env.PII_KEY_VERSION || 1), encrypted.cipher, encrypted.iv,
      await sha256(JSON.stringify({ reference: providerRef, address: normalized })), now, expiresAt
    ),
    env.DB.prepare("INSERT INTO consents (id, subject_ref, purpose, policy_version, granted_at) VALUES (?, ?, 'privacy_terms', ?, ?)")
      .bind(crypto.randomUUID(), flow.id, `${commerce.privacyPolicyVersion}|${commerce.termsVersion}`, now)
  ]);

  return jsonResponse({
    verified: true,
    normalizedAddress: normalized,
    route: {
      locality: zone.locality,
      deliveryDay: zone.delivery_day,
      orderCutoff: zone.order_cutoff,
      deliveryFeeAmount: zone.delivery_fee_amount,
      currency: "usd"
    },
    expiresAt
  }, 201);
}

export async function createAgeGrant(request, env) {
  const now = Date.now();
  const commerce = await requireCommerce(env, now, now + SESSION_TTL_MS);
  const flow = await requireFlow(request, env, now);
  const pending = await env.DB.prepare(`
    SELECT provider_ref, expires_at FROM verification_grants
    WHERE flow_id = ? AND kind = 'age' AND status = 'pending' AND expires_at > ?
    ORDER BY expires_at DESC LIMIT 1
  `).bind(flow.id, now).first();
  if (pending) {
    throw httpError(409, "age_verification_pending", "Your current identity verification is still processing. Check its status instead of starting another one.");
  }
  const intent = validateCart(await readJson(request));
  if (intent.mode === "subscription") {
    const subscription = await getSubscriptionState(env, commerce, now, now + SESSION_TTL_MS);
    if (!subscription.available || intent.subscriptionTermsVersion !== subscription.termsVersion) {
      throw httpError(409, "subscription_terms_changed", "Monthly renewal terms changed. Review the current terms before continuing.");
    }
  }
  const stateToken = randomToken();
  const stateHash = await sha256(stateToken);
  const publicOrigin = new URL(env.PUBLIC_ORIGIN).origin;
  const response = await fetch(env.AGE_VERIFICATION_PROVIDER_ENDPOINT, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.AGE_VERIFICATION_PROVIDER_SECRET}`, "Content-Type": "application/json" },
    signal: AbortSignal.timeout(10_000),
    body: JSON.stringify({
      flowReference: flow.id,
      state: stateToken,
      returnUrl: `${publicOrigin}/?verification=complete#shop`,
      cancelUrl: `${publicOrigin}/?verification=cancelled#shop`,
      webhookUrl: `${publicOrigin}${API_PREFIX}/webhooks/age-verification`
    })
  });
  let payload;
  try { payload = await response.json(); } catch { payload = {}; }
  if (!response.ok) throw httpError(response.status >= 500 ? 503 : 422, "age_provider_unavailable", "Identity verification could not be started.");
  const providerUrl = safeProviderRedirectUrl(payload.url, env.AGE_VERIFICATION_REDIRECT_ORIGINS);
  const providerRef = boundedProviderRef(payload.reference);
  const grantId = crypto.randomUUID();
  const expiresAt = Math.min(numberOr(payload.expiresAt, now + FLOW_TTL_MS), flow.expires_at);
  const encryptedIntent = await encryptText(
    JSON.stringify(intent),
    env.PII_ENCRYPTION_KEY,
    grantAad(flow.id, grantId, "age-intent")
  );
  await env.DB.batch([
    env.DB.prepare("UPDATE verification_grants SET status = 'expired' WHERE flow_id = ? AND kind = 'age' AND status IN ('pending', 'verified')")
      .bind(flow.id),
    env.DB.prepare(`
      INSERT INTO verification_grants (
        id, flow_id, kind, provider, provider_ref, callback_state_hash, status,
        payload_key_version, payload_cipher, payload_iv, expires_at
      ) VALUES (?, ?, 'age', ?, ?, ?, 'pending', ?, ?, ?, ?)
    `).bind(
      grantId,
      flow.id,
      env.AGE_VERIFICATION_PROVIDER,
      providerRef,
      stateHash,
      Number(env.PII_KEY_VERSION || 1),
      encryptedIntent.cipher,
      encryptedIntent.iv,
      expiresAt
    )
  ]);
  return jsonResponse({ url: providerUrl, expiresAt }, 201);
}

export async function handleAgeWebhook(request, env) {
  const rawBody = await readRawBody(request);
  const signature = request.headers.get("X-Snooze-Signature");
  if (!await verifyTimedSignature(rawBody, signature, env.AGE_VERIFICATION_WEBHOOK_SECRET)) {
    throw httpError(400, "invalid_webhook_signature", "Invalid signature.");
  }
  let event;
  try { event = JSON.parse(rawBody); } catch { throw httpError(400, "invalid_json", "Invalid webhook payload."); }
  const providerRef = boundedProviderRef(event.providerRef);
  const stateHash = await sha256(String(event.state || ""));
  const grant = await env.DB.prepare(`
    SELECT grant.id, grant.flow_id, grant.expires_at, flow.expires_at AS flow_expires_at
    FROM verification_grants grant JOIN checkout_flows flow ON flow.id = grant.flow_id
    WHERE grant.kind = 'age' AND grant.provider = ? AND grant.provider_ref = ? AND grant.callback_state_hash = ?
  `).bind(env.AGE_VERIFICATION_PROVIDER, providerRef, stateHash).first();
  if (!grant) throw httpError(400, "unknown_verification", "Unknown verification event.");
  const now = Date.now();
  const verifiedExpiry = Math.min(Number(event.expiresAt || 0), Number(grant.flow_expires_at || 0));
  const verified = event.status === "verified" && event.over21 === true && Number(grant.expires_at) > now && verifiedExpiry > now + SESSION_TTL_MS;
  await env.DB.prepare(`
    UPDATE verification_grants
    SET status = ?, verified_at = ?, expires_at = ?, failure_code = ?, result_digest = ?
    WHERE id = ? AND status = 'pending'
  `).bind(
    verified ? "verified" : "failed",
    verified ? numberOr(event.verifiedAt, now) : null,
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
  const grants = await env.DB.prepare(`
    SELECT grant.id, grant.kind, grant.status, grant.expires_at,
      grant.payload_cipher, grant.payload_iv, grant.payload_key_version,
      zone.locality, zone.delivery_day, zone.order_cutoff, zone.delivery_fee_amount
    FROM verification_grants grant
    LEFT JOIN delivery_zones zone ON zone.id = grant.zone_id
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

export async function createPaymentSession(request, env) {
  const now = Date.now();
  const flow = await requireFlow(request, env, now);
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
    attempt = {
      id: crypto.randomUUID(),
      flow_id: flow.id,
      age_grant_id: grants.age.id,
      delivery_grant_id: grants.delivery.id,
      delivery_zone_id: grants.delivery.zone_id,
      retail_location_id: grants.delivery.retail_location_id,
      idempotency_hash: idempotencyHash,
      request_fingerprint: fingerprint,
      status: "creating",
      created_at: now,
      expires_at: sessionExpiresAt
    };
    const statements = [env.DB.prepare(`
      INSERT INTO checkout_attempts (
        id, flow_id, age_grant_id, delivery_grant_id, delivery_zone_id, retail_location_id,
        idempotency_hash, request_fingerprint, promotion_id, promotion_code, promotion_coupon_ref,
        promotion_config_digest, recurring_consent_at, subscription_terms_version, payment_provider, status, mode,
        subtotal_amount, discount_amount, delivery_amount, tax_amount, total_amount, currency,
        privacy_policy_version, terms_version, created_at, updated_at, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'creating', ?, ?, ?, ?, 0, ?, 'usd', ?, ?, ?, ?, ?)
    `).bind(
      attempt.id, flow.id, grants.age.id, grants.delivery.id, grants.delivery.zone_id, grants.delivery.retail_location_id,
      idempotencyHash, fingerprint, promotion?.id || null, promotion?.code || null, promotion?.stripeCouponRef || null,
      promotion?.configurationDigest || null, cart.mode === "subscription" ? now : null, cart.subscriptionTermsVersion,
      env.PAYMENT_PROVIDER, cart.mode, subtotalAmount, discountAmount,
      deliveryAmount, totalAmount,
      commerce.privacyPolicyVersion, commerce.termsVersion, now, now, sessionExpiresAt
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
  if (!await verifyTimedSignature(rawBody, request.headers.get("Stripe-Signature"), env.PAYMENT_WEBHOOK_SECRET)) {
    throw httpError(400, "invalid_webhook_signature", "Invalid signature.");
  }
  let event;
  try { event = JSON.parse(rawBody); } catch { throw httpError(400, "invalid_json", "Invalid webhook payload."); }
  if (!/^evt_[A-Za-z0-9]+$/.test(event.id || "") || typeof event.type !== "string" || !event.data?.object?.id) {
    throw httpError(400, "invalid_webhook_event", "Invalid webhook event.");
  }
  const object = event.data.object;
  const payloadHash = await sha256(rawBody);
  const expectedLivemode = env.PAYMENT_EXPECT_LIVEMODE === "true";
  if (Boolean(event.livemode) !== expectedLivemode) throw httpError(400, "webhook_livemode_mismatch", "Invalid webhook mode.");

  const insert = await env.DB.prepare(`
    INSERT INTO payment_events (
      provider, event_id, event_type, checkout_id, object_ref, livemode, payload_hash, status, received_at, attempts
    ) VALUES ('stripe', ?, ?, NULL, ?, ?, ?, 'received', ?, 0)
    ON CONFLICT(provider, event_id) DO NOTHING
  `).bind(event.id, event.type, object.id, event.livemode ? 1 : 0, payloadHash, Date.now()).run();
  if (!insert.meta?.changes) {
    const existing = await env.DB.prepare("SELECT payload_hash, status FROM payment_events WHERE provider = 'stripe' AND event_id = ?").bind(event.id).first();
    if (existing?.payload_hash !== payloadHash) throw httpError(400, "webhook_payload_conflict", "Conflicting webhook payload.");
    if (["processed", "ignored"].includes(existing?.status)) return jsonResponse({ received: true });
  }

  const claim = await env.DB.prepare(`
    UPDATE payment_events SET status = 'processing', attempts = attempts + 1, last_attempt_at = ?
    WHERE provider = 'stripe' AND event_id = ?
      AND (status IN ('received', 'failed') OR (status = 'processing' AND last_attempt_at < ?))
      AND attempts < 24
    RETURNING event_id
  `).bind(Date.now(), event.id, Date.now() - 5 * 60 * 1000).first();
  if (!claim) return rejectUnclaimedPaymentEvent(event, env, ctx);

  try {
    let outboxIds = [];
    if (["checkout.session.completed", "checkout.session.async_payment_succeeded"].includes(event.type)) {
      outboxIds = await fulfillStripeCheckout(event, env);
    } else if (event.type === "invoice.paid") {
      outboxIds = await fulfillSubscriptionRenewal(event, env);
    } else if (event.type === "invoice.payment_failed") {
      outboxIds = await recordSubscriptionPaymentFailure(event, env);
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
    await env.DB.prepare("UPDATE payment_events SET status = 'failed', error_code = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind(boundedCode(error?.code || "processing_failed"), event.id).run();
    throw error;
  }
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
    template: "snooze-operator-webhook-exhausted",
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
  const flow = await requireFlow(request, env, Date.now(), ["active", "checkout_created", "closed"]);
  const sessionId = url.searchParams.get("session_id") || "";
  if (!/^cs_(?:test_|live_)?[A-Za-z0-9]+$/.test(sessionId)) throw httpError(400, "invalid_session", "Invalid order reference.");
  const order = await env.DB.prepare(`
    SELECT
      checkout.id AS checkout_id, checkout.status AS checkout_status, checkout.mode, checkout.subtotal_amount, checkout.discount_amount,
      checkout.delivery_amount, checkout.tax_amount, checkout.total_amount, checkout.currency, checkout.created_at,
      orders.id AS order_id, orders.status AS order_status, COALESCE(orders.refunded_amount, 0) AS refunded_amount,
      deliveries.status AS delivery_status, deliveries.scheduled_at,
      zone.delivery_day
    FROM checkout_attempts checkout
    LEFT JOIN orders ON orders.checkout_id = checkout.id
    LEFT JOIN deliveries ON deliveries.order_id = orders.id
    LEFT JOIN delivery_zones zone ON zone.id = checkout.delivery_zone_id
    WHERE checkout.flow_id = ? AND checkout.payment_provider = 'stripe' AND checkout.provider_session_id = ?
  `).bind(flow.id, sessionId).first();
  if (!order) throw httpError(404, "order_not_found", "We could not find that order status.");
  const lines = await env.DB.prepare(`
    SELECT line.sku, sku.display_name, line.quantity, line.unit_amount
    FROM checkout_lines line JOIN catalog_skus sku ON sku.sku = line.sku
    WHERE line.checkout_id = ? ORDER BY sku.display_name
  `).bind(order.checkout_id).all();
  return jsonResponse({
    reference: order.order_id ? publicOrderReference(order.order_id) : publicOrderReference(order.checkout_id),
    mode: order.mode,
    paymentStatus: publicPaymentStatus(order.checkout_status),
    orderStatus: order.order_status,
    deliveryStatus: order.delivery_status,
    scheduledAt: order.scheduled_at,
    deliveryDay: order.delivery_day,
    supportEmail: env.SUPPORT_EMAIL,
    totals: {
      subtotalAmount: order.subtotal_amount,
      discountAmount: order.discount_amount,
      deliveryAmount: order.delivery_amount,
      taxAmount: order.tax_amount,
      totalAmount: order.total_amount,
      refundedAmount: order.refunded_amount,
      currency: order.currency
    },
    items: lines.results || []
  });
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
  const subscriptionId = isSubscription ? crypto.randomUUID() : null;
  const manageToken = isSubscription ? randomToken() : null;
  const manageTokenHash = isSubscription ? await sha256(manageToken) : null;
  const now = Date.now();
  const customerEmail = session.customer_details?.email || delivery.email;
  const manifest = await env.DB.prepare(`
    SELECT line.sku, sku.display_name, line.quantity, line.unit_amount
    FROM checkout_lines line JOIN catalog_skus sku ON sku.sku = line.sku
    WHERE line.checkout_id = ? ORDER BY sku.display_name
  `).bind(attempt.id).all();
  const orderReference = publicOrderReference(orderId);
  const operationsUrl = `${new URL(env.PUBLIC_ORIGIN).origin}/ops.html`;
  const manageUrl = isSubscription ? `${new URL(env.PUBLIC_ORIGIN).origin}/subscription.html#token=${encodeURIComponent(manageToken)}` : null;
  const confirmationOutboxId = crypto.randomUUID();
  const operatorOutboxId = crypto.randomUUID();
  const confirmationPayload = {
    template: "snooze-order-confirmation",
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
    message: "Payment is confirmed. Delivery is not scheduled until the route team completes its review."
  };
  const operatorPayload = {
    template: "snooze-operator-new-order",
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
          service_zip, age_verification_ref, source_retail_location_id, status,
          subtotal_amount, discount_amount, delivery_amount, tax_amount, total_amount, currency,
          privacy_policy_version, terms_version, created_at, updated_at, retention_delete_at
        ) VALUES (?, ?, ?, 'stripe', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'paid_pending_review', ?, ?, ?, ?, ?, 'usd', ?, ?, ?, ?, ?)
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
          id, order_id, invoice_number, order_received_at, status, delivery_address_cipher, delivery_address_iv,
          pii_key_version, created_at, updated_at, retention_delete_at
        ) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?)
      `).bind(
        crypto.randomUUID(), orderId, invoiceNumber, attempt.created_at, addressEncrypted.cipher, addressEncrypted.iv,
        Number(env.PII_KEY_VERSION || 1), now, now, now + RETENTION_MS
      ),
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
            recipient_name_cipher, recipient_name_iv, customer_email_cipher, customer_email_iv,
            customer_phone_cipher, customer_phone_iv, delivery_address_cipher, delivery_address_iv, pii_key_version,
            service_zip, delivery_zone_id, source_retail_location_id, age_verification_ref,
            next_charge_at, cancel_at, created_at, updated_at
          ) VALUES (?, ?, 'stripe', ?, ?, ?, 'active', 30, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
        `).bind(
          subscriptionId, orderId, subscriptionRef, session.customer, invoiceRef,
          attempt.subscription_terms_version, manageTokenHash,
          subscriptionEncrypted[0].cipher, subscriptionEncrypted[0].iv,
          subscriptionEncrypted[1].cipher, subscriptionEncrypted[1].iv,
          subscriptionEncrypted[2].cipher, subscriptionEncrypted[2].iv,
          subscriptionEncrypted[3].cipher, subscriptionEncrypted[3].iv,
          Number(env.PII_KEY_VERSION || 1), delivery.address.postalCode, attempt.delivery_zone_id,
          attempt.retail_location_id, attempt.age_provider_ref, now, now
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
    const existingOutbox = await env.DB.prepare("SELECT id FROM commerce_outbox WHERE subject_ref = ? AND kind = 'operator_paid_exception'")
      .bind(checkoutId).first();
    return existingOutbox ? [existingOutbox.id] : [];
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
  const providerCurrency = String(session?.currency || attempt.currency || "usd").toLowerCase();
  if (providerCurrency !== "usd") {
    return recordUnmaterializedPaidException(
      attempt, eventId, normalizedCode, env, session, providerPaymentRef, providerInvoiceRef, providerCurrency, amounts, now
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
  const customerEmail = providerString(session?.customer_details?.email) || providerString(delivery?.email);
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
    template: "snooze-operator-paid-exception",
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
  const invoiceNumber = `SS-${orderId.replace(/-/g, "").slice(0, 12).toUpperCase()}`;
  await env.DB.batch([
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
        service_zip, age_verification_ref, source_retail_location_id, status,
        subtotal_amount, discount_amount, delivery_amount, tax_amount, total_amount, currency,
        privacy_policy_version, terms_version, created_at, updated_at, retention_delete_at
      ) VALUES (?, ?, NULL, 'stripe', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'paid_exception', ?, ?, ?, ?, ?, 'usd', ?, ?, ?, ?, ?)
    `).bind(
      orderId, checkoutId, providerPaymentRef, providerInvoiceRef,
      emailEncrypted?.cipher || null, emailEncrypted?.iv || null,
      recipientEncrypted?.cipher || null, recipientEncrypted?.iv || null,
      phoneEncrypted?.cipher || null, phoneEncrypted?.iv || null,
      addressEncrypted.cipher, addressEncrypted.iv, Number(env.PII_KEY_VERSION || 1),
      providerString(address?.postalCode) || attempt.zone_postal_code,
      attempt.age_provider_ref, attempt.retail_location_id,
      amounts.subtotalAmount, amounts.discountAmount, amounts.deliveryAmount, amounts.taxAmount, amounts.totalAmount,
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
        id, order_id, invoice_number, order_received_at, status, failed_reason,
        delivery_address_cipher, delivery_address_iv, pii_key_version, created_at, updated_at, retention_delete_at
      ) VALUES (?, ?, ?, ?, 'cancelled', ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      deliveryId, orderId, invoiceNumber, attempt.created_at, normalizedCode,
      addressEncrypted.cipher, addressEncrypted.iv, Number(env.PII_KEY_VERSION || 1), now, now, now + RETENTION_MS
    ),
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
  ]);
  const stored = await env.DB.prepare("SELECT id FROM commerce_outbox WHERE subject_ref = ? AND kind = 'operator_paid_exception'")
    .bind(checkoutId).first();
  return stored ? [stored.id] : [];
}

async function recordUnmaterializedPaidException(
  attempt, eventId, code, env, session, providerPaymentRef, providerInvoiceRef, providerCurrency, amounts, now
) {
  const existingOutbox = await env.DB.prepare("SELECT id FROM commerce_outbox WHERE subject_ref = ? AND kind = 'operator_paid_exception'")
    .bind(attempt.id).first();
  if (attempt.status === "paid_exception" && existingOutbox) {
    await env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ?, error_code = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind(attempt.id, now, code, eventId).run();
    return [existingOutbox.id];
  }

  const outboxId = crypto.randomUUID();
  const payload = await encryptText(JSON.stringify({
    template: "snooze-operator-paid-exception",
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
  await env.DB.batch([
    env.DB.prepare(`
      UPDATE checkout_attempts SET status = 'paid_exception', provider_payment_ref = ?, updated_at = ?
      WHERE id = ? AND status IN ('creating', 'created', 'expired', 'failed')
    `).bind(providerPaymentRef, now, attempt.id),
    env.DB.prepare("UPDATE inventory_reservations SET status = 'consumed', consumed_at = ? WHERE checkout_id = ? AND status = 'reserved'")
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
  ]);
  const stored = await env.DB.prepare("SELECT id FROM commerce_outbox WHERE subject_ref = ? AND kind = 'operator_paid_exception'")
    .bind(attempt.id).first();
  return stored ? [stored.id] : [];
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
      return { subtotalAmount, discountAmount: raw.amountDiscount, deliveryAmount, taxAmount: raw.amountTax, totalAmount: raw.amountTotal, raw };
    }
    return { subtotalAmount: raw.amountSubtotal, discountAmount: raw.amountDiscount, deliveryAmount: 0, taxAmount: raw.amountTax, totalAmount: raw.amountTotal, raw };
  }
  const actualTotal = raw.amountTotal ?? nonnegativeInteger(attempt.total_amount) ?? 0;
  return { subtotalAmount: actualTotal, discountAmount: 0, deliveryAmount: 0, taxAmount: 0, totalAmount: actualTotal, raw };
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
  const session = event.data.object;
  let attempt = await env.DB.prepare("SELECT id, flow_id FROM checkout_attempts WHERE payment_provider = 'stripe' AND provider_session_id = ?")
    .bind(session.id).first();
  if (!attempt) {
    const checkoutId = session.metadata?.checkout_id || session.client_reference_id;
    if (
      /^[0-9a-f-]{36}$/i.test(String(checkoutId || "")) &&
      checkoutId === session.client_reference_id && session.metadata?.checkout_id === checkoutId &&
      typeof session.metadata?.flow_id === "string"
    ) {
      const candidate = await env.DB.prepare(`
        SELECT id, flow_id, provider_session_id FROM checkout_attempts
        WHERE id = ? AND payment_provider = 'stripe' AND status IN ('creating', 'created')
      `).bind(checkoutId).first();
      if (
        candidate && candidate.flow_id === session.metadata.flow_id &&
        (!candidate.provider_session_id || candidate.provider_session_id === session.id)
      ) {
        const recovered = await env.DB.prepare(`
          UPDATE checkout_attempts
          SET provider_session_id = ?, provider_session_phase = 'session_created', provider_last_error_code = NULL, updated_at = ?
          WHERE id = ? AND status IN ('creating', 'created') AND (provider_session_id IS NULL OR provider_session_id = ?)
        `).bind(session.id, Date.now(), candidate.id, session.id).run();
        if (Number(recovered.meta?.changes || 0) === 1) attempt = candidate;
      }
    }
  }
  if (!attempt) {
    await env.DB.prepare("UPDATE payment_events SET status = 'ignored', processed_at = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind(Date.now(), event.id).run();
    return;
  }
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare("UPDATE checkout_attempts SET status = ?, updated_at = ? WHERE id = ? AND status IN ('creating', 'created')")
      .bind(event.type === "checkout.session.expired" ? "expired" : "failed", now, attempt.id),
    env.DB.prepare("UPDATE inventory_reservations SET status = ?, released_at = ? WHERE checkout_id = ? AND status = 'reserved'")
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
    const exception = await env.DB.prepare(`
      SELECT provider_invoice_ref, subscription_id, financial_status, amount_total, refunded_amount
      FROM subscription_renewal_claims WHERE provider_payment_ref = ? AND status = 'paid_exception'
    `).bind(paymentRef).first();
    if (!exception) throw httpError(503, "payment_order_not_materialized", "The order is not ready for this payment event yet.");
    await updateRenewalExceptionFromCharge(event, env, status, paymentRef, exception);
    return;
  }
  const now = Date.now();
  if (status === "refunded") {
    const amount = Number(charge.amount);
    const amountRefunded = Number(charge.amount_refunded);
    const isFullRefund = charge.refunded === true && amountRefunded === amount;
    if (
      charge.currency !== "usd" || !Number.isSafeInteger(amount) || !Number.isSafeInteger(amountRefunded) ||
      amount < 0 || amountRefunded < 0 || amountRefunded > amount || amount !== Number(order.total_amount) ||
      (charge.refunded === true) !== (amountRefunded === amount)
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
    env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind(order.checkout_id || null, now, event.id),
    env.DB.prepare("INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at) VALUES (?, 'payment:webhook', ?, 'order', ?, ?, ?)")
      .bind(crypto.randomUUID(), "order.disputed", order.id, JSON.stringify({ checkoutId: order.checkout_id || null, subscriptionId: order.subscription_id || null, eventId: event.id, paymentRef }), now)
  ];
  if (order.checkout_id) {
    statements.push(env.DB.prepare("UPDATE checkout_attempts SET status = 'disputed', updated_at = ? WHERE id = ?").bind(now, order.checkout_id));
  }
  if (subscriptionTargetStatus) {
    statements.push(env.DB.prepare("UPDATE subscriptions SET status = ?, next_charge_at = NULL, updated_at = ? WHERE id = ?")
      .bind(subscriptionTargetStatus, now, order.subscription_id));
  }
  await env.DB.batch(statements);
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
  if (order) {
    const nextStatus = dispute.status === "lost" ? "disputed" : "paid_exception";
    await env.DB.batch([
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
    ]);
    return;
  }

  const exception = await env.DB.prepare(`
    SELECT provider_invoice_ref, subscription_id
    FROM subscription_renewal_claims
    WHERE provider_payment_ref = ? AND status = 'paid_exception'
  `).bind(paymentRef).first();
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
    SELECT grant.*, zone.delivery_fee_amount, zone.subscription_delivery_price_ref, zone.retail_location_id
    FROM verification_grants grant
    LEFT JOIN delivery_zones zone ON zone.id = grant.zone_id
    WHERE grant.flow_id = ? AND grant.status = 'verified' AND grant.expires_at > ?
    ORDER BY grant.verified_at DESC, grant.rowid DESC
  `).bind(flowId, grantValidThrough).all();
  const age = (grants.results || []).find((grant) => grant.kind === "age");
  const delivery = (grants.results || []).find((grant) => grant.kind === "delivery");
  if (!age || !delivery || !delivery.zone_id || !delivery.payload_cipher) {
    throw httpError(428, "verification_required", "Complete address and identity verification before checkout.");
  }
  if (age.provider !== env.AGE_VERIFICATION_PROVIDER || delivery.provider !== env.DELIVERY_VERIFICATION_PROVIDER) {
    throw httpError(428, "verification_provider_changed", "Verification settings changed. Verify again.");
  }
  const zone = await env.DB.prepare(`
    SELECT zone.id FROM delivery_zones zone JOIN retail_locations location ON location.id = zone.retail_location_id
    WHERE zone.id = ? AND zone.status = 'active' AND zone.effective_at <= ?
      AND (zone.expires_at IS NULL OR zone.expires_at > ?)
      AND location.status = 'active' AND location.license_expires_at > ? AND location.delivery_permit_expires_at > ?
  `).bind(delivery.zone_id, Date.now(), operationalThrough, operationalThrough, operationalThrough).first();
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
        sku.sku IS NULL OR sku.active != 1 OR sku.authority_review_expires_at <= ?
        OR sku.product_media_review_expires_at IS NULL OR sku.product_media_review_expires_at <= ?
        OR length(trim(COALESCE(sku.marketing_authority_ref, ''))) = 0
        OR length(trim(COALESCE(sku.product_media_ref, ''))) < 8
        OR length(trim(COALESCE(sku.distributor_sku, ''))) = 0
        THEN 1 ELSE 0 END), 0) AS invalid_count
    FROM checkout_lines line
    LEFT JOIN catalog_skus sku ON sku.sku = line.sku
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
      WHERE checkout.id = ? AND checkout.status = 'created'
        AND location.status = 'active'
        AND location.license_expires_at > ? AND location.delivery_permit_expires_at > ?
        AND zone.retail_location_id = location.id AND zone.status = 'active'
        AND zone.effective_at <= ? AND (zone.expires_at IS NULL OR zone.expires_at > ?)
        AND EXISTS (SELECT 1 FROM checkout_lines WHERE checkout_id = checkout.id)
        AND NOT EXISTS (
          SELECT 1
          FROM checkout_lines line
          LEFT JOIN catalog_skus sku ON sku.sku = line.sku
          WHERE line.checkout_id = checkout.id AND (
            sku.sku IS NULL OR sku.active != 1 OR sku.authority_review_expires_at <= ?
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
      now, operationalThrough,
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
  try { payload = await response.json(); } catch { payload = {}; }
  if (!response.ok) throw httpError(response.status >= 500 ? 503 : 422, "address_provider_unavailable", "Address verification is temporarily unavailable.");
  return payload;
}

async function requireCommerce(env, now, requiredThrough, reservedCheckoutId = null) {
  const state = await getCommerceState(env, now, requiredThrough, reservedCheckoutId);
  if (!state.available) throw httpError(503, "checkout_unavailable", "Checkout is not available yet. No payment was made.");
  return state;
}

async function requireFlow(request, env, now, allowedStatuses = ["active", "checkout_created"]) {
  const cookieValue = parseCookies(request.headers.get("Cookie"))[FLOW_COOKIE] || "";
  const separator = cookieValue.indexOf(".");
  if (separator < 1) throw httpError(401, "checkout_flow_required", "Start checkout again.");
  const flowId = cookieValue.slice(0, separator);
  const secret = cookieValue.slice(separator + 1);
  if (!/^[0-9a-f-]{36}$/i.test(flowId) || secret.length < 32 || secret.length > 100) throw httpError(401, "checkout_flow_invalid", "Start checkout again.");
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

function normalizeProviderAddress(value) {
  const address = {
    line1: String(value?.line1 || "").trim(),
    line2: String(value?.line2 || "").trim(),
    city: String(value?.city || "").trim(),
    state: String(value?.state || "").trim().toUpperCase(),
    postalCode: String(value?.postalCode || "").trim(),
    country: String(value?.country || "US").trim().toUpperCase()
  };
  if (!address.line1 || !address.city || address.state !== "CO" || !/^8\d{4}$/.test(address.postalCode) || address.country !== "US") {
    throw httpError(422, "address_unverified", "We could not verify that delivery address.");
  }
  return address;
}

function flowCookie(flowId, secret, ttlMs) {
  return `${FLOW_COOKIE}=${flowId}.${secret}; Path=/; Max-Age=${Math.floor(ttlMs / 1000)}; HttpOnly; Secure; SameSite=Lax`;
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
