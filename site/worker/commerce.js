import {
  API_PREFIX,
  REQUIRED_COMMERCE_CONTROLS,
  SUBSCRIPTION_CONTROL,
  decryptText,
  encryptText,
  hmac,
  httpError,
  jsonResponse,
  piiKeyForVersion,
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
const RETENTION_MS = 400 * 24 * 60 * 60 * 1000;

export async function getCommerceState(env, now = Date.now(), requiredThrough = now) {
  const operationalThrough = Math.max(requiredThrough, now + DELIVERY_OPERATING_HORIZON_MS);
  const requiredEnv = [
    "PAYMENT_PROVIDER", "PAYMENT_PROVIDER_SECRET", "PAYMENT_WEBHOOK_SECRET", "PAYMENT_EXPECT_LIVEMODE",
    "STRIPE_DELIVERY_TAX_CODE",
    "AGE_VERIFICATION_PROVIDER", "AGE_VERIFICATION_PROVIDER_ENDPOINT", "AGE_VERIFICATION_PROVIDER_SECRET", "AGE_VERIFICATION_WEBHOOK_SECRET",
    "DELIVERY_VERIFICATION_PROVIDER", "DELIVERY_VERIFICATION_PROVIDER_ENDPOINT", "DELIVERY_VERIFICATION_PROVIDER_SECRET",
    "PII_ENCRYPTION_KEY", "CHECKOUT_HMAC_KEY", "RATE_LIMIT_HMAC_KEY", "MAINTENANCE_TOKEN", "OPS_API_TOKEN",
    "EMAIL_PROVIDER_ENDPOINT", "EMAIL_PROVIDER_TOKEN", "OPERATIONS_EMAIL", "PUBLIC_ORIGIN", "SOURCE_RETAIL_LOCATION_ID"
  ];
  if (env.LIVE_CHECKOUT_ENABLED !== "true") return { available: false, reason: "kill_switch" };
  if (requiredEnv.some((key) => !env[key])) return { available: false, reason: "adapter_configuration" };
  if (env.PAYMENT_PROVIDER !== "stripe") return { available: false, reason: "unsupported_payment_provider" };
  const expectedMode = env.PAYMENT_EXPECT_LIVEMODE === "true" ? "live" : env.PAYMENT_EXPECT_LIVEMODE === "false" ? "test" : null;
  if (
    !expectedMode ||
    !new RegExp(`^(?:sk|rk)_${expectedMode}_`).test(env.PAYMENT_PROVIDER_SECRET) ||
    !String(env.PAYMENT_WEBHOOK_SECRET).startsWith("whsec_") ||
    !/^txcd_[A-Za-z0-9]+$/.test(env.STRIPE_DELIVERY_TAX_CODE) ||
    !isHttpsUrl(env.PUBLIC_ORIGIN) ||
    !isHttpsUrl(env.AGE_VERIFICATION_PROVIDER_ENDPOINT) ||
    !isHttpsUrl(env.DELIVERY_VERIFICATION_PROVIDER_ENDPOINT) ||
    !isHttpsUrl(env.EMAIL_PROVIDER_ENDPOINT) ||
    !isEmail(env.OPERATIONS_EMAIL) ||
    String(env.AGE_VERIFICATION_WEBHOOK_SECRET).length < 32 ||
    String(env.MAINTENANCE_TOKEN).length < 32 ||
    String(env.OPS_API_TOKEN).length < 32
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

  const settings = await env.DB.prepare(`
    SELECT privacy_policy_version, terms_version, subscription_terms_version
    FROM site_settings WHERE id = 1
  `).first();
  if (!isFinalPolicyVersion(settings?.privacy_policy_version) || !isFinalPolicyVersion(settings?.terms_version)) {
    return { available: false, reason: "policy_versions" };
  }

  const placeholders = REQUIRED_COMMERCE_CONTROLS.map(() => "?").join(",");
  const controls = await env.DB.prepare(`
    SELECT control FROM compliance_controls
    WHERE control IN (${placeholders})
      AND approved = 1
      AND approved_at <= ?
      AND (expires_at IS NULL OR expires_at > ?)
  `).bind(...REQUIRED_COMMERCE_CONTROLS, now, operationalThrough).all();
  const approved = new Set((controls.results || []).map((row) => row.control));
  if (!REQUIRED_COMMERCE_CONTROLS.every((control) => approved.has(control))) return { available: false, reason: "controls" };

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
    JOIN inventory_lots lot ON lot.sku = sku.sku AND lot.quantity_available > 0
      AND (lot.expires_at IS NULL OR lot.expires_at > ?)
    WHERE sku.active = 1 AND sku.authority_review_expires_at > ?
      AND length(trim(sku.marketing_authority_ref)) > 0
      AND length(trim(sku.distributor_sku)) > 0
      AND length(trim(lot.supplier_invoice_ref)) > 0
      AND length(trim(lot.lot_code)) > 0
    LIMIT 1
  `).bind(env.PAYMENT_PROVIDER, operationalThrough, operationalThrough).first();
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

export async function getSubscriptionState(env, commerce, now = Date.now(), validThrough = now) {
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
    JOIN inventory_lots lot ON lot.sku = sku.sku AND lot.quantity_available > 0
      AND (lot.expires_at IS NULL OR lot.expires_at > ?)
    WHERE sku.active = 1 AND sku.authority_review_expires_at > ?
      AND length(trim(sku.marketing_authority_ref)) > 0
      AND length(trim(sku.distributor_sku)) > 0
    LIMIT 1
  `).bind(env.PAYMENT_PROVIDER, validThrough, validThrough).first();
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
  await requireCommerce(env, now, now + SESSION_TTL_MS);
  const flow = await requireFlow(request, env, now);
  const stateToken = randomToken();
  const stateHash = await sha256(stateToken);
  const publicOrigin = new URL(env.PUBLIC_ORIGIN).origin;
  const response = await fetch(env.AGE_VERIFICATION_PROVIDER_ENDPOINT, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.AGE_VERIFICATION_PROVIDER_SECRET}`, "Content-Type": "application/json" },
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
  const providerUrl = safeHttpsUrl(payload.url);
  const providerRef = boundedProviderRef(payload.reference);
  const grantId = crypto.randomUUID();
  const expiresAt = Math.min(numberOr(payload.expiresAt, now + FLOW_TTL_MS), flow.expires_at);
  await env.DB.batch([
    env.DB.prepare("UPDATE verification_grants SET status = 'expired' WHERE flow_id = ? AND kind = 'age' AND status IN ('pending', 'verified')")
      .bind(flow.id),
    env.DB.prepare(`
      INSERT INTO verification_grants (
        id, flow_id, kind, provider, provider_ref, callback_state_hash, status, expires_at
      ) VALUES (?, ?, 'age', ?, ?, ?, 'pending', ?)
    `).bind(grantId, flow.id, env.AGE_VERIFICATION_PROVIDER, providerRef, stateHash, expiresAt)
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
    SELECT grant.kind, grant.status, grant.expires_at,
      zone.locality, zone.delivery_day, zone.order_cutoff, zone.delivery_fee_amount
    FROM verification_grants grant
    LEFT JOIN delivery_zones zone ON zone.id = grant.zone_id
    WHERE grant.flow_id = ? AND grant.status IN ('pending', 'verified', 'failed', 'expired')
    ORDER BY grant.expires_at DESC
  `).bind(flow.id).all();
  const latest = {};
  for (const grant of grants.results || []) if (!latest[grant.kind]) latest[grant.kind] = grant;
  return jsonResponse({
    flowStatus: flow.status,
    delivery: publicGrantStatus(latest.delivery, now),
    age: publicGrantStatus(latest.age, now)
  });
}

export async function createPaymentSession(request, env) {
  const now = Date.now();
  const sessionExpiresAt = now + SESSION_TTL_MS;
  const commerce = await requireCommerce(env, now, sessionExpiresAt);
  const flow = await requireFlow(request, env, now);
  const idempotencyKey = request.headers.get("Idempotency-Key") || "";
  if (!/^[A-Za-z0-9._:-]{16,200}$/.test(idempotencyKey)) throw httpError(400, "idempotency_key_required", "Refresh your cart and try again.");
  const cart = validateCart(await readJson(request));
  const subscriptionState = cart.mode === "subscription"
    ? await getSubscriptionState(env, commerce, now, sessionExpiresAt)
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
  const idempotencyHash = await hmac(`${flow.id}:${idempotencyKey}`, env.CHECKOUT_HMAC_KEY);
  let attempt = await env.DB.prepare("SELECT * FROM checkout_attempts WHERE idempotency_hash = ?").bind(idempotencyHash).first();
  if (attempt && attempt.mode !== cart.mode) throw httpError(409, "idempotency_conflict", "Your checkout option changed. Refresh it and try again.");
  const catalog = attempt
    ? await loadPersistedCart(attempt.id, cart.items, env)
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
  if (attempt?.status === "created" && attempt.provider_session_url && attempt.expires_at > now) {
    return jsonResponse({ url: attempt.provider_session_url, expiresAt: attempt.expires_at }, 200);
  }
  if (attempt && !["creating"].includes(attempt.status)) throw httpError(409, "checkout_attempt_closed", "Start a new checkout attempt.");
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
      if (/inventory_unavailable|constraint/i.test(String(error?.message || error))) {
        throw httpError(409, "inventory_changed", "An item just sold out. Refresh your cart.");
      }
      throw error;
    }
  }

  const adapter = paymentAdapter(env);
  let session;
  try {
    session = await adapter.createSession({
      checkoutId: attempt.id,
      flowId: flow.id,
      providerIdempotencyKey: idempotencyHash,
      publicOrigin: new URL(env.PUBLIC_ORIGIN).origin,
      expiresAt: sessionExpiresAt,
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
    // A timeout can occur after the provider accepted the idempotent request. Keep
    // the attempt and reservation intact so the same key safely reconciles it.
    if (!error?.retryable) {
      await env.DB.batch([
        env.DB.prepare("UPDATE checkout_attempts SET status = 'failed', updated_at = ? WHERE id = ? AND status = 'creating'").bind(Date.now(), attempt.id),
        env.DB.prepare("UPDATE inventory_reservations SET status = 'released', released_at = ? WHERE checkout_id = ? AND status = 'reserved'").bind(Date.now(), attempt.id),
        env.DB.prepare("UPDATE checkout_flows SET status = 'cancelled', last_seen_at = ? WHERE id = ? AND status = 'active'").bind(Date.now(), flow.id)
      ]);
    }
    throw httpError(error?.retryable ? 503 : 502, error?.code || "payment_session_failed", "The payment session could not be created. No payment was made.");
  }
  try {
    await env.DB.batch([
      env.DB.prepare(`
        UPDATE checkout_attempts
        SET provider_session_id = ?, provider_session_url = ?, provider_customer_ref = ?, provider_payment_ref = ?,
          status = 'created', updated_at = ?, expires_at = ?
        WHERE id = ? AND status = 'creating'
      `).bind(session.sessionId, session.url, session.customerRef, session.paymentRef, Date.now(), session.expiresAt, attempt.id),
      env.DB.prepare("UPDATE checkout_flows SET status = 'checkout_created', last_seen_at = ? WHERE id = ?")
        .bind(Date.now(), flow.id)
    ]);
  } catch {
    // The hosted session may already exist. Preserve the reservation and retry the
    // same provider idempotency key until local persistence catches up.
    throw httpError(503, "checkout_reconciliation_pending", "The payment session is still being prepared. Try again; no second session will be created.");
  }
  return jsonResponse({ url: session.url, expiresAt: session.expiresAt }, 201);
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
  if (Number(row?.attempts || 0) < 24) {
    throw httpError(503, "webhook_processing_pending", "Webhook processing is still in progress.");
  }

  const code = "webhook_attempts_exhausted";
  const escalated = await env.DB.prepare(`
    UPDATE payment_events SET status = 'failed', error_code = ?
    WHERE provider = 'stripe' AND event_id = ? AND attempts >= 24
      AND COALESCE(error_code, '') != ?
  `).bind(code, event.id, code).run();
  if (Number(escalated.meta?.changes || 0) === 1) {
    await env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      VALUES (?, 'payment:webhook', 'payment.webhook_attempts_exhausted', 'payment_event', ?, ?, ?)
    `).bind(
      crypto.randomUUID(),
      event.id,
      JSON.stringify({
        eventType: row?.event_type || event.type,
        objectRef: row?.object_ref || event.data?.object?.id || null,
        attempts: Number(row?.attempts || 24)
      }),
      Date.now()
    ).run();
    const outboxId = await createWebhookExhaustionAlert(event, row, env);
    if (outboxId) ctx?.waitUntil(processCommerceOutbox(env, outboxId));
  }
  throw httpError(503, code, "Webhook processing requires operator review.");
}

async function createWebhookExhaustionAlert(event, row, env) {
  if (!env.PII_ENCRYPTION_KEY || !env.OPERATIONS_EMAIL || !isHttpsUrl(env.PUBLIC_ORIGIN)) return null;
  const outboxId = crypto.randomUUID();
  const subjectRef = `payment-event:${event.id}`;
  const payload = await encryptText(JSON.stringify({
    template: "snooze-operator-webhook-exhausted",
    email: env.OPERATIONS_EMAIL,
    eventId: event.id,
    eventType: row?.event_type || event.type,
    objectRef: row?.object_ref || event.data?.object?.id || null,
    attempts: Number(row?.attempts || 24),
    operationsUrl: `${new URL(env.PUBLIC_ORIGIN).origin}/ops.html`
  }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${outboxId}`);
  await env.DB.prepare(`
    INSERT INTO commerce_outbox (
      id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version,
      status, attempts, next_attempt_at, created_at
    ) VALUES (?, ?, 'operator_paid_exception', ?, ?, ?, 'pending', 0, ?, ?)
    ON CONFLICT(subject_ref, kind) DO NOTHING
  `).bind(
    outboxId, subjectRef, payload.cipher, payload.iv, Number(env.PII_KEY_VERSION || 1), Date.now(), Date.now()
  ).run();
  const stored = await env.DB.prepare("SELECT id FROM commerce_outbox WHERE subject_ref = ? AND kind = 'operator_paid_exception'")
    .bind(subjectRef).first();
  return stored?.id || null;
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
      WHERE checkout.payment_provider = 'stripe' AND checkout.id = ? AND checkout.status IN ('creating', 'created')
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
      const recovered = await env.DB.prepare(`
        UPDATE checkout_attempts
        SET provider_session_id = ?, provider_customer_ref = ?, provider_payment_ref = COALESCE(?, provider_payment_ref),
          provider_session_url = COALESCE(?, provider_session_url), status = 'created', updated_at = ?
        WHERE id = ? AND status IN ('creating', 'created')
          AND (provider_session_id IS NULL OR provider_session_id = ?)
          AND (provider_customer_ref IS NULL OR provider_customer_ref = ?)
      `).bind(
        session.id, sessionCustomer, paymentRef,
        /^https:\/\/checkout\.stripe\.com\//.test(String(session.url || "")) ? session.url : null,
        now, candidate.id, session.id, sessionCustomer
      ).run();
      if (Number(recovered.meta?.changes || 0) === 1) {
        await env.DB.prepare("UPDATE checkout_flows SET status = 'checkout_created', last_seen_at = ? WHERE id = ? AND status = 'active'")
          .bind(now, candidate.flow_id).run();
        attempt = {
          ...candidate,
          provider_session_id: session.id,
          provider_customer_ref: sessionCustomer,
          provider_payment_ref: paymentRef,
          status: "created",
          updated_at: now
        };
      }
    }
  }
  if (!attempt) throw codedError("checkout_not_found");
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
      env.DB.prepare("INSERT INTO fulfillment_claims (checkout_id, event_id, provider_payment_ref, claimed_at) VALUES (?, ?, ?, ?)")
        .bind(attempt.id, event.id, paymentRef, now),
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

  const existingOrder = await env.DB.prepare("SELECT id FROM orders WHERE checkout_id = ?").bind(checkoutId).first();
  if (existingOrder) {
    await env.DB.batch([
      env.DB.prepare("UPDATE checkout_attempts SET status = 'paid_exception', updated_at = ? WHERE id = ? AND status IN ('creating', 'created', 'expired', 'failed')")
        .bind(now, checkoutId),
      env.DB.prepare("UPDATE inventory_reservations SET status = 'consumed', consumed_at = ? WHERE checkout_id = ? AND status = 'reserved'")
        .bind(now, checkoutId),
      env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ?, error_code = ? WHERE provider = 'stripe' AND event_id = ?")
        .bind(checkoutId, now, normalizedCode, eventId)
    ]);
    const existingOutbox = await env.DB.prepare("SELECT id FROM commerce_outbox WHERE subject_ref = ? AND kind = 'operator_paid_exception'")
      .bind(checkoutId).first();
    return existingOutbox ? [existingOutbox.id] : [];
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

  const providerPaymentRef = providerString(session?.payment_intent)
    || providerString(session?.invoice)
    || providerString(session?.id)
    || providerString(attempt.provider_payment_ref)
    || providerString(attempt.provider_session_id);
  if (!providerPaymentRef) throw codedError("paid_exception_provider_reference_missing");
  const providerInvoiceRef = providerString(session?.invoice);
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
      console.error("checkout_expiry_reconciliation_failed", attempt.id, boundedCode(error?.code || error?.message || "unknown"));
    }
  }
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
          UPDATE checkout_attempts SET provider_session_id = ?, updated_at = ?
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
  const charge = event.data.object;
  const paymentRef = providerString(charge.payment_intent);
  if (!paymentRef || !/^pi_[A-Za-z0-9]+$/.test(paymentRef)) {
    throw codedError("stripe_charge_payment_reference_invalid");
  }
  const order = await env.DB.prepare(`
    SELECT id, checkout_id, subscription_id, status, total_amount, refunded_amount
    FROM orders WHERE payment_provider = 'stripe' AND provider_payment_ref = ?
  `)
    .bind(paymentRef).first();
  if (!order) {
    throw httpError(503, "payment_order_not_materialized", "The order is not ready for this payment event yet.");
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
        env.DB.prepare("UPDATE orders SET status = CASE WHEN ? = 1 THEN 'refunded' ELSE status END, refunded_amount = ?, updated_at = ? WHERE id = ?")
          .bind(isFullRefund ? 1 : 0, amountRefunded, now, order.id)
      );
      if (isFullRefund) {
        if (order.checkout_id) {
          statements.push(env.DB.prepare("UPDATE checkout_attempts SET status = 'refunded', updated_at = ? WHERE id = ?")
            .bind(now, order.checkout_id));
        }
        statements.push(env.DB.prepare("UPDATE deliveries SET status = 'cancelled', updated_at = ? WHERE order_id = ? AND status IN ('pending', 'scheduled')")
          .bind(now, order.id));
      }
    }
    await env.DB.batch(statements);
    return;
  }

  const statements = [
    env.DB.prepare("UPDATE orders SET status = 'disputed', updated_at = ? WHERE id = ?").bind(now, order.id),
    env.DB.prepare("UPDATE deliveries SET status = 'cancelled', updated_at = ? WHERE order_id = ? AND status IN ('pending', 'scheduled')")
      .bind(now, order.id),
    env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind(order.checkout_id || null, now, event.id),
    env.DB.prepare("INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at) VALUES (?, 'payment:webhook', ?, 'order', ?, ?, ?)")
      .bind(crypto.randomUUID(), "order.disputed", order.id, JSON.stringify({ checkoutId: order.checkout_id || null, subscriptionId: order.subscription_id || null, eventId: event.id, paymentRef }), now)
  ];
  if (order.checkout_id) {
    statements.push(env.DB.prepare("UPDATE checkout_attempts SET status = 'disputed', updated_at = ? WHERE id = ?").bind(now, order.checkout_id));
  }
  await env.DB.batch(statements);
}

async function requireVerifiedGrants(flowId, env, grantValidThrough, operationalThrough) {
  const grants = await env.DB.prepare(`
    SELECT grant.*, zone.delivery_fee_amount, zone.subscription_delivery_price_ref, zone.retail_location_id
    FROM verification_grants grant
    LEFT JOIN delivery_zones zone ON zone.id = grant.zone_id
    WHERE grant.flow_id = ? AND grant.status = 'verified' AND grant.expires_at > ?
    ORDER BY grant.verified_at DESC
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

async function loadServerCart(items, mode, env, validThrough) {
  const placeholders = items.map(() => "?").join(",");
  const rows = await env.DB.prepare(`
    SELECT sku.sku, sku.display_name, sku.max_quantity, sku.authority_review_expires_at,
      price.unit_amount, price.currency, price.price_ref
    FROM catalog_skus sku
    JOIN catalog_prices price ON price.sku = sku.sku
    WHERE sku.sku IN (${placeholders}) AND sku.active = 1 AND sku.authority_review_expires_at > ?
      AND length(trim(sku.marketing_authority_ref)) > 0 AND length(trim(sku.distributor_sku)) > 0
      AND price.provider = ? AND price.mode = ? AND price.active = 1 AND price.currency = 'usd'
  `).bind(...items.map((item) => item.sku), validThrough, env.PAYMENT_PROVIDER, mode).all();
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

async function callDeliveryAdapter(details, flow, env) {
  const response = await fetch(env.DELIVERY_VERIFICATION_PROVIDER_ENDPOINT, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.DELIVERY_VERIFICATION_PROVIDER_SECRET}`, "Content-Type": "application/json" },
    body: JSON.stringify({ flowReference: flow.id, recipientName: details.recipientName, address: details.address })
  });
  let payload;
  try { payload = await response.json(); } catch { payload = {}; }
  if (!response.ok) throw httpError(response.status >= 500 ? 503 : 422, "address_provider_unavailable", "Address verification is temporarily unavailable.");
  return payload;
}

async function requireCommerce(env, now, requiredThrough) {
  const state = await getCommerceState(env, now, requiredThrough);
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

function safeHttpsUrl(value) {
  try {
    const url = new URL(value);
    if (url.protocol !== "https:") throw new Error("not https");
    return url.toString();
  } catch {
    throw httpError(502, "provider_url_invalid", "A verification provider returned an invalid URL.");
  }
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
