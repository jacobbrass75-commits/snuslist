import {
  API_PREFIX,
  REQUIRED_COMMERCE_CONTROLS,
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

const FLOW_COOKIE = "__Host-snooze_flow";
const FLOW_TTL_MS = 90 * 60 * 1000;
const SESSION_TTL_MS = 30 * 60 * 1000;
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
    SELECT privacy_policy_version, terms_version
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

  return {
    available: true,
    reason: "ready",
    location,
    operationalThrough,
    privacyPolicyVersion: settings.privacy_policy_version,
    termsVersion: settings.terms_version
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
  if (!adapterResult.verified) throw httpError(422, "address_unverified", "We could not verify that delivery address.");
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
  const grants = await requireVerifiedGrants(flow.id, env, sessionExpiresAt, commerce.operationalThrough);
  const delivery = JSON.parse(await decryptText(
    grants.delivery.payload_cipher,
    grants.delivery.payload_iv,
    piiKeyForVersion(env, grants.delivery.payload_key_version),
    grantAad(flow.id, grants.delivery.id, "delivery")
  ));
  const deliveryAmount = Number(grants.delivery.delivery_fee_amount || 0);
  const fingerprint = await sha256(JSON.stringify({
    items: cart.items,
    ageGrantId: grants.age.id,
    deliveryGrantId: grants.delivery.id,
    deliveryZoneId: grants.delivery.zone_id,
    privacyPolicyVersion: commerce.privacyPolicyVersion,
    termsVersion: commerce.termsVersion
  }));
  const idempotencyHash = await hmac(`${flow.id}:${idempotencyKey}`, env.CHECKOUT_HMAC_KEY);
  let attempt = await env.DB.prepare("SELECT * FROM checkout_attempts WHERE idempotency_hash = ?").bind(idempotencyHash).first();
  if (attempt && attempt.request_fingerprint !== fingerprint) throw httpError(409, "idempotency_conflict", "Your cart changed. Refresh it and try again.");
  if (attempt?.status === "created" && attempt.provider_session_url && attempt.expires_at > now) {
    return jsonResponse({ url: attempt.provider_session_url, expiresAt: attempt.expires_at }, 200);
  }
  if (attempt && !["creating"].includes(attempt.status)) throw httpError(409, "checkout_attempt_closed", "Start a new checkout attempt.");

  const catalog = attempt
    ? await loadPersistedCart(attempt.id, cart.items, env)
    : await loadServerCart(cart.items, env, commerce.operationalThrough);
  const subtotalAmount = catalog.reduce((sum, line) => sum + line.unitAmount * line.quantity, 0);
  const totalAmount = subtotalAmount + deliveryAmount;
  if (attempt && (
    attempt.subtotal_amount !== subtotalAmount ||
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
        idempotency_hash, request_fingerprint, payment_provider, status, mode,
        subtotal_amount, discount_amount, delivery_amount, tax_amount, total_amount, currency,
        privacy_policy_version, terms_version, created_at, updated_at, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'creating', 'one_time', ?, 0, ?, 0, ?, 'usd', ?, ?, ?, ?, ?)
    `).bind(
      attempt.id, flow.id, grants.age.id, grants.delivery.id, grants.delivery.zone_id, grants.delivery.retail_location_id,
      idempotencyHash, fingerprint, env.PAYMENT_PROVIDER, subtotalAmount, deliveryAmount, totalAmount,
      commerce.privacyPolicyVersion, commerce.termsVersion, now, now, sessionExpiresAt
    )];
    for (const line of catalog) {
      statements.push(env.DB.prepare(`
        INSERT INTO checkout_lines (checkout_id, sku, quantity, unit_amount, price_ref) VALUES (?, ?, ?, ?, ?)
      `).bind(attempt.id, line.sku, line.quantity, line.unitAmount, line.priceRef));
      statements.push(env.DB.prepare(`
        INSERT INTO inventory_reservations (id, checkout_id, lot_id, quantity, status, created_at, expires_at)
        VALUES (?, ?, ?, ?, 'reserved', ?, ?)
      `).bind(crypto.randomUUID(), attempt.id, line.lotId, line.quantity, now, sessionExpiresAt + RESERVATION_GRACE_MS));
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
  if (!claim) return jsonResponse({ received: true });

  try {
    let outboxIds = [];
    if (["checkout.session.completed", "checkout.session.async_payment_succeeded"].includes(event.type)) {
      outboxIds = await fulfillStripeCheckout(event, env);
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

export async function orderStatus(request, env, url) {
  const flow = await requireFlow(request, env, Date.now(), ["active", "checkout_created", "closed"]);
  const sessionId = url.searchParams.get("session_id") || "";
  if (!/^cs_(?:test_|live_)?[A-Za-z0-9]+$/.test(sessionId)) throw httpError(400, "invalid_session", "Invalid order reference.");
  const order = await env.DB.prepare(`
    SELECT
      checkout.id AS checkout_id, checkout.status AS checkout_status, checkout.subtotal_amount, checkout.discount_amount,
      checkout.delivery_amount, checkout.tax_amount, checkout.total_amount, checkout.currency, checkout.created_at,
      orders.id AS order_id, orders.status AS order_status,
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
      currency: order.currency
    },
    items: lines.results || []
  });
}

async function fulfillStripeCheckout(event, env) {
  const webhookSession = event.data.object;
  const session = await paymentAdapter(env).retrieveSession(webhookSession.id);
  const checkoutId = session.metadata?.checkout_id || session.client_reference_id;
  if (!checkoutId || checkoutId !== session.client_reference_id || session.payment_status !== "paid") {
    throw codedError("payment_not_fulfillable");
  }
  const attempt = await env.DB.prepare(`
    SELECT checkout.*, age.provider_ref AS age_provider_ref,
      delivery.payload_cipher AS delivery_payload_cipher, delivery.payload_iv AS delivery_payload_iv,
      delivery.payload_key_version AS delivery_payload_key_version,
      delivery.zone_id AS grant_zone_id
    FROM checkout_attempts checkout
    JOIN verification_grants age ON age.id = checkout.age_grant_id
    JOIN verification_grants delivery ON delivery.id = checkout.delivery_grant_id
    WHERE checkout.id = ? AND checkout.payment_provider = 'stripe' AND checkout.provider_session_id = ?
  `).bind(checkoutId, session.id).first();
  if (!attempt) throw codedError("checkout_not_found");
  const paymentRef = typeof session.payment_intent === "string" ? session.payment_intent : "";
  if (
    session.metadata?.flow_id !== attempt.flow_id ||
    session.customer !== attempt.provider_customer_ref ||
    session.mode !== "payment" ||
    session.status !== "complete" ||
    session.automatic_tax?.enabled !== true ||
    session.automatic_tax?.status !== "complete" ||
    Boolean(session.livemode) !== (env.PAYMENT_EXPECT_LIVEMODE === "true") ||
    !/^pi_[A-Za-z0-9]+$/.test(paymentRef)
  ) {
    return markPaidException(attempt.id, event.id, "payment_identity_mismatch", env);
  }
  const sessionSubtotal = Number(session.amount_subtotal || 0);
  const discountAmount = Number(session.total_details?.amount_discount || 0);
  const taxAmount = Number(session.total_details?.amount_tax || 0);
  const totalAmount = Number(session.amount_total || 0);
  if (
    session.currency !== "usd" ||
    sessionSubtotal !== attempt.subtotal_amount + attempt.delivery_amount ||
    discountAmount > attempt.subtotal_amount ||
    totalAmount !== attempt.subtotal_amount - discountAmount + attempt.delivery_amount + taxAmount
  ) {
    return markPaidException(attempt.id, event.id, "payment_amount_mismatch", env);
  }

  const delivery = JSON.parse(await decryptText(
    attempt.delivery_payload_cipher,
    attempt.delivery_payload_iv,
    piiKeyForVersion(env, attempt.delivery_payload_key_version),
    grantAad(attempt.flow_id, attempt.delivery_grant_id, "delivery")
  ));
  const orderId = crypto.randomUUID();
  const now = Date.now();
  const customerEmail = session.customer_details?.email || delivery.email;
  const manifest = await env.DB.prepare(`
    SELECT line.sku, sku.display_name, line.quantity, line.unit_amount
    FROM checkout_lines line JOIN catalog_skus sku ON sku.sku = line.sku
    WHERE line.checkout_id = ? ORDER BY sku.display_name
  `).bind(attempt.id).all();
  const orderReference = publicOrderReference(orderId);
  const operationsUrl = `${new URL(env.PUBLIC_ORIGIN).origin}/ops.html`;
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
  const invoiceNumber = `SS-${orderId.replace(/-/g, "").slice(0, 12).toUpperCase()}`;
  try {
    await env.DB.batch([
      env.DB.prepare("UPDATE checkout_attempts SET provider_payment_ref = ?, discount_amount = ?, tax_amount = ?, total_amount = ?, updated_at = ? WHERE id = ? AND status = 'created'")
        .bind(paymentRef, discountAmount, taxAmount, totalAmount, now, attempt.id),
      env.DB.prepare("INSERT INTO fulfillment_claims (checkout_id, event_id, provider_payment_ref, claimed_at) VALUES (?, ?, ?, ?)")
        .bind(attempt.id, event.id, paymentRef, now),
      env.DB.prepare(`
        INSERT INTO orders (
          id, checkout_id, payment_provider, provider_payment_ref, customer_email_cipher, customer_email_iv,
          recipient_name_cipher, recipient_name_iv, customer_phone_cipher, customer_phone_iv,
          delivery_address_cipher, delivery_address_iv, pii_key_version,
          service_zip, age_verification_ref, source_retail_location_id, status,
          subtotal_amount, discount_amount, delivery_amount, tax_amount, total_amount, currency,
          privacy_policy_version, terms_version, created_at, updated_at, retention_delete_at
        ) VALUES (?, ?, 'stripe', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'paid_pending_review', ?, ?, ?, ?, ?, 'usd', ?, ?, ?, ?, ?)
      `).bind(
        orderId, attempt.id, paymentRef, emailEncrypted.cipher, emailEncrypted.iv,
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
    ]);
    return [confirmationOutboxId, operatorOutboxId];
  } catch (error) {
    const existing = await env.DB.prepare("SELECT id FROM orders WHERE checkout_id = ?").bind(attempt.id).first();
    if (existing) {
      await env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ? WHERE provider = 'stripe' AND event_id = ?")
        .bind(attempt.id, Date.now(), event.id).run();
      return [];
    }
    return markPaidException(attempt.id, event.id, boundedCode(error?.message || "fulfillment_failed"), env);
  }
}

async function markPaidException(checkoutId, eventId, code, env) {
  const now = Date.now();
  const outboxId = crypto.randomUUID();
  const payload = await encryptText(JSON.stringify({
    template: "snooze-operator-paid-exception",
    email: env.OPERATIONS_EMAIL,
    checkoutReference: publicOrderReference(checkoutId),
    eventId,
    code: boundedCode(code),
    operationsUrl: `${new URL(env.PUBLIC_ORIGIN).origin}/ops.html`
  }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${outboxId}`);
  await env.DB.batch([
    env.DB.prepare("UPDATE checkout_attempts SET status = 'paid_exception', updated_at = ? WHERE id = ? AND status IN ('creating', 'created')")
      .bind(now, checkoutId),
    env.DB.prepare("UPDATE inventory_reservations SET status = 'consumed', consumed_at = ? WHERE checkout_id = ? AND status = 'reserved'")
      .bind(now, checkoutId),
    env.DB.prepare(`
      UPDATE verification_grants SET status = 'consumed', consumed_at = ?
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
      .bind(checkoutId, now, boundedCode(code), eventId),
    env.DB.prepare("INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at) VALUES (?, 'payment:webhook', 'checkout.paid_exception', 'checkout', ?, ?, ?)")
      .bind(crypto.randomUUID(), checkoutId, JSON.stringify({ eventId, code: boundedCode(code) }), now),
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

async function closeFailedCheckout(event, env) {
  const session = event.data.object;
  const attempt = await env.DB.prepare("SELECT id, flow_id FROM checkout_attempts WHERE payment_provider = 'stripe' AND provider_session_id = ?")
    .bind(session.id).first();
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
    env.DB.prepare("UPDATE checkout_flows SET status = ?, last_seen_at = ? WHERE id = ? AND status = 'checkout_created'")
      .bind(event.type === "checkout.session.expired" ? "expired" : "cancelled", now, attempt.flow_id),
    env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind(attempt.id, now, event.id)
  ]);
}

async function updateOrderFromCharge(event, env, status) {
  const paymentRef = event.data.object.payment_intent;
  const order = await env.DB.prepare("SELECT id, checkout_id FROM orders WHERE payment_provider = 'stripe' AND provider_payment_ref = ?")
    .bind(paymentRef).first();
  if (!order) {
    await env.DB.prepare("UPDATE payment_events SET status = 'ignored', processed_at = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind(Date.now(), event.id).run();
    return;
  }
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare("UPDATE orders SET status = ?, updated_at = ? WHERE id = ?").bind(status, now, order.id),
    env.DB.prepare("UPDATE checkout_attempts SET status = ?, updated_at = ? WHERE id = ?").bind(status, now, order.checkout_id),
    env.DB.prepare("UPDATE deliveries SET status = 'cancelled', updated_at = ? WHERE order_id = ? AND status IN ('pending', 'scheduled')")
      .bind(now, order.id),
    env.DB.prepare("UPDATE payment_events SET checkout_id = ?, status = 'processed', processed_at = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind(order.checkout_id, now, event.id),
    env.DB.prepare("INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at) VALUES (?, 'payment:webhook', ?, 'order', ?, ?, ?)")
      .bind(crypto.randomUUID(), `order.${status}`, order.id, JSON.stringify({ checkoutId: order.checkout_id, eventId: event.id }), now)
  ]);
}

async function requireVerifiedGrants(flowId, env, grantValidThrough, operationalThrough) {
  const grants = await env.DB.prepare(`
    SELECT grant.*, zone.delivery_fee_amount, zone.retail_location_id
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

async function loadServerCart(items, env, validThrough) {
  const placeholders = items.map(() => "?").join(",");
  const rows = await env.DB.prepare(`
    SELECT sku.sku, sku.display_name, sku.max_quantity, sku.authority_review_expires_at,
      price.unit_amount, price.currency, price.price_ref
    FROM catalog_skus sku
    JOIN catalog_prices price ON price.sku = sku.sku
    WHERE sku.sku IN (${placeholders}) AND sku.active = 1 AND sku.authority_review_expires_at > ?
      AND price.provider = ? AND price.mode = 'one_time' AND price.active = 1 AND price.currency = 'usd'
  `).bind(...items.map((item) => item.sku), validThrough, env.PAYMENT_PROVIDER).all();
  if ((rows.results || []).length !== items.length) throw httpError(409, "catalog_changed", "An item is no longer available. Refresh your cart.");
  const bySku = new Map(rows.results.map((row) => [row.sku, row]));
  const result = [];
  for (const item of items) {
    const row = bySku.get(item.sku);
    if (!row || item.quantity > row.max_quantity) throw httpError(409, "quantity_limit", `The limit for ${row?.display_name || item.sku} changed.`);
    const lot = await env.DB.prepare(`
      SELECT id FROM inventory_lots
      WHERE sku = ? AND quantity_available >= ? AND (expires_at IS NULL OR expires_at > ?)
      ORDER BY CASE WHEN expires_at IS NULL THEN 1 ELSE 0 END, expires_at ASC, received_at ASC LIMIT 1
    `).bind(item.sku, item.quantity, validThrough + RESERVATION_GRACE_MS).first();
    if (!lot) throw httpError(409, "inventory_changed", `${row.display_name} is not available in that quantity.`);
    result.push({
      sku: item.sku,
      displayName: row.display_name,
      quantity: item.quantity,
      unitAmount: row.unit_amount,
      currency: row.currency,
      priceRef: row.price_ref,
      lotId: lot.id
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
