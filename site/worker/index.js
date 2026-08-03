import {
  API_PREFIX,
  assertSameOrigin,
  decryptText,
  encryptText,
  hmac,
  httpError,
  jsonResponse,
  piiKeyForVersion,
  randomToken,
  readJson,
  securityHeaders,
  sha256,
  validatePostalCode,
  validateWaitlist,
  withSecurityHeaders
} from "./lib.js";
import {
  checkoutFlowStatus,
  createAgeGrant,
  createCheckoutFlow,
  createDeliveryGrant,
  createPaymentSession,
  getCommerceState,
  getSubscriptionState,
  handleAgeWebhook,
  handleStripeWebhook,
  orderStatus,
  reconcileExpiredStripeCheckouts
} from "./commerce.js";
import { getOperationsOrder, getOperationsReadiness, listOperationsOrders, transitionDelivery } from "./operations.js";
import { processDueCommerceOutbox } from "./notifications.js";
import { listPublicOffers } from "./offers.js";
import { createSubscriptionPortal, subscriptionStatus } from "./subscriptions.js";

const GENERIC_WAITLIST_RESPONSE = {
  accepted: true,
  message: "If the address is eligible, a confirmation email will arrive shortly."
};

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    try {
      if (url.pathname.startsWith(API_PREFIX)) return await routeApi(request, env, ctx, url);
      if (!env.ASSETS) return jsonResponse({ error: "assets_unavailable" }, 503);
      return withSecurityHeaders(await env.ASSETS.fetch(request), url);
    } catch (error) {
      const status = Number(error?.status) || 500;
      if (status >= 500) console.error("request_failed", error?.code || error?.message || error);
      return jsonResponse({
        error: error?.code || "internal_error",
        message: status >= 500 ? "The service is temporarily unavailable." : error?.publicMessage || "Request failed."
      }, status);
    }
  },
  async scheduled(_controller, env, ctx) {
    ctx.waitUntil(runMaintenance(env));
  }
};

async function routeApi(request, env, ctx, url) {
  requireDatabase(env);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: securityHeaders() });

  if (request.method === "GET" && url.pathname === `${API_PREFIX}/health`) {
    const row = await env.DB.prepare("SELECT 1 AS ok").first();
    return jsonResponse({ ok: row?.ok === 1 });
  }
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/storefront`) return storefront(env);
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/waitlist/status`) return waitlistStatus(env);
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/waitlist`) return joinWaitlist(request, env, ctx);
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/waitlist/confirm`) return confirmWaitlist(url, env);
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/waitlist/unsubscribe`) return unsubscribeWaitlist(url, env);
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/delivery/eligibility`) return deliveryEligibility(request, env);
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/webhooks/age-verification`) return handleAgeWebhook(request, env);
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/webhooks/stripe`) return handleStripeWebhook(request, env, ctx);
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/internal/maintenance`) {
    if (!env.MAINTENANCE_TOKEN) throw httpError(503, "maintenance_unconfigured", "Maintenance unavailable.");
    const supplied = String(request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
    const [suppliedHash, expectedHash] = await Promise.all([sha256(supplied), sha256(env.MAINTENANCE_TOKEN)]);
    if (!supplied || suppliedHash !== expectedHash) throw httpError(401, "maintenance_unauthorized", "Unauthorized.");
    await runMaintenance(env);
    return jsonResponse({ ok: true });
  }
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/internal/readiness`) {
    await enforceRateLimit(request, env, "operations", 120, 15 * 60 * 1000);
    return getOperationsReadiness(request, env);
  }
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/internal/orders`) {
    await enforceRateLimit(request, env, "operations", 120, 15 * 60 * 1000);
    return listOperationsOrders(request, env, url);
  }
  const operationsOrderMatch = url.pathname.match(new RegExp(`^${API_PREFIX}/internal/orders/([0-9a-f-]{36})$`, "i"));
  if (request.method === "GET" && operationsOrderMatch) {
    await enforceRateLimit(request, env, "operations", 120, 15 * 60 * 1000);
    return getOperationsOrder(request, env, operationsOrderMatch[1]);
  }
  const deliveryTransitionMatch = url.pathname.match(new RegExp(`^${API_PREFIX}/internal/deliveries/([0-9a-f-]{36})/transitions$`, "i"));
  if (request.method === "POST" && deliveryTransitionMatch) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 120, 15 * 60 * 1000);
    return transitionDelivery(request, env, deliveryTransitionMatch[1]);
  }

  if (request.method === "POST" && url.pathname === `${API_PREFIX}/checkout/flows`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "checkout-flow", 20, 15 * 60 * 1000);
    return createCheckoutFlow(request, env);
  }
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/checkout/delivery-grants`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "checkout-delivery", 20, 15 * 60 * 1000);
    return createDeliveryGrant(request, env);
  }
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/checkout/age-grants`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "checkout-age", 10, 15 * 60 * 1000);
    return createAgeGrant(request, env);
  }
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/checkout/status`) {
    assertSameOrigin(request);
    return checkoutFlowStatus(request, env);
  }
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/checkout/sessions`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "checkout-session", 10, 15 * 60 * 1000);
    return createPaymentSession(request, env);
  }
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/orders/status`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "order-status", 60, 15 * 60 * 1000);
    return orderStatus(request, env, url);
  }
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/subscriptions/status`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "subscription-status", 30, 15 * 60 * 1000);
    return subscriptionStatus(request, env);
  }
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/subscriptions/portal`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "subscription-portal", 10, 15 * 60 * 1000);
    return createSubscriptionPortal(request, env);
  }
  return jsonResponse({ error: "not_found", message: "Endpoint not found." }, 404);
}

async function storefront(env) {
  const now = Date.now();
  const settings = await getSettings(env);
  const commerce = await getCommerceState(env, now);
  const subscriptions = await getSubscriptionState(env, commerce, now, commerce.available ? commerce.operationalThrough : now);
  const catalogValidThrough = commerce.available ? commerce.operationalThrough : now;
  const products = await env.DB.prepare(`
    SELECT
      s.sku,
      s.display_name,
      s.brand,
      s.country_of_manufacture,
      s.flavor,
      s.format,
      s.strength_mg,
      s.pouches_per_can,
      s.max_quantity,
      p.unit_amount,
      p.currency,
      recurring.unit_amount AS subscription_unit_amount,
      recurring.currency AS subscription_currency,
      COALESCE(SUM(i.quantity_available), 0) AS available_quantity
    FROM catalog_skus s
    JOIN catalog_prices p ON p.sku = s.sku AND p.provider = ? AND p.mode = 'one_time' AND p.active = 1
    LEFT JOIN catalog_prices recurring ON recurring.sku = s.sku AND recurring.provider = p.provider
      AND recurring.mode = 'subscription' AND recurring.active = 1
    LEFT JOIN inventory_lots i ON i.sku = s.sku AND i.quantity_available > 0
      AND length(trim(i.supplier_invoice_ref)) > 0 AND length(trim(i.lot_code)) > 0
      AND (i.expires_at IS NULL OR i.expires_at > ?)
    WHERE s.active = 1 AND s.authority_review_expires_at > ?
      AND length(trim(s.marketing_authority_ref)) > 0 AND length(trim(s.distributor_sku)) > 0
    GROUP BY s.sku, p.unit_amount, p.currency, recurring.unit_amount, recurring.currency
    HAVING available_quantity > 0
    ORDER BY s.display_name
  `).bind(env.PAYMENT_PROVIDER || "disabled", catalogValidThrough, catalogValidThrough).all();
  const offers = commerce.available ? await listPublicOffers(env, now, commerce.operationalThrough) : [];
  const offersBySku = new Map(offers.map((offer) => [offer.eligibleSku, offer]));

  const waitlistOpen = Boolean(settings?.waitlist_open) && env.WAITLIST_ENABLED === "true" && waitlistConfigured(env);

  return jsonResponse({
    waitlist: {
      open: waitlistOpen,
      consentVersion: settings?.marketing_consent_version || null,
      turnstileSiteKey: env.TURNSTILE_SITE_KEY || null
    },
    commerce: {
      available: commerce.available,
      message: commerce.available ? "Verified inventory is available." : "Checkout remains off until every launch control is active.",
      privacyPolicyVersion: commerce.available ? commerce.privacyPolicyVersion : null,
      termsVersion: commerce.available ? commerce.termsVersion : null
    },
    subscriptions: {
      available: subscriptions.available,
      message: subscriptions.available ? "Monthly renewal is available for eligible products." : "Monthly renewal remains off until its separate launch controls are active.",
      termsVersion: subscriptions.available ? subscriptions.termsVersion : null,
      cadenceDays: subscriptions.available ? subscriptions.cadenceDays : null
    },
    products: (products.results || []).map((row) => ({
      sku: row.sku,
      displayName: row.display_name,
      brand: row.brand,
      countryOfManufacture: row.country_of_manufacture,
      flavor: row.flavor,
      format: row.format,
      strengthLabel: `${row.strength_mg} mg per pouch`,
      pouchCountLabel: `${row.pouches_per_can} pouches`,
      maxQuantity: Math.min(row.max_quantity, row.available_quantity),
      unitAmount: row.unit_amount,
      currency: row.currency,
      subscription: subscriptions.available && Number(row.subscription_unit_amount) > 0 && row.subscription_currency === "usd" ? {
        unitAmount: row.subscription_unit_amount,
        currency: row.subscription_currency,
        cadenceDays: subscriptions.cadenceDays,
        termsVersion: subscriptions.termsVersion
      } : null,
      offer: offersBySku.get(row.sku) || null,
      color: "#c8d58a"
    })),
    offers: offers.filter((offer) => (products.results || []).some((product) => product.sku === offer.eligibleSku))
  });
}

async function waitlistStatus(env) {
  const settings = await getSettings(env);
  return jsonResponse({
    open: Boolean(settings?.waitlist_open) && env.WAITLIST_ENABLED === "true" && waitlistConfigured(env),
    consentVersion: settings?.marketing_consent_version || null
  });
}

async function joinWaitlist(request, env, ctx) {
  assertSameOrigin(request);
  requireWaitlistSecrets(env);
  const settings = await getSettings(env);
  if (!settings?.waitlist_open || env.WAITLIST_ENABLED !== "true") throw httpError(503, "waitlist_closed", "The list is temporarily closed.");
  const input = await readJson(request);
  const data = validateWaitlist(input, settings.marketing_consent_version);
  await enforceRateLimit(request, env, "waitlist", 8, 15 * 60 * 1000);
  await verifyTurnstile(input.turnstileToken, request, env);
  if (data.website) return jsonResponse(GENERIC_WAITLIST_RESPONSE, 202);

  if (!env.EMAIL_PROVIDER_ENDPOINT || !env.EMAIL_PROVIDER_TOKEN || !env.PUBLIC_ORIGIN) {
    throw httpError(503, "email_adapter_unavailable", "Signup is temporarily unavailable.");
  }

  const now = Date.now();
  const memberId = crypto.randomUUID();
  const confirmationToken = randomToken();
  const unsubscribeToken = randomToken();
  const piiKeyVersion = Number(env.PII_KEY_VERSION || 1);
  const piiEncryptionKey = piiKeyForVersion(env, piiKeyVersion);
  const [emailLookupHmac, encryptedEmail, encryptedFirstName, confirmationTokenHash, unsubscribeTokenHash] = await Promise.all([
    hmac(data.email, env.PII_LOOKUP_HMAC_KEY),
    encryptText(data.email, piiEncryptionKey),
    encryptText(data.firstName, piiEncryptionKey),
    sha256(confirmationToken),
    sha256(unsubscribeToken)
  ]);

  const result = await env.DB.prepare(`
    INSERT INTO waitlist_members (
      id, email_lookup_hmac, pii_key_version, email_cipher, email_iv, first_name_cipher, first_name_iv,
      postal_code, lanes_json, cadence, age_attested_at, consent_version, consent_at,
      confirmation_token_hash, confirmation_expires_at, unsubscribe_token_hash, status, created_at, updated_at
    )
    SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?
    FROM site_settings settings
    WHERE settings.id = 1
      AND settings.waitlist_open = 1
      AND (SELECT COUNT(*) FROM waitlist_members WHERE status IN ('pending', 'active')) < settings.waitlist_capacity
    ON CONFLICT(email_lookup_hmac) DO UPDATE SET
      pii_key_version = excluded.pii_key_version,
      email_cipher = excluded.email_cipher,
      email_iv = excluded.email_iv,
      first_name_cipher = excluded.first_name_cipher,
      first_name_iv = excluded.first_name_iv,
      postal_code = excluded.postal_code,
      lanes_json = excluded.lanes_json,
      cadence = excluded.cadence,
      age_attested_at = excluded.age_attested_at,
      consent_version = excluded.consent_version,
      consent_at = excluded.consent_at,
      confirmation_token_hash = CASE WHEN waitlist_members.status = 'active' THEN waitlist_members.confirmation_token_hash ELSE excluded.confirmation_token_hash END,
      confirmation_expires_at = CASE WHEN waitlist_members.status = 'active' THEN waitlist_members.confirmation_expires_at ELSE excluded.confirmation_expires_at END,
      unsubscribe_token_hash = CASE WHEN waitlist_members.status = 'active' THEN waitlist_members.unsubscribe_token_hash ELSE excluded.unsubscribe_token_hash END,
      status = CASE WHEN waitlist_members.status = 'active' THEN 'active' ELSE 'pending' END,
      updated_at = excluded.updated_at,
      unsubscribed_at = NULL,
      retention_delete_at = NULL
    RETURNING id, status, created_at
  `).bind(
    memberId,
    emailLookupHmac,
    piiKeyVersion,
    encryptedEmail.cipher,
    encryptedEmail.iv,
    encryptedFirstName.cipher,
    encryptedFirstName.iv,
    data.postalCode,
    JSON.stringify(data.lanes),
    data.cadence,
    now,
    settings.marketing_consent_version,
    now,
    confirmationTokenHash,
    now + 24 * 60 * 60 * 1000,
    unsubscribeTokenHash,
    now,
    now
  ).first();

  if (!result) return jsonResponse(GENERIC_WAITLIST_RESPONSE, 202);

  const eventKind = result.created_at === now ? "joined" : "reconsented";
  if (result.status !== "active") {
    const publicOrigin = new URL(env.PUBLIC_ORIGIN).origin;
    const confirmationUrl = `${publicOrigin}${API_PREFIX}/waitlist/confirm?token=${encodeURIComponent(confirmationToken)}`;
    const unsubscribeUrl = `${publicOrigin}${API_PREFIX}/waitlist/unsubscribe?token=${encodeURIComponent(unsubscribeToken)}`;
    const outboxId = crypto.randomUUID();
    const encryptedPayload = await encryptText(
      JSON.stringify({ email: data.email, firstName: data.firstName, confirmationUrl, unsubscribeUrl }),
      piiEncryptionKey,
      `waitlist-outbox:${outboxId}`
    );
    await env.DB.batch([
      env.DB.prepare("DELETE FROM waitlist_outbox WHERE member_id = ? AND status IN ('pending', 'failed')").bind(result.id),
      env.DB.prepare("INSERT INTO waitlist_events (id, member_id, kind, consent_version, occurred_at) VALUES (?, ?, ?, ?, ?)")
        .bind(crypto.randomUUID(), result.id, eventKind, settings.marketing_consent_version, now),
      env.DB.prepare(`
        INSERT INTO waitlist_outbox (
          id, member_id, kind, payload_cipher, payload_iv, pii_key_version, status, attempts, next_attempt_at, created_at
        ) VALUES (?, ?, 'confirmation', ?, ?, ?, 'pending', 0, ?, ?)
      `).bind(outboxId, result.id, encryptedPayload.cipher, encryptedPayload.iv, piiKeyVersion, now, now)
    ]);
    ctx.waitUntil(processWaitlistOutbox(env, outboxId));
  } else {
    await env.DB.prepare("INSERT INTO waitlist_events (id, member_id, kind, consent_version, occurred_at) VALUES (?, ?, ?, ?, ?)")
      .bind(crypto.randomUUID(), result.id, eventKind, settings.marketing_consent_version, now).run();
  }

  return jsonResponse(GENERIC_WAITLIST_RESPONSE, 202);
}

async function confirmWaitlist(url, env) {
  const token = url.searchParams.get("token") || "";
  if (token.length < 32 || token.length > 100) return redirectWithWaitlistStatus(env, "invalid");
  const now = Date.now();
  const tokenHash = await sha256(token);
  const member = await env.DB.prepare(`
    UPDATE waitlist_members
    SET status = 'active', confirmed_at = ?, confirmation_token_hash = NULL, confirmation_expires_at = NULL, updated_at = ?
    WHERE confirmation_token_hash = ? AND status = 'pending' AND confirmation_expires_at > ?
    RETURNING id, consent_version
  `).bind(now, now, tokenHash, now).first();
  if (!member) return redirectWithWaitlistStatus(env, "invalid");
  await env.DB.prepare("INSERT INTO waitlist_events (id, member_id, kind, consent_version, occurred_at) VALUES (?, ?, 'confirmed', ?, ?)")
    .bind(crypto.randomUUID(), member.id, member.consent_version, now).run();
  return redirectWithWaitlistStatus(env, "confirmed");
}

async function unsubscribeWaitlist(url, env) {
  const token = url.searchParams.get("token") || "";
  if (token.length < 32 || token.length > 100) return redirectWithWaitlistStatus(env, "invalid");
  const now = Date.now();
  const tokenHash = await sha256(token);
  const member = await env.DB.prepare(`
    UPDATE waitlist_members
    SET status = 'unsubscribed', unsubscribed_at = ?, retention_delete_at = ?, updated_at = ?
    WHERE unsubscribe_token_hash = ? AND status IN ('pending', 'active')
    RETURNING id, consent_version
  `).bind(now, now + 30 * 24 * 60 * 60 * 1000, now, tokenHash).first();
  if (member) {
    await env.DB.prepare("INSERT INTO waitlist_events (id, member_id, kind, consent_version, occurred_at) VALUES (?, ?, 'unsubscribed', ?, ?)")
      .bind(crypto.randomUUID(), member.id, member.consent_version, now).run();
  }
  return redirectWithWaitlistStatus(env, member ? "unsubscribed" : "invalid");
}

async function deliveryEligibility(request, env) {
  assertSameOrigin(request);
  const input = await readJson(request);
  const postalCode = validatePostalCode(input?.postalCode);
  await enforceRateLimit(request, env, "delivery", 30, 15 * 60 * 1000);
  const now = Date.now();
  const zone = await env.DB.prepare(`
    SELECT zone.id, zone.postal_code, zone.locality, zone.delivery_day, zone.order_cutoff, zone.delivery_fee_amount
    FROM delivery_zones zone
    JOIN retail_locations location ON location.id = zone.retail_location_id
    WHERE zone.postal_code = ? AND zone.status = 'active' AND zone.effective_at <= ?
      AND (zone.expires_at IS NULL OR zone.expires_at > ?)
      AND location.status = 'active' AND location.license_expires_at > ? AND location.delivery_permit_expires_at > ?
    ORDER BY zone.effective_at DESC LIMIT 1
  `).bind(postalCode, now, now, now, now).first();
  return jsonResponse({
    eligible: Boolean(zone),
    postalCode,
    locality: zone?.locality || null,
    deliveryDay: zone?.delivery_day || null,
    orderCutoff: zone?.order_cutoff || null,
    deliveryFeeAmount: zone?.delivery_fee_amount ?? null,
    currency: zone ? "usd" : null
  });
}

async function enforceRateLimit(request, env, scope, limit, windowMs) {
  if (!env.RATE_LIMIT_HMAC_KEY) throw httpError(503, "rate_limit_unconfigured", "The service is temporarily unavailable.");
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const bucket = Math.floor(Date.now() / windowMs);
  const keyHash = await hmac(`${scope}:${ip}`, env.RATE_LIMIT_HMAC_KEY);
  await env.DB.prepare(`
    INSERT INTO rate_limits (key_hash, bucket, hits, updated_at) VALUES (?, ?, 1, ?)
    ON CONFLICT(key_hash, bucket) DO UPDATE SET hits = hits + 1, updated_at = excluded.updated_at
  `).bind(keyHash, bucket, Date.now()).run();
  const row = await env.DB.prepare("SELECT hits FROM rate_limits WHERE key_hash = ? AND bucket = ?").bind(keyHash, bucket).first();
  if (Number(row?.hits || 0) > limit) throw httpError(429, "rate_limited", "Too many requests. Try again later.");
}

async function verifyTurnstile(token, request, env) {
  if (!env.TURNSTILE_SECRET_KEY) {
    if (env.REQUIRE_TURNSTILE === "true") throw httpError(503, "bot_protection_unconfigured", "Signup is temporarily unavailable.");
    return;
  }
  if (!token) throw httpError(400, "bot_check_required", "Complete the anti-bot check.");
  const body = new URLSearchParams({
    secret: env.TURNSTILE_SECRET_KEY,
    response: String(token),
    remoteip: request.headers.get("CF-Connecting-IP") || ""
  });
  const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body });
  const result = response.ok ? await response.json() : { success: false };
  if (!result.success) throw httpError(400, "bot_check_failed", "The anti-bot check failed. Try again.");
}

async function sendWaitlistEmail(env, payload) {
  const response = await fetch(env.EMAIL_PROVIDER_ENDPOINT, {
    method: "POST",
    headers: { "Authorization": `Bearer ${env.EMAIL_PROVIDER_TOKEN}`, "Content-Type": "application/json" },
    body: JSON.stringify({ template: "snooze-waitlist-confirmation", ...payload })
  });
  if (!response.ok) {
    const error = new Error(`email_http_${response.status}`);
    error.code = `email_http_${response.status}`;
    throw error;
  }
}

async function processWaitlistOutbox(env, outboxId) {
  const now = Date.now();
  const row = await env.DB.prepare(`
    UPDATE waitlist_outbox
    SET status = 'sending', attempts = attempts + 1
    WHERE id = ? AND status = 'pending' AND next_attempt_at <= ? AND attempts < 12
    RETURNING id, payload_cipher, payload_iv, pii_key_version, attempts
  `).bind(outboxId, now).first();
  if (!row) return;
  try {
    const payload = JSON.parse(await decryptText(
      row.payload_cipher,
      row.payload_iv,
      piiKeyForVersion(env, row.pii_key_version),
      `waitlist-outbox:${row.id}`
    ));
    await sendWaitlistEmail(env, payload);
    await env.DB.prepare("UPDATE waitlist_outbox SET status = 'sent', sent_at = ?, last_error_code = NULL WHERE id = ? AND status = 'sending'")
      .bind(Date.now(), row.id).run();
  } catch (error) {
    const terminal = Number(row.attempts) >= 12;
    const delay = Math.min(24 * 60 * 60 * 1000, 60 * 1000 * (2 ** Math.max(0, Number(row.attempts) - 1)));
    await env.DB.prepare(`
      UPDATE waitlist_outbox SET status = ?, next_attempt_at = ?, last_error_code = ?
      WHERE id = ? AND status = 'sending'
    `).bind(
      terminal ? "failed" : "pending",
      Date.now() + delay,
      boundedErrorCode(error?.code || error?.message || "email_failed"),
      row.id
    ).run();
    console.error("waitlist_email_failed", boundedErrorCode(error?.code || error?.message || "email_failed"));
  }
}

async function runMaintenance(env) {
  requireDatabase(env);
  const now = Date.now();
  await reconcileExpiredStripeCheckouts(env, now);
  await env.DB.batch([
    env.DB.prepare("UPDATE checkout_flows SET status = 'expired', last_seen_at = ? WHERE status IN ('active', 'checkout_created') AND expires_at <= ?").bind(now, now),
    env.DB.prepare("UPDATE verification_grants SET status = 'expired' WHERE status IN ('pending', 'verified') AND expires_at <= ?").bind(now),
    env.DB.prepare("UPDATE verification_grants SET payload_cipher = NULL, payload_iv = NULL WHERE kind = 'delivery' AND status IN ('failed', 'expired') AND payload_cipher IS NOT NULL"),
    env.DB.prepare("DELETE FROM waitlist_members WHERE status = 'pending' AND confirmation_expires_at <= ?").bind(now),
    env.DB.prepare("DELETE FROM waitlist_members WHERE status = 'unsubscribed' AND retention_delete_at <= ?").bind(now),
    env.DB.prepare("UPDATE waitlist_outbox SET status = 'pending', next_attempt_at = ? WHERE status = 'sending' AND next_attempt_at <= ?").bind(now, now - 10 * 60 * 1000),
    env.DB.prepare("UPDATE commerce_outbox SET status = 'pending', next_attempt_at = ? WHERE status = 'sending' AND next_attempt_at <= ?").bind(now, now - 10 * 60 * 1000),
    env.DB.prepare("DELETE FROM commerce_outbox WHERE status IN ('sent', 'failed') AND created_at <= ?").bind(now - 400 * 24 * 60 * 60 * 1000),
    env.DB.prepare("DELETE FROM rate_limits WHERE updated_at < ?").bind(now - 24 * 60 * 60 * 1000)
  ]);
  const due = await env.DB.prepare(`
    SELECT id FROM waitlist_outbox
    WHERE status = 'pending' AND next_attempt_at <= ? AND attempts < 12
    ORDER BY next_attempt_at LIMIT 25
  `).bind(now).all();
  for (const row of due.results || []) await processWaitlistOutbox(env, row.id);
  await processDueCommerceOutbox(env, 25);
}

function boundedErrorCode(value) {
  return String(value || "unknown").replace(/[^A-Za-z0-9._:-]/g, "_").slice(0, 100);
}

function redirectWithWaitlistStatus(env, status) {
  let destination;
  try {
    destination = new URL(env.PUBLIC_ORIGIN);
    if (destination.protocol !== "https:") throw new Error("public origin must be HTTPS");
  } catch {
    throw httpError(503, "public_origin_unconfigured", "The service is temporarily unavailable.");
  }
  destination.searchParams.set("waitlist", status);
  destination.hash = "list";
  return new Response(null, { status: 303, headers: { Location: destination.toString(), ...securityHeaders() } });
}

async function getSettings(env) {
  return env.DB.prepare("SELECT waitlist_capacity, waitlist_open, marketing_consent_version, privacy_policy_version, terms_version, subscription_terms_version FROM site_settings WHERE id = 1").first();
}

function requireDatabase(env) {
  if (!env.DB) throw httpError(503, "database_unavailable", "The service is temporarily unavailable.");
}

function requireWaitlistSecrets(env) {
  if (!waitlistConfigured(env)) throw httpError(503, "waitlist_unconfigured", "Signup is temporarily unavailable.");
}

function waitlistConfigured(env) {
  return Boolean(
    env.PII_ENCRYPTION_KEY && env.PII_LOOKUP_HMAC_KEY && env.RATE_LIMIT_HMAC_KEY &&
    env.EMAIL_PROVIDER_TOKEN && isHttpsUrl(env.EMAIL_PROVIDER_ENDPOINT) && isHttpsUrl(env.PUBLIC_ORIGIN) &&
    String(env.MAINTENANCE_TOKEN || "").length >= 32 &&
    (env.REQUIRE_TURNSTILE !== "true" || (env.TURNSTILE_SITE_KEY && env.TURNSTILE_SECRET_KEY))
  );
}

function isHttpsUrl(value) {
  try {
    return new URL(value).protocol === "https:";
  } catch {
    return false;
  }
}
