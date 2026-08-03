import {
  API_PREFIX,
  REQUIRED_COMMERCE_CONTROLS,
  assertSameOrigin,
  encryptText,
  hmac,
  httpError,
  jsonResponse,
  randomToken,
  readJson,
  securityHeaders,
  sha256,
  validateCart,
  validatePostalCode,
  validateWaitlist,
  withSecurityHeaders
} from "./lib.js";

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
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/checkout/sessions`) return checkoutSession(request, env);
  return jsonResponse({ error: "not_found", message: "Endpoint not found." }, 404);
}

async function storefront(env) {
  const now = Date.now();
  const settings = await getSettings(env);
  const commerce = await commerceState(env, now);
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
      COALESCE(SUM(i.quantity_available), 0) AS available_quantity
    FROM catalog_skus s
    JOIN catalog_prices p ON p.sku = s.sku AND p.mode = 'one_time' AND p.active = 1
    LEFT JOIN inventory_lots i ON i.sku = s.sku AND i.quantity_available > 0 AND (i.expires_at IS NULL OR i.expires_at > ?)
    WHERE s.active = 1 AND s.authority_review_expires_at > ?
    GROUP BY s.sku, p.unit_amount, p.currency
    HAVING available_quantity > 0
    ORDER BY s.display_name
  `).bind(now, now).all();

  return jsonResponse({
    waitlist: {
      open: Boolean(settings?.waitlist_open),
      consentVersion: settings?.marketing_consent_version || null,
      turnstileSiteKey: env.TURNSTILE_SITE_KEY || null
    },
    commerce: {
      available: commerce.available,
      message: commerce.available ? "Verified inventory is available." : "Checkout remains off until every launch control is active."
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
      color: "#c8d58a"
    }))
  });
}

async function waitlistStatus(env) {
  const settings = await getSettings(env);
  return jsonResponse({ open: Boolean(settings?.waitlist_open), consentVersion: settings?.marketing_consent_version || null });
}

async function joinWaitlist(request, env, ctx) {
  assertSameOrigin(request);
  requireWaitlistSecrets(env);
  const settings = await getSettings(env);
  if (!settings?.waitlist_open) throw httpError(503, "waitlist_closed", "The list is temporarily closed.");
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
  const [emailLookupHmac, encryptedEmail, encryptedFirstName, confirmationTokenHash, unsubscribeTokenHash] = await Promise.all([
    hmac(data.email, env.PII_LOOKUP_HMAC_KEY),
    encryptText(data.email, env.PII_ENCRYPTION_KEY),
    encryptText(data.firstName, env.PII_ENCRYPTION_KEY),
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
      unsubscribe_token_hash = excluded.unsubscribe_token_hash,
      status = CASE WHEN waitlist_members.status = 'active' THEN 'active' ELSE 'pending' END,
      updated_at = excluded.updated_at,
      unsubscribed_at = NULL,
      retention_delete_at = NULL
    RETURNING id, status, created_at
  `).bind(
    memberId,
    emailLookupHmac,
    Number(env.PII_KEY_VERSION || 1),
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
  await env.DB.prepare("INSERT INTO waitlist_events (id, member_id, kind, consent_version, occurred_at) VALUES (?, ?, ?, ?, ?)")
    .bind(crypto.randomUUID(), result.id, eventKind, settings.marketing_consent_version, now).run();

  if (result.status !== "active") {
    const publicOrigin = new URL(env.PUBLIC_ORIGIN).origin;
    const confirmationUrl = `${publicOrigin}${API_PREFIX}/waitlist/confirm?token=${encodeURIComponent(confirmationToken)}`;
    const unsubscribeUrl = `${publicOrigin}${API_PREFIX}/waitlist/unsubscribe?token=${encodeURIComponent(unsubscribeToken)}`;
    ctx.waitUntil(sendWaitlistEmail(env, { email: data.email, firstName: data.firstName, confirmationUrl, unsubscribeUrl }));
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
    SELECT id, postal_code, locality, delivery_day, order_cutoff
    FROM delivery_zones
    WHERE postal_code = ? AND status = 'active' AND effective_at <= ? AND (expires_at IS NULL OR expires_at > ?)
    ORDER BY effective_at DESC LIMIT 1
  `).bind(postalCode, now, now).first();
  return jsonResponse({
    eligible: Boolean(zone),
    postalCode,
    locality: zone?.locality || null,
    deliveryDay: zone?.delivery_day || null,
    orderCutoff: zone?.order_cutoff || null
  });
}

async function checkoutSession(request, env) {
  assertSameOrigin(request);
  const commerce = await commerceState(env, Date.now());
  if (!commerce.available) throw httpError(503, "checkout_unavailable", "Checkout is not available yet. No payment was made.");
  const idempotencyKey = request.headers.get("Idempotency-Key") || "";
  if (!/^[A-Za-z0-9._:-]{16,200}$/.test(idempotencyKey)) throw httpError(400, "idempotency_key_required", "Refresh your cart and try again.");
  validateCart(await readJson(request));

  // Checkout is deliberately fail-closed until the age and delivery verification
  // adapters issue short-lived grants bound to an HttpOnly checkout-flow cookie.
  // No browser-supplied age, price, SKU, inventory, address, or approval value is trusted.
  throw httpError(428, "verification_required", "Complete identity and delivery verification before checkout.");
}

async function commerceState(env, now) {
  if (env.LIVE_CHECKOUT_ENABLED !== "true") return { available: false, reason: "kill_switch" };
  if (!env.PAYMENT_PROVIDER || !env.PAYMENT_PROVIDER_SECRET) return { available: false, reason: "payment_adapter" };
  if (!env.AGE_VERIFICATION_PROVIDER_ENDPOINT || !env.AGE_VERIFICATION_PROVIDER_SECRET) return { available: false, reason: "age_adapter" };
  const placeholders = REQUIRED_COMMERCE_CONTROLS.map(() => "?").join(",");
  const controls = await env.DB.prepare(`
    SELECT control FROM compliance_controls
    WHERE control IN (${placeholders}) AND approved = 1 AND (expires_at IS NULL OR expires_at > ?)
  `).bind(...REQUIRED_COMMERCE_CONTROLS, now).all();
  const approved = new Set((controls.results || []).map((row) => row.control));
  return { available: REQUIRED_COMMERCE_CONTROLS.every((control) => approved.has(control)), reason: "controls" };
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
  if (!response.ok) console.error("waitlist_email_failed", response.status);
}

function redirectWithWaitlistStatus(env, status) {
  const destination = new URL(env.PUBLIC_ORIGIN || "https://example.invalid");
  destination.searchParams.set("waitlist", status);
  destination.hash = "list";
  return new Response(null, { status: 303, headers: { Location: destination.toString(), ...securityHeaders() } });
}

async function getSettings(env) {
  return env.DB.prepare("SELECT waitlist_capacity, waitlist_open, marketing_consent_version, privacy_policy_version, terms_version FROM site_settings WHERE id = 1").first();
}

function requireDatabase(env) {
  if (!env.DB) throw httpError(503, "database_unavailable", "The service is temporarily unavailable.");
}

function requireWaitlistSecrets(env) {
  if (!env.PII_ENCRYPTION_KEY || !env.PII_LOOKUP_HMAC_KEY || !env.RATE_LIMIT_HMAC_KEY) {
    throw httpError(503, "waitlist_unconfigured", "Signup is temporarily unavailable.");
  }
}
