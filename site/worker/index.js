import {
  API_PREFIX,
  assertSameOrigin,
  configuredPolicyEvidenceRef,
  encryptText,
  hmac,
  hasConfiguredBusinessContact,
  httpError,
  jsonResponse,
  lookupHmacKeyForVersion,
  piiKeyForVersion,
  randomToken,
  readBoundedFormData,
  readBoundedResponseJson,
  readJson,
  securityHeaders,
  sha256,
  validatePostalCode,
  validateWaitlist,
  withSecurityHeaders,
  withStaticAssetHeaders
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
  hasAuthenticCheckoutFlowCookie,
  memberInviteStatus,
  createOrderStatusAccess,
  orderStatus,
  expireAbandonedCreatingCheckouts,
  processDueStripeEvents,
  reconcileExpiredStripeCheckouts,
  storefrontCheckoutContext
} from "./commerce.js";
import { createDeliveryRouteSlot, createWaitlistCampaign, getOperationsOrder, getOperationsReadiness, listDeliveryRouteSlots, listInventoryLots, listOperationsOrders, manageOperationsOrderStatusAccess, manageOperationsSubscriptionAccess, pauseOperationsCommerce, reassignDeliveryRoute, receiveInventoryLot, recordInventoryDisposition, recordInventoryLotAdjustment, resolveOperationsNotification, resumeDeploymentAdminCommerce, retryOperationsCheckoutRecovery, retryOperationsNotification, retryOperationsPaymentEvent, runStripeWebhookProbe, transitionDelivery, transitionDeliveryRouteSlot } from "./operations.js";
import { processDueCommerceOutbox, processWaitlistOutbox } from "./notifications.js";
import { listPublicOffers } from "./offers.js";
import { createSubscriptionPortal, discoverSubscriptionRenewalInvoices, reconcileSubscriptionRenewalAttempts, subscriptionStatus } from "./subscriptions.js";
import { STATIC_PAGES } from "./static-pages.generated.js";

const GENERIC_WAITLIST_RESPONSE = {
  accepted: true,
  message: "If the address is eligible, a confirmation email will arrive shortly."
};
const CLUB_CAPACITY = 100;
const WAITLIST_CONFIRMATION_TTL_MS = 24 * 60 * 60 * 1000;
const WAITLIST_REJOIN_COOLDOWN_MS = 24 * 60 * 60 * 1000;
const PUBLIC_PROBE_CACHE_CONTROL = "public, max-age=5, must-revalidate";
const PUBLIC_GET_CACHE_TTL_MS = 5_000;
const publicGetCaches = new WeakMap();

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    try {
      if (url.pathname.startsWith(API_PREFIX)) {
        const response = await routeApi(request, env, ctx, url);
        if (response.status < 400 && mutatesPublicAvailability(request, url)) invalidatePublicGetCache(env);
        return withSecurityHeaders(response, url);
      }
      const staticPage = STATIC_PAGES[url.pathname];
      if (staticPage != null && ["GET", "HEAD"].includes(request.method)) {
        return withStaticAssetHeaders(new Response(request.method === "HEAD" ? null : staticPage, {
          headers: { "Content-Type": "text/html; charset=UTF-8" }
        }), url);
      }
      if (!env.ASSETS) return withSecurityHeaders(jsonResponse({ error: "assets_unavailable" }, 503), url);
      return withStaticAssetHeaders(await env.ASSETS.fetch(request), url);
    } catch (error) {
      const status = Number(error?.status) || 500;
      if (status >= 500) console.error("request_failed", error?.code || error?.message || error);
      return withSecurityHeaders(jsonResponse({
        error: error?.code || "internal_error",
        message: status >= 500 ? "The service is temporarily unavailable." : error?.publicMessage || "Request failed."
      }, status), url);
    }
  },
  async scheduled(_controller, env, ctx) {
    ctx.waitUntil(runMaintenance(env, ctx));
  }
};

async function routeApi(request, env, ctx, url) {
  requireDatabase(env);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: securityHeaders() });

  if (request.method === "GET" && url.pathname === `${API_PREFIX}/health`) {
    return cachedPublicProbe(env, url, async () => {
      const row = await env.DB.prepare("SELECT 1 AS ok").first();
      return jsonResponse({ ok: row?.ok === 1 });
    });
  }
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/health/maintenance`) {
    return cachedPublicProbe(env, url, async () => {
      const now = Date.now();
      const maximumAgeMs = 15 * 60 * 1000;
      const maintenance = await env.DB.prepare("SELECT status, started_at, last_success_at FROM maintenance_state WHERE id = 1").first();
      const healthy = ["succeeded", "running"].includes(maintenance?.status)
        && Number(maintenance.last_success_at || 0) >= now - maximumAgeMs
        && (maintenance.status !== "running" || Number(maintenance.started_at || 0) >= now - maximumAgeMs);
      return jsonResponse({
        ok: healthy,
        status: maintenance?.status || "missing",
        lastSuccessAt: maintenance?.last_success_at || null,
        maximumAgeSeconds: maximumAgeMs / 1000
      }, healthy ? 200 : 503);
    });
  }
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/storefront`) {
    if (await hasAuthenticCheckoutFlowCookie(request, env)) {
      await enforceRateLimit(request, env, "storefront-private", 120, 15 * 60 * 1000);
      return storefront(request, env);
    }
    return cachedPublicGet(env, url, async () => {
      await enforceRateLimit(request, env, "storefront-public", 120, 15 * 60 * 1000);
      return storefront(withoutCookie(request), env);
    });
  }
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/waitlist/status`) {
    return cachedPublicGet(env, url, async () => {
      await enforceRateLimit(request, env, "waitlist-status", 120, 15 * 60 * 1000);
      return waitlistStatus(env);
    });
  }
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/waitlist`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "waitlist", 8, 15 * 60 * 1000);
    return joinWaitlist(request, env, ctx);
  }
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/waitlist/confirm`) return legacyWaitlistActionRedirect(env);
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/waitlist/confirm`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "waitlist-confirm", 30, 15 * 60 * 1000);
    return confirmWaitlist(await readWaitlistActionToken(request), env);
  }
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/waitlist/unsubscribe`) return legacyWaitlistActionRedirect(env);
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/waitlist/unsubscribe`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "waitlist-unsubscribe", 30, 15 * 60 * 1000);
    return unsubscribeWaitlist(await readWaitlistActionToken(request), env);
  }
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/delivery/eligibility`) return deliveryEligibility(request, env);
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/webhooks/age-verification`) return handleAgeWebhook(request, env);
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/webhooks/stripe`) return handleStripeWebhook(request, env, ctx);
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/deployment-admin/commerce/resume`) {
    await enforceRateLimit(request, env, "deployment-admin-commerce-resume", 5, 15 * 60 * 1000);
    return resumeDeploymentAdminCommerce(request, env);
  }
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/internal/maintenance`) {
    if (!env.MAINTENANCE_TOKEN) throw httpError(503, "maintenance_unconfigured", "Maintenance unavailable.");
    const supplied = String(request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
    const [suppliedHash, expectedHash] = await Promise.all([sha256(supplied), sha256(env.MAINTENANCE_TOKEN)]);
    if (!supplied || suppliedHash !== expectedHash) throw httpError(401, "maintenance_unauthorized", "Unauthorized.");
    const maintenance = await runMaintenance(env, ctx);
    return jsonResponse({ ok: true, skipped: maintenance?.skipped === true });
  }
  if (url.pathname.startsWith(`${API_PREFIX}/internal/`)) await assertOperatorAuthorized(request, env);
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/internal/readiness`) {
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return getOperationsReadiness(request, env);
  }
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/internal/commerce/pause`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations-commerce-pause", 10, 15 * 60 * 1000);
    return pauseOperationsCommerce(request, env);
  }
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/internal/provider-probes/stripe-webhook`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 60, 15 * 60 * 1000);
    return runStripeWebhookProbe(request, env);
  }
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/internal/waitlist/campaigns`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return createWaitlistCampaign(request, env, ctx);
  }
  const notificationRetryMatch = url.pathname.match(new RegExp(`^${API_PREFIX}/internal/notifications/(commerce|waitlist)/([0-9a-f-]{36})/retry$`, "i"));
  if (request.method === "POST" && notificationRetryMatch) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return retryOperationsNotification(request, env, notificationRetryMatch[1].toLowerCase(), notificationRetryMatch[2]);
  }
  const notificationResolutionMatch = url.pathname.match(new RegExp(`^${API_PREFIX}/internal/notifications/(commerce|waitlist)/([0-9a-f-]{36})/resolve$`, "i"));
  if (request.method === "POST" && notificationResolutionMatch) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 120, 15 * 60 * 1000);
    return resolveOperationsNotification(request, env, notificationResolutionMatch[1].toLowerCase(), notificationResolutionMatch[2]);
  }
  const checkoutRecoveryMatch = url.pathname.match(new RegExp(`^${API_PREFIX}/internal/checkout-recoveries/([0-9a-f-]{36})/retry$`, "i"));
  if (request.method === "POST" && checkoutRecoveryMatch) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return retryOperationsCheckoutRecovery(request, env, checkoutRecoveryMatch[1]);
  }
  const paymentEventRecoveryMatch = url.pathname.match(new RegExp(`^${API_PREFIX}/internal/payment-events/(evt_[A-Za-z0-9]+)/retry$`));
  if (request.method === "POST" && paymentEventRecoveryMatch) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return retryOperationsPaymentEvent(request, env, paymentEventRecoveryMatch[1], ctx);
  }
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/internal/orders`) {
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return listOperationsOrders(request, env, url);
  }
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/internal/route-slots`) {
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return listDeliveryRouteSlots(request, env, url);
  }
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/internal/route-slots`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return createDeliveryRouteSlot(request, env);
  }
  const routeSlotTransitionMatch = url.pathname.match(new RegExp(`^${API_PREFIX}/internal/route-slots/([A-Za-z0-9._:-]{2,80})/transitions$`));
  if (request.method === "POST" && routeSlotTransitionMatch) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return transitionDeliveryRouteSlot(request, env, routeSlotTransitionMatch[1]);
  }
  if (request.method === "GET" && url.pathname === `${API_PREFIX}/internal/inventory/lots`) {
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return listInventoryLots(request, env, url);
  }
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/internal/inventory/lots`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return receiveInventoryLot(request, env);
  }
  const inventoryLotAdjustmentMatch = url.pathname.match(new RegExp(`^${API_PREFIX}/internal/inventory/lots/([A-Za-z0-9._:-]{2,100})/adjustments$`));
  if (request.method === "POST" && inventoryLotAdjustmentMatch) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return recordInventoryLotAdjustment(request, env, inventoryLotAdjustmentMatch[1]);
  }
  const operationsOrderMatch = url.pathname.match(new RegExp(`^${API_PREFIX}/internal/orders/([0-9a-f-]{36})$`, "i"));
  if (request.method === "GET" && operationsOrderMatch) {
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return getOperationsOrder(request, env, operationsOrderMatch[1]);
  }
  const orderStatusAccessMatch = url.pathname.match(new RegExp(`^${API_PREFIX}/internal/orders/([0-9a-f-]{36})/status-access$`, "i"));
  if (request.method === "POST" && orderStatusAccessMatch) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return manageOperationsOrderStatusAccess(request, env, orderStatusAccessMatch[1], ctx);
  }
  const subscriptionAccessMatch = url.pathname.match(new RegExp(`^${API_PREFIX}/internal/subscriptions/([0-9a-f-]{36})/manage-access$`, "i"));
  if (request.method === "POST" && subscriptionAccessMatch) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return manageOperationsSubscriptionAccess(request, env, subscriptionAccessMatch[1], ctx);
  }
  const inventoryDispositionMatch = url.pathname.match(new RegExp(`^${API_PREFIX}/internal/orders/([0-9a-f-]{36})/inventory-dispositions$`, "i"));
  if (request.method === "POST" && inventoryDispositionMatch) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return recordInventoryDisposition(request, env, inventoryDispositionMatch[1]);
  }
  const deliveryRouteReassignmentMatch = url.pathname.match(new RegExp(`^${API_PREFIX}/internal/deliveries/([0-9a-f-]{36})/route-reassignments$`, "i"));
  if (request.method === "POST" && deliveryRouteReassignmentMatch) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return reassignDeliveryRoute(request, env, deliveryRouteReassignmentMatch[1], ctx);
  }
  const deliveryTransitionMatch = url.pathname.match(new RegExp(`^${API_PREFIX}/internal/deliveries/([0-9a-f-]{36})/transitions$`, "i"));
  if (request.method === "POST" && deliveryTransitionMatch) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "operations", 600, 15 * 60 * 1000);
    return transitionDelivery(request, env, deliveryTransitionMatch[1], ctx);
  }

  if (request.method === "POST" && url.pathname === `${API_PREFIX}/checkout/flows`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "checkout-flow", 20, 15 * 60 * 1000);
    const input = await readJson(request);
    await verifyTurnstile(input?.turnstileToken, request, env, "checkout_flow");
    return createCheckoutFlow(input, env);
  }
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/member-invites/status`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "member-invite-status", 30, 15 * 60 * 1000);
    return memberInviteStatus(await readJson(request), env);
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
    await enforceRateLimit(request, env, "checkout-status", 60, 15 * 60 * 1000);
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
  if (request.method === "POST" && url.pathname === `${API_PREFIX}/orders/status-access`) {
    assertSameOrigin(request);
    await enforceRateLimit(request, env, "order-status-access", 10, 15 * 60 * 1000);
    return createOrderStatusAccess(request, env);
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

function mutatesPublicAvailability(request, url) {
  if (request.method !== "POST") return false;
  return url.pathname === `${API_PREFIX}/waitlist` ||
    url.pathname.startsWith(`${API_PREFIX}/waitlist/confirm`) ||
    url.pathname.startsWith(`${API_PREFIX}/waitlist/unsubscribe`) ||
    url.pathname.startsWith(`${API_PREFIX}/webhooks/`) ||
    url.pathname.startsWith(`${API_PREFIX}/checkout/`) ||
    url.pathname.startsWith(`${API_PREFIX}/internal/`);
}

function invalidatePublicGetCache(env) {
  publicGetCaches.get(env.DB)?.clear();
}

async function cachedPublicProbe(env, url, load) {
  return cachedPublicGet(env, url, load, PUBLIC_PROBE_CACHE_CONTROL);
}

async function cachedPublicGet(env, url, load, cacheControl = "public, max-age=5, must-revalidate") {
  let cache = publicGetCaches.get(env.DB);
  if (!cache) {
    cache = new Map();
    publicGetCaches.set(env.DB, cache);
  }
  const key = `${url.pathname}|${publicCacheNamespace(env)}`;
  const now = Date.now();
  const cached = cache.get(key);
  if (cached?.expiresAt > now) return responseFromPublicCache(cached);

  // Cloudflare request-scoped streams cannot be retained between invocations.
  // Cache only inert data and construct a new Response in the current request.
  const response = await load();
  response.headers.set("Cache-Control", cacheControl);
  const entry = {
    body: response.body == null ? null : await response.text(),
    status: response.status,
    statusText: response.statusText,
    headers: [...response.headers.entries()],
    expiresAt: Date.now() + PUBLIC_GET_CACHE_TTL_MS
  };
  cache.set(key, entry);
  return responseFromPublicCache(entry);
}

function responseFromPublicCache(entry) {
  return new Response(entry.body, {
    status: entry.status,
    statusText: entry.statusText,
    headers: entry.headers
  });
}

function publicCacheNamespace(env) {
  return [
    env.WAITLIST_ENABLED,
    env.LIVE_CHECKOUT_ENABLED,
    env.PROMOTIONS_ENABLED,
    env.SUBSCRIPTIONS_ENABLED,
    env.PAYMENT_PROVIDER,
    env.REQUIRE_TURNSTILE,
    env.TURNSTILE_SITE_KEY,
    Boolean(env.TURNSTILE_SECRET_KEY),
    Boolean(env.EMAIL_PROVIDER_ENDPOINT),
    Boolean(env.EMAIL_PROVIDER_TOKEN),
    env.PUBLIC_ORIGIN,
    env.SOURCE_RETAIL_LOCATION_ID,
    env.SUPPORT_EMAIL,
    env.BUSINESS_NAME,
    env.BUSINESS_POSTAL_ADDRESS
  ].map((value) => String(value || "")).join("|");
}

function withoutCookie(request) {
  const anonymous = new Request(request);
  anonymous.headers.delete("Cookie");
  return anonymous;
}

async function storefront(request, env) {
  const now = Date.now();
  const settings = await getSettings(env);
  const checkoutContext = await storefrontCheckoutContext(request, env, now);
  const reservedCheckoutId = checkoutContext?.checkoutId || null;
  const commerce = await getCommerceState(env, now, now, reservedCheckoutId);
  const subscriptions = await getSubscriptionState(
    env,
    commerce,
    now,
    commerce.available ? commerce.operationalThrough : now,
    checkoutContext?.mode === "subscription" ? reservedCheckoutId : null
  );
  const catalogValidThrough = commerce.available ? commerce.operationalThrough : now;
  const products = await env.DB.prepare(`
    WITH owned_reservations AS (
      SELECT reservation.lot_id, SUM(reservation.quantity) AS quantity
      FROM inventory_reservations reservation
      JOIN inventory_lots reserved_lot ON reserved_lot.id = reservation.lot_id
      JOIN checkout_lines line ON line.checkout_id = reservation.checkout_id AND line.sku = reserved_lot.sku
      WHERE reservation.checkout_id = ?
        AND reservation.status = 'reserved'
        AND reservation.expires_at > ?
      GROUP BY reservation.lot_id
    )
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
      s.distributor_sku,
      p.unit_amount,
      p.currency,
      recurring.unit_amount AS subscription_unit_amount,
      recurring.currency AS subscription_currency,
      COALESCE(SUM(
        CASE WHEN i.quantity_available > 0 THEN i.quantity_available ELSE 0 END +
        COALESCE(owned.quantity, 0)
      ), 0) AS available_quantity
    FROM catalog_skus s
    JOIN current_catalog_authority authority ON authority.sku = s.sku AND authority.review_id = s.authority_review_id
    JOIN catalog_prices p ON p.sku = s.sku AND p.provider = ? AND p.mode = 'one_time' AND p.active = 1
    LEFT JOIN catalog_prices recurring ON recurring.sku = s.sku AND recurring.provider = p.provider
      AND recurring.mode = 'subscription' AND recurring.active = 1
    LEFT JOIN inventory_lots i ON i.sku = s.sku
      AND (i.quantity_available > 0 OR EXISTS (
        SELECT 1 FROM owned_reservations owned_candidate WHERE owned_candidate.lot_id = i.id
      ))
      AND EXISTS (SELECT 1 FROM inventory_lot_receipts receipt WHERE receipt.lot_id = i.id)
      AND length(trim(i.supplier_invoice_ref)) > 0 AND length(trim(i.lot_code)) > 0
      AND (i.expires_at IS NULL OR i.expires_at > ?)
    LEFT JOIN owned_reservations owned ON owned.lot_id = i.id
    WHERE s.active = 1 AND s.authority_review_expires_at > ?
      AND s.product_media_review_expires_at > ?
      AND length(trim(s.marketing_authority_ref)) > 0 AND length(trim(s.product_media_ref)) >= 8
      AND length(trim(s.distributor_sku)) > 0
    GROUP BY s.sku, s.distributor_sku, p.unit_amount, p.currency, recurring.unit_amount, recurring.currency
    HAVING available_quantity > 0
    ORDER BY s.display_name
  `).bind(
    reservedCheckoutId, now,
    env.PAYMENT_PROVIDER || "disabled",
    catalogValidThrough, catalogValidThrough, catalogValidThrough
  ).all();
  const displayProducts = (products.results || []).map((row) => ({
    ...row,
    package_image_path: packageImageForCatalogRow(row)
  })).filter((row) => row.package_image_path);
  const publicCommerceAvailable = commerce.available && displayProducts.length > 0;
  const offers = publicCommerceAvailable ? await listPublicOffers(env, now, commerce.operationalThrough) : [];
  const offersBySku = new Map();
  for (const offer of offers) if (!offersBySku.has(offer.eligibleSku)) offersBySku.set(offer.eligibleSku, offer);

  const waitlist = await waitlistAvailability(env, settings);

  return jsonResponse({
    support: {
      email: hasConfiguredBusinessContact(env) ? String(env.SUPPORT_EMAIL).trim() : null
    },
    waitlist: {
      open: waitlist.open,
      full: waitlist.full,
      capacity: waitlist.capacity,
      remaining: waitlist.remaining,
      consentVersion: settings?.marketing_consent_version || null,
      turnstileSiteKey: env.TURNSTILE_SITE_KEY || null
    },
    commerce: {
      available: publicCommerceAvailable,
      turnstileSiteKey: publicCommerceAvailable && env.REQUIRE_TURNSTILE === "true"
        ? env.TURNSTILE_SITE_KEY || null
        : null,
      message: publicCommerceAvailable
        ? "Verified inventory is available."
        : commerce.available
          ? "Verified catalog photography is not ready."
          : "Checkout remains off until every launch control is active.",
      privacyPolicyVersion: publicCommerceAvailable ? commerce.privacyPolicyVersion : null,
      termsVersion: publicCommerceAvailable ? commerce.termsVersion : null
    },
    subscriptions: {
      available: subscriptions.available,
      message: subscriptions.available ? "Monthly renewal is available for eligible products." : "Monthly renewal remains off until its separate launch controls are active.",
      termsVersion: subscriptions.available ? subscriptions.termsVersion : null,
      cadenceDays: subscriptions.available ? subscriptions.cadenceDays : null
    },
    products: displayProducts.map((row) => ({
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
      imagePath: row.package_image_path,
      color: "#c8d58a"
    })),
    offers: offers.filter((offer) => displayProducts.some((product) => product.sku === offer.eligibleSku))
  }, 200, request.headers.has("Cookie")
    ? { Vary: "Cookie" }
    : { "Cache-Control": "public, max-age=5, must-revalidate", Vary: "Cookie" });
}

function packageImageForCatalogRow(row) {
  const reference = ({
    "773020": ["77 Watermelon Ice Strong", "/product-reference/77-watermelon.webp"],
    HLW1030: ["HELWIT Mint", "/product-reference/helwit-mint.webp"],
    DC1011: ["DUNC Ice Slim", "/product-reference/dunc-ice.webp"],
    "3082": ["XQS Tropical Strong", "/product-reference/xqs-tropical.webp"],
    "2305190": ["GOAT Double Apple #16", "/product-reference/goat-double-apple.webp"],
    "9097": ["ON! Licorice 3", "/product-reference/on-licorice.webp"],
    "961060": ["Glitch Frozen Cherry Cola", "/product-reference/glitch-cherry-cola.webp"],
    "697140": ["DOSH Cola 16mg", "/product-reference/dosh-cola.webp"],
    "697139": ["DOSH Citrus 16mg", "/product-reference/dosh-citrus.webp"],
    SMD17251: ["LOOP Fresh Peppermint Hyper Strong", "/product-reference/loop-peppermint.webp"],
    ICE1122: ["ICE Freeze XL Extreme", "/product-reference/ice-freeze-xl.webp"],
    "971280": ["RUSH Grape Ice Extreme", "/product-reference/rush-grape-ice.webp"],
    "331194": ["CUBA White Grape", "/product-reference/cuba-white-grape.webp"],
    HLWSE20: ["HELWIT Banana Extra Strong", "/product-reference/helwit-banana.webp"],
    "2305090": ["GOAT Cool Mint #12", "/product-reference/goat-cool-mint.webp"]
  })[String(row?.distributor_sku || "").trim()];
  return reference && String(row?.display_name || "").trim() === reference[0] ? reference[1] : null;
}

async function waitlistStatus(env) {
  const settings = await getSettings(env);
  const waitlist = await waitlistAvailability(env, settings);
  return jsonResponse({
    open: waitlist.open,
    full: waitlist.full,
    capacity: waitlist.capacity,
    remaining: waitlist.remaining,
    consentVersion: settings?.marketing_consent_version || null
  }, 200, { "Cache-Control": "public, max-age=5, must-revalidate" });
}

async function joinWaitlist(request, env, ctx) {
  assertSameOrigin(request);
  await requireWaitlistSecrets(env);
  const settings = await getSettings(env);
  if (!settings?.waitlist_open || env.WAITLIST_ENABLED !== "true") throw httpError(503, "waitlist_closed", "The list is temporarily closed.");
  const input = await readJson(request);
  const data = validateWaitlist(input, settings.marketing_consent_version);
  await verifyTurnstile(input.turnstileToken, request, env, "waitlist");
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
  const storedLookupVersions = await env.DB.prepare(`
    SELECT DISTINCT lookup_key_version FROM waitlist_members
    WHERE status IN ('pending', 'active', 'unsubscribed') ORDER BY lookup_key_version
  `).all();
  const lookupVersions = [...new Set([piiKeyVersion, ...(storedLookupVersions.results || []).map((row) => Number(row.lookup_key_version))])];
  let lookupPairs;
  try {
    lookupPairs = await Promise.all(lookupVersions.map(async (version) => ({
      version,
      digest: await hmac(data.email, lookupHmacKeyForVersion(env, version))
    })));
  } catch {
    throw httpError(503, "lookup_key_history_unavailable", "Signup is temporarily unavailable during a privacy-key rotation.");
  }
  const emailLookupHmac = lookupPairs.find((pair) => pair.version === piiKeyVersion).digest;
  const lookupPlaceholders = lookupPairs.map(() => "?").join(",");
  const existingLookup = await env.DB.prepare(`
    SELECT id, email_lookup_hmac, lookup_key_version, status, consent_version,
      pending_consent_version, confirmation_token_hash, confirmation_expires_at, unsubscribed_at
    FROM waitlist_members
    WHERE email_lookup_hmac IN (${lookupPlaceholders})
    ORDER BY CASE WHEN email_lookup_hmac = ? THEN 0 ELSE 1 END LIMIT 1
  `).bind(...lookupPairs.map((pair) => pair.digest), emailLookupHmac).first();
  if (existingLookup && existingLookup.email_lookup_hmac !== emailLookupHmac) {
    const [migratedEmail, migratedFirstName] = await Promise.all([
      encryptText(data.email, piiEncryptionKey, `waitlist-member:${existingLookup.id}:email`),
      encryptText(data.firstName, piiEncryptionKey, `waitlist-member:${existingLookup.id}:first-name`)
    ]);
    await env.DB.prepare(`
      UPDATE waitlist_members
      SET email_lookup_hmac = ?, lookup_key_version = ?, pii_key_version = ?, pii_aad_version = 1,
        email_cipher = ?, email_iv = ?, first_name_cipher = ?, first_name_iv = ?, updated_at = ?
      WHERE id = ? AND email_lookup_hmac = ?
    `).bind(
      emailLookupHmac, piiKeyVersion, piiKeyVersion,
      migratedEmail.cipher, migratedEmail.iv, migratedFirstName.cipher, migratedFirstName.iv,
      now, existingLookup.id, existingLookup.email_lookup_hmac
    ).run();
  }
  if (
    existingLookup?.status === "pending" &&
    existingLookup.confirmation_token_hash &&
    Number(existingLookup.confirmation_expires_at) > now
  ) {
    return jsonResponse(GENERIC_WAITLIST_RESPONSE, 202);
  }
  if (
    existingLookup?.status === "unsubscribed" &&
    Number(existingLookup.unsubscribed_at) > now - WAITLIST_REJOIN_COOLDOWN_MS
  ) {
    return jsonResponse(GENERIC_WAITLIST_RESPONSE, 202);
  }
  if (existingLookup?.status === "active") {
    if (existingLookup.consent_version === settings.marketing_consent_version) {
      return jsonResponse(GENERIC_WAITLIST_RESPONSE, 202);
    }
    const confirmationTokenHash = await sha256(confirmationToken);
    const publicOrigin = new URL(env.PUBLIC_ORIGIN).origin;
    const confirmationUrl = waitlistActionUrl(publicOrigin, "confirm", confirmationToken);
    const outboxId = crypto.randomUUID();
    const encryptedPayload = await encryptText(
      JSON.stringify({
        email: data.email,
        firstName: data.firstName,
        confirmationUrl,
        unsubscribeUrl: null,
        reconsent: true
      }),
      piiEncryptionKey,
      `waitlist-outbox:${outboxId}`
    );
    const batch = await env.DB.batch([
      env.DB.prepare(`
        UPDATE waitlist_members
        SET confirmation_token_hash = ?, confirmation_expires_at = ?,
          pending_consent_version = ?, pending_consent_at = ?, updated_at = ?
        WHERE id = ? AND status = 'active' AND consent_version != ?
          AND (
            pending_consent_version IS NULL OR pending_consent_version != ?
            OR confirmation_token_hash IS NULL OR confirmation_expires_at IS NULL
            OR confirmation_expires_at <= ?
          )
      `).bind(
        confirmationTokenHash, now + WAITLIST_CONFIRMATION_TTL_MS,
        settings.marketing_consent_version, now, now,
        existingLookup.id, settings.marketing_consent_version,
        settings.marketing_consent_version, now
      ),
      env.DB.prepare(`
        DELETE FROM waitlist_outbox
        WHERE member_id = ? AND status IN ('pending', 'failed')
          AND EXISTS (
            SELECT 1 FROM waitlist_members
            WHERE id = ? AND status = 'active' AND confirmation_token_hash = ? AND updated_at = ?
          )
      `).bind(existingLookup.id, existingLookup.id, confirmationTokenHash, now),
      env.DB.prepare(`
        INSERT INTO waitlist_outbox (
          id, member_id, kind, payload_cipher, payload_iv, pii_key_version, status, attempts, next_attempt_at, created_at
        )
        SELECT ?, id, 'confirmation', ?, ?, ?, 'pending', 0, ?, ?
        FROM waitlist_members
        WHERE id = ? AND status = 'active' AND confirmation_token_hash = ? AND updated_at = ?
      `).bind(
        outboxId, encryptedPayload.cipher, encryptedPayload.iv, piiKeyVersion, now, now,
        existingLookup.id, confirmationTokenHash, now
      )
    ]);
    if (Number(batch[0]?.meta?.changes || 0) !== 1) return jsonResponse(GENERIC_WAITLIST_RESPONSE, 202);
    ctx.waitUntil(processWaitlistOutbox(env, outboxId));
    return jsonResponse(GENERIC_WAITLIST_RESPONSE, 202);
  }
  const targetMemberId = existingLookup?.id || memberId;
  const [encryptedEmail, encryptedFirstName, encryptedUnsubscribeToken, confirmationTokenHash, unsubscribeTokenHash] = await Promise.all([
    encryptText(data.email, piiEncryptionKey, `waitlist-member:${targetMemberId}:email`),
    encryptText(data.firstName, piiEncryptionKey, `waitlist-member:${targetMemberId}:first-name`),
    encryptText(unsubscribeToken, piiEncryptionKey, `waitlist-member:${targetMemberId}:unsubscribe-token`),
    sha256(confirmationToken),
    sha256(unsubscribeToken)
  ]);

  const publicOrigin = new URL(env.PUBLIC_ORIGIN).origin;
  const confirmationUrl = waitlistActionUrl(publicOrigin, "confirm", confirmationToken);
  const unsubscribeUrl = waitlistActionUrl(publicOrigin, "unsubscribe", unsubscribeToken);
  const outboxId = crypto.randomUUID();
  const encryptedPayload = await encryptText(
    JSON.stringify({ email: data.email, firstName: data.firstName, confirmationUrl, unsubscribeUrl }),
    piiEncryptionKey,
    `waitlist-outbox:${outboxId}`
  );
  const eventKind = existingLookup ? "reconsented" : "joined";
  const batch = await env.DB.batch([
    env.DB.prepare(`
    INSERT INTO waitlist_members (
      id, email_lookup_hmac, lookup_key_version, pii_aad_version, pii_key_version, email_cipher, email_iv, first_name_cipher, first_name_iv,
      postal_code, lanes_json, cadence, age_attested_at, consent_version, consent_at,
      confirmation_token_hash, confirmation_expires_at, unsubscribe_token_hash,
      unsubscribe_token_cipher, unsubscribe_token_iv, status, created_at, updated_at
    )
    SELECT ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?
    FROM site_settings settings
    WHERE settings.id = 1
      AND settings.waitlist_open = 1
      AND (SELECT COUNT(*) FROM waitlist_members WHERE status = 'active') < MIN(settings.waitlist_capacity, 100)
    ON CONFLICT(email_lookup_hmac) DO UPDATE SET
      pii_key_version = excluded.pii_key_version,
      lookup_key_version = excluded.lookup_key_version,
      pii_aad_version = excluded.pii_aad_version,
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
      unsubscribe_token_hash = CASE
        WHEN waitlist_members.status = 'active' AND waitlist_members.pii_aad_version = 1
          AND waitlist_members.unsubscribe_token_cipher IS NOT NULL AND waitlist_members.unsubscribe_token_iv IS NOT NULL
          THEN waitlist_members.unsubscribe_token_hash ELSE excluded.unsubscribe_token_hash END,
      unsubscribe_token_cipher = CASE
        WHEN waitlist_members.status = 'active' AND waitlist_members.pii_aad_version = 1
          AND waitlist_members.unsubscribe_token_cipher IS NOT NULL AND waitlist_members.unsubscribe_token_iv IS NOT NULL
          THEN waitlist_members.unsubscribe_token_cipher ELSE excluded.unsubscribe_token_cipher END,
      unsubscribe_token_iv = CASE
        WHEN waitlist_members.status = 'active' AND waitlist_members.pii_aad_version = 1
          AND waitlist_members.unsubscribe_token_cipher IS NOT NULL AND waitlist_members.unsubscribe_token_iv IS NOT NULL
          THEN waitlist_members.unsubscribe_token_iv ELSE excluded.unsubscribe_token_iv END,
      status = CASE WHEN waitlist_members.status = 'active' THEN 'active' ELSE 'pending' END,
      updated_at = excluded.updated_at,
      unsubscribed_at = NULL,
      retention_delete_at = NULL
    WHERE (
      waitlist_members.status = 'pending'
      AND (
        waitlist_members.confirmation_token_hash IS NULL
        OR waitlist_members.confirmation_expires_at IS NULL
        OR waitlist_members.confirmation_expires_at <= ?
      )
    ) OR (
      waitlist_members.status = 'unsubscribed'
      AND (
        waitlist_members.unsubscribed_at IS NULL
        OR waitlist_members.unsubscribed_at <= ?
      )
    )
  `).bind(
    memberId,
    emailLookupHmac,
    piiKeyVersion,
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
    now + WAITLIST_CONFIRMATION_TTL_MS,
    unsubscribeTokenHash,
    encryptedUnsubscribeToken.cipher,
    encryptedUnsubscribeToken.iv,
    now,
    now,
    now,
    now - WAITLIST_REJOIN_COOLDOWN_MS
    ),
    env.DB.prepare(`
      INSERT INTO waitlist_events (id, member_id, kind, consent_version, occurred_at)
      SELECT ?, id, ?, ?, ?
      FROM waitlist_members
      WHERE changes() = 1 AND id = ? AND status = 'pending'
        AND confirmation_token_hash = ? AND updated_at = ?
    `).bind(
      crypto.randomUUID(), eventKind, settings.marketing_consent_version, now,
      targetMemberId, confirmationTokenHash, now
    ),
    env.DB.prepare(`
      DELETE FROM waitlist_outbox
      WHERE member_id = ? AND status IN ('pending', 'failed')
        AND EXISTS (
          SELECT 1 FROM waitlist_members
          WHERE id = ? AND status = 'pending' AND confirmation_token_hash = ? AND updated_at = ?
        )
    `).bind(targetMemberId, targetMemberId, confirmationTokenHash, now),
    env.DB.prepare(`
      INSERT INTO waitlist_outbox (
        id, member_id, kind, payload_cipher, payload_iv, pii_key_version, status, attempts, next_attempt_at, created_at
      )
      SELECT ?, id, 'confirmation', ?, ?, ?, 'pending', 0, ?, ?
      FROM waitlist_members
      WHERE id = ? AND status = 'pending' AND confirmation_token_hash = ? AND updated_at = ?
    `).bind(
      outboxId, encryptedPayload.cipher, encryptedPayload.iv, piiKeyVersion, now, now,
      targetMemberId, confirmationTokenHash, now
    )
  ]);

  if (Number(batch[0]?.meta?.changes || 0) !== 1) return jsonResponse(GENERIC_WAITLIST_RESPONSE, 202);
  ctx.waitUntil(processWaitlistOutbox(env, outboxId));

  return jsonResponse(GENERIC_WAITLIST_RESPONSE, 202);
}

async function confirmWaitlist(token, env) {
  if (token.length < 32 || token.length > 100) return redirectWithWaitlistStatus(env, "invalid");
  const now = Date.now();
  const tokenHash = await sha256(token);
  const candidate = await env.DB.prepare(`
    SELECT id, status, consent_version, pending_consent_version
    FROM waitlist_members
    WHERE confirmation_token_hash = ? AND confirmation_expires_at > ?
      AND (
        status = 'pending'
        OR (
          status = 'active'
          AND pending_consent_version = (SELECT marketing_consent_version FROM site_settings WHERE id = 1)
        )
      )
    LIMIT 1
  `).bind(tokenHash, now).first();
  if (!candidate) return redirectWithWaitlistStatus(env, "invalid");

  if (candidate.status === "pending") {
    const batch = await env.DB.batch([
      env.DB.prepare(`
        UPDATE waitlist_members
        SET status = 'active', confirmed_at = ?, confirmation_token_hash = NULL,
          confirmation_expires_at = NULL, updated_at = ?
        WHERE id = ? AND confirmation_token_hash = ? AND status = 'pending' AND confirmation_expires_at > ?
          AND (SELECT COUNT(*) FROM waitlist_members WHERE status = 'active') < (
            SELECT MIN(waitlist_capacity, 100) FROM site_settings WHERE id = 1
          )
      `).bind(now, now, candidate.id, tokenHash, now),
      env.DB.prepare(`
        INSERT INTO waitlist_events (id, member_id, kind, consent_version, occurred_at)
        SELECT ?, id, 'confirmed', consent_version, ?
        FROM waitlist_members
        WHERE changes() = 1 AND id = ? AND status = 'active' AND confirmed_at = ? AND updated_at = ?
      `).bind(crypto.randomUUID(), now, candidate.id, now, now)
    ]);
    if (Number(batch[0]?.meta?.changes || 0) === 1) return redirectWithWaitlistStatus(env, "confirmed");
    const validPending = await env.DB.prepare(`
      SELECT 1 AS valid FROM waitlist_members
      WHERE id = ? AND confirmation_token_hash = ? AND status = 'pending' AND confirmation_expires_at > ?
    `).bind(candidate.id, tokenHash, now).first();
    return redirectWithWaitlistStatus(env, validPending ? "full" : "invalid");
  }

  const batch = await env.DB.batch([
    env.DB.prepare(`
      UPDATE waitlist_members
      SET consent_version = pending_consent_version, consent_at = pending_consent_at,
        pending_consent_version = NULL, pending_consent_at = NULL,
        confirmation_token_hash = NULL, confirmation_expires_at = NULL,
        invite_code_hmac = NULL, invite_campaign_id = NULL, invite_issued_at = NULL, invite_expires_at = NULL,
        updated_at = ?
      WHERE id = ? AND confirmation_token_hash = ? AND status = 'active' AND confirmation_expires_at > ?
        AND pending_consent_version = (SELECT marketing_consent_version FROM site_settings WHERE id = 1)
    `).bind(now, candidate.id, tokenHash, now),
    env.DB.prepare(`
      INSERT INTO waitlist_events (id, member_id, kind, consent_version, occurred_at)
      SELECT ?, id, 'reconsented', consent_version, ?
      FROM waitlist_members
      WHERE changes() = 1 AND id = ? AND status = 'active'
        AND consent_version = ? AND pending_consent_version IS NULL AND updated_at = ?
    `).bind(crypto.randomUUID(), now, candidate.id, candidate.pending_consent_version, now)
  ]);
  return redirectWithWaitlistStatus(env, Number(batch[0]?.meta?.changes || 0) === 1 ? "confirmed" : "invalid");
}

async function unsubscribeWaitlist(token, env) {
  if (token.length < 32 || token.length > 100) return redirectWithWaitlistStatus(env, "invalid");
  const now = Date.now();
  const tokenHash = await sha256(token);
  const candidate = await env.DB.prepare(`
    SELECT id, consent_version FROM waitlist_members
    WHERE unsubscribe_token_hash = ? AND status IN ('pending', 'active')
    LIMIT 1
  `).bind(tokenHash).first();
  if (!candidate) return redirectWithWaitlistStatus(env, "invalid");

  const batch = await env.DB.batch([
    env.DB.prepare(`
      UPDATE waitlist_members
      SET status = 'unsubscribed', unsubscribed_at = ?, retention_delete_at = ?, updated_at = ?,
        invite_code_hmac = NULL, invite_campaign_id = NULL, invite_issued_at = NULL, invite_expires_at = NULL,
        pending_consent_version = NULL, pending_consent_at = NULL,
        confirmation_token_hash = NULL, confirmation_expires_at = NULL
      WHERE id = ? AND unsubscribe_token_hash = ? AND status IN ('pending', 'active')
    `).bind(now, now + 30 * 24 * 60 * 60 * 1000, now, candidate.id, tokenHash),
    env.DB.prepare(`
      INSERT INTO waitlist_events (id, member_id, kind, consent_version, occurred_at)
      SELECT ?, id, 'unsubscribed', consent_version, ?
      FROM waitlist_members
      WHERE changes() = 1 AND id = ? AND status = 'unsubscribed' AND unsubscribed_at = ? AND updated_at = ?
    `).bind(crypto.randomUUID(), now, candidate.id, now, now),
    env.DB.prepare(`
      DELETE FROM waitlist_outbox
      WHERE member_id = ? AND status IN ('pending', 'sending', 'failed')
        AND EXISTS (
          SELECT 1 FROM waitlist_members
          WHERE id = ? AND status = 'unsubscribed' AND unsubscribed_at = ? AND updated_at = ?
        )
    `).bind(candidate.id, candidate.id, now, now)
  ]);
  return redirectWithWaitlistStatus(env, Number(batch[0]?.meta?.changes || 0) === 1 ? "unsubscribed" : "invalid");
}

async function deliveryEligibility(request, env) {
  assertSameOrigin(request);
  const input = await readJson(request);
  const postalCode = validatePostalCode(input?.postalCode);
  const previewClosed = env.WAITLIST_ENABLED !== "true" && env.LIVE_CHECKOUT_ENABLED !== "true";
  if (!env.RATE_LIMIT_HMAC_KEY && previewClosed) {
    return jsonResponse({
      eligible: false,
      postalCode,
      locality: null,
      deliveryDay: null,
      orderCutoff: null,
      deliveryFeeAmount: null,
      currency: null,
      previewClosed: true
    });
  }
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
    currency: zone ? "usd" : null,
    previewClosed: false
  });
}

async function enforceRateLimit(request, env, scope, limit, windowMs) {
  if (!env.RATE_LIMIT_HMAC_KEY) throw httpError(503, "rate_limit_unconfigured", "The service is temporarily unavailable.");
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const bucket = Math.floor(Date.now() / windowMs);
  const keyHash = await hmac(`${scope}:${ip}`, env.RATE_LIMIT_HMAC_KEY);
  const maximumHits = limit + 1;
  const row = await env.DB.prepare(`
    INSERT INTO rate_limits (key_hash, bucket, hits, updated_at) VALUES (?, ?, 1, ?)
    ON CONFLICT(key_hash, bucket) DO UPDATE SET
      hits = CASE WHEN hits < ? THEN hits + 1 ELSE hits END,
      updated_at = CASE WHEN hits < ? THEN excluded.updated_at ELSE updated_at END
    RETURNING hits
  `).bind(keyHash, bucket, Date.now(), maximumHits, maximumHits).first();
  if (Number(row?.hits || 0) > limit) throw httpError(429, "rate_limited", "Too many requests. Try again later.");
}

async function verifyTurnstile(token, request, env, expectedAction = null) {
  if (env.REQUIRE_TURNSTILE !== "true") return;
  if (!env.TURNSTILE_SECRET_KEY || !env.TURNSTILE_SITE_KEY) throw httpError(503, "bot_protection_unconfigured", "Secure request protection is temporarily unavailable.");
  if (!token) throw httpError(400, "bot_check_required", "Complete the anti-bot check.");
  const body = new URLSearchParams({
    secret: env.TURNSTILE_SECRET_KEY,
    response: String(token),
    remoteip: request.headers.get("CF-Connecting-IP") || ""
  });
  const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    signal: AbortSignal.timeout(10_000),
    body
  });
  let result = { success: false };
  try {
    const payload = await readBoundedResponseJson(response);
    if (response.ok && payload && typeof payload === "object" && !Array.isArray(payload)) result = payload;
  } catch {
    result = { success: false };
  }
  let expectedHostname;
  try {
    expectedHostname = new URL(env.PUBLIC_ORIGIN || request.url).hostname.toLowerCase();
  } catch {
    throw httpError(503, "bot_protection_unconfigured", "Secure request protection is temporarily unavailable.");
  }
  const resultHostname = String(result.hostname || "").toLowerCase();
  if (
    !result.success ||
    (expectedAction && result.action !== expectedAction) ||
    (expectedAction && resultHostname !== expectedHostname)
  ) throw httpError(400, "bot_check_failed", "The anti-bot check failed. Try again.");
}

async function runMaintenance(env, ctx) {
  requireDatabase(env);
  const now = Date.now();
  const lease = await env.DB.prepare(`
      INSERT INTO maintenance_state (id, status, started_at, completed_at, last_success_at, last_error_code, updated_at)
      VALUES (1, 'running', ?, NULL, NULL, NULL, ?)
      ON CONFLICT(id) DO UPDATE SET status = 'running', started_at = excluded.started_at,
        last_error_code = NULL, updated_at = excluded.updated_at
      WHERE maintenance_state.status != 'running' OR maintenance_state.started_at < ?
    `).bind(now, now, now - 15 * 60 * 1000).run();
  if (Number(lease.meta?.changes || 0) !== 1) return { skipped: true };
  try {
      await processDueStripeEvents(env, ctx, 4);
      const renewalDiscovery = await discoverSubscriptionRenewalInvoices(env, 10);
      if (renewalDiscovery.outboxIds?.length) ctx?.waitUntil(processDueCommerceOutbox(env, 6));
      const renewalReconciliation = await reconcileSubscriptionRenewalAttempts(env, 4);
      if (renewalReconciliation.outboxIds?.length) ctx?.waitUntil(processDueCommerceOutbox(env, 6));
      const reconciliation = await reconcileExpiredStripeCheckouts(env, now);
      await expireAbandonedCreatingCheckouts(env, now);
      await redactExpiredCommercePii(env, now);
    await env.DB.batch([
      env.DB.prepare("UPDATE checkout_flows SET status = 'expired', last_seen_at = ? WHERE status IN ('active', 'checkout_created') AND expires_at <= ?").bind(now, now),
      env.DB.prepare("UPDATE verification_grants SET status = 'expired' WHERE status IN ('pending', 'verified') AND expires_at <= ?").bind(now),
        env.DB.prepare("UPDATE verification_grants SET payload_cipher = NULL, payload_iv = NULL WHERE kind = 'delivery' AND status IN ('failed', 'expired') AND payload_cipher IS NOT NULL"),
      env.DB.prepare(`
          UPDATE inventory_reservations SET status = 'expired', released_at = ?
          WHERE status = 'reserved' AND expires_at <= ?
            AND checkout_id IN (SELECT id FROM checkout_attempts WHERE status = 'expired')
        `).bind(now, now),
      env.DB.prepare(`
          UPDATE delivery_route_reservations SET status = 'expired', updated_at = ?
          WHERE status = 'held' AND hold_expires_at <= ?
            AND checkout_id IN (SELECT id FROM checkout_attempts WHERE status = 'expired')
        `).bind(now, now),
      env.DB.prepare("DELETE FROM waitlist_members WHERE status = 'pending' AND confirmation_expires_at <= ?").bind(now),
      env.DB.prepare(`
        UPDATE waitlist_members
        SET email_lookup_hmac = 'deleted:' || id || ':email',
          email_cipher = 'deleted', email_iv = 'deleted',
          first_name_cipher = NULL, first_name_iv = NULL,
          postal_code = '80300', lanes_json = '[]', cadence = 'drops',
          invite_code_hmac = NULL, invite_campaign_id = NULL, invite_issued_at = NULL, invite_expires_at = NULL,
          pending_consent_version = NULL, pending_consent_at = NULL,
          confirmation_token_hash = NULL, confirmation_expires_at = NULL,
          unsubscribe_token_hash = 'deleted:' || id || ':unsubscribe',
          unsubscribe_token_cipher = NULL, unsubscribe_token_iv = NULL,
          status = 'deleted', retention_delete_at = NULL, updated_at = ?
        WHERE status = 'unsubscribed' AND retention_delete_at <= ?
      `).bind(now, now),
      env.DB.prepare(`
        UPDATE waitlist_members
        SET invite_code_hmac = NULL, invite_campaign_id = NULL, invite_issued_at = NULL, invite_expires_at = NULL, updated_at = ?
        WHERE invite_expires_at IS NOT NULL AND invite_expires_at <= ?
      `).bind(now, now),
      env.DB.prepare(`
        UPDATE waitlist_members
        SET pending_consent_version = NULL, pending_consent_at = NULL,
          confirmation_token_hash = NULL, confirmation_expires_at = NULL, updated_at = ?
        WHERE status = 'active' AND confirmation_expires_at IS NOT NULL AND confirmation_expires_at <= ?
      `).bind(now, now),
      env.DB.prepare("DELETE FROM waitlist_outbox WHERE status IN ('sent', 'failed') AND created_at <= ?").bind(now - 30 * 24 * 60 * 60 * 1000),
      env.DB.prepare("UPDATE waitlist_outbox SET status = 'pending', next_attempt_at = ? WHERE status = 'sending' AND next_attempt_at <= ?").bind(now, now - 10 * 60 * 1000),
      env.DB.prepare("UPDATE commerce_outbox SET status = 'pending', next_attempt_at = ? WHERE status = 'sending' AND next_attempt_at <= ?").bind(now, now - 10 * 60 * 1000),
      env.DB.prepare(`
        DELETE FROM order_status_tokens
        WHERE delivery_pending = 1 AND id IN (
          SELECT capability_token_id FROM commerce_outbox
          WHERE capability_kind = 'order_status' AND capability_token_id IS NOT NULL
            AND status IN ('sent', 'failed') AND created_at <= ?
        )
      `).bind(now - 30 * 24 * 60 * 60 * 1000),
      env.DB.prepare("DELETE FROM commerce_outbox WHERE status IN ('sent', 'failed', 'cancelled') AND created_at <= ?").bind(now - 30 * 24 * 60 * 60 * 1000),
      env.DB.prepare(`
        DELETE FROM subscription_manage_token_reissues
        WHERE status IN ('activated', 'revoked', 'expired') AND updated_at <= ?
          AND NOT EXISTS (
            SELECT 1 FROM commerce_outbox
            WHERE capability_kind = 'subscription_manage'
              AND capability_token_id = subscription_manage_token_reissues.id
          )
      `).bind(now - 30 * 24 * 60 * 60 * 1000),
      env.DB.prepare("DELETE FROM order_status_tokens WHERE expires_at <= ? OR revoked_at IS NOT NULL").bind(now),
      env.DB.prepare(`
        UPDATE payment_events SET payload_cipher = NULL, payload_iv = NULL, pii_key_version = NULL, payload_delete_at = NULL
        WHERE status IN ('processed', 'ignored') AND payload_delete_at <= ?
      `).bind(now),
      env.DB.prepare("DELETE FROM rate_limits WHERE updated_at < ?").bind(now - 24 * 60 * 60 * 1000)
    ]);
    const due = await env.DB.prepare(`
      SELECT id FROM waitlist_outbox
      WHERE status = 'pending' AND next_attempt_at <= ? AND attempts < 12
      ORDER BY next_attempt_at LIMIT 6
    `).bind(now).all();
      await Promise.all([
        runOutboxRows(due.results || [], 4, (row) => processWaitlistOutbox(env, row.id)),
        processDueCommerceOutbox(env, 6)
      ]);
      if (Number(reconciliation?.failures || 0) > 0) {
        throw Object.assign(new Error("checkout_reconciliation_failed"), { code: "checkout_reconciliation_failed" });
      }
      if (Number(renewalReconciliation?.failures || 0) > 0) {
        throw Object.assign(new Error("subscription_renewal_reconciliation_failed"), { code: "subscription_renewal_reconciliation_failed" });
      }
      if (Number(renewalDiscovery?.failures || 0) > 0) {
        throw Object.assign(new Error("subscription_renewal_discovery_failed"), { code: "subscription_renewal_discovery_failed" });
      }
    await env.DB.prepare(`
        UPDATE maintenance_state SET status = 'succeeded', completed_at = ?, last_success_at = ?, last_error_code = NULL, updated_at = ?
        WHERE id = 1 AND started_at = ?
      `).bind(Date.now(), Date.now(), Date.now(), now).run();
      return { skipped: false };
  } catch (error) {
    await env.DB.prepare(`
      UPDATE maintenance_state SET status = 'failed', completed_at = ?, last_error_code = ?, updated_at = ?
      WHERE id = 1 AND started_at = ?
    `).bind(Date.now(), boundedErrorCode(error?.code || error?.message || "maintenance_failed"), Date.now(), now).run();
    throw error;
  }
}

function boundedErrorCode(value) {
  return String(value || "unknown").replace(/[^A-Za-z0-9._:-]/g, "_").slice(0, 100);
}

async function runOutboxRows(rows, limit, task) {
  let index = 0;
  await Promise.all(Array.from({ length: Math.min(limit, rows.length) }, async () => {
    while (index < rows.length) {
      const row = rows[index];
      index += 1;
      await task(row);
    }
  }));
}

async function redactExpiredCommercePii(env, now) {
  const keyVersion = Number(env.PII_KEY_VERSION);
  const key = piiKeyForVersion(env, keyVersion);
  const orders = await env.DB.prepare(`
    SELECT orders.id AS order_id, deliveries.id AS delivery_id
    FROM orders JOIN deliveries ON deliveries.order_id = orders.id
    WHERE orders.status IN ('delivered', 'cancelled', 'refunded', 'disputed')
      AND orders.retention_delete_at <= ?
      AND deliveries.retention_delete_at <= ?
      AND NOT EXISTS (
        SELECT 1 FROM audit_events WHERE object_type = 'order' AND object_ref = orders.id AND action = 'order.pii_redacted'
      )
    ORDER BY orders.retention_delete_at LIMIT 25
  `).bind(now, now).all();
  for (const row of orders.results || []) {
    const tombstone = await encryptText(JSON.stringify({ redacted: true }), key, `order:${row.order_id}:address`);
    const redactedUntil = 253402300799999;
    await env.DB.batch([
      env.DB.prepare(`
        UPDATE orders SET recipient_name_cipher = NULL, recipient_name_iv = NULL,
          customer_email_cipher = NULL, customer_email_iv = NULL,
          customer_phone_cipher = NULL, customer_phone_iv = NULL,
          delivery_address_cipher = ?, delivery_address_iv = ?, pii_key_version = ?, retention_delete_at = ?, updated_at = ?
        WHERE id = ? AND status IN ('delivered', 'cancelled', 'refunded', 'disputed') AND retention_delete_at <= ?
          AND EXISTS (SELECT 1 FROM deliveries WHERE deliveries.order_id = orders.id AND deliveries.retention_delete_at <= ?)
      `).bind(tombstone.cipher, tombstone.iv, keyVersion, redactedUntil, now, row.order_id, now, now),
      env.DB.prepare(`
        UPDATE deliveries SET delivery_address_cipher = ?, delivery_address_iv = ?, pii_key_version = ?, retention_delete_at = ?, updated_at = ?
        WHERE id = ? AND order_id = ? AND retention_delete_at <= ?
      `).bind(tombstone.cipher, tombstone.iv, keyVersion, redactedUntil, now, row.delivery_id, row.order_id, now),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'system:maintenance', 'order.pii_redacted', 'order', ?, '{}', ?)
      `).bind(crypto.randomUUID(), row.order_id, now)
    ]);
  }

  const cutoff = now - 400 * 24 * 60 * 60 * 1000;
  const subscriptions = await env.DB.prepare(`
    SELECT id FROM subscriptions
    WHERE status IN ('cancelled', 'ended') AND updated_at <= ?
      AND NOT EXISTS (
        SELECT 1 FROM audit_events WHERE object_type = 'subscription' AND object_ref = subscriptions.id AND action = 'subscription.pii_redacted'
      )
    ORDER BY updated_at LIMIT 25
  `).bind(cutoff).all();
  for (const subscription of subscriptions.results || []) {
    const [name, email, phone, address] = await Promise.all([
      encryptText("redacted", key, `subscription:${subscription.id}:recipient-name`),
      encryptText("redacted@example.invalid", key, `subscription:${subscription.id}:email`),
      encryptText("redacted", key, `subscription:${subscription.id}:phone`),
      encryptText(JSON.stringify({ redacted: true }), key, `subscription:${subscription.id}:address`)
    ]);
    await env.DB.batch([
      env.DB.prepare(`
        UPDATE subscriptions SET recipient_name_cipher = ?, recipient_name_iv = ?, customer_email_cipher = ?, customer_email_iv = ?,
          customer_phone_cipher = ?, customer_phone_iv = ?, delivery_address_cipher = ?, delivery_address_iv = ?,
          pii_key_version = ?, service_zip = '00000', updated_at = ?
        WHERE id = ? AND status IN ('cancelled', 'ended') AND updated_at <= ?
      `).bind(name.cipher, name.iv, email.cipher, email.iv, phone.cipher, phone.iv, address.cipher, address.iv, keyVersion, now, subscription.id, cutoff),
      env.DB.prepare(`
        INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
        VALUES (?, 'system:maintenance', 'subscription.pii_redacted', 'subscription', ?, '{}', ?)
      `).bind(crypto.randomUUID(), subscription.id, now)
    ]);
  }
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

function legacyWaitlistActionRedirect(env) {
  let destination;
  try {
    destination = new URL("/waitlist-action.html", env.PUBLIC_ORIGIN);
    if (destination.protocol !== "https:") throw new Error("public origin must be HTTPS");
  } catch {
    throw httpError(503, "public_origin_unconfigured", "The service is temporarily unavailable.");
  }
  return new Response(null, {
    status: 303,
    headers: { Location: destination.toString(), ...securityHeaders(), "Referrer-Policy": "no-referrer" }
  });
}

function waitlistActionUrl(publicOrigin, action, token) {
  return `${publicOrigin}/waitlist-action.html#${action}=${encodeURIComponent(token)}`;
}

async function assertOperatorAuthorized(request, env) {
  if (String(env.OPS_API_TOKEN || "").length < 32) {
    throw httpError(503, "operations_unconfigured", "Operations access is unavailable.");
  }
  const supplied = String(request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  if (supplied.length < 32 || supplied.length > 512) {
    throw httpError(401, "operator_unauthorized", "Operator authorization required.");
  }
  const [actual, expected] = await Promise.all([sha256(supplied), sha256(env.OPS_API_TOKEN)]);
  if (!constantTimeDigestEqual(actual, expected)) throw httpError(401, "operator_unauthorized", "Operator authorization required.");
}

function constantTimeDigestEqual(left, right) {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  return difference === 0;
}

async function readWaitlistActionToken(request) {
  const contentType = String(request.headers.get("Content-Type") || "");
  if (!contentType.includes("application/x-www-form-urlencoded") && !contentType.includes("multipart/form-data")) {
    throw httpError(415, "unsupported_media_type", "Use the confirmation form.");
  }
  const token = String((await readBoundedFormData(request, 2048)).get("token") || "");
  return token;
}

async function getSettings(env) {
  return env.DB.prepare("SELECT waitlist_capacity, waitlist_open, marketing_consent_version, privacy_policy_version, terms_version, subscription_terms_version FROM site_settings WHERE id = 1").first();
}

async function waitlistAvailability(env, settings) {
  const configuredCapacity = Number(settings?.waitlist_capacity);
  const capacity = Math.min(CLUB_CAPACITY, Number.isInteger(configuredCapacity) && configuredCapacity > 0 ? configuredCapacity : CLUB_CAPACITY);
  const row = await env.DB.prepare("SELECT COUNT(*) AS confirmed FROM waitlist_members WHERE status = 'active'").first();
  const confirmed = Math.max(0, Number(row?.confirmed) || 0);
  const remaining = Math.max(0, capacity - confirmed);
  const enabled = Boolean(settings?.waitlist_open) && env.WAITLIST_ENABLED === "true";
  const open = enabled && remaining > 0 && await waitlistRuntimeReady(env);
  return { open, full: enabled && remaining === 0, capacity, remaining };
}

function requireDatabase(env) {
  if (!env.DB) throw httpError(503, "database_unavailable", "The service is temporarily unavailable.");
}

async function requireWaitlistSecrets(env) {
  if (!await waitlistRuntimeReady(env)) throw httpError(503, "waitlist_unconfigured", "Signup is temporarily unavailable.");
}

function waitlistConfigured(env) {
  return Boolean(
    env.PII_ENCRYPTION_KEY && env.PII_LOOKUP_HMAC_KEY && env.RATE_LIMIT_HMAC_KEY &&
    Number.isInteger(Number(env.PII_KEY_VERSION)) && Number(env.PII_KEY_VERSION) > 0 &&
    env.EMAIL_PROVIDER_TOKEN && isHttpsUrl(env.EMAIL_PROVIDER_ENDPOINT) && isHttpsUrl(env.PUBLIC_ORIGIN) &&
    hasConfiguredBusinessContact(env) &&
    env.WORKERS_PAID_PLAN_CONFIRMED === "true" && configuredPolicyEvidenceRef(env) &&
    String(env.MAINTENANCE_TOKEN || "").length >= 32 &&
    env.REQUIRE_TURNSTILE === "true" && env.TURNSTILE_SITE_KEY && env.TURNSTILE_SECRET_KEY
  );
}

async function waitlistRuntimeReady(env) {
  if (!waitlistConfigured(env)) return false;
  const now = Date.now();
  const [maintenance, keyVersions, lookupKeyVersions, finalPolicies, degradedNotifications] = await Promise.all([
    env.DB.prepare("SELECT status, started_at, last_success_at FROM maintenance_state WHERE id = 1").first(),
    env.DB.prepare(`
      SELECT pii_key_version FROM (
        SELECT pii_key_version FROM waitlist_members WHERE status IN ('pending', 'active')
        UNION SELECT pii_key_version FROM waitlist_outbox WHERE status IN ('pending', 'sending', 'failed')
      ) ORDER BY pii_key_version
    `).all(),
    env.DB.prepare(`
      SELECT DISTINCT lookup_key_version FROM waitlist_members
      WHERE status IN ('pending', 'active', 'unsubscribed') ORDER BY lookup_key_version
    `).all(),
    env.DB.prepare(`
      SELECT control.evidence_ref, settings.privacy_policy_version, settings.terms_version
      FROM compliance_controls control, site_settings settings
      WHERE control.control = 'final_policies' AND control.approved = 1
        AND length(trim(control.evidence_ref)) >= 8
        AND control.approved_at <= ? AND (control.expires_at IS NULL OR control.expires_at > ?)
        AND settings.id = 1
    `).bind(now, now).first(),
    env.DB.prepare(`
      SELECT
        (SELECT COUNT(*) FROM waitlist_outbox
          WHERE status IN ('pending', 'sending') AND (attempts >= 3 OR created_at <= ?))
        + (SELECT COUNT(*) FROM commerce_outbox
          WHERE status IN ('pending', 'sending') AND (attempts >= 3 OR created_at <= ?))
        + (SELECT COUNT(*) FROM audit_events incident
          WHERE incident.action = 'notification.delivery_terminal'
            AND json_extract(incident.metadata_json, '$.queue') IN ('waitlist', 'commerce')
            AND NOT EXISTS (SELECT 1 FROM audit_events resolution
              WHERE resolution.id = 'notification:resolution:' || incident.object_ref
                AND resolution.action = 'notification.delivery_resolved'))
        + (SELECT COUNT(*) FROM waitlist_outbox outbox
          WHERE outbox.status = 'failed' AND NOT EXISTS (SELECT 1 FROM audit_events incident
            WHERE incident.id = 'notification:terminal:waitlist:' || outbox.id
              AND incident.action = 'notification.delivery_terminal'))
        + (SELECT COUNT(*) FROM commerce_outbox outbox
          WHERE outbox.status = 'failed' AND NOT EXISTS (SELECT 1 FROM audit_events incident
            WHERE incident.id = 'notification:terminal:commerce:' || outbox.id
              AND incident.action = 'notification.delivery_terminal')) AS count
    `).bind(now - 15 * 60 * 1000, now - 15 * 60 * 1000).first()
  ]);
  if (
    !["succeeded", "running"].includes(maintenance?.status) ||
    Number(maintenance.last_success_at || 0) < now - 15 * 60 * 1000 ||
    (maintenance.status === "running" && Number(maintenance.started_at || 0) < now - 15 * 60 * 1000) ||
    Number(degradedNotifications?.count || 0) > 0 ||
    finalPolicies?.evidence_ref !== configuredPolicyEvidenceRef(env) ||
    !isFinalPolicyVersion(finalPolicies?.privacy_policy_version) ||
    !isFinalPolicyVersion(finalPolicies?.terms_version)
  ) return false;
  try {
    for (const row of keyVersions.results || []) piiKeyForVersion(env, row.pii_key_version);
    piiKeyForVersion(env, Number(env.PII_KEY_VERSION));
    for (const row of lookupKeyVersions.results || []) lookupHmacKeyForVersion(env, row.lookup_key_version);
    lookupHmacKeyForVersion(env, Number(env.PII_KEY_VERSION));
  } catch {
    return false;
  }
  return true;
}

function isFinalPolicyVersion(value) {
  const version = String(value || "").trim();
  return version.length >= 6 && !/^(?:preview|draft)[-_:]/i.test(version);
}

function isHttpsUrl(value) {
  try {
    return new URL(value).protocol === "https:";
  } catch {
    return false;
  }
}
