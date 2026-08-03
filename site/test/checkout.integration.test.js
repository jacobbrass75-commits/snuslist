import assert from "node:assert/strict";
import test from "node:test";
import worker from "../worker/index.js";
import { hmacText } from "../worker/lib.js";
import { createMigratedD1 } from "./helpers/d1.js";

const ORIGIN = "https://shop.example.com";

test("verified checkout reserves inventory and fulfills one order from a signed Stripe webhook", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  seedCommerce(native, now);
  const encodedKey = Buffer.alloc(32, 17).toString("base64");
  const env = {
    DB: db,
    LIVE_CHECKOUT_ENABLED: "true",
    PAYMENT_PROVIDER: "stripe",
    PAYMENT_PROVIDER_SECRET: "sk_test_not_real",
    PAYMENT_WEBHOOK_SECRET: "whsec_checkout_integration",
    PAYMENT_EXPECT_LIVEMODE: "false",
    STRIPE_DELIVERY_TAX_CODE: "txcd_99999999",
    AGE_VERIFICATION_PROVIDER: "age-test",
    AGE_VERIFICATION_PROVIDER_ENDPOINT: "https://age.example.test/sessions",
    AGE_VERIFICATION_PROVIDER_SECRET: "age-provider-secret",
    AGE_VERIFICATION_WEBHOOK_SECRET: "age-webhook-secret-at-least-32-bytes",
    DELIVERY_VERIFICATION_PROVIDER: "address-test",
    DELIVERY_VERIFICATION_PROVIDER_ENDPOINT: "https://address.example.test/verify",
    DELIVERY_VERIFICATION_PROVIDER_SECRET: "address-provider-secret",
    PII_ENCRYPTION_KEY: encodedKey,
    PII_KEY_VERSION: "1",
    CHECKOUT_HMAC_KEY: encodedKey,
    RATE_LIMIT_HMAC_KEY: encodedKey,
    MAINTENANCE_TOKEN: "maintenance-token-at-least-32-bytes",
    OPS_API_TOKEN: "operations-token-at-least-32-bytes",
    EMAIL_PROVIDER_ENDPOINT: "https://email.example.test/send",
    EMAIL_PROVIDER_TOKEN: "email-provider-secret",
    OPERATIONS_EMAIL: "operations@example.com",
    PUBLIC_ORIGIN: ORIGIN,
    SOURCE_RETAIL_LOCATION_ID: "location_1"
  };
  const providerState = { emails: [] };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = providerFetch(providerState, now);
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const flowResponse = await callApi(worker, env, "/api/v1/checkout/flows", { method: "POST", body: {} });
  assert.equal(flowResponse.status, 201);
  const flowPayload = await flowResponse.json();
  assert.equal(flowPayload.privacyPolicyVersion, "privacy-2026-08-02");
  const cookie = flowResponse.headers.get("set-cookie").split(";", 1)[0];
  assert.match(cookie, /^__Host-snooze_flow=/);

  const deliveryResponse = await callApi(worker, env, "/api/v1/checkout/delivery-grants", {
    method: "POST",
    cookie,
    body: {
      recipientName: "Ada Lovelace",
      email: "ada@example.com",
      phone: "303-555-0199",
      line1: "123 Main Street",
      line2: "4B",
      city: "Denver",
      state: "CO",
      postalCode: "80202",
      country: "US",
      acceptPolicies: true,
      privacyPolicyVersion: "privacy-2026-08-02",
      termsVersion: "terms-2026-08-02"
    }
  });
  assert.equal(deliveryResponse.status, 201);
  const delivery = await deliveryResponse.json();
  assert.equal(delivery.verified, true);
  assert.equal(delivery.route.deliveryFeeAmount, 500);

  const ageStartResponse = await callApi(worker, env, "/api/v1/checkout/age-grants", { method: "POST", cookie, body: {} });
  assert.equal(ageStartResponse.status, 201);
  const ageStart = await ageStartResponse.json();
  assert.equal(ageStart.url, "https://age.example.test/verify/session_123");
  assert.ok(providerState.ageState);

  const ageEvent = JSON.stringify({
    providerRef: "age_ref_123",
    state: providerState.ageState,
    status: "verified",
    over21: true,
    verifiedAt: now,
    expiresAt: now + 60 * 60 * 1000
  });
  const ageSignature = await timedSignature(ageEvent, env.AGE_VERIFICATION_WEBHOOK_SECRET);
  const ageWebhook = await worker.fetch(new Request(`${ORIGIN}/api/v1/webhooks/age-verification`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Snooze-Signature": ageSignature },
    body: ageEvent
  }), env, testContext());
  assert.equal(ageWebhook.status, 200);

  const flowStatus = await callApi(worker, env, "/api/v1/checkout/status", { method: "GET", cookie });
  const verifiedFlow = await flowStatus.json();
  assert.equal(verifiedFlow.flowStatus, "active");
  assert.equal(verifiedFlow.delivery.status, "verified");
  assert.equal(verifiedFlow.age.status, "verified");
  assert.equal(typeof verifiedFlow.delivery.expiresAt, "number");
  assert.equal(typeof verifiedFlow.age.expiresAt, "number");
  assert.deepEqual(verifiedFlow.delivery.route, {
    locality: "Denver",
    deliveryDay: "Friday",
    orderCutoff: "Thursday 5 PM",
    deliveryFeeAmount: 500,
    currency: "usd"
  });

  const checkoutResponse = await callApi(worker, env, "/api/v1/checkout/sessions", {
    method: "POST",
    cookie,
    headers: { "Idempotency-Key": "checkout-integration-key-0001" },
    body: { mode: "one_time", items: [{ sku: "SKU-1", quantity: 2 }] }
  });
  const checkoutText = await checkoutResponse.text();
  assert.equal(checkoutResponse.status, 201, checkoutText);
  const checkout = JSON.parse(checkoutText);
  assert.equal(checkout.url, "https://checkout.stripe.com/c/pay/cs_test_checkout123");
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 8);

  const stripeEvent = JSON.stringify({
    id: "evt_checkout123",
    type: "checkout.session.completed",
    livemode: false,
    data: { object: { id: "cs_test_checkout123" } }
  });
  const stripeSignature = await timedSignature(stripeEvent, env.PAYMENT_WEBHOOK_SECRET);
  const pendingTasks = [];
  const stripeWebhook = await worker.fetch(new Request(`${ORIGIN}/api/v1/webhooks/stripe`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Stripe-Signature": stripeSignature },
    body: stripeEvent
  }), env, testContext(pendingTasks));
  const stripeWebhookText = await stripeWebhook.text();
  assert.equal(stripeWebhook.status, 200, stripeWebhookText);
  await Promise.all(pendingTasks);

  const duplicateWebhook = await worker.fetch(new Request(`${ORIGIN}/api/v1/webhooks/stripe`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Stripe-Signature": stripeSignature },
    body: stripeEvent
  }), env, testContext());
  assert.equal(duplicateWebhook.status, 200);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders").get().count, 1);
  assert.equal(native.prepare("SELECT status FROM checkout_attempts").get().status, "paid");
  assert.equal(native.prepare("SELECT status FROM inventory_reservations").get().status, "consumed");
  assert.equal(native.prepare("SELECT payload_cipher FROM verification_grants WHERE kind = 'delivery'").get().payload_cipher, null);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM fulfillment_claims").get().count, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM commerce_outbox WHERE status = 'sent'").get().count, 2);
  assert.deepEqual(
    providerState.emails.map((email) => email.template).sort(),
    ["snooze-operator-new-order", "snooze-order-confirmation"]
  );
  const customerConfirmation = providerState.emails.find((email) => email.template === "snooze-order-confirmation");
  assert.equal(customerConfirmation.email, "ada@example.com");
  assert.equal(customerConfirmation.items[0].quantity, 2);
  assert.equal(customerConfirmation.totals.totalAmount, 2720);
  const operatorAlert = providerState.emails.find((email) => email.template === "snooze-operator-new-order");
  assert.equal(operatorAlert.email, "operations@example.com");
  assert.equal(operatorAlert.serviceZip, "80202");

  const orderResponse = await callApi(worker, env, `/api/v1/orders/status?session_id=${encodeURIComponent("cs_test_checkout123")}`, { method: "GET", cookie });
  assert.equal(orderResponse.status, 200);
  const order = await orderResponse.json();
  assert.equal(order.paymentStatus, "confirmed");
  assert.equal(order.orderStatus, "paid_pending_review");
  assert.equal(order.deliveryStatus, "pending");
  assert.equal(order.totals.totalAmount, 2720);
  assert.equal(order.items[0].quantity, 2);

  const unauthorizedOperations = await callApi(worker, env, "/api/v1/internal/orders", { method: "GET" });
  assert.equal(unauthorizedOperations.status, 401);
  const operatorHeaders = { Authorization: `Bearer ${env.OPS_API_TOKEN}` };
  const operationsList = await callApi(worker, env, "/api/v1/internal/orders", { method: "GET", headers: operatorHeaders });
  assert.equal(operationsList.status, 200);
  const listed = await operationsList.json();
  assert.equal(listed.orders.length, 1);
  const orderId = listed.orders[0].id;
  const deliveryId = listed.orders[0].deliveryId;

  const operationsDetail = await callApi(worker, env, `/api/v1/internal/orders/${orderId}`, { method: "GET", headers: operatorHeaders });
  assert.equal(operationsDetail.status, 200);
  const detail = await operationsDetail.json();
  assert.deepEqual(detail.recipient, { name: "Ada Lovelace", email: "ada@example.com", phone: "+13035550199" });
  assert.equal(detail.address.postalCode, "80202");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = ? AND action = 'operations.order_viewed'").get(orderId).count, 1);

  native.prepare("UPDATE compliance_controls SET approved = 0 WHERE control = 'delivery_permit'").run();
  const blockedSchedule = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/transitions`, {
    method: "POST",
    headers: operatorHeaders,
    body: { action: "schedule", employeeRef: "employee_7", scheduledAt: now + 60 * 60 * 1000 }
  });
  assert.equal(blockedSchedule.status, 409);
  assert.equal((await blockedSchedule.json()).error, "delivery_controls_inactive");
  native.prepare("UPDATE compliance_controls SET approved = 1 WHERE control = 'delivery_permit'").run();

  const schedule = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/transitions`, {
    method: "POST",
    headers: operatorHeaders,
    body: { action: "schedule", employeeRef: "employee_7", scheduledAt: now + 60 * 60 * 1000 }
  });
  assert.equal(schedule.status, 200, await schedule.clone().text());
  const start = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/transitions`, {
    method: "POST",
    headers: operatorHeaders,
    body: { action: "start", employeeRef: "employee_7" }
  });
  assert.equal(start.status, 200, await start.clone().text());
  const delivered = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/transitions`, {
    method: "POST",
    headers: operatorHeaders,
    body: {
      action: "delivered",
      employeeRef: "employee_7",
      idTypeChecked: "driver_license",
      recipientAgeConfirmed: true,
      addressConfirmed: true
    }
  });
  assert.equal(delivered.status, 200, await delivered.clone().text());
  assert.equal(native.prepare("SELECT status FROM orders WHERE id = ?").get(orderId).status, "delivered");
  assert.equal(native.prepare("SELECT id_type_checked FROM deliveries WHERE id = ?").get(deliveryId).id_type_checked, "driver_license");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = ? AND action LIKE 'delivery.%'").get(orderId).count, 3);
  assert.throws(
    () => native.prepare("UPDATE deliveries SET status = 'scheduled', updated_at = ? WHERE id = ?").run(Date.now(), deliveryId),
    /delivery_status_transition_invalid/
  );
  const deliveredOrderResponse = await callApi(worker, env, `/api/v1/orders/status?session_id=${encodeURIComponent("cs_test_checkout123")}`, { method: "GET", cookie });
  assert.equal((await deliveredOrderResponse.json()).orderStatus, "delivered");
});

function seedCommerce(database, now) {
  const through = now + 45 * 24 * 60 * 60 * 1000;
  database.prepare(`
    UPDATE site_settings
    SET privacy_policy_version = 'privacy-2026-08-02', terms_version = 'terms-2026-08-02', updated_at = ?
    WHERE id = 1
  `).run(now);
  database.prepare(`
    INSERT INTO retail_locations VALUES ('location_1', 'Snooze Supply', 'active', 'license_ref', ?, 'permit_ref', ?, ?, ?)
  `).run(through, through, now, now);
  database.prepare(`
    INSERT INTO delivery_zones VALUES ('zone_1', 'location_1', '80202', 'Denver', 'zone-v1', 'active', 'Friday', 'Thursday 5 PM', 500, ?, ?, ?, ?)
  `).run(now - 1000, through, now, now);
  const controls = [
    "processor_approval", "state_retail_license", "delivery_permit", "exact_sku_catalog",
    "tax_configuration", "age_verification", "service_zone"
  ];
  const insertControl = database.prepare(`
    INSERT INTO compliance_controls (control, approved, jurisdiction, evidence_ref, approved_at, expires_at, last_reviewed_at, updated_at)
    VALUES (?, 1, 'CO', ?, ?, ?, ?, ?)
  `);
  for (const control of controls) insertControl.run(control, `evidence_${control}`, now - 1000, through, now, now);
  database.prepare(`
    INSERT INTO catalog_skus VALUES (
      'SKU-1', 'Rare Mint', 'Verified Brand', 'Sweden', 'nicotine_pouch', 'Mint', 'Slim', 6, 20, 12, 1,
      'authority_ref', ?, ?, 'distributor_sku', 'txcd_123', ?, ?
    )
  `).run(now, through, now, now);
  database.prepare(`
    INSERT INTO catalog_prices VALUES ('SKU-1', 'stripe', 'one_time', 'price_123ABC', 1000, 'usd', NULL, 1, ?, ?)
  `).run(now, now);
  database.prepare(`
    INSERT INTO inventory_lots VALUES ('lot_1', 'SKU-1', 'LOT-1', 'invoice_ref', 10, 10, ?, ?, ?, ?)
  `).run(now, through, now, now);
}

function providerFetch(state, now) {
  return async (url, options = {}) => {
    const target = String(url);
    if (target === "https://address.example.test/verify") {
      return Response.json({
        verified: true,
        reference: "address_ref_123",
        expiresAt: now + 60 * 60 * 1000,
        normalizedAddress: { line1: "123 Main Street", line2: "4B", city: "Denver", state: "CO", postalCode: "80202", country: "US" }
      });
    }
    if (target === "https://age.example.test/sessions") {
      const request = JSON.parse(options.body);
      state.ageState = request.state;
      return Response.json({ url: "https://age.example.test/verify/session_123", reference: "age_ref_123", expiresAt: now + 20 * 60 * 1000 });
    }
    if (target === "https://email.example.test/send") {
      state.emails.push(JSON.parse(options.body));
      return Response.json({ queued: true });
    }
    if (target.endsWith("/v1/customers")) {
      const form = new URLSearchParams(options.body);
      state.checkoutId = form.get("metadata[checkout_id]");
      state.flowId = form.get("metadata[flow_id]");
      return Response.json({ id: "cus_checkout123" });
    }
    if (target.endsWith("/v1/checkout/sessions")) {
      const form = new URLSearchParams(options.body);
      state.checkoutId = form.get("metadata[checkout_id]");
      state.flowId = form.get("metadata[flow_id]");
      return Response.json({
        id: "cs_test_checkout123",
        url: "https://checkout.stripe.com/c/pay/cs_test_checkout123",
        currency: "usd",
        expires_at: Number(form.get("expires_at"))
      });
    }
    if (target.endsWith("/v1/checkout/sessions/cs_test_checkout123") && options.method === "GET") {
      return Response.json({
        id: "cs_test_checkout123",
        client_reference_id: state.checkoutId,
        metadata: { checkout_id: state.checkoutId, flow_id: state.flowId },
        customer: "cus_checkout123",
        customer_details: { email: "ada@example.com" },
        payment_intent: "pi_checkout123",
        payment_status: "paid",
        mode: "payment",
        status: "complete",
        livemode: false,
        automatic_tax: { enabled: true, status: "complete" },
        currency: "usd",
        amount_subtotal: 2500,
        amount_total: 2720,
        total_details: { amount_discount: 0, amount_tax: 220 }
      });
    }
    throw new Error(`Unexpected provider request: ${options.method || "GET"} ${target}`);
  };
}

async function callApi(targetWorker, env, path, options) {
  const headers = new Headers(options.headers || {});
  headers.set("Origin", ORIGIN);
  headers.set("Sec-Fetch-Site", "same-origin");
  headers.set("CF-Connecting-IP", "203.0.113.10");
  if (options.cookie) headers.set("Cookie", options.cookie);
  const hasBody = options.body !== undefined && options.method !== "GET";
  if (hasBody) headers.set("Content-Type", "application/json");
  const request = new Request(`${ORIGIN}${path}`, {
    method: options.method,
    headers,
    body: hasBody ? JSON.stringify(options.body) : undefined
  });
  return targetWorker.fetch(request, env, testContext());
}

function testContext(pendingTasks) {
  return {
    waitUntil(promise) {
      if (pendingTasks) pendingTasks.push(promise);
    }
  };
}

async function timedSignature(payload, secret) {
  const timestamp = Math.floor(Date.now() / 1000);
  return `t=${timestamp},v1=${await hmacText(`${timestamp}.${payload}`, secret)}`;
}
