import assert from "node:assert/strict";
import test from "node:test";
import worker from "../worker/index.js";
import { hmacText } from "../worker/lib.js";
import { createMigratedD1 } from "./helpers/d1.js";
import { POLICY_RELEASE } from "../worker/policy-release.js";
import { REQUIRED_STRIPE_WEBHOOK_EVENTS } from "../worker/provider-readiness.js";

const ORIGIN = "https://shop.example.com";
const SUBSCRIPTION_TERMS_VERSION = "subscription-2026-08-03";

POLICY_RELEASE.status = "final";
POLICY_RELEASE.sha256 = "a".repeat(64);
POLICY_RELEASE.evidenceRef = `policy-sha256:${POLICY_RELEASE.sha256}`;
POLICY_RELEASE.documents.find((document) => document.kind === "privacy").version = "privacy-2026-08-02";
POLICY_RELEASE.documents.find((document) => document.kind === "terms").version = "terms-2026-08-02";

test("monthly checkout creates a manageable subscription and fulfills one idempotent renewal", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  seedSubscriptionCommerce(native, now);
  const encodedKey = Buffer.alloc(32, 23).toString("base64");
  const env = {
    DB: db,
    LIVE_CHECKOUT_ENABLED: "true",
    SUBSCRIPTIONS_ENABLED: "true",
    PAYMENT_PROVIDER: "stripe",
    PAYMENT_PROVIDER_SECRET: "sk_test_not_real",
    PAYMENT_PROVIDER_API_VERSION: "2025-02-24.acacia",
    PAYMENT_WEBHOOK_SECRET: "whsec_subscription_integration",
    STRIPE_WEBHOOK_ENDPOINT_ID: "we_subscription123",
    PAYMENT_EXPECT_LIVEMODE: "false",
    ALLOW_TEST_CHECKOUT: "true",
    STRIPE_DELIVERY_TAX_CODE: "txcd_99999999",
    STRIPE_BILLING_PORTAL_CONFIGURATION_ID: "bpc_monthly123",
    AGE_VERIFICATION_PROVIDER: "age-test",
    AGE_VERIFICATION_PROVIDER_ENDPOINT: "https://age.example.test/sessions",
    AGE_VERIFICATION_REDIRECT_ORIGINS: "https://age.example.test",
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
    WORKERS_PAID_PLAN_CONFIRMED: "true",
    OPS_API_TOKEN: "operations-token-at-least-32-bytes",
    EMAIL_PROVIDER_ENDPOINT: "https://email.example.test/send",
    EMAIL_PROVIDER_TOKEN: "email-provider-secret",
    OPERATIONS_EMAIL: "operations@example.com",
    PUBLIC_ORIGIN: ORIGIN,
    BUSINESS_NAME: "Snus Supply Test LLC",
    BUSINESS_POSTAL_ADDRESS: "123 Test Street, Denver, CO 80202",
    SUPPORT_EMAIL: "support@snussupply.co",
    REQUIRE_TURNSTILE: "true",
    TURNSTILE_SITE_KEY: "turnstile-site-key",
    TURNSTILE_SECRET_KEY: "turnstile-secret-key",
    POLICY_DOCUMENT_DIGEST: "a".repeat(64),
    SOURCE_RETAIL_LOCATION_ID: "location_1",
    DELIVERY_EMPLOYEE_REFS: "driver-monthly-1"
  };
  const providerState = { emails: [], invoiceReads: 0, failedInvoiceReads: 0, pauseCalls: [], pauseShouldFail: false };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = subscriptionProviderFetch(providerState, now);
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const providerProbeResponse = await callApi(worker, env, "/api/v1/internal/provider-probes/stripe-webhook", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` },
    body: { confirmed: true }
  });
  assert.equal(providerProbeResponse.status, 201, await providerProbeResponse.clone().text());
  const providerProbe = await providerProbeResponse.json();
  assert.equal(providerProbe.probe.ready, false);
  assert.equal(providerProbe.probe.status, "awaiting_signed_event");
  const signedProbeEvent = JSON.stringify({
    id: "evt_subscriptionprobe123",
    type: "payment_intent.succeeded",
    livemode: false,
    data: { object: { id: "pi_subscriptionprobe123" } }
  });
  const signedProbeResponse = await signedStripeWebhook(worker, env, signedProbeEvent, []);
  assert.equal(signedProbeResponse.status, 200, await signedProbeResponse.clone().text());

  const storefrontResponse = await callApi(worker, env, "/api/v1/storefront", { method: "GET" });
  assert.equal(storefrontResponse.status, 200);
  const storefront = await storefrontResponse.json();
  assert.equal(storefront.subscriptions.available, true);
  assert.equal(storefront.subscriptions.termsVersion, SUBSCRIPTION_TERMS_VERSION);
  assert.deepEqual(storefront.products[0].subscription, {
    unitAmount: 900,
    currency: "usd",
    cadenceDays: 30,
    termsVersion: SUBSCRIPTION_TERMS_VERSION
  });

  const flowResponse = await callApi(worker, env, "/api/v1/checkout/flows", { method: "POST", body: { turnstileToken: "turnstile-subscription-token" } });
  assert.equal(flowResponse.status, 201);
  const cookie = flowResponse.headers.get("set-cookie").split(";", 1)[0];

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
  assert.equal(deliveryResponse.status, 201, await deliveryResponse.clone().text());

  const ageResponse = await callApi(worker, env, "/api/v1/checkout/age-grants", {
    method: "POST",
    cookie,
    body: {
      mode: "subscription",
      items: [{ sku: "SKU-1", quantity: 1 }],
      recurringConsent: true,
      subscriptionTermsVersion: SUBSCRIPTION_TERMS_VERSION
    }
  });
  assert.equal(ageResponse.status, 201, await ageResponse.clone().text());
  const ageEvent = JSON.stringify({
    providerRef: "age_ref_subscription123",
    state: providerState.ageState,
    status: "verified",
    over21: true,
    verifiedAt: now,
    expiresAt: now + 60 * 60 * 1000
  });
  const ageWebhook = await worker.fetch(new Request(`${ORIGIN}/api/v1/webhooks/age-verification`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Snus-Signature": await timedSignature(ageEvent, env.AGE_VERIFICATION_WEBHOOK_SECRET)
    },
    body: ageEvent
  }), env, testContext());
  assert.equal(ageWebhook.status, 200, await ageWebhook.clone().text());

  const checkoutResponse = await callApi(worker, env, "/api/v1/checkout/sessions", {
    method: "POST",
    cookie,
    headers: { "Idempotency-Key": "subscription-integration-key-0001" },
    body: {
      mode: "subscription",
      items: [{ sku: "SKU-1", quantity: 1 }],
      recurringConsent: true,
      subscriptionTermsVersion: SUBSCRIPTION_TERMS_VERSION
    }
  });
  const checkoutText = await checkoutResponse.text();
  assert.equal(checkoutResponse.status, 201, checkoutText);
  assert.equal(JSON.parse(checkoutText).url, "https://checkout.stripe.com/c/pay/cs_test_monthly123");
  assert.equal(providerState.checkoutForm.get("mode"), "subscription");
  assert.equal(providerState.checkoutForm.get("submit_type"), "subscribe");
  assert.equal(providerState.checkoutForm.get("line_items[0][price]"), "price_recurringABC");
  assert.equal(providerState.checkoutForm.get("line_items[1][price]"), "price_deliveryMonthly");
  assert.equal(providerState.checkoutForm.get("subscription_data[metadata][terms_version]"), SUBSCRIPTION_TERMS_VERSION);
  const attempt = native.prepare(`
    SELECT id, flow_id, recurring_consent_at, subscription_terms_version
    FROM checkout_attempts
  `).get();
  assert.ok(attempt.recurring_consent_at > 0);
  assert.equal(attempt.subscription_terms_version, SUBSCRIPTION_TERMS_VERSION);
  assert.deepEqual({ ...native.prepare(`
    SELECT subject_ref, purpose, policy_version FROM consents WHERE purpose = 'recurring_charge'
  `).get() }, {
    subject_ref: attempt.flow_id,
    purpose: "recurring_charge",
    policy_version: SUBSCRIPTION_TERMS_VERSION
  });

  native.prepare("UPDATE inventory_lots SET quantity_available = 0 WHERE id = 'lot_1'").run();
  const reservedOwnerStorefrontResponse = await callApi(worker, env, "/api/v1/storefront", { method: "GET", cookie });
  const reservedOwnerStorefront = await reservedOwnerStorefrontResponse.json();
  assert.equal(reservedOwnerStorefront.commerce.available, true);
  assert.equal(reservedOwnerStorefront.subscriptions.available, true);
  assert.equal(reservedOwnerStorefront.products.length, 1);
  assert.equal(reservedOwnerStorefront.products[0].maxQuantity, 1);
  assert.deepEqual(reservedOwnerStorefront.products[0].subscription, {
    unitAmount: 900,
    currency: "usd",
    cadenceDays: 30,
    termsVersion: SUBSCRIPTION_TERMS_VERSION
  });
  const reservedAnonymousStorefrontResponse = await callApi(worker, env, "/api/v1/storefront", { method: "GET" });
  const reservedAnonymousStorefront = await reservedAnonymousStorefrontResponse.json();
  assert.equal(reservedAnonymousStorefront.commerce.available, false);
  assert.equal(reservedAnonymousStorefront.subscriptions.available, false);
  assert.deepEqual(reservedAnonymousStorefront.products, []);
  native.prepare("UPDATE inventory_lots SET quantity_available = 9 WHERE id = 'lot_1'").run();

  const checkoutEvent = JSON.stringify({
    id: "evt_monthlycheckout123",
    type: "checkout.session.completed",
    livemode: false,
    data: { object: { id: "cs_test_monthly123" } }
  });
  const initialTasks = [];
  const checkoutWebhook = await signedStripeWebhook(worker, env, checkoutEvent, initialTasks);
  assert.equal(checkoutWebhook.status, 200, await checkoutWebhook.clone().text());
  await Promise.all(initialTasks);

  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM subscriptions").get().count, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders").get().count, 1);
  assert.equal(native.prepare("SELECT provider_payment_ref FROM orders").get().provider_payment_ref, "pi_initial123");
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 9);
  const confirmation = providerState.emails.find((email) => email.template === "snus-order-confirmation");
  assert.equal(confirmation.mode, "subscription");
  assert.equal(confirmation.cadenceDays, 30);
  const manageUrl = new URL(confirmation.manageUrl);
  assert.equal(manageUrl.origin, ORIGIN);
  const manageToken = new URLSearchParams(manageUrl.hash.slice(1)).get("token");
  assert.match(manageToken, /^[A-Za-z0-9_-]{40,100}$/);

  const initialInvoiceEvent = JSON.stringify({
    id: "evt_initialinvoicepaid123",
    type: "invoice.paid",
    livemode: false,
    data: { object: { id: "in_initial123" } }
  });
  const initialInvoiceWebhook = await signedStripeWebhook(worker, env, initialInvoiceEvent, []);
  assert.equal(initialInvoiceWebhook.status, 200, await initialInvoiceWebhook.clone().text());
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders").get().count, 1);
  assert.ok(native.prepare("SELECT next_charge_at FROM subscriptions").get().next_charge_at > now);

  const unrelatedInvoiceEvent = JSON.stringify({
    id: "evt_unrelatedinvoicepaid123",
    type: "invoice.paid",
    livemode: false,
    data: { object: { id: "in_manual123" } }
  });
  const unrelatedInvoiceWebhook = await signedStripeWebhook(worker, env, unrelatedInvoiceEvent, []);
  assert.equal(unrelatedInvoiceWebhook.status, 200, await unrelatedInvoiceWebhook.clone().text());
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders").get().count, 1);
  assert.deepEqual({ ...native.prepare(`
    SELECT status, error_code FROM payment_events WHERE provider = 'stripe' AND event_id = 'evt_unrelatedinvoicepaid123'
  `).get() }, { status: "ignored", error_code: "invoice_billing_reason_manual" });

  const statusResponse = await callApi(worker, env, "/api/v1/subscriptions/status", {
    method: "POST",
    body: { token: manageToken }
  });
  assert.equal(statusResponse.status, 200, await statusResponse.clone().text());
  const status = await statusResponse.json();
  assert.equal(status.status, "active");
  assert.equal(status.cadenceDays, 30);
  assert.equal(status.items.length, 1);
  assert.deepEqual(status.items[0], {
    sku: "SKU-1",
    product_name: "77 Watermelon Ice Strong",
    quantity: 1,
    unit_amount: 900
  });
  assert.equal(status.latestOrder.status, "paid_pending_review");

  const portalResponse = await callApi(worker, env, "/api/v1/subscriptions/portal", {
    method: "POST",
    body: { token: manageToken }
  });
  assert.equal(portalResponse.status, 201, await portalResponse.clone().text());
  assert.deepEqual(await portalResponse.json(), { url: "https://billing.stripe.com/p/session/bps_monthly123" });
  assert.equal(providerState.portalForm.get("customer"), "cus_monthly123");
  assert.equal(providerState.portalForm.get("configuration"), "bpc_monthly123");
  const portalReturn = new URL(providerState.portalForm.get("return_url"));
  assert.equal(new URLSearchParams(portalReturn.hash.slice(1)).get("token"), manageToken);

  native.prepare("UPDATE subscription_items SET quantity = 2 WHERE sku = 'SKU-1'").run();
  native.prepare("UPDATE inventory_lots SET quantity_available = 1 WHERE id = 'lot_1'").run();
  native.prepare(`
    INSERT INTO inventory_lots (
      id, sku, lot_code, supplier_invoice_ref, quantity_received, quantity_available,
      received_at, expires_at, created_at, updated_at
    ) VALUES ('lot_2', 'SKU-1', 'LOT-2', 'invoice_ref_2', 1, 1, ?, ?, ?, ?)
  `).run(now + 1000, now + 30 * 24 * 60 * 60 * 1000, now, now);
  native.prepare(`
    INSERT INTO inventory_lot_receipts (
      id, idempotency_key, payload_digest, lot_id, supplier_invoice_ref, evidence_ref,
      quantity_invoiced, quantity_counted, quantity_accepted, quantity_rejected, variance_reason,
      actor_ref, occurred_at, recorded_at
    ) VALUES (
      'receipt_2', 'inventory-receipt-subscription-0002',
      'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      'lot_2', 'invoice_ref_2', 'receiving-record-subscription-0002', 1, 1, 1, 0, NULL,
      'operator:route-desk', ?, ?
    )
  `).run(now + 1000, now + 1000);

  const renewalEvent = JSON.stringify({
    id: "evt_invoicepaidmonthly123",
    type: "invoice.paid",
    livemode: false,
    data: { object: { id: "in_renewal123" } }
  });
  const renewalTasks = [];
  const renewalWebhook = await signedStripeWebhook(worker, env, renewalEvent, renewalTasks);
  assert.equal(renewalWebhook.status, 200, await renewalWebhook.clone().text());
  await Promise.all(renewalTasks);

  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders").get().count, 2);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders WHERE subscription_id IS NOT NULL").get().count, 2);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM subscription_inventory_allocations").get().count, 2);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM order_items").get().count, 3);
  assert.deepEqual({ ...native.prepare(`
    SELECT status, event_id FROM subscription_renewal_claims WHERE provider_invoice_ref = 'in_renewal123'
  `).get() }, { status: "fulfilled", event_id: "evt_invoicepaidmonthly123" });
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 0);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_2'").get().quantity_available, 0);
  const renewalConfirmation = providerState.emails.filter((email) => email.template === "snus-order-confirmation").at(-1);
  assert.equal(renewalConfirmation.items.length, 1);
  assert.equal(renewalConfirmation.items[0].quantity, 2);
  const renewalStatusUrl = new URL(renewalConfirmation.statusUrl);
  const renewalStatusToken = new URLSearchParams(renewalStatusUrl.hash.slice(1)).get("token");
  const renewalStatusResponse = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET",
    headers: { Authorization: `Bearer ${renewalStatusToken}` }
  });
  assert.equal(renewalStatusResponse.status, 200, await renewalStatusResponse.clone().text());
  const renewalStatus = await renewalStatusResponse.json();
  assert.equal(renewalStatus.mode, "subscription_renewal");
  assert.equal(renewalStatus.referenceType, "order");
  assert.equal(renewalStatus.financialState, "final");
  assert.equal(renewalStatus.items.reduce((sum, item) => sum + Number(item.quantity), 0), 2);
  assert.equal(providerState.invoiceReads, 1);

  const replay = await signedStripeWebhook(worker, env, renewalEvent, []);
  assert.equal(replay.status, 200, await replay.clone().text());
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders").get().count, 2);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM subscription_inventory_allocations").get().count, 2);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 0);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_2'").get().quantity_available, 0);
  assert.equal(providerState.invoiceReads, 1);

  const operationsResponse = await callApi(worker, env, "/api/v1/internal/orders", {
    method: "GET",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` }
  });
  assert.equal(operationsResponse.status, 200, await operationsResponse.clone().text());
  const operations = await operationsResponse.json();
  assert.deepEqual(operations.orders.map((order) => order.orderSource).sort(), ["subscription_initial", "subscription_renewal"]);
  const renewalOrder = operations.orders.find((order) => order.orderSource === "subscription_renewal");
  assert.ok(renewalOrder?.deliveryId);
  const renewalDetailResponse = await callApi(worker, env, `/api/v1/internal/orders/${renewalOrder.id}`, {
    method: "GET",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` }
  });
  assert.equal(renewalDetailResponse.status, 200, await renewalDetailResponse.clone().text());
  assert.equal((await renewalDetailResponse.json()).orderSource, "subscription_renewal");
  const renewalPartialRefundEvent = JSON.stringify({
    id: "evt_renewalpartialrefund123",
    type: "charge.refunded",
    livemode: false,
    data: {
      object: {
        id: "ch_renewalpartialrefund123",
        payment_intent: "pi_renewal123",
        amount: 2484,
        amount_refunded: 300,
        refunded: false,
        currency: "usd"
      }
    }
  });
  const renewalPartialRefund = await signedStripeWebhook(worker, env, renewalPartialRefundEvent, []);
  assert.equal(renewalPartialRefund.status, 200, await renewalPartialRefund.clone().text());
  const renewalFinancialState = native.prepare("SELECT checkout_id, status, refunded_amount FROM orders WHERE id = ?").get(renewalOrder.id);
  assert.equal(renewalFinancialState.checkout_id, null);
  assert.equal(renewalFinancialState.status, "paid_pending_review");
  assert.equal(renewalFinancialState.refunded_amount, 300);
  assert.equal(native.prepare("SELECT status FROM deliveries WHERE id = ?").get(renewalOrder.deliveryId).status, "pending");
  const financialExceptionsResponse = await callApi(worker, env, "/api/v1/internal/orders?status=refunded&refunded=partial", {
    method: "GET",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` }
  });
  assert.equal(financialExceptionsResponse.status, 200, await financialExceptionsResponse.clone().text());
  const financialExceptions = await financialExceptionsResponse.json();
  assert.equal(financialExceptions.orders[0].id, renewalOrder.id);
  assert.equal(financialExceptions.orders[0].refundedAmount, 300);
  const scheduleResponse = await callApi(worker, env, `/api/v1/internal/deliveries/${renewalOrder.deliveryId}/transitions`, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` },
    body: { action: "schedule", employeeRef: "driver-monthly-1", scheduledAt: Date.now() + 60 * 60 * 1000 }
  });
  assert.equal(scheduleResponse.status, 400, await scheduleResponse.clone().text());
  assert.equal((await scheduleResponse.json()).error, "route_slot_required");
  assert.equal(native.prepare("SELECT status FROM deliveries WHERE id = ?").get(renewalOrder.deliveryId).status, "pending");

  const failedInvoiceEvent = JSON.stringify({
    id: "evt_invoicepaymentfailed123",
    type: "invoice.payment_failed",
    livemode: false,
    data: { object: { id: "in_failed123" } }
  });
  const failedWebhook = await signedStripeWebhook(worker, env, failedInvoiceEvent, []);
  assert.equal(failedWebhook.status, 200, await failedWebhook.clone().text());
  assert.equal(native.prepare("SELECT status FROM subscriptions").get().status, "past_due");
  assert.deepEqual({ ...native.prepare(`
    SELECT status, error_code FROM payment_events
    WHERE provider = 'stripe' AND event_id = 'evt_invoicepaymentfailed123'
  `).get() }, { status: "processed", error_code: "invoice_payment_failed" });
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders").get().count, 2);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM subscription_inventory_allocations").get().count, 2);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 0);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_2'").get().quantity_available, 0);
  assert.equal(providerState.failedInvoiceReads, 1);

  const failedReplay = await signedStripeWebhook(worker, env, failedInvoiceEvent, []);
  assert.equal(failedReplay.status, 200, await failedReplay.clone().text());
  assert.equal(native.prepare("SELECT status FROM subscriptions").get().status, "past_due");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders").get().count, 2);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM subscription_inventory_allocations").get().count, 2);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 0);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_2'").get().quantity_available, 0);
  assert.equal(providerState.failedInvoiceReads, 1);

  const staleFailureEvent = JSON.stringify({
    id: "evt_stalefailure123",
    type: "invoice.payment_failed",
    livemode: false,
    data: { object: { id: "in_stalefailed123" } }
  });
  const staleFailureWebhook = await signedStripeWebhook(worker, env, staleFailureEvent, []);
  assert.equal(staleFailureWebhook.status, 200, await staleFailureWebhook.clone().text());
  assert.equal(native.prepare("SELECT status FROM subscriptions").get().status, "active");
  assert.deepEqual({ ...native.prepare(`
    SELECT status, error_code FROM payment_events WHERE provider = 'stripe' AND event_id = 'evt_stalefailure123'
  `).get() }, { status: "processed", error_code: "invoice_failure_reconciled_active" });

  const paidExceptionEvent = JSON.stringify({
    id: "evt_paidexception123",
    type: "invoice.paid",
    livemode: false,
    data: { object: { id: "in_exception123" } }
  });
  const paidExceptionTasks = [];
  const paidExceptionWebhook = await signedStripeWebhook(worker, env, paidExceptionEvent, paidExceptionTasks);
  assert.equal(paidExceptionWebhook.status, 200, await paidExceptionWebhook.clone().text());
  await Promise.all(paidExceptionTasks);
  assert.equal(native.prepare("SELECT status FROM subscriptions").get().status, "paused");
  assert.equal(native.prepare("SELECT next_charge_at FROM subscriptions").get().next_charge_at, null);
  assert.deepEqual({ ...native.prepare(`
    SELECT status, error_code FROM subscription_renewal_claims WHERE provider_invoice_ref = 'in_exception123'
  `).get() }, { status: "paid_exception", error_code: "subscription_inventory_unavailable" });
  assert.equal(providerState.pauseCalls[0], "renewal-paid-exception:in_exception123");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders").get().count, 3);
  const renewalExceptionOrder = native.prepare(`
    SELECT id, status, payment_amount_authority, payment_breakdown_authority, total_amount FROM orders WHERE provider_invoice_ref = 'in_exception123'
  `).get();
  assert.deepEqual({
    status: renewalExceptionOrder.status,
    payment_amount_authority: renewalExceptionOrder.payment_amount_authority,
    payment_breakdown_authority: renewalExceptionOrder.payment_breakdown_authority,
    total_amount: renewalExceptionOrder.total_amount
  }, { status: "paid_exception", payment_amount_authority: "provider_reported", payment_breakdown_authority: "unavailable", total_amount: 2484 });
  assert.equal(native.prepare("SELECT status FROM deliveries WHERE order_id = ?").get(renewalExceptionOrder.id).status, "cancelled");
  const renewalExceptionNotice = providerState.emails.find((email) => email.template === "snus-order-paid-exception");
  assert.equal(renewalExceptionNotice.email, "ada@example.com");
  assert.match(renewalExceptionNotice.statusUrl, /^https:\/\/shop\.example\.com\/order-confirmation\.html\?ref=SS-[A-F0-9]{12}#token=ost_/);
  const renewalExceptionToken = new URLSearchParams(new URL(renewalExceptionNotice.statusUrl).hash.slice(1)).get("token");
  const renewalExceptionStatus = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET",
    headers: { Authorization: `Bearer ${renewalExceptionToken}` }
  });
  assert.equal(renewalExceptionStatus.status, 200, await renewalExceptionStatus.clone().text());
  const renewalExceptionPublic = await renewalExceptionStatus.json();
  assert.equal(renewalExceptionPublic.mode, "subscription_renewal");
  assert.equal(renewalExceptionPublic.paymentStatus, "paid_exception");
  assert.equal(renewalExceptionPublic.totals.reportedChargedAmount, 2484);

  const exceptionReadinessResponse = await callApi(worker, env, "/api/v1/internal/readiness", {
    method: "GET",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` }
  });
  assert.equal(exceptionReadinessResponse.status, 200, await exceptionReadinessResponse.clone().text());
  const exceptionReadiness = await exceptionReadinessResponse.json();
  assert.equal(exceptionReadiness.summary.paidExceptions, 1);
  assert.match(exceptionReadiness.checks.find((check) => check.id === "paid_exceptions").detail, /1 orders, 0 renewals/);
  const exceptionOperationsResponse = await callApi(worker, env, `/api/v1/internal/orders/${renewalExceptionOrder.id}`, {
    method: "GET",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` }
  });
  assert.equal(exceptionOperationsResponse.status, 200, await exceptionOperationsResponse.clone().text());
  const exceptionOperations = await exceptionOperationsResponse.json();
  assert.equal(exceptionOperations.totals.breakdownAvailable, false);
  assert.equal(exceptionOperations.totals.breakdownAuthority, "unavailable");
  assert.equal(exceptionOperations.totals.subtotalAmount, null);
  assert.equal(exceptionOperations.totals.deliveryAmount, null);
  assert.equal(exceptionOperations.totals.taxAmount, null);

  const exceptionPartialRefundEvent = JSON.stringify({
    id: "evt_exceptionpartialrefund123",
    type: "charge.refunded",
    livemode: false,
    data: { object: {
      id: "ch_exceptionpartialrefund123",
      payment_intent: "pi_exception123",
      amount: 2484,
      amount_refunded: 400,
      refunded: false,
      currency: "usd"
    } }
  });
  const exceptionPartialRefund = await signedStripeWebhook(worker, env, exceptionPartialRefundEvent, []);
  assert.equal(exceptionPartialRefund.status, 200, await exceptionPartialRefund.clone().text());
  assert.deepEqual({ ...native.prepare(`
    SELECT financial_status, refunded_amount FROM subscription_renewal_claims WHERE provider_invoice_ref = 'in_exception123'
  `).get() }, { financial_status: "partially_refunded", refunded_amount: 400 });
  const partialExceptionStatus = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET",
    headers: { Authorization: `Bearer ${renewalExceptionToken}` }
  });
  assert.equal(partialExceptionStatus.status, 200, await partialExceptionStatus.clone().text());
  const partialException = await partialExceptionStatus.json();
  assert.equal(partialException.financialState, "exception");
  assert.equal(partialException.paymentStatus, "paid_exception");
  assert.equal(partialException.totals.refundedAmount, 400);
  assert.equal(partialException.totals.netPaidAmount, 2084);

  const exceptionRefundEvent = JSON.stringify({
    id: "evt_exceptionrefund123",
    type: "charge.refunded",
    livemode: false,
    data: { object: {
      id: "ch_exceptionrefund123",
      payment_intent: "pi_exception123",
      amount: 2484,
      amount_refunded: 2484,
      refunded: true,
      currency: "usd"
    } }
  });
  const exceptionRefund = await signedStripeWebhook(worker, env, exceptionRefundEvent, []);
  assert.equal(exceptionRefund.status, 200, await exceptionRefund.clone().text());
  assert.deepEqual({ ...native.prepare(`
    SELECT financial_status, refunded_amount FROM subscription_renewal_claims WHERE provider_invoice_ref = 'in_exception123'
  `).get() }, { financial_status: "refunded", refunded_amount: 2484 });
  assert.deepEqual({ ...native.prepare(`
    SELECT status, refunded_amount FROM orders WHERE provider_invoice_ref = 'in_exception123'
  `).get() }, { status: "refunded", refunded_amount: 2484 });

  const exceptionDisputeClosedEvent = JSON.stringify({
    id: "evt_exceptiondisputeclosed123",
    type: "charge.dispute.closed",
    livemode: false,
    data: { object: {
      id: "du_exceptionclosed123",
      charge: "ch_exceptionclosed123",
      payment_intent: "pi_exception123",
      status: "won"
    } }
  });
  const exceptionDisputeClosed = await signedStripeWebhook(worker, env, exceptionDisputeClosedEvent, []);
  assert.equal(exceptionDisputeClosed.status, 200, await exceptionDisputeClosed.clone().text());
  assert.equal(native.prepare(`
    SELECT financial_status FROM subscription_renewal_claims WHERE provider_invoice_ref = 'in_exception123'
  `).get().financial_status, "resolved");
  assert.equal(native.prepare(`
    SELECT status FROM orders WHERE provider_invoice_ref = 'in_exception123'
  `).get().status, "refunded");

  const pauseRetryEvent = JSON.stringify({
    id: "evt_pauseretry123",
    type: "invoice.paid",
    livemode: false,
    data: { object: { id: "in_pauseretry123" } }
  });
  providerState.pauseShouldFail = true;
  const failedPauseWebhook = await signedStripeWebhook(worker, env, pauseRetryEvent, []);
  assert.ok(failedPauseWebhook.status >= 500, await failedPauseWebhook.clone().text());
  assert.equal(native.prepare("SELECT status FROM payment_events WHERE event_id = 'evt_pauseretry123'").get().status, "failed");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM subscription_renewal_claims WHERE provider_invoice_ref = 'in_pauseretry123'").get().count, 0);

  providerState.pauseShouldFail = false;
  const successfulPauseRetryTasks = [];
  const successfulPauseRetry = await signedStripeWebhook(worker, env, pauseRetryEvent, successfulPauseRetryTasks);
  assert.equal(successfulPauseRetry.status, 200, await successfulPauseRetry.clone().text());
  await Promise.all(successfulPauseRetryTasks);
  assert.equal(native.prepare("SELECT status FROM payment_events WHERE event_id = 'evt_pauseretry123'").get().status, "processed");
  assert.equal(native.prepare("SELECT status FROM subscription_renewal_claims WHERE provider_invoice_ref = 'in_pauseretry123'").get().status, "paid_exception");
  assert.equal(providerState.pauseCalls.at(-2), "renewal-paid-exception:in_pauseretry123");
  assert.equal(providerState.pauseCalls.at(-1), "renewal-paid-exception:in_pauseretry123");

  const renewalFullRefundEvent = JSON.stringify({
    id: "evt_renewalfullrefund123",
    type: "charge.refunded",
    livemode: false,
    data: { object: {
      id: "ch_renewalfullrefund123",
      payment_intent: "pi_renewal123",
      amount: 2484,
      amount_refunded: 2484,
      refunded: true,
      currency: "usd"
    } }
  });
  const renewalFullRefund = await signedStripeWebhook(worker, env, renewalFullRefundEvent, []);
  assert.equal(renewalFullRefund.status, 200, await renewalFullRefund.clone().text());
  assert.deepEqual({ ...native.prepare("SELECT status, refunded_amount FROM orders WHERE id = ?").get(renewalOrder.id) }, {
    status: "refunded",
    refunded_amount: 2484
  });
  const subscription = native.prepare("SELECT id, status, next_charge_at FROM subscriptions").get();
  assert.equal(subscription.status, "paused");
  assert.equal(subscription.next_charge_at, null);
  assert.equal(providerState.pauseCalls.at(-1), `financial-hold:full-refund:${subscription.id}`);
});

function seedSubscriptionCommerce(database, now) {
  const through = now + 45 * 24 * 60 * 60 * 1000;
  database.prepare(`
    INSERT INTO maintenance_state (id, status, started_at, completed_at, last_success_at, last_error_code, updated_at)
    VALUES (1, 'succeeded', ?, ?, ?, NULL, ?)
  `).run(now, now, now, now);
  database.prepare(`
    UPDATE site_settings
    SET privacy_policy_version = 'privacy-2026-08-02', terms_version = 'terms-2026-08-02',
      subscription_terms_version = ?, commerce_paused = 0, updated_at = ?
    WHERE id = 1
  `).run(SUBSCRIPTION_TERMS_VERSION, now);
  database.prepare(`
    INSERT INTO retail_locations (
      id, display_name, status, license_ref, license_expires_at,
      delivery_permit_ref, delivery_permit_expires_at, created_at, updated_at
    ) VALUES ('location_1', 'Snus Supply', 'active', 'license_ref', ?, 'permit_ref', ?, ?, ?)
  `).run(through, through, now, now);
  database.prepare(`
    INSERT INTO delivery_zones (
      id, retail_location_id, postal_code, locality, zone_version, status,
      delivery_day, order_cutoff, delivery_fee_amount, effective_at, expires_at,
      created_at, updated_at, subscription_delivery_price_ref
    ) VALUES ('zone_1', 'location_1', '80202', 'Denver', 'zone-v1', 'active',
      'Friday', 'Thursday 5 PM', 500, ?, ?, ?, ?, 'price_deliveryMonthly')
  `).run(now - 1000, through, now, now);
  database.prepare(`
    INSERT INTO delivery_route_slots (
      id, zone_id, starts_at, ends_at, cutoff_at, stop_capacity, status,
      assigned_employee_ref, evidence_ref, idempotency_key, created_at, updated_at
    ) VALUES ('route_slot_1', 'zone_1', ?, ?, ?, 20, 'open', 'driver-monthly-1',
      'route_evidence_1', 'subscription-route-slot-0001', ?, ?)
  `).run(now + 2 * 24 * 60 * 60 * 1000, now + 2 * 24 * 60 * 60 * 1000 + 3 * 60 * 60 * 1000, now + 24 * 60 * 60 * 1000, now, now);
  const controls = [
    "final_policies", "processor_approval", "state_retail_license", "delivery_permit", "exact_sku_catalog", "product_media_rights",
    "tax_configuration", "age_verification", "service_zone", "notification_delivery", "subscription_approval"
  ];
  const insertControl = database.prepare(`
    INSERT INTO compliance_controls (
      control, approved, jurisdiction, evidence_ref, approved_at, expires_at, last_reviewed_at, updated_at
    ) VALUES (?, 1, 'CO', ?, ?, ?, ?, ?)
  `);
  for (const control of controls) insertControl.run(
    control,
    control === "final_policies" ? `policy-sha256:${"a".repeat(64)}` : `evidence_${control}`,
    now - 1000,
    through,
    now,
    now
  );
  database.prepare(`
    INSERT INTO catalog_skus (
      sku, display_name, brand, country_of_manufacture, product_class, flavor, format,
      strength_mg, pouches_per_can, max_quantity, active, marketing_authority_ref,
      authority_checked_at, authority_review_expires_at, distributor_sku, tax_class, created_at, updated_at,
      product_media_ref, product_media_review_expires_at
    ) VALUES (
      'SKU-1', '77 Watermelon Ice Strong', '77', 'Poland', 'nicotine_pouch', 'Watermelon', 'Slim',
      10.4, 20, 12, 1, 'authority_ref', ?, ?, '773020', 'txcd_123', ?, ?,
      'media_rights_77_watermelon', ?
    )
  `).run(now, through, now, now, through);
  database.prepare(`
    INSERT INTO catalog_prices (
      sku, provider, mode, price_ref, unit_amount, currency, tax_rate_ref, active, created_at, updated_at
    ) VALUES ('SKU-1', 'stripe', 'one_time', 'price_oneTimeABC', 1000, 'usd', NULL, 1, ?, ?)
  `).run(now, now);
  database.prepare(`
    INSERT INTO catalog_prices (
      sku, provider, mode, price_ref, unit_amount, currency, tax_rate_ref, active, created_at, updated_at
    ) VALUES ('SKU-1', 'stripe', 'subscription', 'price_recurringABC', 900, 'usd', NULL, 1, ?, ?)
  `).run(now, now);
  database.prepare(`
    INSERT INTO inventory_lots (
      id, sku, lot_code, supplier_invoice_ref, quantity_received, quantity_available,
      received_at, expires_at, created_at, updated_at
    ) VALUES ('lot_1', 'SKU-1', 'LOT-1', 'invoice_ref', 10, 10, ?, ?, ?, ?)
  `).run(now, through, now, now);
  database.prepare(`
    INSERT INTO inventory_lot_receipts (
      id, idempotency_key, payload_digest, lot_id, supplier_invoice_ref, evidence_ref,
      quantity_invoiced, quantity_counted, quantity_accepted, quantity_rejected, variance_reason,
      actor_ref, occurred_at, recorded_at
    ) VALUES (
      'receipt_1', 'inventory-receipt-subscription-0001',
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      'lot_1', 'invoice_ref', 'receiving-record-subscription-0001', 10, 10, 10, 0, NULL,
      'operator:route-desk', ?, ?
    )
  `).run(now, now);
}

function subscriptionProviderFetch(state, now) {
  return async (url, options = {}) => {
    const target = String(url);
    if (target.endsWith("/v1/webhook_endpoints/we_subscription123") && options.method === "GET") {
      return Response.json({
        id: "we_subscription123",
        object: "webhook_endpoint",
        status: "enabled",
        url: `${ORIGIN}/api/v1/webhooks/stripe`,
        api_version: "2025-02-24.acacia",
        livemode: false,
        enabled_events: [...REQUIRED_STRIPE_WEBHOOK_EVENTS]
      });
    }
    if (target === "https://challenges.cloudflare.com/turnstile/v0/siteverify") {
      return Response.json({ success: true, action: "checkout_flow", hostname: "shop.example.com" });
    }
    if (target === "https://address.example.test/verify") {
      return Response.json({
        verified: true,
        reference: "address_ref_subscription123",
        expiresAt: now + 60 * 60 * 1000,
        normalizedAddress: {
          line1: "123 Main Street",
          line2: "4B",
          city: "Denver",
          state: "CO",
          postalCode: "80202",
          country: "US"
        }
      });
    }
    if (target === "https://age.example.test/sessions") {
      const request = JSON.parse(options.body);
      state.ageState = request.state;
      return Response.json({
        url: "https://age.example.test/verify/session_monthly123",
        reference: "age_ref_subscription123",
        expiresAt: now + 20 * 60 * 1000
      });
    }
    if (target === "https://email.example.test/send") {
      state.emails.push(JSON.parse(options.body));
      return Response.json({ queued: true });
    }
    if (target.endsWith("/v1/prices/price_recurringABC")) {
      return Response.json({
        id: "price_recurringABC",
        active: true,
        currency: "usd",
        type: "recurring",
        recurring: { interval: "month", interval_count: 1 },
        unit_amount: 900,
        product: "prod_rareMint"
      });
    }
    if (target.endsWith("/v1/prices/price_deliveryMonthly")) {
      return Response.json({
        id: "price_deliveryMonthly",
        active: true,
        currency: "usd",
        type: "recurring",
        recurring: { interval: "month", interval_count: 1 },
        unit_amount: 500,
        product: "prod_delivery"
      });
    }
    if (target.endsWith("/v1/customers")) {
      const form = new URLSearchParams(options.body);
      state.checkoutId = form.get("metadata[checkout_id]");
      state.flowId = form.get("metadata[flow_id]");
      return Response.json({ id: "cus_monthly123" });
    }
    if (target.endsWith("/v1/checkout/sessions")) {
      state.checkoutForm = new URLSearchParams(options.body);
      return Response.json({
        id: "cs_test_monthly123",
        url: "https://checkout.stripe.com/c/pay/cs_test_monthly123",
        currency: "usd",
        expires_at: Number(state.checkoutForm.get("expires_at"))
      });
    }
    if (target.endsWith("/v1/checkout/sessions/cs_test_monthly123") && options.method === "GET") {
      return Response.json({
        id: "cs_test_monthly123",
        client_reference_id: state.checkoutId,
        metadata: { checkout_id: state.checkoutId, flow_id: state.flowId },
        customer: "cus_monthly123",
        customer_details: { email: "ada@example.com" },
        subscription: "sub_monthly123",
        invoice: "in_initial123",
        payment_intent: null,
        payment_status: "paid",
        mode: "subscription",
        status: "complete",
        livemode: false,
        automatic_tax: { enabled: true, status: "complete" },
        currency: "usd",
        amount_subtotal: 1400,
        amount_total: 1512,
        total_details: { amount_discount: 0, amount_tax: 112 }
      });
    }
    if (target.endsWith("/v1/billing_portal/sessions")) {
      state.portalForm = new URLSearchParams(options.body);
      return Response.json({
        id: "bps_monthly123",
        url: "https://billing.stripe.com/p/session/bps_monthly123"
      });
    }
    if (target.includes("/v1/invoices/in_renewal123?")) {
      state.invoiceReads += 1;
      const nextPeriodEnd = Math.floor((now + 30 * 24 * 60 * 60 * 1000) / 1000);
      return Response.json({
        id: "in_renewal123",
        billing_reason: "subscription_cycle",
        status: "paid",
        paid: true,
        currency: "usd",
        livemode: false,
        automatic_tax: { enabled: true, status: "complete" },
        subscription: "sub_monthly123",
        customer: "cus_monthly123",
        payment_intent: "pi_renewal123",
        subtotal: 2300,
        total: 2484,
        total_discount_amounts: [],
        total_tax_amounts: [{ amount: 184 }],
        lines: {
          data: [
            { price: { id: "price_recurringABC" }, quantity: 2, period: { end: nextPeriodEnd } },
            { price: { id: "price_deliveryMonthly" }, quantity: 1, period: { end: nextPeriodEnd } }
          ]
        }
      });
    }
    if (target.includes("/v1/invoices/in_initial123?")) {
      const nextPeriodEnd = Math.floor((now + 30 * 24 * 60 * 60 * 1000) / 1000);
      return Response.json({
        id: "in_initial123",
        billing_reason: "subscription_create",
        status: "paid",
        paid: true,
        currency: "usd",
        livemode: false,
        automatic_tax: { enabled: true, status: "complete" },
        subscription: "sub_monthly123",
        customer: "cus_monthly123",
        payment_intent: "pi_initial123",
        subtotal: 1400,
        total: 1512,
        lines: { data: [{ id: "il_initial123", period: { end: nextPeriodEnd } }] }
      });
    }
    if (target.includes("/v1/invoices/in_manual123?")) {
      return Response.json({
        id: "in_manual123",
        billing_reason: "manual",
        status: "paid",
        paid: true,
        currency: "usd",
        livemode: false,
        automatic_tax: { enabled: true, status: "complete" },
        subscription: "sub_monthly123",
        customer: "cus_monthly123",
        payment_intent: "pi_manual123",
        subtotal: 100,
        total: 100,
        lines: { data: [] }
      });
    }
    if (target.includes("/v1/invoices/in_failed123?")) {
      state.failedInvoiceReads += 1;
      state.providerSubscriptionStatus = "past_due";
      return Response.json({
        id: "in_failed123",
        billing_reason: "subscription_cycle",
        status: "open",
        paid: false,
        currency: "usd",
        livemode: false,
        automatic_tax: { enabled: true, status: "complete" },
        subscription: "sub_monthly123",
        customer: "cus_monthly123",
        payment_intent: null,
        subtotal: 1400,
        total: 1512,
        lines: { data: [] }
      });
    }
    if (target.includes("/v1/invoices/in_stalefailed123?")) {
      state.providerSubscriptionStatus = "active";
      return Response.json({
        id: "in_stalefailed123",
        billing_reason: "subscription_cycle",
        status: "open",
        paid: false,
        currency: "usd",
        livemode: false,
        subscription: "sub_monthly123",
        customer: "cus_monthly123",
        payment_intent: null,
        subtotal: 2300,
        total: 2484,
        lines: { data: [] }
      });
    }
    if (target.includes("/v1/invoices/in_exception123?") || target.includes("/v1/invoices/in_pauseretry123?")) {
      const invoiceId = target.includes("in_exception123") ? "in_exception123" : "in_pauseretry123";
      state.providerSubscriptionStatus = "active";
      const nextPeriodEnd = Math.floor((now + 30 * 24 * 60 * 60 * 1000) / 1000);
      return Response.json({
        id: invoiceId,
        billing_reason: "subscription_cycle",
        status: "paid",
        paid: true,
        currency: "usd",
        livemode: false,
        automatic_tax: { enabled: true, status: "complete" },
        subscription: "sub_monthly123",
        customer: "cus_monthly123",
        payment_intent: invoiceId === "in_exception123" ? "pi_exception123" : "pi_pauseretry123",
        subtotal: 2300,
        total: 2484,
        total_discount_amounts: [],
        total_tax_amounts: [{ amount: 184 }],
        lines: {
          data: [
            { price: { id: "price_recurringABC" }, quantity: 2, period: { end: nextPeriodEnd } },
            { price: { id: "price_deliveryMonthly" }, quantity: 1, period: { end: nextPeriodEnd } }
          ]
        }
      });
    }
    if (target.endsWith("/v1/subscriptions/sub_monthly123") && options.method === "POST") {
      state.pauseCalls.push(options.headers["Idempotency-Key"]);
      if (state.pauseShouldFail) return Response.json({ error: { type: "api_error" } }, { status: 500 });
      state.providerSubscriptionStatus = "active";
      return Response.json({
        id: "sub_monthly123",
        customer: "cus_monthly123",
        status: "active",
        livemode: false,
        current_period_end: Math.floor((now + 30 * 24 * 60 * 60 * 1000) / 1000),
        cancel_at: null,
        cancel_at_period_end: false,
        pause_collection: { behavior: "void" }
      });
    }
    if (target.endsWith("/v1/subscriptions/sub_monthly123") && options.method === "GET") {
      return Response.json({
        id: "sub_monthly123",
        customer: "cus_monthly123",
        status: state.providerSubscriptionStatus || "active",
        livemode: false,
        current_period_end: Math.floor((now + 30 * 24 * 60 * 60 * 1000) / 1000),
        cancel_at: null,
        cancel_at_period_end: false,
        pause_collection: null
      });
    }
    if (target.endsWith("/v1/charges/ch_exceptionclosed123") && options.method === "GET") {
      return Response.json({
        id: "ch_exceptionclosed123",
        payment_intent: "pi_exception123",
        livemode: false
      });
    }
    throw new Error(`Unexpected provider request: ${options.method || "GET"} ${target}`);
  };
}

async function callApi(targetWorker, env, path, options) {
  const headers = new Headers(options.headers || {});
  headers.set("Origin", ORIGIN);
  headers.set("Sec-Fetch-Site", "same-origin");
  headers.set("CF-Connecting-IP", "203.0.113.77");
  if (options.cookie) headers.set("Cookie", options.cookie);
  const hasBody = options.body !== undefined && options.method !== "GET";
  if (hasBody) headers.set("Content-Type", "application/json");
  return targetWorker.fetch(new Request(`${ORIGIN}${path}`, {
    method: options.method,
    headers,
    body: hasBody ? JSON.stringify(options.body) : undefined
  }), env, testContext());
}

async function signedStripeWebhook(targetWorker, env, payload, pendingTasks) {
  return targetWorker.fetch(new Request(`${ORIGIN}/api/v1/webhooks/stripe`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Stripe-Signature": await timedSignature(payload, env.PAYMENT_WEBHOOK_SECRET)
    },
    body: payload
  }), env, testContext(pendingTasks));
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
