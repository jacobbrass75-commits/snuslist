import assert from "node:assert/strict";
import test from "node:test";
import worker from "../worker/index.js";
import { hmac, hmacText } from "../worker/lib.js";
import { processCommerceOutbox } from "../worker/notifications.js";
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
    PII_LOOKUP_HMAC_KEY: encodedKey,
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
  const memberInvite = await hmac("subscription-member-invite", encodedKey);
  const marketingConsentVersion = native.prepare("SELECT marketing_consent_version FROM site_settings WHERE id = 1").get().marketing_consent_version;
  native.prepare(`
    INSERT INTO waitlist_members (
      id, email_lookup_hmac, lookup_key_version, pii_aad_version, pii_key_version,
      email_cipher, email_iv, postal_code, lanes_json, cadence,
      invite_code_hmac, invite_campaign_id, invite_issued_at, invite_expires_at,
      age_attested_at, consent_version, consent_at, unsubscribe_token_hash,
      confirmed_at, status, created_at, updated_at
    ) VALUES (
      'member_subscription', ?, 1, 1, 1, 'cipher', 'iv', '80302', '["mint"]', 'monthly',
      ?, 'subscription-test-campaign', ?, ?, ?, ?, ?, 'unsubscribe-subscription-member',
      ?, 'active', ?, ?
    )
  `).run(
    await hmac("ada@example.com", encodedKey), await hmac(`member-invite:${memberInvite}`, encodedKey),
    now, now + 7 * 24 * 60 * 60 * 1000, now, marketingConsentVersion, now, now, now, now
  );
  const providerState = {
    emails: [], invoiceReads: 0, failedInvoiceReads: 0, guardCalls: [], pauseCalls: [],
    finalizeCalls: 0, payCalls: 0, renewalInvoiceStatus: "draft", pauseShouldFail: false,
    expiringInvoiceStatus: "draft", expiringFinalizeCalls: 0, expiringPayCalls: 0, voidCalls: 0,
    noCapacityInvoiceStatus: "draft", noCapacityVoidCalls: 0, invoiceListCalls: 0,
    cancelInvoiceStatus: "draft", cancelPayCalls: 0, cancelVoidCalls: 0,
    cachedInvoiceStatus: "draft", cachedPayCalls: 0,
    driftInvoiceStatus: "draft", driftPayCalls: 0, driftVoidCalls: 0,
    periodDriftInvoiceStatus: "draft", periodDriftPayCalls: 0, periodDriftVoidCalls: 0,
    cancellationRaceInvoiceStatus: "draft", cancellationRacePayCalls: 0, cancellationRaceVoidCalls: 0,
    providerCancelAt: null, onCancellationRaceOpen: null,
    expireRenewalRouteHold: null, emailIdempotencyKeys: [], loseSubscriptionManageResponseOnce: false
  };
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

  const flowResponse = await callApi(worker, env, "/api/v1/checkout/flows", {
    method: "POST",
    body: { turnstileToken: "turnstile-subscription-token", memberInvite }
  });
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
      city: "Boulder",
      state: "CO",
      postalCode: "80302",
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
      items: [{ sku: "SKU-1", quantity: 2 }],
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
    subjectMatch: true,
    subjectBinding: providerState.ageSubjectBinding,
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
      items: [{ sku: "SKU-1", quantity: 2 }],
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
  assert.equal(providerState.checkoutForm.get("line_items[0][quantity]"), "2");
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
  assert.equal(reservedOwnerStorefront.products[0].maxQuantity, 2);
  assert.deepEqual(reservedOwnerStorefront.products[0].subscription, {
    unitAmount: 900,
    currency: "usd",
    cadenceDays: 30,
    termsVersion: SUBSCRIPTION_TERMS_VERSION
  });
  const reservedAnonymousStorefrontResponse = await callApi(worker, {
    ...env,
    DB: { prepare(sql) { return db.prepare(sql); } }
  }, "/api/v1/storefront", { method: "GET" });
  const reservedAnonymousStorefront = await reservedAnonymousStorefrontResponse.json();
  assert.equal(reservedAnonymousStorefront.commerce.available, false);
  assert.equal(reservedAnonymousStorefront.subscriptions.available, false);
  assert.deepEqual(reservedAnonymousStorefront.products, []);
  native.prepare("UPDATE inventory_lots SET quantity_available = 8 WHERE id = 'lot_1'").run();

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
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 8);
  const collectionGuard = native.prepare("SELECT collection_guarded, collection_guarded_at FROM subscriptions").get();
  assert.equal(collectionGuard.collection_guarded, 1);
  assert.ok(collectionGuard.collection_guarded_at >= now);
  assert.equal(providerState.guardCalls.length, 1);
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
    quantity: 2,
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
  assert.equal(portalReturn.toString(), `${ORIGIN}/subscription.html`);
  assert.equal(portalReturn.hash, "");
  assert.equal(providerState.portalForm.toString().includes(manageToken), false);

  const subscriptionRecord = native.prepare("SELECT id FROM subscriptions").get();
  const initialOrderRecord = native.prepare("SELECT id FROM orders WHERE checkout_id IS NOT NULL").get();
  const operatorHeaders = { Authorization: `Bearer ${env.OPS_API_TOKEN}` };
  const operationsSubscription = await callApi(worker, env, `/api/v1/internal/orders/${initialOrderRecord.id}`, {
    method: "GET", headers: operatorHeaders
  });
  assert.equal(operationsSubscription.status, 200, await operationsSubscription.clone().text());
  const operationsSubscriptionDetail = await operationsSubscription.json();
  assert.equal(operationsSubscriptionDetail.subscription.id, subscriptionRecord.id);
  assert.equal(operationsSubscriptionDetail.subscription.accessState, "active");
  assert.equal(operationsSubscriptionDetail.subscription.reissueAllowed, true);
  assert.doesNotMatch(JSON.stringify(operationsSubscriptionDetail), new RegExp(manageToken));

  providerState.loseSubscriptionManageResponseOnce = true;
  const managementReissueTasks = [];
  const managementReissue = await callApi(worker, env, `/api/v1/internal/subscriptions/${subscriptionRecord.id}/manage-access`, {
    method: "POST", headers: operatorHeaders, body: { action: "reissue" }, pendingTasks: managementReissueTasks
  });
  assert.equal(managementReissue.status, 200, await managementReissue.clone().text());
  assert.equal((await managementReissue.json()).duplicate, false);
  await Promise.all(managementReissueTasks);
  const pendingManagementReissue = native.prepare(`
    SELECT reissue.id, reissue.status, outbox.id AS outbox_id, outbox.status AS outbox_status,
      outbox.last_error_code, outbox.capability_kind
    FROM subscription_manage_token_reissues reissue
    JOIN commerce_outbox outbox ON outbox.capability_token_id = reissue.id
    WHERE reissue.subscription_id = ? AND reissue.status = 'pending'
  `).get(subscriptionRecord.id);
  assert.deepEqual({
    status: pendingManagementReissue.status,
    outbox_status: pendingManagementReissue.outbox_status,
    last_error_code: pendingManagementReissue.last_error_code,
    capability_kind: pendingManagementReissue.capability_kind
  }, {
    status: "pending",
    outbox_status: "pending",
    last_error_code: "email_response_lost_after_acceptance",
    capability_kind: "subscription_manage"
  });
  const managementMessage = providerState.emails.findLast((email) => email.template === "snus-subscription-management-link");
  const replacementManageToken = new URLSearchParams(new URL(managementMessage.manageUrl).hash.slice(1)).get("token");
  assert.match(replacementManageToken, /^smt_[A-Za-z0-9_-]{40,100}$/);
  assert.doesNotMatch(JSON.stringify(native.prepare(`
    SELECT metadata_json FROM audit_events WHERE object_ref = ? AND action LIKE 'subscription.manage_access_%'
  `).all(subscriptionRecord.id)), new RegExp(replacementManageToken));
  const oldManagementBeforeAcceptance = await callApi(worker, env, "/api/v1/subscriptions/status", {
    method: "POST", body: { token: manageToken }
  });
  const candidateBeforeAcceptance = await callApi(worker, env, "/api/v1/subscriptions/status", {
    method: "POST", body: { token: replacementManageToken }
  });
  assert.equal(oldManagementBeforeAcceptance.status, 200);
  assert.equal(candidateBeforeAcceptance.status, 404);
  assert.throws(
    () => native.prepare(`
      UPDATE subscriptions
      SET manage_token_hash = (
          SELECT candidate_token_hash FROM subscription_manage_token_reissues WHERE id = ?
        ),
        manage_token_issued_at = (
          SELECT candidate_issued_at FROM subscription_manage_token_reissues WHERE id = ?
        ),
        manage_token_expires_at = (
          SELECT candidate_expires_at FROM subscription_manage_token_reissues WHERE id = ?
        ),
        manage_token_revoked_at = NULL
      WHERE id = ?
    `).run(
      pendingManagementReissue.id, pendingManagementReissue.id,
      pendingManagementReissue.id, subscriptionRecord.id
    ),
    /subscription_manage_token_swap_unevidenced/
  );
  const emailCallsBeforeDuplicateManagement = providerState.emails.length;
  const duplicateManagementReissue = await callApi(worker, env, `/api/v1/internal/subscriptions/${subscriptionRecord.id}/manage-access`, {
    method: "POST", headers: operatorHeaders, body: { action: "reissue" }
  });
  assert.equal(duplicateManagementReissue.status, 200);
  assert.equal((await duplicateManagementReissue.json()).duplicate, true);
  assert.equal(providerState.emails.length, emailCallsBeforeDuplicateManagement);
  assert.equal(native.prepare(`
    SELECT COUNT(*) AS count FROM subscription_manage_token_reissues
    WHERE subscription_id = ? AND status = 'pending'
  `).get(subscriptionRecord.id).count, 1);

  providerState.loseSubscriptionManageResponseOnce = true;
  native.prepare("UPDATE commerce_outbox SET attempts = 11, next_attempt_at = ? WHERE id = ?")
    .run(Date.now(), pendingManagementReissue.outbox_id);
  await processCommerceOutbox(env, pendingManagementReissue.outbox_id);
  assert.deepEqual({ ...native.prepare(`
    SELECT reissue.status, outbox.status AS outbox_status, outbox.attempts, outbox.last_error_code
    FROM subscription_manage_token_reissues reissue
    JOIN commerce_outbox outbox ON outbox.capability_token_id = reissue.id
    WHERE reissue.id = ?
  `).get(pendingManagementReissue.id) }, {
    status: "pending",
    outbox_status: "failed",
    attempts: 12,
    last_error_code: "email_response_lost_after_acceptance"
  });
  const managementIncident = native.prepare("SELECT metadata_json FROM audit_events WHERE id = ?")
    .get(`notification:terminal:commerce:${pendingManagementReissue.outbox_id}`);
  assert.deepEqual(JSON.parse(managementIncident.metadata_json), {
    queue: "commerce",
    kind: "subscription_manage_link",
    outboxRef: pendingManagementReissue.outbox_id,
    errorCode: "email_response_lost_after_acceptance",
    attempts: 12,
    queuedAt: JSON.parse(managementIncident.metadata_json).queuedAt,
    terminalAt: JSON.parse(managementIncident.metadata_json).terminalAt
  });
  assert.doesNotMatch(managementIncident.metadata_json, new RegExp(`${replacementManageToken}|${pendingManagementReissue.id}`));
  const managementRetry = await callApi(worker, env, `/api/v1/internal/notifications/commerce/${pendingManagementReissue.outbox_id}/retry`, {
    method: "POST", headers: operatorHeaders
  });
  assert.equal(managementRetry.status, 200, await managementRetry.clone().text());
  await processCommerceOutbox(env, pendingManagementReissue.outbox_id);
  const managementProviderKeys = providerState.emailIdempotencyKeys.slice(-2);
  assert.equal(managementProviderKeys[0], managementProviderKeys[1]);
  assert.deepEqual({ ...native.prepare(`
    SELECT reissue.status, reissue.activated_at, outbox.status AS outbox_status,
      outbox.last_error_code
    FROM subscription_manage_token_reissues reissue
    JOIN commerce_outbox outbox ON outbox.capability_token_id = reissue.id
    WHERE reissue.id = ?
  `).get(pendingManagementReissue.id) }, {
    status: "activated",
    activated_at: native.prepare("SELECT activated_at FROM subscription_manage_token_reissues WHERE id = ?").get(pendingManagementReissue.id).activated_at,
    outbox_status: "sent",
    last_error_code: null
  });
  const managementResolution = native.prepare("SELECT metadata_json FROM audit_events WHERE id = ?")
    .get(`notification:resolution:commerce:${pendingManagementReissue.outbox_id}`);
  assert.equal(JSON.parse(managementResolution.metadata_json).resolution, "provider_accepted");
  assert.doesNotMatch(managementResolution.metadata_json, new RegExp(`${replacementManageToken}|${pendingManagementReissue.id}`));
  const oldManagementAfterAcceptance = await callApi(worker, env, "/api/v1/subscriptions/status", {
    method: "POST", body: { token: manageToken }
  });
  const replacementAfterAcceptance = await callApi(worker, env, "/api/v1/subscriptions/status", {
    method: "POST", body: { token: replacementManageToken }
  });
  assert.equal(oldManagementAfterAcceptance.status, 404);
  assert.equal(replacementAfterAcceptance.status, 200);
  assert.equal(native.prepare(`
    SELECT COUNT(*) AS count FROM audit_events
    WHERE object_ref = ? AND action = 'subscription.manage_access_reissued'
  `).get(subscriptionRecord.id).count, 1);

  providerState.loseSubscriptionManageResponseOnce = true;
  const secondManagementTasks = [];
  const secondManagementReissue = await callApi(worker, env, `/api/v1/internal/subscriptions/${subscriptionRecord.id}/manage-access`, {
    method: "POST", headers: operatorHeaders, body: { action: "reissue" }, pendingTasks: secondManagementTasks
  });
  assert.equal(secondManagementReissue.status, 200, await secondManagementReissue.clone().text());
  await Promise.all(secondManagementTasks);
  const secondCandidate = providerState.emails.findLast((email) => email.template === "snus-subscription-management-link");
  const secondCandidateToken = new URLSearchParams(new URL(secondCandidate.manageUrl).hash.slice(1)).get("token");
  const revokedManagement = await callApi(worker, env, `/api/v1/internal/subscriptions/${subscriptionRecord.id}/manage-access`, {
    method: "POST", headers: operatorHeaders, body: { action: "revoke" }
  });
  assert.equal(revokedManagement.status, 200, await revokedManagement.clone().text());
  assert.equal((await revokedManagement.json()).cancelledPending, 1);
  assert.equal(native.prepare(`
    SELECT COUNT(*) AS count FROM subscription_manage_token_reissues
    WHERE subscription_id = ? AND status = 'pending'
  `).get(subscriptionRecord.id).count, 0);
  assert.deepEqual({ ...native.prepare(`
    SELECT reissue.status AS reissue_status, outbox.status AS outbox_status,
      outbox.last_error_code
    FROM subscription_manage_token_reissues reissue
    JOIN commerce_outbox outbox ON outbox.capability_token_id = reissue.id
    WHERE reissue.subscription_id = ?
    ORDER BY reissue.created_at DESC LIMIT 1
  `).get(subscriptionRecord.id) }, {
    reissue_status: "revoked",
    outbox_status: "cancelled",
    last_error_code: "subscription_manage_reissue_revoked"
  });
  assert.equal(native.prepare(`
    SELECT COUNT(*) AS count FROM commerce_outbox
    WHERE kind = 'subscription_manage_link' AND status = 'failed'
  `).get().count, 0);
  const replacementAfterRevocation = await callApi(worker, env, "/api/v1/subscriptions/status", {
    method: "POST", body: { token: replacementManageToken }
  });
  const candidateAfterRevocation = await callApi(worker, env, "/api/v1/subscriptions/status", {
    method: "POST", body: { token: secondCandidateToken }
  });
  assert.equal(replacementAfterRevocation.status, 404);
  assert.equal(candidateAfterRevocation.status, 404);
  native.prepare("UPDATE subscriptions SET status = 'cancelled', updated_at = ? WHERE id = ?")
    .run(Date.now(), subscriptionRecord.id);
  const cancelledManagementReissue = await callApi(worker, env, `/api/v1/internal/subscriptions/${subscriptionRecord.id}/manage-access`, {
    method: "POST", headers: operatorHeaders, body: { action: "reissue" }
  });
  assert.equal(cancelledManagementReissue.status, 409);
  assert.equal((await cancelledManagementReissue.json()).error, "subscription_manage_reissue_forbidden");
  native.prepare("UPDATE subscriptions SET status = 'active', updated_at = ? WHERE id = ?")
    .run(Date.now(), subscriptionRecord.id);

  assert.throws(
    () => native.prepare("UPDATE subscription_items SET quantity = 3 WHERE sku = 'SKU-1'").run(),
    /subscription_item_update_forbidden/
  );
  assert.throws(() => native.prepare(`
    INSERT INTO subscription_renewal_attempts (
      id, provider_invoice_ref, subscription_id, created_event_id, billing_period_start, billing_period_end,
      route_slot_id, policy_evidence_ref, manifest_digest, subtotal_amount, delivery_amount, amount_total,
      currency, provider_payment_ref, status, finalize_idempotency_key, pay_idempotency_key,
      void_idempotency_key, lease_until, attempts, processed_at, created_at, updated_at
    ) VALUES (
      'invalid_paid_attempt', 'in_invalidpaid123', (SELECT id FROM subscriptions), 'evt_invalidpaid123', 1, 2,
      NULL, 'policy-invalid', ?, 0, 0, 0, 'usd', 'pi_invalidpaid123', 'paid',
      'renewal:in_invalidpaid123:finalize', 'renewal:in_invalidpaid123:pay',
      'renewal:in_invalidpaid123:void', NULL, 0, 1, 1, 1
    )
  `).run("d".repeat(64)), /subscription_renewal_attempt_insert_invalid/);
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

  providerState.expireRenewalRouteHold = () => native.prepare(`
    UPDATE delivery_route_reservations SET status = 'expired', updated_at = ?
    WHERE renewal_attempt_id = (
      SELECT id FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_routeexpired123'
    ) AND status = 'held'
  `).run(Date.now());
  const cutoffRaceEvent = JSON.stringify({
    id: "evt_invoicecreatedrouteexpired123",
    type: "invoice.created",
    livemode: false,
    data: { object: { id: "in_routeexpired123" } }
  });
  const cutoffRaceWebhook = await signedStripeWebhook(worker, env, cutoffRaceEvent, []);
  assert.equal(cutoffRaceWebhook.status, 200, await cutoffRaceWebhook.clone().text());
  assert.equal(native.prepare(`
    SELECT status FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_routeexpired123'
  `).get().status, "voided");
  assert.equal(native.prepare(`
    SELECT COUNT(*) AS count FROM subscription_renewal_inventory_reservations
    WHERE renewal_attempt_id = (SELECT id FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_routeexpired123')
      AND status = 'released'
  `).get().count, 2);
  assert.equal(native.prepare(`
    SELECT status FROM delivery_route_reservations
    WHERE renewal_attempt_id = (SELECT id FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_routeexpired123')
  `).get().status, "expired");
  assert.equal(providerState.expiringFinalizeCalls, 1);
  assert.equal(providerState.expiringPayCalls, 0);
  assert.equal(providerState.voidCalls, 1);
  assert.equal(native.prepare("SELECT SUM(quantity_available) AS quantity FROM inventory_lots").get().quantity, 2);

  native.prepare("UPDATE subscriptions SET next_charge_at = ?").run(Date.now() - 1);
  const renewalCreatedTasks = [];
  const renewalCreatedWebhook = await callApi(worker, env, "/api/v1/internal/maintenance", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` },
    pendingTasks: renewalCreatedTasks
  });
  assert.equal(renewalCreatedWebhook.status, 200, await renewalCreatedWebhook.clone().text());
  await Promise.all(renewalCreatedTasks);
  assert.equal(providerState.invoiceListCalls, 1);
  assert.deepEqual({ ...native.prepare(`
    SELECT status, route_slot_id, provider_payment_ref FROM subscription_renewal_attempts
    WHERE provider_invoice_ref = 'in_renewal123'
  `).get() }, { status: "fulfilled", route_slot_id: "route_slot_1", provider_payment_ref: "pi_renewal123" });
  assert.equal(native.prepare(`
    SELECT COUNT(*) AS count FROM subscription_renewal_inventory_reservations
    WHERE renewal_attempt_id = (SELECT id FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_renewal123')
      AND status = 'consumed'
  `).get().count, 2);
  assert.equal(native.prepare(`
    SELECT COUNT(*) AS count FROM delivery_route_reservations
    WHERE renewal_attempt_id = (SELECT id FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_renewal123')
      AND status = 'confirmed'
  `).get().count, 1);
  assert.equal(providerState.finalizeCalls, 1);
  assert.equal(providerState.payCalls, 1);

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
  `).get() }, { status: "fulfilled", event_id: "discovery:in_renewal123" });
  assert.equal(native.prepare(`
    SELECT status FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_renewal123'
  `).get().status, "fulfilled");
  assert.equal(native.prepare(`
    SELECT COUNT(*) AS count FROM subscription_renewal_inventory_reservations
    WHERE renewal_attempt_id = (SELECT id FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_renewal123')
      AND status = 'consumed'
  `).get().count, 2);
  assert.equal(native.prepare(`
    SELECT status FROM delivery_route_reservations
    WHERE renewal_attempt_id = (SELECT id FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_renewal123')
  `).get().status, "confirmed");
  assert.throws(() => native.prepare(`
    UPDATE subscription_renewal_inventory_reservations SET status = 'released', released_at = ?
    WHERE renewal_attempt_id = (SELECT id FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_renewal123')
  `).run(Date.now()), /subscription_inventory_transition_invalid/);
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
  assert.equal(providerState.invoiceReads, 4);

  const noCapacityEvent = JSON.stringify({
    id: "evt_invoicecreatednocapacity123",
    type: "invoice.created",
    livemode: false,
    data: { object: { id: "in_nocapacity123" } }
  });
  const payCallsBeforeNoCapacity = providerState.payCalls;
  const noCapacityWebhook = await signedStripeWebhook(worker, env, noCapacityEvent, []);
  assert.equal(noCapacityWebhook.status, 200, await noCapacityWebhook.clone().text());
  assert.equal(providerState.payCalls, payCallsBeforeNoCapacity);
  assert.deepEqual({ ...native.prepare(`
    SELECT status, route_slot_id, last_error_code FROM subscription_renewal_attempts
    WHERE provider_invoice_ref = 'in_nocapacity123'
  `).get() }, {
    status: "voided", route_slot_id: null, last_error_code: "subscription_route_capacity_unavailable"
  });
  assert.equal(providerState.noCapacityVoidCalls, 1);

  const replay = await signedStripeWebhook(worker, env, renewalEvent, []);
  assert.equal(replay.status, 200, await replay.clone().text());
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders").get().count, 2);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM subscription_inventory_allocations").get().count, 2);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 0);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_2'").get().quantity_available, 0);
  assert.equal(providerState.invoiceReads, 4);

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
    body: {
      action: "schedule",
      employeeRef: "driver-monthly-1",
      scheduledAt: Date.now() + 60 * 60 * 1000,
      nonEventConfirmed: true,
      nonEventEvidenceRef: "test-subscription-non-event-review-0001"
    }
  });
  assert.equal(scheduleResponse.status, 200, await scheduleResponse.clone().text());
  assert.equal(native.prepare("SELECT status FROM deliveries WHERE id = ?").get(renewalOrder.deliveryId).status, "scheduled");

  native.prepare(`
    INSERT INTO delivery_route_slots (
      id, zone_id, starts_at, ends_at, cutoff_at, stop_capacity, status,
      assigned_employee_ref, evidence_ref, idempotency_key, created_at, updated_at,
      employee_eligibility_id, retail_license_evidence_id, delivery_permit_evidence_id
    ) VALUES ('route_slot_2', 'zone_1', ?, ?, ?, 1, 'open', 'driver-monthly-1',
      'route_evidence_2', 'subscription-route-slot-0002', ?, ?,
      'subscription_employee_driver_monthly_1_v1', 'subscription_location_1_retail_license_v1',
      'subscription_location_1_delivery_permit_v1')
  `).run(now + 3 * 24 * 60 * 60 * 1000, now + 3 * 24 * 60 * 60 * 1000 + 3 * 60 * 60 * 1000, now + 2 * 24 * 60 * 60 * 1000, now, now);
  native.prepare(`
    INSERT INTO inventory_lots (
      id, sku, lot_code, supplier_invoice_ref, quantity_received, quantity_available,
      received_at, expires_at, created_at, updated_at
    ) VALUES ('lot_3', 'SKU-1', 'LOT-3', 'invoice_ref_3', 2, 2, ?, ?, ?, ?)
  `).run(now + 2000, now + 40 * 24 * 60 * 60 * 1000, now, now);
  native.prepare(`
    INSERT INTO inventory_lot_receipts (
      id, idempotency_key, payload_digest, lot_id, supplier_invoice_ref, evidence_ref,
      quantity_invoiced, quantity_counted, quantity_accepted, quantity_rejected, variance_reason,
      actor_ref, occurred_at, recorded_at
    ) VALUES (
      'receipt_3', 'inventory-receipt-subscription-0003',
      'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
      'lot_3', 'invoice_ref_3', 'receiving-record-subscription-0003', 2, 2, 2, 0, NULL,
      'operator:route-desk', ?, ?
    )
  `).run(now + 2000, now + 2000);
  const cancelRaceEvent = JSON.stringify({
    id: "evt_invoicecreatedcancelrace123", type: "invoice.created", livemode: false,
    data: { object: { id: "in_cancelrace123" } }
  });
  const cancelRaceWebhook = await signedStripeWebhook(worker, env, cancelRaceEvent, []);
  assert.ok(cancelRaceWebhook.status >= 500, await cancelRaceWebhook.clone().text());
  assert.equal(native.prepare(`
    SELECT status FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_cancelrace123'
  `).get().status, "pay_dispatching");
  assert.equal(providerState.cancelPayCalls, 1);
  providerState.providerSubscriptionStatus = "canceled";
  const cancelledSubscriptionEvent = JSON.stringify({
    id: "evt_subscriptioncancelrace123", type: "customer.subscription.deleted", livemode: false,
    data: { object: { id: "sub_monthly123", customer: "cus_monthly123" } }
  });
  const cancelledSubscriptionWebhook = await signedStripeWebhook(worker, env, cancelledSubscriptionEvent, []);
  assert.equal(cancelledSubscriptionWebhook.status, 200, await cancelledSubscriptionWebhook.clone().text());
  native.prepare(`
    UPDATE subscription_renewal_attempts SET lease_until = ? WHERE provider_invoice_ref = 'in_cancelrace123'
  `).run(Date.now() - 1);
  const cancellationMaintenance = await callApi(worker, env, "/api/v1/internal/maintenance", {
    method: "POST", headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` }
  });
  assert.equal(cancellationMaintenance.status, 200, await cancellationMaintenance.clone().text());
  assert.equal(native.prepare(`
    SELECT status FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_cancelrace123'
  `).get().status, "voided");
  assert.equal(providerState.cancelPayCalls, 1);
  assert.equal(providerState.cancelVoidCalls, 1);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_3'").get().quantity_available, 2);
  assert.equal(native.prepare(`
    SELECT status FROM delivery_route_reservations
    WHERE renewal_attempt_id = (SELECT id FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_cancelrace123')
  `).get().status, "released");

  const failedInvoiceEvent = JSON.stringify({
    id: "evt_invoicepaymentfailed123",
    type: "invoice.payment_failed",
    livemode: false,
    data: { object: { id: "in_failed123" } }
  });
  const failedWebhookTasks = [];
  const failedWebhook = await signedStripeWebhook(worker, env, failedInvoiceEvent, failedWebhookTasks);
  assert.equal(failedWebhook.status, 200, await failedWebhook.clone().text());
  await Promise.all(failedWebhookTasks);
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
  assert.equal(providerState.emails.find((email) => email.template === "snus-subscription-payment-not-collected")?.email, "ada@example.com");

  const failedReplay = await signedStripeWebhook(worker, env, failedInvoiceEvent, []);
  assert.equal(failedReplay.status, 200, await failedReplay.clone().text());
  assert.equal(native.prepare("SELECT status FROM subscriptions").get().status, "past_due");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders").get().count, 2);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM subscription_inventory_allocations").get().count, 2);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 0);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_2'").get().quantity_available, 0);
  assert.equal(providerState.failedInvoiceReads, 1);

  const actionRequiredAfterFailureEvent = JSON.stringify({
    id: "evt_invoiceactionrequired123",
    type: "invoice.payment_action_required",
    livemode: false,
    data: { object: { id: "in_failed123" } }
  });
  const actionRequiredTasks = [];
  const actionRequiredAfterFailure = await signedStripeWebhook(worker, env, actionRequiredAfterFailureEvent, actionRequiredTasks);
  assert.equal(actionRequiredAfterFailure.status, 200, await actionRequiredAfterFailure.clone().text());
  await Promise.all(actionRequiredTasks);
  assert.equal(native.prepare(`
    SELECT COUNT(*) AS count FROM commerce_outbox
    WHERE subject_ref = 'in_failed123' AND kind IN ('subscription_payment_failure', 'operator_subscription_payment_failure')
  `).get().count, 2);
  assert.equal(native.prepare(`
    SELECT status FROM payment_events WHERE provider = 'stripe' AND event_id = 'evt_invoiceactionrequired123'
  `).get().status, "processed");

  const staleFailureEvent = JSON.stringify({
    id: "evt_stalefailure123",
    type: "invoice.payment_failed",
    livemode: false,
    data: { object: { id: "in_stalefailed123" } }
  });
  const staleFailureTasks = [];
  const staleFailureWebhook = await signedStripeWebhook(worker, env, staleFailureEvent, staleFailureTasks);
  assert.equal(staleFailureWebhook.status, 200, await staleFailureWebhook.clone().text());
  await Promise.all(staleFailureTasks);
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
  `).get() }, { status: "paid_exception", error_code: "renewal_precharge_claim_missing" });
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

  native.prepare(`
    UPDATE subscriptions SET status = 'active', collection_guarded = 1,
      collection_guarded_at = ?, next_charge_at = ?, updated_at = ?
  `).run(Date.now(), Date.now() + 30 * 24 * 60 * 60 * 1000, Date.now());
  providerState.providerSubscriptionStatus = "active";
  const driftEvent = JSON.stringify({
    id: "evt_invoicecreateddrift123", type: "invoice.created", livemode: false,
    data: { object: { id: "in_amountdrift123" } }
  });
  const driftWebhook = await signedStripeWebhook(worker, env, driftEvent, []);
  assert.equal(driftWebhook.status, 200, await driftWebhook.clone().text());
  assert.equal(providerState.driftPayCalls, 0);
  assert.equal(providerState.driftVoidCalls, 1);
  assert.deepEqual({ ...native.prepare(`
    SELECT status, last_error_code FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_amountdrift123'
  `).get() }, { status: "voided", last_error_code: "subscription_invoice_amount_mismatch" });
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_3'").get().quantity_available, 2);
  const periodDriftEvent = JSON.stringify({
    id: "evt_invoicecreatedperioddrift123", type: "invoice.created", livemode: false,
    data: { object: { id: "in_perioddrift123" } }
  });
  const periodDriftWebhook = await signedStripeWebhook(worker, env, periodDriftEvent, []);
  assert.equal(periodDriftWebhook.status, 200, await periodDriftWebhook.clone().text());
  assert.equal(providerState.periodDriftPayCalls, 0);
  assert.equal(providerState.periodDriftVoidCalls, 1);
  assert.deepEqual({ ...native.prepare(`
    SELECT status, last_error_code FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_perioddrift123'
  `).get() }, { status: "voided", last_error_code: "subscription_invoice_manifest_mismatch" });
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_3'").get().quantity_available, 2);
  providerState.onCancellationRaceOpen = () => native.prepare("UPDATE subscriptions SET cancel_at = ?").run(now + 30 * 24 * 60 * 60 * 1000);
  const cancellationRaceEvent = JSON.stringify({
    id: "evt_invoicecreatedcancellationrace123", type: "invoice.created", livemode: false,
    data: { object: { id: "in_cancellationrace123" } }
  });
  const cancellationRaceWebhook = await signedStripeWebhook(worker, env, cancellationRaceEvent, []);
  assert.equal(cancellationRaceWebhook.status, 200, await cancellationRaceWebhook.clone().text());
  assert.equal(providerState.cancellationRacePayCalls, 0);
  assert.equal(providerState.cancellationRaceVoidCalls, 1);
  assert.deepEqual({ ...native.prepare(`
    SELECT status, last_error_code FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_cancellationrace123'
  `).get() }, { status: "voided", last_error_code: "subscription_not_guarded" });
  native.prepare("UPDATE subscriptions SET cancel_at = NULL").run();
  providerState.providerCancelAt = null;
  providerState.onCancellationRaceOpen = null;
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_3'").get().quantity_available, 2);
  const cachedPayEvent = JSON.stringify({
    id: "evt_invoicecreatedcachedpay123", type: "invoice.created", livemode: false,
    data: { object: { id: "in_cachedpay123" } }
  });
  const cachedPayWebhook = await signedStripeWebhook(worker, env, cachedPayEvent, []);
  assert.ok(cachedPayWebhook.status >= 500, await cachedPayWebhook.clone().text());
  assert.deepEqual({ ...native.prepare(`
    SELECT status, last_error_code FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_cachedpay123'
  `).get() }, { status: "blocked", last_error_code: "subscription_pay_provider_indeterminate" });
  assert.equal(providerState.cachedPayCalls, 1);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_3'").get().quantity_available, 0);
  providerState.cachedInvoiceStatus = "paid";
  const cachedPayMaintenanceTasks = [];
  const cachedPayMaintenance = await callApi(worker, env, "/api/v1/internal/maintenance", {
    method: "POST", headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` },
    pendingTasks: cachedPayMaintenanceTasks
  });
  assert.equal(cachedPayMaintenance.status, 200, await cachedPayMaintenance.clone().text());
  await Promise.all(cachedPayMaintenanceTasks);
  assert.equal(providerState.cachedPayCalls, 1);
  assert.deepEqual({ ...native.prepare(`
    SELECT status, provider_payment_ref FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_cachedpay123'
  `).get() }, { status: "fulfilled", provider_payment_ref: "in_cachedpay123" });
  assert.deepEqual({ ...native.prepare(`
    SELECT status, provider_payment_ref FROM orders WHERE provider_invoice_ref = 'in_cachedpay123'
  `).get() }, { status: "paid_pending_review", provider_payment_ref: "in_cachedpay123" });
  native.prepare(`
    UPDATE subscription_renewal_attempts SET attempts = 25 WHERE provider_invoice_ref = 'in_cachedpay123'
  `).run();
  assert.equal(native.prepare(`
    SELECT attempts FROM subscription_renewal_attempts WHERE provider_invoice_ref = 'in_cachedpay123'
  `).get().attempts, 25);
  assert.throws(() => native.prepare(`
    UPDATE subscription_renewal_attempts SET provider_payment_ref = 'pi_replaced123'
    WHERE provider_invoice_ref = 'in_cachedpay123'
  `).run(), /subscription_renewal_payment_identity_immutable/);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_3'").get().quantity_available, 0);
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
  seedSubscriptionLocationAuthorityEvidence(database, { locationId: "location_1", now, validThrough: through });
  seedSubscriptionEmployeeEligibility(database, {
    id: "subscription_employee_driver_monthly_1_v1",
    employeeRef: "driver-monthly-1",
    now,
    validThrough: through
  });
  database.prepare(`
    INSERT INTO delivery_zones (
      id, retail_location_id, postal_code, locality, zone_version, status,
      delivery_day, order_cutoff, delivery_fee_amount, effective_at, expires_at,
      created_at, updated_at, subscription_delivery_price_ref
    ) VALUES ('zone_1', 'location_1', '80302', 'Boulder', 'zone-v1', 'active',
      'Friday', 'Thursday 5 PM', 500, ?, ?, ?, ?, 'price_deliveryMonthly')
  `).run(now - 1000, through, now, now);
  database.prepare(`
    INSERT INTO delivery_route_slots (
      id, zone_id, starts_at, ends_at, cutoff_at, stop_capacity, status,
      assigned_employee_ref, evidence_ref, idempotency_key, created_at, updated_at,
      employee_eligibility_id, retail_license_evidence_id, delivery_permit_evidence_id
    ) VALUES ('route_slot_1', 'zone_1', ?, ?, ?, 2, 'open', 'driver-monthly-1',
      'route_evidence_1', 'subscription-route-slot-0001', ?, ?,
      'subscription_employee_driver_monthly_1_v1', 'subscription_location_1_retail_license_v1',
      'subscription_location_1_delivery_permit_v1')
  `).run(now + 2 * 24 * 60 * 60 * 1000, now + 2 * 24 * 60 * 60 * 1000 + 3 * 60 * 60 * 1000, now + 24 * 60 * 60 * 1000, now, now);
  const controls = [
    "final_policies", "processor_approval", "state_retail_license", "delivery_permit", "exact_sku_catalog", "product_media_rights",
    "tax_configuration", "age_verification", "service_zone", "notification_delivery", "delivery_employee_eligibility", "non_event_delivery",
    "subscription_approval"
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
      10.4, 20, 12, 0, 'authority_ref', ?, ?, '773020', 'txcd_123', ?, ?,
      'media_rights_77_watermelon', ?
    )
  `).run(now, through, now, now, through);
  database.prepare(`
    INSERT INTO catalog_authority_reviews (
      id, sku, status, pathway, product_class, brand, exact_product_identity, flavor, format,
      strength_mg, pouches_per_can, official_record_url, official_record_ref, evidence_digest,
      evidence_ref, reviewer_ref, checked_at, next_review_at, supersedes_review_id, created_at
    ) VALUES (
      'authority_review_SKU-1', 'SKU-1', 'confirmed', 'other_counsel_reviewed', 'nicotine_pouch', '77',
      '77 Watermelon Ice Strong test authority fixture', 'Watermelon', 'Slim', 10.4, 20,
      'https://www.fda.gov/test-fixture', 'TEST-ONLY-SKU-1', ?, 'authority_ref', 'role:test-reviewer',
      ?, ?, NULL, ?
    )
  `).run("a".repeat(64), now, through, now);
  database.prepare("UPDATE catalog_skus SET authority_review_id = 'authority_review_SKU-1', active = 1 WHERE sku = 'SKU-1'").run();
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

function seedSubscriptionLocationAuthorityEvidence(database, { locationId, now, validThrough }) {
  database.prepare(`
    INSERT INTO retail_location_authority_reviews (
      id, retail_location_id, authority_kind, authority_ref, evidence_ref,
      reviewer_ref, reviewed_at, valid_from, valid_through, recorded_at
    ) VALUES (?, ?, 'retail_license', 'license_ref', 'test-subscription-retail-license-v1',
      'role:test-reviewer', ?, ?, ?, ?)
  `).run(`subscription_${locationId}_retail_license_v1`, locationId, now, now - 60 * 60 * 1000, validThrough, now);
  database.prepare(`
    INSERT INTO retail_location_authority_reviews (
      id, retail_location_id, authority_kind, authority_ref, evidence_ref,
      reviewer_ref, reviewed_at, valid_from, valid_through, recorded_at
    ) VALUES (?, ?, 'delivery_permit', 'permit_ref', 'test-subscription-delivery-permit-v1',
      'role:test-reviewer', ?, ?, ?, ?)
  `).run(`subscription_${locationId}_delivery_permit_v1`, locationId, now, now - 60 * 60 * 1000, validThrough, now);
}

function seedSubscriptionEmployeeEligibility(database, { id, employeeRef, now, validThrough }) {
  database.prepare(`
    INSERT INTO delivery_employee_eligibility_reviews (
      id, employee_ref, role, age_21_verified_at, evidence_ref,
      reviewer_ref, valid_from, valid_through, recorded_at
    ) VALUES (?, ?, 'employee', ?, ?, 'role:test-reviewer', ?, ?, ?)
  `).run(
    id,
    employeeRef,
    now - 2 * 60 * 60 * 1000,
    `test-subscription-age21-employment-${employeeRef}`,
    now - 60 * 60 * 1000,
    validThrough,
    now
  );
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
          city: "Boulder",
          state: "CO",
          postalCode: "80302",
          country: "US"
        }
      });
    }
    if (target === "https://age.example.test/sessions") {
      const request = JSON.parse(options.body);
      state.ageState = request.state;
      state.ageSubjectBinding = request.subjectBinding;
      assert.equal(request.expectedRecipientName, "Ada Lovelace");
      return Response.json({
        url: "https://age.example.test/verify/session_monthly123",
        reference: "age_ref_subscription123",
        expiresAt: now + 20 * 60 * 1000
      });
    }
    if (target === "https://email.example.test/send") {
      const email = JSON.parse(options.body);
      state.emails.push(email);
      state.emailIdempotencyKeys.push(options.headers["Idempotency-Key"]);
      if (email.template === "snus-subscription-management-link" && state.loseSubscriptionManageResponseOnce) {
        state.loseSubscriptionManageResponseOnce = false;
        const error = new Error("email_response_lost_after_acceptance");
        error.code = "email_response_lost_after_acceptance";
        throw error;
      }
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
        client_reference_id: state.checkoutId,
        metadata: { checkout_id: state.checkoutId, flow_id: state.flowId },
        customer: "cus_monthly123",
        payment_status: "unpaid",
        mode: "subscription",
        status: "open",
        livemode: false,
        automatic_tax: { enabled: true, status: null },
        currency: "usd",
        amount_subtotal: 2300,
        amount_total: 2484,
        total_details: { amount_discount: 0, amount_tax: 184 },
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
        amount_subtotal: 2300,
        amount_total: 2484,
        total_details: { amount_discount: 0, amount_tax: 184 }
      });
    }
    if (target.endsWith("/v1/billing_portal/sessions")) {
      state.portalForm = new URLSearchParams(options.body);
      return Response.json({
        id: "bps_monthly123",
        url: "https://billing.stripe.com/p/session/bps_monthly123"
      });
    }
    if (target.includes("/v1/invoices?") && options.method === "GET") {
      state.invoiceListCalls += 1;
      return Response.json({
        data: [{
          id: "in_renewal123", subscription: "sub_monthly123", customer: "cus_monthly123",
          status: "draft", auto_advance: false, livemode: false, created: Math.floor(now / 1000)
        }],
        has_more: false
      });
    }
    if (target.includes("/v1/invoices/in_renewal123?")) {
      state.invoiceReads += 1;
      const periodStart = Math.floor(now / 1000);
      const nextPeriodEnd = Math.floor((now + 30 * 24 * 60 * 60 * 1000) / 1000);
      return Response.json({
        id: "in_renewal123",
        billing_reason: "subscription_cycle",
        status: state.renewalInvoiceStatus,
        paid: state.renewalInvoiceStatus === "paid",
        auto_advance: false,
        collection_method: "charge_automatically",
        currency: "usd",
        livemode: false,
        automatic_tax: { enabled: true, status: "complete" },
        subscription: "sub_monthly123",
        customer: "cus_monthly123",
        payment_intent: state.renewalInvoiceStatus === "paid" ? "pi_renewal123" : null,
        subtotal: 2300,
        total: 2484,
        amount_due: 2484,
        amount_remaining: state.renewalInvoiceStatus === "paid" ? 0 : 2484,
        amount_paid: state.renewalInvoiceStatus === "paid" ? 2484 : 0,
        starting_balance: 0,
        pre_payment_credit_notes_amount: 0,
        post_payment_credit_notes_amount: 0,
        total_discount_amounts: [],
        total_tax_amounts: [{ amount: 184 }],
        lines: {
          data: [
            { price: { id: "price_recurringABC" }, quantity: 2, period: { start: periodStart, end: nextPeriodEnd } },
            { price: { id: "price_deliveryMonthly" }, quantity: 1, period: { start: periodStart, end: nextPeriodEnd } }
          ]
        }
      });
    }
    if (target.endsWith("/v1/invoices/in_renewal123/finalize") && options.method === "POST") {
      state.finalizeCalls += 1;
      state.renewalInvoiceStatus = "open";
      return Response.json({
        id: "in_renewal123", status: "open", paid: false, auto_advance: false,
        currency: "usd", livemode: false, subscription: "sub_monthly123", customer: "cus_monthly123"
      });
    }
    if (target.endsWith("/v1/invoices/in_renewal123/pay") && options.method === "POST") {
      state.payCalls += 1;
      state.renewalInvoiceStatus = "paid";
      return Response.json({
        id: "in_renewal123", status: "paid", paid: true, auto_advance: false,
        currency: "usd", livemode: false, subscription: "sub_monthly123", customer: "cus_monthly123",
        payment_intent: "pi_renewal123", total: 2484
      });
    }
    if (target.includes("/v1/invoices/in_routeexpired123?")) {
      const periodStart = Math.floor((now + 60 * 60 * 1000) / 1000);
      const periodEnd = Math.floor((now + (30 * 24 + 1) * 60 * 60 * 1000) / 1000);
      return Response.json({
        id: "in_routeexpired123", billing_reason: "subscription_cycle",
        status: state.expiringInvoiceStatus, paid: false, auto_advance: false,
        currency: "usd", livemode: false, automatic_tax: { enabled: true, status: null },
        subscription: "sub_monthly123", customer: "cus_monthly123", payment_intent: null,
        subtotal: 2300, total: 2300, total_discount_amounts: [], total_tax_amounts: [],
        lines: { data: [
          { price: { id: "price_recurringABC" }, quantity: 2, period: { start: periodStart, end: periodEnd } },
          { price: { id: "price_deliveryMonthly" }, quantity: 1, period: { start: periodStart, end: periodEnd } }
        ] }
      });
    }
    if (target.endsWith("/v1/invoices/in_routeexpired123/finalize") && options.method === "POST") {
      state.expiringFinalizeCalls += 1;
      state.expiringInvoiceStatus = "open";
      state.expireRenewalRouteHold?.();
      return Response.json({
        id: "in_routeexpired123", status: "open", paid: false, auto_advance: false,
        currency: "usd", livemode: false, subscription: "sub_monthly123", customer: "cus_monthly123"
      });
    }
    if (target.endsWith("/v1/invoices/in_routeexpired123/pay") && options.method === "POST") {
      state.expiringPayCalls += 1;
      return Response.json({ id: "in_routeexpired123", status: "paid", paid: true });
    }
    if (target.endsWith("/v1/invoices/in_routeexpired123/void") && options.method === "POST") {
      state.voidCalls += 1;
      state.expiringInvoiceStatus = "void";
      return Response.json({ id: "in_routeexpired123", status: "void", paid: false });
    }
    if (target.includes("/v1/invoices/in_cancelrace123?")) {
      const periodStart = Math.floor((now + 3 * 60 * 60 * 1000) / 1000);
      const periodEnd = Math.floor((now + (30 * 24 + 3) * 60 * 60 * 1000) / 1000);
      return Response.json({
        id: "in_cancelrace123", billing_reason: "subscription_cycle", status: state.cancelInvoiceStatus,
        paid: false, auto_advance: false, collection_method: "charge_automatically",
        currency: "usd", livemode: false, automatic_tax: { enabled: true, status: "complete" },
        subscription: "sub_monthly123", customer: "cus_monthly123", payment_intent: null,
        subtotal: 2300, total: 2484, amount_due: 2484, amount_remaining: 2484,
        amount_paid: 0, starting_balance: 0, pre_payment_credit_notes_amount: 0,
        post_payment_credit_notes_amount: 0, total_discount_amounts: [], total_tax_amounts: [{ amount: 184 }],
        lines: { data: [
          { price: { id: "price_recurringABC" }, quantity: 2, period: { start: periodStart, end: periodEnd } },
          { price: { id: "price_deliveryMonthly" }, quantity: 1, period: { start: periodStart, end: periodEnd } }
        ] }
      });
    }
    if (target.endsWith("/v1/invoices/in_cancelrace123/finalize") && options.method === "POST") {
      state.cancelInvoiceStatus = "open";
      return Response.json({ id: "in_cancelrace123", status: "open", paid: false, auto_advance: false });
    }
    if (target.endsWith("/v1/invoices/in_cancelrace123/pay") && options.method === "POST") {
      state.cancelPayCalls += 1;
      throw new Error("simulated payment transport failure");
    }
    if (target.endsWith("/v1/invoices/in_cancelrace123/void") && options.method === "POST") {
      state.cancelVoidCalls += 1;
      state.cancelInvoiceStatus = "void";
      return Response.json({ id: "in_cancelrace123", status: "void", paid: false });
    }
    if (target.includes("/v1/invoices/in_cachedpay123?")) {
      const periodStart = Math.floor((now + 4 * 60 * 60 * 1000) / 1000);
      const periodEnd = Math.floor((now + (30 * 24 + 4) * 60 * 60 * 1000) / 1000);
      const paid = state.cachedInvoiceStatus === "paid";
      return Response.json({
        id: "in_cachedpay123", billing_reason: "subscription_cycle", status: state.cachedInvoiceStatus,
        paid, auto_advance: false, collection_method: "charge_automatically",
        currency: "usd", livemode: false, automatic_tax: { enabled: true, status: "complete" },
        subscription: "sub_monthly123", customer: "cus_monthly123", payment_intent: null,
        subtotal: 2300, total: 2484, amount_due: 2484, amount_remaining: paid ? 0 : 2484,
        amount_paid: paid ? 2484 : 0, starting_balance: 0, pre_payment_credit_notes_amount: 0,
        post_payment_credit_notes_amount: 0, total_discount_amounts: [], total_tax_amounts: [{ amount: 184 }],
        lines: { data: [
          { price: { id: "price_recurringABC" }, quantity: 2, period: { start: periodStart, end: periodEnd } },
          { price: { id: "price_deliveryMonthly" }, quantity: 1, period: { start: periodStart, end: periodEnd } }
        ] }
      });
    }
    if (target.endsWith("/v1/invoices/in_cachedpay123/finalize") && options.method === "POST") {
      state.cachedInvoiceStatus = "open";
      return Response.json({ id: "in_cachedpay123", status: "open", paid: false, auto_advance: false });
    }
    if (target.endsWith("/v1/invoices/in_cachedpay123/pay") && options.method === "POST") {
      state.cachedPayCalls += 1;
      return Response.json({ error: { type: "api_error" } }, { status: 500 });
    }
    if (target.includes("/v1/invoices/in_amountdrift123?")) {
      const periodStart = Math.floor((now + 5 * 60 * 60 * 1000) / 1000);
      const periodEnd = Math.floor((now + (30 * 24 + 5) * 60 * 60 * 1000) / 1000);
      return Response.json({
        id: "in_amountdrift123", billing_reason: "subscription_cycle", status: state.driftInvoiceStatus,
        paid: false, auto_advance: false, collection_method: "charge_automatically",
        currency: "usd", livemode: false, automatic_tax: { enabled: true, status: "complete" },
        subscription: "sub_monthly123", customer: "cus_monthly123", payment_intent: null,
        subtotal: 2300, total: 2384, amount_due: 2384, amount_remaining: 2384,
        amount_paid: 0, starting_balance: 0, pre_payment_credit_notes_amount: 0,
        post_payment_credit_notes_amount: 0, total_discount_amounts: [{ amount: 100 }], total_tax_amounts: [{ amount: 184 }],
        lines: { data: [
          { price: { id: "price_recurringABC" }, quantity: 2, period: { start: periodStart, end: periodEnd } },
          { price: { id: "price_deliveryMonthly" }, quantity: 1, period: { start: periodStart, end: periodEnd } }
        ] }
      });
    }
    if (target.endsWith("/v1/invoices/in_amountdrift123/finalize") && options.method === "POST") {
      state.driftInvoiceStatus = "open";
      return Response.json({ id: "in_amountdrift123", status: "open", paid: false, auto_advance: false });
    }
    if (target.endsWith("/v1/invoices/in_amountdrift123/pay") && options.method === "POST") {
      state.driftPayCalls += 1;
      return Response.json({ id: "in_amountdrift123", status: "paid", paid: true });
    }
    if (target.endsWith("/v1/invoices/in_amountdrift123/void") && options.method === "POST") {
      state.driftVoidCalls += 1;
      state.driftInvoiceStatus = "void";
      return Response.json({ id: "in_amountdrift123", status: "void", paid: false });
    }
    if (target.includes("/v1/invoices/in_perioddrift123?")) {
      const shifted = state.periodDriftInvoiceStatus === "open" ? 60 * 60 : 0;
      const periodStart = Math.floor((now + 6 * 60 * 60 * 1000) / 1000) + shifted;
      const periodEnd = Math.floor((now + (30 * 24 + 6) * 60 * 60 * 1000) / 1000) + shifted;
      return Response.json({
        id: "in_perioddrift123", billing_reason: "subscription_cycle", status: state.periodDriftInvoiceStatus,
        paid: false, auto_advance: false, collection_method: "charge_automatically",
        currency: "usd", livemode: false, automatic_tax: { enabled: true, status: "complete" },
        subscription: "sub_monthly123", customer: "cus_monthly123", payment_intent: null,
        subtotal: 2300, total: 2484, amount_due: 2484, amount_remaining: 2484,
        amount_paid: 0, starting_balance: 0, pre_payment_credit_notes_amount: 0,
        post_payment_credit_notes_amount: 0, total_discount_amounts: [], total_tax_amounts: [{ amount: 184 }],
        lines: { data: [
          { price: { id: "price_recurringABC" }, quantity: 2, period: { start: periodStart, end: periodEnd } },
          { price: { id: "price_deliveryMonthly" }, quantity: 1, period: { start: periodStart, end: periodEnd } }
        ] }
      });
    }
    if (target.endsWith("/v1/invoices/in_perioddrift123/finalize") && options.method === "POST") {
      state.periodDriftInvoiceStatus = "open";
      return Response.json({ id: "in_perioddrift123", status: "open", paid: false, auto_advance: false });
    }
    if (target.endsWith("/v1/invoices/in_perioddrift123/pay") && options.method === "POST") {
      state.periodDriftPayCalls += 1;
      return Response.json({ id: "in_perioddrift123", status: "paid", paid: true });
    }
    if (target.endsWith("/v1/invoices/in_perioddrift123/void") && options.method === "POST") {
      state.periodDriftVoidCalls += 1;
      state.periodDriftInvoiceStatus = "void";
      return Response.json({ id: "in_perioddrift123", status: "void", paid: false });
    }
    if (target.includes("/v1/invoices/in_cancellationrace123?")) {
      const periodStart = Math.floor((now + 7 * 60 * 60 * 1000) / 1000);
      const periodEnd = Math.floor((now + (30 * 24 + 7) * 60 * 60 * 1000) / 1000);
      if (state.cancellationRaceInvoiceStatus === "open" && state.onCancellationRaceOpen) {
        const callback = state.onCancellationRaceOpen;
        state.onCancellationRaceOpen = null;
        state.providerCancelAt = periodEnd;
        callback();
      }
      return Response.json({
        id: "in_cancellationrace123", billing_reason: "subscription_cycle", status: state.cancellationRaceInvoiceStatus,
        paid: false, auto_advance: false, collection_method: "charge_automatically",
        currency: "usd", livemode: false, automatic_tax: { enabled: true, status: "complete" },
        subscription: "sub_monthly123", customer: "cus_monthly123", payment_intent: null,
        subtotal: 2300, total: 2484, amount_due: 2484, amount_remaining: 2484,
        amount_paid: 0, starting_balance: 0, pre_payment_credit_notes_amount: 0,
        post_payment_credit_notes_amount: 0, total_discount_amounts: [], total_tax_amounts: [{ amount: 184 }],
        lines: { data: [
          { price: { id: "price_recurringABC" }, quantity: 2, period: { start: periodStart, end: periodEnd } },
          { price: { id: "price_deliveryMonthly" }, quantity: 1, period: { start: periodStart, end: periodEnd } }
        ] }
      });
    }
    if (target.endsWith("/v1/invoices/in_cancellationrace123/finalize") && options.method === "POST") {
      state.cancellationRaceInvoiceStatus = "open";
      return Response.json({ id: "in_cancellationrace123", status: "open", paid: false, auto_advance: false });
    }
    if (target.endsWith("/v1/invoices/in_cancellationrace123/pay") && options.method === "POST") {
      state.cancellationRacePayCalls += 1;
      return Response.json({ id: "in_cancellationrace123", status: "paid", paid: true });
    }
    if (target.endsWith("/v1/invoices/in_cancellationrace123/void") && options.method === "POST") {
      state.cancellationRaceVoidCalls += 1;
      state.cancellationRaceInvoiceStatus = "void";
      return Response.json({ id: "in_cancellationrace123", status: "void", paid: false });
    }
    if (target.includes("/v1/invoices/in_nocapacity123?")) {
      const periodStart = Math.floor((now + 2 * 60 * 60 * 1000) / 1000);
      const periodEnd = Math.floor((now + (30 * 24 + 2) * 60 * 60 * 1000) / 1000);
      return Response.json({
        id: "in_nocapacity123", billing_reason: "subscription_cycle", status: state.noCapacityInvoiceStatus, paid: false,
        auto_advance: false, currency: "usd", livemode: false,
        automatic_tax: { enabled: true, status: null },
        subscription: "sub_monthly123", customer: "cus_monthly123", payment_intent: null,
        subtotal: 2300, total: 2300, total_discount_amounts: [], total_tax_amounts: [],
        lines: { data: [
          { price: { id: "price_recurringABC" }, quantity: 2, period: { start: periodStart, end: periodEnd } },
          { price: { id: "price_deliveryMonthly" }, quantity: 1, period: { start: periodStart, end: periodEnd } }
        ] }
      });
    }
    if (target.endsWith("/v1/invoices/in_nocapacity123/finalize") && options.method === "POST") {
      state.noCapacityInvoiceStatus = "open";
      return Response.json({ id: "in_nocapacity123", status: "open", paid: false, auto_advance: false });
    }
    if (target.endsWith("/v1/invoices/in_nocapacity123/void") && options.method === "POST") {
      state.noCapacityVoidCalls += 1;
      state.noCapacityInvoiceStatus = "void";
      return Response.json({ id: "in_nocapacity123", status: "void", paid: false });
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
        subtotal: 2300,
        total: 2484,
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
      const form = new URLSearchParams(options.body);
      const behavior = form.get("pause_collection[behavior]");
      if (behavior === "keep_as_draft") state.guardCalls.push(options.headers["Idempotency-Key"]);
      else state.pauseCalls.push(options.headers["Idempotency-Key"]);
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
        pause_collection: { behavior }
      });
    }
    if (target.endsWith("/v1/subscriptions/sub_monthly123") && options.method === "GET") {
      return Response.json({
        id: "sub_monthly123",
        customer: "cus_monthly123",
        status: state.providerSubscriptionStatus || "active",
        livemode: false,
        current_period_end: Math.floor((now + 30 * 24 * 60 * 60 * 1000) / 1000),
        cancel_at: state.providerCancelAt,
        cancel_at_period_end: Boolean(state.providerCancelAt),
        pause_collection: { behavior: "keep_as_draft" }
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
  }), env, testContext(options.pendingTasks));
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
