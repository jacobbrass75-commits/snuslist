import assert from "node:assert/strict";
import test from "node:test";
import worker from "../worker/index.js";
import { encryptText, hmac, hmacText, sha256 } from "../worker/lib.js";
import { createMigratedD1 } from "./helpers/d1.js";
import { POLICY_RELEASE } from "../worker/policy-release.js";
import { REQUIRED_STRIPE_WEBHOOK_EVENTS } from "../worker/provider-readiness.js";
import { processCommerceOutbox } from "../worker/notifications.js";
import { hasAuthenticCheckoutFlowCookie } from "../worker/commerce.js";

const ORIGIN = "https://shop.example.com";

POLICY_RELEASE.status = "final";
POLICY_RELEASE.sha256 = "a".repeat(64);
POLICY_RELEASE.evidenceRef = `policy-sha256:${POLICY_RELEASE.sha256}`;
POLICY_RELEASE.documents.find((document) => document.kind === "privacy").version = "privacy-2026-08-02";
POLICY_RELEASE.documents.find((document) => document.kind === "terms").version = "terms-2026-08-02";

test("verified checkout reserves inventory and fulfills one order from a signed Stripe webhook", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  seedCommerce(native, now, { lotQuantity: 1 });
  native.prepare(`
    INSERT INTO promotions (
      id, code, kind, configuration_json, status, starts_at, ends_at,
      compliance_evidence_ref, created_at, updated_at
    ) VALUES (?, ?, 'fixed_bundle', ?, 'active', ?, ?, ?, ?, ?)
  `).run(
    "promotion_bogo_lower_priority",
    "BOGO-LOWER-PRIORITY",
    JSON.stringify({
      label: "Lower-priority duplicate",
      eligibleSku: "SKU-1",
      buyQuantity: 1,
      freeQuantity: 1,
      stripeCouponRef: "BOGO_LOWER_PRIORITY",
      priority: 10
    }),
    now - 1000,
    now + 45 * 24 * 60 * 60 * 1000,
    "promotion_evidence_ref",
    now,
    now + 1
  );
  native.prepare(`
    INSERT INTO inventory_lots VALUES ('lot_2', 'SKU-1', 'LOT-2', 'invoice_ref_2', 1, 1, ?, ?, ?, ?)
  `).run(now + 1, now + 90 * 24 * 60 * 60 * 1000, now + 1, now + 1);
  recordInventoryReceipt(native, {
    lotId: "lot_2",
    supplierInvoiceRef: "invoice_ref_2",
    quantity: 1,
    occurredAt: now + 1
  });
  native.prepare(`
    INSERT INTO inventory_lots VALUES ('lot_bad', 'SKU-1', '', '', 5, 0, ?, ?, ?, ?)
  `).run(now - 1000, now + 30 * 24 * 60 * 60 * 1000, now, now);
  native.prepare(`
    INSERT INTO catalog_skus (
      sku, display_name, brand, country_of_manufacture, product_class, flavor, format,
      strength_mg, pouches_per_can, max_quantity, active, marketing_authority_ref,
      authority_checked_at, authority_review_expires_at, distributor_sku, tax_class,
      created_at, updated_at, product_media_ref, product_media_review_expires_at
    ) VALUES (
      'SKU-BAD', 'Unevidenced Mint', 'Unknown Brand', 'Sweden', 'nicotine_pouch', 'Mint', 'Slim', 6, 20, 12, 0,
      '', ?, ?, '', 'txcd_123', ?, ?, NULL, NULL
    )
  `).run(now, now + 45 * 24 * 60 * 60 * 1000, now, now);
  native.prepare(`
    INSERT INTO catalog_prices VALUES ('SKU-BAD', 'stripe', 'one_time', 'price_badABC', 1000, 'usd', NULL, 1, ?, ?)
  `).run(now, now);
  native.prepare(`
    INSERT INTO inventory_lots VALUES ('lot_bad_sku', 'SKU-BAD', 'LOT-BAD-SKU', 'invoice_bad_sku', 5, 0, ?, ?, ?, ?)
  `).run(now, now + 45 * 24 * 60 * 60 * 1000, now, now);
  const encodedKey = Buffer.alloc(32, 17).toString("base64");
  const env = {
    DB: db,
    LIVE_CHECKOUT_ENABLED: "true",
    PROMOTIONS_ENABLED: "true",
    PAYMENT_PROVIDER: "stripe",
    PAYMENT_PROVIDER_SECRET: "sk_test_not_real",
    PAYMENT_PROVIDER_API_VERSION: "2025-02-24.acacia",
    PAYMENT_WEBHOOK_SECRET: "whsec_checkout_integration",
    STRIPE_WEBHOOK_ENDPOINT_ID: "we_checkout123",
    PAYMENT_WEBHOOK_SECRET_PREVIOUS: "whsec_checkout_integration_previous",
    PAYMENT_WEBHOOK_SECRET_PREVIOUS_EXPIRES_AT: String(now + 60 * 60 * 1000),
    PAYMENT_EXPECT_LIVEMODE: "false",
    ALLOW_TEST_CHECKOUT: "true",
    STRIPE_DELIVERY_TAX_CODE: "txcd_99999999",
    AGE_VERIFICATION_PROVIDER: "age-test",
    AGE_VERIFICATION_PROVIDER_ENDPOINT: "https://age.example.test/sessions",
    AGE_VERIFICATION_REDIRECT_ORIGINS: "https://age.example.test",
    AGE_VERIFICATION_PROVIDER_SECRET: "age-provider-secret",
    AGE_VERIFICATION_WEBHOOK_SECRET: "age-webhook-secret-at-least-32-bytes",
    AGE_VERIFICATION_WEBHOOK_SECRET_PREVIOUS: "age-webhook-previous-secret-at-least-32-bytes",
    AGE_VERIFICATION_WEBHOOK_SECRET_PREVIOUS_EXPIRES_AT: String(now + 60 * 60 * 1000),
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
    DEPLOYMENT_ADMIN_TOKEN: "deployment-admin-token-at-least-32-bytes",
    EMAIL_PROVIDER_ENDPOINT: "https://email.example.test/send",
    EMAIL_PROVIDER_TOKEN: "email-provider-secret",
    OPERATIONS_EMAIL: "operations@example.com",
    PUBLIC_ORIGIN: ORIGIN,
    BUSINESS_NAME: "Snus Supply Test LLC",
    BUSINESS_POSTAL_ADDRESS: "123 Test Street, Denver, CO 80202",
    SUPPORT_EMAIL: "support@snussupply.co",
    POLICY_DOCUMENT_DIGEST: "a".repeat(64),
    SOURCE_RETAIL_LOCATION_ID: "location_1",
    DELIVERY_EMPLOYEE_REFS: "employee_7",
    REQUIRE_TURNSTILE: "true",
    TURNSTILE_SITE_KEY: "turnstile-site-key",
    TURNSTILE_SECRET_KEY: "turnstile-secret-key"
  };
  const freshPublicEnv = () => ({
    ...env,
    DB: { prepare(sql) { return db.prepare(sql); } }
  });
  const memberInvite = await hmac("checkout-member-invite", encodedKey);
  const memberInviteHmac = await hmac(`member-invite:${memberInvite}`, encodedKey);
  const memberEmailHmac = await hmac("ada@example.com", encodedKey);
  const marketingConsentVersion = native.prepare("SELECT marketing_consent_version FROM site_settings WHERE id = 1").get().marketing_consent_version;
  native.prepare(`
    INSERT INTO waitlist_members (
      id, email_lookup_hmac, lookup_key_version, pii_aad_version, pii_key_version,
      email_cipher, email_iv, postal_code, lanes_json, cadence,
      invite_code_hmac, invite_campaign_id, invite_issued_at, invite_expires_at,
      age_attested_at, consent_version, consent_at, unsubscribe_token_hash,
      confirmed_at, status, created_at, updated_at
    ) VALUES (
      'member_checkout', ?, 1, 1, 1, 'cipher', 'iv', '80302', '["mint"]', 'drops',
      ?, 'checkout-test-campaign', ?, ?, ?, ?, ?, 'unsubscribe-checkout-member',
      ?, 'active', ?, ?
    )
  `).run(
    memberEmailHmac, memberInviteHmac, now, now + 7 * 24 * 60 * 60 * 1000,
    now, marketingConsentVersion, now, now, now, now
  );
  const providerState = { emails: [], addressVerified: "false" };
  const originalFetch = globalThis.fetch;
  const originalDateNow = Date.now;
  globalThis.fetch = providerFetch(providerState, now);
  context.after(() => {
    globalThis.fetch = originalFetch;
    Date.now = originalDateNow;
    native.close();
  });

  const providerProbeBlocked = await callApi(worker, env, "/api/v1/storefront", { method: "GET" });
  assert.equal((await providerProbeBlocked.json()).commerce.available, false);
  const providerProbeResponse = await callApi(worker, env, "/api/v1/internal/provider-probes/stripe-webhook", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` },
    body: { confirmed: true }
  });
  assert.equal(providerProbeResponse.status, 201, await providerProbeResponse.clone().text());
  const providerProbe = await providerProbeResponse.json();
  assert.equal(providerProbe.probe.ready, false);
  assert.equal(providerProbe.probe.status, "awaiting_signed_event");
  const providerProbeRow = native.prepare("SELECT id, status, details_json FROM provider_probe_results").get();
  assert.equal(providerProbeRow.status, "passed");
  assert.deepEqual(JSON.parse(providerProbeRow.details_json).issues, []);
  assert.throws(
    () => native.prepare("UPDATE provider_probe_results SET status = 'failed' WHERE id = ?").run(providerProbeRow.id),
    /provider_probe_update_forbidden/
  );
  const previousSecretProbeEvent = JSON.stringify({
    id: "evt_previousproviderprobe123",
    type: "payment_intent.succeeded",
    livemode: false,
    data: { object: { id: "pi_previousproviderprobe123" } }
  });
  const previousSecretProbeResponse = await worker.fetch(new Request(`${ORIGIN}/api/v1/webhooks/stripe`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Stripe-Signature": await timedSignature(previousSecretProbeEvent, env.PAYMENT_WEBHOOK_SECRET_PREVIOUS)
    },
    body: previousSecretProbeEvent
  }), env, testContext());
  assert.equal(previousSecretProbeResponse.status, 200, await previousSecretProbeResponse.clone().text());
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM provider_webhook_signature_verifications").get().count, 0);
  const previousSecretStillBlocked = await callApi(worker, env, "/api/v1/storefront", { method: "GET" });
  assert.equal((await previousSecretStillBlocked.json()).commerce.available, false);
  const signedProbeEvent = JSON.stringify({
    id: "evt_providerprobe123",
    type: "payment_intent.succeeded",
    livemode: false,
    data: { object: { id: "pi_providerprobe123" } }
  });
  const signedProbeResponse = await signedStripeRequest(worker, env, signedProbeEvent, []);
  assert.equal(signedProbeResponse.status, 200, await signedProbeResponse.clone().text());
  const signatureEvidence = native.prepare("SELECT event_type, signature_source FROM provider_webhook_signature_verifications").get();
  assert.deepEqual({ ...signatureEvidence }, { event_type: "payment_intent.succeeded", signature_source: "current" });
  assert.throws(
    () => native.prepare("DELETE FROM provider_webhook_signature_verifications").run(),
    /provider_webhook_verification_delete_forbidden/
  );

  const storefrontResponse = await callApi(worker, env, "/api/v1/storefront", { method: "GET" });
  assert.equal(storefrontResponse.status, 200);
  const storefront = await storefrontResponse.json();
  assert.equal(storefront.commerce.available, true, JSON.stringify(storefront.commerce));
  assert.equal(storefront.commerce.turnstileSiteKey, "turnstile-site-key");
  assert.equal(storefront.products.length, 1);
  assert.equal(storefront.products[0].displayName, "77 Watermelon Ice Strong");
  assert.equal(storefront.products[0].imagePath, "/product-reference/77-watermelon.webp");
  assert.equal(storefront.products[0].maxQuantity, 2);
  assert.deepEqual(storefront.products[0].offer, {
    id: "promotion_bogo_1",
    code: "BOGO-RARE-MINT",
    label: "Buy one 77 Watermelon Ice Strong, get one",
    eligibleSku: "SKU-1",
    requiredQuantity: 2,
    priority: 100,
    kind: "bogo"
  });
  native.prepare(`
    INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
    VALUES ('notification:terminal:commerce:gate-test', 'system:test', 'notification.delivery_terminal',
      'notification', 'commerce:gate-test', '{"queue":"commerce","outboxRef":"gate-test"}', ?)
  `).run(Date.now());
  const incidentBlockedStorefront = await callApi(worker, freshPublicEnv(), "/api/v1/storefront", { method: "GET" });
  assert.equal((await incidentBlockedStorefront.json()).commerce.available, false);
  native.prepare(`
    INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
    VALUES ('notification:resolution:commerce:gate-test', 'operator:test', 'notification.delivery_resolved',
      'notification', 'commerce:gate-test', '{"evidenceRef":"test-recovery"}', ?)
  `).run(Date.now());
  assert.equal((await (await callApi(worker, freshPublicEnv(), "/api/v1/storefront", { method: "GET" })).json()).commerce.available, true);
  native.prepare(`
    INSERT INTO commerce_outbox (
      id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version, status,
      attempts, next_attempt_at, last_error_code, created_at
    ) VALUES ('legacy-gate-test', 'legacy-gate-subject', 'operator_new_order',
      'legacy-cipher', 'legacy-iv', 1, 'failed', 12, ?, 'legacy_failure', ?)
  `).run(Date.now(), Date.now());
  assert.equal((await (await callApi(worker, freshPublicEnv(), "/api/v1/storefront", { method: "GET" })).json()).commerce.available, false);
  native.prepare(`
    INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
    VALUES
      ('notification:terminal:commerce:legacy-gate-test', 'system:test', 'notification.delivery_terminal',
        'notification', 'commerce:legacy-gate-test', '{"queue":"commerce","outboxRef":"legacy-gate-test"}', ?),
      ('notification:resolution:commerce:legacy-gate-test', 'operator:test', 'notification.delivery_resolved',
        'notification', 'commerce:legacy-gate-test', '{"evidenceRef":"test-legacy-recovery"}', ?)
  `).run(Date.now(), Date.now());
  assert.equal((await (await callApi(worker, freshPublicEnv(), "/api/v1/storefront", { method: "GET" })).json()).commerce.available, true);
  native.prepare("DELETE FROM commerce_outbox WHERE id = 'legacy-gate-test'").run();
  const botProtectionMisconfigured = await callApi(worker, { ...env, TURNSTILE_SECRET_KEY: "" }, "/api/v1/storefront", { method: "GET" });
  assert.equal((await botProtectionMisconfigured.json()).commerce.available, false);
  const botProtectionMissingSiteKey = await callApi(worker, { ...env, TURNSTILE_SITE_KEY: "" }, "/api/v1/storefront", { method: "GET" });
  assert.equal((await botProtectionMissingSiteKey.json()).commerce.available, false);
  const botProtectionDisabled = await callApi(worker, { ...env, REQUIRE_TURNSTILE: "false" }, "/api/v1/storefront", { method: "GET" });
  const botProtectionDisabledPayload = await botProtectionDisabled.json();
  assert.equal(botProtectionDisabledPayload.commerce.available, false);
  assert.equal(botProtectionDisabledPayload.commerce.turnstileSiteKey, null);
  native.prepare("UPDATE catalog_skus SET active = 0 WHERE sku = 'SKU-BAD'").run();
  native.prepare("UPDATE inventory_lots SET quantity_available = 0 WHERE id IN ('lot_bad', 'lot_bad_sku')").run();

  native.prepare(`
    UPDATE catalog_skus SET product_media_ref = NULL, product_media_review_expires_at = NULL WHERE sku = 'SKU-1'
  `).run();
  const missingMediaResponse = await callApi(worker, freshPublicEnv(), "/api/v1/storefront", { method: "GET" });
  const missingMedia = await missingMediaResponse.json();
  assert.equal(missingMedia.commerce.available, false);
  assert.deepEqual(missingMedia.products, []);
  const missingMediaReadinessResponse = await callApi(worker, env, "/api/v1/internal/readiness", {
    method: "GET",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` }
  });
  const missingMediaReadiness = await missingMediaReadinessResponse.json();
  assert.ok(missingMediaReadiness.checks.some((check) => check.id === "product_media" && check.status === "blocked"));
  assert.deepEqual(missingMediaReadiness.productMediaExceptions.map(({ sku, status }) => ({ sku, status })), [
    { sku: "SKU-1", status: "missing_evidence" }
  ]);

  native.prepare(`
    UPDATE catalog_skus SET product_media_ref = 'media_rights_77_watermelon', product_media_review_expires_at = ?
    WHERE sku = 'SKU-1'
  `).run(now - 1);
  const expiredMediaResponse = await callApi(worker, freshPublicEnv(), "/api/v1/storefront", { method: "GET" });
  const expiredMedia = await expiredMediaResponse.json();
  assert.equal(expiredMedia.commerce.available, false);
  assert.deepEqual(expiredMedia.products, []);
  const expiredMediaReadinessResponse = await callApi(worker, env, "/api/v1/internal/readiness", {
    method: "GET",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` }
  });
  const expiredMediaReadiness = await expiredMediaReadinessResponse.json();
  assert.deepEqual(expiredMediaReadiness.productMediaExceptions.map(({ sku, status }) => ({ sku, status })), [
    { sku: "SKU-1", status: "expired_evidence" }
  ]);

  native.prepare(`
    UPDATE catalog_skus SET product_media_review_expires_at = ? WHERE sku = 'SKU-1'
  `).run(now + 45 * 24 * 60 * 60 * 1000);

  native.prepare("UPDATE catalog_skus SET display_name = 'Rare Mint' WHERE sku = 'SKU-1'").run();
  const mismatchedCatalogResponse = await callApi(worker, freshPublicEnv(), "/api/v1/storefront", { method: "GET" });
  const mismatchedCatalog = await mismatchedCatalogResponse.json();
  assert.equal(mismatchedCatalog.commerce.available, false);
  assert.equal(mismatchedCatalog.commerce.message, "Verified catalog photography is not ready.");
  assert.deepEqual(mismatchedCatalog.products, []);
  native.prepare("UPDATE catalog_skus SET display_name = '77 Watermelon Ice Strong' WHERE sku = 'SKU-1'").run();

  const readinessResponse = await callApi(worker, env, "/api/v1/internal/readiness", {
    method: "GET",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` }
  });
  assert.equal(readinessResponse.status, 200);
  const readiness = await readinessResponse.json();
  assert.equal(readiness.summary.checkoutAvailable, true);
  assert.equal(readiness.summary.preflightAvailable, true);
  assert.equal(readiness.summary.readyToEnable, false);
  assert.equal(readiness.summary.sandboxReady, true);
  assert.equal(readiness.summary.paymentMode, "test");
  assert.equal(readiness.summary.blockerCount, 0);
  assert.ok(readiness.checks.some((check) => check.id === "inventory" && check.status === "ready"));
  assert.equal(readiness.releaseBinding.buildGitCommit, null);
  assert.equal(readiness.releaseBinding.buildDirty, true);
  assert.equal(readiness.releaseBinding.buildTimestamp, null);
  assert.equal(readiness.releaseBinding.migrationHead, null);
  assert.equal(readiness.releaseBinding.publicOrigin, env.PUBLIC_ORIGIN);
  assert.equal(readiness.releaseBinding.supportEmail, env.SUPPORT_EMAIL);
  assert.equal(readiness.releaseBinding.sourceRetailLocationId, env.SOURCE_RETAIL_LOCATION_ID);
  assert.equal(readiness.releaseBinding.paymentMode, "test");
  assert.match(readiness.releaseBinding.providerConfigDigest, /^[a-f0-9]{64}$/);
  assert.match(readiness.releaseBinding.employeeRosterDigest, /^[a-f0-9]{64}$/);
  const initialEmployeeRosterDigest = readiness.releaseBinding.employeeRosterDigest;
  assert.match(readiness.releaseBinding.catalogStateDigest, /^[a-f0-9]{64}$/);
  assert.equal(readiness.releaseBinding.switches.commercePaused, false);
  assert.equal(readiness.controlEvidence.length, 12);
  assert.ok(readiness.controlEvidence.every((control) => control.approved && control.evidenceRef));
  const pauseResponse = await callApi(worker, env, "/api/v1/internal/commerce/pause", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` },
    body: {
      reason: "Pause for an inventory reconciliation incident.",
      evidenceRef: "incident-checkout-pause-0001",
      confirmed: true,
      confirmation: "PAUSE NEW CHECKOUT"
    }
  });
  assert.equal(pauseResponse.status, 201, await pauseResponse.clone().text());
  const pausePayload = await pauseResponse.json();
  assert.deepEqual({ ...pausePayload, pausedAt: null }, {
    paused: true,
    duplicate: false,
    pausedAt: null,
    evidenceRef: "incident-checkout-pause-0001"
  });
  assert.ok(Number(pausePayload.pausedAt) >= now);
  assert.equal(native.prepare("SELECT commerce_paused FROM site_settings WHERE id = 1").get().commerce_paused, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE action = 'commerce.checkout_paused'").get().count, 1);
  const pausedStorefront = await callApi(worker, env, "/api/v1/storefront", { method: "GET" });
  assert.equal((await pausedStorefront.json()).commerce.available, false);
  const duplicatePause = await callApi(worker, env, "/api/v1/internal/commerce/pause", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` },
    body: {
      reason: "Pause for an inventory reconciliation incident.",
      evidenceRef: "incident-checkout-pause-0001",
      confirmed: true,
      confirmation: "PAUSE NEW CHECKOUT"
    }
  });
  assert.equal(duplicatePause.status, 200, await duplicatePause.clone().text());
  assert.equal((await duplicatePause.json()).duplicate, true);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE action = 'commerce.checkout_paused'").get().count, 1);
  const unauthorizedResume = await callApi(worker, env, "/api/v1/deployment-admin/commerce/resume", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` },
    body: {
      reason: "All checkout incident blockers have been reconciled.",
      evidenceRef: "incident-checkout-pause-0001",
      approvalRef: "approval-checkout-resume-0001",
      idempotencyKey: "checkout-resume-0001",
      confirmed: true,
      confirmation: "RESUME NEW CHECKOUT"
    }
  });
  assert.equal(unauthorizedResume.status, 401, await unauthorizedResume.clone().text());
  assert.equal(native.prepare("SELECT commerce_paused FROM site_settings WHERE id = 1").get().commerce_paused, 1);
  const resumeBody = {
    reason: "All checkout incident blockers have been reconciled.",
    evidenceRef: "incident-checkout-pause-0001",
    approvalRef: "approval-checkout-resume-0001",
    idempotencyKey: "checkout-resume-0001",
    confirmed: true,
    confirmation: "RESUME NEW CHECKOUT"
  };
  const resumeResponse = await callApi(worker, env, "/api/v1/deployment-admin/commerce/resume", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.DEPLOYMENT_ADMIN_TOKEN}` },
    body: resumeBody
  });
  assert.equal(resumeResponse.status, 201, await resumeResponse.clone().text());
  const resumePayload = await resumeResponse.json();
  assert.deepEqual({ ...resumePayload, resumedAt: null }, {
    resumed: true,
    duplicate: false,
    resumedAt: null,
    evidenceRef: "incident-checkout-pause-0001",
    approvalRef: "approval-checkout-resume-0001"
  });
  assert.ok(Number(resumePayload.resumedAt) >= now);
  assert.equal(native.prepare("SELECT commerce_paused FROM site_settings WHERE id = 1").get().commerce_paused, 0);
  const resumeAudit = native.prepare("SELECT actor_ref, metadata_json FROM audit_events WHERE action = 'commerce.checkout_resumed'").get();
  assert.equal(resumeAudit.actor_ref, "deployment-admin");
  assert.equal(JSON.parse(resumeAudit.metadata_json).approvalRef, "approval-checkout-resume-0001");
  assert.equal(JSON.parse(resumeAudit.metadata_json).evidenceRef, "incident-checkout-pause-0001");
  const duplicateResume = await callApi(worker, env, "/api/v1/deployment-admin/commerce/resume", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.DEPLOYMENT_ADMIN_TOKEN}` },
    body: resumeBody
  });
  assert.equal(duplicateResume.status, 200, await duplicateResume.clone().text());
  assert.equal((await duplicateResume.json()).duplicate, true);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE action = 'commerce.checkout_resumed'").get().count, 1);
  const conflictingResume = await callApi(worker, env, "/api/v1/deployment-admin/commerce/resume", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.DEPLOYMENT_ADMIN_TOKEN}` },
    body: { ...resumeBody, reason: "A different incident reason must not reuse this restart key." }
  });
  assert.equal(conflictingResume.status, 409, await conflictingResume.clone().text());
  assert.equal((await conflictingResume.json()).error, "commerce_resume_idempotency_conflict");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE action = 'commerce.checkout_resumed'").get().count, 1);

  const validInviteStatus = await callApi(worker, env, "/api/v1/member-invites/status", {
    method: "POST", body: { memberInvite }
  });
  assert.equal(validInviteStatus.status, 200);
  assert.deepEqual(await validInviteStatus.json(), { valid: true });
  const forgedInviteStatus = await callApi(worker, env, "/api/v1/member-invites/status", {
    method: "POST", body: { memberInvite: "f".repeat(64) }
  });
  assert.deepEqual(await forgedInviteStatus.json(), { valid: false });
  native.prepare("UPDATE waitlist_members SET invite_expires_at = ? WHERE id = 'member_checkout'").run(now - 1);
  const expiredInviteStatus = await callApi(worker, env, "/api/v1/member-invites/status", {
    method: "POST", body: { memberInvite }
  });
  assert.deepEqual(await expiredInviteStatus.json(), { valid: false });
  native.prepare("UPDATE waitlist_members SET invite_expires_at = ? WHERE id = 'member_checkout'").run(now + 7 * 24 * 60 * 60 * 1000);

  const missingBotCheck = await callApi(worker, env, "/api/v1/checkout/flows", { method: "POST", body: {} });
  assert.equal(missingBotCheck.status, 400);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM checkout_flows").get().count, 0);
  const wrongActionBotCheck = await callApi(worker, env, "/api/v1/checkout/flows", {
    method: "POST", body: { turnstileToken: "wrong-action" }
  });
  assert.equal(wrongActionBotCheck.status, 400);
  const wrongHostBotCheck = await callApi(worker, env, "/api/v1/checkout/flows", {
    method: "POST", body: { turnstileToken: "wrong-host" }
  });
  assert.equal(wrongHostBotCheck.status, 400);
  providerState.oversizedTurnstileResponse = true;
  const oversizedBotCheck = await callApi(worker, env, "/api/v1/checkout/flows", {
    method: "POST", body: { turnstileToken: "oversized-response" }
  });
  providerState.oversizedTurnstileResponse = false;
  assert.equal(oversizedBotCheck.status, 400);
  assert.equal((await oversizedBotCheck.json()).error, "bot_check_failed");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM checkout_flows").get().count, 0);
  const missingMemberInvite = await callApi(worker, env, "/api/v1/checkout/flows", {
    method: "POST", body: { turnstileToken: "valid-no-member-invite" }
  });
  assert.equal(missingMemberInvite.status, 403);
  assert.equal((await missingMemberInvite.json()).error, "member_invite_required");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM checkout_flows").get().count, 0);
  const flowResponse = await callApi(worker, env, "/api/v1/checkout/flows", {
    method: "POST", body: { turnstileToken: "valid-checkout", memberInvite }
  });
  assert.equal(flowResponse.status, 201);
  const flowPayload = await flowResponse.json();
  assert.equal(flowPayload.privacyPolicyVersion, "privacy-2026-08-02");
  const cookie = flowResponse.headers.get("set-cookie").split(";", 1)[0];
  assert.match(cookie, /^__Host-snus_flow=/);
  const signedCookieParts = cookie.split("=", 2)[1].split(".");
  assert.equal(signedCookieParts.length, 4);
  assert.match(signedCookieParts[2], /^[0-9]{13}$/);
  const cookieRequest = new Request(`${ORIGIN}/api/v1/storefront`, { headers: { Cookie: cookie } });
  assert.equal(await hasAuthenticCheckoutFlowCookie(cookieRequest, env), true);
  assert.equal(await hasAuthenticCheckoutFlowCookie(cookieRequest, env, Number(signedCookieParts[2]) + 1), false);
  const flowId = cookie.split("=", 2)[1].split(".", 1)[0];
  assert.equal(native.prepare("SELECT member_id FROM checkout_flows WHERE id = ?").get(flowId).member_id, "member_checkout");
  const privateStorefront = await callApi(worker, env, "/api/v1/storefront", { cookie });
  assert.equal(privateStorefront.status, 200, await privateStorefront.clone().text());
  assert.equal(privateStorefront.headers.get("Cache-Control"), "no-store");
  const reusedBotCheck = await callApi(worker, env, "/api/v1/checkout/flows", {
    method: "POST", body: { turnstileToken: "valid-checkout" }
  });
  assert.equal(reusedBotCheck.status, 400);
  assert.equal((await reusedBotCheck.json()).error, "bot_check_failed");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM checkout_flows").get().count, 1);
  const otherFlowResponse = await callApi(worker, env, "/api/v1/checkout/flows", {
    method: "POST", body: { turnstileToken: "valid-checkout-2", memberInvite }
  });
  assert.equal(otherFlowResponse.status, 409);
  assert.equal((await otherFlowResponse.json()).error, "member_flow_active");

  const deliveryInput = {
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
  };
  const mismatchedMemberEmail = await callApi(worker, env, "/api/v1/checkout/delivery-grants", {
    method: "POST",
    cookie,
    body: { ...deliveryInput, email: "someone-else@example.com" }
  });
  assert.equal(mismatchedMemberEmail.status, 403);
  assert.equal((await mismatchedMemberEmail.json()).error, "member_email_mismatch");
  const malformedDeliveryResponse = await callApi(worker, env, "/api/v1/checkout/delivery-grants", {
    method: "POST",
    cookie,
    body: deliveryInput
  });
  assert.equal(malformedDeliveryResponse.status, 422);
  assert.equal((await malformedDeliveryResponse.json()).error, "address_unverified");
  providerState.oversizedAddressResponse = true;
  const oversizedDeliveryResponse = await callApi(worker, env, "/api/v1/checkout/delivery-grants", {
    method: "POST",
    cookie,
    body: { ...deliveryInput, phone: "303-555-0102" }
  });
  providerState.oversizedAddressResponse = false;
  assert.equal(oversizedDeliveryResponse.status, 422);
  assert.equal((await oversizedDeliveryResponse.json()).error, "address_unverified");
  providerState.addressVerified = true;

  const deliveryResponse = await callApi(worker, env, "/api/v1/checkout/delivery-grants", {
    method: "POST",
    cookie,
    body: deliveryInput
  });
  assert.equal(deliveryResponse.status, 201);
  const delivery = await deliveryResponse.json();
  assert.equal(delivery.verified, true);
  assert.equal(delivery.route.deliveryFeeAmount, 500);
  assert.equal(delivery.route.scheduledStart, now + 2 * 24 * 60 * 60 * 1000);
  assert.equal(delivery.route.scheduledEnd, now + 2 * 24 * 60 * 60 * 1000 + 3 * 60 * 60 * 1000);
  assert.deepEqual(delivery.normalizedAddress, {
    line1: "123 Main Street", line2: "4B", city: "Boulder", state: "CO", postalCode: "80302", country: "US"
  });
  assert.equal(providerState.addressCalls, 3);
  const reusedDeliveryResponse = await callApi(worker, env, "/api/v1/checkout/delivery-grants", {
    method: "POST",
    cookie,
    body: {
      ...deliveryInput,
      recipientName: "  Ada   Lovelace ",
      email: "ADA@EXAMPLE.COM",
      phone: "(303) 555-0199",
      line1: "  123   Main Street  "
    }
  });
  assert.equal(reusedDeliveryResponse.status, 200, await reusedDeliveryResponse.clone().text());
  assert.deepEqual(await reusedDeliveryResponse.json(), delivery);
  assert.equal(providerState.addressCalls, 3);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM verification_grants WHERE flow_id = ? AND kind = 'delivery'").get(flowId).count, 1);

  for (let attempt = 4; attempt <= 5; attempt += 1) {
    const editedDeliveryResponse = await callApi(worker, env, "/api/v1/checkout/delivery-grants", {
      method: "POST",
      cookie,
      body: { ...deliveryInput, phone: `303-555-01${String(attempt).padStart(2, "0")}` }
    });
    assert.equal(editedDeliveryResponse.status, 201, await editedDeliveryResponse.clone().text());
  }
  const restoredDeliveryResponse = await callApi(worker, env, "/api/v1/checkout/delivery-grants", {
    method: "POST",
    cookie,
    body: deliveryInput
  });
  assert.equal(restoredDeliveryResponse.status, 201, await restoredDeliveryResponse.clone().text());
  assert.equal(providerState.addressCalls, 6);
  const budgetedDeliveryResponse = await callApi(worker, env, "/api/v1/checkout/delivery-grants", {
    method: "POST",
    cookie,
    body: { ...deliveryInput, phone: "303-555-0198" }
  });
  assert.equal(budgetedDeliveryResponse.status, 429);
  assert.equal((await budgetedDeliveryResponse.json()).error, "delivery_verification_limit");
  assert.equal(providerState.addressCalls, 6);
  assert.equal(native.prepare("SELECT delivery_provider_attempts FROM checkout_flows WHERE id = ?").get(flowId).delivery_provider_attempts, 6);
  const deliveryGrantSnapshot = native.prepare(`
    SELECT delivery_fee_amount, subscription_delivery_price_ref, retail_location_id
    FROM verification_grants WHERE kind = 'delivery' AND flow_id = ? AND status = 'verified'
  `).get(flowId);
  assert.deepEqual({ ...deliveryGrantSnapshot }, {
    delivery_fee_amount: 500,
    subscription_delivery_price_ref: "price_deliveryMonthly",
    retail_location_id: "location_1"
  });
  native.prepare("UPDATE delivery_zones SET delivery_fee_amount = 900 WHERE id = 'zone_1'").run();

  const checkoutIntent = {
    mode: "one_time",
    items: [{ sku: "SKU-1", quantity: 2 }],
    recurringConsent: false,
    subscriptionTermsVersion: null
  };
  providerState.ageResponseStatus = 503;
  const ambiguousAgeStart = await callApi(worker, env, "/api/v1/checkout/age-grants", { method: "POST", cookie, body: checkoutIntent });
  assert.equal(ambiguousAgeStart.status, 503);
  assert.equal((await ambiguousAgeStart.json()).error, "age_provider_reconciliation_pending");
  const ambiguousAgeRetry = await callApi(worker, env, "/api/v1/checkout/age-grants", { method: "POST", cookie, body: checkoutIntent });
  assert.equal(ambiguousAgeRetry.status, 409);
  assert.equal((await ambiguousAgeRetry.json()).error, "age_verification_pending");
  assert.equal(providerState.ageCalls, 1);
  assert.deepEqual({ ...native.prepare(`
    SELECT status, failure_code FROM verification_grants
    WHERE flow_id = ? AND kind = 'age' ORDER BY rowid DESC LIMIT 1
  `).get(flowId) }, { status: "pending", failure_code: "provider_http_503" });
  native.prepare(`
    UPDATE verification_grants SET expires_at = ?
    WHERE flow_id = ? AND kind = 'age' AND status = 'pending'
  `).run(now - 1, flowId);
  providerState.ageResponseStatus = null;
  providerState.oversizedAgeResponse = true;
  const oversizedAgeStart = await callApi(worker, env, "/api/v1/checkout/age-grants", { method: "POST", cookie, body: checkoutIntent });
  assert.equal(oversizedAgeStart.status, 503);
  assert.equal((await oversizedAgeStart.json()).error, "age_provider_reconciliation_pending");
  assert.deepEqual({ ...native.prepare(`
    SELECT status, failure_code FROM verification_grants
    WHERE flow_id = ? AND kind = 'age' ORDER BY rowid DESC LIMIT 1
  `).get(flowId) }, { status: "pending", failure_code: "provider_response_invalid" });
  native.prepare(`
    UPDATE verification_grants SET expires_at = ?
    WHERE flow_id = ? AND kind = 'age' AND status = 'pending'
  `).run(now - 1, flowId);
  providerState.oversizedAgeResponse = false;
  const retryFlow = native.prepare("SELECT id, expires_at FROM checkout_flows WHERE id = ?").get(flowId);
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    const historicalFlowId = crypto.randomUUID();
    native.prepare(`
      INSERT INTO checkout_flows (id, member_id, cookie_secret_hash, status, created_at, last_seen_at, expires_at)
      VALUES (?, 'member_checkout', ?, 'expired', ?, ?, ?)
    `).run(historicalFlowId, `historical-age-flow-${attempt}`, now - 1000, now - 1000, retryFlow.expires_at);
    native.prepare(`
      INSERT INTO verification_grants (id, flow_id, kind, provider, provider_ref, status, failure_code, expires_at)
      VALUES (?, ?, 'age', 'age-test', ?, 'failed', 'provider_retry', ?)
    `).run(`old-failed-age-grant-${attempt}`, historicalFlowId, `age_old_failed_${attempt}`, retryFlow.expires_at);
  }
  let markAgeStarted;
  let releaseAgeProvider;
  providerState.ageStarted = new Promise((resolve) => { markAgeStarted = resolve; });
  providerState.markAgeStarted = markAgeStarted;
  providerState.ageRelease = new Promise((resolve) => { releaseAgeProvider = resolve; });
  const ageStartPromise = callApi(worker, env, "/api/v1/checkout/age-grants", { method: "POST", cookie, body: checkoutIntent });
  await providerState.ageStarted;
  const concurrentAgeStart = await callApi(worker, env, "/api/v1/checkout/age-grants", { method: "POST", cookie, body: checkoutIntent });
  assert.equal(concurrentAgeStart.status, 409);
  assert.equal((await concurrentAgeStart.json()).error, "age_verification_pending");
  assert.equal(providerState.ageCalls, 3);
  releaseAgeProvider();
  const ageStartResponse = await ageStartPromise;
  assert.equal(ageStartResponse.status, 201);
  const ageStart = await ageStartResponse.json();
  assert.equal(ageStart.url, "https://age.example.test/verify/session_123");
  assert.ok(providerState.ageState);
  assert.equal(providerState.ageIdempotencyKey, providerState.ageRequest.idempotencyKey);
  assert.match(providerState.ageIdempotencyKey, /^[0-9a-f-]{36}$/i);
  const duplicateAgeStart = await callApi(worker, env, "/api/v1/checkout/age-grants", { method: "POST", cookie, body: checkoutIntent });
  assert.equal(duplicateAgeStart.status, 409);
  assert.equal((await duplicateAgeStart.json()).error, "age_verification_pending");
  assert.equal(providerState.ageCalls, 3);

  const ageEvent = JSON.stringify({
    providerRef: "age_ref_123",
    state: providerState.ageState,
    status: "verified",
    over21: true,
    subjectMatch: true,
    subjectBinding: providerState.ageSubjectBinding,
    verifiedAt: now,
    expiresAt: now + 60 * 60 * 1000
  });
  const ageSignature = await timedSignature(ageEvent, env.AGE_VERIFICATION_WEBHOOK_SECRET_PREVIOUS);
  const ageWebhook = await worker.fetch(new Request(`${ORIGIN}/api/v1/webhooks/age-verification`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Snus-Signature": ageSignature },
    body: ageEvent
  }), env, testContext());
  assert.equal(ageWebhook.status, 200);
  const budgetedAgeStart = await callApi(worker, env, "/api/v1/checkout/age-grants", { method: "POST", cookie, body: checkoutIntent });
  assert.equal(budgetedAgeStart.status, 429);
  assert.equal((await budgetedAgeStart.json()).error, "age_verification_limit");
  assert.equal(providerState.ageCalls, 3);
  assert.equal(native.prepare(`
    SELECT COUNT(*) AS count FROM verification_grants grant
    JOIN checkout_flows flow ON flow.id = grant.flow_id
    WHERE flow.member_id = 'member_checkout' AND grant.kind = 'age'
  `).get().count, 6);

  const flowStatus = await callApi(worker, env, "/api/v1/checkout/status", { method: "GET", cookie });
  const verifiedFlow = await flowStatus.json();
  assert.equal(verifiedFlow.flowStatus, "active");
  assert.equal(verifiedFlow.delivery.status, "verified");
  assert.equal(verifiedFlow.delivery.route.deliveryFeeAmount, 500);
  assert.deepEqual(verifiedFlow.delivery.normalizedAddress, delivery.normalizedAddress);
  assert.equal(verifiedFlow.age.status, "verified");
  assert.deepEqual(verifiedFlow.checkoutIntent, checkoutIntent);
  assert.equal(typeof verifiedFlow.delivery.expiresAt, "number");
  assert.equal(typeof verifiedFlow.age.expiresAt, "number");
  assert.deepEqual(verifiedFlow.delivery.route, {
    locality: "Boulder",
    deliveryDay: "Friday",
    orderCutoff: "Thursday 5 PM",
    scheduledStart: now + 2 * 24 * 60 * 60 * 1000,
    scheduledEnd: now + 2 * 24 * 60 * 60 * 1000 + 3 * 60 * 60 * 1000,
    deliveryFeeAmount: 500,
    currency: "usd"
  });

  const unevidencedCheckout = await callApi(worker, env, "/api/v1/checkout/sessions", {
    method: "POST",
    cookie,
    headers: { "Idempotency-Key": "checkout-unevidenced-key-001" },
    body: { mode: "one_time", items: [{ sku: "SKU-BAD", quantity: 1 }] }
  });
  assert.equal(unevidencedCheckout.status, 409);
  assert.equal((await unevidencedCheckout.json()).error, "catalog_changed");

  providerState.failNextCustomer = true;
  const customerAmbiguity = await callApi(worker, env, "/api/v1/checkout/sessions", {
    method: "POST",
    cookie,
    headers: { "Idempotency-Key": "checkout-integration-key-0001" },
    body: { mode: "one_time", items: [{ sku: "SKU-1", quantity: 2 }] }
  });
  assert.equal(customerAmbiguity.status, 503);
  assert.equal((await customerAmbiguity.json()).error, "checkout_reconciliation_pending");
  const preSessionAttempt = native.prepare(`
    SELECT provider_session_phase, provider_session_attempts, provider_session_ambiguous
    FROM checkout_attempts WHERE idempotency_hash IS NOT NULL
  `).get();
  assert.equal(preSessionAttempt.provider_session_phase, "not_prepared");
  assert.equal(preSessionAttempt.provider_session_attempts, 0);
  assert.equal(preSessionAttempt.provider_session_ambiguous, 0);

  providerState.rateLimitNextSession = true;
  const rateLimitedCheckout = await callApi(worker, env, "/api/v1/checkout/sessions", {
    method: "POST",
    cookie,
    headers: { "Idempotency-Key": "checkout-integration-key-0001" },
    body: { mode: "one_time", items: [{ sku: "SKU-1", quantity: 2 }] }
  });
  assert.equal(rateLimitedCheckout.status, 503);
  assert.equal((await rateLimitedCheckout.json()).error, "checkout_provider_retryable");
  const retryableAttempt = native.prepare(`
    SELECT provider_session_phase, provider_session_attempts, provider_session_ambiguous
    FROM checkout_attempts WHERE idempotency_hash IS NOT NULL
  `).get();
  assert.equal(retryableAttempt.provider_session_phase, "session_ready");
  assert.equal(retryableAttempt.provider_session_attempts, 1);
  assert.equal(retryableAttempt.provider_session_ambiguous, 0);

  let markSessionStarted;
  let releaseSession;
  providerState.sessionStarted = new Promise((resolve) => { markSessionStarted = resolve; });
  providerState.markSessionStarted = markSessionStarted;
  providerState.sessionRelease = new Promise((resolve) => { releaseSession = resolve; });
  providerState.failNextSession = true;
  const ambiguousCheckoutPromise = callApi(worker, env, "/api/v1/checkout/sessions", {
    method: "POST",
    cookie,
    headers: { "Idempotency-Key": "checkout-integration-key-0001" },
    body: { mode: "one_time", items: [{ sku: "SKU-1", quantity: 2 }] }
  });
  await providerState.sessionStarted;
  const concurrentCheckout = await callApi(worker, env, "/api/v1/checkout/sessions", {
    method: "POST",
    cookie,
    headers: { "Idempotency-Key": "checkout-integration-key-0001" },
    body: { mode: "one_time", items: [{ sku: "SKU-1", quantity: 2 }] }
  });
  assert.equal(concurrentCheckout.status, 503);
  assert.equal((await concurrentCheckout.json()).error, "checkout_reconciliation_pending");
  assert.equal(providerState.sessionBodies.length, 2);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM inventory_reservations WHERE status = 'reserved'").get().count, 2);
  releaseSession();
  const ambiguousCheckout = await ambiguousCheckoutPromise;
  assert.equal(ambiguousCheckout.status, 503);
  assert.equal((await ambiguousCheckout.json()).error, "checkout_reconciliation_pending");
  const ambiguousAttempt = native.prepare(`
    SELECT id, status, provider_customer_ref, provider_session_request, provider_session_idempotency_key,
      provider_session_phase, provider_session_attempts, provider_session_ambiguous
    FROM checkout_attempts WHERE idempotency_hash IS NOT NULL
  `).get();
  assert.equal(ambiguousAttempt.status, "creating");
  assert.equal(ambiguousAttempt.provider_customer_ref, "cus_checkout123");
  assert.ok(ambiguousAttempt.provider_session_request);
  assert.match(ambiguousAttempt.provider_session_idempotency_key, /:session$/);
  assert.equal(ambiguousAttempt.provider_session_phase, "session_ambiguous");
  assert.equal(ambiguousAttempt.provider_session_attempts, 2);
  assert.equal(ambiguousAttempt.provider_session_ambiguous, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM inventory_reservations WHERE status = 'reserved'").get().count, 2);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = ? AND action = 'checkout.provider_session_ambiguous'").get(ambiguousAttempt.id).count, 1);

  const originalPublicOrigin = env.PUBLIC_ORIGIN;
  const originalTaxCode = env.STRIPE_DELIVERY_TAX_CODE;
  env.PUBLIC_ORIGIN = "https://changed.example.com";
  env.STRIPE_DELIVERY_TAX_CODE = "txcd_changed123";
  native.prepare("UPDATE site_settings SET terms_version = 'terms-changed-after-dispatch' WHERE id = 1").run();
  native.prepare("UPDATE delivery_zones SET delivery_fee_amount = 900 WHERE id = 'zone_1'").run();
  native.prepare("UPDATE compliance_controls SET approved = 0 WHERE control = 'processor_approval'").run();
  const checkoutResponse = await callApi(worker, env, "/api/v1/checkout/sessions", {
    method: "POST",
    cookie,
    headers: { "Idempotency-Key": "checkout-integration-key-0001" },
    body: { mode: "one_time", items: [{ sku: "SKU-1", quantity: 2 }] }
  });
  env.PUBLIC_ORIGIN = originalPublicOrigin;
  env.STRIPE_DELIVERY_TAX_CODE = originalTaxCode;
  native.prepare("UPDATE site_settings SET terms_version = 'terms-2026-08-02' WHERE id = 1").run();
  native.prepare("UPDATE delivery_zones SET delivery_fee_amount = 500 WHERE id = 'zone_1'").run();
  native.prepare("UPDATE compliance_controls SET approved = 1 WHERE control = 'processor_approval'").run();
  const checkoutText = await checkoutResponse.text();
  assert.equal(checkoutResponse.status, 200, checkoutText);
  const checkout = JSON.parse(checkoutText);
  assert.equal(checkout.url, "https://checkout.stripe.com/c/pay/cs_test_checkout123");
  assert.equal(providerState.couponRef, "BOGO_RARE_MINT");
  assert.equal(providerState.offerValidated, true);
  assert.equal(providerState.customerCalls, 2);
  assert.equal(providerState.customerIdempotencyKeys.length, 2);
  assert.equal(providerState.customerIdempotencyKeys[1], providerState.customerIdempotencyKeys[0]);
  assert.equal(providerState.sessionBodies.length, 3);
  assert.equal(new Set(providerState.sessionBodies).size, 1);
  const providerSessionsBeforeFullRoute = providerState.sessionBodies.length;
  const fullRouteGrant = await callApi(worker, env, "/api/v1/checkout/delivery-grants", {
    method: "POST", cookie, body: deliveryInput
  });
  assert.equal(fullRouteGrant.status, 503);
  assert.equal((await fullRouteGrant.json()).error, "checkout_unavailable");
  assert.equal(providerState.sessionBodies.length, providerSessionsBeforeFullRoute);
  assert.equal(new Set(providerState.sessionIdempotencyKeys).size, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = ? AND action = 'checkout.provider_session_recovered'").get(ambiguousAttempt.id).count, 1);
  assert.equal(native.prepare("SELECT SUM(quantity_available) AS quantity FROM inventory_lots WHERE id IN ('lot_1', 'lot_2')").get().quantity, 0);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_bad'").get().quantity_available, 0);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM inventory_reservations").get().count, 2);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM inventory_reservations WHERE lot_id = 'lot_bad'").get().count, 0);

  const ownerStorefrontResponse = await callApi(worker, env, "/api/v1/storefront", { method: "GET", cookie });
  assert.equal(ownerStorefrontResponse.status, 200);
  const ownerStorefront = await ownerStorefrontResponse.json();
  assert.equal(ownerStorefront.commerce.available, true);
  assert.equal(ownerStorefront.products.length, 1);
  assert.equal(ownerStorefront.products[0].maxQuantity, 2);

  const anonymousStorefrontResponse = await callApi(worker, env, "/api/v1/storefront", { method: "GET" });
  const anonymousStorefront = await anonymousStorefrontResponse.json();
  assert.equal(anonymousStorefront.commerce.available, false);
  assert.deepEqual(anonymousStorefront.products, []);

  const reservedFlowStatusResponse = await callApi(worker, env, "/api/v1/checkout/status", { method: "GET", cookie });
  const reservedFlowStatus = await reservedFlowStatusResponse.json();
  assert.equal(reservedFlowStatus.payment.state, "resumable");
  assert.deepEqual(reservedFlowStatus.checkoutIntent, checkoutIntent);

  const sessionBodiesBeforeRecovery = providerState.sessionBodies.length;
  const reservationsBeforeRecovery = native.prepare("SELECT COUNT(*) AS count FROM inventory_reservations").get().count;
  const recoveredWithNewBrowserKey = await callApi(worker, env, "/api/v1/checkout/sessions", {
    method: "POST",
    cookie,
    headers: { "Idempotency-Key": "checkout-restored-browser-key-0002" },
    body: checkoutIntent
  });
  assert.equal(recoveredWithNewBrowserKey.status, 200);
  assert.equal((await recoveredWithNewBrowserKey.json()).url, checkout.url);
  assert.equal(providerState.sessionBodies.length, sessionBodiesBeforeRecovery);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM inventory_reservations").get().count, reservationsBeforeRecovery);

  const earlyRefundEvent = JSON.stringify({
    id: "evt_earlypartial123",
    type: "charge.refunded",
    livemode: false,
    data: {
      object: {
        id: "ch_earlypartial123",
        payment_intent: "pi_checkout123",
        amount: 1720,
        amount_refunded: 100,
        refunded: false,
        currency: "usd"
      }
    }
  });
  const earlyRefund = await signedStripeRequest(worker, env, earlyRefundEvent);
  assert.equal(earlyRefund.status, 503);
  assert.equal(native.prepare("SELECT status FROM payment_events WHERE event_id = 'evt_earlypartial123'").get().status, "failed");

  const pendingOrderResponse = await callApi(worker, env, `/api/v1/orders/status?session_id=${encodeURIComponent("cs_test_checkout123")}`, { method: "GET", cookie });
  assert.equal(pendingOrderResponse.status, 200);
  const pendingOrder = await pendingOrderResponse.json();
  assert.equal(pendingOrder.referenceType, "checkout");
  assert.equal(pendingOrder.financialState, "estimate");
  assert.equal(pendingOrder.totals.taxAmount, null);
  assert.equal(pendingOrder.totals.chargedAmount, null);
  assert.equal(pendingOrder.totals.totalAmount, null);
  assert.ok(Number(pendingOrder.totals.estimatedBeforeTaxAmount) > 0);

  const stripeEvent = JSON.stringify({
    id: "evt_checkout123",
    type: "checkout.session.completed",
    livemode: false,
    data: { object: { id: "cs_test_checkout123" } }
  });
  const stripeSignature = await timedSignature(stripeEvent, env.PAYMENT_WEBHOOK_SECRET_PREVIOUS);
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
    headers: { "Content-Type": "application/json", "Stripe-Signature": await timedSignature(stripeEvent, env.PAYMENT_WEBHOOK_SECRET) },
    body: stripeEvent
  }), env, testContext());
  assert.equal(duplicateWebhook.status, 200);
  const expiredPreviousWebhook = await worker.fetch(new Request(`${ORIGIN}/api/v1/webhooks/stripe`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Stripe-Signature": stripeSignature },
    body: stripeEvent
  }), { ...env, PAYMENT_WEBHOOK_SECRET_PREVIOUS_EXPIRES_AT: String(Date.now() - 1) }, testContext());
  assert.equal(expiredPreviousWebhook.status, 400);
  const finalOrderResponse = await callApi(worker, env, `/api/v1/orders/status?session_id=${encodeURIComponent("cs_test_checkout123")}`, { method: "GET", cookie });
  const finalOrder = await finalOrderResponse.json();
  assert.equal(finalOrder.financialState, "final");
  assert.equal(finalOrder.totals.taxAmount, 220);
  assert.equal(finalOrder.totals.chargedAmount, 1720);
  const recoveredEarlyRefund = await signedStripeRequest(worker, env, earlyRefundEvent);
  assert.equal(recoveredEarlyRefund.status, 200, await recoveredEarlyRefund.clone().text());
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders").get().count, 1);
  assert.equal(native.prepare("SELECT refunded_amount FROM orders").get().refunded_amount, 100);
  assert.equal(native.prepare("SELECT status FROM checkout_attempts").get().status, "paid");
  const appliedPromotion = native.prepare("SELECT promotion_id, promotion_code, discount_amount FROM checkout_attempts").get();
  assert.equal(appliedPromotion.promotion_id, "promotion_bogo_1");
  assert.equal(appliedPromotion.promotion_code, "BOGO-RARE-MINT");
  assert.equal(appliedPromotion.discount_amount, 1000);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM inventory_reservations WHERE status = 'consumed'").get().count, 2);
  assert.equal(native.prepare("SELECT payload_cipher FROM verification_grants WHERE kind = 'delivery' AND status = 'consumed'").get().payload_cipher, null);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM fulfillment_claims").get().count, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM commerce_outbox WHERE status = 'sent'").get().count, 2);
  assert.deepEqual(
    providerState.emails.map((email) => email.template).sort(),
    ["snus-operator-new-order", "snus-order-confirmation"]
  );
  const customerConfirmation = providerState.emails.find((email) => email.template === "snus-order-confirmation");
  assert.equal(customerConfirmation.email, "ada@example.com");
  assert.equal(customerConfirmation.items.reduce((sum, item) => sum + Number(item.quantity), 0), 2);
  assert.equal(customerConfirmation.totals.totalAmount, 1720);
  const emailStatusUrl = new URL(customerConfirmation.statusUrl);
  const emailStatusToken = new URLSearchParams(emailStatusUrl.hash.slice(1)).get("token");
  assert.equal(emailStatusUrl.origin, ORIGIN);
  assert.match(emailStatusToken, /^ost_[A-Za-z0-9_-]{40,100}$/);
  const operatorAlert = providerState.emails.find((email) => email.template === "snus-operator-new-order");
  assert.equal(operatorAlert.email, "operations@example.com");
  assert.equal(operatorAlert.serviceZip, "80302");

  const orderResponse = await callApi(worker, env, `/api/v1/orders/status?session_id=${encodeURIComponent("cs_test_checkout123")}`, { method: "GET", cookie });
  assert.equal(orderResponse.status, 200);
  const order = await orderResponse.json();
  assert.equal(order.paymentStatus, "confirmed");
  assert.equal(order.referenceType, "order");
  assert.equal(order.financialState, "refunded");
  assert.equal(order.orderStatus, "paid_pending_review");
  assert.equal(order.supportEmail, "support@snussupply.co");
  assert.equal(order.deliveryStatus, "pending");
  assert.equal(order.totals.discountAmount, 1000);
  assert.equal(order.totals.totalAmount, 1720);
  assert.equal(order.totals.chargedAmount, 1720);
  assert.equal(order.totals.netPaidAmount, 1620);
  assert.equal(order.items.reduce((sum, item) => sum + Number(item.quantity), 0), 2);

  const missingFlowStatusAccess = await callApi(worker, env, "/api/v1/orders/status-access", {
    method: "POST",
    body: { sessionId: "cs_test_checkout123" }
  });
  assert.equal(missingFlowStatusAccess.status, 401);
  const mismatchedStatusAccess = await callApi(worker, env, "/api/v1/orders/status-access", {
    method: "POST",
    cookie,
    body: { sessionId: "cs_test_someoneelse123" }
  });
  assert.equal(mismatchedStatusAccess.status, 409);
  const statusAccessResponse = await callApi(worker, env, "/api/v1/orders/status-access", {
    method: "POST",
    cookie,
    body: { sessionId: "cs_test_checkout123" }
  });
  assert.equal(statusAccessResponse.status, 200, await statusAccessResponse.clone().text());
  const firstBrowserStatusToken = (await statusAccessResponse.json()).token;
  assert.match(firstBrowserStatusToken, /^ost_[A-Za-z0-9_-]{40,100}$/);
  assert.notEqual(firstBrowserStatusToken, emailStatusToken);
  const rotatedStatusAccessResponse = await callApi(worker, env, "/api/v1/orders/status-access", {
    method: "POST",
    cookie,
    body: { sessionId: "cs_test_checkout123" }
  });
  assert.equal(rotatedStatusAccessResponse.status, 200, await rotatedStatusAccessResponse.clone().text());
  const browserStatusToken = (await rotatedStatusAccessResponse.json()).token;
  assert.notEqual(browserStatusToken, firstBrowserStatusToken);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM order_status_tokens WHERE purpose = 'browser' AND revoked_at IS NULL").get().count, 1);
  const rotatedBrowserStatus = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET",
    headers: { Authorization: `Bearer ${firstBrowserStatusToken}` }
  });
  assert.equal(rotatedBrowserStatus.status, 401);

  const operationsRateBeforeUnauthorized = native.prepare("SELECT COALESCE(SUM(hits), 0) AS count FROM rate_limits").get().count;
  const unauthorizedOperations = await callApi(worker, env, "/api/v1/internal/orders", { method: "GET" });
  assert.equal(unauthorizedOperations.status, 401);
  const wrongOperations = await callApi(worker, env, "/api/v1/internal/orders", {
    method: "GET",
    headers: { Authorization: `Bearer ${"x".repeat(32)}` }
  });
  assert.equal(wrongOperations.status, 401);
  assert.equal(native.prepare("SELECT COALESCE(SUM(hits), 0) AS count FROM rate_limits").get().count, operationsRateBeforeUnauthorized);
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
  const originalRouteSlotId = detail.route.slotId;
  let routeSlotId = originalRouteSlotId;
  assert.deepEqual(detail.recipient, { name: "Ada Lovelace", email: "ada@example.com", phone: "+13035550199" });
  assert.equal(detail.address.postalCode, "80302");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = ? AND action = 'operations.order_viewed'").get(orderId).count, 1);

  const missingNonEventSchedule = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/transitions`, {
    method: "POST",
    headers: operatorHeaders,
    body: { action: "schedule", employeeRef: "employee_7", scheduledAt: now + 60 * 60 * 1000 }
  });
  assert.equal(missingNonEventSchedule.status, 400);
  assert.equal((await missingNonEventSchedule.json()).error, "non_event_review_required");

  native.prepare("UPDATE compliance_controls SET approved = 0 WHERE control = 'delivery_permit'").run();
  const blockedSchedule = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/transitions`, {
    method: "POST",
    headers: operatorHeaders,
    body: {
      action: "schedule", employeeRef: "employee_7", scheduledAt: now + 60 * 60 * 1000,
      nonEventConfirmed: true, nonEventEvidenceRef: "test-non-event-review-initial"
    }
  });
  assert.equal(blockedSchedule.status, 409);
  assert.equal((await blockedSchedule.json()).error, "delivery_controls_inactive");
  native.prepare("UPDATE compliance_controls SET approved = 1 WHERE control = 'delivery_permit'").run();

  Date.now = () => Number(detail.route.startsAt) - 20 * 60 * 1000;
  const serverAssignedSchedule = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/transitions`, {
    method: "POST",
    headers: operatorHeaders,
    body: {
      action: "schedule", employeeRef: "not-on-roster", scheduledAt: now + 60 * 60 * 1000,
      nonEventConfirmed: true, nonEventEvidenceRef: "test-non-event-review-initial"
    }
  });
  assert.equal(serverAssignedSchedule.status, 200, await serverAssignedSchedule.clone().text());
  Date.now = () => now;
  assert.deepEqual({ ...native.prepare("SELECT assigned_employee_ref, scheduled_at FROM deliveries WHERE id = ?").get(deliveryId) }, {
    assigned_employee_ref: "employee_7",
    scheduled_at: now + 2 * 24 * 60 * 60 * 1000
  });
  const originalRouteStartsAt = Number(detail.route.startsAt);
  native.prepare(`
    INSERT INTO delivery_employee_eligibility_revocations (
      id, eligibility_review_id, revoked_at, reason_code, evidence_ref, recorded_by_ref, recorded_at
    ) VALUES ('employee_7_revocation_v1', 'employee_eligibility_employee_7', ?,
      'employment-ended', 'test-employment-termination-0001', 'role:test-reviewer', ?)
  `).run(originalRouteStartsAt, originalRouteStartsAt);
  Date.now = () => originalRouteStartsAt;
  const revokedEligibilityReadiness = await callApi(worker, env, "/api/v1/internal/readiness", {
    method: "GET", headers: operatorHeaders
  });
  assert.equal(revokedEligibilityReadiness.status, 200, await revokedEligibilityReadiness.clone().text());
  const revokedEligibilityDigest = (await revokedEligibilityReadiness.json()).releaseBinding.employeeRosterDigest;
  assert.notEqual(revokedEligibilityDigest, initialEmployeeRosterDigest);
  const revokedEmployeeDispatch = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/transitions`, {
    method: "POST",
    headers: operatorHeaders,
    body: { action: "start", employeeRef: "employee_7" }
  });
  assert.equal(revokedEmployeeDispatch.status, 409);
  assert.equal((await revokedEmployeeDispatch.json()).error, "delivery_compliance_evidence_unavailable");
  Date.now = () => now;
  const replacementStartsAt = now + 3 * 24 * 60 * 60 * 1000;
  const replacementRouteSlotId = "route_slot_reassignment_1";
  seedEmployeeEligibility(native, {
    id: "employee_eligibility_employee_8",
    employeeRef: "employee_8",
    now,
    validThrough: now + 45 * 24 * 60 * 60 * 1000
  });
  const originalRoster = env.DELIVERY_EMPLOYEE_REFS;
  env.DELIVERY_EMPLOYEE_REFS = "employee_8";
  const routeCreateBody = {
    zoneId: "zone_1",
    startsAtLocal: mountainLocalDateTime(now, 10, 12),
    endsAtLocal: mountainLocalDateTime(now, 10, 14),
    cutoffAtLocal: mountainLocalDateTime(now, 10, 11),
    timeZone: "America/Denver",
    stopCapacity: 2,
    employeeRef: "employee_8",
    employeeEligibilityId: "employee_eligibility_employee_8",
    retailLicenseEvidenceId: "location_1_retail_license_v1",
    deliveryPermitEvidenceId: "location_1_delivery_permit_v1",
    evidenceRef: "test-route-opening-evidence-0001",
    idempotencyKey: "test-route-opening-0001"
  };
  const unconfirmedRouteCreate = await callApi(worker, env, "/api/v1/internal/route-slots", {
    method: "POST", headers: operatorHeaders, body: routeCreateBody
  });
  assert.equal(unconfirmedRouteCreate.status, 400);
  assert.equal((await unconfirmedRouteCreate.json()).error, "route_slot_confirmation_required");
  const confirmedRouteCreate = await callApi(worker, env, "/api/v1/internal/route-slots", {
    method: "POST", headers: operatorHeaders, body: { ...routeCreateBody, confirmed: true }
  });
  assert.equal(confirmedRouteCreate.status, 201, await confirmedRouteCreate.clone().text());
  const duplicateRouteCreate = await callApi(worker, env, "/api/v1/internal/route-slots", {
    method: "POST", headers: operatorHeaders, body: { ...routeCreateBody, confirmed: true }
  });
  assert.equal(duplicateRouteCreate.status, 200, await duplicateRouteCreate.clone().text());
  assert.equal((await duplicateRouteCreate.json()).duplicate, true);
  env.DELIVERY_EMPLOYEE_REFS = originalRoster;
  const reviewedEligibilityReadiness = await callApi(worker, env, "/api/v1/internal/readiness", {
    method: "GET", headers: operatorHeaders
  });
  assert.equal(reviewedEligibilityReadiness.status, 200, await reviewedEligibilityReadiness.clone().text());
  assert.notEqual((await reviewedEligibilityReadiness.json()).releaseBinding.employeeRosterDigest, revokedEligibilityDigest);
  native.prepare(`
    INSERT INTO delivery_route_slots (
      id, zone_id, starts_at, ends_at, cutoff_at, stop_capacity, status,
      assigned_employee_ref, evidence_ref, idempotency_key, created_at, updated_at,
      employee_eligibility_id, retail_license_evidence_id, delivery_permit_evidence_id
    ) VALUES (?, 'zone_1', ?, ?, ?, 1, 'open', 'employee_8',
      'replacement-route-evidence-0001', 'replacement-route-slot-0001', ?, ?,
      'employee_eligibility_employee_8', 'location_1_retail_license_v1', 'location_1_delivery_permit_v1')
  `).run(
    replacementRouteSlotId,
    replacementStartsAt,
    replacementStartsAt + 3 * 60 * 60 * 1000,
    replacementStartsAt - 30 * 60 * 1000,
    now,
    now
  );
  env.DELIVERY_EMPLOYEE_REFS = "employee_8";
  const rosterDriftReadiness = await callApi(worker, env, "/api/v1/internal/readiness", {
    method: "GET", headers: operatorHeaders
  });
  assert.equal(rosterDriftReadiness.status, 200, await rosterDriftReadiness.clone().text());
  const rosterDriftReport = await rosterDriftReadiness.json();
  const rosterDriftCheck = rosterDriftReport.checks.find((check) => check.id === "route_capacity");
  assert.equal(rosterDriftCheck.status, "blocked");
  assert.match(rosterDriftCheck.detail, /1 booked route has inactive zone, location, roster, or exact evidence/);
  assert.equal(rosterDriftReport.summary.ineligibleBookedRoutes, 1);
  const rosterDriftRoutes = await callApi(worker, env, "/api/v1/internal/route-slots", {
    method: "GET", headers: operatorHeaders
  });
  assert.equal(rosterDriftRoutes.status, 200, await rosterDriftRoutes.clone().text());
  const rosterDriftRouteList = (await rosterDriftRoutes.json()).slots;
  assert.equal(rosterDriftRouteList.find((slot) => slot.id === originalRouteSlotId).assignedEmployeeEligible, false);
  assert.equal(rosterDriftRouteList.find((slot) => slot.id === originalRouteSlotId).exactEvidenceValid, false);
  assert.equal(rosterDriftRouteList.find((slot) => slot.id === replacementRouteSlotId).assignedEmployeeEligible, true);
  native.prepare("UPDATE delivery_zones SET status = 'disabled' WHERE id = 'zone_1'").run();
  const inactiveZoneRoutesResponse = await callApi(worker, env, "/api/v1/internal/route-slots", {
    method: "GET", headers: operatorHeaders
  });
  assert.equal(inactiveZoneRoutesResponse.status, 200, await inactiveZoneRoutesResponse.clone().text());
  const inactiveZoneRoute = (await inactiveZoneRoutesResponse.json()).slots.find((slot) => slot.id === replacementRouteSlotId);
  assert.equal(inactiveZoneRoute.exactEvidenceValid, true);
  assert.equal(inactiveZoneRoute.routeEligible, false);
  assert.deepEqual(inactiveZoneRoute.eligibilityIssues, ["zone_inactive"]);
  native.prepare("UPDATE delivery_zones SET status = 'active' WHERE id = 'zone_1'").run();
  const financialBeforeRouteMove = { ...native.prepare(`
    SELECT status, subtotal_amount, discount_amount, delivery_amount, tax_amount,
      total_amount, refunded_amount FROM orders WHERE id = ?
  `).get(orderId) };
  const inventoryBeforeRouteMove = native.prepare(`
    SELECT id, quantity_available FROM inventory_lots ORDER BY id
  `).all().map((row) => ({ ...row }));
  const inventoryReservationsBeforeRouteMove = native.prepare(`
    SELECT lot_id, quantity, status FROM inventory_reservations
    WHERE checkout_id = (SELECT checkout_id FROM orders WHERE id = ?) ORDER BY lot_id
  `).all(orderId).map((row) => ({ ...row }));
  const routeMoveBody = {
    toSlotId: replacementRouteSlotId,
    reasonCode: "driver-unavailable",
    evidenceRef: "driver-callout-record-0001",
    idempotencyKey: "route-reassignment-0001",
    occurredAt: now,
    nonEventConfirmed: true,
    nonEventEvidenceRef: "test-non-event-reassignment-0001",
    confirmed: true
  };
  const unauthorizedRouteMove = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/route-reassignments`, {
    method: "POST", body: routeMoveBody
  });
  assert.equal(unauthorizedRouteMove.status, 401);
  const routeMove = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/route-reassignments`, {
    method: "POST", headers: operatorHeaders, body: routeMoveBody
  });
  assert.equal(routeMove.status, 201, await routeMove.clone().text());
  const routeMoveResult = await routeMove.json();
  assert.deepEqual({
    recorded: routeMoveResult.recorded,
    duplicate: routeMoveResult.duplicate,
    fromSlotId: routeMoveResult.fromSlotId,
    toSlotId: routeMoveResult.toSlotId,
    assignedEmployeeRef: routeMoveResult.assignedEmployeeRef,
    scheduledAt: routeMoveResult.scheduledAt,
    customerNotificationQueued: routeMoveResult.customerNotificationQueued
  }, {
    recorded: true,
    duplicate: false,
    fromSlotId: originalRouteSlotId,
    toSlotId: replacementRouteSlotId,
    assignedEmployeeRef: "employee_8",
    scheduledAt: replacementStartsAt,
    customerNotificationQueued: true
  });
  const duplicateRouteMove = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/route-reassignments`, {
    method: "POST", headers: operatorHeaders, body: routeMoveBody
  });
  assert.equal(duplicateRouteMove.status, 200);
  assert.equal((await duplicateRouteMove.json()).duplicate, true);
  const conflictingRouteMove = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/route-reassignments`, {
    method: "POST", headers: operatorHeaders,
    body: { ...routeMoveBody, evidenceRef: "different-driver-evidence-0001" }
  });
  assert.equal(conflictingRouteMove.status, 409);
  assert.deepEqual(native.prepare(`
    SELECT slot_id, status FROM delivery_route_reservations WHERE delivery_id = ?
    ORDER BY CASE status WHEN 'cancelled' THEN 0 ELSE 1 END, slot_id
  `).all(deliveryId).map((row) => ({ ...row })), [
    { slot_id: originalRouteSlotId, status: "cancelled" },
    { slot_id: replacementRouteSlotId, status: "confirmed" }
  ]);
  assert.deepEqual({ ...native.prepare(`
    SELECT from_slot_id, to_slot_id, reason_code, evidence_ref, actor_ref
    FROM delivery_route_reassignments WHERE delivery_id = ?
  `).get(deliveryId) }, {
    from_slot_id: originalRouteSlotId,
    to_slot_id: replacementRouteSlotId,
    reason_code: "driver-unavailable",
    evidence_ref: "driver-callout-record-0001",
    actor_ref: "operator:route-desk"
  });
  assert.throws(
    () => native.prepare("UPDATE delivery_route_reassignments SET evidence_ref = 'rewritten-evidence' WHERE delivery_id = ?").run(deliveryId),
    /route_reassignment_update_forbidden/
  );
  assert.throws(
    () => native.prepare("DELETE FROM delivery_route_reassignments WHERE delivery_id = ?").run(deliveryId),
    /route_reassignment_delete_forbidden/
  );
  assert.deepEqual({ ...native.prepare(`
    SELECT status, subtotal_amount, discount_amount, delivery_amount, tax_amount,
      total_amount, refunded_amount FROM orders WHERE id = ?
  `).get(orderId) }, financialBeforeRouteMove);
  assert.deepEqual(native.prepare(`
    SELECT id, quantity_available FROM inventory_lots ORDER BY id
  `).all().map((row) => ({ ...row })), inventoryBeforeRouteMove);
  assert.deepEqual(native.prepare(`
    SELECT lot_id, quantity, status FROM inventory_reservations
    WHERE checkout_id = (SELECT checkout_id FROM orders WHERE id = ?) ORDER BY lot_id
  `).all(orderId).map((row) => ({ ...row })), inventoryReservationsBeforeRouteMove);
  assert.deepEqual({ ...native.prepare(`
    SELECT route_slot_id, status, assigned_employee_ref, scheduled_at FROM deliveries WHERE id = ?
  `).get(deliveryId) }, {
    route_slot_id: replacementRouteSlotId,
    status: "scheduled",
    assigned_employee_ref: "employee_8",
    scheduled_at: replacementStartsAt
  });
  assert.equal(native.prepare(`
    SELECT COUNT(*) AS count FROM commerce_outbox
    WHERE subject_ref = ? AND kind = 'delivery_update'
  `).get(`${deliveryId}:route-reassigned:${routeMoveBody.idempotencyKey}`).count, 1);
  native.prepare("UPDATE delivery_route_slots SET status = 'in_progress', updated_at = ? WHERE id = ?")
    .run(replacementStartsAt, replacementRouteSlotId);
  const missedRouteObservedAt = replacementStartsAt + 3 * 60 * 60 * 1000 + 60 * 1000;
  const recoveryRouteStartsAt = missedRouteObservedAt + 24 * 60 * 60 * 1000;
  const recoveryRouteSlotId = "route_slot_missed_recovery_1";
  native.prepare(`
    INSERT INTO delivery_route_slots (
      id, zone_id, starts_at, ends_at, cutoff_at, stop_capacity, status,
      assigned_employee_ref, evidence_ref, idempotency_key, created_at, updated_at,
      employee_eligibility_id, retail_license_evidence_id, delivery_permit_evidence_id
    ) VALUES (?, 'zone_1', ?, ?, ?, 1, 'open', 'employee_8',
      'missed-route-recovery-evidence-0001', 'missed-route-recovery-slot-0001', ?, ?,
      'employee_eligibility_employee_8', 'location_1_retail_license_v1', 'location_1_delivery_permit_v1')
  `).run(
    recoveryRouteSlotId,
    recoveryRouteStartsAt,
    recoveryRouteStartsAt + 3 * 60 * 60 * 1000,
    recoveryRouteStartsAt - 30 * 60 * 1000,
    now,
    now
  );
  Date.now = () => missedRouteObservedAt;
  const missedRouteReadiness = await callApi(worker, env, "/api/v1/internal/readiness", {
    method: "GET", headers: operatorHeaders
  });
  assert.equal(missedRouteReadiness.status, 200, await missedRouteReadiness.clone().text());
  const missedRouteReport = await missedRouteReadiness.json();
  assert.equal(missedRouteReport.checks.find((check) => check.id === "delivery_recovery").status, "blocked");
  assert.equal(missedRouteReport.summary.deliveryRecoveryIssues, 1);
  const missedRouteMoveBody = {
    toSlotId: recoveryRouteSlotId,
    reasonCode: "missed-undispatched-route",
    evidenceRef: "missed-route-incident-0001",
    idempotencyKey: "route-reassignment-missed-0001",
    occurredAt: missedRouteObservedAt,
    nonEventConfirmed: true,
    nonEventEvidenceRef: "test-non-event-reassignment-0002",
    confirmed: true
  };
  const missedRouteMove = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/route-reassignments`, {
    method: "POST", headers: operatorHeaders, body: missedRouteMoveBody
  });
  assert.equal(missedRouteMove.status, 201, await missedRouteMove.clone().text());
  const missedRouteMoveResult = await missedRouteMove.json();
  assert.deepEqual({
    fromSlotId: missedRouteMoveResult.fromSlotId,
    toSlotId: missedRouteMoveResult.toSlotId,
    scheduledAt: missedRouteMoveResult.scheduledAt,
    customerNotificationQueued: missedRouteMoveResult.customerNotificationQueued
  }, {
    fromSlotId: replacementRouteSlotId,
    toSlotId: recoveryRouteSlotId,
    scheduledAt: recoveryRouteStartsAt,
    customerNotificationQueued: true
  });
  assert.deepEqual(native.prepare(`
    SELECT slot_id, status FROM delivery_route_reservations WHERE delivery_id = ?
    ORDER BY slot_id
  `).all(deliveryId).map((row) => ({ ...row })), [
    { slot_id: originalRouteSlotId, status: "cancelled" },
    { slot_id: recoveryRouteSlotId, status: "confirmed" },
    { slot_id: replacementRouteSlotId, status: "cancelled" }
  ]);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM delivery_route_reassignments WHERE delivery_id = ?").get(deliveryId).count, 2);
  assert.equal(native.prepare("SELECT status FROM delivery_route_slots WHERE id = ?").get(replacementRouteSlotId).status, "completed");
  Date.now = () => now;
  const recoveredReadiness = await callApi(worker, env, "/api/v1/internal/readiness", {
    method: "GET", headers: operatorHeaders
  });
  const recoveredReadinessReport = await recoveredReadiness.json();
  assert.equal(recoveredReadinessReport.summary.deliveryRecoveryIssues, 0);
  assert.equal(recoveredReadinessReport.summary.ineligibleBookedRoutes, 0);
  routeSlotId = recoveryRouteSlotId;
  const routeCloseBody = {
    action: "close",
    reasonCode: "booking-cutoff",
    evidenceRef: "route-close-evidence-0001",
    idempotencyKey: "route-close-transition-0001"
  };
  const routeClose = await callApi(worker, env, `/api/v1/internal/route-slots/${routeSlotId}/transitions`, {
    method: "POST", headers: operatorHeaders, body: routeCloseBody
  });
  assert.equal(routeClose.status, 201, await routeClose.clone().text());
  const duplicateRouteClose = await callApi(worker, env, `/api/v1/internal/route-slots/${routeSlotId}/transitions`, {
    method: "POST", headers: operatorHeaders, body: routeCloseBody
  });
  assert.equal(duplicateRouteClose.status, 200);
  assert.equal((await duplicateRouteClose.json()).duplicate, true);
  const conflictingRouteClose = await callApi(worker, env, `/api/v1/internal/route-slots/${routeSlotId}/transitions`, {
    method: "POST", headers: operatorHeaders,
    body: { ...routeCloseBody, evidenceRef: "different-route-close-evidence" }
  });
  assert.equal(conflictingRouteClose.status, 409);
  const blockedRouteCancel = await callApi(worker, env, `/api/v1/internal/route-slots/${routeSlotId}/transitions`, {
    method: "POST", headers: operatorHeaders,
    body: {
      action: "cancel", reasonCode: "weather-cancel", evidenceRef: "route-cancel-evidence-0001",
      idempotencyKey: "route-cancel-transition-0001"
    }
  });
  assert.equal(blockedRouteCancel.status, 409);
  const earlyStart = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/transitions`, {
    method: "POST",
    headers: operatorHeaders,
    body: { action: "start", employeeRef: "employee_8" }
  });
  assert.equal(earlyStart.status, 409);
  assert.equal((await earlyStart.json()).error, "route_dispatch_window_closed");
  Date.now = () => recoveryRouteStartsAt - 45 * 60 * 1000;
  const beforeCutoffStart = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/transitions`, {
    method: "POST", headers: operatorHeaders, body: { action: "start", employeeRef: "employee_8" }
  });
  assert.equal(beforeCutoffStart.status, 409);
  assert.equal((await beforeCutoffStart.json()).error, "route_dispatch_not_ready");
  Date.now = () => recoveryRouteStartsAt;
  const start = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/transitions`, {
    method: "POST",
    headers: operatorHeaders,
    body: { action: "start", employeeRef: "employee_8" }
  });
  assert.equal(start.status, 200, await start.clone().text());
  const missingHandoffNonEvent = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/transitions`, {
    method: "POST",
    headers: operatorHeaders,
    body: {
      action: "delivered",
      employeeRef: "employee_8",
      idTypeChecked: "driver_license",
      recipientAgeConfirmed: true,
      addressConfirmed: true
    }
  });
  assert.equal(missingHandoffNonEvent.status, 400);
  assert.equal((await missingHandoffNonEvent.json()).error, "handoff_checks_required");
  native.prepare("UPDATE compliance_controls SET approved = 0 WHERE control = 'delivery_permit'").run();
  const blockedHandoff = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/transitions`, {
    method: "POST",
    headers: operatorHeaders,
    body: {
      action: "delivered",
      employeeRef: "employee_8",
      idTypeChecked: "driver_license",
      recipientAgeConfirmed: true,
      addressConfirmed: true,
      handoffNonEventConfirmed: true,
      handoffNonEventEvidenceRef: "test-handoff-non-event-0001"
    }
  });
  assert.equal(blockedHandoff.status, 409);
  assert.equal((await blockedHandoff.json()).error, "delivery_controls_inactive");
  native.prepare("UPDATE compliance_controls SET approved = 1 WHERE control = 'delivery_permit'").run();
  const delivered = await callApi(worker, env, `/api/v1/internal/deliveries/${deliveryId}/transitions`, {
    method: "POST",
    headers: operatorHeaders,
    body: {
      action: "delivered",
      employeeRef: "employee_8",
      idTypeChecked: "driver_license",
      recipientAgeConfirmed: true,
      addressConfirmed: true,
      handoffNonEventConfirmed: true,
      handoffNonEventEvidenceRef: "test-handoff-non-event-0001"
    }
  });
  assert.equal(delivered.status, 200, await delivered.clone().text());
  Date.now = originalDateNow;
  assert.equal(native.prepare("SELECT status FROM orders WHERE id = ?").get(orderId).status, "delivered");
  assert.equal(native.prepare("SELECT id_type_checked FROM deliveries WHERE id = ?").get(deliveryId).id_type_checked, "driver_license");
  const complianceSnapshot = native.prepare(`
    SELECT origin_retail_location_id, order_received_channel, retail_license_evidence_id,
      delivery_permit_evidence_id, employee_eligibility_id, handoff_employee_ref,
      handoff_non_event_evidence_ref, id_type_checked, address_evidence_digest
    FROM delivery_compliance_snapshots WHERE delivery_id = ?
  `).get(deliveryId);
  assert.deepEqual({ ...complianceSnapshot }, {
    origin_retail_location_id: "location_1",
    order_received_channel: "web_checkout",
    retail_license_evidence_id: "location_1_retail_license_v1",
    delivery_permit_evidence_id: "location_1_delivery_permit_v1",
    employee_eligibility_id: "employee_eligibility_employee_8",
    handoff_employee_ref: "employee_8",
    handoff_non_event_evidence_ref: "test-handoff-non-event-0001",
    id_type_checked: "driver_license",
    address_evidence_digest: complianceSnapshot.address_evidence_digest
  });
  assert.match(complianceSnapshot.address_evidence_digest, /^[a-f0-9]{64}$/);
  assert.throws(
    () => native.prepare("UPDATE delivery_compliance_snapshots SET id_type_checked = 'passport' WHERE delivery_id = ?").run(deliveryId),
    /delivery_compliance_snapshot_update_forbidden/
  );
  const minimumHandoffRetention = recoveryRouteStartsAt + 400 * 24 * 60 * 60 * 1000;
  assert.ok(native.prepare("SELECT retention_delete_at FROM deliveries WHERE id = ?").get(deliveryId).retention_delete_at >= minimumHandoffRetention);
  assert.ok(native.prepare("SELECT retention_delete_at FROM orders WHERE id = ?").get(orderId).retention_delete_at >= minimumHandoffRetention);
  assert.throws(
    () => native.prepare("UPDATE deliveries SET retention_delete_at = ? WHERE id = ?").run(minimumHandoffRetention - 1, deliveryId),
    /delivery_handoff_retention_too_short/
  );
  assert.deepEqual(native.prepare(`
    SELECT slot_id, status FROM delivery_route_reservations WHERE delivery_id = ?
    ORDER BY CASE status WHEN 'cancelled' THEN 0 ELSE 1 END, slot_id
  `).all(deliveryId).map((row) => ({ ...row })), [
    { slot_id: originalRouteSlotId, status: "cancelled" },
    { slot_id: replacementRouteSlotId, status: "cancelled" },
    { slot_id: recoveryRouteSlotId, status: "completed" }
  ]);
  assert.equal(native.prepare("SELECT status FROM delivery_route_slots WHERE id = ?").get(originalRouteSlotId).status, "open");
  assert.equal(native.prepare("SELECT status FROM delivery_route_slots WHERE id = ?").get(routeSlotId).status, "completed");
  assert.throws(
    () => native.prepare("UPDATE delivery_route_reservations SET order_id = 'rewritten-order' WHERE delivery_id = ?").run(deliveryId),
    /route_reservation_identity_immutable/
  );
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = ? AND action LIKE 'delivery.%'").get(orderId).count, 5);
  const routeAudit = native.prepare("SELECT actor_ref, metadata_json FROM audit_events WHERE object_ref = ? AND action = 'delivery.out_for_delivery'").get(orderId);
  assert.equal(routeAudit.actor_ref, "operator:route-desk");
  assert.equal(JSON.parse(routeAudit.metadata_json).assignedEmployeeRef, "employee_8");
  native.prepare(`
    INSERT INTO delivery_employee_eligibility_revocations (
      id, eligibility_review_id, revoked_at, reason_code, evidence_ref, recorded_by_ref, recorded_at
    ) VALUES ('employee_8_revocation_v1', 'employee_eligibility_employee_8', ?,
      'employment-ended', 'test-employment-termination-0002', 'role:test-reviewer', ?)
  `).run(recoveryRouteStartsAt, recoveryRouteStartsAt);
  const revokedRouteStorefront = await callApi(worker, env, "/api/v1/storefront", { method: "GET" });
  assert.equal((await revokedRouteStorefront.json()).commerce.available, false);
  const revokedRouteCheckout = await callApi(worker, env, "/api/v1/checkout/flows", {
    method: "POST", body: { turnstileToken: "valid-revoked-route-checkout", memberInvite }
  });
  assert.equal(revokedRouteCheckout.status, 503);
  assert.equal((await revokedRouteCheckout.json()).error, "checkout_unavailable");
  env.DELIVERY_EMPLOYEE_REFS = originalRoster;
  const normalCustodyItem = native.prepare("SELECT lot_id FROM order_items WHERE order_id = ? ORDER BY lot_id LIMIT 1").get(orderId);
  const normalReturn = await callApi(worker, env, `/api/v1/internal/orders/${orderId}/inventory-dispositions`, {
    method: "POST", headers: operatorHeaders,
    body: {
      lotId: normalCustodyItem.lot_id, quantity: 1, fromBucket: "customer", toBucket: "quarantine",
      reasonCode: "return-intake", evidenceRef: "normal-return-evidence-0001",
      idempotencyKey: "custody-normal-return-0001"
    }
  });
  assert.equal(normalReturn.status, 201, await normalReturn.clone().text());
  const normalDamage = await callApi(worker, env, `/api/v1/internal/orders/${orderId}/inventory-dispositions`, {
    method: "POST", headers: operatorHeaders,
    body: {
      lotId: normalCustodyItem.lot_id, quantity: 1, fromBucket: "quarantine", toBucket: "damaged",
      reasonCode: "seal-opened", evidenceRef: "normal-damage-evidence-0001",
      idempotencyKey: "custody-normal-damage-0001"
    }
  });
  assert.equal(normalDamage.status, 201, await normalDamage.clone().text());
  const normalDestroy = await callApi(worker, env, `/api/v1/internal/orders/${orderId}/inventory-dispositions`, {
    method: "POST", headers: operatorHeaders,
    body: {
      lotId: normalCustodyItem.lot_id, quantity: 1, fromBucket: "damaged", toBucket: "destroyed",
      reasonCode: "destroyed-return", evidenceRef: "normal-destruction-evidence-0001",
      idempotencyKey: "custody-normal-destroy-0001"
    }
  });
  assert.equal(normalDestroy.status, 201, await normalDestroy.clone().text());
  assert.throws(
    () => native.prepare("UPDATE deliveries SET status = 'scheduled', updated_at = ? WHERE id = ?").run(Date.now(), deliveryId),
    /delivery_status_transition_invalid/
  );
  const deliveredOrderResponse = await callApi(worker, env, `/api/v1/orders/status?session_id=${encodeURIComponent("cs_test_checkout123")}`, { method: "GET", cookie });
  assert.equal((await deliveredOrderResponse.json()).orderStatus, "delivered");

  native.prepare("UPDATE checkout_flows SET expires_at = ?").run(Date.now() - 1);
  const expiredFlowStatus = await callApi(worker, env, `/api/v1/orders/status?session_id=${encodeURIComponent("cs_test_checkout123")}`, { method: "GET", cookie });
  assert.equal(expiredFlowStatus.status, 401);
  const browserTokenStatus = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET",
    headers: { Authorization: `Bearer ${browserStatusToken}` }
  });
  assert.equal(browserTokenStatus.status, 200, await browserTokenStatus.clone().text());
  const durableStatus = await browserTokenStatus.json();
  assert.deepEqual(Object.keys(durableStatus).sort(), [
    "deliveryDay", "deliveryStatus", "financialState", "items", "mode", "orderStatus",
    "paymentStatus", "reference", "referenceType", "scheduledAt", "supportEmail", "totals"
  ]);
  assert.equal(durableStatus.reference, order.reference);
  assert.equal(durableStatus.orderStatus, "delivered");
  assert.doesNotMatch(JSON.stringify(durableStatus), /ada@example\.com|123 Main Street|pi_checkout123|cs_test_checkout123/i);
  const emailTokenStatus = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET",
    headers: { Authorization: `Bearer ${emailStatusToken}` }
  });
  assert.equal(emailTokenStatus.status, 200);
  native.prepare("UPDATE order_status_tokens SET expires_at = ? WHERE token_hash = ?").run(Date.now() - 1, await sha256(emailStatusToken));
  const expiredTokenStatus = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET",
    headers: { Authorization: `Bearer ${emailStatusToken}` }
  });
  assert.equal(expiredTokenStatus.status, 401);
  const randomTokenStatus = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET",
    headers: { Authorization: `Bearer ost_${"x".repeat(43)}` }
  });
  assert.equal(randomTokenStatus.status, 401);
  native.prepare("UPDATE order_status_tokens SET expires_at = ? WHERE token_hash = ?")
    .run(Date.now() + 60 * 60 * 1000, await sha256(emailStatusToken));
  const restoredEmailTokenStatus = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET",
    headers: { Authorization: `Bearer ${emailStatusToken}` }
  });
  assert.equal(restoredEmailTokenStatus.status, 200);
  providerState.loseStatusReissueResponseOnce = true;
  const reissueTasks = [];
  const reissuedStatusAccess = await callApi(worker, env, `/api/v1/internal/orders/${orderId}/status-access`, {
    method: "POST",
    headers: operatorHeaders,
    body: { action: "reissue", purpose: "email" },
    pendingTasks: reissueTasks
  });
  assert.equal(reissuedStatusAccess.status, 200, await reissuedStatusAccess.clone().text());
  assert.equal((await reissuedStatusAccess.json()).duplicate, false);
  await Promise.all(reissueTasks);
  const pendingReplacement = native.prepare(`
    SELECT token.id, token.delivery_pending, token.revoked_at, outbox.id AS outbox_id,
      outbox.status AS outbox_status, outbox.last_error_code
    FROM order_status_tokens token JOIN commerce_outbox outbox ON outbox.capability_token_id = token.id
    WHERE token.order_id = ? AND token.purpose = 'email' AND token.delivery_pending = 1
  `).get(orderId);
  assert.ok(pendingReplacement, JSON.stringify({
    tokens: native.prepare("SELECT id, purpose, delivery_pending, revoked_at FROM order_status_tokens WHERE order_id = ?").all(orderId),
    outboxes: native.prepare("SELECT id, status, capability_token_id, last_error_code FROM commerce_outbox WHERE capability_token_id IS NOT NULL").all()
  }));
  assert.deepEqual({
    delivery_pending: pendingReplacement.delivery_pending,
    revoked_at: pendingReplacement.revoked_at,
    outbox_status: pendingReplacement.outbox_status,
    last_error_code: pendingReplacement.last_error_code
  }, {
    delivery_pending: 1,
    revoked_at: null,
    outbox_status: "pending",
    last_error_code: "email_response_lost_after_acceptance"
  });
  assert.equal(native.prepare(`
    SELECT COUNT(*) AS count FROM order_status_tokens
    WHERE order_id = ? AND purpose = 'email' AND revoked_at IS NULL
  `).get(orderId).count, 2);
  const replacementMessage = providerState.emails.findLast((email) => email.template === "snus-order-status-link");
  const replacementToken = new URLSearchParams(new URL(replacementMessage.statusUrl).hash.slice(1)).get("token");
  const oldBeforeAcceptance = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET", headers: { Authorization: `Bearer ${emailStatusToken}` }
  });
  const newBeforeAcceptance = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET", headers: { Authorization: `Bearer ${replacementToken}` }
  });
  assert.equal(oldBeforeAcceptance.status, 200);
  assert.equal(newBeforeAcceptance.status, 401);
  const providerCallsBeforeDuplicate = providerState.emails.length;
  const duplicateReissue = await callApi(worker, env, `/api/v1/internal/orders/${orderId}/status-access`, {
    method: "POST",
    headers: operatorHeaders,
    body: { action: "reissue", purpose: "email" }
  });
  assert.equal(duplicateReissue.status, 200);
  assert.equal((await duplicateReissue.json()).duplicate, true);
  assert.equal(providerState.emails.length, providerCallsBeforeDuplicate);
  providerState.loseStatusReissueResponseOnce = true;
  native.prepare("UPDATE commerce_outbox SET attempts = 11, next_attempt_at = ? WHERE id = ?")
    .run(Date.now(), pendingReplacement.outbox_id);
  await processCommerceOutbox(env, pendingReplacement.outbox_id);
  assert.deepEqual({ ...native.prepare(`
    SELECT token.delivery_pending, outbox.status AS outbox_status, outbox.attempts, outbox.last_error_code
    FROM order_status_tokens token JOIN commerce_outbox outbox ON outbox.capability_token_id = token.id
    WHERE token.id = ?
  `).get(pendingReplacement.id) }, {
    delivery_pending: 1,
    outbox_status: "failed",
    attempts: 12,
    last_error_code: "email_response_lost_after_acceptance"
  });
  const statusIncident = native.prepare("SELECT metadata_json FROM audit_events WHERE id = ?")
    .get(`notification:terminal:commerce:${pendingReplacement.outbox_id}`);
  assert.ok(statusIncident);
  assert.deepEqual(JSON.parse(statusIncident.metadata_json), {
    queue: "commerce",
    kind: "order_confirmation",
    outboxRef: pendingReplacement.outbox_id,
    errorCode: "email_response_lost_after_acceptance",
    attempts: 12,
    queuedAt: JSON.parse(statusIncident.metadata_json).queuedAt,
    terminalAt: JSON.parse(statusIncident.metadata_json).terminalAt
  });
  assert.doesNotMatch(statusIncident.metadata_json, new RegExp(`${replacementToken}|${pendingReplacement.id}`));
  const statusRetry = await callApi(worker, env, `/api/v1/internal/notifications/commerce/${pendingReplacement.outbox_id}/retry`, {
    method: "POST", headers: operatorHeaders
  });
  assert.equal(statusRetry.status, 200, await statusRetry.clone().text());
  await processCommerceOutbox(env, pendingReplacement.outbox_id);
  const reissueProviderKeys = providerState.emailIdempotencyKeys.slice(-2);
  assert.equal(reissueProviderKeys.length, 2);
  assert.equal(reissueProviderKeys[0], reissueProviderKeys[1]);
  assert.deepEqual({ ...native.prepare(`
    SELECT token.delivery_pending, token.revoked_at, outbox.status AS outbox_status, outbox.last_error_code
    FROM order_status_tokens token JOIN commerce_outbox outbox ON outbox.capability_token_id = token.id
    WHERE token.id = ?
  `).get(pendingReplacement.id) }, {
    delivery_pending: 0,
    revoked_at: null,
    outbox_status: "sent",
    last_error_code: null
  });
  const statusResolution = native.prepare("SELECT metadata_json FROM audit_events WHERE id = ?")
    .get(`notification:resolution:commerce:${pendingReplacement.outbox_id}`);
  assert.equal(JSON.parse(statusResolution.metadata_json).resolution, "provider_accepted");
  assert.doesNotMatch(statusResolution.metadata_json, new RegExp(`${replacementToken}|${pendingReplacement.id}`));
  const oldAfterAcceptance = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET", headers: { Authorization: `Bearer ${emailStatusToken}` }
  });
  const newAfterAcceptance = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET", headers: { Authorization: `Bearer ${replacementToken}` }
  });
  assert.equal(oldAfterAcceptance.status, 401);
  assert.equal(newAfterAcceptance.status, 200);
  const ambiguousReissue = await callApi(worker, env, `/api/v1/internal/orders/${orderId}/status-access`, {
    method: "POST",
    headers: operatorHeaders,
    body: { action: "reissue", purpose: "all" }
  });
  assert.equal(ambiguousReissue.status, 400);
  assert.equal((await ambiguousReissue.json()).error, "invalid_status_access_reissue_purpose");
  native.prepare("UPDATE checkout_flows SET expires_at = ?").run(Date.now() + 60 * 60 * 1000);
  const originalDb = env.DB;
  let injectedBrowserRevocation = false;
  env.DB = {
    prepare: (...args) => originalDb.prepare(...args),
    batch: async (statements) => {
      if (!injectedBrowserRevocation) {
        injectedBrowserRevocation = true;
        native.prepare("UPDATE orders SET browser_status_access_disabled_at = ? WHERE id = ?")
          .run(Date.now(), orderId);
      }
      return originalDb.batch(statements);
    }
  };
  const racedBootstrap = await callApi(worker, env, "/api/v1/orders/status-access", {
    method: "POST",
    cookie,
    body: { sessionId: "cs_test_checkout123" }
  });
  env.DB = originalDb;
  assert.equal(racedBootstrap.status, 403, await racedBootstrap.clone().text());
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM order_status_tokens WHERE order_id = ? AND purpose = 'browser' AND revoked_at IS NULL").get(orderId).count, 0);

  const racedBrowserToken = `ost_${"r".repeat(43)}`;
  native.prepare(`
    INSERT INTO order_status_tokens (id, order_id, token_hash, purpose, issued_at, expires_at)
    VALUES ('raced_browser_token', ?, ?, 'browser', ?, ?)
  `).run(orderId, await sha256(racedBrowserToken), Date.now(), Date.now() + 60 * 60 * 1000);
  const racedBrowserStatus = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET",
    headers: { Authorization: `Bearer ${racedBrowserToken}` }
  });
  assert.equal(racedBrowserStatus.status, 401);
  const revokedAccess = await callApi(worker, env, `/api/v1/internal/orders/${orderId}/status-access`, {
    method: "POST",
    headers: operatorHeaders,
    body: { action: "revoke", purpose: "all" }
  });
  assert.equal(revokedAccess.status, 200, await revokedAccess.clone().text());
  assert.equal((await revokedAccess.json()).revoked, 2);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = ? AND action LIKE 'order.status_access_%'").get(orderId).count, 3);
  assert.ok(native.prepare("SELECT browser_status_access_disabled_at FROM orders WHERE id = ?").get(orderId).browser_status_access_disabled_at > 0);
  const revokedFlowStatus = await callApi(worker, env, `/api/v1/orders/status?session_id=${encodeURIComponent("cs_test_checkout123")}`, { method: "GET", cookie });
  assert.equal(revokedFlowStatus.status, 403);
  assert.equal((await revokedFlowStatus.json()).error, "order_status_browser_disabled");
  const revokedBootstrap = await callApi(worker, env, "/api/v1/orders/status-access", {
    method: "POST",
    cookie,
    body: { sessionId: "cs_test_checkout123" }
  });
  assert.equal(revokedBootstrap.status, 403);
  const revokedTokenStatus = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET",
    headers: { Authorization: `Bearer ${browserStatusToken}` }
  });
  assert.equal(revokedTokenStatus.status, 401);

  const partialRefundEvent = JSON.stringify({
    id: "evt_partialrefund123",
    type: "charge.refunded",
    livemode: false,
    data: {
      object: {
        id: "ch_partialrefund123",
        payment_intent: "pi_checkout123",
        amount: 1720,
        amount_refunded: 500,
        refunded: false,
        currency: "usd"
      }
    }
  });
  const partialRefund = await signedStripeRequest(worker, env, partialRefundEvent);
  assert.equal(partialRefund.status, 200, await partialRefund.clone().text());
  const partiallyRefundedOrder = native.prepare("SELECT status, refunded_amount FROM orders WHERE id = ?").get(orderId);
  assert.equal(partiallyRefundedOrder.status, "delivered");
  assert.equal(partiallyRefundedOrder.refunded_amount, 500);
  assert.equal(native.prepare("SELECT status FROM deliveries WHERE id = ?").get(deliveryId).status, "delivered");
  assert.equal(native.prepare("SELECT status FROM checkout_attempts").get().status, "paid");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = ? AND action = 'order.partial_refund'").get(orderId).count, 2);

  const fullRefundEvent = JSON.stringify({
    id: "evt_fullrefund123",
    type: "charge.refunded",
    livemode: false,
    data: {
      object: {
        id: "ch_fullrefund123",
        payment_intent: "pi_checkout123",
        amount: 1720,
        amount_refunded: 1720,
        refunded: true,
        currency: "usd"
      }
    }
  });
  const fullRefund = await signedStripeRequest(worker, env, fullRefundEvent);
  assert.equal(fullRefund.status, 200, await fullRefund.clone().text());
  const fullyRefundedOrder = native.prepare("SELECT status, refunded_amount FROM orders WHERE id = ?").get(orderId);
  assert.equal(fullyRefundedOrder.status, "refunded");
  assert.equal(fullyRefundedOrder.refunded_amount, 1720);
  assert.equal(native.prepare("SELECT status FROM deliveries WHERE id = ?").get(deliveryId).status, "delivered");
  assert.equal(native.prepare("SELECT status FROM checkout_attempts").get().status, "refunded");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = ? AND action = 'order.refunded'").get(orderId).count, 1);

  const custodyItem = native.prepare("SELECT lot_id, quantity FROM order_items WHERE order_id = ? ORDER BY lot_id DESC LIMIT 1").get(orderId);
  const custodyOccurredAt = Date.now();
  const invalidDirectRestock = await callApi(worker, env, `/api/v1/internal/orders/${orderId}/inventory-dispositions`, {
    method: "POST",
    headers: operatorHeaders,
    body: {
      lotId: custodyItem.lot_id, quantity: 1, fromBucket: "customer", toBucket: "available",
      reasonCode: "return-inspection", evidenceRef: "inspection-evidence-001",
      idempotencyKey: "custody-invalid-direct-0001", occurredAt: custodyOccurredAt
    }
  });
  assert.equal(invalidDirectRestock.status, 400);
  const returnIntakeBody = {
    lotId: custodyItem.lot_id, quantity: 1, fromBucket: "customer", toBucket: "quarantine",
    reasonCode: "return-intake", evidenceRef: "inspection-evidence-001",
    idempotencyKey: "custody-return-intake-0001"
  };
  Date.now = () => custodyOccurredAt - 25 * 60 * 60 * 1000;
  const returnIntake = await callApi(worker, env, `/api/v1/internal/orders/${orderId}/inventory-dispositions`, {
    method: "POST", headers: operatorHeaders, body: returnIntakeBody
  });
  Date.now = originalDateNow;
  assert.equal(returnIntake.status, 201, await returnIntake.clone().text());
  const duplicateReturnIntake = await callApi(worker, env, `/api/v1/internal/orders/${orderId}/inventory-dispositions`, {
    method: "POST", headers: operatorHeaders, body: returnIntakeBody
  });
  assert.equal(duplicateReturnIntake.status, 200);
  assert.equal((await duplicateReturnIntake.json()).duplicate, true);
  const staleInventoryLots = await callApi(worker, env, "/api/v1/internal/inventory/lots?include_empty=true", { headers: operatorHeaders });
  assert.equal(staleInventoryLots.status, 200, await staleInventoryLots.clone().text());
  assert.deepEqual((await staleInventoryLots.json()).custodyBlockers.map(({ kind, orderId: blockerOrderId, lotId, quantity }) => ({
    kind, orderId: blockerOrderId, lotId, quantity
  })), [{ kind: "stale_quarantine", orderId, lotId: custodyItem.lot_id, quantity: 1 }]);
  const availableBeforeRestock = native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = ?").get(custodyItem.lot_id).quantity_available;
  const inspectedRestock = await callApi(worker, env, `/api/v1/internal/orders/${orderId}/inventory-dispositions`, {
    method: "POST",
    headers: operatorHeaders,
    body: {
      lotId: custodyItem.lot_id, quantity: 1, fromBucket: "quarantine", toBucket: "available",
      reasonCode: "sealed-inspection", evidenceRef: "inspection-evidence-002",
      idempotencyKey: "custody-inspected-restock-0001", occurredAt: custodyOccurredAt
    }
  });
  assert.equal(inspectedRestock.status, 201, await inspectedRestock.clone().text());
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = ?").get(custodyItem.lot_id).quantity_available, availableBeforeRestock + 1);
  assert.throws(() => native.prepare("DELETE FROM inventory_custody_movements WHERE order_id = ?").run(orderId), /inventory_custody_delete_forbidden/);

  const inventoryLots = await callApi(worker, env, "/api/v1/internal/inventory/lots?include_empty=true", { headers: operatorHeaders });
  assert.equal(inventoryLots.status, 200);
  const inventoryLotsPayload = await inventoryLots.json();
  assert.deepEqual(inventoryLotsPayload.custodyBlockers, []);
  assert.equal(inventoryLotsPayload.lots.some((lot) => lot.id === custodyItem.lot_id && lot.receiptVerified), true);
  assert.equal(inventoryLotsPayload.lots.some((lot) => lot.id === "lot_bad" && !lot.receiptVerified), true);
  const receiptNow = Date.now();
  const receiveLotBody = {
    sku: "SKU-1",
    lotCode: "LOT-1",
    supplierInvoiceRef: "supplier-invoice-new-0001",
    evidenceRef: "receiving-evidence-new-0001",
    quantityInvoiced: 3,
    quantityCounted: 3,
    quantityAccepted: 3,
    quantityRejected: 0,
    receivedAt: receiptNow,
    expiresAt: receiptNow + 90 * 24 * 60 * 60 * 1000,
    idempotencyKey: "inventory-receipt-api-0001"
  };
  const receivedLot = await callApi(worker, env, "/api/v1/internal/inventory/lots", {
    method: "POST", headers: operatorHeaders, body: receiveLotBody
  });
  assert.equal(receivedLot.status, 201, await receivedLot.clone().text());
  const receivedLotPayload = await receivedLot.json();
  const duplicateReceivedLot = await callApi(worker, env, "/api/v1/internal/inventory/lots", {
    method: "POST", headers: operatorHeaders, body: receiveLotBody
  });
  assert.equal(duplicateReceivedLot.status, 200);
  assert.equal((await duplicateReceivedLot.json()).duplicate, true);
  const conflictingReceivedLot = await callApi(worker, env, "/api/v1/internal/inventory/lots", {
    method: "POST", headers: operatorHeaders,
    body: { ...receiveLotBody, quantityInvoiced: 2, quantityCounted: 2, quantityAccepted: 2 }
  });
  assert.equal(conflictingReceivedLot.status, 409);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM inventory_lots WHERE sku = 'SKU-1' AND lot_code = 'LOT-1'").get().count, 2);
  assert.throws(
    () => native.prepare("UPDATE inventory_lots SET lot_code = 'CHANGED' WHERE id = ?").run(receivedLotPayload.lotId),
    /inventory_received_fields_immutable/
  );
  const lotAdjustmentBody = {
    kind: "damage", quantity: 1, reasonCode: "damaged-seal", evidenceRef: "damage-photo-0001",
    idempotencyKey: "lot-damage-adjustment-0001"
  };
  const availableBeforeDamage = native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = ?").get(custodyItem.lot_id).quantity_available;
  const lotAdjustment = await callApi(worker, env, `/api/v1/internal/inventory/lots/${custodyItem.lot_id}/adjustments`, {
    method: "POST", headers: operatorHeaders, body: lotAdjustmentBody
  });
  assert.equal(lotAdjustment.status, 201, await lotAdjustment.clone().text());
  const duplicateLotAdjustment = await callApi(worker, env, `/api/v1/internal/inventory/lots/${custodyItem.lot_id}/adjustments`, {
    method: "POST", headers: operatorHeaders, body: lotAdjustmentBody
  });
  assert.equal(duplicateLotAdjustment.status, 200);
  assert.equal((await duplicateLotAdjustment.json()).duplicate, true);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = ?").get(custodyItem.lot_id).quantity_available, availableBeforeDamage - 1);
  assert.throws(() => native.prepare("DELETE FROM inventory_lot_adjustments WHERE lot_id = ?").run(custodyItem.lot_id), /inventory_adjustment_delete_forbidden/);

  const stalePartialRefundEvent = JSON.stringify({
    id: "evt_stalepartialrefund123",
    type: "charge.refunded",
    livemode: false,
    data: {
      object: {
        id: "ch_stalepartialrefund123",
        payment_intent: "pi_checkout123",
        amount: 1720,
        amount_refunded: 500,
        refunded: false,
        currency: "usd"
      }
    }
  });
  const stalePartialRefund = await signedStripeRequest(worker, env, stalePartialRefundEvent);
  assert.equal(stalePartialRefund.status, 200, await stalePartialRefund.clone().text());
  const preservedFullRefund = native.prepare("SELECT status, refunded_amount FROM orders WHERE id = ?").get(orderId);
  assert.equal(preservedFullRefund.status, "refunded");
  assert.equal(preservedFullRefund.refunded_amount, 1720);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = ? AND action = 'order.refund_snapshot_ignored'").get(orderId).count, 1);

  const expiredRetentionAt = Date.now() - 1;
  native.prepare("UPDATE deliveries SET delivered_at = ?, retention_delete_at = ? WHERE id = ?")
    .run(expiredRetentionAt - 400 * 24 * 60 * 60 * 1000, expiredRetentionAt, deliveryId);
  native.prepare("UPDATE orders SET retention_delete_at = ? WHERE id = ?").run(expiredRetentionAt, orderId);
  const retentionMaintenance = await callApi(worker, env, "/api/v1/internal/maintenance", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` },
    body: {}
  });
  assert.equal(retentionMaintenance.status, 200, await retentionMaintenance.clone().text());
  const redactedOrder = native.prepare("SELECT recipient_name_cipher, customer_email_cipher, customer_phone_cipher, pii_key_version FROM orders WHERE id = ?").get(orderId);
  assert.equal(redactedOrder.recipient_name_cipher, null);
  assert.equal(redactedOrder.customer_email_cipher, null);
  assert.equal(redactedOrder.customer_phone_cipher, null);
  assert.equal(redactedOrder.pii_key_version, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = ? AND action = 'order.pii_redacted'").get(orderId).count, 1);
});

test("Stripe webhook leases and exhausted attempts remain retryable and escalate once", async (context) => {
  const { db, native } = createMigratedD1();
  const encodedKey = Buffer.alloc(32, 23).toString("base64");
  const env = lifecycleEnv(db, encodedKey);
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    if (String(url) === env.EMAIL_PROVIDER_ENDPOINT) return Response.json({ queued: true });
    throw new Error(`Unexpected provider request: ${url}`);
  };
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  native.exec(`
    CREATE TRIGGER fail_durable_event_once
    BEFORE UPDATE ON payment_events
    WHEN NEW.event_id = 'evt_durable123' AND NEW.status = 'ignored'
    BEGIN
      SELECT RAISE(ABORT, 'simulated_processing_failure');
    END;
  `);
  const durableEvent = JSON.stringify({
    id: "evt_durable123",
    type: "customer.created",
    livemode: false,
    data: { object: { id: "cus_durable123" } }
  });
  const failedDurableIngress = await signedStripeRequest(worker, env, durableEvent);
  assert.equal(failedDurableIngress.status, 500);
  const durableInbox = native.prepare("SELECT status, payload_cipher, payload_hash, next_attempt_at FROM payment_events WHERE event_id = 'evt_durable123'").get();
  assert.equal(durableInbox.status, "failed");
  assert.ok(durableInbox.payload_cipher.length > 20);
  assert.doesNotMatch(durableInbox.payload_cipher, /customer\.created|cus_durable123/);
  assert.equal(durableInbox.payload_hash, await sha256(durableEvent));
  native.prepare("UPDATE payment_events SET next_attempt_at = ? WHERE event_id = 'evt_durable123'").run(Date.now() - 1);
  const failedDurableRecovery = await callApi(worker, env, "/api/v1/internal/maintenance", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` },
    body: {}
  });
  assert.equal(failedDurableRecovery.status, 200, await failedDurableRecovery.clone().text());
  assert.deepEqual({ ...native.prepare("SELECT status, attempts FROM payment_events WHERE event_id = 'evt_durable123'").get() }, {
    status: "failed",
    attempts: 2
  });
  native.exec("DROP TRIGGER fail_durable_event_once");
  native.prepare("UPDATE payment_events SET next_attempt_at = ? WHERE event_id = 'evt_durable123'").run(Date.now() - 1);
  const durableRecovery = await callApi(worker, env, "/api/v1/internal/maintenance", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` },
    body: {}
  });
  assert.equal(durableRecovery.status, 200, await durableRecovery.clone().text());
  assert.equal(native.prepare("SELECT status FROM payment_events WHERE event_id = 'evt_durable123'").get().status, "ignored");
  native.prepare(`
    UPDATE payment_events
    SET payload_cipher = NULL, payload_iv = NULL, pii_key_version = NULL, payload_delete_at = NULL
    WHERE event_id = 'evt_durable123'
  `).run();
  const completedRedelivery = await signedStripeRequest(worker, env, durableEvent);
  assert.equal(completedRedelivery.status, 200, await completedRedelivery.clone().text());
  assert.equal(native.prepare("SELECT payload_cipher FROM payment_events WHERE event_id = 'evt_durable123'").get().payload_cipher, null);

  native.exec(`
    CREATE TRIGGER fail_operator_event_once
    BEFORE UPDATE ON payment_events
    WHEN NEW.event_id = 'evt_operator123' AND NEW.status = 'ignored'
    BEGIN
      SELECT RAISE(ABORT, 'simulated_operator_recovery');
    END;
  `);
  const operatorEvent = JSON.stringify({
    id: "evt_operator123",
    type: "customer.updated",
    livemode: false,
    data: { object: { id: "cus_operator123" } }
  });
  assert.equal((await signedStripeRequest(worker, env, operatorEvent)).status, 500);
  native.exec("DROP TRIGGER fail_operator_event_once");
  const unauthorizedReplay = await callApi(worker, env, "/api/v1/internal/payment-events/evt_operator123/retry", { method: "POST", body: {} });
  assert.equal(unauthorizedReplay.status, 401);
  const operatorReplay = await callApi(worker, env, "/api/v1/internal/payment-events/evt_operator123/retry", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` },
    body: {}
  });
  assert.equal(operatorReplay.status, 200, await operatorReplay.clone().text());
  assert.equal(native.prepare("SELECT status FROM payment_events WHERE event_id = 'evt_operator123'").get().status, "ignored");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = 'evt_operator123' AND action = 'payment.webhook_recovery_started'").get().count, 1);

  const leaseEvent = JSON.stringify({
    id: "evt_lease123",
    type: "checkout.session.completed",
    livemode: false,
    data: { object: { id: "cs_test_lease123" } }
  });
  native.prepare(`
    INSERT INTO payment_events (
      provider, event_id, event_type, object_ref, livemode, payload_hash, status, received_at, attempts, last_attempt_at
    ) VALUES ('stripe', 'evt_lease123', 'checkout.session.completed', 'cs_test_lease123', 0, ?, 'processing', ?, 1, ?)
  `).run(await sha256(leaseEvent), Date.now(), Date.now());
  const leaseResponse = await signedStripeRequest(worker, env, leaseEvent);
  assert.equal(leaseResponse.status, 503);
  assert.equal((await leaseResponse.json()).error, "webhook_processing_pending");
  assert.equal(native.prepare("SELECT status FROM payment_events WHERE event_id = 'evt_lease123'").get().status, "processing");
  const activeLeaseReplay = await callApi(worker, env, "/api/v1/internal/payment-events/evt_lease123/retry", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` },
    body: {}
  });
  assert.equal(activeLeaseReplay.status, 409);
  assert.equal((await activeLeaseReplay.json()).error, "payment_event_processing");
  assert.equal(native.prepare("SELECT attempts FROM payment_events WHERE event_id = 'evt_lease123'").get().attempts, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = 'evt_lease123' AND action = 'payment.webhook_recovery_started'").get().count, 0);

  const corruptReceivedAt = Date.now() - 10 * 60 * 1000;
  native.prepare(`
    INSERT INTO payment_events (
      provider, event_id, event_type, object_ref, livemode, payload_hash, status, received_at,
      attempts, last_attempt_at, payload_cipher, payload_iv, pii_key_version, payload_delete_at
    ) VALUES ('stripe', 'evt_corruptstale123', 'customer.updated', 'cus_corruptstale123', 0, ?, 'processing', ?, 23, ?, 'corrupt', 'corrupt', 1, ?)
  `).run("f".repeat(64), corruptReceivedAt, corruptReceivedAt, Date.now() + 60 * 60 * 1000);
  const corruptRecovery = await callApi(worker, env, "/api/v1/internal/maintenance", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` },
    body: {}
  });
  assert.equal(corruptRecovery.status, 200, await corruptRecovery.clone().text());
  assert.deepEqual({ ...native.prepare("SELECT status, attempts, error_code, next_attempt_at FROM payment_events WHERE event_id = 'evt_corruptstale123'").get() }, {
    status: "failed",
    attempts: 24,
    error_code: "webhook_attempts_exhausted",
    next_attempt_at: null
  });
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = 'evt_corruptstale123' AND action = 'payment.webhook_attempts_exhausted'").get().count, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM commerce_outbox WHERE subject_ref = 'payment-event:evt_corruptstale123'").get().count, 1);
  const repeatCorruptRecovery = await callApi(worker, env, "/api/v1/internal/maintenance", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` },
    body: {}
  });
  assert.equal(repeatCorruptRecovery.status, 200, await repeatCorruptRecovery.clone().text());
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = 'evt_corruptstale123' AND action = 'payment.webhook_attempts_exhausted'").get().count, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM commerce_outbox WHERE subject_ref = 'payment-event:evt_corruptstale123'").get().count, 1);

  const finalLeaseEvent = JSON.stringify({
    id: "evt_finallease123",
    type: "checkout.session.completed",
    livemode: false,
    data: { object: { id: "cs_test_finallease123" } }
  });
  native.prepare(`
    INSERT INTO payment_events (
      provider, event_id, event_type, object_ref, livemode, payload_hash, status, received_at, attempts, last_attempt_at
    ) VALUES ('stripe', 'evt_finallease123', 'checkout.session.completed', 'cs_test_finallease123', 0, ?, 'processing', ?, 24, ?)
  `).run(await sha256(finalLeaseEvent), Date.now(), Date.now());
  const finalLeaseResponse = await signedStripeRequest(worker, env, finalLeaseEvent);
  assert.equal(finalLeaseResponse.status, 503);
  assert.equal((await finalLeaseResponse.json()).error, "webhook_processing_pending");
  assert.equal(native.prepare("SELECT status FROM payment_events WHERE event_id = 'evt_finallease123'").get().status, "processing");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = 'evt_finallease123'").get().count, 0);

  const exhaustedEvent = JSON.stringify({
    id: "evt_exhausted123",
    type: "checkout.session.completed",
    livemode: false,
    data: { object: { id: "cs_test_exhausted123" } }
  });
  native.prepare(`
    INSERT INTO payment_events (
      provider, event_id, event_type, object_ref, livemode, payload_hash, status, received_at, attempts, last_attempt_at, error_code
    ) VALUES ('stripe', 'evt_exhausted123', 'checkout.session.completed', 'cs_test_exhausted123', 0, ?, 'failed', ?, 24, ?, 'processing_failed')
  `).run(await sha256(exhaustedEvent), Date.now(), Date.now());
  native.exec(`
    CREATE TRIGGER fail_webhook_exhaustion_audit
    BEFORE INSERT ON audit_events
    WHEN NEW.action = 'payment.webhook_attempts_exhausted'
    BEGIN
      SELECT RAISE(ABORT, 'simulated_atomic_batch_failure');
    END;
  `);
  const failedEscalation = await signedStripeRequest(worker, env, exhaustedEvent);
  assert.equal(failedEscalation.status, 500);
  assert.equal(native.prepare("SELECT error_code FROM payment_events WHERE event_id = 'evt_exhausted123'").get().error_code, "processing_failed");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = 'evt_exhausted123' AND action = 'payment.webhook_attempts_exhausted'").get().count, 0);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM commerce_outbox WHERE subject_ref = 'payment-event:evt_exhausted123'").get().count, 0);
  native.exec("DROP TRIGGER fail_webhook_exhaustion_audit");
  const pendingTasks = [];
  const exhaustedResponse = await signedStripeRequest(worker, env, exhaustedEvent, pendingTasks);
  assert.equal(exhaustedResponse.status, 503);
  assert.equal((await exhaustedResponse.json()).error, "webhook_attempts_exhausted");
  await Promise.all(pendingTasks);
  const exhaustedRow = native.prepare("SELECT status, attempts, error_code FROM payment_events WHERE event_id = 'evt_exhausted123'").get();
  assert.equal(exhaustedRow.status, "failed");
  assert.equal(exhaustedRow.attempts, 24);
  assert.equal(exhaustedRow.error_code, "webhook_attempts_exhausted");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = 'evt_exhausted123' AND action = 'payment.webhook_attempts_exhausted'").get().count, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM commerce_outbox WHERE subject_ref = 'payment-event:evt_exhausted123'").get().count, 1);

  const replay = await signedStripeRequest(worker, env, exhaustedEvent);
  assert.equal(replay.status, 503);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = 'evt_exhausted123' AND action = 'payment.webhook_attempts_exhausted'").get().count, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM commerce_outbox WHERE subject_ref = 'payment-event:evt_exhausted123'").get().count, 1);

  const legacyPartialEvent = JSON.stringify({
    id: "evt_legacypartial123",
    type: "checkout.session.completed",
    livemode: false,
    data: { object: { id: "cs_test_legacypartial123" } }
  });
  native.prepare(`
    INSERT INTO payment_events (
      provider, event_id, event_type, object_ref, livemode, payload_hash, status, received_at, attempts, last_attempt_at, error_code
    ) VALUES ('stripe', 'evt_legacypartial123', 'checkout.session.completed', 'cs_test_legacypartial123', 0, ?, 'failed', ?, 24, ?, 'webhook_attempts_exhausted')
  `).run(await sha256(legacyPartialEvent), Date.now(), Date.now());
  const legacyTasks = [];
  const repairedLegacy = await signedStripeRequest(worker, env, legacyPartialEvent, legacyTasks);
  assert.equal(repairedLegacy.status, 503);
  await Promise.all(legacyTasks);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = 'evt_legacypartial123' AND action = 'payment.webhook_attempts_exhausted'").get().count, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM commerce_outbox WHERE subject_ref = 'payment-event:evt_legacypartial123'").get().count, 1);
});

test("maintenance converts a paid expiring Checkout into an ops-visible non-routable exception", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  seedCommerce(native, now);
  const encodedKey = Buffer.alloc(32, 29).toString("base64");
  const env = lifecycleEnv(db, encodedKey);
  const seeded = await seedCreatedCheckout(native, encodedKey, now, "paid123");
  const providerState = { emails: [] };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = expiryProviderFetch(providerState, seeded, "paid");
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const maintenance = await callApi(worker, env, "/api/v1/internal/maintenance", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` },
    body: {}
  });
  assert.equal(maintenance.status, 200, await maintenance.clone().text());
  assert.equal(native.prepare("SELECT status FROM checkout_attempts WHERE id = ?").get(seeded.checkoutId).status, "paid_exception");
  assert.equal(native.prepare("SELECT status FROM inventory_reservations WHERE checkout_id = ?").get(seeded.checkoutId).status, "consumed");
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 8);
  const exceptionOrder = native.prepare(`
    SELECT id, status, provider_payment_ref, payment_amount_authority,
      subtotal_amount, delivery_amount, tax_amount, total_amount
    FROM orders WHERE checkout_id = ?
  `).get(seeded.checkoutId);
  assert.equal(exceptionOrder.status, "paid_exception");
  assert.equal(exceptionOrder.provider_payment_ref, "pi_paid123");
  assert.equal(exceptionOrder.payment_amount_authority, "provider_reported");
  assert.deepEqual(
    {
      subtotal_amount: exceptionOrder.subtotal_amount,
      delivery_amount: exceptionOrder.delivery_amount,
      tax_amount: exceptionOrder.tax_amount,
      total_amount: exceptionOrder.total_amount
    },
    { subtotal_amount: 2000, delivery_amount: 500, tax_amount: 200, total_amount: 2700 }
  );
  const exceptionDelivery = native.prepare("SELECT status, failed_reason FROM deliveries WHERE order_id = ?").get(exceptionOrder.id);
  assert.equal(exceptionDelivery.status, "cancelled");
  assert.equal(exceptionDelivery.failed_reason, "payment_confirmed_during_expiry_reconciliation");
  assert.equal(native.prepare("SELECT quantity FROM order_items WHERE order_id = ?").get(exceptionOrder.id).quantity, 2);
  const exceptionNotice = providerState.emails.find((email) => email.template === "snus-order-paid-exception");
  assert.equal(exceptionNotice.email, "ada@example.com");
  assert.match(exceptionNotice.statusUrl, /^https:\/\/shop\.example\.com\/order-confirmation\.html\?ref=SS-[A-F0-9]{12}#token=ost_/);
  const exceptionStatusToken = new URLSearchParams(new URL(exceptionNotice.statusUrl).hash.slice(1)).get("token");
  assert.equal(native.prepare("SELECT purpose FROM order_status_tokens WHERE order_id = ?").get(exceptionOrder.id).purpose, "email");
  const publicExceptionResponse = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET",
    headers: { Authorization: `Bearer ${exceptionStatusToken}` }
  });
  assert.equal(publicExceptionResponse.status, 200, await publicExceptionResponse.clone().text());
  const publicException = await publicExceptionResponse.json();
  assert.equal(publicException.paymentStatus, "paid_exception");
  assert.equal(publicException.financialState, "exception");
  assert.equal(publicException.totals.reportedChargedAmount, 2700);
  assert.equal(publicException.totals.subtotalAmount, null);
  assert.equal(publicException.items.length, 0);

  const ops = await callApi(worker, env, "/api/v1/internal/orders?status=paid_exception", {
    method: "GET",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` }
  });
  assert.equal(ops.status, 200, await ops.clone().text());
  assert.equal((await ops.json()).orders[0].id, exceptionOrder.id);

  const delayedEvent = JSON.stringify({
    id: "evt_delayedpaid123",
    type: "checkout.session.completed",
    livemode: false,
    data: { object: { id: seeded.sessionId } }
  });
  const delayedWebhook = await signedStripeRequest(worker, env, delayedEvent);
  assert.equal(delayedWebhook.status, 200, await delayedWebhook.clone().text());
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders WHERE checkout_id = ?").get(seeded.checkoutId).count, 1);
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 8);
  assert.equal(native.prepare("SELECT status FROM inventory_reservations WHERE checkout_id = ?").get(seeded.checkoutId).status, "consumed");
});

test("maintenance releases stock only after Stripe confirms an unpaid session is expired", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  seedCommerce(native, now);
  const encodedKey = Buffer.alloc(32, 31).toString("base64");
  const env = lifecycleEnv(db, encodedKey);
  const seeded = await seedCreatedCheckout(native, encodedKey, now, "unpaid123");
  const providerState = { emails: [] };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    if (String(url) === env.EMAIL_PROVIDER_ENDPOINT) return Response.json({ queued: true });
    throw new Error("Stripe unavailable");
  };
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const unavailableMaintenance = await callApi(worker, env, "/api/v1/internal/maintenance", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` },
    body: {}
  });
  assert.equal(unavailableMaintenance.status, 500, await unavailableMaintenance.clone().text());
  assert.equal(native.prepare("SELECT status FROM maintenance_state WHERE id = 1").get().status, "failed");
  assert.equal(native.prepare("SELECT status FROM checkout_attempts WHERE id = ?").get(seeded.checkoutId).status, "created");
  assert.equal(native.prepare("SELECT status FROM inventory_reservations WHERE checkout_id = ?").get(seeded.checkoutId).status, "reserved");
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 8);

  globalThis.fetch = expiryProviderFetch(providerState, seeded, "unpaid");
  const maintenance = await callApi(worker, env, "/api/v1/internal/maintenance", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` },
    body: {}
  });
  assert.equal(maintenance.status, 200, await maintenance.clone().text());
  assert.equal(providerState.expired, true);
  assert.equal(native.prepare("SELECT status FROM checkout_attempts WHERE id = ?").get(seeded.checkoutId).status, "expired");
  assert.equal(native.prepare("SELECT status FROM inventory_reservations WHERE checkout_id = ?").get(seeded.checkoutId).status, "expired");
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 10);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders WHERE checkout_id = ?").get(seeded.checkoutId).count, 0);
});

test("paid exceptions do not label a local fallback total as provider-reported", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  seedCommerce(native, now);
  const encodedKey = Buffer.alloc(32, 33).toString("base64");
  const env = lifecycleEnv(db, encodedKey);
  const seeded = await seedCreatedCheckout(native, encodedKey, now, "missingtotal123");
  const providerState = { emails: [] };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = expiryProviderFetch(providerState, seeded, "paid", { omitAmountTotal: true });
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const maintenance = await callApi(worker, env, "/api/v1/internal/maintenance", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` },
    body: {}
  });
  assert.equal(maintenance.status, 200, await maintenance.clone().text());
  const order = native.prepare("SELECT id, total_amount, payment_amount_authority FROM orders WHERE checkout_id = ?").get(seeded.checkoutId);
  assert.equal(order.total_amount, 2500);
  assert.equal(order.payment_amount_authority, "local_fallback");
  const notice = providerState.emails.find((email) => email.template === "snus-order-paid-exception");
  const token = new URLSearchParams(new URL(notice.statusUrl).hash.slice(1)).get("token");
  const response = await callApi(worker, env, "/api/v1/orders/status", {
    method: "GET",
    headers: { Authorization: `Bearer ${token}` }
  });
  assert.equal(response.status, 200, await response.clone().text());
  const status = await response.json();
  assert.equal(status.financialState, "exception");
  assert.equal(status.totals.reportedChargedAmount, null);
});

test("unmaterialized paid exceptions converge through refund and dispute events without fabricating an order", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  seedCommerce(native, now);
  const encodedKey = Buffer.alloc(32, 35).toString("base64");
  const env = lifecycleEnv(db, encodedKey);
  const seeded = await seedCreatedCheckout(native, encodedKey, now, "unmaterialized123");
  native.prepare("UPDATE checkout_attempts SET status = 'creating', route_slot_id = 'route_slot_1' WHERE id = ?").run(seeded.checkoutId);
  native.prepare(`
    INSERT INTO delivery_route_reservations (
      id, slot_id, checkout_id, renewal_attempt_id, order_id, delivery_id,
      status, hold_expires_at, created_at, updated_at
    ) VALUES (?, 'route_slot_1', ?, NULL, NULL, NULL, 'held', ?, ?, ?)
  `).run(crypto.randomUUID(), seeded.checkoutId, now + 10 * 60 * 1000, now, now);
  native.prepare("UPDATE checkout_attempts SET status = 'created' WHERE id = ?").run(seeded.checkoutId);

  const providerState = {
    emails: [],
    charge: {
      id: "ch_unmaterialized123",
      payment_intent: "pi_unmaterialized123",
      amount: 2700,
      amount_refunded: 0,
      refunded: false,
      currency: "eur",
      livemode: false
    }
  };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options = {}) => {
    const target = String(url);
    if (target === env.EMAIL_PROVIDER_ENDPOINT) {
      providerState.emails.push(JSON.parse(options.body));
      return Response.json({ queued: true });
    }
    if (target.endsWith(`/v1/checkout/sessions/${seeded.sessionId}`) && options.method === "GET") {
      return Response.json({
        id: seeded.sessionId,
        client_reference_id: seeded.checkoutId,
        metadata: { checkout_id: seeded.checkoutId, flow_id: seeded.flowId },
        customer: seeded.customerRef,
        customer_details: { email: "ada@example.com" },
        payment_intent: "pi_unmaterialized123",
        payment_status: "paid",
        mode: "payment",
        status: "complete",
        livemode: false,
        automatic_tax: { enabled: true, status: null },
        currency: "eur",
        amount_subtotal: 2500,
        amount_total: 2700,
        total_details: { amount_discount: 0, amount_tax: 200 }
      });
    }
    if (target.endsWith("/v1/charges/ch_unmaterialized123") && options.method === "GET") {
      return Response.json(providerState.charge);
    }
    throw new Error(`Unexpected provider request: ${options.method || "GET"} ${target}`);
  };
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const maintenance = await callApi(worker, env, "/api/v1/internal/maintenance", {
    method: "POST", headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` }, body: {}
  });
  assert.equal(maintenance.status, 200, await maintenance.clone().text());
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders WHERE checkout_id = ?").get(seeded.checkoutId).count, 0);
  assert.deepEqual({ ...native.prepare(`
    SELECT provider_payment_ref, provider_currency, amount_total, amount_authority,
      refunded_amount, refund_status, dispute_status, financial_status, resolution_state,
      claims_released_at, last_event_id
    FROM checkout_exception_financials WHERE checkout_id = ?
  `).get(seeded.checkoutId) }, {
    provider_payment_ref: "pi_unmaterialized123",
    provider_currency: "eur",
    amount_total: 2700,
    amount_authority: "provider_session",
    refunded_amount: 0,
    refund_status: "none",
    dispute_status: "none",
    financial_status: "paid",
    resolution_state: "manual_review",
    claims_released_at: null,
    last_event_id: null
  });
  assert.equal(native.prepare("SELECT status FROM inventory_reservations WHERE checkout_id = ?").get(seeded.checkoutId).status, "consumed");
  assert.equal(native.prepare("SELECT status FROM delivery_route_reservations WHERE checkout_id = ?").get(seeded.checkoutId).status, "released");
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 8);

  const partialRefundEvent = JSON.stringify({
    id: "evt_unmaterializedpartial123",
    type: "charge.refunded",
    livemode: false,
    data: { object: { ...providerState.charge, amount_refunded: 400, refunded: false } }
  });
  const partialRefund = await signedStripeRequest(worker, env, partialRefundEvent);
  assert.equal(partialRefund.status, 200, await partialRefund.clone().text());
  assert.deepEqual({ ...native.prepare(`
    SELECT refunded_amount, refund_status, dispute_status, financial_status, resolution_state, claims_released_at
    FROM checkout_exception_financials WHERE checkout_id = ?
  `).get(seeded.checkoutId) }, {
    refunded_amount: 400,
    refund_status: "partial",
    dispute_status: "none",
    financial_status: "partially_refunded",
    resolution_state: "partial_refund_review",
    claims_released_at: null
  });
  assert.equal(native.prepare("SELECT status FROM inventory_reservations WHERE checkout_id = ?").get(seeded.checkoutId).status, "consumed");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM checkout_exception_financial_events WHERE checkout_id = ?").get(seeded.checkoutId).count, 1);
  const duplicatePartialRefund = await signedStripeRequest(worker, env, partialRefundEvent);
  assert.equal(duplicatePartialRefund.status, 200);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM checkout_exception_financial_events WHERE checkout_id = ?").get(seeded.checkoutId).count, 1);

  const staleRefundEvent = JSON.stringify({
    id: "evt_unmaterializedstale123",
    type: "charge.refunded",
    livemode: false,
    data: { object: { ...providerState.charge, amount_refunded: 200, refunded: false } }
  });
  const staleRefund = await signedStripeRequest(worker, env, staleRefundEvent);
  assert.equal(staleRefund.status, 200, await staleRefund.clone().text());
  assert.equal(native.prepare("SELECT refunded_amount FROM checkout_exception_financials WHERE checkout_id = ?").get(seeded.checkoutId).refunded_amount, 400);
  assert.equal(native.prepare("SELECT stale_snapshot FROM checkout_exception_financial_events WHERE payment_event_id = 'evt_unmaterializedstale123'").get().stale_snapshot, 1);

  providerState.charge = { ...providerState.charge, amount_refunded: 400, refunded: false };
  const disputeCreatedEvent = JSON.stringify({
    id: "evt_unmaterializeddispute123",
    type: "charge.dispute.created",
    livemode: false,
    data: { object: { id: "dp_unmaterialized123", charge: "ch_unmaterialized123", payment_intent: "pi_unmaterialized123", status: "needs_response" } }
  });
  const disputed = await signedStripeRequest(worker, env, disputeCreatedEvent);
  assert.equal(disputed.status, 200, await disputed.clone().text());
  assert.deepEqual({ ...native.prepare(`
    SELECT refunded_amount, provider_charge_ref, provider_dispute_ref, dispute_status,
      financial_status, resolution_state, claims_released_at
    FROM checkout_exception_financials WHERE checkout_id = ?
  `).get(seeded.checkoutId) }, {
    refunded_amount: 400,
    provider_charge_ref: "ch_unmaterialized123",
    provider_dispute_ref: "dp_unmaterialized123",
    dispute_status: "open",
    financial_status: "disputed",
    resolution_state: "dispute_open",
    claims_released_at: native.prepare("SELECT claims_released_at FROM checkout_exception_financials WHERE checkout_id = ?").get(seeded.checkoutId).claims_released_at
  });
  assert.ok(native.prepare("SELECT claims_released_at FROM checkout_exception_financials WHERE checkout_id = ?").get(seeded.checkoutId).claims_released_at > 0);
  assert.equal(native.prepare("SELECT status FROM checkout_attempts WHERE id = ?").get(seeded.checkoutId).status, "disputed");
  assert.equal(native.prepare("SELECT status FROM inventory_reservations WHERE checkout_id = ?").get(seeded.checkoutId).status, "released");
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 10);

  const disputeClosedEvent = JSON.stringify({
    id: "evt_unmaterializeddisputeclosed123",
    type: "charge.dispute.closed",
    livemode: false,
    data: { object: { id: "dp_unmaterialized123", charge: "ch_unmaterialized123", payment_intent: "pi_unmaterialized123", status: "won" } }
  });
  const disputeClosed = await signedStripeRequest(worker, env, disputeClosedEvent);
  assert.equal(disputeClosed.status, 200, await disputeClosed.clone().text());
  assert.deepEqual({ ...native.prepare(`
    SELECT dispute_status, financial_status, resolution_state FROM checkout_exception_financials WHERE checkout_id = ?
  `).get(seeded.checkoutId) }, {
    dispute_status: "won",
    financial_status: "partially_refunded",
    resolution_state: "dispute_won_review"
  });
  assert.equal(native.prepare("SELECT status FROM checkout_attempts WHERE id = ?").get(seeded.checkoutId).status, "paid_exception");
  const unresolvedReadiness = await callApi(worker, env, "/api/v1/internal/readiness", {
    method: "GET", headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` }
  });
  assert.equal(unresolvedReadiness.status, 200, await unresolvedReadiness.clone().text());
  const unresolvedReport = await unresolvedReadiness.json();
  const exceptionDetail = unresolvedReport.paidExceptionCheckouts.find((item) => item.checkoutId === seeded.checkoutId);
  assert.equal(unresolvedReport.summary.paidExceptions, 1);
  assert.equal(exceptionDetail.blocking, true);
  assert.equal(exceptionDetail.resolutionState, "dispute_won_review");
  assert.equal(exceptionDetail.inventoryClaimsHeld, 0);
  assert.equal(exceptionDetail.inventoryClaimsReleased, 1);
  assert.equal(exceptionDetail.routeClaimsReleased, 1);
  assert.equal(exceptionDetail.providerDisputeRef, "dp_unmaterialized123");
  assert.match(exceptionDetail.action, /Complete the remaining refund in Stripe/);

  const fullRefundEvent = JSON.stringify({
    id: "evt_unmaterializedfull123",
    type: "charge.refunded",
    livemode: false,
    data: { object: { ...providerState.charge, amount_refunded: 2700, refunded: true } }
  });
  const fullRefund = await signedStripeRequest(worker, env, fullRefundEvent);
  assert.equal(fullRefund.status, 200, await fullRefund.clone().text());
  assert.deepEqual({ ...native.prepare(`
    SELECT refunded_amount, refund_status, dispute_status, financial_status, resolution_state
    FROM checkout_exception_financials WHERE checkout_id = ?
  `).get(seeded.checkoutId) }, {
    refunded_amount: 2700,
    refund_status: "full",
    dispute_status: "won",
    financial_status: "refunded",
    resolution_state: "fully_refunded"
  });
  assert.equal(native.prepare("SELECT status FROM checkout_attempts WHERE id = ?").get(seeded.checkoutId).status, "refunded");
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 10);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders WHERE checkout_id = ?").get(seeded.checkoutId).count, 0);
  const resolvedReadiness = await callApi(worker, env, "/api/v1/internal/readiness", {
    method: "GET", headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` }
  });
  const resolvedReport = await resolvedReadiness.json();
  assert.equal(resolvedReport.summary.paidExceptions, 0);
  assert.equal(resolvedReport.paidExceptionCheckouts.find((item) => item.checkoutId === seeded.checkoutId).blocking, false);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM payment_events WHERE checkout_id = ? AND status = 'processed'").get(seeded.checkoutId).count, 5);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = ? AND action LIKE 'checkout.exception_%'").get(seeded.checkoutId).count, 5);
  assert.throws(
    () => native.prepare("UPDATE checkout_exception_financial_events SET stale_snapshot = 0 WHERE checkout_id = ?").run(seeded.checkoutId),
    /checkout_exception_event_update_forbidden/
  );
  assert.throws(
    () => native.prepare("UPDATE checkout_exception_financials SET resolution_state = 'manual_review' WHERE checkout_id = ?").run(seeded.checkoutId),
    /checkout_exception_financial_update_unevidenced/
  );
  assert.throws(
    () => native.prepare("DELETE FROM checkout_exception_financials WHERE checkout_id = ?").run(seeded.checkoutId),
    /checkout_exception_financial_delete_forbidden/
  );
});

test("maintenance preserves ambiguous provider sessions and readiness blocks on stale recovery", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  seedCommerce(native, now);
  const encodedKey = Buffer.alloc(32, 37).toString("base64");
  const env = lifecycleEnv(db, encodedKey);
  const seeded = await seedCreatedCheckout(native, encodedKey, now, "ambiguous123");
  const recoveryExpiresAt = now + 45 * 60 * 1000;
  const recoveryRequest = new URLSearchParams({
    mode: "payment",
    customer: seeded.customerRef,
    client_reference_id: seeded.checkoutId,
    "metadata[checkout_id]": seeded.checkoutId,
    "metadata[flow_id]": seeded.flowId,
    expires_at: String(Math.floor(recoveryExpiresAt / 1000))
  }).toString();
  native.prepare(`
    UPDATE checkout_attempts
    SET status = 'creating', provider_session_id = NULL, provider_session_url = NULL,
      provider_payment_ref = NULL, provider_session_phase = 'session_ambiguous',
      provider_session_attempts = 1, provider_session_ambiguous = 1,
      provider_last_error_code = 'stripe_network_error', provider_session_request = ?, updated_at = ?, expires_at = ?
    WHERE id = ?
  `).run(recoveryRequest, now - 10 * 60 * 1000, recoveryExpiresAt, seeded.checkoutId);
  native.prepare("UPDATE checkout_flows SET status = 'active' WHERE id = ?").run(seeded.flowId);
  native.prepare("UPDATE inventory_reservations SET expires_at = ? WHERE checkout_id = ?").run(now - 1, seeded.checkoutId);
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options = {}) => {
    const target = String(url);
    if (target === env.EMAIL_PROVIDER_ENDPOINT) return Response.json({ queued: true });
    if (target.endsWith("/v1/checkout/sessions") && options.method === "POST") {
      const form = new URLSearchParams(options.body);
      return Response.json({
        id: "cs_test_opsrecovery123",
        url: "https://checkout.stripe.com/c/pay/cs_test_opsrecovery123",
        client_reference_id: seeded.checkoutId,
        metadata: { checkout_id: seeded.checkoutId, flow_id: seeded.flowId },
        customer: seeded.customerRef,
        payment_status: "unpaid",
        mode: "payment",
        status: "open",
        livemode: false,
        automatic_tax: { enabled: true, status: null },
        currency: "usd",
        amount_subtotal: 2500,
        amount_total: 2700,
        total_details: { amount_discount: 0, amount_tax: 200 },
        expires_at: Number(form.get("expires_at"))
      });
    }
    throw new Error(`Unexpected provider request: ${url}`);
  };
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const maintenance = await callApi(worker, env, "/api/v1/internal/maintenance", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` },
    body: {}
  });
  assert.equal(maintenance.status, 200, await maintenance.clone().text());
  assert.equal(native.prepare("SELECT status FROM checkout_attempts WHERE id = ?").get(seeded.checkoutId).status, "creating");
  assert.equal(native.prepare("SELECT status FROM inventory_reservations WHERE checkout_id = ?").get(seeded.checkoutId).status, "reserved");

  const readiness = await callApi(worker, env, "/api/v1/internal/readiness", {
    method: "GET",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` }
  });
  assert.equal(readiness.status, 200, await readiness.clone().text());
  const report = await readiness.json();
  assert.equal(report.summary.staleCheckoutSessions, 1);
  assert.equal(report.checks.find((check) => check.id === "checkout_recovery").status, "blocked");
  assert.equal(report.checkoutRecoveries.length, 1);
  assert.match(report.checkoutRecoveries[0].reference, /^SS-/);
  assert.equal(report.checkoutRecoveries[0].lookupRef, seeded.checkoutId);
  assert.equal(report.checkoutRecoveries[0].phase, "session_ambiguous");
  assert.equal(report.checkoutRecoveries[0].blocking, true);
  assert.equal(report.checkoutRecoveries[0].replayAvailable, true);
  assert.equal(report.checkoutRecoveries[0].errorCode, "stripe_network_error");

  const recovery = await callApi(worker, env, `/api/v1/internal/checkout-recoveries/${seeded.checkoutId}/retry`, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.OPS_API_TOKEN}` },
    body: {}
  });
  assert.equal(recovery.status, 200, await recovery.clone().text());
  const recovered = await recovery.json();
  assert.equal(recovered.providerSessionRef, "cs_test_opsrecovery123");
  assert.equal(native.prepare("SELECT status FROM checkout_attempts WHERE id = ?").get(seeded.checkoutId).status, "created");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = ? AND action = 'checkout.provider_session_replay_requested'").get(seeded.checkoutId).count, 1);
});

test("a paid Stripe webhook recovers an accepted session when local session persistence was interrupted", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  seedCommerce(native, now);
  const encodedKey = Buffer.alloc(32, 47).toString("base64");
  const env = lifecycleEnv(db, encodedKey);
  const seeded = await seedCreatedCheckout(native, encodedKey, now, "recovery123");
  native.prepare(`
    UPDATE checkout_attempts
    SET status = 'creating', provider_session_id = NULL, provider_session_url = NULL,
      provider_customer_ref = NULL, provider_payment_ref = NULL,
      provider_session_request = NULL, provider_session_idempotency_key = NULL,
      provider_session_phase = 'session_ambiguous', provider_session_attempts = 1,
      provider_session_ambiguous = 1, provider_last_error_code = 'legacy_provider_outcome_unknown'
    WHERE id = ?
  `).run(seeded.checkoutId);
  native.prepare("UPDATE checkout_flows SET status = 'active' WHERE id = ?").run(seeded.flowId);
  const providerState = { emails: [] };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = expiryProviderFetch(providerState, seeded, "paid");
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const payload = JSON.stringify({
    id: "evt_recovery123",
    type: "checkout.session.completed",
    livemode: false,
    data: { object: { id: seeded.sessionId } }
  });
  const pendingTasks = [];
  const response = await signedStripeRequest(worker, env, payload, pendingTasks);
  assert.equal(response.status, 200, await response.clone().text());
  await Promise.all(pendingTasks);
  const recovered = native.prepare("SELECT status, provider_session_id, provider_customer_ref FROM checkout_attempts WHERE id = ?").get(seeded.checkoutId);
  assert.equal(recovered.status, "paid_exception");
  assert.equal(recovered.provider_session_id, seeded.sessionId);
  assert.equal(recovered.provider_customer_ref, seeded.customerRef);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM orders WHERE checkout_id = ?").get(seeded.checkoutId).count, 1);
  assert.equal(native.prepare("SELECT status FROM orders WHERE checkout_id = ?").get(seeded.checkoutId).status, "paid_exception");
  assert.equal(native.prepare("SELECT status FROM payment_events WHERE event_id = 'evt_recovery123'").get().status, "processed");
});

test("an expired Stripe webhook recovers an accepted session and releases stock after local persistence was interrupted", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  seedCommerce(native, now);
  const encodedKey = Buffer.alloc(32, 53).toString("base64");
  const env = lifecycleEnv(db, encodedKey);
  const seeded = await seedCreatedCheckout(native, encodedKey, now, "failrecover123");
  native.prepare(`
    UPDATE checkout_attempts
    SET status = 'creating', provider_session_id = NULL, provider_session_url = NULL,
      provider_customer_ref = NULL, provider_payment_ref = NULL,
      provider_session_request = NULL, provider_session_idempotency_key = NULL,
      provider_session_phase = 'session_ambiguous', provider_session_attempts = 1,
      provider_session_ambiguous = 1, provider_last_error_code = 'legacy_provider_outcome_unknown'
    WHERE id = ?
  `).run(seeded.checkoutId);
  native.prepare("UPDATE checkout_flows SET status = 'active' WHERE id = ?").run(seeded.flowId);
  const providerState = { emails: [] };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = expiryProviderFetch(providerState, seeded, "unpaid", { retrievedStatus: "expired" });
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const payload = JSON.stringify({
    id: "evt_failrecover123",
    type: "checkout.session.expired",
    livemode: false,
    data: {
      object: {
        id: seeded.sessionId,
        client_reference_id: seeded.checkoutId,
        metadata: { checkout_id: seeded.checkoutId, flow_id: seeded.flowId }
      }
    }
  });
  const response = await signedStripeRequest(worker, env, payload);
  assert.equal(response.status, 200, await response.clone().text());
  assert.equal(native.prepare("SELECT status FROM checkout_attempts WHERE id = ?").get(seeded.checkoutId).status, "expired");
  assert.equal(native.prepare("SELECT status FROM inventory_reservations WHERE checkout_id = ?").get(seeded.checkoutId).status, "expired");
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 10);
  assert.equal(native.prepare("SELECT status FROM payment_events WHERE event_id = 'evt_failrecover123'").get().status, "processed");
});

test("an expired webhook preserves payment claims when Stripe authoritatively reports the Session paid", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  seedCommerce(native, now);
  const encodedKey = Buffer.alloc(32, 61).toString("base64");
  const env = lifecycleEnv(db, encodedKey);
  const seeded = await seedCreatedCheckout(native, encodedKey, now, "paidexpire123");
  const providerState = { emails: [] };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = expiryProviderFetch(providerState, seeded, "paid");
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const payload = JSON.stringify({
    id: "evt_paidexpire123",
    type: "checkout.session.expired",
    livemode: false,
    data: { object: { id: seeded.sessionId } }
  });
  const pendingTasks = [];
  const response = await signedStripeRequest(worker, env, payload, pendingTasks);
  assert.equal(response.status, 200, await response.clone().text());
  await Promise.all(pendingTasks);
  assert.equal(native.prepare("SELECT status FROM checkout_attempts WHERE id = ?").get(seeded.checkoutId).status, "paid_exception");
  assert.equal(native.prepare("SELECT status FROM inventory_reservations WHERE checkout_id = ?").get(seeded.checkoutId).status, "consumed");
  assert.equal(native.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 8);
  assert.equal(native.prepare("SELECT status FROM orders WHERE checkout_id = ?").get(seeded.checkoutId).status, "paid_exception");
  assert.equal(native.prepare("SELECT error_code FROM payment_events WHERE event_id = 'evt_paidexpire123'").get().error_code, "payment_confirmed_during_failure_reconciliation");
});

test("maintenance uses a singleton lease and skips an overlapping healthy run", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  const encodedKey = Buffer.alloc(32, 59).toString("base64");
  const env = lifecycleEnv(db, encodedKey);
  native.prepare(`
    INSERT INTO maintenance_state (id, status, started_at, completed_at, last_success_at, last_error_code, updated_at)
    VALUES (1, 'running', ?, ?, ?, NULL, ?)
  `).run(now, now - 1000, now - 1000, now);
  context.after(() => native.close());

  const response = await callApi(worker, env, "/api/v1/internal/maintenance", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` },
    body: {}
  });
  assert.equal(response.status, 200, await response.clone().text());
  assert.deepEqual(await response.json(), { ok: true, skipped: true });
  assert.equal(native.prepare("SELECT started_at FROM maintenance_state WHERE id = 1").get().started_at, now);
});

function lifecycleEnv(db, encodedKey) {
  return {
    DB: db,
    PAYMENT_PROVIDER: "stripe",
    PAYMENT_PROVIDER_SECRET: "sk_test_not_real",
    PAYMENT_PROVIDER_API_VERSION: "2025-02-24.acacia",
    PAYMENT_WEBHOOK_SECRET: "whsec_checkout_integration",
    PAYMENT_EXPECT_LIVEMODE: "false",
    PII_ENCRYPTION_KEY: encodedKey,
    PII_KEY_VERSION: "1",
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
    POLICY_DOCUMENT_DIGEST: "a".repeat(64),
    DELIVERY_EMPLOYEE_REFS: "employee_7"
  };
}

async function seedCreatedCheckout(database, encodedKey, now, suffix) {
  const flowId = crypto.randomUUID();
  const ageGrantId = crypto.randomUUID();
  const deliveryGrantId = crypto.randomUUID();
  const checkoutId = crypto.randomUUID();
  const sessionId = `cs_test_${suffix}`;
  const expiresAt = now - 30 * 60 * 1000;
  const grantExpiresAt = now + 60 * 60 * 1000;
  const delivery = {
    recipientName: "Ada Lovelace",
    email: "ada@example.com",
    phone: "+13035550199",
    address: {
      line1: "123 Main Street",
      line2: "4B",
      city: "Boulder",
      state: "CO",
      postalCode: "80302",
      country: "US"
    }
  };
  const encrypted = await encryptText(JSON.stringify(delivery), encodedKey, `${flowId}:${deliveryGrantId}:delivery`);
  database.prepare(`
    INSERT INTO checkout_flows (id, cookie_secret_hash, status, created_at, last_seen_at, expires_at)
    VALUES (?, ?, 'checkout_created', ?, ?, ?)
  `).run(flowId, `cookie-${suffix}`, now - 60 * 60 * 1000, now, grantExpiresAt);
  database.prepare(`
    INSERT INTO verification_grants (
      id, flow_id, kind, provider, provider_ref, status, verified_at, expires_at
    ) VALUES (?, ?, 'age', 'age-test', ?, 'verified', ?, ?)
  `).run(ageGrantId, flowId, `age_${suffix}`, now - 60 * 60 * 1000, grantExpiresAt);
  database.prepare(`
    INSERT INTO verification_grants (
      id, flow_id, kind, provider, provider_ref, status, zone_id, payload_key_version,
      payload_cipher, payload_iv, verified_at, expires_at
    ) VALUES (?, ?, 'delivery', 'address-test', ?, 'verified', 'zone_1', 1, ?, ?, ?, ?)
  `).run(deliveryGrantId, flowId, `delivery_${suffix}`, encrypted.cipher, encrypted.iv, now - 60 * 60 * 1000, grantExpiresAt);
  database.prepare(`
    INSERT INTO checkout_attempts (
      id, flow_id, age_grant_id, delivery_grant_id, delivery_zone_id, retail_location_id,
      idempotency_hash, request_fingerprint, payment_provider, provider_session_id, provider_session_url,
      provider_customer_ref, provider_session_request, provider_session_idempotency_key,
      provider_session_phase, provider_session_attempts, status, mode, subtotal_amount, discount_amount, delivery_amount,
      tax_amount, total_amount, currency, privacy_policy_version, terms_version, created_at, updated_at, expires_at
    ) VALUES (?, ?, ?, ?, 'zone_1', 'location_1', ?, ?, 'stripe', ?, ?, ?, ?, ?, 'session_created', 1, 'created', 'one_time',
      2000, 0, 500, 0, 2500, 'usd', 'privacy-2026-08-02', 'terms-2026-08-02', ?, ?, ?)
  `).run(
    checkoutId, flowId, ageGrantId, deliveryGrantId, `idem-${suffix}`, `fingerprint-${suffix}`,
    sessionId, `https://checkout.stripe.com/c/pay/${sessionId}`, `cus_${suffix}`,
    `customer=cus_${suffix}&client_reference_id=${checkoutId}&metadata%5Bcheckout_id%5D=${checkoutId}`,
    `${"a".repeat(64)}:session`,
    now - 60 * 60 * 1000, now - 60 * 60 * 1000, expiresAt
  );
  database.prepare(`
    INSERT INTO checkout_lines (checkout_id, sku, quantity, unit_amount, price_ref)
    VALUES (?, 'SKU-1', 2, 1000, 'price_123ABC')
  `).run(checkoutId);
  database.prepare(`
    INSERT INTO inventory_reservations (id, checkout_id, lot_id, quantity, status, created_at, expires_at)
    VALUES (?, ?, 'lot_1', 2, 'reserved', ?, ?)
  `).run(crypto.randomUUID(), checkoutId, now - 60 * 60 * 1000, now - 1);
  return { checkoutId, flowId, sessionId, customerRef: `cus_${suffix}` };
}

function expiryProviderFetch(state, seeded, paymentState, config = {}) {
  const session = (status, paymentStatus) => ({
    id: seeded.sessionId,
    client_reference_id: seeded.checkoutId,
    metadata: { checkout_id: seeded.checkoutId, flow_id: seeded.flowId },
    customer: seeded.customerRef,
    customer_details: { email: "ada@example.com" },
    payment_intent: paymentStatus === "paid" ? `pi_${seeded.sessionId.replace(/^cs_test_/, "")}` : null,
    payment_status: paymentStatus,
    mode: "payment",
    status,
    livemode: false,
    automatic_tax: { enabled: true, status: "complete" },
    currency: "usd",
    amount_subtotal: 2500,
    amount_total: config.omitAmountTotal ? undefined : 2700,
    total_details: { amount_discount: 0, amount_tax: 200 }
  });
  return async (url, requestOptions = {}) => {
    const target = String(url);
    if (target === "https://email.example.test/send") {
      state.emails.push(JSON.parse(requestOptions.body));
      return Response.json({ queued: true });
    }
    if (target.endsWith(`/v1/checkout/sessions/${seeded.sessionId}`) && requestOptions.method === "GET") {
      return Response.json(paymentState === "paid"
        ? session("complete", "paid")
        : session(config.retrievedStatus || "open", "unpaid"));
    }
    if (target.endsWith(`/v1/checkout/sessions/${seeded.sessionId}/expire`) && requestOptions.method === "POST") {
      state.expired = true;
      return Response.json(session("expired", "unpaid"));
    }
    throw new Error(`Unexpected provider request: ${requestOptions.method || "GET"} ${target}`);
  };
}

async function signedStripeRequest(targetWorker, env, payload, pendingTasks) {
  return targetWorker.fetch(new Request(`${ORIGIN}/api/v1/webhooks/stripe`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Stripe-Signature": await timedSignature(payload, env.PAYMENT_WEBHOOK_SECRET)
    },
    body: payload
  }), env, testContext(pendingTasks));
}

function seedCommerce(database, now, { lotQuantity = 10 } = {}) {
  const through = now + 45 * 24 * 60 * 60 * 1000;
  database.prepare(`
    INSERT INTO maintenance_state (id, status, started_at, completed_at, last_success_at, last_error_code, updated_at)
    VALUES (1, 'succeeded', ?, ?, ?, NULL, ?)
  `).run(now, now, now, now);
  database.prepare(`
    UPDATE site_settings
    SET privacy_policy_version = 'privacy-2026-08-02', terms_version = 'terms-2026-08-02',
      subscription_terms_version = 'subscription-2026-08-03', commerce_paused = 0, updated_at = ?
    WHERE id = 1
  `).run(now);
  database.prepare(`
    INSERT INTO retail_locations VALUES ('location_1', 'Snus Supply', 'active', 'license_ref', ?, 'permit_ref', ?, ?, ?)
  `).run(through, through, now, now);
  seedLocationAuthorityEvidence(database, { locationId: "location_1", now, validThrough: through });
  seedEmployeeEligibility(database, {
    id: "employee_eligibility_employee_7",
    employeeRef: "employee_7",
    now,
    validThrough: through
  });
  database.prepare(`
    INSERT INTO delivery_zones VALUES ('zone_1', 'location_1', '80302', 'Boulder', 'zone-v1', 'active', 'Friday', 'Thursday 5 PM', 500, ?, ?, ?, ?, 'price_deliveryMonthly')
  `).run(now - 2 * 60 * 60 * 1000, through, now, now);
  database.prepare(`
    INSERT INTO delivery_route_slots (
      id, zone_id, starts_at, ends_at, cutoff_at, stop_capacity, status,
      assigned_employee_ref, evidence_ref, idempotency_key, created_at, updated_at,
      employee_eligibility_id, retail_license_evidence_id, delivery_permit_evidence_id
    ) VALUES ('route_slot_1', 'zone_1', ?, ?, ?, 1, 'open', 'employee_7',
      'route_evidence_1', 'checkout-route-slot-0001', ?, ?,
      'employee_eligibility_employee_7', 'location_1_retail_license_v1', 'location_1_delivery_permit_v1')
  `).run(
    now + 2 * 24 * 60 * 60 * 1000,
    now + 2 * 24 * 60 * 60 * 1000 + 3 * 60 * 60 * 1000,
    now + 2 * 24 * 60 * 60 * 1000 - 30 * 60 * 1000,
    now,
    now
  );
  const controls = [
    "final_policies", "processor_approval", "state_retail_license", "delivery_permit", "exact_sku_catalog", "product_media_rights",
    "tax_configuration", "age_verification", "service_zone", "notification_delivery", "delivery_employee_eligibility", "non_event_delivery",
    "promotion_approval", "subscription_approval"
  ];
  const insertControl = database.prepare(`
    INSERT INTO compliance_controls (control, approved, jurisdiction, evidence_ref, approved_at, expires_at, last_reviewed_at, updated_at)
    VALUES (?, 1, 'CO', ?, ?, ?, ?, ?)
  `);
  for (const control of controls) insertControl.run(
    control,
    control === "final_policies" ? `policy-sha256:${"a".repeat(64)}` : `evidence_${control}`,
    now - 2 * 60 * 60 * 1000,
    through,
    now,
    now
  );
  database.prepare(`
    INSERT INTO catalog_skus (
      sku, display_name, brand, country_of_manufacture, product_class, flavor, format,
      strength_mg, pouches_per_can, max_quantity, active, marketing_authority_ref,
      authority_checked_at, authority_review_expires_at, distributor_sku, tax_class,
      created_at, updated_at, product_media_ref, product_media_review_expires_at
    ) VALUES (
      'SKU-1', '77 Watermelon Ice Strong', '77', 'Poland', 'nicotine_pouch', 'Watermelon', 'Slim', 10.4, 20, 12, 0,
      'authority_ref', ?, ?, '773020', 'txcd_123', ?, ?, 'media_rights_77_watermelon', ?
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
    INSERT INTO catalog_prices VALUES ('SKU-1', 'stripe', 'one_time', 'price_123ABC', 1000, 'usd', NULL, 1, ?, ?)
  `).run(now, now);
  database.prepare(`
    INSERT INTO catalog_prices VALUES ('SKU-1', 'stripe', 'subscription', 'price_recurringABC', 900, 'usd', NULL, 1, ?, ?)
  `).run(now, now);
  database.prepare(`
    INSERT INTO inventory_lots VALUES ('lot_1', 'SKU-1', 'LOT-1', 'invoice_ref', ?, ?, ?, ?, ?, ?)
  `).run(lotQuantity, lotQuantity, now, through, now, now);
  recordInventoryReceipt(database, {
    lotId: "lot_1",
    supplierInvoiceRef: "invoice_ref",
    quantity: lotQuantity,
    occurredAt: now
  });
  database.prepare(`
    INSERT INTO promotions (
      id, code, kind, configuration_json, status, starts_at, ends_at,
      compliance_evidence_ref, created_at, updated_at
    ) VALUES (?, ?, 'fixed_bundle', ?, 'active', ?, ?, ?, ?, ?)
  `).run(
    "promotion_bogo_1",
    "BOGO-RARE-MINT",
    JSON.stringify({
      label: "Buy one 77 Watermelon Ice Strong, get one",
      eligibleSku: "SKU-1",
      buyQuantity: 1,
      freeQuantity: 1,
      stripeCouponRef: "BOGO_RARE_MINT",
      priority: 100
    }),
    now - 1000,
    through,
    "promotion_evidence_ref",
    now,
    now
  );
}

function seedLocationAuthorityEvidence(database, { locationId, now, validThrough }) {
  database.prepare(`
    INSERT INTO retail_location_authority_reviews (
      id, retail_location_id, authority_kind, authority_ref, evidence_ref,
      reviewer_ref, reviewed_at, valid_from, valid_through, recorded_at
    ) VALUES (?, ?, 'retail_license', 'license_ref', 'test-retail-license-record-v1',
      'role:test-reviewer', ?, ?, ?, ?)
  `).run(`${locationId}_retail_license_v1`, locationId, now, now - 60 * 60 * 1000, validThrough, now);
  database.prepare(`
    INSERT INTO retail_location_authority_reviews (
      id, retail_location_id, authority_kind, authority_ref, evidence_ref,
      reviewer_ref, reviewed_at, valid_from, valid_through, recorded_at
    ) VALUES (?, ?, 'delivery_permit', 'permit_ref', 'test-delivery-permit-record-v1',
      'role:test-reviewer', ?, ?, ?, ?)
  `).run(`${locationId}_delivery_permit_v1`, locationId, now, now - 60 * 60 * 1000, validThrough, now);
}

function seedEmployeeEligibility(database, { id, employeeRef, now, validThrough }) {
  database.prepare(`
    INSERT INTO delivery_employee_eligibility_reviews (
      id, employee_ref, role, age_21_verified_at, evidence_ref,
      reviewer_ref, valid_from, valid_through, recorded_at
    ) VALUES (?, ?, 'employee', ?, ?, 'role:test-reviewer', ?, ?, ?)
  `).run(
    id, employeeRef, now - 2 * 60 * 60 * 1000,
    `test-age21-employment-${employeeRef}`,
    now - 60 * 60 * 1000, validThrough, now
  );
}

function mountainLocalDateTime(now, dayOffset, hour) {
  const parts = Object.fromEntries(new Intl.DateTimeFormat("en-US", {
    timeZone: "America/Denver",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(now + dayOffset * 24 * 60 * 60 * 1000)
    .filter((part) => part.type !== "literal")
    .map((part) => [part.type, part.value]));
  return `${parts.year}-${parts.month}-${parts.day}T${String(hour).padStart(2, "0")}:00:00`;
}

function recordInventoryReceipt(database, { lotId, supplierInvoiceRef, quantity, occurredAt }) {
  database.prepare(`
    INSERT INTO inventory_lot_receipts (
      id, idempotency_key, payload_digest, lot_id, supplier_invoice_ref, evidence_ref,
      quantity_invoiced, quantity_counted, quantity_accepted, quantity_rejected,
      variance_reason, actor_ref, occurred_at, recorded_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, 'operator:receiving-test', ?, ?)
  `).run(
    `receipt_${lotId}`,
    `receipt-idempotency-${lotId}`,
    "a".repeat(64),
    lotId,
    supplierInvoiceRef,
    `receipt_evidence_${lotId}`,
    quantity,
    quantity,
    quantity,
    occurredAt,
    occurredAt
  );
}

function oversizedProviderJsonResponse() {
  return Response.json({ padding: "x".repeat(512 * 1024) });
}

function providerFetch(state, now) {
  return async (url, options = {}) => {
    const target = String(url);
    if (target.endsWith("/v1/webhook_endpoints/we_checkout123") && options.method === "GET") {
      return Response.json({
        id: "we_checkout123",
        object: "webhook_endpoint",
        status: "enabled",
        url: `${ORIGIN}/api/v1/webhooks/stripe`,
        api_version: "2025-02-24.acacia",
        livemode: false,
        enabled_events: [...REQUIRED_STRIPE_WEBHOOK_EVENTS]
      });
    }
    if (target === "https://challenges.cloudflare.com/turnstile/v0/siteverify") {
      const form = new URLSearchParams(options.body);
      const token = form.get("response");
      const usedTurnstileTokens = state.usedTurnstileTokens ||= new Set();
      const valid = Boolean(token) && !usedTurnstileTokens.has(token);
      if (token) usedTurnstileTokens.add(token);
      if (state.oversizedTurnstileResponse) return oversizedProviderJsonResponse();
      return Response.json({
        success: valid,
        action: token === "wrong-action" ? "waitlist" : "checkout_flow",
        hostname: token === "wrong-host" ? "attacker.example" : "shop.example.com"
      });
    }
    if (target === "https://address.example.test/verify") {
      state.addressCalls = Number(state.addressCalls || 0) + 1;
      if (state.oversizedAddressResponse) return oversizedProviderJsonResponse();
      return Response.json({
        verified: state.addressVerified ?? true,
        reference: `address_ref_${state.addressCalls}`,
        expiresAt: now + 60 * 60 * 1000,
        normalizedAddress: { line1: "123 Main Street", line2: "4B", city: "Boulder", state: "CO", postalCode: "80302", country: "US" }
      });
    }
    if (target === "https://age.example.test/sessions") {
      const request = JSON.parse(options.body);
      state.ageCalls = Number(state.ageCalls || 0) + 1;
      state.ageRequest = request;
      state.ageIdempotencyKey = options.headers?.["Idempotency-Key"];
      state.ageState = request.state;
      state.ageSubjectBinding = request.subjectBinding;
      assert.equal(request.expectedRecipientName, "Ada Lovelace");
      if (state.oversizedAgeResponse) return oversizedProviderJsonResponse();
      if (state.ageResponseStatus) {
        return Response.json({ error: "provider unavailable" }, { status: state.ageResponseStatus });
      }
      state.markAgeStarted?.();
      if (state.ageRelease) await state.ageRelease;
      return Response.json({ url: "https://age.example.test/verify/session_123", reference: "age_ref_123", expiresAt: now + 20 * 60 * 1000 });
    }
    if (target === "https://email.example.test/send") {
      const message = JSON.parse(options.body);
      state.emails.push(message);
      state.emailIdempotencyKeys ||= [];
      state.emailIdempotencyKeys.push(options.headers?.["Idempotency-Key"]);
      if (message.template === "snus-order-status-link" && state.loseStatusReissueResponseOnce) {
        state.loseStatusReissueResponseOnce = false;
        throw new Error("email_response_lost_after_acceptance");
      }
      return Response.json({ queued: true });
    }
    if (target.endsWith("/v1/coupons/BOGO_RARE_MINT")) {
      state.offerValidated = true;
      return Response.json({
        id: "BOGO_RARE_MINT",
        valid: true,
        duration: "once",
        currency: "usd",
        amount_off: 1000,
        percent_off: null,
        applies_to: { products: ["prod_rareMint"] }
      });
    }
    if (target.endsWith("/v1/prices/price_123ABC")) {
      return Response.json({
        id: "price_123ABC",
        active: true,
        currency: "usd",
        type: "one_time",
        recurring: null,
        unit_amount: 1000,
        product: "prod_rareMint"
      });
    }
    if (target.endsWith("/v1/customers")) {
      state.customerCalls = Number(state.customerCalls || 0) + 1;
      state.customerIdempotencyKeys ||= [];
      state.customerIdempotencyKeys.push(options.headers?.["Idempotency-Key"]);
      if (state.failNextCustomer) {
        state.failNextCustomer = false;
        throw new TypeError("simulated accepted-customer timeout");
      }
      const form = new URLSearchParams(options.body);
      state.checkoutId = form.get("metadata[checkout_id]");
      state.flowId = form.get("metadata[flow_id]");
      return Response.json({ id: "cus_checkout123" });
    }
    if (target.endsWith("/v1/checkout/sessions")) {
      state.sessionBodies ||= [];
      state.sessionIdempotencyKeys ||= [];
      state.sessionBodies.push(options.body);
      state.sessionIdempotencyKeys.push(options.headers?.["Idempotency-Key"]);
      const form = new URLSearchParams(options.body);
      state.checkoutId = form.get("metadata[checkout_id]");
      state.flowId = form.get("metadata[flow_id]");
      state.couponRef = form.get("discounts[0][coupon]");
      if (state.rateLimitNextSession) {
        state.rateLimitNextSession = false;
        return Response.json({ error: { code: "rate_limit" } }, { status: 429 });
      }
      if (state.failNextSession) {
        state.failNextSession = false;
        state.markSessionStarted?.();
        if (state.sessionRelease) await state.sessionRelease;
        throw new TypeError("simulated accepted-session timeout");
      }
      return Response.json({
        id: "cs_test_checkout123",
        url: "https://checkout.stripe.com/c/pay/cs_test_checkout123",
        client_reference_id: state.checkoutId,
        metadata: { checkout_id: state.checkoutId, flow_id: state.flowId },
        customer: "cus_checkout123",
        payment_status: "unpaid",
        mode: "payment",
        status: "open",
        livemode: false,
        automatic_tax: { enabled: true, status: "complete" },
        currency: "usd",
        amount_subtotal: 2500,
        amount_total: 1720,
        total_details: { amount_discount: 1000, amount_tax: 220 },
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
        amount_total: 1720,
        total_details: { amount_discount: 1000, amount_tax: 220 }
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
  return targetWorker.fetch(request, env, testContext(options.pendingTasks));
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
