import assert from "node:assert/strict";
import test from "node:test";
import worker from "../worker/index.js";
import { decryptText, encryptText } from "../worker/lib.js";
import { processWaitlistOutbox } from "../worker/notifications.js";
import { createMigratedD1 } from "./helpers/d1.js";
import { POLICY_RELEASE } from "../worker/policy-release.js";

const ORIGIN = "https://shop.example.com";
const CURRENT_KEY = Buffer.alloc(32, 31).toString("base64");
const PREVIOUS_KEY = Buffer.alloc(32, 19).toString("base64");

POLICY_RELEASE.status = "final";
POLICY_RELEASE.sha256 = "a".repeat(64);
POLICY_RELEASE.evidenceRef = `policy-sha256:${POLICY_RELEASE.sha256}`;
POLICY_RELEASE.documents.find((document) => document.kind === "privacy").version = "privacy-2026-08-02";
POLICY_RELEASE.documents.find((document) => document.kind === "terms").version = "terms-2026-08-02";

test("closed preview returns a stable route result without a rate-limit secret", async (context) => {
  const { db, native } = createMigratedD1();
  context.after(() => native.close());
  const response = await worker.fetch(new Request(`${ORIGIN}/api/v1/delivery/eligibility`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: ORIGIN,
      "Sec-Fetch-Site": "same-origin"
    },
    body: JSON.stringify({ postalCode: "80202" })
  }), {
    DB: db,
    WAITLIST_ENABLED: "false",
    LIVE_CHECKOUT_ENABLED: "false"
  }, testContext());
  assert.equal(response.status, 200, await response.clone().text());
  assert.deepEqual(await response.json(), {
    eligible: false,
    postalCode: "80202",
    locality: null,
    deliveryDay: null,
    orderCutoff: null,
    deliveryFeeAmount: null,
    currency: null,
    previewClosed: true
  });
});

test("waitlist signup encrypts and sends the confirmation with the current PII key", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  enableWaitlist(native, now);
  native.prepare(`
    INSERT INTO maintenance_state (id, status, started_at, completed_at, last_success_at, last_error_code, updated_at)
    VALUES (1, 'succeeded', ?, ?, ?, NULL, ?)
  `).run(now, now, now, now);
  const env = waitlistEnv(db);
  const emails = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = emailProvider(emails);
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const pendingTasks = [];
  native.prepare("UPDATE compliance_controls SET approved = 0 WHERE control = 'final_policies'").run();
  const unapprovedPolicies = await worker.fetch(waitlistSignupRequest(), env, testContext(pendingTasks));
  assert.equal(unapprovedPolicies.status, 503);
  native.prepare("UPDATE compliance_controls SET approved = 1 WHERE control = 'final_policies'").run();
  const placeholderContact = await worker.fetch(waitlistSignupRequest(), { ...env, SUPPORT_EMAIL: "support@example.com" }, testContext(pendingTasks));
  assert.equal(placeholderContact.status, 503);
  const missingContact = await worker.fetch(waitlistSignupRequest(), { ...env, SUPPORT_EMAIL: "" }, testContext(pendingTasks));
  assert.equal(missingContact.status, 503);
  const response = await worker.fetch(waitlistSignupRequest(), env, testContext(pendingTasks));

  assert.equal(response.status, 202, await response.clone().text());
  await Promise.all(pendingTasks);

  const member = native.prepare("SELECT id, email_cipher, email_iv, unsubscribe_token_cipher, unsubscribe_token_iv, pii_key_version FROM waitlist_members").get();
  assert.equal(member.pii_key_version, 2);
  assert.equal(await decryptText(member.email_cipher, member.email_iv, CURRENT_KEY, `waitlist-member:${member.id}:email`), "ada@example.com");
  assert.ok((await decryptText(member.unsubscribe_token_cipher, member.unsubscribe_token_iv, CURRENT_KEY, `waitlist-member:${member.id}:unsubscribe-token`)).length >= 32);
  assert.deepEqual({ ...native.prepare("SELECT status, pii_key_version FROM waitlist_outbox").get() }, {
    status: "sent",
    pii_key_version: 2
  });
  assert.equal(emails.length, 1);
  assert.equal(emails[0].template, "snus-waitlist-confirmation");
  assert.equal(emails[0].email, "ada@example.com");
  assert.equal(emails[0].businessName, "Snus Supply Test LLC");
  assert.equal(emails[0].businessPostalAddress, "123 Test Street, Denver, CO 80202");
  assert.equal(emails[0].supportEmail, "support@snussupply.co");
  assert.equal(emails[0].nicotineWarning, "WARNING: This product contains nicotine. Nicotine is an addictive chemical.");
  assert.match(emails[0].confirmationUrl, /^https:\/\/shop\.example\.com\/api\/v1\/waitlist\/confirm\?token=/);

  const confirmationPrompt = await worker.fetch(new Request(emails[0].confirmationUrl), env, testContext(pendingTasks));
  assert.equal(confirmationPrompt.status, 200);
  assert.equal(native.prepare("SELECT status FROM waitlist_members WHERE id = ?").get(member.id).status, "pending");
  const confirmation = await worker.fetch(waitlistActionRequest(emails[0].confirmationUrl), env, testContext(pendingTasks));
  assert.equal(confirmation.status, 303);
  assert.equal(native.prepare("SELECT status FROM waitlist_members WHERE id = ?").get(member.id).status, "active");
  const activeProfileBeforeDuplicate = native.prepare(`
    SELECT first_name_cipher, first_name_iv, postal_code, lanes_json, cadence,
      age_attested_at, consent_version, consent_at, status, updated_at
    FROM waitlist_members WHERE id = ?
  `).get(member.id);
  const waitlistEventsBeforeDuplicate = native.prepare("SELECT COUNT(*) AS count FROM waitlist_events WHERE member_id = ?").get(member.id).count;
  native.prepare("UPDATE site_settings SET waitlist_capacity = 1 WHERE id = 1").run();
  const fullStatusResponse = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/status`), env, testContext(pendingTasks));
  assert.equal(fullStatusResponse.status, 200);
  assert.deepEqual(await fullStatusResponse.json(), {
    open: false,
    full: true,
    capacity: 1,
    remaining: 0,
    consentVersion: "waitlist-2026-08-02"
  });
  const reconsentAtCapacity = await worker.fetch(waitlistSignupRequest({
    firstName: "Mallory",
    postalCode: "80302",
    lanes: ["citrus", "coffee"],
    cadence: "monthly"
  }), env, testContext(pendingTasks));
  assert.equal(reconsentAtCapacity.status, 202);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_members").get().count, 1);
  assert.equal(native.prepare("SELECT status FROM waitlist_members WHERE id = ?").get(member.id).status, "active");
  assert.deepEqual({ ...native.prepare(`
    SELECT first_name_cipher, first_name_iv, postal_code, lanes_json, cadence,
      age_attested_at, consent_version, consent_at, status, updated_at
    FROM waitlist_members WHERE id = ?
  `).get(member.id) }, { ...activeProfileBeforeDuplicate });
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_events WHERE member_id = ?").get(member.id).count, waitlistEventsBeforeDuplicate);
  assert.equal(emails.length, 1);
  native.prepare("UPDATE site_settings SET waitlist_capacity = 100 WHERE id = 1").run();

  const monthlyMemberId = crypto.randomUUID();
  const [monthlyEmail, monthlyName, monthlyToken] = await Promise.all([
    encryptText("monthly@example.com", CURRENT_KEY, `waitlist-member:${monthlyMemberId}:email`),
    encryptText("Mina", CURRENT_KEY, `waitlist-member:${monthlyMemberId}:first-name`),
    encryptText("monthly-unsubscribe-token-at-least-32-bytes", CURRENT_KEY, `waitlist-member:${monthlyMemberId}:unsubscribe-token`)
  ]);
  native.prepare(`
    INSERT INTO waitlist_members (
      id, email_lookup_hmac, lookup_key_version, pii_aad_version, pii_key_version, email_cipher, email_iv, first_name_cipher, first_name_iv,
      postal_code, lanes_json, cadence, age_attested_at, consent_version, consent_at,
      unsubscribe_token_hash, unsubscribe_token_cipher, unsubscribe_token_iv,
      confirmed_at, status, created_at, updated_at
    ) VALUES (?, 'monthly-email-lookup', 2, 1, 2, ?, ?, ?, ?, '80202', '["citrus"]', 'monthly', ?,
      'waitlist-2026-08-02', ?, 'monthly-unsubscribe-hash', ?, ?, ?, 'active', ?, ?)
  `).run(
    monthlyMemberId, monthlyEmail.cipher, monthlyEmail.iv, monthlyName.cipher, monthlyName.iv,
    now, now, monthlyToken.cipher, monthlyToken.iv, now, now, now
  );

  const campaignRequest = () => new Request(`${ORIGIN}/api/v1/internal/waitlist/campaigns`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.OPS_API_TOKEN}`,
      "Content-Type": "application/json",
      Origin: ORIGIN,
      "Sec-Fetch-Site": "same-origin",
      "CF-Connecting-IP": "203.0.113.21"
    },
    body: JSON.stringify({
      campaignId: "drop-2026-08-03-01",
      title: "Rare mint just landed",
      message: "Ada, the private mint drop is now open while the verified lot lasts.",
      launchPath: "/#shop",
      cadence: "drops",
      lane: "mint"
    })
  });
  const preview = await worker.fetch(new Request(`${ORIGIN}/api/v1/internal/waitlist/campaigns`, {
    method: "POST",
    headers: campaignRequest().headers,
    body: JSON.stringify({
      campaignId: "drop-2026-08-03-01",
      title: "Rare mint just landed",
      message: "Ada, the private mint drop is now open while the verified lot lasts.",
      launchPath: "/#shop",
      cadence: "drops",
      lane: "mint",
      dryRun: true
    })
  }), env, testContext(pendingTasks));
  assert.equal(preview.status, 200, await preview.clone().text());
  assert.deepEqual(await preview.json(), {
    campaignId: "drop-2026-08-03-01",
    preview: true,
    eligibleAudience: 1,
    activeAudience: 1,
    legacyIneligible: 0,
    staleConsent: 0,
    cadence: "drops",
    lane: "mint",
    capped: false
  });
  const campaign = await worker.fetch(campaignRequest(), env, testContext(pendingTasks));
  assert.equal(campaign.status, 201, await campaign.clone().text());
  assert.deepEqual(await campaign.json(), {
    campaignId: "drop-2026-08-03-01",
    duplicate: false,
    queued: 1,
    activeAudience: 1,
    legacyIneligible: 0,
    staleConsent: 0,
    cadence: "drops",
    lane: "mint",
    capped: false
  });
  env.WAITLIST_ENABLED = "false";
  const pausedMaintenance = await worker.fetch(new Request(`${ORIGIN}/api/v1/internal/maintenance`, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` }
  }), env, testContext(pendingTasks));
  assert.equal(pausedMaintenance.status, 200, await pausedMaintenance.clone().text());
  assert.equal(emails.length, 1);
  assert.equal(native.prepare("SELECT status FROM waitlist_outbox WHERE kind = 'drop_invite'").get().status, "pending");
  env.WAITLIST_ENABLED = "true";
  env.POLICY_DOCUMENT_DIGEST = "b".repeat(64);
  const mismatchedPolicyMaintenance = await worker.fetch(new Request(`${ORIGIN}/api/v1/internal/maintenance`, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` }
  }), env, testContext(pendingTasks));
  assert.equal(mismatchedPolicyMaintenance.status, 200, await mismatchedPolicyMaintenance.clone().text());
  assert.equal(emails.length, 1);
  assert.equal(native.prepare("SELECT status FROM waitlist_outbox WHERE kind = 'drop_invite'").get().status, "pending");
  env.POLICY_DOCUMENT_DIGEST = "a".repeat(64);
  native.prepare("UPDATE compliance_controls SET approved = 0 WHERE control = 'notification_delivery'").run();
  const pausedNotificationMaintenance = await worker.fetch(new Request(`${ORIGIN}/api/v1/internal/maintenance`, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` }
  }), env, testContext(pendingTasks));
  assert.equal(pausedNotificationMaintenance.status, 200, await pausedNotificationMaintenance.clone().text());
  assert.equal(emails.length, 1);
  assert.equal(native.prepare("SELECT status FROM waitlist_outbox WHERE kind = 'drop_invite'").get().status, "pending");
  native.prepare("UPDATE compliance_controls SET approved = 1 WHERE control = 'notification_delivery'").run();
  const maintenance = await worker.fetch(new Request(`${ORIGIN}/api/v1/internal/maintenance`, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` }
  }), env, testContext(pendingTasks));
  assert.equal(maintenance.status, 200, await maintenance.clone().text());
  assert.equal(emails.length, 2);
  assert.equal(emails[1].template, "snus-drop-invite");
  assert.equal(emails[1].businessName, "Snus Supply Test LLC");
  assert.equal(emails[1].businessPostalAddress, "123 Test Street, Denver, CO 80202");
  assert.equal(emails[1].supportEmail, "support@snussupply.co");
  assert.equal(emails[1].nicotineWarning, "WARNING: This product contains nicotine. Nicotine is an addictive chemical.");
  assert.equal(emails[1].campaignId, "drop-2026-08-03-01");
  assert.equal(emails[1].email, "ada@example.com");
  assert.match(emails[1].launchUrl, /^https:\/\/shop\.example\.com\/#invite=[a-f0-9]{64}$/);
  assert.equal(new URL(emails[1].launchUrl).search, "");
  assert.ok(Number(emails[1].memberInviteExpiresAt) > Date.now());
  const issuedInvite = native.prepare(`
    SELECT invite_code_hmac, invite_campaign_id, invite_issued_at, invite_expires_at
    FROM waitlist_members WHERE id = ?
  `).get(member.id);
  assert.match(issuedInvite.invite_code_hmac, /^[a-f0-9]{64}$/);
  assert.equal(issuedInvite.invite_campaign_id, "drop-2026-08-03-01");
  assert.ok(Number(issuedInvite.invite_expires_at) > Number(issuedInvite.invite_issued_at));
  assert.match(emails[1].unsubscribeUrl, /^https:\/\/shop\.example\.com\/api\/v1\/waitlist\/unsubscribe\?token=/);

  const duplicate = await worker.fetch(campaignRequest(), env, testContext(pendingTasks));
  assert.equal(duplicate.status, 200);
  assert.deepEqual(await duplicate.json(), { campaignId: "drop-2026-08-03-01", duplicate: true, queued: 0, existing: 1 });
  assert.equal(emails.length, 2);
  native.prepare("DELETE FROM waitlist_outbox WHERE campaign_id = 'drop-2026-08-03-01'").run();
  const duplicateAfterOutboxRetention = await worker.fetch(campaignRequest(), env, testContext(pendingTasks));
  assert.equal(duplicateAfterOutboxRetention.status, 200);
  assert.deepEqual(await duplicateAfterOutboxRetention.json(), { campaignId: "drop-2026-08-03-01", duplicate: true, queued: 0, existing: 1 });
  assert.equal(emails.length, 2);

  const memberId = member.id;
  const queuedBeforeUnsubscribe = crypto.randomUUID();
  const queuedPayload = await encryptText(JSON.stringify({
    template: "snus-drop-invite",
    campaignId: "drop-unsubscribe-race",
    email: "ada@example.com",
    unsubscribeUrl: emails[1].unsubscribeUrl
  }), CURRENT_KEY, `waitlist-outbox:${queuedBeforeUnsubscribe}`);
  native.prepare(`
    INSERT INTO waitlist_outbox (
      id, member_id, kind, campaign_id, payload_cipher, payload_iv, pii_key_version,
      status, attempts, next_attempt_at, created_at
    ) VALUES (?, ?, 'drop_invite', 'drop-unsubscribe-race', ?, ?, 2, 'pending', 0, ?, ?)
  `).run(queuedBeforeUnsubscribe, memberId, queuedPayload.cipher, queuedPayload.iv, Date.now(), Date.now());
  const unsubscribePrompt = await worker.fetch(new Request(emails[1].unsubscribeUrl), env, testContext(pendingTasks));
  assert.equal(unsubscribePrompt.status, 200);
  assert.equal(native.prepare("SELECT status FROM waitlist_members WHERE id = ?").get(member.id).status, "active");
  const unsubscribe = await worker.fetch(waitlistActionRequest(emails[1].unsubscribeUrl), env, testContext(pendingTasks));
  assert.equal(unsubscribe.status, 303);
  assert.deepEqual({ ...native.prepare(`
    SELECT status, invite_code_hmac, invite_campaign_id, invite_issued_at, invite_expires_at
    FROM waitlist_members WHERE id = ?
  `).get(member.id) }, {
    status: "unsubscribed",
    invite_code_hmac: null,
    invite_campaign_id: null,
    invite_issued_at: null,
    invite_expires_at: null
  });
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_outbox WHERE id = ?").get(queuedBeforeUnsubscribe).count, 0);

  const staleAfterUnsubscribe = crypto.randomUUID();
  const stalePayload = await encryptText(JSON.stringify({ template: "snus-drop-invite", email: "ada@example.com" }), CURRENT_KEY, `waitlist-outbox:${staleAfterUnsubscribe}`);
  native.prepare(`
    INSERT INTO waitlist_outbox (
      id, member_id, kind, campaign_id, payload_cipher, payload_iv, pii_key_version,
      status, attempts, next_attempt_at, created_at
    ) VALUES (?, ?, 'drop_invite', 'drop-stale-retry', ?, ?, 2, 'pending', 0, ?, ?)
  `).run(staleAfterUnsubscribe, memberId, stalePayload.cipher, stalePayload.iv, Date.now(), Date.now());
  await processWaitlistOutbox(env, staleAfterUnsubscribe);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_outbox WHERE id = ?").get(staleAfterUnsubscribe).count, 0);
  assert.equal(emails.length, 2);
});

test("an active member can authenticate a consent refresh without losing the capped place", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  enableWaitlist(native, now);
  native.prepare(`
    INSERT INTO maintenance_state (id, status, started_at, completed_at, last_success_at, last_error_code, updated_at)
    VALUES (1, 'succeeded', ?, ?, ?, NULL, ?)
  `).run(now, now, now, now);
  const env = waitlistEnv(db);
  const emails = [];
  const pendingTasks = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = emailProvider(emails);
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const joined = await worker.fetch(waitlistSignupRequest(), env, testContext(pendingTasks));
  assert.equal(joined.status, 202);
  await Promise.all(pendingTasks.splice(0));
  const firstConfirmation = await worker.fetch(waitlistActionRequest(emails[0].confirmationUrl), env, testContext(pendingTasks));
  assert.equal(firstConfirmation.status, 303);
  const memberId = native.prepare("SELECT id FROM waitlist_members").get().id;
  native.prepare("UPDATE site_settings SET marketing_consent_version = 'waitlist-2026-08-03' WHERE id = 1").run();

  const requested = await worker.fetch(waitlistSignupRequest({ consentVersion: "waitlist-2026-08-03" }), env, testContext(pendingTasks));
  assert.equal(requested.status, 202);
  await Promise.all(pendingTasks.splice(0));
  assert.equal(emails.length, 2);
  assert.equal(emails[1].reconsent, true);
  assert.deepEqual({ ...native.prepare(`
    SELECT status, consent_version, pending_consent_version FROM waitlist_members WHERE id = ?
  `).get(memberId) }, {
    status: "active",
    consent_version: "waitlist-2026-08-02",
    pending_consent_version: "waitlist-2026-08-03"
  });
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_members WHERE status = 'active'").get().count, 1);

  const confirmed = await worker.fetch(waitlistActionRequest(emails[1].confirmationUrl), env, testContext(pendingTasks));
  assert.equal(confirmed.status, 303);
  assert.deepEqual({ ...native.prepare(`
    SELECT status, consent_version, pending_consent_version, confirmation_token_hash
    FROM waitlist_members WHERE id = ?
  `).get(memberId) }, {
    status: "active",
    consent_version: "waitlist-2026-08-03",
    pending_consent_version: null,
    confirmation_token_hash: null
  });
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_events WHERE member_id = ? AND kind = 'reconsented'").get(memberId).count, 1);
});

test("maintenance decrypts a pending waitlist outbox item with its previous PII key version", async (context) => {
  const { db, native } = createMigratedD1();
  const env = waitlistEnv(db);
  const now = Date.now();
  const memberId = crypto.randomUUID();
  const outboxId = crypto.randomUUID();
  const encryptedEmail = await encryptText("grace@example.com", PREVIOUS_KEY);
  const encryptedPayload = await encryptText(JSON.stringify({
    email: "grace@example.com",
    firstName: "Grace",
    confirmationUrl: `${ORIGIN}/api/v1/waitlist/confirm?token=previous-key-confirmation-token`,
    unsubscribeUrl: `${ORIGIN}/api/v1/waitlist/unsubscribe?token=previous-key-unsubscribe-token`
  }), PREVIOUS_KEY, `waitlist-outbox:${outboxId}`);
  native.prepare(`
    INSERT INTO waitlist_members (
      id, email_lookup_hmac, pii_key_version, email_cipher, email_iv, postal_code, lanes_json,
      cadence, age_attested_at, consent_version, consent_at, confirmation_token_hash,
      confirmation_expires_at, unsubscribe_token_hash, status, created_at, updated_at
    ) VALUES (?, ?, 1, ?, ?, '80202', '[]', 'drops', ?, 'waitlist-2026-08-02', ?, ?, ?, ?, 'pending', ?, ?)
  `).run(
    memberId, "previous-key-email-lookup", encryptedEmail.cipher, encryptedEmail.iv, now, now,
    "previous-key-confirmation-hash", now + 24 * 60 * 60 * 1000, "previous-key-unsubscribe-hash", now, now
  );
  native.prepare(`
    INSERT INTO waitlist_outbox (
      id, member_id, kind, payload_cipher, payload_iv, pii_key_version, status, attempts,
      next_attempt_at, created_at
    ) VALUES (?, ?, 'confirmation', ?, ?, 1, 'pending', 0, ?, ?)
  `).run(outboxId, memberId, encryptedPayload.cipher, encryptedPayload.iv, now, now);

  const emails = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = emailProvider(emails);
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const pendingTasks = [];
  await worker.scheduled({}, env, testContext(pendingTasks));
  await Promise.all(pendingTasks);

  assert.deepEqual({ ...native.prepare("SELECT status, attempts, pii_key_version FROM waitlist_outbox WHERE id = ?").get(outboxId) }, {
    status: "sent",
    attempts: 1,
    pii_key_version: 1
  });
  assert.equal(emails.length, 1);
  assert.equal(emails[0].email, "grace@example.com");
});

test("waitlist lookup-key rotation rejoins and migrates the same member", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  enableWaitlist(native, now);
  native.prepare(`
    INSERT INTO maintenance_state (id, status, started_at, completed_at, last_success_at, last_error_code, updated_at)
    VALUES (1, 'succeeded', ?, ?, ?, NULL, ?)
  `).run(now, now, now, now);
  const emails = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = emailProvider(emails);
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const versionOne = {
    ...waitlistEnv(db),
    PII_ENCRYPTION_KEY: PREVIOUS_KEY,
    PII_KEY_VERSION: "1",
    PII_LOOKUP_HMAC_KEY: PREVIOUS_KEY
  };
  delete versionOne.PII_ENCRYPTION_KEY_V1;
  delete versionOne.PII_LOOKUP_HMAC_KEY_V1;
  const firstTasks = [];
  const first = await worker.fetch(waitlistSignupRequest(), versionOne, testContext(firstTasks));
  assert.equal(first.status, 202, await first.clone().text());
  await Promise.all(firstTasks);

  const secondTasks = [];
  const second = await worker.fetch(waitlistSignupRequest(), waitlistEnv(db), testContext(secondTasks));
  assert.equal(second.status, 202, await second.clone().text());
  await Promise.all(secondTasks);

  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_members").get().count, 1);
  const member = native.prepare("SELECT id, lookup_key_version, pii_key_version, pii_aad_version, email_cipher, email_iv FROM waitlist_members").get();
  assert.deepEqual({ lookupKeyVersion: member.lookup_key_version, piiKeyVersion: member.pii_key_version, piiAadVersion: member.pii_aad_version }, {
    lookupKeyVersion: 2,
    piiKeyVersion: 2,
    piiAadVersion: 1
  });
  assert.equal(await decryptText(member.email_cipher, member.email_iv, CURRENT_KEY, `waitlist-member:${member.id}:email`), "ada@example.com");
});

function waitlistEnv(db) {
  return {
    DB: db,
    WAITLIST_ENABLED: "true",
    PII_ENCRYPTION_KEY: CURRENT_KEY,
    PII_ENCRYPTION_KEY_V1: PREVIOUS_KEY,
    PII_KEY_VERSION: "2",
    PII_LOOKUP_HMAC_KEY: CURRENT_KEY,
    PII_LOOKUP_HMAC_KEY_V1: PREVIOUS_KEY,
    CHECKOUT_HMAC_KEY: CURRENT_KEY,
    RATE_LIMIT_HMAC_KEY: CURRENT_KEY,
    EMAIL_PROVIDER_ENDPOINT: "https://email.example.test/send",
    EMAIL_PROVIDER_TOKEN: "email-provider-secret",
    MAINTENANCE_TOKEN: "maintenance-token-at-least-32-bytes",
    WORKERS_PAID_PLAN_CONFIRMED: "true",
    OPS_API_TOKEN: "operations-token-at-least-32-bytes",
    PUBLIC_ORIGIN: ORIGIN,
    BUSINESS_NAME: "Snus Supply Test LLC",
    BUSINESS_POSTAL_ADDRESS: "123 Test Street, Denver, CO 80202",
    SUPPORT_EMAIL: "support@snussupply.co",
    POLICY_DOCUMENT_DIGEST: "a".repeat(64),
    PAYMENT_PROVIDER: "stripe"
  };
}

function enableWaitlist(database, now) {
  database.prepare(`
    UPDATE site_settings
    SET waitlist_open = 1, privacy_policy_version = 'privacy-2026-08-02', terms_version = 'terms-2026-08-02', updated_at = ?
    WHERE id = 1
  `).run(now);
  database.prepare(`
    INSERT INTO compliance_controls (control, approved, jurisdiction, evidence_ref, approved_at, expires_at, last_reviewed_at, updated_at)
    VALUES ('final_policies', 1, 'CO', ?, ?, ?, ?, ?)
  `).run(`policy-sha256:${"a".repeat(64)}`, now - 60_000, now + 24 * 60 * 60 * 1000, now, now);
  database.prepare(`
    INSERT INTO compliance_controls (control, approved, jurisdiction, evidence_ref, approved_at, expires_at, last_reviewed_at, updated_at)
    VALUES ('notification_delivery', 1, 'CO', 'email-provider-approval', ?, ?, ?, ?)
  `).run(now - 60_000, now + 24 * 60 * 60 * 1000, now, now);
}

function emailProvider(emails) {
  return async (input, options = {}) => {
    assert.equal(String(input), "https://email.example.test/send");
    assert.equal(options.method, "POST");
    emails.push(JSON.parse(options.body));
    return new Response(null, { status: 202 });
  };
}

function waitlistSignupRequest(overrides = {}) {
  return new Request(`${ORIGIN}/api/v1/waitlist`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "CF-Connecting-IP": "203.0.113.20",
      Origin: ORIGIN,
      "Sec-Fetch-Site": "same-origin"
    },
    body: JSON.stringify({
      email: "ada@example.com",
      firstName: "Ada",
      postalCode: "80302",
      lanes: ["mint"],
      cadence: "drops",
      ageAttested: true,
      marketingConsent: true,
      consentVersion: "waitlist-2026-08-02",
      website: "",
      ...overrides
    })
  });
}

function waitlistActionRequest(url) {
  const parsed = new URL(url);
  return new Request(`${parsed.origin}${parsed.pathname}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Origin: ORIGIN,
      "Sec-Fetch-Site": "same-origin"
    },
    body: new URLSearchParams({ token: parsed.searchParams.get("token") || "" })
  });
}

function testContext(pendingTasks) {
  return {
    waitUntil(promise) {
      pendingTasks.push(promise);
    }
  };
}
