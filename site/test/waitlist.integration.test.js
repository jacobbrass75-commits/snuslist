import assert from "node:assert/strict";
import test from "node:test";
import worker from "../worker/index.js";
import { decryptText, encryptText } from "../worker/lib.js";
import { createMigratedD1 } from "./helpers/d1.js";

const ORIGIN = "https://shop.example.com";
const CURRENT_KEY = Buffer.alloc(32, 31).toString("base64");
const PREVIOUS_KEY = Buffer.alloc(32, 19).toString("base64");

test("waitlist signup encrypts and sends the confirmation with the current PII key", async (context) => {
  const { db, native } = createMigratedD1();
  native.prepare("UPDATE site_settings SET waitlist_open = 1 WHERE id = 1").run();
  const env = waitlistEnv(db);
  const emails = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = emailProvider(emails);
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const pendingTasks = [];
  const response = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "CF-Connecting-IP": "203.0.113.20",
      "Origin": ORIGIN,
      "Sec-Fetch-Site": "same-origin"
    },
    body: JSON.stringify({
      email: "ada@example.com",
      firstName: "Ada",
      postalCode: "80202",
      lanes: ["mint"],
      cadence: "drops",
      ageAttested: true,
      marketingConsent: true,
      consentVersion: "waitlist-2026-08-02",
      website: ""
    })
  }), env, testContext(pendingTasks));

  assert.equal(response.status, 202, await response.clone().text());
  await Promise.all(pendingTasks);

  const member = native.prepare("SELECT email_cipher, email_iv, pii_key_version FROM waitlist_members").get();
  assert.equal(member.pii_key_version, 2);
  assert.equal(await decryptText(member.email_cipher, member.email_iv, CURRENT_KEY), "ada@example.com");
  assert.deepEqual({ ...native.prepare("SELECT status, pii_key_version FROM waitlist_outbox").get() }, {
    status: "sent",
    pii_key_version: 2
  });
  assert.equal(emails.length, 1);
  assert.equal(emails[0].email, "ada@example.com");
  assert.match(emails[0].confirmationUrl, /^https:\/\/shop\.example\.com\/api\/v1\/waitlist\/confirm\?token=/);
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

function waitlistEnv(db) {
  return {
    DB: db,
    WAITLIST_ENABLED: "true",
    PII_ENCRYPTION_KEY: CURRENT_KEY,
    PII_ENCRYPTION_KEY_V1: PREVIOUS_KEY,
    PII_KEY_VERSION: "2",
    PII_LOOKUP_HMAC_KEY: CURRENT_KEY,
    RATE_LIMIT_HMAC_KEY: CURRENT_KEY,
    EMAIL_PROVIDER_ENDPOINT: "https://email.example.test/send",
    EMAIL_PROVIDER_TOKEN: "email-provider-secret",
    MAINTENANCE_TOKEN: "maintenance-token-at-least-32-bytes",
    PUBLIC_ORIGIN: ORIGIN,
    PAYMENT_PROVIDER: "stripe"
  };
}

function emailProvider(emails) {
  return async (input, options = {}) => {
    assert.equal(String(input), "https://email.example.test/send");
    assert.equal(options.method, "POST");
    emails.push(JSON.parse(options.body));
    return new Response(null, { status: 202 });
  };
}

function testContext(pendingTasks) {
  return {
    waitUntil(promise) {
      pendingTasks.push(promise);
    }
  };
}
