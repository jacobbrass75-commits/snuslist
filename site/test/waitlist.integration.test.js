import assert from "node:assert/strict";
import test from "node:test";
import worker from "../worker/index.js";
import { decryptText, encryptText, sha256 } from "../worker/lib.js";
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

test("legacy query actions retire to the fragment page and dynamic waitlist responses include HSTS", async (context) => {
  const { db, native } = createMigratedD1();
  context.after(() => native.close());
  const env = { DB: db, PUBLIC_ORIGIN: ORIGIN, RATE_LIMIT_HMAC_KEY: CURRENT_KEY };
  const token = "a".repeat(40);
  const retired = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/confirm?token=${token}`), env, testContext([]));
  assert.equal(retired.status, 303);
  assert.equal(retired.headers.get("Location"), `${ORIGIN}/waitlist-action.html`);
  assert.equal(retired.headers.get("Strict-Transport-Security"), "max-age=31536000; includeSubDomains");
  assert.equal(retired.headers.get("Referrer-Policy"), "no-referrer");

  const redirect = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/confirm?token=invalid`), env, testContext([]));
  assert.equal(redirect.status, 303);
  assert.equal(redirect.headers.get("Strict-Transport-Security"), "max-age=31536000; includeSubDomains");
  assert.equal(redirect.headers.get("Location"), `${ORIGIN}/waitlist-action.html`);

  const oversized = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/confirm`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      "Content-Length": "1",
      Origin: ORIGIN,
      "Sec-Fetch-Site": "same-origin"
    },
    body: `token=${"x".repeat(4096)}`
  }), env, testContext([]));
  assert.equal(oversized.status, 413);
  assert.equal(oversized.headers.get("Strict-Transport-Security"), "max-age=31536000; includeSubDomains");

  const insecureRetired = await worker.fetch(new Request(`http://shop.example.com/api/v1/waitlist/confirm?token=${token}`), env, testContext([]));
  assert.equal(insecureRetired.status, 303);
  assert.equal(insecureRetired.headers.get("Strict-Transport-Security"), null);
});

test("the public maintenance deadman distinguishes a fresh heartbeat from a stale scheduler", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  context.after(() => native.close());
  native.prepare(`
    INSERT INTO maintenance_state (id, status, started_at, completed_at, last_success_at, last_error_code, updated_at)
    VALUES (1, 'succeeded', ?, ?, ?, NULL, ?)
  `).run(now, now, now, now);

  const healthy = await worker.fetch(new Request(`${ORIGIN}/api/v1/health/maintenance`), { DB: db }, testContext([]));
  assert.equal(healthy.status, 200, await healthy.clone().text());
  assert.equal(healthy.headers.get("Cache-Control"), "public, max-age=5, must-revalidate");
  assert.deepEqual(await healthy.json(), {
    ok: true,
    status: "succeeded",
    lastSuccessAt: now,
    maximumAgeSeconds: 900
  });

  const staleAt = now - 16 * 60 * 1000;
  native.prepare("UPDATE maintenance_state SET started_at = ?, last_success_at = ?, updated_at = ? WHERE id = 1")
    .run(staleAt, staleAt, staleAt);
  const staleDb = { prepare(sql) { return db.prepare(sql); } };
  const stale = await worker.fetch(new Request(`${ORIGIN}/api/v1/health/maintenance`), { DB: staleDb }, testContext([]));
  assert.equal(stale.status, 503, await stale.clone().text());
  assert.equal(stale.headers.get("Cache-Control"), "public, max-age=5, must-revalidate");
  assert.deepEqual(await stale.json(), {
    ok: false,
    status: "succeeded",
    lastSuccessAt: staleAt,
    maximumAgeSeconds: 900
  });
});

test("public health probes share a five-second query-insensitive runtime-cache entry", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  let reads = 0;
  context.after(() => native.close());
  native.prepare(`
    INSERT INTO maintenance_state (id, status, started_at, completed_at, last_success_at, last_error_code, updated_at)
    VALUES (1, 'succeeded', ?, ?, ?, NULL, ?)
  `).run(now, now, now, now);
  const countingDb = {
    prepare(sql) {
      if (String(sql).includes("FROM maintenance_state WHERE id = 1")) reads += 1;
      return db.prepare(sql);
    }
  };

  const first = await worker.fetch(new Request(`${ORIGIN}/api/v1/health/maintenance?probe=one`), { DB: countingDb }, testContext([]));
  const staleAt = now - 16 * 60 * 1000;
  native.prepare("UPDATE maintenance_state SET started_at = ?, last_success_at = ?, updated_at = ? WHERE id = 1")
    .run(staleAt, staleAt, staleAt);
  const second = await worker.fetch(new Request(`${ORIGIN}/api/v1/health/maintenance?probe=two`), { DB: countingDb }, testContext([]));

  assert.equal(first.status, 200);
  assert.equal(second.status, 200);
  assert.equal((await second.json()).lastSuccessAt, now);
  assert.equal(reads, 1);
});

test("anonymous storefront and list status collapse query and forged-cookie cache bypasses", async (context) => {
  const { db, native } = createMigratedD1();
  let prepares = 0;
  context.after(() => native.close());
  const countingDb = {
    prepare(sql) {
      prepares += 1;
      return db.prepare(sql);
    }
  };
  const env = {
    DB: countingDb,
    RATE_LIMIT_HMAC_KEY: CURRENT_KEY,
    CHECKOUT_HMAC_KEY: CURRENT_KEY,
    LIVE_CHECKOUT_ENABLED: "false",
    WAITLIST_ENABLED: "false"
  };
  const headers = { "CF-Connecting-IP": "203.0.113.90" };

  const firstStorefront = await worker.fetch(new Request(`${ORIGIN}/api/v1/storefront?nonce=one`, { headers }), env, testContext([]));
  const afterStorefrontMiss = prepares;
  const forgedCookie = `${crypto.randomUUID()}.${"a".repeat(43)}.${"b".repeat(64)}`;
  const secondStorefront = await worker.fetch(new Request(`${ORIGIN}/api/v1/storefront?nonce=two`, {
    headers: { ...headers, Cookie: `__Host-snus_flow=${forgedCookie}` }
  }), env, testContext([]));
  assert.equal(firstStorefront.status, 200);
  assert.equal(secondStorefront.status, 200);
  assert.equal(secondStorefront.headers.get("Cache-Control"), "public, max-age=5, must-revalidate");
  assert.equal(prepares, afterStorefrontMiss);

  const firstStatus = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/status?nonce=one`, { headers }), env, testContext([]));
  const afterStatusMiss = prepares;
  const secondStatus = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/status?nonce=two`, { headers }), env, testContext([]));
  assert.equal(firstStatus.status, 200);
  assert.equal(secondStatus.status, 200);
  assert.equal(prepares, afterStatusMiss);
});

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
    body: JSON.stringify({ postalCode: "80302" })
  }), {
    DB: db,
    WAITLIST_ENABLED: "false",
    LIVE_CHECKOUT_ENABLED: "false"
  }, testContext());
  assert.equal(response.status, 200, await response.clone().text());
  assert.deepEqual(await response.json(), {
    eligible: false,
    postalCode: "80302",
    locality: null,
    deliveryDay: null,
    orderCutoff: null,
    deliveryFeeAmount: null,
    currency: null,
    previewClosed: true
  });
});

test("production waitlist requires Turnstile and only confirmed members consume the hard cap", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  enableWaitlist(native, now);
  native.prepare("UPDATE site_settings SET waitlist_capacity = 1 WHERE id = 1").run();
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

  for (const incompleteBotProtection of [
    { ...env, REQUIRE_TURNSTILE: "false" },
    { ...env, TURNSTILE_SITE_KEY: "" },
    { ...env, TURNSTILE_SECRET_KEY: "" }
  ]) {
    const status = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/status`), incompleteBotProtection, testContext([]));
    assert.equal(status.status, 200, await status.clone().text());
    assert.equal((await status.json()).open, false);
  }
  const disabledBotJoin = await worker.fetch(waitlistSignupRequest(), { ...env, REQUIRE_TURNSTILE: "false" }, testContext([]));
  assert.equal(disabledBotJoin.status, 503, await disabledBotJoin.clone().text());

  const firstJoin = await worker.fetch(waitlistSignupRequest({ email: "first-cap@example.com" }), env, testContext(pendingTasks));
  const secondJoin = await worker.fetch(waitlistSignupRequest({ email: "second-cap@example.com" }), env, testContext(pendingTasks));
  assert.equal(firstJoin.status, 202, await firstJoin.clone().text());
  assert.equal(secondJoin.status, 202, await secondJoin.clone().text());
  await Promise.all(pendingTasks.splice(0));
  assert.equal(emails.length, 2);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_members WHERE status = 'pending'").get().count, 2);

  const pendingStatus = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/status`), env, testContext([]));
  assert.equal(pendingStatus.headers.get("Cache-Control"), "public, max-age=5, must-revalidate");
  assert.doesNotMatch(pendingStatus.headers.get("Cache-Control"), /stale/i);
  assert.deepEqual(await pendingStatus.json(), {
    open: true,
    full: false,
    capacity: 1,
    remaining: 1,
    consentVersion: "waitlist-2026-08-02"
  });

  const anonymousStorefront = await worker.fetch(new Request(`${ORIGIN}/api/v1/storefront`, {
    headers: { "CF-Connecting-IP": "203.0.113.41" }
  }), env, testContext([]));
  assert.equal(anonymousStorefront.status, 200, await anonymousStorefront.clone().text());
  assert.equal(anonymousStorefront.headers.get("Cache-Control"), "public, max-age=5, must-revalidate");
  assert.equal(anonymousStorefront.headers.get("Vary"), "Cookie");
  assert.doesNotMatch(anonymousStorefront.headers.get("Cache-Control"), /stale/i);
  const cookieStorefront = await worker.fetch(new Request(`${ORIGIN}/api/v1/storefront`, {
    headers: { Cookie: "checkout_flow=not-a-valid-checkout-cookie", "CF-Connecting-IP": "203.0.113.42" }
  }), env, testContext([]));
  assert.equal(cookieStorefront.status, 200, await cookieStorefront.clone().text());
  assert.equal(cookieStorefront.headers.get("Cache-Control"), "public, max-age=5, must-revalidate");
  assert.equal(cookieStorefront.headers.get("Vary"), "Cookie");

  const firstConfirmation = await worker.fetch(waitlistActionRequest(emails[0].confirmationUrl), env, testContext([]));
  assert.equal(firstConfirmation.status, 303);
  assert.match(firstConfirmation.headers.get("Location"), /waitlist=confirmed/);
  const fullStatus = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/status`), {
    ...env,
    DB: { prepare(sql) { return db.prepare(sql); } }
  }, testContext([]));
  assert.deepEqual(await fullStatus.json(), {
    open: false,
    full: true,
    capacity: 1,
    remaining: 0,
    consentVersion: "waitlist-2026-08-02"
  });
  const secondConfirmation = await worker.fetch(waitlistActionRequest(emails[1].confirmationUrl), env, testContext([]));
  assert.equal(secondConfirmation.status, 303);
  assert.match(secondConfirmation.headers.get("Location"), /waitlist=full/);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_members WHERE status = 'active'").get().count, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_members WHERE status = 'pending'").get().count, 1);
});

test("public waitlist routes are rate-limited before readiness and token parsing", async (context) => {
  const { db, native } = createMigratedD1();
  context.after(() => native.close());
  const env = { DB: db, RATE_LIMIT_HMAC_KEY: CURRENT_KEY, PUBLIC_ORIGIN: ORIGIN };
  const commonHeaders = { "CF-Connecting-IP": "203.0.113.52", Origin: ORIGIN, "Sec-Fetch-Site": "same-origin" };

  await worker.fetch(new Request(`${ORIGIN}/api/v1/storefront`, { headers: commonHeaders }), env, testContext([]));
  await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/status`, { headers: commonHeaders }), env, testContext([]));
  const unavailableSignup = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist`, {
    method: "POST",
    headers: { ...commonHeaders, "Content-Type": "application/json" },
    body: "not-json"
  }), env, testContext([]));
  assert.equal(unavailableSignup.status, 503);
  for (const action of ["confirm", "unsubscribe"]) {
    const unsupported = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/${action}`, {
      method: "POST",
      headers: { ...commonHeaders, "Content-Type": "text/plain" },
      body: "a".repeat(4096)
    }), env, testContext([]));
    assert.equal(unsupported.status, 415);
  }

  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM rate_limits").get().count, 5);
  assert.equal(native.prepare("SELECT SUM(hits) AS hits FROM rate_limits").get().hits, 5);
});

test("public rate-limit counters saturate after the first blocked request", async (context) => {
  const { db, native } = createMigratedD1();
  context.after(() => native.close());
  const env = { DB: db, RATE_LIMIT_HMAC_KEY: CURRENT_KEY, PUBLIC_ORIGIN: ORIGIN };
  const commonHeaders = {
    "CF-Connecting-IP": "203.0.113.53",
    Origin: ORIGIN,
    "Sec-Fetch-Site": "same-origin",
    "Content-Type": "application/json"
  };

  let lastResponse;
  for (let attempt = 0; attempt < 20; attempt += 1) {
    lastResponse = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist`, {
      method: "POST",
      headers: commonHeaders,
      body: "not-json"
    }), env, testContext([]));
  }

  assert.equal(lastResponse.status, 429);
  assert.deepEqual({ ...native.prepare("SELECT hits FROM rate_limits").get() }, { hits: 9 });
});

test("waitlist lifecycle batches roll back member, event, outbox, and cleanup changes together", async (context) => {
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

  const failedJoin = await worker.fetch(waitlistSignupRequest({ email: "atomic@example.com" }), {
    ...env,
    DB: failNextMatchingBatch(db, "INSERT INTO waitlist_members")
  }, testContext(pendingTasks));
  assert.equal(failedJoin.status, 500);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_members").get().count, 0);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_events").get().count, 0);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_outbox").get().count, 0);

  const joined = await worker.fetch(waitlistSignupRequest({ email: "atomic@example.com" }), env, testContext(pendingTasks));
  assert.equal(joined.status, 202, await joined.clone().text());
  await Promise.all(pendingTasks.splice(0));
  const memberId = native.prepare("SELECT id FROM waitlist_members").get().id;
  const failedConfirmation = await worker.fetch(waitlistActionRequest(emails[0].confirmationUrl), {
    ...env,
    DB: failNextMatchingBatch(db, "SET status = 'active'")
  }, testContext([]));
  assert.equal(failedConfirmation.status, 500);
  assert.equal(native.prepare("SELECT status FROM waitlist_members WHERE id = ?").get(memberId).status, "pending");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_events WHERE member_id = ? AND kind = 'confirmed'").get(memberId).count, 0);

  const confirmed = await worker.fetch(waitlistActionRequest(emails[0].confirmationUrl), env, testContext([]));
  assert.equal(confirmed.status, 303);
  native.prepare("UPDATE site_settings SET marketing_consent_version = 'waitlist-2026-08-03' WHERE id = 1").run();
  const failedReconsentRequest = await worker.fetch(waitlistSignupRequest({
    email: "atomic@example.com",
    consentVersion: "waitlist-2026-08-03"
  }), {
    ...env,
    DB: failNextMatchingBatch(db, "pending_consent_version = ?")
  }, testContext(pendingTasks));
  assert.equal(failedReconsentRequest.status, 500);
  assert.deepEqual({ ...native.prepare("SELECT consent_version, pending_consent_version FROM waitlist_members WHERE id = ?").get(memberId) }, {
    consent_version: "waitlist-2026-08-02",
    pending_consent_version: null
  });
  assert.equal(emails.length, 1);

  const reconsentRequested = await worker.fetch(waitlistSignupRequest({
    email: "atomic@example.com",
    consentVersion: "waitlist-2026-08-03"
  }), env, testContext(pendingTasks));
  assert.equal(reconsentRequested.status, 202);
  await Promise.all(pendingTasks.splice(0));
  assert.equal(emails.length, 2);
  const failedReconsentConfirmation = await worker.fetch(waitlistActionRequest(emails[1].confirmationUrl), {
    ...env,
    DB: failNextMatchingBatch(db, "SET consent_version = pending_consent_version")
  }, testContext([]));
  assert.equal(failedReconsentConfirmation.status, 500);
  assert.deepEqual({ ...native.prepare("SELECT consent_version, pending_consent_version FROM waitlist_members WHERE id = ?").get(memberId) }, {
    consent_version: "waitlist-2026-08-02",
    pending_consent_version: "waitlist-2026-08-03"
  });
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_events WHERE member_id = ? AND kind = 'reconsented'").get(memberId).count, 0);
  const reconsentConfirmed = await worker.fetch(waitlistActionRequest(emails[1].confirmationUrl), env, testContext([]));
  assert.equal(reconsentConfirmed.status, 303);

  const cleanupOutboxId = crypto.randomUUID();
  native.prepare(`
    INSERT INTO waitlist_outbox (
      id, member_id, kind, payload_cipher, payload_iv, pii_key_version, status, attempts, next_attempt_at, created_at
    ) VALUES (?, ?, 'confirmation', 'test-cipher', 'test-iv', 2, 'pending', 0, ?, ?)
  `).run(cleanupOutboxId, memberId, Date.now(), Date.now());
  const failedUnsubscribe = await worker.fetch(waitlistActionRequest(emails[0].unsubscribeUrl), {
    ...env,
    DB: failNextMatchingBatch(db, "SET status = 'unsubscribed'")
  }, testContext([]));
  assert.equal(failedUnsubscribe.status, 500);
  assert.equal(native.prepare("SELECT status FROM waitlist_members WHERE id = ?").get(memberId).status, "active");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_outbox WHERE id = ?").get(cleanupOutboxId).count, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_events WHERE member_id = ? AND kind = 'unsubscribed'").get(memberId).count, 0);

  const unsubscribed = await worker.fetch(waitlistActionRequest(emails[0].unsubscribeUrl), env, testContext([]));
  assert.equal(unsubscribed.status, 303);
  assert.equal(native.prepare("SELECT status FROM waitlist_members WHERE id = ?").get(memberId).status, "unsubscribed");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_outbox WHERE id = ?").get(cleanupOutboxId).count, 0);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_events WHERE member_id = ? AND kind = 'unsubscribed'").get(memberId).count, 1);
});

test("pending duplicate joins preserve the live challenge across sequential and concurrent submissions", async (context) => {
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

  const first = await worker.fetch(waitlistSignupRequest(), env, testContext(pendingTasks));
  assert.equal(first.status, 202);
  const genericResponse = await first.json();
  await Promise.all(pendingTasks.splice(0));
  assert.equal(emails.length, 1);
  const member = native.prepare(`
    SELECT id, confirmation_token_hash, confirmation_expires_at, updated_at
    FROM waitlist_members WHERE status = 'pending'
  `).get();
  const outbox = native.prepare(`
    SELECT id, payload_cipher, payload_iv, status, created_at, sent_at
    FROM waitlist_outbox WHERE member_id = ? AND kind = 'confirmation'
  `).get(member.id);
  const eventCount = native.prepare("SELECT COUNT(*) AS count FROM waitlist_events WHERE member_id = ?").get(member.id).count;

  const sequential = await worker.fetch(waitlistSignupRequest({
    firstName: "Changed",
    lanes: ["citrus"],
    cadence: "monthly"
  }), env, testContext(pendingTasks));
  assert.equal(sequential.status, 202);
  assert.deepEqual(await sequential.json(), genericResponse);
  await Promise.all(pendingTasks.splice(0));
  assert.deepEqual({ ...native.prepare(`
    SELECT id, confirmation_token_hash, confirmation_expires_at, updated_at
    FROM waitlist_members WHERE id = ?
  `).get(member.id) }, { ...member });
  assert.deepEqual({ ...native.prepare(`
    SELECT id, payload_cipher, payload_iv, status, created_at, sent_at
    FROM waitlist_outbox WHERE member_id = ? AND kind = 'confirmation'
  `).get(member.id) }, { ...outbox });
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_events WHERE member_id = ?").get(member.id).count, eventCount);
  assert.equal(emails.length, 1);

  const concurrentPending = await Promise.all([
    worker.fetch(waitlistSignupRequest({ firstName: "Concurrent A" }), env, testContext(pendingTasks)),
    worker.fetch(waitlistSignupRequest({ firstName: "Concurrent B" }), env, testContext(pendingTasks))
  ]);
  for (const response of concurrentPending) {
    assert.equal(response.status, 202);
    assert.deepEqual(await response.json(), genericResponse);
  }
  await Promise.all(pendingTasks.splice(0));
  assert.equal(emails.length, 1);
  assert.equal(native.prepare("SELECT confirmation_token_hash FROM waitlist_members WHERE id = ?").get(member.id).confirmation_token_hash, member.confirmation_token_hash);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_outbox WHERE member_id = ?").get(member.id).count, 1);

  const raceResponses = await Promise.all([
    worker.fetch(waitlistSignupRequest({ email: "race@example.com", firstName: "Race A" }), env, testContext(pendingTasks)),
    worker.fetch(waitlistSignupRequest({ email: "race@example.com", firstName: "Race B" }), env, testContext(pendingTasks))
  ]);
  for (const response of raceResponses) {
    assert.equal(response.status, 202);
    assert.deepEqual(await response.json(), genericResponse);
  }
  await Promise.all(pendingTasks.splice(0));
  const raceEmails = emails.filter((email) => email.email === "race@example.com");
  assert.equal(raceEmails.length, 1);
  const raceMember = native.prepare("SELECT id, confirmation_token_hash, confirmation_expires_at FROM waitlist_members WHERE id != ?").get(member.id);
  const raceToken = new URLSearchParams(new URL(raceEmails[0].confirmationUrl).hash.slice(1)).get("confirm");
  assert.equal(raceMember.confirmation_token_hash, await sha256(raceToken));
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_outbox WHERE member_id = ? AND kind = 'confirmation'").get(raceMember.id).count, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_events WHERE member_id = ? AND kind = 'joined'").get(raceMember.id).count, 1);
});

test("unsubscribe cooldown suppresses rejoin email without revealing retained membership", async (context) => {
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
  const genericResponse = await joined.json();
  await Promise.all(pendingTasks.splice(0));
  assert.equal(emails.length, 1);
  const confirmed = await worker.fetch(waitlistActionRequest(emails[0].confirmationUrl), env, testContext(pendingTasks));
  assert.equal(confirmed.status, 303);
  const unsubscribed = await worker.fetch(waitlistActionRequest(emails[0].unsubscribeUrl), env, testContext(pendingTasks));
  assert.equal(unsubscribed.status, 303);
  const memberBeforeRejoin = native.prepare(`
    SELECT id, status, unsubscribed_at, confirmation_token_hash, confirmation_expires_at
    FROM waitlist_members
  `).get();
  assert.equal(memberBeforeRejoin.status, "unsubscribed");

  const cooled = await worker.fetch(waitlistSignupRequest(), env, testContext(pendingTasks));
  assert.equal(cooled.status, 202);
  assert.deepEqual(await cooled.json(), genericResponse);
  await Promise.all(pendingTasks.splice(0));
  assert.deepEqual({ ...native.prepare(`
    SELECT id, status, unsubscribed_at, confirmation_token_hash, confirmation_expires_at
    FROM waitlist_members
  `).get() }, { ...memberBeforeRejoin });
  assert.equal(emails.length, 1);

  native.prepare("UPDATE waitlist_members SET unsubscribed_at = ? WHERE id = ?")
    .run(Date.now() - 24 * 60 * 60 * 1000 - 1, memberBeforeRejoin.id);
  const eligibleAgain = await worker.fetch(waitlistSignupRequest(), env, testContext(pendingTasks));
  assert.equal(eligibleAgain.status, 202);
  assert.deepEqual(await eligibleAgain.json(), genericResponse);
  await Promise.all(pendingTasks.splice(0));
  assert.equal(emails.length, 2);
  assert.equal(emails[1].email, "ada@example.com");
  assert.equal(native.prepare("SELECT status FROM waitlist_members WHERE id = ?").get(memberBeforeRejoin.id).status, "pending");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_outbox WHERE member_id = ? AND kind = 'confirmation'").get(memberBeforeRejoin.id).count, 2);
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
  assert.match(emails[0].confirmationUrl, /^https:\/\/shop\.example\.com\/waitlist-action\.html#confirm=/);
  assert.equal(new URL(emails[0].confirmationUrl).search, "");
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
    ) VALUES (?, 'monthly-email-lookup', 2, 1, 2, ?, ?, ?, ?, '80302', '["citrus"]', 'monthly', ?,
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
  assert.match(emails[1].unsubscribeUrl, /^https:\/\/shop\.example\.com\/waitlist-action\.html#unsubscribe=/);
  assert.equal(new URL(emails[1].unsubscribeUrl).search, "");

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

  const retainedFlowId = crypto.randomUUID();
  native.prepare(`
    INSERT INTO checkout_flows (id, member_id, cookie_secret_hash, status, created_at, last_seen_at, expires_at)
    VALUES (?, ?, ?, 'expired', ?, ?, ?)
  `).run(retainedFlowId, memberId, `retained-flow-cookie-${retainedFlowId}`, Date.now() - 1000, Date.now() - 1000, Date.now() - 1);
  native.prepare("UPDATE waitlist_members SET retention_delete_at = ? WHERE id = ?")
    .run(Date.now() - 1, memberId);
  const retentionMaintenance = await worker.fetch(new Request(`${ORIGIN}/api/v1/internal/maintenance`, {
    method: "POST",
    headers: { Authorization: `Bearer ${env.MAINTENANCE_TOKEN}` }
  }), env, testContext(pendingTasks));
  assert.equal(retentionMaintenance.status, 200, await retentionMaintenance.clone().text());
  assert.equal(native.prepare("SELECT status FROM maintenance_state WHERE id = 1").get().status, "succeeded");
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM checkout_flows WHERE id = ?").get(retainedFlowId).count, 1);
  assert.deepEqual({ ...native.prepare(`
    SELECT status, email_lookup_hmac, email_cipher, email_iv, first_name_cipher, first_name_iv,
      postal_code, lanes_json, invite_code_hmac, pending_consent_version,
      confirmation_token_hash, unsubscribe_token_hash, unsubscribe_token_cipher,
      unsubscribe_token_iv, retention_delete_at
    FROM waitlist_members WHERE id = ?
  `).get(memberId) }, {
    status: "deleted",
    email_lookup_hmac: `deleted:${memberId}:email`,
    email_cipher: "deleted",
    email_iv: "deleted",
    first_name_cipher: null,
    first_name_iv: null,
    postal_code: "80300",
    lanes_json: "[]",
    invite_code_hmac: null,
    pending_consent_version: null,
    confirmation_token_hash: null,
    unsubscribe_token_hash: `deleted:${memberId}:unsubscribe`,
    unsubscribe_token_cipher: null,
    unsubscribe_token_iv: null,
    retention_delete_at: null
  });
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
  const reconsentGenericResponse = await requested.json();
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
  const reconsentChallenge = native.prepare(`
    SELECT confirmation_token_hash, confirmation_expires_at, pending_consent_version, pending_consent_at, updated_at
    FROM waitlist_members WHERE id = ?
  `).get(memberId);
  const reconsentOutbox = native.prepare(`
    SELECT id, payload_cipher, payload_iv, status, created_at, sent_at
    FROM waitlist_outbox WHERE member_id = ? AND kind = 'confirmation'
    ORDER BY rowid DESC LIMIT 1
  `).get(memberId);
  const reconsentOutboxCount = native.prepare("SELECT COUNT(*) AS count FROM waitlist_outbox WHERE member_id = ? AND kind = 'confirmation'").get(memberId).count;

  const duplicateReconsent = await worker.fetch(waitlistSignupRequest({
    consentVersion: "waitlist-2026-08-03",
    firstName: "Changed"
  }), env, testContext(pendingTasks));
  assert.equal(duplicateReconsent.status, 202);
  assert.deepEqual(await duplicateReconsent.json(), reconsentGenericResponse);
  const concurrentReconsent = await Promise.all([
    worker.fetch(waitlistSignupRequest({ consentVersion: "waitlist-2026-08-03", lanes: ["citrus"] }), env, testContext(pendingTasks)),
    worker.fetch(waitlistSignupRequest({ consentVersion: "waitlist-2026-08-03", cadence: "monthly" }), env, testContext(pendingTasks))
  ]);
  for (const response of concurrentReconsent) {
    assert.equal(response.status, 202);
    assert.deepEqual(await response.json(), reconsentGenericResponse);
  }
  await Promise.all(pendingTasks.splice(0));
  assert.deepEqual({ ...native.prepare(`
    SELECT confirmation_token_hash, confirmation_expires_at, pending_consent_version, pending_consent_at, updated_at
    FROM waitlist_members WHERE id = ?
  `).get(memberId) }, { ...reconsentChallenge });
  assert.deepEqual({ ...native.prepare(`
    SELECT id, payload_cipher, payload_iv, status, created_at, sent_at
    FROM waitlist_outbox WHERE id = ?
  `).get(reconsentOutbox.id) }, { ...reconsentOutbox });
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_outbox WHERE member_id = ? AND kind = 'confirmation'").get(memberId).count, reconsentOutboxCount);
  assert.equal(emails.length, 2);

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
    ) VALUES (?, ?, 1, ?, ?, '80302', '[]', 'drops', ?, 'waitlist-2026-08-02', ?, ?, ?, ?, 'pending', ?, ?)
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
  assert.equal(emails[0].confirmationUrl, `${ORIGIN}/waitlist-action.html#confirm=previous-key-confirmation-token`);
  assert.equal(emails[0].unsubscribeUrl, `${ORIGIN}/waitlist-action.html#unsubscribe=previous-key-unsubscribe-token`);
  assert.doesNotMatch(JSON.stringify(emails[0]), /[?&]token=/);
});

test("waitlist lookup-key rotation recognizes the pending member without rotating its challenge", async (context) => {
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
  const challengeBeforeRotation = native.prepare(`
    SELECT id, confirmation_token_hash, confirmation_expires_at FROM waitlist_members
  `).get();
  const outboxBeforeRotation = native.prepare(`
    SELECT id, payload_cipher, payload_iv, status, created_at, sent_at FROM waitlist_outbox
  `).get();

  const secondTasks = [];
  const second = await worker.fetch(waitlistSignupRequest(), waitlistEnv(db), testContext(secondTasks));
  assert.equal(second.status, 202, await second.clone().text());
  await Promise.all(secondTasks);

  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM waitlist_members").get().count, 1);
  const member = native.prepare("SELECT id, lookup_key_version, pii_key_version, pii_aad_version, email_cipher, email_iv, confirmation_token_hash FROM waitlist_members").get();
  assert.deepEqual({ lookupKeyVersion: member.lookup_key_version, piiKeyVersion: member.pii_key_version, piiAadVersion: member.pii_aad_version }, {
    lookupKeyVersion: 2,
    piiKeyVersion: 2,
    piiAadVersion: 1
  });
  assert.equal(member.confirmation_token_hash, challengeBeforeRotation.confirmation_token_hash);
  assert.equal(native.prepare("SELECT confirmation_expires_at FROM waitlist_members WHERE id = ?").get(member.id).confirmation_expires_at, challengeBeforeRotation.confirmation_expires_at);
  assert.deepEqual({ ...native.prepare(`
    SELECT id, payload_cipher, payload_iv, status, created_at, sent_at FROM waitlist_outbox
  `).get() }, { ...outboxBeforeRotation });
  assert.equal(emails.length, 1);
  assert.equal(await decryptText(member.email_cipher, member.email_iv, CURRENT_KEY, `waitlist-member:${member.id}:email`), "ada@example.com");
});

test("a provider-accepted notification retry durably resolves one terminal incident", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  enableWaitlist(native, now);
  native.prepare(`
    INSERT INTO maintenance_state (id, status, started_at, completed_at, last_success_at, last_error_code, updated_at)
    VALUES (1, 'succeeded', ?, ?, ?, NULL, ?)
  `).run(now, now, now, now);
  const env = waitlistEnv(db);
  const pendingTasks = [];
  let providerStatus = 503;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = externalFetch(async () => new Response(null, { status: providerStatus }));
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const joined = await worker.fetch(waitlistSignupRequest({ email: "provider-retry@example.com" }), env, testContext(pendingTasks));
  assert.equal(joined.status, 202, await joined.clone().text());
  await Promise.all(pendingTasks.splice(0));
  const outbox = native.prepare("SELECT id FROM waitlist_outbox").get();
  native.prepare("UPDATE waitlist_outbox SET attempts = 11, next_attempt_at = ? WHERE id = ?").run(Date.now() - 1, outbox.id);
  await processWaitlistOutbox(env, outbox.id);
  assert.equal(native.prepare("SELECT status FROM waitlist_outbox WHERE id = ?").get(outbox.id).status, "failed");

  const retryResponses = await Promise.all([
    opsRequest(worker, env, `/api/v1/internal/notifications/waitlist/${outbox.id}/retry`, { method: "POST" }),
    opsRequest(worker, env, `/api/v1/internal/notifications/waitlist/${outbox.id}/retry`, { method: "POST" })
  ]);
  const retryStatuses = retryResponses.map((response) => response.status);
  assert.equal(retryStatuses.filter((status) => status === 200).length, 1);
  assert.equal(retryStatuses.filter((status) => status === 404 || status === 409).length, 1);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE id = ?").get(`notification:retry:waitlist:${outbox.id}`).count, 1);
  assert.deepEqual({ ...native.prepare("SELECT status, attempts, last_error_code FROM waitlist_outbox WHERE id = ?").get(outbox.id) }, {
    status: "pending",
    attempts: 0,
    last_error_code: null
  });

  providerStatus = 202;
  await processWaitlistOutbox(env, outbox.id);
  assert.equal(native.prepare("SELECT status FROM waitlist_outbox WHERE id = ?").get(outbox.id).status, "sent");
  const resolution = native.prepare("SELECT actor_ref, action, metadata_json FROM audit_events WHERE id = ?")
    .get(`notification:resolution:waitlist:${outbox.id}`);
  assert.equal(resolution.actor_ref, "system:notification-delivery");
  assert.equal(resolution.action, "notification.delivery_resolved");
  assert.deepEqual(JSON.parse(resolution.metadata_json), {
    incidentId: `notification:terminal:waitlist:${outbox.id}`,
    queue: "waitlist",
    kind: "confirmation",
    outboxRef: outbox.id,
    resolution: "provider_accepted",
    resolvedAt: JSON.parse(resolution.metadata_json).resolvedAt
  });
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE id = ?").get(`notification:resolution:waitlist:${outbox.id}`).count, 1);

  const readinessResponse = await opsRequest(worker, env, "/api/v1/internal/readiness");
  assert.equal(readinessResponse.status, 200, await readinessResponse.clone().text());
  const readiness = await readinessResponse.json();
  assert.equal(readiness.checks.find((check) => check.id === "notifications").status, "ready");
  assert.deepEqual(readiness.notificationFailures, []);
});

test("three attempts or fifteen minutes of pending email closes signup and blocks readiness", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  enableWaitlist(native, now);
  native.prepare(`
    INSERT INTO maintenance_state (id, status, started_at, completed_at, last_success_at, last_error_code, updated_at)
    VALUES (1, 'succeeded', ?, ?, ?, NULL, ?)
  `).run(now, now, now, now);
  const env = waitlistEnv(db);
  const pendingTasks = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = externalFetch(async () => new Response(null, { status: 503 }));
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const joined = await worker.fetch(waitlistSignupRequest({ email: "degraded-email@example.com" }), env, testContext(pendingTasks));
  assert.equal(joined.status, 202, await joined.clone().text());
  await Promise.all(pendingTasks.splice(0));
  const outbox = native.prepare("SELECT id FROM waitlist_outbox").get();

  native.prepare("UPDATE waitlist_outbox SET attempts = 3, created_at = ? WHERE id = ?").run(now, outbox.id);
  const attemptStatus = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/status`), env, testContext([]));
  assert.equal(attemptStatus.status, 200, await attemptStatus.clone().text());
  assert.equal((await attemptStatus.json()).open, false);
  const blockedJoin = await worker.fetch(waitlistSignupRequest({ email: "blocked-attempt@example.com" }), env, testContext([]));
  assert.equal(blockedJoin.status, 503, await blockedJoin.clone().text());

  native.prepare("UPDATE waitlist_outbox SET attempts = 2, created_at = ? WHERE id = ?")
    .run(now - 16 * 60 * 1000, outbox.id);
  const agedStatus = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/status`), env, testContext([]));
  assert.equal(agedStatus.status, 200, await agedStatus.clone().text());
  assert.equal((await agedStatus.json()).open, false);

  const readinessResponse = await opsRequest(worker, env, "/api/v1/internal/readiness");
  assert.equal(readinessResponse.status, 200, await readinessResponse.clone().text());
  const readiness = await readinessResponse.json();
  assert.equal(readiness.checks.find((check) => check.id === "notifications").status, "blocked");
  assert.equal(readiness.summary.degradedNotifications, 1);
});

test("terminal notification incidents survive outbox pruning until evidenced resolution", async (context) => {
  const { db, native } = createMigratedD1();
  const now = Date.now();
  enableWaitlist(native, now);
  native.prepare(`
    INSERT INTO maintenance_state (id, status, started_at, completed_at, last_success_at, last_error_code, updated_at)
    VALUES (1, 'succeeded', ?, ?, ?, NULL, ?)
  `).run(now, now, now, now);
  const env = waitlistEnv(db);
  const pendingTasks = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = externalFetch(async () => new Response(null, { status: 503 }));
  context.after(() => {
    globalThis.fetch = originalFetch;
    native.close();
  });

  const joined = await worker.fetch(waitlistSignupRequest({ email: "incident-test@example.com" }), env, testContext(pendingTasks));
  assert.equal(joined.status, 202, await joined.clone().text());
  await Promise.all(pendingTasks.splice(0));
  const outbox = native.prepare("SELECT id, status, attempts FROM waitlist_outbox").get();
  assert.deepEqual({ status: outbox.status, attempts: outbox.attempts }, { status: "pending", attempts: 1 });
  native.prepare("UPDATE waitlist_outbox SET attempts = 11, next_attempt_at = ? WHERE id = ?").run(Date.now() - 1, outbox.id);

  await processWaitlistOutbox(env, outbox.id);
  assert.deepEqual({ ...native.prepare("SELECT status, attempts, last_error_code FROM waitlist_outbox WHERE id = ?").get(outbox.id) }, {
    status: "failed",
    attempts: 12,
    last_error_code: "email_http_503"
  });
  const terminalListStatus = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/status`), env, testContext([]));
  assert.equal(terminalListStatus.status, 200, await terminalListStatus.clone().text());
  assert.equal((await terminalListStatus.json()).open, false);
  const incident = native.prepare(`
    SELECT id, actor_ref, action, object_ref, metadata_json, occurred_at
    FROM audit_events WHERE id = ?
  `).get(`notification:terminal:waitlist:${outbox.id}`);
  assert.equal(incident.action, "notification.delivery_terminal");
  assert.equal(incident.actor_ref, "system:notification-delivery");
  assert.equal(incident.object_ref, `waitlist:${outbox.id}`);
  assert.deepEqual(JSON.parse(incident.metadata_json), {
    queue: "waitlist",
    kind: "confirmation",
    outboxRef: outbox.id,
    errorCode: "email_http_503",
    attempts: 12,
    queuedAt: JSON.parse(incident.metadata_json).queuedAt,
    terminalAt: incident.occurred_at
  });
  assert.equal(/incident-test|example\.com|token|cipher|hash|secret/i.test(incident.metadata_json), false);
  assert.throws(() => native.prepare("UPDATE audit_events SET metadata_json = '{}' WHERE id = ?").run(incident.id), /audit_event_update_forbidden/);

  native.prepare("DELETE FROM waitlist_outbox WHERE id = ?").run(outbox.id);
  const durableIncidentListStatus = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/status`), env, testContext([]));
  assert.equal(durableIncidentListStatus.status, 200, await durableIncidentListStatus.clone().text());
  assert.equal((await durableIncidentListStatus.json()).open, false);
  const blockedResponse = await opsRequest(worker, env, "/api/v1/internal/readiness");
  assert.equal(blockedResponse.status, 200, await blockedResponse.clone().text());
  const blocked = await blockedResponse.json();
  assert.equal(blocked.checks.find((check) => check.id === "notifications").status, "blocked");
  assert.deepEqual(blocked.notificationFailures.map((failure) => ({
    id: failure.id,
    queue: failure.queue,
    retryAvailable: failure.retryAvailable,
    outboxPresent: failure.outboxPresent
  })), [{ id: outbox.id, queue: "waitlist", retryAvailable: false, outboxPresent: false }]);

  const arbitraryId = crypto.randomUUID();
  const arbitraryResolution = await opsRequest(worker, env, `/api/v1/internal/notifications/waitlist/${arbitraryId}/resolve`, {
    method: "POST",
    body: {
      reason: "provider_reconciled_out_of_band",
      evidenceRef: "INC-2026-ARBITRARY",
      confirmed: true,
      confirmation: "RESOLVE NOTIFICATION"
    }
  });
  assert.equal(arbitraryResolution.status, 404, await arbitraryResolution.clone().text());
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE object_ref = ?").get(`waitlist:${arbitraryId}`).count, 0);

  const resolutionResponse = await opsRequest(worker, env, `/api/v1/internal/notifications/waitlist/${outbox.id}/resolve`, {
    method: "POST",
    body: {
      reason: "provider_reconciled_out_of_band",
      evidenceRef: "PROVIDER-EVENT-email-503-reconciled",
      confirmed: true,
      confirmation: "RESOLVE NOTIFICATION"
    }
  });
  assert.equal(resolutionResponse.status, 201, await resolutionResponse.clone().text());
  const resolution = native.prepare("SELECT action, actor_ref, metadata_json FROM audit_events WHERE id = ?")
    .get(`notification:resolution:waitlist:${outbox.id}`);
  assert.equal(resolution.action, "notification.delivery_resolved");
  assert.equal(resolution.actor_ref, "operator:route-desk");
  assert.deepEqual(JSON.parse(resolution.metadata_json), {
    incidentId: incident.id,
    queue: "waitlist",
    kind: "confirmation",
    outboxRef: outbox.id,
    resolution: "operator_evidenced",
    reason: "provider_reconciled_out_of_band",
    evidenceRef: "PROVIDER-EVENT-email-503-reconciled",
    resolvedAt: JSON.parse(resolution.metadata_json).resolvedAt
  });
  assert.equal(/incident-test|example\.com|token|cipher|hash|secret/i.test(resolution.metadata_json), false);

  const duplicateResolution = await opsRequest(worker, env, `/api/v1/internal/notifications/waitlist/${outbox.id}/resolve`, {
    method: "POST",
    body: {
      reason: "provider_reconciled_out_of_band",
      evidenceRef: "PROVIDER-EVENT-email-503-reconciled",
      confirmed: true,
      confirmation: "RESOLVE NOTIFICATION"
    }
  });
  assert.equal(duplicateResolution.status, 200, await duplicateResolution.clone().text());
  assert.equal((await duplicateResolution.json()).duplicate, true);
  assert.equal(native.prepare("SELECT COUNT(*) AS count FROM audit_events WHERE id = ?").get(`notification:resolution:waitlist:${outbox.id}`).count, 1);

  const readyResponse = await opsRequest(worker, env, "/api/v1/internal/readiness");
  assert.equal(readyResponse.status, 200, await readyResponse.clone().text());
  const ready = await readyResponse.json();
  assert.equal(ready.checks.find((check) => check.id === "notifications").status, "ready");
  assert.deepEqual(ready.notificationFailures, []);
  const recoveredListStatus = await worker.fetch(new Request(`${ORIGIN}/api/v1/waitlist/status`), {
    ...env,
    DB: { prepare(sql) { return db.prepare(sql); } }
  }, testContext([]));
  assert.equal(recoveredListStatus.status, 200, await recoveredListStatus.clone().text());
  assert.equal((await recoveredListStatus.json()).open, true);
});

async function opsRequest(workerInstance, env, path, options = {}) {
  return workerInstance.fetch(new Request(`${ORIGIN}${path}`, {
    method: options.method || "GET",
    headers: {
      Authorization: `Bearer ${env.OPS_API_TOKEN}`,
      Origin: ORIGIN,
      "Sec-Fetch-Site": "same-origin",
      ...(options.body ? { "Content-Type": "application/json" } : {})
    },
    body: options.body ? JSON.stringify(options.body) : undefined
  }), env, testContext([]));
}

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
    REQUIRE_TURNSTILE: "true",
    TURNSTILE_SITE_KEY: "turnstile-site-key",
    TURNSTILE_SECRET_KEY: "turnstile-secret-key",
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
  return externalFetch(async (input, options = {}) => {
    assert.equal(String(input), "https://email.example.test/send");
    assert.equal(options.method, "POST");
    emails.push(JSON.parse(options.body));
    return new Response(null, { status: 202 });
  });
}

function externalFetch(emailFetch) {
  return async (input, options = {}) => {
    if (String(input) === "https://challenges.cloudflare.com/turnstile/v0/siteverify") {
      assert.equal(options.method, "POST");
      return new Response(JSON.stringify({ success: true, action: "waitlist", hostname: "shop.example.com" }), {
        status: 200,
        headers: { "Content-Type": "application/json" }
      });
    }
    return emailFetch(input, options);
  };
}

function failNextMatchingBatch(db, sqlFragment) {
  let armed = true;
  return {
    prepare(sql) {
      return db.prepare(sql);
    },
    async batch(statements) {
      if (armed && statements.some((statement) => String(statement.sql || "").includes(sqlFragment))) {
        armed = false;
        return db.batch([
          ...statements,
          db.prepare("INSERT INTO forced_waitlist_batch_failure (id) VALUES (1)")
        ]);
      }
      return db.batch(statements);
    }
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
      turnstileToken: "turnstile-test-token",
      website: "",
      ...overrides
    })
  });
}

function waitlistActionRequest(url) {
  const parsed = new URL(url);
  const fragment = new URLSearchParams(parsed.hash.slice(1));
  const action = fragment.has("confirm") ? "confirm" : fragment.has("unsubscribe") ? "unsubscribe" : parsed.pathname.split("/").pop();
  const token = fragment.get(action) || parsed.searchParams.get("token") || "";
  return new Request(`${parsed.origin}/api/v1/waitlist/${action}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Origin: ORIGIN,
      "Sec-Fetch-Site": "same-origin"
    },
    body: new URLSearchParams({ token })
  });
}

function testContext(pendingTasks) {
  return {
    waitUntil(promise) {
      pendingTasks.push(promise);
    }
  };
}
