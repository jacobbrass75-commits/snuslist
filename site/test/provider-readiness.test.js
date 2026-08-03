import assert from "node:assert/strict";
import test from "node:test";
import {
  REQUIRED_STRIPE_WEBHOOK_EVENTS,
  evaluateStripeWebhookEndpoint,
  expectedStripeWebhookUrl,
  getStripeWebhookProbeState,
  providerConfigurationDigest,
  stripeWebhookProbeConfigurationIssues
} from "../worker/provider-readiness.js";
import { createMigratedD1 } from "./helpers/d1.js";

const env = {
  PAYMENT_PROVIDER: "stripe",
  PAYMENT_PROVIDER_SECRET: "sk_test_provider_probe",
  PAYMENT_PROVIDER_API_VERSION: "2025-02-24.acacia",
  PAYMENT_WEBHOOK_SECRET: "whsec_provider_probe",
  PAYMENT_EXPECT_LIVEMODE: "false",
  STRIPE_WEBHOOK_ENDPOINT_ID: "we_checkout123",
  PUBLIC_ORIGIN: "https://shop.example.com"
};

function endpoint(overrides = {}) {
  return {
    id: env.STRIPE_WEBHOOK_ENDPOINT_ID,
    object: "webhook_endpoint",
    status: "enabled",
    url: "https://shop.example.com/api/v1/webhooks/stripe",
    api_version: env.PAYMENT_PROVIDER_API_VERSION,
    livemode: false,
    enabled_events: [...REQUIRED_STRIPE_WEBHOOK_EVENTS],
    ...overrides
  };
}

test("Stripe webhook probe requires a complete exact server configuration", () => {
  assert.deepEqual(stripeWebhookProbeConfigurationIssues(env), []);
  assert.equal(expectedStripeWebhookUrl(env), "https://shop.example.com/api/v1/webhooks/stripe");
  assert.deepEqual(stripeWebhookProbeConfigurationIssues({ ...env, STRIPE_WEBHOOK_ENDPOINT_ID: "" }), ["endpoint_id_invalid"]);
  assert.deepEqual(stripeWebhookProbeConfigurationIssues({ ...env, PUBLIC_ORIGIN: "http://shop.example.com" }), ["public_origin_invalid"]);
});

test("Stripe webhook endpoint evaluation fails closed on URL, mode, API version, status, or event drift", () => {
  assert.deepEqual(evaluateStripeWebhookEndpoint(endpoint(), env), {
    status: "passed",
    details: {
      issues: [],
      endpointId: "we_checkout123",
      endpointStatus: "enabled",
      expectedUrl: "https://shop.example.com/api/v1/webhooks/stripe",
      actualUrl: "https://shop.example.com/api/v1/webhooks/stripe",
      expectedApiVersion: "2025-02-24.acacia",
      actualApiVersion: "2025-02-24.acacia",
      expectedLivemode: false,
      actualLivemode: false,
      missingEvents: [],
      unexpectedEvents: []
    }
  });
  const failed = evaluateStripeWebhookEndpoint(endpoint({
    status: "disabled",
    url: "https://other.example.com/hook",
    api_version: "2024-01-01.acacia",
    livemode: true,
    enabled_events: ["checkout.session.completed", "*"]
  }), env);
  assert.equal(failed.status, "failed");
  assert.deepEqual(failed.details.issues, [
    "endpoint_disabled",
    "endpoint_url_mismatch",
    "api_version_mismatch",
    "livemode_mismatch",
    "event_set_mismatch"
  ]);
  assert.ok(failed.details.missingEvents.includes("invoice.paid"));
  assert.deepEqual(failed.details.unexpectedEvents, ["*"]);
  assert.deepEqual(evaluateStripeWebhookEndpoint(endpoint({ livemode: "false" }), env).details.issues, ["livemode_type_invalid"]);
  assert.deepEqual(evaluateStripeWebhookEndpoint(endpoint({ enabled_events: [...REQUIRED_STRIPE_WEBHOOK_EVENTS, null] }), env).details.issues, ["event_set_invalid"]);
});

test("persisted probe digest is invalidated by provider, signing secret, or public-origin changes", async () => {
  const baseline = await providerConfigurationDigest(env);
  assert.equal(baseline.length, 64);
  assert.notEqual(await providerConfigurationDigest({ ...env, PAYMENT_PROVIDER_SECRET: "sk_test_rotated" }), baseline);
  assert.notEqual(await providerConfigurationDigest({ ...env, PAYMENT_WEBHOOK_SECRET: "whsec_rotated" }), baseline);
  assert.notEqual(await providerConfigurationDigest({ ...env, PUBLIC_ORIGIN: "https://new.example.com" }), baseline);
});

test("commerce readiness needs immutable current-secret delivery evidence after the configuration read", async () => {
  const { db, native } = createMigratedD1();
  const now = 1_800_000_000_000;
  const configDigest = await providerConfigurationDigest(env);
  native.prepare(`
    INSERT INTO provider_probe_results (
      id, probe_name, config_digest, status, details_json, actor_ref, checked_at, valid_until
    ) VALUES ('probe_1', 'stripe_webhook_configuration', ?, 'passed', '{"issues":[]}', 'operator:route-desk', ?, ?)
  `).run(configDigest, now, now + 24 * 60 * 60 * 1000);

  const awaiting = await getStripeWebhookProbeState({ ...env, DB: db }, now + 1);
  assert.equal(awaiting.ready, false);
  assert.equal(awaiting.status, "awaiting_signed_event");

  native.prepare(`
    INSERT INTO provider_webhook_signature_verifications (
      id, provider, event_id, event_type, config_digest, signature_source, verified_at
    ) VALUES ('verification_1', 'stripe', 'evt_probe123', 'payment_intent.succeeded', ?, 'current', ?)
  `).run(configDigest, now + 2);
  const ready = await getStripeWebhookProbeState({ ...env, DB: db }, now + 3);
  assert.equal(ready.ready, true);
  assert.equal(ready.signatureEventType, "payment_intent.succeeded");

  const rotatedSecret = await getStripeWebhookProbeState({ ...env, DB: db, PAYMENT_WEBHOOK_SECRET: "whsec_wrong_but_formatted" }, now + 3);
  assert.equal(rotatedSecret.ready, false);
  assert.equal(rotatedSecret.status, "missing");
  assert.throws(
    () => native.prepare(`
      INSERT INTO provider_probe_results (
        id, probe_name, config_digest, status, details_json, actor_ref, checked_at, valid_until
      ) VALUES ('probe_bad_time', 'stripe_webhook_configuration', ?, 'passed', '{}', 'operator:route-desk', ?, 'not-a-time')
    `).run(configDigest, now),
    /CHECK constraint failed/
  );
  assert.throws(
    () => native.prepare("UPDATE provider_webhook_signature_verifications SET verified_at = ? WHERE id = 'verification_1'").run(now + 4),
    /provider_webhook_verification_update_forbidden/
  );
  native.close();
});
