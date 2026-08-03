import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import { getCommerceState, getSubscriptionState, normalizeProviderAddress } from "../worker/commerce.js";
import { REQUIRED_COMMERCE_CONTROLS } from "../worker/lib.js";
import { POLICY_RELEASE } from "../worker/policy-release.js";

setFinalPolicyFixture();

test("provider-normalized delivery addresses enforce customer field limits and reject control characters", () => {
  assert.deepEqual(normalizeProviderAddress({
    line1: " 123   Main Street ",
    line2: " Unit 4B ",
    city: " Boulder ",
    state: "co",
    postalCode: "80302",
    country: "us"
  }), {
    line1: "123 Main Street",
    line2: "Unit 4B",
    city: "Boulder",
    state: "CO",
    postalCode: "80302",
    country: "US"
  });

  for (const normalizedAddress of [
    { line1: "x".repeat(121), line2: "", city: "Boulder" },
    { line1: "123 Main Street", line2: "x".repeat(81), city: "Boulder" },
    { line1: "123 Main Street", line2: "", city: "x".repeat(81) },
    { line1: "123 Main\nStreet", line2: "", city: "Boulder" },
    { line1: "123 Main Street", line2: "Unit\u00004B", city: "Boulder" }
  ]) {
    assert.throws(
      () => normalizeProviderAddress({ ...normalizedAddress, state: "CO", postalCode: "80302", country: "US" }),
      (error) => error?.status === 502 && error?.code === "address_provider_response_invalid"
    );
  }
});

function setFinalPolicyFixture() {
  POLICY_RELEASE.status = "final";
  POLICY_RELEASE.sha256 = "a".repeat(64);
  POLICY_RELEASE.evidenceRef = `policy-sha256:${POLICY_RELEASE.sha256}`;
  POLICY_RELEASE.documents.find((document) => document.kind === "privacy").version = "privacy-2026-08-02";
  POLICY_RELEASE.documents.find((document) => document.kind === "terms").version = "terms-2026-08-02";
}

function configuredEnv(overrides = {}) {
  const now = 1_800_000_000_000;
  const encodedKey = Buffer.alloc(32, 7).toString("base64");
  const settings = {
    commerce_paused: 0,
    privacy_policy_version: "privacy-2026-08-02",
    terms_version: "terms-2026-08-02",
    subscription_terms_version: "subscription-2026-08-03",
    ...(overrides.settings || {})
  };
  const policyDigest = "a".repeat(64);
  const controls = overrides.controls || REQUIRED_COMMERCE_CONTROLS.map((control) => ({
    control,
    evidence_ref: control === "final_policies" ? `policy-sha256:${policyDigest}` : `evidence_${control}`
  }));
  const location = overrides.location === undefined ? { id: "loc_1", display_name: "Snus Supply" } : overrides.location;
  const route = overrides.route === undefined ? { id: "zone_1" } : overrides.route;
  const saleable = overrides.saleable === undefined ? { sku: "SKU-1" } : overrides.saleable;
  const subscriptionPricing = overrides.subscriptionPricing === undefined ? { sku: "SKU-1" } : overrides.subscriptionPricing;
  const subscriptionDeliveryPrice = overrides.subscriptionDeliveryPrice === undefined ? { id: "zone_1" } : overrides.subscriptionDeliveryPrice;
  const providerProbe = overrides.providerProbe === undefined ? {
    status: "passed",
    details_json: "{\"issues\":[]}",
    actor_ref: "operator:route-desk",
    checked_at: now,
    valid_until: now + 24 * 60 * 60 * 1000
  } : overrides.providerProbe;
  const providerSignature = overrides.providerSignature === undefined ? {
    event_id: "evt_probe123",
    event_type: "payment_intent.succeeded",
    verified_at: now
  } : overrides.providerSignature;
  const incidents = overrides.incidents === undefined ? { commerce_blocking_incidents: 0 } : overrides.incidents;
  return {
    LIVE_CHECKOUT_ENABLED: "true",
    PAYMENT_PROVIDER: "stripe",
    PAYMENT_PROVIDER_SECRET: "sk_test_not_real",
    PAYMENT_PROVIDER_API_VERSION: "2025-02-24.acacia",
    PAYMENT_WEBHOOK_SECRET: "whsec_not_real_but_well_formed",
    STRIPE_WEBHOOK_ENDPOINT_ID: "we_checkout123",
    PAYMENT_EXPECT_LIVEMODE: "false",
    ALLOW_TEST_CHECKOUT: "true",
    STRIPE_DELIVERY_TAX_CODE: "txcd_99999999",
    AGE_VERIFICATION_PROVIDER: "age",
    AGE_VERIFICATION_PROVIDER_ENDPOINT: "https://age.example.com/start",
    AGE_VERIFICATION_REDIRECT_ORIGINS: "https://age.example.com",
    AGE_VERIFICATION_PROVIDER_SECRET: "secret",
    AGE_VERIFICATION_WEBHOOK_SECRET: "age-webhook-secret-at-least-32-bytes",
    DELIVERY_VERIFICATION_PROVIDER: "address",
    DELIVERY_VERIFICATION_PROVIDER_ENDPOINT: "https://address.example.com/verify",
    DELIVERY_VERIFICATION_PROVIDER_SECRET: "secret",
    PII_ENCRYPTION_KEY: encodedKey,
    PII_LOOKUP_HMAC_KEY: encodedKey,
    PII_KEY_VERSION: "1",
    CHECKOUT_HMAC_KEY: encodedKey,
    RATE_LIMIT_HMAC_KEY: encodedKey,
    MAINTENANCE_TOKEN: "maintenance-token-at-least-32-bytes",
    WORKERS_PAID_PLAN_CONFIRMED: "true",
    OPS_API_TOKEN: "operations-token-at-least-32-bytes",
    EMAIL_PROVIDER_ENDPOINT: "https://email.example.com/send",
    EMAIL_PROVIDER_TOKEN: "email-secret",
    OPERATIONS_EMAIL: "operations@example.com",
    PUBLIC_ORIGIN: "https://preview.example.com",
    BUSINESS_NAME: "Snus Supply Test LLC",
    BUSINESS_POSTAL_ADDRESS: "123 Test Street, Denver, CO 80202",
    SUPPORT_EMAIL: "support@snussupply.co",
    POLICY_DOCUMENT_DIGEST: policyDigest,
    SOURCE_RETAIL_LOCATION_ID: "loc_1",
    DELIVERY_EMPLOYEE_REFS: "employee_7",
    REQUIRE_TURNSTILE: "true",
    TURNSTILE_SITE_KEY: "turnstile-site-key",
    TURNSTILE_SECRET_KEY: "turnstile-secret-key",
    DB: {
      prepare(sql) {
        return {
          async first() {
            if (sql.includes("FROM site_settings")) return settings;
            if (sql.includes("FROM maintenance_state")) return { status: "succeeded", started_at: now, last_success_at: now };
            throw new Error(`Unexpected direct first query: ${sql}`);
          },
          async all() {
            if (sql.includes("SELECT pii_key_version FROM")) return { results: [] };
            throw new Error(`Unexpected direct all query: ${sql}`);
          },
          bind() {
            return {
              async first() {
                if (sql.includes("commerce_blocking_incidents")) return incidents;
                if (sql.includes("FROM provider_probe_results")) return providerProbe;
                if (sql.includes("FROM provider_webhook_signature_verifications")) return providerSignature;
                if (sql.includes("FROM retail_locations")) return location;
                if (sql.includes("FROM delivery_zones") && sql.includes("subscription_delivery_price_ref")) return subscriptionDeliveryPrice;
                if (sql.includes("FROM delivery_zones")) return route;
                if (sql.includes("FROM catalog_skus") && sql.includes("mode = 'subscription'")) return subscriptionPricing;
                if (sql.includes("FROM catalog_skus")) return saleable;
                if (sql.includes("FROM compliance_controls")) return controls.find((row) => row.control === "subscription_approval") || null;
                throw new Error(`Unexpected first query: ${sql}`);
              },
              async all() {
                if (sql.includes("FROM compliance_controls")) return { results: controls };
                if (sql.includes("SELECT pii_key_version FROM")) return { results: [] };
                throw new Error(`Unexpected all query: ${sql}`);
              }
            };
          }
        };
      }
    },
    ...overrides,
    now
  };
}

test("commerce is fail-closed behind the runtime kill switch", async () => {
  const state = await getCommerceState({ LIVE_CHECKOUT_ENABLED: "false" }, 1_800_000_000_000);
  assert.deepEqual(state, { available: false, reason: "kill_switch" });
});

test("commerce is fail-closed behind the durable operator pause", async () => {
  const env = configuredEnv({ settings: {
    commerce_paused: 1,
    privacy_policy_version: "privacy-2026-08-02",
    terms_version: "terms-2026-08-02",
    subscription_terms_version: "subscription-2026-08-03"
  } });
  assert.deepEqual(await getCommerceState(env, env.now), { available: false, reason: "operator_pause" });
  assert.notEqual((await getCommerceState(env, env.now, env.now, null, { ignoreOperatorPause: true })).reason, "operator_pause");
});

test("commerce requires Turnstile to be explicitly enabled and fully configured", async () => {
  for (const overrides of [
    { REQUIRE_TURNSTILE: "false" },
    { REQUIRE_TURNSTILE: "" },
    { TURNSTILE_SITE_KEY: "" },
    { TURNSTILE_SECRET_KEY: "" }
  ]) {
    const env = configuredEnv(overrides);
    assert.equal((await getCommerceState(env, env.now)).reason, "bot_protection");
  }
});

test("commerce requires final policies, every control, an active route, and saleable inventory", async () => {
  const env = configuredEnv();
  const ready = await getCommerceState(env, env.now, env.now + 1_800_000);
  assert.equal(ready.available, true);
  assert.equal(ready.location.id, "loc_1");

  const missingProviderProbe = configuredEnv({ providerProbe: null });
  assert.equal((await getCommerceState(missingProviderProbe, missingProviderProbe.now)).reason, "provider_probe");
  const expiredProviderProbe = configuredEnv({
    providerProbe: { status: "passed", details_json: "{}", actor_ref: "operator:route-desk", checked_at: 1, valid_until: 2 }
  });
  assert.equal((await getCommerceState(expiredProviderProbe, expiredProviderProbe.now)).reason, "provider_probe");
  const missingProviderSignature = configuredEnv({ providerSignature: null });
  assert.equal((await getCommerceState(missingProviderSignature, missingProviderSignature.now)).reason, "provider_probe");

  const previewEnv = configuredEnv({ settings: { privacy_policy_version: "preview-2026-08-02", terms_version: "terms-2026-08-02" } });
  assert.equal((await getCommerceState(previewEnv, previewEnv.now)).reason, "policy_versions");

  const testModeBlocked = configuredEnv({ ALLOW_TEST_CHECKOUT: "false" });
  assert.equal((await getCommerceState(testModeBlocked, testModeBlocked.now)).reason, "test_checkout_switch");

  const missingControlEnv = configuredEnv({ controls: REQUIRED_COMMERCE_CONTROLS.slice(1).map((control) => ({ control, evidence_ref: `evidence_${control}` })) });
  assert.equal((await getCommerceState(missingControlEnv, missingControlEnv.now)).reason, "controls");

  const missingMediaRightsEnv = configuredEnv({
    controls: REQUIRED_COMMERCE_CONTROLS.filter((control) => control !== "product_media_rights").map((control) => ({
      control,
      evidence_ref: control === "final_policies" ? `policy-sha256:${"a".repeat(64)}` : `evidence_${control}`
    }))
  });
  assert.equal((await getCommerceState(missingMediaRightsEnv, missingMediaRightsEnv.now)).reason, "controls");

  const missingBusinessContact = configuredEnv({ SUPPORT_EMAIL: "" });
  assert.equal((await getCommerceState(missingBusinessContact, missingBusinessContact.now)).reason, "adapter_configuration");

  const noLocationEnv = configuredEnv({ location: null });
  assert.equal((await getCommerceState(noLocationEnv, noLocationEnv.now)).reason, "retail_location");

  const noRouteEnv = configuredEnv({ route: null });
  assert.equal((await getCommerceState(noRouteEnv, noRouteEnv.now)).reason, "service_zone");

  const noInventoryEnv = configuredEnv({ saleable: null });
  assert.equal((await getCommerceState(noInventoryEnv, noInventoryEnv.now)).reason, "catalog_inventory");

  const incidentEnv = configuredEnv({ incidents: { commerce_blocking_incidents: 1 } });
  assert.equal((await getCommerceState(incidentEnv, incidentEnv.now)).reason, "operational_incident");
});

test("monthly checkout has an independent kill switch, terms, portal, and approval gate", async () => {
  const controls = [...REQUIRED_COMMERCE_CONTROLS, "subscription_approval"].map((control) => ({
    control,
    evidence_ref: control === "final_policies" ? `policy-sha256:${"a".repeat(64)}` : `evidence_${control}`
  }));
  const env = configuredEnv({
    controls,
    SUBSCRIPTIONS_ENABLED: "true",
    STRIPE_BILLING_PORTAL_CONFIGURATION_ID: "bpc_monthly123"
  });
  const commerce = await getCommerceState(env, env.now, env.now + 1_800_000);
  assert.equal((await getSubscriptionState(env, commerce, env.now, env.now + 1_800_000)).available, true);
  assert.equal((await getSubscriptionState({ ...env, SUBSCRIPTIONS_ENABLED: "false" }, commerce, env.now)).reason, "kill_switch");
  assert.equal((await getSubscriptionState({ ...env, STRIPE_BILLING_PORTAL_CONFIGURATION_ID: "" }, commerce, env.now)).reason, "portal_configuration");
  assert.equal((await getSubscriptionState(configuredEnv({
    controls,
    SUBSCRIPTIONS_ENABLED: "true",
    STRIPE_BILLING_PORTAL_CONFIGURATION_ID: "bpc_monthly123",
    subscriptionPricing: null
  }), commerce, env.now)).reason, "subscription_pricing");
});

test("commerce incident gate covers readiness notification, renewal, route, and active-delivery blockers", () => {
  const commerce = readFileSync(resolve(import.meta.dirname, "..", "worker", "commerce.js"), "utf8");
  assert.match(commerce, /waitlist_outbox[\s\S]*attempts >= 3 OR created_at <= \?/);
  assert.match(commerce, /commerce_outbox[\s\S]*attempts >= 3 OR created_at <= \?/);
  assert.match(commerce, /inventory_custody_movements[\s\S]*expired_available_lots|inventory_lots[\s\S]*expires_at IS NOT NULL AND expires_at <= \?/);
  assert.match(commerce, /inventory_lot_receipts receipt WHERE receipt\.lot_id = lot\.id/);
  assert.match(commerce, /commerce_outbox outbox[\s\S]*outbox\.status = 'failed'[\s\S]*notification:terminal:commerce:/);
  assert.match(commerce, /reservation\.renewal_attempt_id IS NOT NULL[\s\S]*slot\.cutoff_at <= \?/);
  assert.match(commerce, /next_charge_at IS NULL OR next_charge_at <= \?[\s\S]*renewal_scan_at IS NULL OR renewal_scan_at < \?/);
  assert.doesNotMatch(commerce, /next_charge_at IS NULL OR next_charge_at <= \?[\s\S]{0,120}15 \* 60 \* 1000/);
  assert.match(commerce, /orders\.status IN \('paid_pending_review', 'scheduled', 'out_for_delivery', 'failed_delivery'\)/);
  assert.match(commerce, /reserved[^]*> slot\.stop_capacity/);
  assert.match(commerce, /right_slot\.assigned_employee_ref = left_slot\.assigned_employee_ref/);
  assert.match(commerce, /zone\.status != 'active'[\s\S]*booked_location\.status != 'active'[\s\S]*booked_location\.license_expires_at <= slot\.ends_at/);
  assert.match(commerce, /slot\.assigned_employee_ref NOT IN/);
  assert.match(commerce, /reservation\.status = 'held' AND reservation\.hold_expires_at <= \?/);
});
