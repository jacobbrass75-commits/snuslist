import assert from "node:assert/strict";
import test from "node:test";
import { getCommerceState, getSubscriptionState } from "../worker/commerce.js";
import { REQUIRED_COMMERCE_CONTROLS } from "../worker/lib.js";
import { POLICY_RELEASE } from "../worker/policy-release.js";

setFinalPolicyFixture();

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
  const settings = overrides.settings || {
    privacy_policy_version: "privacy-2026-08-02",
    terms_version: "terms-2026-08-02",
    subscription_terms_version: "subscription-2026-08-03"
  };
  const policyDigest = "a".repeat(64);
  const controls = overrides.controls || REQUIRED_COMMERCE_CONTROLS.map((control) => ({
    control,
    evidence_ref: control === "final_policies" ? `policy-sha256:${policyDigest}` : `evidence_${control}`
  }));
  const location = overrides.location === undefined ? { id: "loc_1", display_name: "Snooze Supply" } : overrides.location;
  const route = overrides.route === undefined ? { id: "zone_1" } : overrides.route;
  const saleable = overrides.saleable === undefined ? { sku: "SKU-1" } : overrides.saleable;
  const subscriptionPricing = overrides.subscriptionPricing === undefined ? { sku: "SKU-1" } : overrides.subscriptionPricing;
  const subscriptionDeliveryPrice = overrides.subscriptionDeliveryPrice === undefined ? { id: "zone_1" } : overrides.subscriptionDeliveryPrice;
  return {
    LIVE_CHECKOUT_ENABLED: "true",
    PAYMENT_PROVIDER: "stripe",
    PAYMENT_PROVIDER_SECRET: "sk_test_not_real",
    PAYMENT_PROVIDER_API_VERSION: "2025-02-24.acacia",
    PAYMENT_WEBHOOK_SECRET: "whsec_not_real_but_well_formed",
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
    BUSINESS_NAME: "Snooze Supply Test LLC",
    BUSINESS_POSTAL_ADDRESS: "123 Test Street, Denver, CO 80202",
    SUPPORT_EMAIL: "support@snoozesupply.co",
    POLICY_DOCUMENT_DIGEST: policyDigest,
    SOURCE_RETAIL_LOCATION_ID: "loc_1",
    DELIVERY_EMPLOYEE_REFS: "employee_7",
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

test("commerce requires final policies, every control, an active route, and saleable inventory", async () => {
  const env = configuredEnv();
  const ready = await getCommerceState(env, env.now, env.now + 1_800_000);
  assert.equal(ready.available, true);
  assert.equal(ready.location.id, "loc_1");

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
