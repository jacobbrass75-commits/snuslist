import assert from "node:assert/strict";
import test from "node:test";
import { getCommerceState } from "../worker/commerce.js";
import { REQUIRED_COMMERCE_CONTROLS } from "../worker/lib.js";

function configuredEnv(overrides = {}) {
  const now = 1_800_000_000_000;
  const encodedKey = Buffer.alloc(32, 7).toString("base64");
  const settings = overrides.settings || { privacy_policy_version: "privacy-2026-08-02", terms_version: "terms-2026-08-02" };
  const controls = overrides.controls || REQUIRED_COMMERCE_CONTROLS.map((control) => ({ control }));
  const location = overrides.location === undefined ? { id: "loc_1", display_name: "Snooze Supply" } : overrides.location;
  return {
    LIVE_CHECKOUT_ENABLED: "true",
    PAYMENT_PROVIDER: "stripe",
    PAYMENT_PROVIDER_SECRET: "sk_test_not_real",
    PAYMENT_WEBHOOK_SECRET: "whsec_not_real_but_well_formed",
    PAYMENT_EXPECT_LIVEMODE: "false",
    STRIPE_DELIVERY_TAX_CODE: "txcd_99999999",
    AGE_VERIFICATION_PROVIDER: "age",
    AGE_VERIFICATION_PROVIDER_ENDPOINT: "https://age.example.com/start",
    AGE_VERIFICATION_PROVIDER_SECRET: "secret",
    AGE_VERIFICATION_WEBHOOK_SECRET: "age-webhook-secret-at-least-32-bytes",
    DELIVERY_VERIFICATION_PROVIDER: "address",
    DELIVERY_VERIFICATION_PROVIDER_ENDPOINT: "https://address.example.com/verify",
    DELIVERY_VERIFICATION_PROVIDER_SECRET: "secret",
    PII_ENCRYPTION_KEY: encodedKey,
    CHECKOUT_HMAC_KEY: encodedKey,
    RATE_LIMIT_HMAC_KEY: encodedKey,
    MAINTENANCE_TOKEN: "maintenance-token-at-least-32-bytes",
    OPS_API_TOKEN: "operations-token-at-least-32-bytes",
    EMAIL_PROVIDER_ENDPOINT: "https://email.example.com/send",
    EMAIL_PROVIDER_TOKEN: "email-secret",
    OPERATIONS_EMAIL: "operations@example.com",
    PUBLIC_ORIGIN: "https://preview.example.com",
    SOURCE_RETAIL_LOCATION_ID: "loc_1",
    DB: {
      prepare(sql) {
        return {
          async first() {
            if (sql.includes("FROM site_settings")) return settings;
            throw new Error(`Unexpected direct first query: ${sql}`);
          },
          bind() {
            return {
              async first() {
                if (sql.includes("FROM retail_locations")) return location;
                throw new Error(`Unexpected first query: ${sql}`);
              },
              async all() {
                if (sql.includes("FROM compliance_controls")) return { results: controls };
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

test("commerce requires final policies, every control, and an active licensed location", async () => {
  const env = configuredEnv();
  const ready = await getCommerceState(env, env.now, env.now + 1_800_000);
  assert.equal(ready.available, true);
  assert.equal(ready.location.id, "loc_1");

  const previewEnv = configuredEnv({ settings: { privacy_policy_version: "preview-2026-08-02", terms_version: "terms-2026-08-02" } });
  assert.equal((await getCommerceState(previewEnv, previewEnv.now)).reason, "policy_versions");

  const missingControlEnv = configuredEnv({ controls: REQUIRED_COMMERCE_CONTROLS.slice(1).map((control) => ({ control })) });
  assert.equal((await getCommerceState(missingControlEnv, missingControlEnv.now)).reason, "controls");

  const noLocationEnv = configuredEnv({ location: null });
  assert.equal((await getCommerceState(noLocationEnv, noLocationEnv.now)).reason, "retail_location");
});
