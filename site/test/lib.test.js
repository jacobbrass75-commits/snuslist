import assert from "node:assert/strict";
import test from "node:test";
import { encryptText, hmac, securityHeaders, validateCart, validatePostalCode, validateWaitlist } from "../worker/lib.js";

const consentVersion = "waitlist-2026-08-02";

test("waitlist validation normalizes minimal customer data", () => {
  const result = validateWaitlist({
    email: "  FRIEND@Example.com ",
    firstName: " Sam ",
    postalCode: "80202",
    lanes: ["mint", "mint", "citrus"],
    cadence: "drops",
    ageAttested: true,
    marketingConsent: true,
    consentVersion
  }, consentVersion);
  assert.equal(result.email, "friend@example.com");
  assert.equal(result.firstName, "Sam");
  assert.deepEqual(result.lanes, ["mint", "citrus"]);
});

test("waitlist rejects non-Colorado-looking ZIPs and stale consent", () => {
  assert.throws(() => validateWaitlist({
    email: "friend@example.com",
    postalCode: "10001",
    lanes: [],
    cadence: "drops",
    ageAttested: true,
    marketingConsent: true,
    consentVersion
  }, consentVersion), /Colorado ZIP/);
  assert.throws(() => validateWaitlist({
    email: "friend@example.com",
    postalCode: "80202",
    lanes: [],
    cadence: "drops",
    ageAttested: true,
    marketingConsent: true,
    consentVersion: "old"
  }, consentVersion), /consent terms changed/);
});

test("delivery ZIP validation is exact", () => {
  assert.equal(validatePostalCode(" 80302 "), "80302");
  assert.throws(() => validatePostalCode("8030"), /five-digit/);
});

test("cart accepts only one-time, unique, bounded line items", () => {
  assert.deepEqual(validateCart({ mode: "one_time", items: [{ sku: "SKU-1", quantity: 2 }] }), {
    mode: "one_time",
    items: [{ sku: "SKU-1", quantity: 2 }]
  });
  assert.throws(() => validateCart({ mode: "subscription", items: [{ sku: "SKU-1", quantity: 1 }] }), /Recurring checkout/);
  assert.throws(() => validateCart({ mode: "one_time", items: [{ sku: "SKU-1", quantity: 1 }, { sku: "SKU-1", quantity: 2 }] }), /duplicate/);
});

test("PII encryption is randomized and lookup HMAC is deterministic", async () => {
  const key = Buffer.alloc(32, 7).toString("base64");
  const first = await encryptText("friend@example.com", key);
  const second = await encryptText("friend@example.com", key);
  assert.notEqual(first.iv, second.iv);
  assert.notEqual(first.cipher, second.cipher);
  assert.equal(await hmac("friend@example.com", key), await hmac("friend@example.com", key));
});

test("security headers deny framing and browser capabilities", () => {
  const headers = securityHeaders();
  assert.equal(headers["X-Frame-Options"], "DENY");
  assert.match(headers["Content-Security-Policy"], /frame-ancestors 'none'/);
  assert.match(headers["Permissions-Policy"], /payment=\(\)/);
});
