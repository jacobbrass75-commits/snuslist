import assert from "node:assert/strict";
import test from "node:test";
import {
  decryptText,
  encryptText,
  hmac,
  hmacText,
  piiKeyForVersion,
  readBoundedFormData,
  readBoundedResponseJson,
  readJson,
  readRawBody,
  securityHeaders,
  validateCart,
  validateDeliveryDetails,
  validatePostalCode,
  validateWaitlist,
  verifyTimedSignature,
  withSecurityHeaders,
  withStaticAssetHeaders
} from "../worker/lib.js";

const consentVersion = "waitlist-2026-08-02";

test("waitlist validation normalizes minimal customer data", () => {
  const result = validateWaitlist({
    email: "  FRIEND@Example.com ",
    firstName: " Sam ",
    postalCode: "80302",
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

test("waitlist rejects non-Boulder-area ZIPs and stale consent", () => {
  assert.throws(() => validateWaitlist({
    email: "friend@example.com",
    postalCode: "10001",
    lanes: [],
    cadence: "drops",
    ageAttested: true,
    marketingConsent: true,
    consentVersion
  }, consentVersion), /Boulder-area ZIP/);
  assert.throws(() => validateWaitlist({
    email: "friend@example.com",
    postalCode: "80302",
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
  assert.throws(() => validatePostalCode("80202"), /Boulder-area/);
});

test("cart accepts one-time or explicitly consented monthly carts", () => {
  assert.deepEqual(validateCart({ mode: "one_time", items: [{ sku: "SKU-2", quantity: 1 }, { sku: "SKU-1", quantity: 2 }] }), {
    mode: "one_time",
    items: [{ sku: "SKU-1", quantity: 2 }, { sku: "SKU-2", quantity: 1 }],
    recurringConsent: false,
    subscriptionTermsVersion: null
  });
  assert.deepEqual(validateCart({
    mode: "subscription",
    recurringConsent: true,
    subscriptionTermsVersion: "subscription-2026-08-03",
    items: [{ sku: "SKU-1", quantity: 1 }]
  }), {
    mode: "subscription",
    items: [{ sku: "SKU-1", quantity: 1 }],
    recurringConsent: true,
    subscriptionTermsVersion: "subscription-2026-08-03"
  });
  assert.throws(() => validateCart({ mode: "subscription", items: [{ sku: "SKU-1", quantity: 1 }] }), /renewal terms/);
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

test("PII encryption binds ciphertext to its record context", async () => {
  const key = Buffer.alloc(32, 9).toString("base64");
  const encrypted = await encryptText("80202", key, "flow:grant:delivery");
  assert.equal(await decryptText(encrypted.cipher, encrypted.iv, key, "flow:grant:delivery"), "80202");
  await assert.rejects(() => decryptText(encrypted.cipher, encrypted.iv, key, "other-record"));
});

test("PII key lookup preserves decryptability across rotations", () => {
  const env = { PII_KEY_VERSION: "2", PII_ENCRYPTION_KEY: "current", PII_ENCRYPTION_KEY_V1: "previous" };
  assert.equal(piiKeyForVersion(env, 2), "current");
  assert.equal(piiKeyForVersion(env, 1), "previous");
  assert.throws(() => piiKeyForVersion(env, 3), /unavailable/);
});

test("timed signatures enforce payload, secret, and replay window", async () => {
  const payload = '{"id":"evt_123"}';
  const secret = "whsec_test_secret";
  const timestamp = 1_800_000_000;
  const signature = await hmacText(`${timestamp}.${payload}`, secret);
  const header = `t=${timestamp},v1=${signature}`;
  assert.equal(await verifyTimedSignature(payload, header, secret, timestamp), true);
  assert.equal(await verifyTimedSignature(`${payload}x`, header, secret, timestamp), false);
  assert.equal(await verifyTimedSignature(payload, header, secret, timestamp + 301), false);
});

test("delivery details require a physical Boulder-area address and current policies", () => {
  const policies = { privacyPolicyVersion: "privacy-2026-08-02", termsVersion: "terms-2026-08-02" };
  const input = {
    recipientName: "Ada Lovelace",
    email: "ada@example.com",
    phone: "303-555-0199",
    line1: "123 Main Street",
    city: "Boulder",
    state: "CO",
    postalCode: "80302",
    country: "US",
    acceptPolicies: true,
    ...policies
  };
  assert.equal(validateDeliveryDetails(input, policies).phone, "+13035550199");
  assert.throws(() => validateDeliveryDetails({ ...input, line1: "P.O. Box 12" }, policies), /not a P.O. box/);
  assert.throws(() => validateDeliveryDetails({ ...input, termsVersion: "old" }, policies), /terms changed/);
});

test("security headers deny framing and browser capabilities", () => {
  const headers = securityHeaders();
  assert.equal(headers["X-Frame-Options"], "DENY");
  assert.match(headers["Content-Security-Policy"], /frame-ancestors 'none'/);
  assert.match(headers["Permissions-Policy"], /payment=\(\)/);
});

test("dynamic security headers send HSTS only for an HTTPS request", () => {
  const httpsResponse = withSecurityHeaders(new Response("ok"), new URL("https://shop.example.com/api/v1/health"));
  assert.equal(httpsResponse.headers.get("Strict-Transport-Security"), "max-age=31536000; includeSubDomains");

  const httpResponse = withSecurityHeaders(new Response("ok"), new URL("http://shop.example.com/api/v1/health"));
  assert.equal(httpResponse.headers.get("Strict-Transport-Security"), null);

  const capabilityResponse = withSecurityHeaders(new Response("ok", {
    headers: { "Referrer-Policy": "no-referrer" }
  }), new URL("https://shop.example.com/waitlist-action"));
  assert.equal(capabilityResponse.headers.get("Referrer-Policy"), "no-referrer");
});

test("JSON body limits cancel a chunked upload with no declared length", async () => {
  const { request, state } = chunkedRequest(Array.from({ length: 40 }, () => "x".repeat(1024)), {
    contentType: "application/json"
  });

  await assert.rejects(() => readJson(request), (error) => error?.status === 413 && error?.code === "request_too_large");
  assert.equal(state.cancelled, true);
  assert.ok(state.delivered < 40, `expected early cancellation, received ${state.delivered} chunks`);
});

test("raw body limits ignore a lying Content-Length and stop streaming", async () => {
  const { request, state } = chunkedRequest(Array.from({ length: 20 }, () => "1234"), {
    contentType: "text/plain",
    contentLength: 1
  });

  await assert.rejects(() => readRawBody(request, 8), (error) => error?.status === 413 && error?.code === "request_too_large");
  assert.equal(state.cancelled, true);
  assert.ok(state.delivered < 20, `expected early cancellation, received ${state.delivered} chunks`);
});

test("bounded form parsing rejects an oversized chunked form and parses a small one", async () => {
  const { request, state } = chunkedRequest(["token=", ...Array.from({ length: 20 }, () => "abcdefgh")], {
    contentType: "application/x-www-form-urlencoded",
    contentLength: 1
  });

  await assert.rejects(() => readBoundedFormData(request, 32), (error) => error?.status === 413 && error?.code === "request_too_large");
  assert.equal(state.cancelled, true);
  assert.ok(state.delivered < 21, `expected early cancellation, received ${state.delivered} chunks`);

  const small = new Request("https://shop.example.com/api/v1/waitlist/confirm", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "token=small-token"
  });
  assert.equal((await readBoundedFormData(small, 32)).get("token"), "small-token");
});

test("provider JSON limits ignore a lying Content-Length and cancel oversized streams", async () => {
  const chunks = Array.from({ length: 20 }, () => new TextEncoder().encode("12345678"));
  let delivered = 0;
  let cancelled = false;
  const response = new Response(new ReadableStream({
    pull(controller) {
      if (delivered >= chunks.length) {
        controller.close();
        return;
      }
      controller.enqueue(chunks[delivered]);
      delivered += 1;
    },
    cancel() {
      cancelled = true;
    }
  }), { headers: { "Content-Type": "application/json", "Content-Length": "1" } });

  await assert.rejects(
    () => readBoundedResponseJson(response, 32),
    (error) => error?.code === "provider_response_too_large"
  );
  assert.equal(cancelled, true);
  assert.ok(delivered < chunks.length, `expected early cancellation, received ${delivered} chunks`);

  const valid = await readBoundedResponseJson(Response.json({ verified: true }), 64);
  assert.deepEqual(valid, { verified: true });
});

test("static responses cache hashed builds aggressively and release documents defensively", () => {
  const buildAsset = withStaticAssetHeaders(
    new Response("compiled", { headers: { ETag: '"asset-v1"' } }),
    new URL("https://shop.example.com/assets/main-CP7jBL30.js")
  );
  assert.equal(buildAsset.headers.get("Cache-Control"), "public, max-age=31536000, immutable");
  assert.equal(buildAsset.headers.get("ETag"), '"asset-v1"');
  assert.equal(buildAsset.headers.get("Strict-Transport-Security"), "max-age=31536000; includeSubDomains");

  const revalidatedBuildAsset = withStaticAssetHeaders(
    new Response(null, { status: 304, headers: { ETag: '"asset-v1"' } }),
    new URL("https://shop.example.com/assets/main-CP7jBL30.js")
  );
  assert.equal(revalidatedBuildAsset.headers.get("Cache-Control"), "public, max-age=31536000, immutable");
  assert.equal(revalidatedBuildAsset.headers.get("ETag"), '"asset-v1"');

  const productImage = withStaticAssetHeaders(
    new Response("image"),
    new URL("https://shop.example.com/product-reference/helwit-mint.webp")
  );
  assert.equal(productImage.headers.get("Cache-Control"), "public, max-age=86400, stale-while-revalidate=604800");

  const storefront = withStaticAssetHeaders(
    new Response("<html></html>"),
    new URL("https://shop.example.com/")
  );
  assert.equal(storefront.headers.get("Cache-Control"), "no-cache");
  assert.equal(storefront.headers.get("X-Robots-Tag"), "noindex, nofollow, noarchive");

  const missing = withStaticAssetHeaders(
    new Response("missing", { status: 404 }),
    new URL("https://shop.example.com/not-found.html")
  );
  assert.equal(missing.headers.get("Cache-Control"), "no-store");
});

function chunkedRequest(chunks, { contentType, contentLength } = {}) {
  const encodedChunks = chunks.map((chunk) => new TextEncoder().encode(chunk));
  let delivered = 0;
  let cancelled = false;
  const body = new ReadableStream({
    pull(controller) {
      if (delivered >= encodedChunks.length) {
        controller.close();
        return;
      }
      controller.enqueue(encodedChunks[delivered]);
      delivered += 1;
    },
    cancel() {
      cancelled = true;
    }
  });
  const headers = { "Content-Type": contentType };
  if (contentLength != null) headers["Content-Length"] = String(contentLength);
  return {
    request: new Request("https://shop.example.com/api/v1/test", {
      method: "POST",
      headers,
      body,
      duplex: "half"
    }),
    state: {
      get delivered() {
        return delivered;
      },
      get cancelled() {
        return cancelled;
      }
    }
  };
}
