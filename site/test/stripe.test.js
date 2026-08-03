import assert from "node:assert/strict";
import test from "node:test";
import { createStripeSession, retrieveStripeSession } from "../worker/payments/stripe.js";

const env = {
  PAYMENT_PROVIDER_SECRET: "sk_test_not_real",
  STRIPE_DELIVERY_TAX_CODE: "txcd_99999999"
};

const input = {
  checkoutId: "5c93ea82-9e43-4ef5-b660-1a3f02e411d0",
  flowId: "6489c8fa-8b03-4aeb-bcb7-c22fe778f542",
  providerIdempotencyKey: "a".repeat(64),
  publicOrigin: "https://preview.example.com",
  expiresAt: 1_800_001_800_000,
  subtotalAmount: 1299,
  deliveryAmount: 500,
  delivery: {
    email: "ada@example.com",
    recipientName: "Ada Lovelace",
    phone: "+13035550199",
    address: { line1: "123 Main Street", line2: "4B", city: "Denver", state: "CO", postalCode: "80202", country: "US" }
  },
  lines: [{ sku: "SKU-1", priceRef: "price_123ABC", quantity: 1, unitAmount: 1299 }]
};

test("Stripe adapter creates a customer and hosted session from server-owned inputs", async () => {
  const calls = [];
  const fakeFetch = async (url, options) => {
    calls.push({ url, options });
    if (url.endsWith("/customers")) return Response.json({ id: "cus_abc123" });
    return Response.json({
      id: "cs_test_abc123",
      url: "https://checkout.stripe.com/c/pay/cs_test_abc123",
      currency: "usd",
      expires_at: 1_800_001_800
    });
  };

  const session = await createStripeSession(input, env, fakeFetch);
  assert.equal(session.sessionId, "cs_test_abc123");
  assert.equal(calls.length, 2);
  assert.equal(calls[0].options.headers["Idempotency-Key"], `${input.providerIdempotencyKey}:customer`);
  assert.equal(calls[1].options.headers["Idempotency-Key"], `${input.providerIdempotencyKey}:session`);
  const customer = new URLSearchParams(calls[0].options.body);
  assert.equal(customer.get("shipping[address][postal_code]"), "80202");
  assert.equal(customer.get("metadata[checkout_id]"), input.checkoutId);
  const checkout = new URLSearchParams(calls[1].options.body);
  assert.equal(checkout.get("automatic_tax[enabled]"), "true");
  assert.equal(checkout.get("line_items[0][price]"), "price_123ABC");
  assert.equal(checkout.get("line_items[1][price_data][unit_amount]"), "500");
  assert.equal(checkout.get("success_url"), "https://preview.example.com/order-confirmation.html?session_id={CHECKOUT_SESSION_ID}");
  assert.equal(checkout.get("client_reference_id"), input.checkoutId);
});

test("Stripe adapter marks transport ambiguity retryable", async () => {
  await assert.rejects(
    () => createStripeSession(input, env, async () => { throw new TypeError("network"); }),
    (error) => error.code === "stripe_network_error" && error.retryable === true
  );
});

test("Stripe adapter rejects browser-like or unconfigured price references", async () => {
  await assert.rejects(
    () => createStripeSession({ ...input, lines: [{ ...input.lines[0], priceRef: "19.99" }] }, env, async () => Response.json({})),
    (error) => error.code === "stripe_invalid_price_configuration"
  );
});

test("Stripe retrieval uses an authenticated server request", async () => {
  let call;
  const result = await retrieveStripeSession("cs_test_abc123", env, async (url, options) => {
    call = { url, options };
    return Response.json({ id: "cs_test_abc123", payment_status: "paid" });
  });
  assert.equal(result.payment_status, "paid");
  assert.match(call.url, /checkout\/sessions\/cs_test_abc123$/);
  assert.equal(call.options.headers.Authorization, `Bearer ${env.PAYMENT_PROVIDER_SECRET}`);
});
