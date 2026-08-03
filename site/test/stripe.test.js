import assert from "node:assert/strict";
import test from "node:test";
import {
  createStripePortalSession,
  createStripeSession,
  finalizeStripeInvoice,
  guardStripeSubscriptionCollection,
  listStripeDraftSubscriptionInvoices,
  payStripeInvoice,
  pauseStripeSubscriptionCollection,
  retrieveStripeCharge,
  retrieveStripeInvoice,
  retrieveStripeSession,
  retrieveStripeSubscription,
  retrieveStripeWebhookEndpoint,
  voidStripeInvoice
} from "../worker/payments/stripe.js";

const env = {
  PAYMENT_PROVIDER_SECRET: "sk_test_not_real",
  PAYMENT_PROVIDER_API_VERSION: "2025-02-24.acacia",
  PAYMENT_EXPECT_LIVEMODE: "false",
  STRIPE_DELIVERY_TAX_CODE: "txcd_99999999",
  PUBLIC_ORIGIN: "https://preview.example.com"
};

const input = {
  checkoutId: "5c93ea82-9e43-4ef5-b660-1a3f02e411d0",
  flowId: "6489c8fa-8b03-4aeb-bcb7-c22fe778f542",
  providerIdempotencyKey: "a".repeat(64),
  publicOrigin: "https://preview.example.com",
  expiresAt: Date.now() + 45 * 60 * 1000,
  mode: "one_time",
  subtotalAmount: 1299,
  discountAmount: 0,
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
    if (url.endsWith("/prices/price_123ABC")) return Response.json(stripePrice("price_123ABC", 1299));
    if (url.endsWith("/customers")) return Response.json({ id: "cus_abc123" });
    return Response.json(stripeCheckoutSession(new URLSearchParams(options.body), {
      id: "cs_test_abc123", customerRef: "cus_abc123", amountSubtotal: 1799
    }));
  };

  const session = await createStripeSession(input, env, fakeFetch);
  assert.equal(session.sessionId, "cs_test_abc123");
  assert.equal(calls.length, 3);
  assert.equal(calls[1].options.headers["Idempotency-Key"], `${input.providerIdempotencyKey}:customer`);
  assert.equal(calls[2].options.headers["Idempotency-Key"], `${input.providerIdempotencyKey}:session`);
  const customer = new URLSearchParams(calls[1].options.body);
  assert.equal(customer.get("shipping[address][postal_code]"), "80202");
  assert.equal(customer.get("tax[validate_location]"), "immediately");
  assert.equal(customer.get("metadata[checkout_id]"), input.checkoutId);
  const checkout = new URLSearchParams(calls[2].options.body);
  assert.equal(checkout.get("automatic_tax[enabled]"), "true");
  assert.equal(checkout.get("line_items[0][price]"), "price_123ABC");
  assert.equal(checkout.get("line_items[1][price_data][unit_amount]"), "500");
  assert.equal(checkout.get("success_url"), "https://preview.example.com/order-confirmation.html?session_id={CHECKOUT_SESSION_ID}");
  assert.equal(checkout.get("cancel_url"), "https://preview.example.com/?checkout=cancelled#shop");
  assert.equal(checkout.get("client_reference_id"), input.checkoutId);
  assert.ok(Number(checkout.get("expires_at")) >= Math.floor((Date.now() + 30 * 60 * 1000) / 1000));
});

test("Stripe adapter rejects an expiry below the provider minimum before creating a customer", async () => {
  const calls = [];
  await assert.rejects(
    () => createStripeSession({ ...input, expiresAt: Date.now() + 30 * 60 * 1000 }, env, async (url) => {
      calls.push(url);
      return Response.json({});
    }),
    (error) => error.code === "stripe_invalid_session_expiry"
  );
  assert.equal(calls.length, 0);
});

test("Stripe adapter rejects invalid subscription configuration before any provider request", async () => {
  const subscriptionInput = {
    ...input,
    mode: "subscription",
    subscriptionTermsVersion: "subscription-2026-08-03",
    subscriptionDeliveryPriceRef: "price_deliveryMonthly",
    lines: [{ ...input.lines[0], priceRef: "price_recurringABC" }]
  };
  const invalidConfigurations = [
    { subscriptionTermsVersion: "draft" },
    { subscriptionDeliveryPriceRef: "delivery-monthly" },
    { deliveryAmount: -1 }
  ];

  for (const configuration of invalidConfigurations) {
    const calls = [];
    await assert.rejects(
      () => createStripeSession({ ...subscriptionInput, ...configuration }, env, async (url) => {
        calls.push(url);
        return Response.json({});
      }),
      (error) => error.code === "stripe_invalid_subscription_configuration"
    );
    assert.equal(calls.length, 0);
  }
});

test("Stripe adapter applies only a server-owned automatic offer", async () => {
  let checkout;
  const session = await createStripeSession({
    ...input,
    subtotalAmount: 2598,
    discountAmount: 1299,
    promotionCouponRef: "BOGO_RARE_MINT",
    lines: [{ ...input.lines[0], quantity: 2 }]
  }, env, async (url, options) => {
    if (url.endsWith("/coupons/BOGO_RARE_MINT")) {
      return Response.json({
        id: "BOGO_RARE_MINT",
        valid: true,
        duration: "once",
        currency: "usd",
        amount_off: 1299,
        percent_off: null,
        applies_to: { products: ["prod_rareMint"] }
      });
    }
    if (url.endsWith("/prices/price_123ABC")) {
      return Response.json({
        id: "price_123ABC",
        active: true,
        currency: "usd",
        type: "one_time",
        recurring: null,
        unit_amount: 1299,
        product: "prod_rareMint"
      });
    }
    if (url.endsWith("/customers")) return Response.json({ id: "cus_abc123" });
    checkout = new URLSearchParams(options.body);
    return Response.json(stripeCheckoutSession(checkout, {
      id: "cs_test_bogo123", customerRef: "cus_abc123", amountSubtotal: 3098, amountDiscount: 1299
    }));
  });
  assert.equal(checkout.get("discounts[0][coupon]"), "BOGO_RARE_MINT");
  assert.equal(session.totalAmount, 1799);
});

test("Stripe adapter fails closed before customer creation when a BOGO coupon is not product-scoped", async () => {
  const calls = [];
  await assert.rejects(
    () => createStripeSession({
      ...input,
      subtotalAmount: 2598,
      discountAmount: 1299,
      promotionCouponRef: "BOGO_RARE_MINT",
      lines: [{ ...input.lines[0], quantity: 2 }]
    }, env, async (url) => {
      calls.push(url);
      return Response.json({
        id: "BOGO_RARE_MINT",
        valid: true,
        duration: "once",
        currency: "usd",
        amount_off: 1299,
        percent_off: null,
        applies_to: { products: [] }
      });
    }),
    (error) => error.code === "stripe_promotion_coupon_mismatch"
  );
  assert.equal(calls.length, 1);
  assert.match(calls[0], /\/coupons\/BOGO_RARE_MINT$/);
});

test("Stripe adapter creates monthly Checkout with recurring product and delivery prices", async () => {
  let checkout;
  const result = await createStripeSession({
    ...input,
    mode: "subscription",
    subscriptionTermsVersion: "subscription-2026-08-03",
    subscriptionDeliveryPriceRef: "price_deliveryMonthly",
    lines: [{ ...input.lines[0], priceRef: "price_recurringABC" }]
  }, env, async (url, options) => {
    if (url.endsWith("/prices/price_recurringABC")) return Response.json(stripePrice("price_recurringABC", 1299, true));
    if (url.endsWith("/prices/price_deliveryMonthly")) return Response.json(stripePrice("price_deliveryMonthly", 500, true, "prod_delivery"));
    if (url.endsWith("/customers")) return Response.json({ id: "cus_monthly123" });
    checkout = new URLSearchParams(options.body);
    return Response.json(stripeCheckoutSession(checkout, {
      id: "cs_test_monthly123", customerRef: "cus_monthly123", amountSubtotal: 1799,
      subscription: "sub_monthly123", invoice: "in_monthly123"
    }));
  });
  assert.equal(checkout.get("mode"), "subscription");
  assert.equal(checkout.get("submit_type"), "subscribe");
  assert.equal(checkout.get("line_items[0][price]"), "price_recurringABC");
  assert.equal(checkout.get("line_items[1][price]"), "price_deliveryMonthly");
  assert.equal(checkout.get("subscription_data[metadata][terms_version]"), "subscription-2026-08-03");
  assert.equal(checkout.get("payment_intent_data[metadata][checkout_id]"), null);
  assert.equal(result.subscriptionRef, "sub_monthly123");
  assert.equal(result.invoiceRef, "in_monthly123");
});

test("Stripe adapter includes the configured recurring delivery Price for a zero-fee route", async () => {
  let checkout;
  await createStripeSession({
    ...input,
    mode: "subscription",
    deliveryAmount: 0,
    subscriptionTermsVersion: "subscription-2026-08-03",
    subscriptionDeliveryPriceRef: "price_deliveryZero",
    lines: [{ ...input.lines[0], priceRef: "price_recurringABC" }]
  }, env, async (url, options) => {
    if (url.endsWith("/prices/price_recurringABC")) return Response.json(stripePrice("price_recurringABC", 1299, true));
    if (url.endsWith("/prices/price_deliveryZero")) return Response.json(stripePrice("price_deliveryZero", 0, true, "prod_delivery"));
    if (url.endsWith("/customers")) return Response.json({ id: "cus_monthlyZero" });
    checkout = new URLSearchParams(options.body);
    return Response.json(stripeCheckoutSession(checkout, {
      id: "cs_test_monthlyZero", customerRef: "cus_monthlyZero", amountSubtotal: 1299
    }));
  });
  assert.equal(checkout.get("line_items[1][price]"), "price_deliveryZero");
  assert.equal(checkout.get("line_items[1][quantity]"), "1");
});

test("Stripe adapter rejects recurring delivery price drift before creating a customer", async () => {
  const calls = [];
  await assert.rejects(
    () => createStripeSession({
      ...input,
      mode: "subscription",
      subscriptionTermsVersion: "subscription-2026-08-03",
      subscriptionDeliveryPriceRef: "price_deliveryMonthly",
      lines: [{ ...input.lines[0], priceRef: "price_recurringABC" }]
    }, env, async (url) => {
      calls.push(url);
      if (url.endsWith("/prices/price_recurringABC")) {
        return Response.json(stripePrice("price_recurringABC", 1299, true));
      }
      if (url.endsWith("/prices/price_deliveryMonthly")) {
        return Response.json(stripePrice("price_deliveryMonthly", 750, true, "prod_delivery"));
      }
      return Response.json({ id: "cus_must_not_be_created" });
    }),
    (error) => error.code === "stripe_delivery_price_mismatch"
  );
  assert.deepEqual(calls.map((url) => new URL(url).pathname), [
    "/v1/prices/price_recurringABC",
    "/v1/prices/price_deliveryMonthly"
  ]);
  assert.equal(calls.some((url) => url.endsWith("/customers")), false);
});

test("Stripe adapter marks a checkout-session transport failure retryable and ambiguous", async () => {
  await assert.rejects(
    () => createStripeSession(input, env, async (url) => {
      if (url.endsWith("/prices/price_123ABC")) return Response.json(stripePrice("price_123ABC", 1299));
      if (url.endsWith("/customers")) return Response.json({ id: "cus_abc123" });
      throw new TypeError("network");
    }),
    (error) => error.code === "stripe_network_error" && error.retryable === true && error.ambiguous === true
  );
});

test("Stripe adapter treats a checkout-session rate limit as retryable but not ambiguous", async () => {
  await assert.rejects(
    () => createStripeSession(input, env, async (url) => {
      if (url.endsWith("/prices/price_123ABC")) return Response.json(stripePrice("price_123ABC", 1299));
      if (url.endsWith("/customers")) return Response.json({ id: "cus_abc123" });
      return Response.json({ error: { code: "rate_limit" } }, { status: 429 });
    }),
    (error) => error.code === "stripe_rate_limit" && error.retryable === true && error.ambiguous === false
  );
});

test("Stripe adapter retries a malformed successful Price read without marking provider mutation", async () => {
  await assert.rejects(
    () => createStripeSession(input, env, async (url) => {
      if (url.endsWith("/prices/price_123ABC")) return new Response("not-json", { status: 200 });
      throw new Error(`Unexpected request: ${url}`);
    }),
    (error) => error.code === "stripe_invalid_response" && error.retryable === true && error.ambiguous === false
  );
});

test("Stripe adapter treats a malformed checkout-session success as ambiguous", async () => {
  await assert.rejects(
    () => createStripeSession(input, env, async (url) => {
      if (url.endsWith("/prices/price_123ABC")) return Response.json(stripePrice("price_123ABC", 1299));
      if (url.endsWith("/customers")) return Response.json({ id: "cus_abc123" });
      return Response.json({ id: "cs_test_missingUrl" });
    }),
    (error) => error.code === "stripe_invalid_session" && error.retryable === true && error.ambiguous === true
  );
});

test("Stripe adapter rejects identity, mode, and amount drift before returning a checkout redirect", async () => {
  const cases = [
    [{ customer: "cus_someoneElse" }, "stripe_session_identity_mismatch"],
    [{ livemode: true }, "stripe_session_identity_mismatch"],
    [{ currency: "eur" }, "stripe_session_identity_mismatch"],
    [{ mode: "subscription" }, "stripe_session_identity_mismatch"],
    [{ automatic_tax: { enabled: false, status: null } }, "stripe_session_identity_mismatch"],
    [{ amount_total: 1800 }, "stripe_session_amount_mismatch"],
    [{ amount_total: "1799" }, "stripe_session_amount_mismatch"],
    [{ total_details: { amount_discount: 0, amount_tax: null } }, "stripe_session_amount_mismatch"],
    [{ expires_at: String(Math.floor(input.expiresAt / 1000)) }, "stripe_session_identity_mismatch"]
  ];
  for (const [override, expectedCode] of cases) {
    await assert.rejects(
      () => createStripeSession(input, env, async (url, options) => {
        if (url.endsWith("/prices/price_123ABC")) return Response.json(stripePrice("price_123ABC", 1299));
        if (url.endsWith("/customers")) return Response.json({ id: "cus_abc123" });
        const form = new URLSearchParams(options.body);
        return Response.json({
          ...stripeCheckoutSession(form, { id: "cs_test_drift123", customerRef: "cus_abc123", amountSubtotal: 1799 }),
          ...override
        });
      }),
      (error) => error.code === expectedCode && error.retryable === true && error.ambiguous === true
    );
  }
});

test("Stripe adapter rejects browser-like or unconfigured price references", async () => {
  await assert.rejects(
    () => createStripeSession({ ...input, lines: [{ ...input.lines[0], priceRef: "19.99" }] }, env, async () => Response.json({})),
    (error) => error.code === "stripe_invalid_price_configuration"
  );
});

test("Stripe adapter rejects a drifted ordinary product price before creating a customer", async () => {
  const calls = [];
  await assert.rejects(
    () => createStripeSession(input, env, async (url) => {
      calls.push(url);
      return Response.json(stripePrice("price_123ABC", 1499));
    }),
    (error) => error.code === "stripe_price_mismatch"
  );
  assert.equal(calls.length, 1);
  assert.match(calls[0], /\/prices\/price_123ABC$/);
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
  assert.equal(call.options.headers["Stripe-Version"], env.PAYMENT_PROVIDER_API_VERSION);
  const charge = await retrieveStripeCharge("ch_disputed123", env, async (url, options) => {
    assert.match(url, /charges\/ch_disputed123$/);
    assert.equal(options.headers.Authorization, `Bearer ${env.PAYMENT_PROVIDER_SECRET}`);
    return Response.json({ id: "ch_disputed123", payment_intent: "pi_abc123" });
  });
  assert.equal(charge.payment_intent, "pi_abc123");
  const endpoint = await retrieveStripeWebhookEndpoint("we_checkout123", env, async (url, options) => {
    assert.match(url, /webhook_endpoints\/we_checkout123$/);
    assert.equal(options.method, "GET");
    assert.equal(options.headers.Authorization, `Bearer ${env.PAYMENT_PROVIDER_SECRET}`);
    assert.equal(options.headers["Stripe-Version"], env.PAYMENT_PROVIDER_API_VERSION);
    return Response.json({ id: "we_checkout123", object: "webhook_endpoint", status: "enabled" });
  });
  assert.equal(endpoint.status, "enabled");
  await assert.rejects(
    () => retrieveStripeWebhookEndpoint("not-an-endpoint", env, async () => Response.json({})),
    (error) => error.code === "stripe_invalid_webhook_endpoint"
  );
});

test("Stripe rejects and cancels an oversized provider response", async () => {
  const chunk = new TextEncoder().encode("x".repeat(16 * 1024));
  let delivered = 0;
  let cancelled = false;
  await assert.rejects(
    () => retrieveStripeSession("cs_test_oversized123", env, async () => new Response(new ReadableStream({
      pull(controller) {
        if (delivered >= 64) {
          controller.close();
          return;
        }
        controller.enqueue(chunk);
        delivered += 1;
      },
      cancel() {
        cancelled = true;
      }
    }), { headers: { "Content-Type": "application/json", "Content-Length": "1" } })),
    (error) => error?.code === "stripe_invalid_response" && error?.retryable === true && error?.ambiguous === false
  );
  assert.equal(cancelled, true);
  assert.ok(delivered < 64, `expected early cancellation, received ${delivered} chunks`);
});

test("Stripe invoice retrieval and hosted portal stay server authenticated", async () => {
  const calls = [];
  const fakeFetch = async (url, options) => {
    calls.push({ url, options });
    if (url.includes("/invoices/")) return Response.json({ id: "in_monthly123", status: "paid" });
    return Response.json({ id: "bps_monthly123", url: "https://billing.stripe.com/p/session/test_monthly123" });
  };
  const invoice = await retrieveStripeInvoice("in_monthly123", env, fakeFetch);
  const portal = await createStripePortalSession({
    customerRef: "cus_monthly123",
    configurationRef: "bpc_monthly123",
    returnUrl: "https://preview.example.com/subscription.html"
  }, env, fakeFetch);
  assert.equal(invoice.status, "paid");
  assert.match(calls[0].url, /invoices\/in_monthly123\?expand/);
  assert.equal(calls[0].options.headers.Authorization, `Bearer ${env.PAYMENT_PROVIDER_SECRET}`);
  assert.equal(portal.url, "https://billing.stripe.com/p/session/test_monthly123");
  const portalForm = new URLSearchParams(calls[1].options.body);
  assert.equal(portalForm.get("customer"), "cus_monthly123");
  assert.equal(portalForm.get("configuration"), "bpc_monthly123");
  assert.equal(portalForm.get("return_url"), "https://preview.example.com/subscription.html");
  await assert.rejects(
    () => createStripePortalSession({
      customerRef: "cus_monthly123",
      configurationRef: "bpc_monthly123",
      returnUrl: "https://preview.example.com/subscription.html#token=secret-capability"
    }, env, fakeFetch),
    (error) => error.code === "stripe_invalid_portal_return"
  );
});

test("Stripe invoice retrieval paginates every authoritative line", async () => {
  const calls = [];
  const invoice = await retrieveStripeInvoice("in_paginated123", env, async (url, options) => {
    calls.push({ url, options });
    if (url.includes("/invoices/in_paginated123/lines?")) {
      const target = new URL(url);
      assert.equal(target.searchParams.get("starting_after"), "il_first123");
      assert.equal(target.searchParams.get("limit"), "100");
      return Response.json({
        data: [{ id: "il_second123", price: { id: "price_deliveryMonthly" }, quantity: 1 }],
        has_more: false
      });
    }
    return Response.json({
      id: "in_paginated123",
      lines: {
        data: [{ id: "il_first123", price: { id: "price_recurringABC" }, quantity: 1 }],
        has_more: true
      }
    });
  });
  assert.deepEqual(invoice.lines.data.map((line) => line.id), ["il_first123", "il_second123"]);
  assert.equal(invoice.lines.has_more, false);
  assert.equal(calls.length, 2);
});

test("Stripe subscription reads and collection pauses are authenticated and idempotent", async () => {
  const calls = [];
  const fakeFetch = async (url, options) => {
    calls.push({ url, options });
    if (options.method === "POST") {
      return Response.json({ id: "sub_monthly123", customer: "cus_monthly123", status: "active", pause_collection: { behavior: "void" } });
    }
    return Response.json({ id: "sub_monthly123", customer: "cus_monthly123", status: "active" });
  };
  const subscription = await retrieveStripeSubscription("sub_monthly123", env, fakeFetch);
  const paused = await pauseStripeSubscriptionCollection({
    subscriptionRef: "sub_monthly123",
    idempotencyKey: "renewal-paid-exception:in_monthly123"
  }, env, fakeFetch);
  assert.equal(subscription.id, "sub_monthly123");
  assert.equal(paused.pause_collection.behavior, "void");
  assert.match(calls[0].url, /subscriptions\/sub_monthly123$/);
  assert.equal(calls[1].options.headers["Idempotency-Key"], "renewal-paid-exception:in_monthly123");
  assert.equal(new URLSearchParams(calls[1].options.body).get("pause_collection[behavior]"), "void");
});

test("Stripe renewal guard, finalize, pay, and void calls are explicit and idempotent", async () => {
  const calls = [];
  const fakeFetch = async (url, options) => {
    calls.push({ url, options });
    if (url.endsWith("/subscriptions/sub_guarded123")) {
      return Response.json({ id: "sub_guarded123", pause_collection: { behavior: "keep_as_draft" } });
    }
    if (url.endsWith("/invoices/in_guarded123/finalize")) {
      return Response.json({ id: "in_guarded123", status: "open", auto_advance: false });
    }
    if (url.endsWith("/invoices/in_guarded123/pay")) {
      return Response.json({ id: "in_guarded123", status: "paid", paid: true, payment_intent: "pi_guarded123" });
    }
    return Response.json({ id: "in_guarded123", status: "void" });
  };
  await guardStripeSubscriptionCollection({
    subscriptionRef: "sub_guarded123",
    idempotencyKey: "subscription-collection-guard:checkout123"
  }, env, fakeFetch);
  await finalizeStripeInvoice({ invoiceRef: "in_guarded123", idempotencyKey: "renewal:in_guarded123:finalize" }, env, fakeFetch);
  await payStripeInvoice({ invoiceRef: "in_guarded123", idempotencyKey: "renewal:in_guarded123:pay" }, env, fakeFetch);
  await voidStripeInvoice({ invoiceRef: "in_guarded123", idempotencyKey: "renewal:in_guarded123:void" }, env, fakeFetch);
  assert.equal(new URLSearchParams(calls[0].options.body).get("pause_collection[behavior]"), "keep_as_draft");
  assert.equal(new URLSearchParams(calls[1].options.body).get("auto_advance"), "false");
  assert.deepEqual(calls.map((call) => call.options.headers["Idempotency-Key"]), [
    "subscription-collection-guard:checkout123",
    "renewal:in_guarded123:finalize",
    "renewal:in_guarded123:pay",
    "renewal:in_guarded123:void"
  ]);
});

test("Stripe renewal discovery lists only guarded draft invoices for one subscription customer", async () => {
  const calls = [];
  const invoices = await listStripeDraftSubscriptionInvoices({
    subscriptionRef: "sub_guarded123",
    customerRef: "cus_guarded123"
  }, env, async (url, options) => {
    calls.push({ url, options });
    return Response.json({
      data: [
        { id: "in_later123", subscription: "sub_guarded123", customer: "cus_guarded123", status: "draft", auto_advance: false, livemode: false, created: 2 },
        { id: "in_earlier123", subscription: "sub_guarded123", customer: "cus_guarded123", status: "draft", auto_advance: false, livemode: false, created: 1 }
      ],
      has_more: false
    });
  });
  assert.deepEqual(invoices.map((invoice) => invoice.id), ["in_earlier123", "in_later123"]);
  const query = new URL(calls[0].url).searchParams;
  assert.equal(query.get("subscription"), "sub_guarded123");
  assert.equal(query.get("customer"), "cus_guarded123");
  assert.equal(query.get("status"), "draft");
  assert.equal(calls[0].options.method, "GET");
});

function stripePrice(id, unitAmount, recurring = false, product = "prod_rareMint") {
  return {
    id,
    active: true,
    currency: "usd",
    type: recurring ? "recurring" : "one_time",
    recurring: recurring ? { interval: "month", interval_count: 1 } : null,
    unit_amount: unitAmount,
    product
  };
}

function stripeCheckoutSession(form, {
  id,
  customerRef,
  amountSubtotal,
  amountDiscount = 0,
  amountTax = 0,
  ...extra
}) {
  return {
    id,
    url: `https://checkout.stripe.com/c/pay/${id}`,
    client_reference_id: form.get("client_reference_id"),
    metadata: {
      checkout_id: form.get("metadata[checkout_id]"),
      flow_id: form.get("metadata[flow_id]")
    },
    customer: customerRef,
    payment_status: "unpaid",
    mode: form.get("mode"),
    status: "open",
    livemode: false,
    automatic_tax: { enabled: true, status: null },
    currency: "usd",
    amount_subtotal: amountSubtotal,
    amount_total: amountSubtotal - amountDiscount + amountTax,
    total_details: { amount_discount: amountDiscount, amount_tax: amountTax },
    expires_at: Number(form.get("expires_at")),
    ...extra
  };
}
