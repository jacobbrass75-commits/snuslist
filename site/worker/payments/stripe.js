const STRIPE_API = "https://api.stripe.com/v1";

export async function createStripeSession(input, env, fetchImpl = fetch) {
  if (!Array.isArray(input.lines) || !input.lines.length || input.lines.some((line) =>
    !/^price_[A-Za-z0-9]+$/.test(line.priceRef || "") || !Number.isInteger(line.quantity) || line.quantity < 1
  )) throw providerError("stripe_invalid_price_configuration", "A server-owned payment price is invalid.");
  const customer = await createCustomer(input, env, fetchImpl);
  const form = new URLSearchParams();
  form.set("mode", "payment");
  form.set("payment_method_types[0]", "card");
  form.set("customer", customer.id);
  form.set("customer_update[address]", "never");
  form.set("customer_update[name]", "never");
  form.set("customer_update[shipping]", "never");
  form.set("automatic_tax[enabled]", "true");
  form.set("client_reference_id", input.checkoutId);
  form.set("metadata[checkout_id]", input.checkoutId);
  form.set("metadata[flow_id]", input.flowId);
  form.set("payment_intent_data[metadata][checkout_id]", input.checkoutId);
  form.set("payment_intent_data[metadata][flow_id]", input.flowId);
  form.set("expires_at", String(Math.floor(input.expiresAt / 1000)));
  form.set("success_url", `${input.publicOrigin}/order-confirmation.html?session_id={CHECKOUT_SESSION_ID}`);
  form.set("cancel_url", `${input.publicOrigin}/?checkout=cancelled#shop`);

  input.lines.forEach((line, index) => {
    form.set(`line_items[${index}][price]`, line.priceRef);
    form.set(`line_items[${index}][quantity]`, String(line.quantity));
  });

  if (input.deliveryAmount > 0) {
    const index = input.lines.length;
    form.set(`line_items[${index}][price_data][currency]`, "usd");
    form.set(`line_items[${index}][price_data][unit_amount]`, String(input.deliveryAmount));
    form.set(`line_items[${index}][price_data][product_data][name]`, "Scheduled local delivery");
    if (env.STRIPE_DELIVERY_TAX_CODE) form.set(`line_items[${index}][price_data][product_data][tax_code]`, env.STRIPE_DELIVERY_TAX_CODE);
    form.set(`line_items[${index}][quantity]`, "1");
  }

  const session = await stripeRequest("/checkout/sessions", {
    method: "POST",
    form,
    idempotencyKey: `${input.providerIdempotencyKey}:session`
  }, env, fetchImpl);

  if (!/^cs_(?:test_|live_)?[A-Za-z0-9]+$/.test(session.id || "") || !isStripeCheckoutUrl(session.url)) {
    throw providerError("stripe_invalid_session", "The payment provider returned an invalid checkout session.");
  }

  return {
    provider: "stripe",
    sessionId: session.id,
    url: session.url,
    customerRef: customer.id,
    paymentRef: typeof session.payment_intent === "string" ? session.payment_intent : null,
    subtotalAmount: input.subtotalAmount,
    taxAmount: 0,
    totalAmount: input.subtotalAmount + input.deliveryAmount,
    currency: session.currency || "usd",
    expiresAt: Number(session.expires_at || Math.floor(input.expiresAt / 1000)) * 1000
  };
}

export async function retrieveStripeSession(sessionId, env, fetchImpl = fetch) {
  if (!/^cs_(?:test_|live_)?[A-Za-z0-9]+$/.test(sessionId || "")) throw providerError("stripe_invalid_session", "Invalid payment session.");
  return stripeRequest(`/checkout/sessions/${encodeURIComponent(sessionId)}`, { method: "GET" }, env, fetchImpl);
}

export async function expireStripeSession(sessionId, env, fetchImpl = fetch) {
  if (!/^cs_(?:test_|live_)?[A-Za-z0-9]+$/.test(sessionId || "")) return null;
  return stripeRequest(`/checkout/sessions/${encodeURIComponent(sessionId)}/expire`, { method: "POST", form: new URLSearchParams() }, env, fetchImpl);
}

async function createCustomer(input, env, fetchImpl) {
  const address = input.delivery.address;
  const form = new URLSearchParams();
  form.set("email", input.delivery.email);
  form.set("name", input.delivery.recipientName);
  form.set("phone", input.delivery.phone);
  setAddress(form, "address", address);
  form.set("shipping[name]", input.delivery.recipientName);
  form.set("shipping[phone]", input.delivery.phone);
  setAddress(form, "shipping[address]", address);
  form.set("metadata[checkout_id]", input.checkoutId);
  form.set("metadata[flow_id]", input.flowId);
  const customer = await stripeRequest("/customers", {
    method: "POST",
    form,
    idempotencyKey: `${input.providerIdempotencyKey}:customer`
  }, env, fetchImpl);
  if (!/^cus_[A-Za-z0-9]+$/.test(customer.id || "")) throw providerError("stripe_invalid_customer", "The payment provider returned an invalid customer record.");
  return customer;
}

function setAddress(form, prefix, address) {
  form.set(`${prefix}[line1]`, address.line1);
  if (address.line2) form.set(`${prefix}[line2]`, address.line2);
  form.set(`${prefix}[city]`, address.city);
  form.set(`${prefix}[state]`, "CO");
  form.set(`${prefix}[postal_code]`, address.postalCode);
  form.set(`${prefix}[country]`, "US");
}

async function stripeRequest(path, options, env, fetchImpl) {
  let response;
  try {
    response = await fetchImpl(`${STRIPE_API}${path}`, {
      method: options.method,
      headers: {
        Authorization: `Bearer ${env.PAYMENT_PROVIDER_SECRET}`,
        ...(options.form ? { "Content-Type": "application/x-www-form-urlencoded" } : {}),
        ...(options.idempotencyKey ? { "Idempotency-Key": options.idempotencyKey } : {})
      },
      body: options.form?.toString()
    });
  } catch {
    throw providerError("stripe_network_error", "The payment provider could not be reached.", true);
  }
  let payload;
  try { payload = await response.json(); } catch { payload = {}; }
  if (!response.ok) {
    const code = payload?.error?.code || payload?.error?.type || `http_${response.status}`;
    throw providerError(`stripe_${code}`, "The payment provider could not create the session.", response.status >= 500);
  }
  return payload;
}

function isStripeCheckoutUrl(value) {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.hostname === "checkout.stripe.com";
  } catch {
    return false;
  }
}

function providerError(code, message, retryable = false) {
  const error = new Error(message);
  error.code = code;
  error.retryable = retryable;
  return error;
}
