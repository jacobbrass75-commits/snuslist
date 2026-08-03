const STRIPE_API = "https://api.stripe.com/v1";
const MAX_INVOICE_LINES = 500;
const INVOICE_LINE_PAGE_SIZE = 100;

export async function createStripeSession(input, env, fetchImpl = fetch) {
  if (!["one_time", "subscription"].includes(input.mode)) throw providerError("stripe_invalid_checkout_mode", "The checkout mode is not configured.");
  if (!Array.isArray(input.lines) || !input.lines.length || input.lines.some((line) =>
    !/^price_[A-Za-z0-9]+$/.test(line.priceRef || "") || !Number.isInteger(line.quantity) || line.quantity < 1
  )) throw providerError("stripe_invalid_price_configuration", "A server-owned payment price is invalid.");
  if (input.promotionCouponRef) await validateStripePromotion(input, env, fetchImpl);
  const customer = await createCustomer(input, env, fetchImpl);
  const form = new URLSearchParams();
  form.set("mode", input.mode === "subscription" ? "subscription" : "payment");
  form.set("payment_method_types[0]", "card");
  form.set("customer", customer.id);
  form.set("customer_update[address]", "never");
  form.set("customer_update[name]", "never");
  form.set("customer_update[shipping]", "never");
  form.set("automatic_tax[enabled]", "true");
  form.set("client_reference_id", input.checkoutId);
  form.set("metadata[checkout_id]", input.checkoutId);
  form.set("metadata[flow_id]", input.flowId);
  if (input.mode === "subscription") {
    if (!/^[A-Za-z0-9._:-]{8,100}$/.test(String(input.subscriptionTermsVersion || ""))) {
      throw providerError("stripe_invalid_subscription_terms", "The subscription terms are not configured.");
    }
    form.set("subscription_data[metadata][checkout_id]", input.checkoutId);
    form.set("subscription_data[metadata][flow_id]", input.flowId);
    form.set("subscription_data[metadata][terms_version]", input.subscriptionTermsVersion);
    form.set("submit_type", "subscribe");
  } else {
    form.set("payment_intent_data[metadata][checkout_id]", input.checkoutId);
    form.set("payment_intent_data[metadata][flow_id]", input.flowId);
  }
  form.set("expires_at", String(Math.floor(input.expiresAt / 1000)));
  form.set("success_url", `${input.publicOrigin}/order-confirmation.html?session_id={CHECKOUT_SESSION_ID}`);
  form.set("cancel_url", `${input.publicOrigin}/?checkout=cancelled#shop`);
  if (input.promotionCouponRef) {
    if (input.mode !== "one_time") throw providerError("stripe_invalid_promotion_configuration", "Offers cannot be combined with monthly renewal.");
    if (!/^[A-Za-z0-9_-]{1,100}$/.test(input.promotionCouponRef) || !Number.isInteger(input.discountAmount) || input.discountAmount <= 0) {
      throw providerError("stripe_invalid_promotion_configuration", "The server-owned offer is invalid.");
    }
    form.set("discounts[0][coupon]", input.promotionCouponRef);
  }

  input.lines.forEach((line, index) => {
    form.set(`line_items[${index}][price]`, line.priceRef);
    form.set(`line_items[${index}][quantity]`, String(line.quantity));
  });

  if (input.mode === "subscription" || input.deliveryAmount > 0) {
    const index = input.lines.length;
    if (input.mode === "subscription") {
      if (!/^price_[A-Za-z0-9]+$/.test(String(input.subscriptionDeliveryPriceRef || ""))) {
        throw providerError("stripe_invalid_subscription_delivery_price", "Monthly delivery pricing is not configured.");
      }
      form.set(`line_items[${index}][price]`, input.subscriptionDeliveryPriceRef);
    } else {
      form.set(`line_items[${index}][price_data][currency]`, "usd");
      form.set(`line_items[${index}][price_data][unit_amount]`, String(input.deliveryAmount));
      form.set(`line_items[${index}][price_data][product_data][name]`, "Scheduled local delivery");
      if (env.STRIPE_DELIVERY_TAX_CODE) form.set(`line_items[${index}][price_data][product_data][tax_code]`, env.STRIPE_DELIVERY_TAX_CODE);
    }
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
    subscriptionRef: typeof session.subscription === "string" ? session.subscription : null,
    invoiceRef: typeof session.invoice === "string" ? session.invoice : null,
    subtotalAmount: input.subtotalAmount,
    taxAmount: 0,
    totalAmount: input.subtotalAmount - Number(input.discountAmount || 0) + input.deliveryAmount,
    currency: session.currency || "usd",
    expiresAt: Number(session.expires_at || Math.floor(input.expiresAt / 1000)) * 1000
  };
}

async function validateStripePromotion(input, env, fetchImpl) {
  if (
    input.mode !== "one_time" ||
    !/^[A-Za-z0-9_-]{1,100}$/.test(input.promotionCouponRef || "") ||
    !Number.isSafeInteger(input.discountAmount) || input.discountAmount <= 0
  ) throw providerError("stripe_invalid_promotion_configuration", "The server-owned offer is invalid.");

  const coupon = await stripeRequest(`/coupons/${encodeURIComponent(input.promotionCouponRef)}`, { method: "GET" }, env, fetchImpl);
  const scopedProducts = coupon?.applies_to?.products;
  if (
    coupon.id !== input.promotionCouponRef || coupon.valid !== true || coupon.duration !== "once" ||
    coupon.currency !== "usd" || coupon.amount_off !== input.discountAmount || coupon.percent_off != null ||
    !Array.isArray(scopedProducts) || scopedProducts.length !== 1 || !/^prod_[A-Za-z0-9]+$/.test(scopedProducts[0])
  ) throw providerError("stripe_promotion_coupon_mismatch", "The configured offer does not match its payment-provider coupon.");

  const prices = await Promise.all(input.lines.map((line) =>
    stripeRequest(`/prices/${encodeURIComponent(line.priceRef)}`, { method: "GET" }, env, fetchImpl)
  ));
  const eligible = [];
  for (let index = 0; index < input.lines.length; index += 1) {
    const line = input.lines[index];
    const price = prices[index];
    if (
      price.id !== line.priceRef || price.active !== true || price.currency !== "usd" ||
      price.type !== "one_time" || price.recurring != null || price.unit_amount !== line.unitAmount ||
      !/^prod_[A-Za-z0-9]+$/.test(String(price.product || ""))
    ) throw providerError("stripe_promotion_price_mismatch", "The configured offer price does not match the payment provider.");
    if (price.product === scopedProducts[0]) eligible.push(line);
  }
  if (
    eligible.length !== 1 || eligible[0].quantity !== 2 ||
    eligible[0].unitAmount !== input.discountAmount
  ) throw providerError("stripe_promotion_scope_mismatch", "The configured offer is not limited to its eligible product.");
}

export async function retrieveStripeSession(sessionId, env, fetchImpl = fetch) {
  if (!/^cs_(?:test_|live_)?[A-Za-z0-9]+$/.test(sessionId || "")) throw providerError("stripe_invalid_session", "Invalid payment session.");
  return stripeRequest(`/checkout/sessions/${encodeURIComponent(sessionId)}`, { method: "GET" }, env, fetchImpl);
}

export async function retrieveStripeInvoice(invoiceId, env, fetchImpl = fetch) {
  if (!/^in_[A-Za-z0-9]+$/.test(invoiceId || "")) throw providerError("stripe_invalid_invoice", "Invalid invoice reference.");
  const invoice = await stripeRequest(`/invoices/${encodeURIComponent(invoiceId)}?expand%5B%5D=lines.data.price`, { method: "GET" }, env, fetchImpl);
  const initialLines = Array.isArray(invoice.lines?.data) ? invoice.lines.data : [];
  if (initialLines.length > MAX_INVOICE_LINES) throw providerError("stripe_invoice_lines_limit", "The invoice contains too many lines.");
  const lines = [...initialLines];
  const seen = new Set(initialLines.map((line) => line?.id).filter(Boolean));
  let hasMore = invoice.lines?.has_more === true;
  let cursor = lines.at(-1)?.id;

  while (hasMore) {
    if (!/^il_[A-Za-z0-9]+$/.test(String(cursor || ""))) {
      throw providerError("stripe_invoice_lines_cursor", "The invoice line list could not be completed.");
    }
    const query = new URLSearchParams({
      limit: String(INVOICE_LINE_PAGE_SIZE),
      starting_after: cursor
    });
    query.append("expand[]", "data.price");
    const page = await stripeRequest(`/invoices/${encodeURIComponent(invoiceId)}/lines?${query}`, { method: "GET" }, env, fetchImpl);
    const pageLines = Array.isArray(page.data) ? page.data : null;
    if (!pageLines?.length) throw providerError("stripe_invoice_lines_incomplete", "The invoice line list could not be completed.");
    if (lines.length + pageLines.length > MAX_INVOICE_LINES) {
      throw providerError("stripe_invoice_lines_limit", "The invoice contains too many lines.");
    }
    for (const line of pageLines) {
      if (!/^il_[A-Za-z0-9]+$/.test(String(line?.id || "")) || seen.has(line.id)) {
        throw providerError("stripe_invoice_lines_invalid", "The invoice line list could not be completed.");
      }
      seen.add(line.id);
      lines.push(line);
    }
    hasMore = page.has_more === true;
    cursor = pageLines.at(-1).id;
  }

  invoice.lines = { ...(invoice.lines || {}), data: lines, has_more: false };
  return invoice;
}

export async function retrieveStripeSubscription(subscriptionId, env, fetchImpl = fetch) {
  if (!/^sub_[A-Za-z0-9]+$/.test(subscriptionId || "")) {
    throw providerError("stripe_invalid_subscription", "Invalid subscription reference.");
  }
  return stripeRequest(`/subscriptions/${encodeURIComponent(subscriptionId)}`, { method: "GET" }, env, fetchImpl);
}

export async function pauseStripeSubscriptionCollection(input, env, fetchImpl = fetch) {
  if (
    !/^sub_[A-Za-z0-9]+$/.test(input?.subscriptionRef || "") ||
    !/^[A-Za-z0-9._:-]{16,200}$/.test(input?.idempotencyKey || "")
  ) throw providerError("stripe_invalid_subscription_pause", "The subscription could not be paused.");
  const form = new URLSearchParams();
  form.set("pause_collection[behavior]", "void");
  const subscription = await stripeRequest(`/subscriptions/${encodeURIComponent(input.subscriptionRef)}`, {
    method: "POST",
    form,
    idempotencyKey: input.idempotencyKey
  }, env, fetchImpl);
  if (subscription.id !== input.subscriptionRef || subscription.pause_collection?.behavior !== "void") {
    throw providerError("stripe_subscription_pause_unconfirmed", "The subscription could not be paused.");
  }
  return subscription;
}

export async function createStripePortalSession(input, env, fetchImpl = fetch) {
  if (!/^cus_[A-Za-z0-9]+$/.test(input.customerRef || "") || !/^bpc_[A-Za-z0-9]+$/.test(input.configurationRef || "")) {
    throw providerError("stripe_invalid_portal_configuration", "Subscription management is not configured.");
  }
  const returnUrl = new URL(input.returnUrl);
  if (returnUrl.protocol !== "https:" || returnUrl.username || returnUrl.password) {
    throw providerError("stripe_invalid_portal_return", "Subscription management is not configured.");
  }
  const form = new URLSearchParams({
    customer: input.customerRef,
    configuration: input.configurationRef,
    return_url: returnUrl.toString()
  });
  const session = await stripeRequest("/billing_portal/sessions", { method: "POST", form }, env, fetchImpl);
  if (!/^bps_[A-Za-z0-9]+$/.test(session.id || "") || !isStripePortalUrl(session.url)) {
    throw providerError("stripe_invalid_portal_session", "The subscription portal could not be opened.");
  }
  return { id: session.id, url: session.url };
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

function isStripePortalUrl(value) {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.hostname === "billing.stripe.com";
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
