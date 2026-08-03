import { readBoundedResponseJson } from "../lib.js";

const STRIPE_API = "https://api.stripe.com/v1";
const MAX_INVOICE_LINES = 500;
const INVOICE_LINE_PAGE_SIZE = 100;
const MIN_CHECKOUT_EXPIRY_MS = 30 * 60 * 1000;
const MAX_CHECKOUT_EXPIRY_MS = 24 * 60 * 60 * 1000;
const EXPIRY_ROUNDING_MARGIN_MS = 5 * 1000;

export async function createStripeSession(input, env, fetchImpl = fetch) {
  const prepared = await prepareStripeSession(input, env, fetchImpl);
  return dispatchStripeSession(prepared, env, fetchImpl);
}

export async function prepareStripeSession(input, env, fetchImpl = fetch) {
  if (!["one_time", "subscription"].includes(input.mode)) throw providerError("stripe_invalid_checkout_mode", "The checkout mode is not configured.");
  if (!Array.isArray(input.lines) || !input.lines.length || input.lines.some((line) =>
    !/^price_[A-Za-z0-9]+$/.test(line.priceRef || "") || !Number.isInteger(line.quantity) || line.quantity < 1 ||
    !Number.isSafeInteger(line.unitAmount) || line.unitAmount < 0
  )) throw providerError("stripe_invalid_price_configuration", "A server-owned payment price is invalid.");
  if (input.mode === "subscription" && (
    !/^[A-Za-z0-9._:-]{8,100}$/.test(String(input.subscriptionTermsVersion || "")) ||
    !/^price_[A-Za-z0-9]+$/.test(String(input.subscriptionDeliveryPriceRef || "")) ||
    !Number.isSafeInteger(input.deliveryAmount) || input.deliveryAmount < 0
  )) throw providerError("stripe_invalid_subscription_configuration", "Monthly renewal is not configured.");
  const providerNow = Date.now();
  if (
    !Number.isFinite(Number(input.expiresAt)) ||
    Number(input.expiresAt) < providerNow + MIN_CHECKOUT_EXPIRY_MS + EXPIRY_ROUNDING_MARGIN_MS ||
    Number(input.expiresAt) > providerNow + MAX_CHECKOUT_EXPIRY_MS
  ) {
    throw providerError("stripe_invalid_session_expiry", "The payment-session expiration is outside the provider window.");
  }
  const promotionCoupon = input.promotionCouponRef ? await loadStripePromotionCoupon(input, env, fetchImpl) : null;
  const providerPrices = await validateStripePrices(input, env, fetchImpl);
  if (promotionCoupon) validateStripePromotionScope(input, promotionCoupon, providerPrices);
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

  return {
    provider: "stripe",
    checkoutId: input.checkoutId,
    flowId: input.flowId,
    mode: input.mode,
    customerRef: customer.id,
    requestBody: form.toString(),
    idempotencyKey: `${input.providerIdempotencyKey}:session`,
    requestedExpiresAt: Number(input.expiresAt),
    subtotalAmount: input.subtotalAmount,
    discountAmount: Number(input.discountAmount || 0),
    deliveryAmount: input.deliveryAmount
  };
}

export async function dispatchStripeSession(input, env, fetchImpl = fetch) {
  if (
    !/^[0-9a-f-]{36}$/i.test(String(input.checkoutId || "")) ||
    !/^[0-9a-f-]{36}$/i.test(String(input.flowId || "")) ||
    !["one_time", "subscription"].includes(input.mode) ||
    !/^cus_[A-Za-z0-9]+$/.test(String(input.customerRef || "")) ||
    !/^[A-Za-z0-9._:-]{16,240}:session$/.test(String(input.idempotencyKey || "")) ||
    typeof input.requestBody !== "string" || input.requestBody.length < 1 || input.requestBody.length > 20_000 ||
    !Number.isFinite(Number(input.requestedExpiresAt))
  ) throw providerError("stripe_invalid_prepared_session", "The saved payment session is invalid.");
  const form = new URLSearchParams(input.requestBody);
  const expectedProviderMode = input.mode === "subscription" ? "subscription" : "payment";
  const expectedExpiresAt = Math.floor(Number(input.requestedExpiresAt) / 1000);
  if (
    form.get("customer") !== input.customerRef ||
    form.get("client_reference_id") !== input.checkoutId ||
    form.get("metadata[checkout_id]") !== input.checkoutId ||
    form.get("metadata[flow_id]") !== input.flowId ||
    form.get("mode") !== expectedProviderMode ||
    Number(form.get("expires_at")) !== expectedExpiresAt
  ) {
    throw providerError("stripe_invalid_prepared_session", "The saved payment session is invalid.");
  }
  const session = await stripeRequest("/checkout/sessions", {
    method: "POST",
    form,
    idempotencyKey: input.idempotencyKey
  }, env, fetchImpl);

  if (!/^cs_(?:test_|live_)?[A-Za-z0-9]+$/.test(session.id || "") || !isStripeCheckoutUrl(session.url)) {
    throw providerError("stripe_invalid_session", "The payment provider returned an invalid checkout session.", true, true);
  }

  const sessionCustomer = stripeObjectRef(session.customer);
  const returnedExpiresAt = session.expires_at;
  if (
    session.client_reference_id !== input.checkoutId ||
    session.metadata?.checkout_id !== input.checkoutId ||
    session.metadata?.flow_id !== input.flowId ||
    sessionCustomer !== input.customerRef ||
    session.mode !== expectedProviderMode ||
    session.status !== "open" || session.payment_status !== "unpaid" ||
    typeof session.livemode !== "boolean" || session.livemode !== (env.PAYMENT_EXPECT_LIVEMODE === "true") ||
    session.automatic_tax?.enabled !== true ||
    session.currency !== "usd" || !Number.isSafeInteger(returnedExpiresAt) || returnedExpiresAt !== expectedExpiresAt
  ) {
    throw providerError("stripe_session_identity_mismatch", "The payment provider returned a checkout session that does not match this checkout.", true, true);
  }

  const amountSubtotal = nonnegativeInteger(session.amount_subtotal);
  const amountDiscount = nonnegativeInteger(session.total_details?.amount_discount);
  const amountTax = nonnegativeInteger(session.total_details?.amount_tax);
  const amountTotal = nonnegativeInteger(session.amount_total);
  const expectedSubtotal = Number(input.subtotalAmount) + Number(input.deliveryAmount);
  if (
    !Number.isSafeInteger(expectedSubtotal) || expectedSubtotal <= 0 ||
    amountSubtotal !== expectedSubtotal || amountDiscount !== Number(input.discountAmount || 0) ||
    amountTax === null || amountTotal !== expectedSubtotal - amountDiscount + amountTax
  ) {
    throw providerError("stripe_session_amount_mismatch", "The payment provider returned checkout totals that do not match this checkout.", true, true);
  }

  return {
    provider: "stripe",
    sessionId: session.id,
    url: session.url,
    customerRef: input.customerRef,
    paymentRef: typeof session.payment_intent === "string" ? session.payment_intent : null,
    subscriptionRef: typeof session.subscription === "string" ? session.subscription : null,
    invoiceRef: typeof session.invoice === "string" ? session.invoice : null,
    subtotalAmount: input.subtotalAmount,
    taxAmount: amountTax,
    totalAmount: amountTotal,
    currency: session.currency,
    expiresAt: returnedExpiresAt * 1000
  };
}

async function loadStripePromotionCoupon(input, env, fetchImpl) {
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

  return coupon;
}

async function validateStripePrices(input, env, fetchImpl) {
  const recurring = input.mode === "subscription";
  const prices = await Promise.all(input.lines.map((line) =>
    stripeRequest(`/prices/${encodeURIComponent(line.priceRef)}`, { method: "GET" }, env, fetchImpl)
  ));
  for (let index = 0; index < input.lines.length; index += 1) {
    const line = input.lines[index];
    const price = prices[index];
    if (
      price.id !== line.priceRef || price.active !== true || price.currency !== "usd" ||
      price.unit_amount !== line.unitAmount || !/^prod_[A-Za-z0-9]+$/.test(String(price.product || "")) ||
      (recurring
        ? price.type !== "recurring" || price.recurring?.interval !== "month" || Number(price.recurring?.interval_count || 1) !== 1
        : price.type !== "one_time" || price.recurring != null)
    ) throw providerError("stripe_price_mismatch", "A configured product price does not match the payment provider.");
  }

  if (recurring) {
    const deliveryPrice = await stripeRequest(`/prices/${encodeURIComponent(input.subscriptionDeliveryPriceRef)}`, { method: "GET" }, env, fetchImpl);
    if (
      deliveryPrice.id !== input.subscriptionDeliveryPriceRef || deliveryPrice.active !== true ||
      deliveryPrice.currency !== "usd" || deliveryPrice.type !== "recurring" ||
      deliveryPrice.recurring?.interval !== "month" || Number(deliveryPrice.recurring?.interval_count || 1) !== 1 ||
      deliveryPrice.unit_amount !== input.deliveryAmount || !/^prod_[A-Za-z0-9]+$/.test(String(deliveryPrice.product || ""))
    ) throw providerError("stripe_delivery_price_mismatch", "The recurring delivery price does not match the payment provider.");
  }
  return prices;
}

function validateStripePromotionScope(input, coupon, prices) {
  const scopedProducts = coupon.applies_to.products;
  const eligible = [];
  for (let index = 0; index < input.lines.length; index += 1) {
    const line = input.lines[index];
    const price = prices[index];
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

export async function retrieveStripeCharge(chargeId, env, fetchImpl = fetch) {
  if (!/^ch_[A-Za-z0-9]+$/.test(chargeId || "")) throw providerError("stripe_invalid_charge", "Invalid charge reference.");
  return stripeRequest(`/charges/${encodeURIComponent(chargeId)}`, { method: "GET" }, env, fetchImpl);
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

export async function listStripeDraftSubscriptionInvoices(input, env, fetchImpl = fetch) {
  if (
    !/^sub_[A-Za-z0-9]+$/.test(input?.subscriptionRef || "") ||
    !/^cus_[A-Za-z0-9]+$/.test(input?.customerRef || "")
  ) throw providerError("stripe_invalid_subscription_invoice_query", "Renewal invoice discovery is not configured.");
  const invoices = [];
  let cursor = null;
  while (invoices.length < 20) {
    const query = new URLSearchParams({
      subscription: input.subscriptionRef,
      customer: input.customerRef,
      status: "draft",
      limit: "10"
    });
    if (cursor) query.set("starting_after", cursor);
    const page = await stripeRequest(`/invoices?${query}`, { method: "GET" }, env, fetchImpl);
    if (!Array.isArray(page.data)) throw providerError("stripe_invoice_list_invalid", "Renewal invoice discovery failed.", true);
    for (const invoice of page.data) {
      if (
        !/^in_[A-Za-z0-9]+$/.test(String(invoice?.id || "")) ||
        stripeObjectRef(invoice.subscription) !== input.subscriptionRef ||
        stripeObjectRef(invoice.customer) !== input.customerRef || invoice.status !== "draft" ||
        invoice.auto_advance !== false || Boolean(invoice.livemode) !== (env.PAYMENT_EXPECT_LIVEMODE === "true")
      ) throw providerError("stripe_invoice_list_identity_mismatch", "Renewal invoice discovery failed.", true);
      invoices.push(invoice);
      if (invoices.length >= 20) break;
    }
    if (page.has_more !== true) break;
    cursor = page.data.at(-1)?.id;
    if (!/^in_[A-Za-z0-9]+$/.test(String(cursor || "")) || !page.data.length) {
      throw providerError("stripe_invoice_list_cursor", "Renewal invoice discovery failed.", true);
    }
  }
  return invoices.sort((left, right) => Number(left.created || 0) - Number(right.created || 0));
}

export async function retrieveStripeWebhookEndpoint(endpointId, env, fetchImpl = fetch) {
  if (!/^we_[A-Za-z0-9]+$/.test(endpointId || "")) {
    throw providerError("stripe_invalid_webhook_endpoint", "Invalid webhook endpoint reference.");
  }
  return stripeRequest(`/webhook_endpoints/${encodeURIComponent(endpointId)}`, { method: "GET" }, env, fetchImpl);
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

export async function guardStripeSubscriptionCollection(input, env, fetchImpl = fetch) {
  if (
    !/^sub_[A-Za-z0-9]+$/.test(input?.subscriptionRef || "") ||
    !/^[A-Za-z0-9._:-]{16,200}$/.test(input?.idempotencyKey || "")
  ) throw providerError("stripe_invalid_subscription_guard", "Renewal collection could not be guarded.");
  const form = new URLSearchParams();
  form.set("pause_collection[behavior]", "keep_as_draft");
  const subscription = await stripeRequest(`/subscriptions/${encodeURIComponent(input.subscriptionRef)}`, {
    method: "POST",
    form,
    idempotencyKey: input.idempotencyKey
  }, env, fetchImpl);
  if (subscription.id !== input.subscriptionRef || subscription.pause_collection?.behavior !== "keep_as_draft") {
    throw providerError("stripe_subscription_guard_unconfirmed", "Renewal collection could not be guarded.", true, true);
  }
  return subscription;
}

export async function finalizeStripeInvoice(input, env, fetchImpl = fetch) {
  validateInvoiceMutation(input, "finalize");
  const form = new URLSearchParams({ auto_advance: "false" });
  const invoice = await stripeRequest(`/invoices/${encodeURIComponent(input.invoiceRef)}/finalize`, {
    method: "POST",
    form,
    idempotencyKey: input.idempotencyKey
  }, env, fetchImpl);
  if (invoice.id !== input.invoiceRef || invoice.status !== "open" || invoice.auto_advance !== false) {
    throw providerError("stripe_invoice_finalize_unconfirmed", "The renewal invoice could not be finalized.", true, true);
  }
  return invoice;
}

export async function payStripeInvoice(input, env, fetchImpl = fetch) {
  validateInvoiceMutation(input, "pay");
  const invoice = await stripeRequest(`/invoices/${encodeURIComponent(input.invoiceRef)}/pay`, {
    method: "POST",
    form: new URLSearchParams(),
    idempotencyKey: input.idempotencyKey
  }, env, fetchImpl);
  if (invoice.id !== input.invoiceRef) {
    throw providerError("stripe_invoice_payment_unconfirmed", "The renewal payment outcome is unclear.", true, true);
  }
  return invoice;
}

export async function voidStripeInvoice(input, env, fetchImpl = fetch) {
  validateInvoiceMutation(input, "void");
  const invoice = await stripeRequest(`/invoices/${encodeURIComponent(input.invoiceRef)}/void`, {
    method: "POST",
    form: new URLSearchParams(),
    idempotencyKey: input.idempotencyKey
  }, env, fetchImpl);
  if (invoice.id !== input.invoiceRef || invoice.status !== "void") {
    throw providerError("stripe_invoice_void_unconfirmed", "The renewal invoice could not be voided.", true, true);
  }
  return invoice;
}

export async function createStripePortalSession(input, env, fetchImpl = fetch) {
  if (!/^cus_[A-Za-z0-9]+$/.test(input.customerRef || "") || !/^bpc_[A-Za-z0-9]+$/.test(input.configurationRef || "")) {
    throw providerError("stripe_invalid_portal_configuration", "Subscription management is not configured.");
  }
  const returnUrl = new URL(input.returnUrl);
  let publicOrigin;
  try { publicOrigin = new URL(env.PUBLIC_ORIGIN).origin; } catch { publicOrigin = null; }
  if (
    returnUrl.protocol !== "https:" || returnUrl.username || returnUrl.password ||
    returnUrl.search || returnUrl.hash || !publicOrigin || returnUrl.origin !== publicOrigin
  ) {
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
  form.set("tax[validate_location]", "immediately");
  form.set("metadata[checkout_id]", input.checkoutId);
  form.set("metadata[flow_id]", input.flowId);
  const customer = await stripeRequest("/customers", {
    method: "POST",
    form,
    idempotencyKey: `${input.providerIdempotencyKey}:customer`
  }, env, fetchImpl);
  if (!/^cus_[A-Za-z0-9]+$/.test(customer.id || "")) {
    throw providerError("stripe_invalid_customer", "The payment provider returned an invalid customer record.", true, true);
  }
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

function validateInvoiceMutation(input, action) {
  if (
    !/^in_[A-Za-z0-9]+$/.test(input?.invoiceRef || "") ||
    !new RegExp(`^[A-Za-z0-9._:-]{16,200}:${action}$`).test(input?.idempotencyKey || "")
  ) throw providerError(`stripe_invalid_invoice_${action}`, "The renewal invoice operation is invalid.");
}

async function stripeRequest(path, options, env, fetchImpl) {
  if (!/^\d{4}-\d{2}-\d{2}\.[a-z]+$/.test(String(env.PAYMENT_PROVIDER_API_VERSION || ""))) {
    throw providerError("stripe_api_version_unconfigured", "The payment provider API version is not pinned.");
  }
  let response;
  const mutating = options.method !== "GET";
  try {
    response = await fetchImpl(`${STRIPE_API}${path}`, {
      method: options.method,
      headers: {
        Authorization: `Bearer ${env.PAYMENT_PROVIDER_SECRET}`,
        "Stripe-Version": env.PAYMENT_PROVIDER_API_VERSION,
        ...(options.form ? { "Content-Type": "application/x-www-form-urlencoded" } : {}),
        ...(options.idempotencyKey ? { "Idempotency-Key": options.idempotencyKey } : {})
      },
      signal: AbortSignal.timeout(15_000),
      body: options.form?.toString()
    });
  } catch {
    throw providerError("stripe_network_error", "The payment provider could not be reached.", true, mutating);
  }
  let payload;
  let parsed = true;
  try { payload = await readBoundedResponseJson(response); } catch { payload = {}; parsed = false; }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    payload = {};
    parsed = false;
  }
  if (!response.ok) {
    const code = payload?.error?.code || payload?.error?.type || `http_${response.status}`;
    const idempotencyAmbiguity = /idempotency/i.test(String(code));
    const retryable = response.status === 429 || response.status >= 500 || code === "idempotency_key_in_use";
    // Stripe rate limiters and lock timeouts reject 429 requests before the
    // idempotency layer executes them, so they are retryable but not ambiguous.
    const ambiguous = mutating && (response.status >= 500 || idempotencyAmbiguity);
    const error = providerError(`stripe_${code}`, "The payment provider could not create the session.", retryable, ambiguous);
    error.httpStatus = response.status;
    error.cachedFailure = response.status >= 500;
    throw error;
  }
  if (!parsed) throw providerError("stripe_invalid_response", "The payment provider returned an invalid response.", true, mutating);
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

function providerError(code, message, retryable = false, ambiguous = false) {
  const error = new Error(message);
  error.code = code;
  error.retryable = retryable;
  error.ambiguous = ambiguous;
  return error;
}

function stripeObjectRef(value) {
  return typeof value === "string" ? value : value?.id;
}

function nonnegativeInteger(value) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : null;
}
