import {
  REQUIRED_COMMERCE_CONTROLS,
  SUBSCRIPTION_CONTROL,
  configuredPolicyEvidenceRef,
  decryptText,
  encryptText,
  httpError,
  jsonResponse,
  piiKeyForVersion,
  policyReleaseVersionsMatch,
  randomToken,
  readJson,
  sha256
} from "./lib.js";
import { paymentAdapter } from "./payments/index.js";

const OPERATING_HORIZON_MS = 14 * 24 * 60 * 60 * 1000;
const RETENTION_MS = 400 * 24 * 60 * 60 * 1000;
const ORDER_STATUS_TOKEN_TTL_MS = 90 * 24 * 60 * 60 * 1000;

export async function subscriptionStatus(request, env) {
  const token = validateManageToken((await readJson(request))?.token);
  const subscription = await findSubscriptionByToken(token, env);
  const [items, latest] = await Promise.all([
    env.DB.prepare(`
      SELECT sku, product_name, quantity, unit_amount
      FROM subscription_items WHERE subscription_id = ? ORDER BY product_name
    `).bind(subscription.id).all(),
    env.DB.prepare(`
      SELECT orders.id, orders.status, orders.created_at, orders.total_amount, orders.currency,
        deliveries.status AS delivery_status, deliveries.scheduled_at
      FROM orders LEFT JOIN deliveries ON deliveries.order_id = orders.id
      WHERE orders.subscription_id = ? ORDER BY orders.created_at DESC LIMIT 1
    `).bind(subscription.id).first()
  ]);
  return jsonResponse({
    reference: publicSubscriptionReference(subscription.id),
    status: subscription.status,
    cadenceDays: subscription.cadence_days,
    nextChargeAt: subscription.next_charge_at,
    cancelAt: subscription.cancel_at,
    supportEmail: env.SUPPORT_EMAIL,
    items: items.results || [],
    latestOrder: latest ? {
      reference: publicOrderReference(latest.id),
      status: latest.status,
      deliveryStatus: latest.delivery_status,
      scheduledAt: latest.scheduled_at,
      createdAt: latest.created_at,
      totalAmount: latest.total_amount,
      currency: latest.currency
    } : null
  });
}

export async function createSubscriptionPortal(request, env) {
  const token = validateManageToken((await readJson(request))?.token);
  const subscription = await findSubscriptionByToken(token, env);
  if (!/^bpc_[A-Za-z0-9]+$/.test(String(env.STRIPE_BILLING_PORTAL_CONFIGURATION_ID || ""))) {
    throw httpError(503, "subscription_portal_unconfigured", "Subscription management is temporarily unavailable.");
  }
  const origin = new URL(env.PUBLIC_ORIGIN).origin;
  const portal = await paymentAdapter(env).createPortalSession({
    customerRef: subscription.provider_customer_ref,
    configurationRef: env.STRIPE_BILLING_PORTAL_CONFIGURATION_ID,
    returnUrl: `${origin}/subscription.html#token=${encodeURIComponent(token)}`
  });
  return jsonResponse({ url: portal.url }, 201);
}

export async function fulfillSubscriptionRenewal(event, env) {
  const invoiceRef = String(event.data.object.id || "");
  if (!/^in_[A-Za-z0-9]+$/.test(invoiceRef)) throw codedError("subscription_invoice_invalid");
  const adapter = paymentAdapter(env);
  const invoice = await adapter.retrieveInvoice(invoiceRef);
  const billingReason = String(invoice.billing_reason || "");
  const subscriptionRef = stripeRef(invoice.subscription, "sub");
  const customerRef = stripeRef(invoice.customer, "cus");
  if (
    invoice.id !== invoiceRef || invoice.status !== "paid" || invoice.paid !== true || invoice.currency !== "usd" ||
    invoice.automatic_tax?.enabled !== true || invoice.automatic_tax?.status !== "complete" ||
    !subscriptionRef || !customerRef || Boolean(invoice.livemode) !== (env.PAYMENT_EXPECT_LIVEMODE === "true")
  ) throw codedError("subscription_invoice_identity_mismatch");
  if (!["subscription_create", "subscription_cycle"].includes(billingReason)) {
    await markPaymentEventIgnored(event.id, env, `invoice_billing_reason_${boundedCode(billingReason || "missing")}`);
    return [];
  }

  const providerSubscription = await adapter.retrieveSubscription(subscriptionRef);
  const providerState = providerSubscriptionState(providerSubscription, subscriptionRef, customerRef, env);

  const subscription = await env.DB.prepare(`
    SELECT subscription.*, initial.privacy_policy_version, initial.terms_version
    FROM subscriptions subscription JOIN orders initial ON initial.id = subscription.order_id
    WHERE subscription.payment_provider = 'stripe' AND subscription.provider_subscription_ref = ?
      AND subscription.provider_customer_ref = ?
  `).bind(subscriptionRef, customerRef).first();
  if (!subscription) throw codedError("subscription_not_found");
  if (billingReason === "subscription_create") {
    if (subscription.last_invoice_ref !== invoiceRef) {
      await markPaymentEventIgnored(event.id, env, "subscription_create_invoice_mismatch");
      return [];
    }
    const nextChargeAt = providerState.nextChargeAt || invoicePeriodEnd(invoice);
    const now = Date.now();
    await env.DB.batch([
      env.DB.prepare("UPDATE subscriptions SET next_charge_at = ?, updated_at = ? WHERE id = ?")
        .bind(nextChargeAt, now, subscription.id),
      env.DB.prepare("UPDATE payment_events SET status = 'processed', processed_at = ?, error_code = NULL WHERE provider = 'stripe' AND event_id = ?")
        .bind(now, event.id)
    ]);
    return [];
  }
  const existing = await env.DB.prepare("SELECT status FROM subscription_renewal_claims WHERE provider_invoice_ref = ?")
    .bind(invoiceRef).first();
  if (existing) {
    await markPaymentEventProcessed(event.id, env, existing.status === "paid_exception" ? "renewal_paid_exception" : null);
    return [];
  }
  if (await env.DB.prepare("SELECT id FROM orders WHERE payment_provider = 'stripe' AND provider_invoice_ref = ?").bind(invoiceRef).first()) {
    await markPaymentEventProcessed(event.id, env);
    return [];
  }

  try {
    const renewal = await loadRenewalPlan(subscription, invoice, providerState, env);
    return await createRenewalOrder(subscription, renewal, invoice, event, env);
  } catch (error) {
    const completed = await env.DB.prepare("SELECT status FROM subscription_renewal_claims WHERE provider_invoice_ref = ?")
      .bind(invoiceRef).first();
    if (completed?.status === "fulfilled") {
      await markPaymentEventProcessed(event.id, env);
      return [];
    }
    return markRenewalPaidException(subscription, invoice, event.id, error?.code || error?.message || "renewal_failed", env);
  }
}

export async function recordSubscriptionPaymentFailure(event, env) {
  const invoiceRef = String(event.data.object.id || "");
  if (!/^in_[A-Za-z0-9]+$/.test(invoiceRef)) throw codedError("subscription_invoice_invalid");
  const adapter = paymentAdapter(env);
  const invoice = await adapter.retrieveInvoice(invoiceRef);
  const subscriptionRef = stripeRef(invoice.subscription, "sub");
  const customerRef = stripeRef(invoice.customer, "cus");
  if (
    invoice.id !== invoiceRef || invoice.paid === true || !subscriptionRef || !customerRef ||
    Boolean(invoice.livemode) !== (env.PAYMENT_EXPECT_LIVEMODE === "true")
  ) throw codedError("subscription_invoice_identity_mismatch");
  if (invoice.billing_reason !== "subscription_cycle") {
    await markPaymentEventIgnored(event.id, env, `invoice_billing_reason_${boundedCode(invoice.billing_reason || "missing")}`);
    return [];
  }
  const providerSubscription = await adapter.retrieveSubscription(subscriptionRef);
  const providerState = providerSubscriptionState(providerSubscription, subscriptionRef, customerRef, env);
  const now = Date.now();
  const result = await env.DB.prepare(`
    UPDATE subscriptions SET status = ?, next_charge_at = ?, cancel_at = ?, updated_at = ?
    WHERE payment_provider = 'stripe' AND provider_subscription_ref = ? AND provider_customer_ref = ?
  `).bind(providerState.status, providerState.nextChargeAt, providerState.cancelAt, now, subscriptionRef, customerRef).run();
  const found = Number(result.meta?.changes || 0) === 1;
  if (!found) throw httpError(503, "subscription_not_materialized", "The subscription is not ready for this payment event yet.");
  const outcome = providerState.status === "past_due" ? "invoice_payment_failed" : `invoice_failure_reconciled_${providerState.status}`;
  await env.DB.batch([
    env.DB.prepare("UPDATE payment_events SET status = ?, processed_at = ?, error_code = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind("processed", now, outcome, event.id),
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      VALUES (?, 'payment:webhook', 'subscription.payment_failure_reconciled', 'subscription', ?, ?, ?)
    `).bind(crypto.randomUUID(), subscriptionRef, JSON.stringify({ eventId: event.id, invoiceRef, found, providerStatus: providerState.status }), now)
  ]);
  return [];
}

export async function updateSubscriptionFromWebhook(event, env) {
  const object = event.data.object;
  const subscriptionRef = String(object.id || "");
  const customerRef = stripeRef(object.customer, "cus");
  if (!/^sub_[A-Za-z0-9]+$/.test(subscriptionRef) || !customerRef) throw codedError("subscription_event_invalid");
  const providerSubscription = await paymentAdapter(env).retrieveSubscription(subscriptionRef);
  const providerState = providerSubscriptionState(providerSubscription, subscriptionRef, customerRef, env);
  const now = Date.now();
  const result = await env.DB.prepare(`
    UPDATE subscriptions SET status = ?, next_charge_at = ?, cancel_at = ?, updated_at = ?
    WHERE payment_provider = 'stripe' AND provider_subscription_ref = ? AND provider_customer_ref = ?
  `).bind(providerState.status, providerState.nextChargeAt, providerState.cancelAt, now, subscriptionRef, customerRef).run();
  if (Number(result.meta?.changes || 0) !== 1) {
    throw httpError(503, "subscription_not_materialized", "The subscription is not ready for this lifecycle event yet.");
  }
  await env.DB.batch([
    env.DB.prepare("UPDATE payment_events SET status = ?, processed_at = ?, error_code = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind("processed", now, null, event.id),
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      VALUES (?, 'payment:webhook', ?, 'subscription', ?, ?, ?)
    `).bind(crypto.randomUUID(), `subscription.${providerState.status}`, subscriptionRef, JSON.stringify({ eventId: event.id, source: "provider_retrieval" }), now)
  ]);
  return [];
}

async function loadRenewalPlan(subscription, invoice, providerState, env) {
  const now = Date.now();
  if (!policyReleaseVersionsMatch(subscription.privacy_policy_version, subscription.terms_version)) {
    throw codedError("subscription_controls_inactive");
  }
  const validThrough = now + OPERATING_HORIZON_MS;
  const requiredControls = [...REQUIRED_COMMERCE_CONTROLS, SUBSCRIPTION_CONTROL];
  const placeholders = requiredControls.map(() => "?").join(",");
  const [controls, zone, items] = await Promise.all([
    env.DB.prepare(`
      SELECT control, evidence_ref FROM compliance_controls WHERE control IN (${placeholders})
        AND approved = 1 AND approved_at <= ? AND (expires_at IS NULL OR expires_at > ?)
    `).bind(...requiredControls, now, validThrough).all(),
    env.DB.prepare(`
      SELECT zone.id, zone.delivery_fee_amount, zone.subscription_delivery_price_ref
      FROM delivery_zones zone JOIN retail_locations location ON location.id = zone.retail_location_id
      WHERE zone.id = ? AND zone.retail_location_id = ? AND zone.status = 'active'
        AND zone.effective_at <= ? AND (zone.expires_at IS NULL OR zone.expires_at > ?)
        AND location.status = 'active' AND location.license_expires_at > ? AND location.delivery_permit_expires_at > ?
    `).bind(subscription.delivery_zone_id, subscription.source_retail_location_id, now, validThrough, validThrough, validThrough).first(),
    env.DB.prepare(`
      SELECT item.*, sku.authority_review_expires_at, sku.marketing_authority_ref, sku.distributor_sku,
        sku.product_media_ref, sku.product_media_review_expires_at,
        price.unit_amount AS current_unit_amount, price.price_ref AS current_price_ref
      FROM subscription_items item
      JOIN catalog_skus sku ON sku.sku = item.sku AND sku.active = 1
      JOIN catalog_prices price ON price.sku = item.sku AND price.provider = 'stripe' AND price.mode = 'subscription' AND price.active = 1
      WHERE item.subscription_id = ?
    `).bind(subscription.id).all()
  ]);
  const approved = new Map((controls.results || []).map((row) => [row.control, row.evidence_ref]));
  if (!requiredControls.every((control) => {
    const evidence = String(approved.get(control) || "").trim();
    return control === "final_policies" ? evidence === configuredPolicyEvidenceRef(env) : evidence.length > 0;
  })) throw codedError("subscription_controls_inactive");
  if (!zone || !/^price_[A-Za-z0-9]+$/.test(String(zone.subscription_delivery_price_ref || ""))) throw codedError("subscription_route_inactive");
  if (!(items.results || []).length) throw codedError("subscription_items_missing");
  for (const item of items.results || []) {
    if (
      Number(item.authority_review_expires_at) <= validThrough ||
      Number(item.product_media_review_expires_at) <= validThrough || item.current_price_ref !== item.price_ref ||
      Number(item.current_unit_amount) !== Number(item.unit_amount) ||
      !String(item.marketing_authority_ref || "").trim() || String(item.product_media_ref || "").trim().length < 8 ||
      !String(item.distributor_sku || "").trim()
    ) throw codedError("subscription_catalog_changed");
  }
  validateInvoiceLines(invoice, items.results, zone);
  const allocations = [];
  for (const item of items.results) {
    const lots = await env.DB.prepare(`
      SELECT id, quantity_available, supplier_invoice_ref, lot_code FROM inventory_lots WHERE sku = ? AND quantity_available > 0
        AND EXISTS (SELECT 1 FROM inventory_lot_receipts receipt WHERE receipt.lot_id = inventory_lots.id)
        AND length(trim(supplier_invoice_ref)) > 0 AND length(trim(lot_code)) > 0
        AND (expires_at IS NULL OR expires_at > ?)
      ORDER BY CASE WHEN expires_at IS NULL THEN 1 ELSE 0 END, expires_at, received_at, id
    `).bind(item.sku, validThrough).all();
    let remaining = Number(item.quantity);
    for (const lot of lots.results || []) {
      if (remaining <= 0) break;
      const quantity = Math.min(remaining, Number(lot.quantity_available));
      if (quantity > 0) allocations.push({ ...item, lotId: lot.id, quantity });
      remaining -= quantity;
    }
    if (remaining > 0) throw codedError("subscription_inventory_unavailable");
  }
  const subtotalAmount = items.results.reduce((sum, item) => sum + Number(item.unit_amount) * Number(item.quantity), 0);
  const deliveryAmount = Number(zone.delivery_fee_amount);
  const discountAmount = sumAmounts(invoice.total_discount_amounts);
  const taxAmount = sumAmounts(invoice.total_tax_amounts || invoice.total_taxes);
  const totalAmount = Number(invoice.total);
  if (
    Number(invoice.subtotal) !== subtotalAmount + deliveryAmount || discountAmount !== 0 ||
    totalAmount !== subtotalAmount + deliveryAmount + taxAmount
  ) throw codedError("subscription_invoice_amount_mismatch");
  return { items: items.results, allocations, providerState, subtotalAmount, deliveryAmount, discountAmount, taxAmount, totalAmount };
}

async function createRenewalOrder(subscription, renewal, invoice, event, env) {
  const now = Date.now();
  const orderId = crypto.randomUUID();
  const invoiceRef = invoice.id;
  const paymentRef = stripeRef(invoice.payment_intent, "pi");
  if (!paymentRef) throw codedError("subscription_payment_intent_missing");
  const key = piiKeyForVersion(env, subscription.pii_key_version);
  const [recipientName, email, phone, addressText] = await Promise.all([
    decryptText(subscription.recipient_name_cipher, subscription.recipient_name_iv, key, `subscription:${subscription.id}:recipient-name`),
    decryptText(subscription.customer_email_cipher, subscription.customer_email_iv, key, `subscription:${subscription.id}:email`),
    decryptText(subscription.customer_phone_cipher, subscription.customer_phone_iv, key, `subscription:${subscription.id}:phone`),
    decryptText(subscription.delivery_address_cipher, subscription.delivery_address_iv, key, `subscription:${subscription.id}:address`)
  ]);
  const address = JSON.parse(addressText);
  const [nameEncrypted, emailEncrypted, phoneEncrypted, addressEncrypted] = await Promise.all([
    encryptText(recipientName, env.PII_ENCRYPTION_KEY, `order:${orderId}:recipient-name`),
    encryptText(email, env.PII_ENCRYPTION_KEY, `order:${orderId}:email`),
    encryptText(phone, env.PII_ENCRYPTION_KEY, `order:${orderId}:phone`),
    encryptText(addressText, env.PII_ENCRYPTION_KEY, `order:${orderId}:address`)
  ]);
  const confirmationId = crypto.randomUUID();
  const operatorId = crypto.randomUUID();
  const orderReference = publicOrderReference(orderId);
  const operationsUrl = `${new URL(env.PUBLIC_ORIGIN).origin}/ops.html`;
  const statusToken = `ost_${randomToken()}`;
  const statusTokenHash = await sha256(statusToken);
  const statusTokenId = crypto.randomUUID();
  const statusTokenExpiresAt = now + ORDER_STATUS_TOKEN_TTL_MS;
  const statusUrl = `${new URL(env.PUBLIC_ORIGIN).origin}/order-confirmation.html?ref=${encodeURIComponent(orderReference)}#token=${encodeURIComponent(statusToken)}`;
  const [confirmation, operator] = await Promise.all([
    encryptText(JSON.stringify({
      template: "snooze-order-confirmation", email, recipientName, orderReference,
      items: renewal.items.map((item) => ({ sku: item.sku, name: item.product_name, quantity: item.quantity, unitAmount: item.unit_amount })),
      totals: { subtotalAmount: renewal.subtotalAmount, discountAmount: 0, deliveryAmount: renewal.deliveryAmount, taxAmount: renewal.taxAmount, totalAmount: renewal.totalAmount, currency: "usd" },
      mode: "subscription_renewal", cadenceDays: subscription.cadence_days,
      statusUrl,
      message: "Your monthly renewal payment is confirmed. Delivery is not scheduled until the route team completes its review."
    }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${confirmationId}`),
    encryptText(JSON.stringify({
      template: "snooze-operator-new-order", email: env.OPERATIONS_EMAIL, orderReference,
      serviceZip: subscription.service_zip, itemCount: renewal.items.reduce((sum, item) => sum + Number(item.quantity), 0),
      totalAmount: renewal.totalAmount, currency: "usd", mode: "subscription_renewal", operationsUrl
    }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${operatorId}`)
  ]);
  const nextChargeAt = renewal.providerState.nextChargeAt;
  const statements = [
    env.DB.prepare(`
      INSERT INTO subscription_renewal_claims (
        provider_invoice_ref, subscription_id, event_id, provider_payment_ref, amount_total, currency,
        refunded_amount, financial_status, status, claimed_at
      ) VALUES (?, ?, ?, ?, ?, 'usd', 0, 'paid', 'processing', ?)
    `).bind(invoiceRef, subscription.id, event.id, paymentRef, renewal.totalAmount, now),
    env.DB.prepare(`
      INSERT INTO orders (
        id, checkout_id, subscription_id, payment_provider, provider_payment_ref, provider_invoice_ref,
        recipient_name_cipher, recipient_name_iv, customer_email_cipher, customer_email_iv,
        customer_phone_cipher, customer_phone_iv, delivery_address_cipher, delivery_address_iv, pii_key_version,
        service_zip, age_verification_ref, source_retail_location_id, status,
        payment_amount_authority, subtotal_amount, discount_amount, delivery_amount, tax_amount, total_amount, currency,
        privacy_policy_version, terms_version, created_at, updated_at, retention_delete_at
      ) VALUES (?, NULL, ?, 'stripe', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'paid_pending_review', 'provider_reported', ?, 0, ?, ?, ?, 'usd', ?, ?, ?, ?, ?)
    `).bind(
      orderId, subscription.id, paymentRef, invoiceRef, nameEncrypted.cipher, nameEncrypted.iv,
      emailEncrypted.cipher, emailEncrypted.iv, phoneEncrypted.cipher, phoneEncrypted.iv,
      addressEncrypted.cipher, addressEncrypted.iv, Number(env.PII_KEY_VERSION || 1), subscription.service_zip,
      subscription.age_verification_ref, subscription.source_retail_location_id,
      renewal.subtotalAmount, renewal.deliveryAmount, renewal.taxAmount, renewal.totalAmount,
      subscription.privacy_policy_version, subscription.terms_version, now, now, now + RETENTION_MS
    ),
    env.DB.prepare(`
      INSERT INTO order_status_tokens (id, order_id, token_hash, purpose, issued_at, expires_at)
      VALUES (?, ?, ?, 'email', ?, ?)
    `).bind(statusTokenId, orderId, statusTokenHash, now, statusTokenExpiresAt),
    env.DB.prepare(`
      INSERT INTO deliveries (
        id, order_id, invoice_number, order_received_at, status, delivery_address_cipher, delivery_address_iv,
        pii_key_version, created_at, updated_at, retention_delete_at
      ) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?)
    `).bind(crypto.randomUUID(), orderId, orderReference, now, addressEncrypted.cipher, addressEncrypted.iv, Number(env.PII_KEY_VERSION || 1), now, now, now + RETENTION_MS),
    env.DB.prepare("UPDATE subscriptions SET last_invoice_ref = ?, status = ?, next_charge_at = ?, cancel_at = ?, updated_at = ? WHERE id = ?")
      .bind(invoiceRef, renewal.providerState.status, nextChargeAt, renewal.providerState.cancelAt, now, subscription.id),
    env.DB.prepare("UPDATE payment_events SET status = 'processed', processed_at = ?, error_code = NULL WHERE provider = 'stripe' AND event_id = ?")
      .bind(now, event.id),
    env.DB.prepare("INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at) VALUES (?, 'payment:webhook', 'subscription.renewal_order_created', 'order', ?, ?, ?)")
      .bind(crypto.randomUUID(), orderId, JSON.stringify({ subscriptionId: subscription.id, invoiceRef, eventId: event.id }), now),
    outboxInsert(env, confirmationId, orderId, "order_confirmation", confirmation, now),
    outboxInsert(env, operatorId, orderId, "operator_new_order", operator, now)
  ];
  for (const item of renewal.allocations) {
    statements.push(
      env.DB.prepare(`
        INSERT INTO subscription_inventory_allocations (order_id, provider_invoice_ref, lot_id, sku, quantity, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `).bind(orderId, invoiceRef, item.lotId, item.sku, item.quantity, now),
      env.DB.prepare(`
        INSERT INTO order_items (order_id, sku, product_name, quantity, unit_amount, lot_id)
        VALUES (?, ?, ?, ?, ?, ?)
      `).bind(orderId, item.sku, item.product_name, item.quantity, item.unit_amount, item.lotId)
    );
  }
  statements.push(
    env.DB.prepare("UPDATE subscription_renewal_claims SET status = 'fulfilled', processed_at = ? WHERE provider_invoice_ref = ? AND status = 'processing'")
      .bind(now, invoiceRef)
  );
  await env.DB.batch(statements);
  return [confirmationId, operatorId];
}

async function markRenewalPaidException(subscription, invoice, eventId, value, env) {
  const now = Date.now();
  const code = boundedCode(value);
  const invoiceRef = String(invoice.id || "");
  const paymentRef = stripeRef(invoice.payment_intent, "pi");
  const amountTotal = Number(invoice.total);
  if (!paymentRef || invoice.currency !== "usd" || !Number.isSafeInteger(amountTotal) || amountTotal < 0) {
    throw codedError("renewal_exception_payment_identity_missing");
  }
  const pausedSubscription = await paymentAdapter(env).pauseSubscriptionCollection({
    subscriptionRef: subscription.provider_subscription_ref,
    idempotencyKey: `renewal-paid-exception:${invoiceRef}`
  });
  const pausedState = providerSubscriptionState(
    pausedSubscription,
    subscription.provider_subscription_ref,
    subscription.provider_customer_ref,
    env
  );
  if (pausedState.status !== "paused") throw codedError("subscription_pause_unconfirmed");
  const orderId = crypto.randomUUID();
  const orderReference = publicOrderReference(orderId);
  const key = piiKeyForVersion(env, subscription.pii_key_version);
  const [recipientName, email, phone, addressText] = await Promise.all([
    decryptText(subscription.recipient_name_cipher, subscription.recipient_name_iv, key, `subscription:${subscription.id}:recipient-name`),
    decryptText(subscription.customer_email_cipher, subscription.customer_email_iv, key, `subscription:${subscription.id}:email`),
    decryptText(subscription.customer_phone_cipher, subscription.customer_phone_iv, key, `subscription:${subscription.id}:phone`),
    decryptText(subscription.delivery_address_cipher, subscription.delivery_address_iv, key, `subscription:${subscription.id}:address`)
  ]);
  const [nameEncrypted, emailEncrypted, phoneEncrypted, addressEncrypted] = await Promise.all([
    encryptText(recipientName, env.PII_ENCRYPTION_KEY, `order:${orderId}:recipient-name`),
    encryptText(email, env.PII_ENCRYPTION_KEY, `order:${orderId}:email`),
    encryptText(phone, env.PII_ENCRYPTION_KEY, `order:${orderId}:phone`),
    encryptText(addressText, env.PII_ENCRYPTION_KEY, `order:${orderId}:address`)
  ]);
  const operatorOutboxId = crypto.randomUUID();
  const customerOutboxId = crypto.randomUUID();
  const statusToken = `ost_${randomToken()}`;
  const statusTokenId = crypto.randomUUID();
  const statusTokenExpiresAt = now + ORDER_STATUS_TOKEN_TTL_MS;
  const statusUrl = `${new URL(env.PUBLIC_ORIGIN).origin}/order-confirmation.html?ref=${encodeURIComponent(orderReference)}#token=${encodeURIComponent(statusToken)}`;
  const [operatorPayload, customerPayload] = await Promise.all([
    encryptText(JSON.stringify({
    template: "snooze-operator-paid-exception", email: env.OPERATIONS_EMAIL,
    checkoutReference: publicSubscriptionReference(subscription.id), orderReference, invoiceRef, eventId, code,
    operationsUrl: `${new URL(env.PUBLIC_ORIGIN).origin}/ops.html`
    }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${operatorOutboxId}`),
    encryptText(JSON.stringify({
      template: "snooze-order-paid-exception",
      email,
      orderReference,
      statusUrl,
      paymentStatus: "paid_exception",
      message: "Your monthly renewal charge requires manual review. Collection is paused and no delivery is scheduled. Do not pay again; use this secure link for the case status."
    }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${customerOutboxId}`)
  ]);
  await env.DB.batch([
    env.DB.prepare(`
      INSERT INTO subscription_renewal_claims (
        provider_invoice_ref, subscription_id, event_id, provider_payment_ref, amount_total, currency,
        refunded_amount, financial_status, status, error_code, claimed_at, processed_at
      ) VALUES (?, ?, ?, ?, ?, 'usd', 0, 'paid', 'paid_exception', ?, ?, ?)
      ON CONFLICT(provider_invoice_ref) DO NOTHING
    `).bind(invoiceRef, subscription.id, eventId, paymentRef, amountTotal, code, now, now),
    env.DB.prepare(`
      INSERT INTO orders (
        id, checkout_id, subscription_id, payment_provider, provider_payment_ref, provider_invoice_ref,
        recipient_name_cipher, recipient_name_iv, customer_email_cipher, customer_email_iv,
        customer_phone_cipher, customer_phone_iv, delivery_address_cipher, delivery_address_iv, pii_key_version,
        service_zip, age_verification_ref, source_retail_location_id, status, payment_amount_authority,
        payment_breakdown_authority,
        subtotal_amount, discount_amount, delivery_amount, tax_amount, total_amount, currency,
        privacy_policy_version, terms_version, created_at, updated_at, retention_delete_at
      ) VALUES (?, NULL, ?, 'stripe', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'paid_exception', 'provider_reported', 'unavailable', ?, 0, 0, 0, ?, 'usd', ?, ?, ?, ?, ?)
    `).bind(
      orderId, subscription.id, paymentRef, invoiceRef,
      nameEncrypted.cipher, nameEncrypted.iv, emailEncrypted.cipher, emailEncrypted.iv,
      phoneEncrypted.cipher, phoneEncrypted.iv, addressEncrypted.cipher, addressEncrypted.iv,
      Number(env.PII_KEY_VERSION || 1), subscription.service_zip, subscription.age_verification_ref,
      subscription.source_retail_location_id, amountTotal, amountTotal,
      subscription.privacy_policy_version, subscription.terms_version, now, now, now + RETENTION_MS
    ),
    env.DB.prepare(`
      INSERT INTO order_status_tokens (id, order_id, token_hash, purpose, issued_at, expires_at)
      VALUES (?, ?, ?, 'email', ?, ?)
    `).bind(statusTokenId, orderId, await sha256(statusToken), now, statusTokenExpiresAt),
    env.DB.prepare(`
      INSERT INTO deliveries (
        id, order_id, invoice_number, order_received_at, status, failed_reason,
        delivery_address_cipher, delivery_address_iv, pii_key_version, created_at, updated_at, retention_delete_at
      ) VALUES (?, ?, ?, ?, 'cancelled', ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      crypto.randomUUID(), orderId, orderReference, now, code,
      addressEncrypted.cipher, addressEncrypted.iv, Number(env.PII_KEY_VERSION || 1), now, now, now + RETENTION_MS
    ),
    env.DB.prepare("UPDATE subscriptions SET status = 'paused', next_charge_at = NULL, updated_at = ? WHERE id = ?")
      .bind(now, subscription.id),
    env.DB.prepare("UPDATE payment_events SET status = 'processed', processed_at = ?, error_code = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind(now, code, eventId),
    env.DB.prepare("INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at) VALUES (?, 'payment:webhook', 'subscription.renewal_paid_exception', 'subscription', ?, ?, ?)")
      .bind(crypto.randomUUID(), subscription.id, JSON.stringify({ invoiceRef, eventId, code, collectionPaused: true, orderId }), now),
    env.DB.prepare("INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at) VALUES (?, 'payment:webhook', 'order.paid_exception', 'order', ?, ?, ?)")
      .bind(crypto.randomUUID(), orderId, JSON.stringify({ subscriptionId: subscription.id, invoiceRef, eventId, code, collectionPaused: true, deliveryStatus: "cancelled" }), now),
    outboxInsert(env, operatorOutboxId, invoiceRef, "operator_paid_exception", operatorPayload, now),
    outboxInsert(env, customerOutboxId, orderId, "order_confirmation", customerPayload, now)
  ]);
  return [operatorOutboxId, customerOutboxId];
}

async function findSubscriptionByToken(token, env) {
  const hash = await sha256(token);
  const now = Date.now();
  const subscription = await env.DB.prepare(`
    SELECT id, provider_customer_ref, status, cadence_days, next_charge_at, cancel_at
    FROM subscriptions
    WHERE manage_token_hash = ? AND manage_token_revoked_at IS NULL AND manage_token_expires_at > ?
  `).bind(hash, now).first();
  if (!subscription) throw httpError(404, "subscription_not_found", "That subscription link is invalid or expired.");
  await env.DB.prepare("UPDATE subscriptions SET manage_token_last_used_at = ?, updated_at = ? WHERE id = ?")
    .bind(now, now, subscription.id).run();
  return subscription;
}

function validateInvoiceLines(invoice, items, zone) {
  const expected = new Map(items.map((item) => [item.price_ref, Number(item.quantity)]));
  expected.set(zone.subscription_delivery_price_ref, 1);
  const actual = new Map();
  for (const line of invoice.lines?.data || []) {
    const priceRef = stripePriceRef(line);
    if (!priceRef) throw codedError("subscription_invoice_line_invalid");
    actual.set(priceRef, (actual.get(priceRef) || 0) + Number(line.quantity || 0));
  }
  if (JSON.stringify([...actual.entries()].sort()) !== JSON.stringify([...expected.entries()].sort())) {
    throw codedError("subscription_invoice_manifest_mismatch");
  }
}

function stripePriceRef(line) {
  const raw = typeof line.price === "string" ? line.price : line.price?.id || line.pricing?.price_details?.price;
  const value = typeof raw === "string" ? raw : raw?.id;
  return /^price_[A-Za-z0-9]+$/.test(String(value || "")) ? String(value) : null;
}

function stripeRef(value, prefix) {
  const ref = typeof value === "string" ? value : value?.id;
  return new RegExp(`^${prefix}_[A-Za-z0-9]+$`).test(String(ref || "")) ? String(ref) : null;
}

function outboxInsert(env, id, subjectRef, kind, encrypted, now) {
  return env.DB.prepare(`
    INSERT INTO commerce_outbox (
      id, subject_ref, kind, payload_cipher, payload_iv, pii_key_version,
      status, attempts, next_attempt_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?)
  `).bind(id, subjectRef, kind, encrypted.cipher, encrypted.iv, Number(env.PII_KEY_VERSION || 1), now, now);
}

async function markPaymentEventProcessed(eventId, env, errorCode = null) {
  await env.DB.prepare("UPDATE payment_events SET status = 'processed', processed_at = ?, error_code = ? WHERE provider = 'stripe' AND event_id = ?")
    .bind(Date.now(), errorCode, eventId).run();
}

async function markPaymentEventIgnored(eventId, env, errorCode) {
  await env.DB.prepare("UPDATE payment_events SET status = 'ignored', processed_at = ?, error_code = ? WHERE provider = 'stripe' AND event_id = ?")
    .bind(Date.now(), boundedCode(errorCode), eventId).run();
}

function providerSubscriptionState(object, expectedSubscriptionRef, expectedCustomerRef, env) {
  if (
    object?.id !== expectedSubscriptionRef || stripeRef(object?.customer, "cus") !== expectedCustomerRef ||
    Boolean(object?.livemode) !== (env.PAYMENT_EXPECT_LIVEMODE === "true")
  ) throw codedError("subscription_provider_identity_mismatch");
  const status = mapSubscriptionStatus(object.status, object.pause_collection);
  const itemPeriodEnd = Array.isArray(object.items?.data)
    ? object.items.data.reduce((latest, item) => Math.max(latest, numberSecondsToMs(item.current_period_end) || 0), 0)
    : 0;
  const periodEnd = numberSecondsToMs(object.current_period_end) || itemPeriodEnd || null;
  const cancelAt = numberSecondsToMs(object.cancel_at) || (object.cancel_at_period_end ? periodEnd : null);
  return {
    status,
    cancelAt,
    nextChargeAt: status === "active" && !cancelAt ? periodEnd : null
  };
}

function mapSubscriptionStatus(status, pauseCollection) {
  if (status === "canceled") return "cancelled";
  if (pauseCollection && ["void", "keep_as_draft", "mark_uncollectible"].includes(pauseCollection.behavior)) return "paused";
  if (["active", "trialing"].includes(status)) return "active";
  if (status === "paused") return "paused";
  if (["past_due", "unpaid", "incomplete"].includes(status)) return "past_due";
  return "ended";
}

function validateManageToken(value) {
  const token = String(value || "");
  if (!/^[A-Za-z0-9_-]{40,100}$/.test(token)) throw httpError(400, "invalid_subscription_token", "That subscription link is invalid.");
  return token;
}

function numberSecondsToMs(value) {
  const number = Number(value);
  return Number.isFinite(number) && number > 0 ? Math.trunc(number * 1000) : null;
}

function invoicePeriodEnd(invoice) {
  return invoice.lines?.data?.reduce(
    (latest, line) => Math.max(latest, numberSecondsToMs(line.period?.end) || 0),
    0
  ) || null;
}

function sumAmounts(values) {
  return Array.isArray(values) ? values.reduce((sum, item) => sum + Number(item?.amount || 0), 0) : 0;
}

function publicOrderReference(id) {
  return `SS-${String(id).replace(/-/g, "").slice(0, 12).toUpperCase()}`;
}

function publicSubscriptionReference(id) {
  return `MONTHLY-${String(id).replace(/-/g, "").slice(0, 10).toUpperCase()}`;
}

function boundedCode(value) {
  return String(value || "unknown").replace(/[^A-Za-z0-9._:-]/g, "_").slice(0, 100);
}

function codedError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}
