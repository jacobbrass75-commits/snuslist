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
const RENEWAL_DISPATCH_LEASE_MS = 5 * 60 * 1000;
const RENEWAL_PAY_SAFETY_MS = 5 * 60 * 1000;
const RENEWAL_DISCOVERY_LOOKAHEAD_MS = 15 * 60 * 1000;
const RENEWAL_PERIOD_GRACE_MS = 24 * 60 * 60 * 1000;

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
    returnUrl: `${origin}/subscription.html`
  });
  return jsonResponse({ url: portal.url }, 201);
}

export async function prepareSubscriptionRenewal(event, env) {
  const invoiceRef = String(event.data.object.id || "");
  if (!/^in_[A-Za-z0-9]+$/.test(invoiceRef)) throw codedError("subscription_invoice_invalid");
  const adapter = paymentAdapter(env);
  let invoice = await adapter.retrieveInvoice(invoiceRef);
  if (invoice.billing_reason !== "subscription_cycle") {
    await markPaymentEventIgnored(event.id, env, `invoice_billing_reason_${boundedCode(invoice.billing_reason || "missing")}`);
    return [];
  }
  const identity = invoiceIdentity(invoice, invoiceRef, env);
  const subscription = await loadSubscription(identity.subscriptionRef, identity.customerRef, env);
  let attempt = await env.DB.prepare("SELECT * FROM subscription_renewal_attempts WHERE provider_invoice_ref = ?")
    .bind(invoiceRef).first();
  const [settings, providerSubscription] = await Promise.all([
    env.DB.prepare("SELECT commerce_paused FROM site_settings WHERE id = 1").first(),
    adapter.retrieveSubscription(identity.subscriptionRef)
  ]);
  const providerState = providerSubscriptionState(providerSubscription, identity.subscriptionRef, identity.customerRef, env);
  const collectionReady = env.LIVE_CHECKOUT_ENABLED === "true" && env.SUBSCRIPTIONS_ENABLED === "true"
    && Number(settings?.commerce_paused) === 0 && subscription?.status === "active"
    && Number(subscription?.collection_guarded) === 1
    && !subscription?.cancel_at && providerState.status === "active" && providerState.collectionGuarded
    && !providerState.cancelAt;
  if (!collectionReady) {
    if (invoice.paid === true && invoice.status === "paid") return fulfillSubscriptionRenewal(event, env);
    if (!attempt && subscription) {
      await recordBlockedRenewalAttempt(subscription, invoice, event.id, "subscription_renewal_dispatch_disabled", env);
      attempt = await env.DB.prepare("SELECT * FROM subscription_renewal_attempts WHERE provider_invoice_ref = ?").bind(invoiceRef).first();
    }
    if (attempt) await cancelRenewalAttempt(attempt, invoice, event.id, adapter, env, "subscription_renewal_dispatch_disabled");
    else await cancelUnclaimedRenewalInvoice(invoice, event.id, adapter, env, "subscription_renewal_dispatch_disabled");
    return [];
  }
  if (!attempt) {
    if (!["draft", "open"].includes(invoice.status) || invoice.auto_advance !== false || invoice.paid === true) {
      throw codedError("subscription_invoice_not_guarded_draft");
    }
    let hold;
    try {
      hold = await loadRenewalHoldPlan(subscription, invoice, env);
      await reserveRenewalCapacity(subscription, invoice, event.id, hold, env);
    } catch (error) {
      const planningError = /route_compliance_evidence_unavailable/i.test(String(error?.message || error))
        ? codedError("subscription_route_capacity_unavailable")
        : error;
      if (!isRenewalPlanningBlock(planningError)) throw planningError;
      await recordBlockedRenewalAttempt(subscription, invoice, event.id, planningError.code, env);
      attempt = await env.DB.prepare("SELECT * FROM subscription_renewal_attempts WHERE provider_invoice_ref = ?").bind(invoiceRef).first();
      await cancelRenewalAttempt(attempt, invoice, event.id, adapter, env, planningError.code);
      return [];
    }
    attempt = await env.DB.prepare("SELECT * FROM subscription_renewal_attempts WHERE provider_invoice_ref = ?")
      .bind(invoiceRef).first();
  }
  if (!attempt || attempt.subscription_id !== subscription.id) throw codedError("subscription_renewal_attempt_invalid");
  if (attempt.status === "blocked") {
    if (attempt.last_error_code === "subscription_pay_provider_indeterminate" && await renewalRouteHoldIsPayable(attempt, env)) {
      throw codedError("subscription_renewal_provider_reconciliation_pending");
    }
    await cancelRenewalAttempt(attempt, invoice, event.id, adapter, env, attempt.last_error_code || "subscription_renewal_blocked");
    return [];
  }
  invoice = await dispatchRenewalPayment(attempt, subscription, invoice, event.id, adapter, env);
  if (invoice?.paid === true && invoice.status === "paid") return fulfillSubscriptionRenewal(event, env);
  return [];
}

export async function discoverSubscriptionRenewalInvoices(env, limit = 10) {
  const now = Date.now();
  const subscriptions = await env.DB.prepare(`
    SELECT * FROM subscriptions
    WHERE payment_provider = 'stripe' AND status = 'active' AND collection_guarded = 1
      AND cancel_at IS NULL
      AND (next_charge_at IS NULL OR next_charge_at <= ?)
    ORDER BY COALESCE(renewal_scan_at, 0), COALESCE(next_charge_at, 0), id LIMIT ?
  `).bind(now + RENEWAL_DISCOVERY_LOOKAHEAD_MS, Math.max(1, Math.min(10, Number(limit) || 10))).all();
  if (!(subscriptions.results || []).length) return { attempted: 0, failures: 0, outboxIds: [] };
  const adapter = paymentAdapter(env);
  const outboxIds = [];
  let attempted = 0;
  let failures = 0;
  for (const subscription of subscriptions.results || []) {
    try {
      const invoices = await adapter.listDraftSubscriptionInvoices({
        subscriptionRef: subscription.provider_subscription_ref,
        customerRef: subscription.provider_customer_ref
      });
      for (const listed of invoices) {
        attempted += 1;
        outboxIds.push(...await prepareSubscriptionRenewal({
          id: `discovery:${listed.id}`,
          type: "invoice.discovery",
          data: { object: { id: listed.id } }
        }, env));
      }
    } catch (error) {
      failures += 1;
      console.error("subscription_renewal_discovery_failed", subscription.id, error?.code || error?.message || error);
    } finally {
      await env.DB.prepare("UPDATE subscriptions SET renewal_scan_at = ? WHERE id = ?")
        .bind(Date.now(), subscription.id).run();
    }
  }
  return { attempted, failures, outboxIds };
}

export async function reconcileSubscriptionRenewalVoid(event, env) {
  const invoiceRef = String(event.data.object.id || "");
  if (!/^in_[A-Za-z0-9]+$/.test(invoiceRef)) throw codedError("subscription_invoice_invalid");
  const invoice = await paymentAdapter(env).retrieveInvoice(invoiceRef);
  if (invoice.billing_reason !== "subscription_cycle") {
    await markPaymentEventIgnored(event.id, env, `invoice_billing_reason_${boundedCode(invoice.billing_reason || "missing")}`);
    return [];
  }
  invoiceIdentity(invoice, invoiceRef, env);
  if (invoice.status !== "void" || invoice.paid === true) throw codedError("subscription_invoice_void_unconfirmed");
  const attempt = await env.DB.prepare("SELECT * FROM subscription_renewal_attempts WHERE provider_invoice_ref = ?")
    .bind(invoiceRef).first();
  if (!attempt) {
    await markPaymentEventIgnored(event.id, env, "renewal_attempt_missing_for_void");
    return [];
  }
  await releaseVoidedRenewal(attempt, event.id, env);
  return [];
}

export async function reconcileSubscriptionRenewalAttempts(env, limit = 6) {
  const now = Date.now();
  const rows = await env.DB.prepare(`
    SELECT * FROM subscription_renewal_attempts
    WHERE status IN ('held', 'finalize_dispatching', 'finalized', 'pay_dispatching', 'paid', 'void_dispatching', 'blocked')
      AND (lease_until IS NULL OR lease_until <= ? OR status IN ('paid', 'void_dispatching'))
    ORDER BY CASE status WHEN 'paid' THEN 0 WHEN 'void_dispatching' THEN 1 ELSE 2 END, updated_at, id LIMIT ?
  `).bind(now, Math.max(1, Math.min(20, Number(limit) || 6))).all();
  if (!(rows.results || []).length) return { attempted: 0, failures: 0, outboxIds: [] };
  const adapter = paymentAdapter(env);
  const outboxIds = [];
  let failures = 0;
  for (const attempt of rows.results || []) {
    const event = { id: `maintenance:${attempt.id}`, data: { object: { id: attempt.provider_invoice_ref } } };
    try {
      const invoice = await adapter.retrieveInvoice(attempt.provider_invoice_ref);
      const identity = invoiceIdentity(invoice, attempt.provider_invoice_ref, env);
      const subscription = await loadSubscription(identity.subscriptionRef, identity.customerRef, env);
      if (!subscription || subscription.id !== attempt.subscription_id) throw codedError("subscription_renewal_attempt_invalid");
      if (invoice.status === "void") {
        await releaseVoidedRenewal(attempt, event.id, env);
      } else if (invoice.paid === true && invoice.status === "paid") {
        outboxIds.push(...await fulfillSubscriptionRenewal(event, env));
      } else {
        const [settings, providerSubscription] = await Promise.all([
          env.DB.prepare("SELECT commerce_paused FROM site_settings WHERE id = 1").first(),
          adapter.retrieveSubscription(identity.subscriptionRef)
        ]);
        const providerState = providerSubscriptionState(providerSubscription, identity.subscriptionRef, identity.customerRef, env);
        const dispatchAllowed = env.LIVE_CHECKOUT_ENABLED === "true" && env.SUBSCRIPTIONS_ENABLED === "true"
          && Number(settings?.commerce_paused) === 0 && subscription.status === "active"
          && Number(subscription.collection_guarded) === 1
          && !subscription.cancel_at && providerState.status === "active" && providerState.collectionGuarded
          && !providerState.cancelAt;
        if (!dispatchAllowed) {
          await cancelRenewalAttempt(attempt, invoice, event.id, adapter, env, "subscription_renewal_dispatch_disabled");
          continue;
        }
        if (attempt.status === "blocked") {
          if (attempt.last_error_code === "subscription_pay_provider_indeterminate" && await renewalRouteHoldIsPayable(attempt, env)) {
            await env.DB.prepare(`
              UPDATE subscription_renewal_attempts SET lease_until = ?, updated_at = ?
              WHERE id = ? AND status = 'blocked' AND last_error_code = 'subscription_pay_provider_indeterminate'
            `).bind(Date.now() + 60_000, Date.now(), attempt.id).run();
            continue;
          }
          await cancelRenewalAttempt(attempt, invoice, event.id, adapter, env, attempt.last_error_code || "subscription_renewal_blocked");
          continue;
        }
        const updatedInvoice = await dispatchRenewalPayment(attempt, subscription, invoice, event.id, adapter, env);
        if (updatedInvoice?.paid === true) outboxIds.push(...await fulfillSubscriptionRenewal(event, env));
      }
    } catch (error) {
      failures += 1;
      console.error("subscription_renewal_reconciliation_failed", attempt.id, error?.code || error?.message || error);
    }
  }
  return { attempted: (rows.results || []).length, failures, outboxIds };
}

async function loadSubscription(subscriptionRef, customerRef, env) {
  return env.DB.prepare(`
    SELECT subscription.*, initial.privacy_policy_version, initial.terms_version
    FROM subscriptions subscription JOIN orders initial ON initial.id = subscription.order_id
    WHERE subscription.payment_provider = 'stripe' AND subscription.provider_subscription_ref = ?
      AND subscription.provider_customer_ref = ?
  `).bind(subscriptionRef, customerRef).first();
}

async function loadRenewalHoldPlan(subscription, invoice, env) {
  const now = Date.now();
  if (!policyReleaseVersionsMatch(subscription.privacy_policy_version, subscription.terms_version)) {
    throw codedError("subscription_controls_inactive");
  }
  const policyEvidenceRef = configuredPolicyEvidenceRef(env);
  if (!policyEvidenceRef) throw codedError("subscription_controls_inactive");
  const validThrough = now + OPERATING_HORIZON_MS;
  const requiredControls = [...REQUIRED_COMMERCE_CONTROLS, SUBSCRIPTION_CONTROL];
  const placeholders = requiredControls.map(() => "?").join(",");
  const [controls, zone, items, slots] = await Promise.all([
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
      JOIN current_catalog_authority authority ON authority.sku = sku.sku AND authority.review_id = sku.authority_review_id
      JOIN catalog_prices price ON price.sku = item.sku AND price.provider = 'stripe' AND price.mode = 'subscription' AND price.active = 1
      WHERE item.subscription_id = ? ORDER BY item.sku
    `).bind(subscription.id).all(),
    env.DB.prepare(`
      SELECT slot.* FROM delivery_route_slots slot
      JOIN delivery_zones route_zone ON route_zone.id = slot.zone_id
      JOIN retail_locations location ON location.id = route_zone.retail_location_id
      JOIN delivery_employee_eligibility_reviews employee ON employee.id = slot.employee_eligibility_id
      JOIN retail_location_authority_reviews license ON license.id = slot.retail_license_evidence_id
      JOIN retail_location_authority_reviews permit ON permit.id = slot.delivery_permit_evidence_id
      WHERE slot.zone_id = ? AND slot.status = 'open' AND slot.cutoff_at > ?
        AND slot.starts_at > ? AND slot.ends_at <= ?
        AND employee.employee_ref = slot.assigned_employee_ref AND employee.role IN ('owner', 'employee')
        AND employee.age_21_verified_at <= slot.starts_at
        AND employee.valid_from <= slot.starts_at AND employee.valid_through > slot.ends_at
        AND NOT EXISTS (SELECT 1 FROM delivery_employee_eligibility_revocations revoked
          WHERE revoked.eligibility_review_id = employee.id AND revoked.revoked_at <= slot.ends_at)
        AND license.retail_location_id = location.id AND license.authority_kind = 'retail_license'
        AND license.authority_ref = location.license_ref
        AND license.valid_from <= slot.starts_at AND license.valid_through > slot.ends_at
        AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
          WHERE revoked.authority_review_id = license.id AND revoked.revoked_at <= slot.ends_at)
        AND permit.retail_location_id = location.id AND permit.authority_kind = 'delivery_permit'
        AND permit.authority_ref = location.delivery_permit_ref
        AND permit.valid_from <= slot.starts_at AND permit.valid_through > slot.ends_at
        AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
          WHERE revoked.authority_review_id = permit.id AND revoked.revoked_at <= slot.ends_at)
        AND (SELECT COUNT(*) FROM delivery_route_reservations reservation
          WHERE reservation.slot_id = slot.id AND reservation.status IN ('held', 'confirmed')) < slot.stop_capacity
      ORDER BY slot.starts_at, slot.id LIMIT 12
    `).bind(subscription.delivery_zone_id, now + RENEWAL_DISPATCH_LEASE_MS, now, validThrough).all()
  ]);
  const approved = new Map((controls.results || []).map((row) => [row.control, row.evidence_ref]));
  if (!requiredControls.every((control) => {
    const evidence = String(approved.get(control) || "").trim();
    return control === "final_policies" ? evidence === policyEvidenceRef : evidence.length > 0;
  })) throw codedError("subscription_controls_inactive");
  if (!zone || !/^price_[A-Za-z0-9]+$/.test(String(zone.subscription_delivery_price_ref || ""))) {
    throw codedError("subscription_route_inactive");
  }
  const itemRows = items.results || [];
  if (!itemRows.length) throw codedError("subscription_items_missing");
  for (const item of itemRows) {
    if (
      Number(item.authority_review_expires_at) <= validThrough || Number(item.product_media_review_expires_at) <= validThrough ||
      item.current_price_ref !== item.price_ref || Number(item.current_unit_amount) !== Number(item.unit_amount) ||
      !String(item.marketing_authority_ref || "").trim() || String(item.product_media_ref || "").trim().length < 8 ||
      !String(item.distributor_sku || "").trim()
    ) throw codedError("subscription_catalog_changed");
  }
  validateInvoiceLines(invoice, itemRows, zone);
  const bounds = invoicePeriodBounds(invoice);
  if (bounds.start < now - RENEWAL_PERIOD_GRACE_MS || bounds.start > now + RENEWAL_PERIOD_GRACE_MS || bounds.end <= now) {
    throw codedError("subscription_invoice_period_outside_service_window");
  }
  const eligibleEmployees = new Set(deliveryEmployeeRefs(env));
  const routeSlot = (slots.results || []).find((slot) => eligibleEmployees.has(slot.assigned_employee_ref));
  if (!routeSlot) throw codedError("subscription_route_capacity_unavailable");

  const allocations = [];
  for (const item of itemRows) {
    const lots = await env.DB.prepare(`
      SELECT id, quantity_available FROM inventory_lots
      WHERE sku = ? AND quantity_available > 0
        AND EXISTS (SELECT 1 FROM inventory_lot_receipts receipt WHERE receipt.lot_id = inventory_lots.id)
        AND length(trim(supplier_invoice_ref)) >= 8 AND length(trim(lot_code)) >= 2
        AND expires_at IS NOT NULL AND expires_at > ?
      ORDER BY expires_at, received_at, id
    `).bind(item.sku, routeSlot.ends_at).all();
    let remaining = Number(item.quantity);
    for (const lot of lots.results || []) {
      if (remaining <= 0) break;
      const quantity = Math.min(remaining, Number(lot.quantity_available));
      if (quantity > 0) allocations.push({ lotId: lot.id, sku: item.sku, quantity });
      remaining -= quantity;
    }
    if (remaining > 0) throw codedError("subscription_inventory_unavailable");
  }
  const subtotalAmount = itemRows.reduce((sum, item) => sum + Number(item.unit_amount) * Number(item.quantity), 0);
  const deliveryAmount = Number(zone.delivery_fee_amount);
  const manifest = {
    items: itemRows.map((item) => ({ sku: item.sku, quantity: Number(item.quantity), unitAmount: Number(item.unit_amount), priceRef: item.price_ref })),
    delivery: { amount: deliveryAmount, priceRef: zone.subscription_delivery_price_ref },
    billingPeriodStart: bounds.start,
    billingPeriodEnd: bounds.end
  };
  return {
    items: itemRows,
    allocations,
    routeSlot,
    policyEvidenceRef,
    manifestDigest: await sha256(JSON.stringify(manifest)),
    billingPeriodStart: bounds.start,
    billingPeriodEnd: bounds.end,
    subtotalAmount,
    deliveryAmount
  };
}

async function reserveRenewalCapacity(subscription, invoice, eventId, hold, env) {
  const now = Date.now();
  const attemptId = crypto.randomUUID();
  const baseKey = `renewal:${invoice.id}`;
  const statements = [
    env.DB.prepare(`
      INSERT INTO subscription_renewal_attempts (
        id, provider_invoice_ref, subscription_id, created_event_id, billing_period_start, billing_period_end,
        route_slot_id, policy_evidence_ref, manifest_digest, subtotal_amount, delivery_amount, amount_total,
        currency, provider_payment_ref, status, finalize_idempotency_key, pay_idempotency_key,
        void_idempotency_key, lease_until, attempts, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'usd', NULL, 'planning', ?, ?, ?, NULL, 0, ?, ?)
    `).bind(
      attemptId, invoice.id, subscription.id, eventId, hold.billingPeriodStart, hold.billingPeriodEnd,
      hold.routeSlot.id, hold.policyEvidenceRef, hold.manifestDigest, hold.subtotalAmount, hold.deliveryAmount,
      `${baseKey}:finalize`, `${baseKey}:pay`, `${baseKey}:void`, now, now
    )
  ];
  for (const allocation of hold.allocations) {
    statements.push(env.DB.prepare(`
      INSERT INTO subscription_renewal_inventory_reservations (
        id, renewal_attempt_id, lot_id, sku, quantity, status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'reserved', ?, ?)
    `).bind(crypto.randomUUID(), attemptId, allocation.lotId, allocation.sku, allocation.quantity, now, now));
  }
  statements.push(
    env.DB.prepare(`
      INSERT INTO delivery_route_reservations (
        id, slot_id, checkout_id, renewal_attempt_id, order_id, delivery_id,
        status, hold_expires_at, created_at, updated_at
      ) VALUES (?, ?, NULL, ?, NULL, NULL, 'held', ?, ?, ?)
    `).bind(crypto.randomUUID(), hold.routeSlot.id, attemptId, hold.routeSlot.cutoff_at, now, now),
    env.DB.prepare("UPDATE subscription_renewal_attempts SET status = 'held', updated_at = ? WHERE id = ? AND status = 'planning'")
      .bind(now, attemptId),
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      VALUES (?, 'payment:webhook', 'subscription.renewal_capacity_held', 'subscription', ?, ?, ?)
    `).bind(crypto.randomUUID(), subscription.id, JSON.stringify({ invoiceRef: invoice.id, attemptId, routeSlotId: hold.routeSlot.id }), now)
  );
  await env.DB.batch(statements);
}

async function recordBlockedRenewalAttempt(subscription, invoice, eventId, reason, env) {
  const existing = await env.DB.prepare("SELECT id FROM subscription_renewal_attempts WHERE provider_invoice_ref = ?")
    .bind(invoice.id).first();
  if (existing) return;
  const now = Date.now();
  let bounds;
  try {
    bounds = invoicePeriodBounds(invoice);
  } catch {
    const fallbackStart = numberSecondsToMs(invoice.created) || now;
    bounds = { start: fallbackStart, end: fallbackStart + 1 };
  }
  const attemptId = crypto.randomUUID();
  const code = boundedCode(reason);
  const baseKey = `renewal:${invoice.id}`;
  const digest = await sha256(JSON.stringify({
    invoiceRef: invoice.id,
    subscriptionId: subscription.id,
    billingPeriodStart: bounds.start,
    billingPeriodEnd: bounds.end,
    blocked: code
  }));
  try {
    await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO subscription_renewal_attempts (
          id, provider_invoice_ref, subscription_id, created_event_id, billing_period_start, billing_period_end,
          route_slot_id, policy_evidence_ref, manifest_digest, subtotal_amount, delivery_amount, amount_total,
          currency, provider_payment_ref, status, finalize_idempotency_key, pay_idempotency_key,
          void_idempotency_key, lease_until, attempts, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, 0, 0, NULL, 'usd', NULL, 'planning', ?, ?, ?, NULL, 0, ?, ?)
      `).bind(
        attemptId, invoice.id, subscription.id, eventId, bounds.start, bounds.end,
        configuredPolicyEvidenceRef(env) || `blocked:${code}`, digest,
        `${baseKey}:finalize`, `${baseKey}:pay`, `${baseKey}:void`, now, now
      ),
      env.DB.prepare(`
        UPDATE subscription_renewal_attempts SET status = 'blocked', last_error_code = ?, updated_at = ?
        WHERE id = ? AND status = 'planning'
      `).bind(code, now, attemptId)
    ]);
  } catch (error) {
    if (!await env.DB.prepare("SELECT id FROM subscription_renewal_attempts WHERE provider_invoice_ref = ?").bind(invoice.id).first()) throw error;
  }
}

async function cancelRenewalAttempt(attempt, invoice, eventId, adapter, env, reason) {
  if (!attempt) throw codedError("subscription_renewal_attempt_invalid");
  if (invoice.paid === true || invoice.status === "paid" || ["paid", "materializing", "fulfilled", "paid_exception"].includes(attempt.status)) {
    throw codedError("subscription_paid_invoice_cannot_release");
  }
  if (invoice.status === "void") {
    await releaseVoidedRenewal(attempt, eventId, env);
    return;
  }
  let current = attempt;
  if (current.status !== "blocked") {
    current = await setRenewalAttemptState(current, [current.status], "blocked", env, {
      incrementAttempts: true,
      errorCode: reason
    });
  } else {
    current = await setRenewalAttemptState(current, ["blocked"], "blocked", env, {
      incrementAttempts: true,
      errorCode: reason
    });
  }
  const sequence = Number(current.attempts);
  let authoritative = invoice;
  try {
    if (authoritative.status === "draft") {
      authoritative = await adapter.finalizeInvoice({
        invoiceRef: current.provider_invoice_ref,
        idempotencyKey: `renewal:${current.provider_invoice_ref}:cancel-${sequence}:finalize`
      });
    }
    if (authoritative.status === "open") {
      current = await setRenewalAttemptState(current, ["blocked"], "void_dispatching", env, { errorCode: reason });
      authoritative = await adapter.voidInvoice({
        invoiceRef: current.provider_invoice_ref,
        idempotencyKey: `renewal:${current.provider_invoice_ref}:cancel-${sequence}:void`
      });
    }
  } catch (error) {
    if (error?.cachedFailure && current.status === "void_dispatching") {
      await setRenewalAttemptState(current, ["void_dispatching"], "blocked", env, {
        errorCode: "subscription_cancel_provider_indeterminate"
      });
    }
    throw error;
  }
  if (authoritative.status !== "void" || authoritative.paid === true) {
    throw codedError("subscription_invoice_void_unconfirmed");
  }
  await releaseVoidedRenewal(current, eventId, env);
}

async function cancelUnclaimedRenewalInvoice(invoice, eventId, adapter, env, reason) {
  if (invoice.paid === true || invoice.status === "paid") throw codedError("subscription_paid_invoice_cannot_release");
  let authoritative = invoice;
  if (authoritative.status === "draft") {
    authoritative = await adapter.finalizeInvoice({
      invoiceRef: invoice.id,
      idempotencyKey: `renewal:${invoice.id}:unclaimed:finalize`
    });
  }
  if (authoritative.status === "open") {
    authoritative = await adapter.voidInvoice({
      invoiceRef: invoice.id,
      idempotencyKey: `renewal:${invoice.id}:unclaimed:void`
    });
  }
  if (authoritative.status !== "void" || authoritative.paid === true) throw codedError("subscription_invoice_void_unconfirmed");
  await markPaymentEventProcessed(eventId, env, boundedCode(reason || "renewal_unclaimed_voided"));
}

async function dispatchRenewalPayment(attempt, subscription, invoice, eventId, adapter, env) {
  let current = attempt;
  let authoritative = invoice;
  for (let step = 0; step < 6; step += 1) {
    if (["fulfilled", "paid_exception"].includes(current.status)) {
      await markPaymentEventProcessed(eventId, env, current.status === "paid_exception" ? "renewal_paid_exception" : null);
      return authoritative;
    }
    if (authoritative.status === "void") {
      await releaseVoidedRenewal(current, eventId, env);
      return authoritative;
    }
    if (authoritative.paid === true && authoritative.status === "paid") {
      const paymentRef = invoicePaymentReference(authoritative);
      const total = Number(authoritative.total);
      if (!paymentRef || !Number.isSafeInteger(total) || total < 0) throw codedError("subscription_payment_identity_missing");
      current = await advanceAttemptToPaid(current, paymentRef, total, env);
      return authoritative;
    }
    if (current.status === "void_dispatching") {
      try {
        authoritative = await adapter.voidInvoice({ invoiceRef: current.provider_invoice_ref, idempotencyKey: current.void_idempotency_key });
      } catch (error) {
        if (error?.cachedFailure) {
          await setRenewalAttemptState(current, ["void_dispatching"], "blocked", env, {
            errorCode: "subscription_void_provider_indeterminate"
          });
        }
        throw error;
      }
      continue;
    }
    if (authoritative.status === "draft") {
      if (authoritative.auto_advance !== false) throw codedError("subscription_invoice_auto_advance_enabled");
      if (["held", "blocked"].includes(current.status)) {
        current = await setRenewalAttemptState(current, [current.status], "finalize_dispatching", env, { incrementAttempts: true });
      }
      if (current.status !== "finalize_dispatching") throw codedError("subscription_renewal_dispatch_state_invalid");
      try {
        authoritative = await adapter.finalizeInvoice({ invoiceRef: current.provider_invoice_ref, idempotencyKey: current.finalize_idempotency_key });
      } catch (error) {
        if (error?.cachedFailure) {
          current = await setRenewalAttemptState(current, ["finalize_dispatching"], "blocked", env, {
            errorCode: "subscription_finalize_provider_indeterminate"
          });
          await releaseBlockedRenewalCapacity(current, env);
          throw error;
        }
        if (error?.retryable || error?.ambiguous) throw error;
        current = await setRenewalAttemptState(current, ["finalize_dispatching"], "blocked", env, { errorCode: error?.code });
        await releaseBlockedRenewalCapacity(current, env);
        throw error;
      }
      current = await setRenewalAttemptState(current, ["finalize_dispatching"], "finalized", env);
      authoritative = await adapter.retrieveInvoice(current.provider_invoice_ref);
      continue;
    }
    if (authoritative.status === "open") {
      if (["held", "blocked"].includes(current.status)) {
        current = await setRenewalAttemptState(current, [current.status], "finalize_dispatching", env, { incrementAttempts: true });
      }
      if (current.status === "finalize_dispatching") current = await setRenewalAttemptState(current, ["finalize_dispatching"], "finalized", env);
      if (current.status === "finalized") current = await setRenewalAttemptState(current, ["finalized"], "pay_dispatching", env);
      if (current.status !== "pay_dispatching") throw codedError("subscription_renewal_dispatch_state_invalid");
      try {
        await assertRenewalPrechargePayable(current, subscription, authoritative, adapter, env);
      } catch (error) {
        if (!isRenewalPrechargeBlock(error)) throw error;
        current = await setRenewalAttemptState(current, ["pay_dispatching"], "void_dispatching", env, {
          errorCode: error.code
        });
        authoritative = await adapter.voidInvoice({
          invoiceRef: current.provider_invoice_ref,
          idempotencyKey: current.void_idempotency_key
        });
        continue;
      }
      try {
        authoritative = await adapter.payInvoice({ invoiceRef: current.provider_invoice_ref, idempotencyKey: current.pay_idempotency_key });
      } catch (error) {
        if (error?.cachedFailure) {
          await setRenewalAttemptState(current, ["pay_dispatching"], "blocked", env, {
            errorCode: "subscription_pay_provider_indeterminate"
          });
          throw error;
        }
        if (error?.retryable || error?.ambiguous) throw error;
        current = await setRenewalAttemptState(current, ["pay_dispatching"], "void_dispatching", env, { errorCode: error?.code });
        authoritative = await adapter.voidInvoice({ invoiceRef: current.provider_invoice_ref, idempotencyKey: current.void_idempotency_key });
      }
      continue;
    }
    throw codedError("subscription_invoice_state_invalid");
  }
  throw codedError("subscription_renewal_dispatch_incomplete");
}

async function renewalRouteHoldIsPayable(attempt, env) {
  const now = Date.now();
  const safeThrough = now + RENEWAL_PAY_SAFETY_MS;
  const employeeRefs = deliveryEmployeeRefs(env);
  if (!employeeRefs.length) return false;
  const hold = await env.DB.prepare(`
    SELECT reservation.id
    FROM delivery_route_reservations reservation
    JOIN delivery_route_slots slot ON slot.id = reservation.slot_id
    JOIN delivery_zones zone ON zone.id = slot.zone_id
    JOIN retail_locations location ON location.id = zone.retail_location_id
    JOIN delivery_employee_eligibility_reviews employee ON employee.id = slot.employee_eligibility_id
    JOIN retail_location_authority_reviews license ON license.id = slot.retail_license_evidence_id
    JOIN retail_location_authority_reviews permit ON permit.id = slot.delivery_permit_evidence_id
    WHERE reservation.renewal_attempt_id = ? AND reservation.slot_id = ?
      AND reservation.status = 'held' AND reservation.hold_expires_at > ?
      AND slot.status IN ('open', 'closed') AND slot.cutoff_at > ? AND slot.starts_at > ?
      AND slot.assigned_employee_ref IN (${employeeRefs.map(() => "?").join(",")})
      AND employee.employee_ref = slot.assigned_employee_ref AND employee.role IN ('owner', 'employee')
      AND employee.age_21_verified_at <= slot.starts_at
      AND employee.valid_from <= slot.starts_at AND employee.valid_through > slot.ends_at
      AND NOT EXISTS (SELECT 1 FROM delivery_employee_eligibility_revocations revoked
        WHERE revoked.eligibility_review_id = employee.id AND revoked.revoked_at <= slot.ends_at)
      AND license.retail_location_id = location.id AND license.authority_kind = 'retail_license'
      AND license.authority_ref = location.license_ref
      AND license.valid_from <= slot.starts_at AND license.valid_through > slot.ends_at
      AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
        WHERE revoked.authority_review_id = license.id AND revoked.revoked_at <= slot.ends_at)
      AND permit.retail_location_id = location.id AND permit.authority_kind = 'delivery_permit'
      AND permit.authority_ref = location.delivery_permit_ref
      AND permit.valid_from <= slot.starts_at AND permit.valid_through > slot.ends_at
      AND NOT EXISTS (SELECT 1 FROM retail_location_authority_revocations revoked
        WHERE revoked.authority_review_id = permit.id AND revoked.revoked_at <= slot.ends_at)
  `).bind(attempt.id, attempt.route_slot_id, safeThrough, safeThrough, safeThrough, ...employeeRefs).first();
  return Boolean(hold);
}

async function assertRenewalPrechargePayable(attempt, subscription, invoice, adapter, env) {
  if (!await renewalRouteHoldIsPayable(attempt, env)) throw codedError("subscription_renewal_route_window_expired");
  const [currentSubscription, incompleteInventory, providerSubscription, zone, items] = await Promise.all([
    env.DB.prepare(`
      SELECT * FROM subscriptions WHERE id = ? AND payment_provider = 'stripe'
        AND provider_subscription_ref = ? AND provider_customer_ref = ?
        AND status = 'active' AND collection_guarded = 1 AND cancel_at IS NULL
    `).bind(subscription.id, subscription.provider_subscription_ref, subscription.provider_customer_ref).first(),
    env.DB.prepare(`
      SELECT 1 AS invalid
      WHERE EXISTS (
        SELECT 1 FROM subscription_items item
        WHERE item.subscription_id = ? AND item.quantity != COALESCE((
          SELECT SUM(reservation.quantity) FROM subscription_renewal_inventory_reservations reservation
          WHERE reservation.renewal_attempt_id = ? AND reservation.sku = item.sku AND reservation.status = 'reserved'
        ), 0)
      ) OR EXISTS (
        SELECT 1 FROM subscription_renewal_inventory_reservations reservation
        WHERE reservation.renewal_attempt_id = ? AND reservation.status != 'reserved'
      )
    `).bind(subscription.id, attempt.id, attempt.id).first(),
    adapter.retrieveSubscription(subscription.provider_subscription_ref),
    env.DB.prepare(`
      SELECT id, delivery_fee_amount, subscription_delivery_price_ref
      FROM delivery_zones WHERE id = ? AND retail_location_id = ?
    `).bind(subscription.delivery_zone_id, subscription.source_retail_location_id).first(),
    env.DB.prepare(`
      SELECT subscription_id, sku, product_name, quantity, unit_amount, price_ref
      FROM subscription_items WHERE subscription_id = ? ORDER BY sku
    `).bind(subscription.id).all()
  ]);
  if (!currentSubscription) throw codedError("subscription_not_guarded");
  if (incompleteInventory?.invalid === 1) throw codedError("subscription_renewal_hold_incomplete");
  const providerState = providerSubscriptionState(
    providerSubscription,
    subscription.provider_subscription_ref,
    subscription.provider_customer_ref,
    env
  );
  if (providerState.status !== "active" || !providerState.collectionGuarded || providerState.cancelAt) {
    throw codedError("subscription_collection_guard_missing");
  }
  const itemRows = items.results || [];
  if (!zone || !itemRows.length) throw codedError("subscription_renewal_manifest_missing");
  invoiceIdentity(invoice, attempt.provider_invoice_ref, env);
  validateInvoiceLines(invoice, itemRows, zone);
  const bounds = invoicePeriodBounds(invoice);
  const manifest = {
    items: itemRows.map((item) => ({
      sku: item.sku,
      quantity: Number(item.quantity),
      unitAmount: Number(item.unit_amount),
      priceRef: item.price_ref
    })),
    delivery: { amount: Number(attempt.delivery_amount), priceRef: zone.subscription_delivery_price_ref },
    billingPeriodStart: bounds.start,
    billingPeriodEnd: bounds.end
  };
  if (
    bounds.start !== Number(attempt.billing_period_start) || bounds.end !== Number(attempt.billing_period_end) ||
    await sha256(JSON.stringify(manifest)) !== attempt.manifest_digest
  ) throw codedError("subscription_invoice_manifest_mismatch");
  const subtotalAmount = itemRows.reduce((sum, item) => sum + Number(item.unit_amount) * Number(item.quantity), 0);
  const deliveryAmount = Number(attempt.delivery_amount);
  const discountAmount = sumAmounts(invoice.total_discount_amounts);
  const taxAmount = sumAmounts(invoice.total_tax_amounts || invoice.total_taxes);
  const totalAmount = Number(invoice.total);
  if (
    invoice.status !== "open" || invoice.paid === true || invoice.auto_advance !== false ||
    invoice.collection_method !== "charge_automatically" ||
    invoice.automatic_tax?.enabled !== true || invoice.automatic_tax?.status !== "complete" ||
    subtotalAmount !== Number(attempt.subtotal_amount) || Number(invoice.subtotal) !== subtotalAmount + deliveryAmount ||
    discountAmount !== 0 || totalAmount !== subtotalAmount + deliveryAmount + taxAmount ||
    Number(invoice.amount_due) !== totalAmount || Number(invoice.amount_remaining) !== totalAmount ||
    Number(invoice.amount_paid) !== 0 || Number(invoice.starting_balance) !== 0 ||
    Number(invoice.pre_payment_credit_notes_amount || 0) !== 0 || Number(invoice.post_payment_credit_notes_amount || 0) !== 0
  ) throw codedError("subscription_invoice_amount_mismatch");
}

async function releaseBlockedRenewalCapacity(attempt, env) {
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare(`
      UPDATE subscription_renewal_inventory_reservations
      SET status = 'released', released_at = ?, updated_at = ?
      WHERE renewal_attempt_id = ? AND status = 'reserved'
    `).bind(now, now, attempt.id),
    env.DB.prepare(`
      UPDATE delivery_route_reservations SET status = 'released', updated_at = ?
      WHERE renewal_attempt_id = ? AND status = 'held'
    `).bind(now, attempt.id)
  ]);
}

async function setRenewalAttemptState(attempt, fromStatuses, toStatus, env, options = {}) {
  const now = Date.now();
  const placeholders = fromStatuses.map(() => "?").join(",");
  const updated = await env.DB.prepare(`
    UPDATE subscription_renewal_attempts
    SET status = ?, lease_until = ?, attempts = attempts + ?, last_error_code = ?, updated_at = ?
    WHERE id = ? AND status IN (${placeholders})
    RETURNING *
  `).bind(
    toStatus,
    ["finalize_dispatching", "pay_dispatching", "void_dispatching"].includes(toStatus) ? now + RENEWAL_DISPATCH_LEASE_MS : null,
    options.incrementAttempts ? 1 : 0,
    options.errorCode ? boundedCode(options.errorCode) : null,
    now,
    attempt.id,
    ...fromStatuses
  ).first();
  if (!updated) {
    const current = await env.DB.prepare("SELECT * FROM subscription_renewal_attempts WHERE id = ?").bind(attempt.id).first();
    if (current?.status === toStatus) return current;
    throw codedError("subscription_renewal_state_raced");
  }
  return updated;
}

async function advanceAttemptToPaid(attempt, paymentRef, amountTotal, env) {
  let current = attempt;
  if (["held", "blocked"].includes(current.status)) {
    current = await setRenewalAttemptState(current, [current.status], "finalize_dispatching", env);
  }
  if (current.status === "finalize_dispatching") current = await setRenewalAttemptState(current, ["finalize_dispatching"], "finalized", env);
  if (current.status === "finalized") current = await setRenewalAttemptState(current, ["finalized"], "pay_dispatching", env);
  if (current.status === "void_dispatching") {
    current = await env.DB.prepare(`
      UPDATE subscription_renewal_attempts
      SET status = 'paid', provider_payment_ref = ?, amount_total = ?, lease_until = NULL,
        last_error_code = 'paid_during_void_reconciliation', updated_at = ?
      WHERE id = ? AND status = 'void_dispatching' RETURNING *
    `).bind(paymentRef, amountTotal, Date.now(), current.id).first();
    if (!current) throw codedError("subscription_renewal_state_raced");
    return current;
  }
  if (current.status === "paid") return current;
  const paid = await env.DB.prepare(`
    UPDATE subscription_renewal_attempts
    SET status = 'paid', provider_payment_ref = ?, amount_total = ?, lease_until = NULL,
      last_error_code = NULL, updated_at = ?
    WHERE id = ? AND status = 'pay_dispatching' RETURNING *
  `).bind(paymentRef, amountTotal, Date.now(), current.id).first();
  if (!paid) throw codedError("subscription_renewal_state_raced");
  return paid;
}

async function releaseVoidedRenewal(attempt, eventId, env) {
  const now = Date.now();
  const nextChargeAt = Math.max(Number(attempt.billing_period_end) || 0, now + 24 * 60 * 60 * 1000);
  let current = attempt;
  if (["paid", "materializing", "fulfilled", "paid_exception"].includes(current.status)) {
    throw codedError("subscription_paid_invoice_cannot_release");
  }
  if (current.status !== "void_dispatching" && current.status !== "voided") {
    current = await setRenewalAttemptState(current, [current.status], "void_dispatching", env);
  }
  if (current.status === "voided") {
    await markPaymentEventProcessed(eventId, env, "renewal_voided");
    return;
  }
  await env.DB.batch([
    env.DB.prepare(`
      UPDATE subscription_renewal_inventory_reservations
      SET status = 'released', released_at = ?, updated_at = ?
      WHERE renewal_attempt_id = ? AND status = 'reserved'
    `).bind(now, now, current.id),
    env.DB.prepare(`
      UPDATE delivery_route_reservations SET status = 'released', updated_at = ?
      WHERE renewal_attempt_id = ? AND status = 'held'
    `).bind(now, current.id),
    env.DB.prepare(`
      UPDATE subscription_renewal_attempts
      SET status = 'voided', lease_until = NULL, processed_at = ?, updated_at = ?
      WHERE id = ? AND status = 'void_dispatching'
    `).bind(now, now, current.id),
    env.DB.prepare(`
      UPDATE subscriptions SET next_charge_at = ?, renewal_scan_at = ?, updated_at = ?
      WHERE id = ? AND status = 'active' AND collection_guarded = 1
    `).bind(nextChargeAt, now, now, current.subscription_id),
    env.DB.prepare(`
      UPDATE payment_events SET status = 'processed', processed_at = ?, error_code = 'renewal_voided'
      WHERE provider = 'stripe' AND event_id = ?
    `).bind(now, eventId)
  ]);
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

  const subscription = await loadSubscription(subscriptionRef, customerRef, env);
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

  let attempt = await env.DB.prepare("SELECT * FROM subscription_renewal_attempts WHERE provider_invoice_ref = ?")
    .bind(invoiceRef).first();
  if (!attempt || attempt.subscription_id !== subscription.id || ["voided", "paid_exception"].includes(attempt.status)) {
    return markRenewalPaidException(subscription, invoice, event.id, "renewal_precharge_claim_missing", env);
  }

  try {
    const paymentRef = invoicePaymentReference(invoice);
    const amountTotal = Number(invoice.total);
    if (!paymentRef || !Number.isSafeInteger(amountTotal) || amountTotal < 0) {
      throw codedError("subscription_payment_intent_missing");
    }
    attempt = await advanceAttemptToPaid(attempt, paymentRef, amountTotal, env);
    const renewal = await loadRenewalMaterializationPlan(subscription, invoice, providerState, attempt, env);
    return await createRenewalOrder(subscription, renewal, invoice, event, attempt, env);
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
  const subscription = await loadSubscription(subscriptionRef, customerRef, env);
  if (!subscription) throw httpError(503, "subscription_not_materialized", "The subscription is not ready for this payment event yet.");
  const attempt = await env.DB.prepare("SELECT * FROM subscription_renewal_attempts WHERE provider_invoice_ref = ?")
    .bind(invoiceRef).first();
  if (attempt) {
    if (invoice.status === "void") {
      await releaseVoidedRenewal(attempt, event.id, env);
    } else if (invoice.status === "open") {
      let voiding = attempt;
      if (voiding.status !== "void_dispatching") {
        voiding = await setRenewalAttemptState(voiding, [voiding.status], "void_dispatching", env, { errorCode: "invoice_payment_failed" });
      }
      const voided = await adapter.voidInvoice({ invoiceRef, idempotencyKey: voiding.void_idempotency_key });
      if (voided.status !== "void") throw codedError("subscription_invoice_void_unconfirmed");
      await releaseVoidedRenewal(voiding, event.id, env);
    } else {
      throw codedError("subscription_invoice_failure_state_invalid");
    }
  }
  const providerSubscription = await adapter.retrieveSubscription(subscriptionRef);
  const providerState = providerSubscriptionState(providerSubscription, subscriptionRef, customerRef, env);
  const now = Date.now();
  const result = await env.DB.prepare(`
    UPDATE subscriptions SET status = ?, next_charge_at = ?, cancel_at = ?,
      collection_guarded = ?, collection_guarded_at = ?, updated_at = ?
    WHERE payment_provider = 'stripe' AND provider_subscription_ref = ? AND provider_customer_ref = ?
  `).bind(
    providerState.status, providerState.nextChargeAt, providerState.cancelAt,
    providerState.collectionGuarded ? 1 : 0, providerState.collectionGuarded ? now : null,
    now, subscriptionRef, customerRef
  ).run();
  const found = Number(result.meta?.changes || 0) === 1;
  if (!found) throw httpError(503, "subscription_not_materialized", "The subscription is not ready for this payment event yet.");
  const outcome = providerState.status === "past_due" ? "invoice_payment_failed" : `invoice_failure_reconciled_${providerState.status}`;
  const notices = await subscriptionPaymentFailureNotices(subscription, invoiceRef, event, outcome, env);
  await env.DB.batch([
    env.DB.prepare("UPDATE payment_events SET status = ?, processed_at = ?, error_code = ? WHERE provider = 'stripe' AND event_id = ?")
      .bind("processed", now, outcome, event.id),
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      VALUES (?, 'payment:webhook', 'subscription.payment_failure_reconciled', 'subscription', ?, ?, ?)
    `).bind(crypto.randomUUID(), subscriptionRef, JSON.stringify({ eventId: event.id, invoiceRef, found, providerStatus: providerState.status }), now),
    ...notices.statements
  ]);
  return notices.outboxIds;
}

async function subscriptionPaymentFailureNotices(subscription, invoiceRef, event, outcome, env) {
  const now = Date.now();
  const key = piiKeyForVersion(env, subscription.pii_key_version);
  const email = await decryptText(
    subscription.customer_email_cipher,
    subscription.customer_email_iv,
    key,
    `subscription:${subscription.id}:email`
  );
  const customerId = crypto.randomUUID();
  const operatorId = crypto.randomUUID();
  const [customerPayload, operatorPayload] = await Promise.all([
    encryptText(JSON.stringify({
      template: "snus-subscription-payment-not-collected",
      email,
      subscriptionReference: publicSubscriptionReference(subscription.id),
      invoiceRef,
      reason: event.type === "invoice.payment_action_required" ? "payment_action_required" : "payment_failed",
      message: "This month's renewal was not charged and no delivery was scheduled. Use your original private subscription link to review billing, or contact support before trying again.",
      supportEmail: env.SUPPORT_EMAIL
    }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${customerId}`),
    encryptText(JSON.stringify({
      template: "snus-operator-subscription-payment-not-collected",
      email: env.OPERATIONS_EMAIL,
      subscriptionReference: publicSubscriptionReference(subscription.id),
      invoiceRef,
      eventId: event.id,
      outcome,
      operationsUrl: `${new URL(env.PUBLIC_ORIGIN).origin}/ops.html`
    }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${operatorId}`)
  ]);
  return {
    outboxIds: [customerId, operatorId],
    statements: [
      outboxInsert(env, customerId, invoiceRef, "subscription_payment_failure", customerPayload, now, { ignoreDuplicate: true }),
      outboxInsert(env, operatorId, invoiceRef, "operator_subscription_payment_failure", operatorPayload, now, { ignoreDuplicate: true })
    ]
  };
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
    UPDATE subscriptions SET status = ?, next_charge_at = ?, cancel_at = ?,
      collection_guarded = ?, collection_guarded_at = ?, updated_at = ?
    WHERE payment_provider = 'stripe' AND provider_subscription_ref = ? AND provider_customer_ref = ?
  `).bind(
    providerState.status, providerState.nextChargeAt, providerState.cancelAt,
    providerState.collectionGuarded ? 1 : 0, providerState.collectionGuarded ? now : null,
    now, subscriptionRef, customerRef
  ).run();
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

async function loadRenewalMaterializationPlan(subscription, invoice, providerState, attempt, env) {
  const [zone, items, allocations, route] = await Promise.all([
    env.DB.prepare(`
      SELECT id, delivery_fee_amount, subscription_delivery_price_ref
      FROM delivery_zones WHERE id = ? AND retail_location_id = ?
    `).bind(subscription.delivery_zone_id, subscription.source_retail_location_id).first(),
    env.DB.prepare(`
      SELECT subscription_id, sku, product_name, quantity, unit_amount, price_ref
      FROM subscription_items WHERE subscription_id = ? ORDER BY sku
    `).bind(subscription.id).all(),
    env.DB.prepare(`
      SELECT reservation.lot_id AS lotId, reservation.sku, reservation.quantity,
        item.product_name, item.unit_amount
      FROM subscription_renewal_inventory_reservations reservation
      JOIN subscription_items item ON item.subscription_id = ? AND item.sku = reservation.sku
      WHERE reservation.renewal_attempt_id = ? AND reservation.status = 'reserved'
      ORDER BY reservation.sku, reservation.lot_id
    `).bind(subscription.id, attempt.id).all(),
    env.DB.prepare(`
      SELECT reservation.id, reservation.slot_id, reservation.status, slot.starts_at, slot.ends_at
      FROM delivery_route_reservations reservation
      JOIN delivery_route_slots slot ON slot.id = reservation.slot_id
      WHERE reservation.renewal_attempt_id = ? AND reservation.status = 'held'
    `).bind(attempt.id).first()
  ]);
  const itemRows = items.results || [];
  const allocationRows = allocations.results || [];
  if (!zone || !itemRows.length || !allocationRows.length || !route || route.slot_id !== attempt.route_slot_id) {
    throw codedError("subscription_renewal_hold_missing");
  }
  validateInvoiceLines(invoice, itemRows, zone);
  for (const item of itemRows) {
    const held = allocationRows.filter((allocation) => allocation.sku === item.sku)
      .reduce((sum, allocation) => sum + Number(allocation.quantity), 0);
    if (held !== Number(item.quantity)) throw codedError("subscription_renewal_hold_incomplete");
  }
  const bounds = invoicePeriodBounds(invoice);
  const manifest = {
    items: itemRows.map((item) => ({ sku: item.sku, quantity: Number(item.quantity), unitAmount: Number(item.unit_amount), priceRef: item.price_ref })),
    delivery: { amount: Number(attempt.delivery_amount), priceRef: zone.subscription_delivery_price_ref },
    billingPeriodStart: bounds.start,
    billingPeriodEnd: bounds.end
  };
  if (
    await sha256(JSON.stringify(manifest)) !== attempt.manifest_digest ||
    bounds.start !== Number(attempt.billing_period_start) || bounds.end !== Number(attempt.billing_period_end)
  ) throw codedError("subscription_invoice_manifest_mismatch");
  const subtotalAmount = itemRows.reduce((sum, item) => sum + Number(item.unit_amount) * Number(item.quantity), 0);
  const deliveryAmount = Number(attempt.delivery_amount);
  const discountAmount = sumAmounts(invoice.total_discount_amounts);
  const taxAmount = sumAmounts(invoice.total_tax_amounts || invoice.total_taxes);
  const totalAmount = Number(invoice.total);
  if (
    subtotalAmount !== Number(attempt.subtotal_amount) || Number(invoice.subtotal) !== subtotalAmount + deliveryAmount ||
    discountAmount !== 0 || totalAmount !== subtotalAmount + deliveryAmount + taxAmount ||
    totalAmount !== Number(attempt.amount_total)
  ) throw codedError("subscription_invoice_amount_mismatch");
  return {
    items: itemRows,
    allocations: allocationRows,
    route,
    providerState,
    subtotalAmount,
    deliveryAmount,
    discountAmount,
    taxAmount,
    totalAmount
  };
}

async function createRenewalOrder(subscription, renewal, invoice, event, attempt, env) {
  const now = Date.now();
  const orderId = crypto.randomUUID();
  const deliveryId = crypto.randomUUID();
  const invoiceRef = invoice.id;
  const paymentRef = invoicePaymentReference(invoice);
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
      template: "snus-order-confirmation", email, recipientName, orderReference,
      items: renewal.items.map((item) => ({ sku: item.sku, name: item.product_name, quantity: item.quantity, unitAmount: item.unit_amount })),
      totals: { subtotalAmount: renewal.subtotalAmount, discountAmount: 0, deliveryAmount: renewal.deliveryAmount, taxAmount: renewal.taxAmount, totalAmount: renewal.totalAmount, currency: "usd" },
      mode: "subscription_renewal", cadenceDays: subscription.cadence_days,
      statusUrl,
      message: "Your monthly renewal payment is confirmed. Delivery is not scheduled until the route team completes its review."
    }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${confirmationId}`),
    encryptText(JSON.stringify({
      template: "snus-operator-new-order", email: env.OPERATIONS_EMAIL, orderReference,
      serviceZip: subscription.service_zip, itemCount: renewal.items.reduce((sum, item) => sum + Number(item.quantity), 0),
      totalAmount: renewal.totalAmount, currency: "usd", mode: "subscription_renewal", operationsUrl
    }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${operatorId}`)
  ]);
  const nextChargeAt = renewal.providerState.nextChargeAt;
  const statements = [
    env.DB.prepare(`
      UPDATE subscription_renewal_attempts
      SET status = 'materializing', lease_until = ?, updated_at = ?
      WHERE id = ? AND status = 'paid'
    `).bind(now + RENEWAL_DISPATCH_LEASE_MS, now, attempt.id),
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
        id, order_id, invoice_number, order_received_at, route_slot_id, status, delivery_address_cipher, delivery_address_iv,
        pii_key_version, created_at, updated_at, retention_delete_at
      ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?)
    `).bind(deliveryId, orderId, orderReference, now, attempt.route_slot_id, addressEncrypted.cipher, addressEncrypted.iv, Number(env.PII_KEY_VERSION || 1), now, now, now + RETENTION_MS),
    env.DB.prepare(`
      UPDATE delivery_route_reservations
      SET status = 'confirmed', order_id = ?, delivery_id = ?, updated_at = ?
      WHERE renewal_attempt_id = ? AND slot_id = ? AND status = 'held'
    `).bind(orderId, deliveryId, now, attempt.id, attempt.route_slot_id),
    env.DB.prepare(`
      UPDATE subscriptions SET last_invoice_ref = ?, status = ?, next_charge_at = ?, cancel_at = ?,
        collection_guarded = ?, collection_guarded_at = ?, updated_at = ? WHERE id = ?
    `).bind(
      invoiceRef, renewal.providerState.status, nextChargeAt, renewal.providerState.cancelAt,
      renewal.providerState.collectionGuarded ? 1 : 0, renewal.providerState.collectionGuarded ? now : null,
      now, subscription.id
    ),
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
      .bind(now, invoiceRef),
    env.DB.prepare(`
      UPDATE subscription_renewal_inventory_reservations
      SET status = 'consumed', consumed_at = ?, updated_at = ?
      WHERE renewal_attempt_id = ? AND status = 'reserved'
    `).bind(now, now, attempt.id),
    env.DB.prepare(`
      UPDATE subscription_renewal_attempts
      SET status = 'fulfilled', lease_until = NULL, processed_at = ?, updated_at = ?
      WHERE id = ? AND status = 'materializing'
    `).bind(now, now, attempt.id)
  );
  await env.DB.batch(statements);
  return [confirmationId, operatorId];
}

async function markRenewalPaidException(subscription, invoice, eventId, value, env) {
  const now = Date.now();
  const code = boundedCode(value);
  const invoiceRef = String(invoice.id || "");
  const paymentRef = invoicePaymentReference(invoice);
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
    template: "snus-operator-paid-exception", email: env.OPERATIONS_EMAIL,
    checkoutReference: publicSubscriptionReference(subscription.id), orderReference, invoiceRef, eventId, code,
    operationsUrl: `${new URL(env.PUBLIC_ORIGIN).origin}/ops.html`
    }), env.PII_ENCRYPTION_KEY, `commerce-outbox:${operatorOutboxId}`),
    encryptText(JSON.stringify({
      template: "snus-order-paid-exception",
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
    env.DB.prepare(`
      UPDATE subscriptions SET status = 'paused', next_charge_at = NULL,
        collection_guarded = 0, collection_guarded_at = NULL, updated_at = ? WHERE id = ?
    `).bind(now, subscription.id),
    env.DB.prepare(`
      UPDATE subscription_renewal_inventory_reservations
      SET status = 'released', released_at = ?, updated_at = ?
      WHERE renewal_attempt_id IN (
        SELECT id FROM subscription_renewal_attempts WHERE provider_invoice_ref = ?
      ) AND status = 'reserved'
    `).bind(now, now, invoiceRef),
    env.DB.prepare(`
      UPDATE delivery_route_reservations SET status = 'released', updated_at = ?
      WHERE renewal_attempt_id IN (
        SELECT id FROM subscription_renewal_attempts WHERE provider_invoice_ref = ?
      ) AND status = 'held'
    `).bind(now, invoiceRef),
    env.DB.prepare(`
      UPDATE subscription_renewal_attempts
      SET status = 'paid_exception', provider_payment_ref = COALESCE(provider_payment_ref, ?),
        amount_total = COALESCE(amount_total, ?), lease_until = NULL,
        last_error_code = ?, processed_at = ?, updated_at = ?
      WHERE provider_invoice_ref = ? AND status NOT IN ('fulfilled', 'voided', 'paid_exception')
    `).bind(paymentRef, amountTotal, code, now, now, invoiceRef),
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

function invoiceIdentity(invoice, invoiceRef, env) {
  const subscriptionRef = stripeRef(invoice.subscription, "sub");
  const customerRef = stripeRef(invoice.customer, "cus");
  if (
    invoice.id !== invoiceRef || !subscriptionRef || !customerRef || invoice.currency !== "usd" ||
    Boolean(invoice.livemode) !== (env.PAYMENT_EXPECT_LIVEMODE === "true")
  ) throw codedError("subscription_invoice_identity_mismatch");
  return { subscriptionRef, customerRef };
}

function invoicePeriodBounds(invoice) {
  const periods = (invoice.lines?.data || []).map((line) => ({
    start: numberSecondsToMs(line.period?.start),
    end: numberSecondsToMs(line.period?.end)
  })).filter((period) => period.start && period.end && period.start < period.end);
  if (!periods.length || periods.length !== (invoice.lines?.data || []).length) {
    throw codedError("subscription_invoice_period_invalid");
  }
  const start = Math.min(...periods.map((period) => period.start));
  const end = Math.max(...periods.map((period) => period.end));
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start >= end) {
    throw codedError("subscription_invoice_period_invalid");
  }
  return { start, end };
}

function deliveryEmployeeRefs(env) {
  return String(env.DELIVERY_EMPLOYEE_REFS || "")
    .split(",")
    .map((value) => value.trim())
    .filter((value) => /^[A-Za-z0-9._:@-]{2,80}$/.test(value));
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

function outboxInsert(env, id, subjectRef, kind, encrypted, now, options = {}) {
  return env.DB.prepare(`
    INSERT ${options.ignoreDuplicate ? "OR IGNORE" : ""} INTO commerce_outbox (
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
  const collectionGuarded = object.pause_collection?.behavior === "keep_as_draft";
  const itemPeriodEnd = Array.isArray(object.items?.data)
    ? object.items.data.reduce((latest, item) => Math.max(latest, numberSecondsToMs(item.current_period_end) || 0), 0)
    : 0;
  const periodEnd = numberSecondsToMs(object.current_period_end) || itemPeriodEnd || null;
  const cancelAt = numberSecondsToMs(object.cancel_at) || (object.cancel_at_period_end ? periodEnd : null);
  return {
    status,
    collectionGuarded,
    cancelAt,
    nextChargeAt: status === "active" && collectionGuarded && !cancelAt ? periodEnd : null
  };
}

function mapSubscriptionStatus(status, pauseCollection) {
  if (status === "canceled") return "cancelled";
  if (pauseCollection && ["void", "mark_uncollectible"].includes(pauseCollection.behavior)) return "paused";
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

function invoicePaymentReference(invoice) {
  return stripeRef(invoice.payment_intent, "pi") || (/^in_[A-Za-z0-9]+$/.test(String(invoice.id || "")) ? invoice.id : null);
}

function isRenewalPlanningBlock(error) {
  return new Set([
    "subscription_controls_inactive",
    "subscription_route_inactive",
    "subscription_items_missing",
    "subscription_catalog_changed",
    "subscription_invoice_line_invalid",
    "subscription_invoice_manifest_mismatch",
    "subscription_invoice_period_invalid",
    "subscription_invoice_period_outside_service_window",
    "subscription_route_capacity_unavailable",
    "subscription_inventory_unavailable"
  ]).has(error?.code);
}

function isRenewalPrechargeBlock(error) {
  return new Set([
    "subscription_renewal_route_window_expired",
    "subscription_not_guarded",
    "subscription_renewal_hold_incomplete",
    "subscription_collection_guard_missing",
    "subscription_renewal_manifest_missing",
    "subscription_invoice_identity_mismatch",
    "subscription_invoice_line_invalid",
    "subscription_invoice_manifest_mismatch",
    "subscription_invoice_amount_mismatch"
  ]).has(error?.code);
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
