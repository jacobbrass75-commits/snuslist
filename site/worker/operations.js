import { getCommerceState, getSubscriptionState } from "./commerce.js";
import { REQUIRED_COMMERCE_CONTROLS, decryptText, httpError, jsonResponse, piiKeyForVersion, readJson, sha256 } from "./lib.js";

const ACTIVE_ORDER_STATUSES = ["paid_pending_review", "paid_exception", "scheduled", "out_for_delivery", "failed_delivery"];
const ALL_ORDER_STATUSES = new Set([
  ...ACTIVE_ORDER_STATUSES, "paid_exception", "delivered", "cancelled", "refunded", "disputed"
]);
const ID_TYPES = new Set(["driver_license", "state_id", "passport", "military_id"]);
const FAILURE_REASONS = new Set(["recipient_unavailable", "id_failed", "address_mismatch", "safety_refusal", "other"]);
const OPERATING_HORIZON_MS = 14 * 24 * 60 * 60 * 1000;

export async function getOperationsReadiness(request, env) {
  await requireOperator(request, env);
  const now = Date.now();
  const previewEnv = { ...env, LIVE_CHECKOUT_ENABLED: "true" };
  const [commerce, commercePreflight, settings, controls, stock, queues, orders, subscriptions] = await Promise.all([
    getCommerceState(env, now),
    getCommerceState(previewEnv, now),
    env.DB.prepare(`
      SELECT waitlist_open, waitlist_capacity, privacy_policy_version, terms_version, subscription_terms_version,
        (SELECT COUNT(*) FROM waitlist_members WHERE status IN ('pending', 'active')) AS waitlist_members
      FROM site_settings WHERE id = 1
    `).first(),
    env.DB.prepare(`
      SELECT control, approved, evidence_ref, approved_at, expires_at
      FROM compliance_controls WHERE control IN (${REQUIRED_COMMERCE_CONTROLS.map(() => "?").join(",")})
      ORDER BY control
    `).bind(...REQUIRED_COMMERCE_CONTROLS).all(),
    env.DB.prepare(`
      SELECT COUNT(DISTINCT sku.sku) AS sku_count, COALESCE(SUM(lot.quantity_available), 0) AS units
      FROM catalog_skus sku
      JOIN catalog_prices price ON price.sku = sku.sku AND price.provider = 'stripe' AND price.mode = 'one_time'
        AND price.active = 1 AND price.currency = 'usd' AND price.unit_amount > 0
      JOIN inventory_lots lot ON lot.sku = sku.sku AND lot.quantity_available > 0
      WHERE sku.active = 1 AND sku.authority_review_expires_at > ?
        AND (lot.expires_at IS NULL OR lot.expires_at > ?)
    `).bind(now + OPERATING_HORIZON_MS, now + OPERATING_HORIZON_MS).first(),
    env.DB.prepare(`
      SELECT
        (SELECT COUNT(*) FROM waitlist_outbox WHERE status IN ('pending', 'sending')) AS waitlist_pending,
        (SELECT COUNT(*) FROM waitlist_outbox WHERE status = 'failed') AS waitlist_failed,
        (SELECT COUNT(*) FROM commerce_outbox WHERE status IN ('pending', 'sending')) AS commerce_pending,
        (SELECT COUNT(*) FROM commerce_outbox WHERE status = 'failed') AS commerce_failed
    `).first(),
    env.DB.prepare(`
      SELECT
        COUNT(*) AS total,
        COALESCE(SUM(CASE WHEN status = 'paid_exception' THEN 1 ELSE 0 END), 0) AS paid_exceptions,
        COALESCE(SUM(CASE WHEN status IN ('paid_pending_review', 'scheduled', 'out_for_delivery', 'failed_delivery') THEN 1 ELSE 0 END), 0) AS active
      FROM orders
    `).first(),
    env.DB.prepare(`
      SELECT COUNT(*) AS total,
        COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0) AS active
      FROM subscriptions
    `).first()
  ]);
  const subscription = await getSubscriptionState(env, commerce, now, commerce.available ? commerce.operationalThrough : now);
  const paymentMode = env.PAYMENT_EXPECT_LIVEMODE === "true" ? "live" : env.PAYMENT_EXPECT_LIVEMODE === "false" ? "test" : "unconfigured";
  const configuredControls = new Map((controls.results || []).map((row) => [row.control, row]));
  const missingControls = REQUIRED_COMMERCE_CONTROLS.filter((control) => {
    const row = configuredControls.get(control);
    return !row || row.approved !== 1 || !row.evidence_ref || row.approved_at > now || (row.expires_at && row.expires_at <= now + OPERATING_HORIZON_MS);
  });
  const failedNotifications = Number(queues?.waitlist_failed || 0) + Number(queues?.commerce_failed || 0);
  const pendingNotifications = Number(queues?.waitlist_pending || 0) + Number(queues?.commerce_pending || 0);
  const paidExceptions = Number(orders?.paid_exceptions || 0);
  const checks = [
    readinessCheck("checkout_switch", "Checkout switch", commerce.available ? "ready" : commercePreflight.available ? "waiting" : "blocked", commerce.available ? "Customer checkout is available." : commercePreflight.available ? "Preflight passes; the final switch remains off." : `Preflight is blocked: ${reasonLabel(commercePreflight.reason)}.`, commercePreflight.available ? "Enable only for a controlled launch window after final owner approval." : "Clear the preflight blocker before enabling checkout."),
    readinessCheck("payment_mode", "Payment mode", paymentMode === "live" ? "ready" : paymentMode === "test" ? "waiting" : "blocked", paymentMode === "live" ? "The payment adapter expects live Stripe objects." : paymentMode === "test" ? "Stripe sandbox mode is active; no production launch is permitted." : "Stripe mode is not configured.", paymentMode === "live" ? "Confirm written processor approval still covers this business and delivery model." : "Complete sandbox testing, then intentionally configure approved live credentials."),
    readinessCheck("controls", "Compliance evidence", missingControls.length ? "blocked" : "ready", missingControls.length ? `${missingControls.length} required control${missingControls.length === 1 ? "" : "s"} need current evidence.` : "All required controls have current evidence through the operating horizon.", missingControls.length ? `Review: ${missingControls.map(reasonLabel).join(", ")}.` : "Re-review before any evidence expires."),
    readinessCheck("inventory", "Verified inventory", Number(stock?.sku_count || 0) > 0 && Number(stock?.units || 0) > 0 ? "ready" : "blocked", `${Number(stock?.sku_count || 0)} saleable SKU${Number(stock?.sku_count || 0) === 1 ? "" : "s"}; ${Number(stock?.units || 0)} verified unit${Number(stock?.units || 0) === 1 ? "" : "s"}.`, "Keep supplier invoice, lot, authority, price, and expiry records current."),
    readinessCheck("notifications", "Notification delivery", failedNotifications ? "blocked" : pendingNotifications ? "warning" : "ready", failedNotifications ? `${failedNotifications} notification${failedNotifications === 1 ? "" : "s"} exhausted delivery attempts.` : pendingNotifications ? `${pendingNotifications} notification${pendingNotifications === 1 ? "" : "s"} waiting to send.` : "No delayed or terminal notifications.", failedNotifications ? "Resolve terminal email failures before accepting more orders." : "Monitor during every live drop."),
    readinessCheck("paid_exceptions", "Paid exceptions", paidExceptions ? "blocked" : "ready", paidExceptions ? `${paidExceptions} paid order${paidExceptions === 1 ? "" : "s"} require immediate reconciliation.` : "No paid orders are stranded outside fulfillment.", paidExceptions ? "Reconcile payment, inventory, and customer contact before launch." : "Treat any future paid exception as launch-stopping."),
    readinessCheck("waitlist", "Snooze List", settings?.waitlist_open === 1 ? "ready" : "waiting", `${Number(settings?.waitlist_members || 0)} of ${Number(settings?.waitlist_capacity || 0)} places claimed; list is ${settings?.waitlist_open === 1 ? "open" : "closed"}.`, "Keep the list open only while confirmation email delivery is healthy."),
    readinessCheck("subscriptions", "Monthly renewal", subscription.available ? "ready" : "waiting", subscription.available ? `${Number(subscriptions?.active || 0)} active renewal${Number(subscriptions?.active || 0) === 1 ? "" : "s"}.` : `Unavailable: ${reasonLabel(subscription.reason)}.`, "Launch one-time checkout first; enable renewal after a complete portal and renewal test.")
  ];
  const blockerCount = checks.filter((check) => check.status === "blocked").length;
  return jsonResponse({
    generatedAt: now,
    summary: {
      checkoutAvailable: commerce.available,
      readyToEnable: commercePreflight.available && paymentMode === "live" && blockerCount === 0,
      sandboxReady: commercePreflight.available && paymentMode === "test" && blockerCount === 0,
      paymentMode,
      blockerCount,
      warningCount: checks.filter((check) => check.status === "warning").length,
      activeOrders: Number(orders?.active || 0),
      paidExceptions,
      activeSubscriptions: Number(subscriptions?.active || 0)
    },
    checks
  });
}

function readinessCheck(id, label, status, detail, action) {
  return { id, label, status, detail, action };
}

function reasonLabel(value) {
  return String(value || "configuration").replaceAll("_", " ");
}

export async function listOperationsOrders(request, env, url) {
  await requireOperator(request, env);
  const requested = url.searchParams.getAll("status").filter((status) => ALL_ORDER_STATUSES.has(status));
  const statuses = requested.length ? [...new Set(requested)] : ACTIVE_ORDER_STATUSES;
  const includePartialRefunds = url.searchParams.get("refunded") === "partial";
  const limit = clampInteger(url.searchParams.get("limit"), 1, 100, 50);
  const before = clampInteger(url.searchParams.get("before"), 1, Number.MAX_SAFE_INTEGER, Date.now() + 1);
  const placeholders = statuses.map(() => "?").join(",");
  const rows = await env.DB.prepare(`
    SELECT orders.id AS order_id, orders.status AS order_status, orders.created_at, orders.total_amount, orders.refunded_amount, orders.currency,
      orders.service_zip, orders.checkout_id, orders.subscription_id, delivery.id AS delivery_id, delivery.invoice_number, delivery.status AS delivery_status,
      delivery.scheduled_at, zone.delivery_day, location.display_name AS retail_location,
      COALESCE(SUM(item.quantity), 0) AS item_count
    FROM orders
    JOIN deliveries delivery ON delivery.order_id = orders.id
    LEFT JOIN checkout_attempts checkout ON checkout.id = orders.checkout_id
    LEFT JOIN subscriptions subscription ON subscription.id = orders.subscription_id
    JOIN delivery_zones zone ON zone.id = COALESCE(checkout.delivery_zone_id, subscription.delivery_zone_id)
    JOIN retail_locations location ON location.id = orders.source_retail_location_id
    LEFT JOIN order_items item ON item.order_id = orders.id
    WHERE (orders.status IN (${placeholders}) OR (? = 1 AND orders.refunded_amount > 0 AND orders.refunded_amount < orders.total_amount))
      AND orders.created_at < ?
    GROUP BY orders.id, delivery.id
    ORDER BY orders.created_at DESC
    LIMIT ?
  `).bind(...statuses, includePartialRefunds ? 1 : 0, before, limit).all();
  const orders = (rows.results || []).map((row) => ({
    id: row.order_id,
    reference: publicOrderReference(row.order_id),
    orderStatus: row.order_status,
    createdAt: row.created_at,
    totalAmount: row.total_amount,
    refundedAmount: row.refunded_amount,
    currency: row.currency,
    serviceZip: row.service_zip,
    deliveryId: row.delivery_id,
    invoiceNumber: row.invoice_number,
    deliveryStatus: row.delivery_status,
    scheduledAt: row.scheduled_at,
    deliveryDay: row.delivery_day,
    retailLocation: row.retail_location,
    itemCount: row.item_count,
    orderSource: row.subscription_id ? (row.checkout_id ? "subscription_initial" : "subscription_renewal") : "one_time"
  }));
  return jsonResponse({ orders, nextBefore: orders.length === limit ? orders.at(-1).createdAt : null });
}

export async function getOperationsOrder(request, env, orderId) {
  await requireOperator(request, env);
  validateId(orderId, "order");
  const row = await env.DB.prepare(`
    SELECT orders.*, delivery.id AS delivery_id, delivery.invoice_number, delivery.status AS delivery_status,
      delivery.assigned_employee_ref, delivery.scheduled_at, delivery.delivered_at, delivery.id_type_checked,
      delivery.recipient_age_checked_at, delivery.address_verified_at, delivery.failed_reason,
      zone.locality, zone.delivery_day, zone.order_cutoff, location.display_name AS retail_location
    FROM orders
    JOIN deliveries delivery ON delivery.order_id = orders.id
    LEFT JOIN checkout_attempts checkout ON checkout.id = orders.checkout_id
    LEFT JOIN subscriptions subscription ON subscription.id = orders.subscription_id
    JOIN delivery_zones zone ON zone.id = COALESCE(checkout.delivery_zone_id, subscription.delivery_zone_id)
    JOIN retail_locations location ON location.id = orders.source_retail_location_id
    WHERE orders.id = ?
  `).bind(orderId).first();
  if (!row) throw httpError(404, "order_not_found", "Order not found.");

  const [recipientName, email, phone, addressText] = await Promise.all([
    decryptOptional(row.recipient_name_cipher, row.recipient_name_iv, piiKeyForVersion(env, row.pii_key_version), `order:${orderId}:recipient-name`),
    decryptOptional(row.customer_email_cipher, row.customer_email_iv, piiKeyForVersion(env, row.pii_key_version), `order:${orderId}:email`),
    decryptOptional(row.customer_phone_cipher, row.customer_phone_iv, piiKeyForVersion(env, row.pii_key_version), `order:${orderId}:phone`),
    decryptOptional(row.delivery_address_cipher, row.delivery_address_iv, piiKeyForVersion(env, row.pii_key_version), `order:${orderId}:address`)
  ]);
  const [items, events] = await Promise.all([
    env.DB.prepare(`
      SELECT sku, product_name, quantity, unit_amount, lot_id
      FROM order_items WHERE order_id = ? ORDER BY product_name
    `).bind(orderId).all(),
    env.DB.prepare(`
      SELECT action, actor_ref, metadata_json, occurred_at
      FROM audit_events WHERE object_ref = ? ORDER BY occurred_at
    `).bind(orderId).all()
  ]);
  await env.DB.prepare(`
    INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
    VALUES (?, 'operator:route-desk', 'operations.order_viewed', 'order', ?, '{}', ?)
  `).bind(crypto.randomUUID(), orderId, Date.now()).run();
  return jsonResponse({
    id: row.id,
    reference: publicOrderReference(row.id),
    status: row.status,
    orderSource: row.subscription_id ? (row.checkout_id ? "subscription_initial" : "subscription_renewal") : "one_time",
    createdAt: row.created_at,
    recipient: { name: recipientName, email, phone },
    address: parseJson(addressText),
    serviceZip: row.service_zip,
    ageVerificationRef: row.age_verification_ref,
    retailLocation: row.retail_location,
    route: { locality: row.locality, deliveryDay: row.delivery_day, orderCutoff: row.order_cutoff },
    totals: {
      subtotalAmount: row.subtotal_amount,
      discountAmount: row.discount_amount,
      deliveryAmount: row.delivery_amount,
      taxAmount: row.tax_amount,
      totalAmount: row.total_amount,
      refundedAmount: row.refunded_amount,
      currency: row.currency
    },
    items: items.results || [],
    delivery: {
      id: row.delivery_id,
      invoiceNumber: row.invoice_number,
      status: row.delivery_status,
      assignedEmployeeRef: row.assigned_employee_ref,
      scheduledAt: row.scheduled_at,
      deliveredAt: row.delivered_at,
      idTypeChecked: row.id_type_checked,
      recipientAgeCheckedAt: row.recipient_age_checked_at,
      addressVerifiedAt: row.address_verified_at,
      failedReason: row.failed_reason
    },
    events: (events.results || []).map((event) => ({
      action: event.action,
      actorRef: event.actor_ref,
      metadata: parseJson(event.metadata_json),
      occurredAt: event.occurred_at
    }))
  });
}

export async function transitionDelivery(request, env, deliveryId) {
  await requireOperator(request, env);
  validateId(deliveryId, "delivery");
  const input = await readJson(request);
  const action = String(input?.action || "");
  const now = Date.now();
  const delivery = await env.DB.prepare(`
    SELECT delivery.*, orders.id AS order_id, orders.status AS order_status,
      zone.status AS zone_status, zone.effective_at AS zone_effective_at, zone.expires_at AS zone_expires_at,
      location.status AS location_status, location.license_expires_at, location.delivery_permit_expires_at
    FROM deliveries delivery
    JOIN orders ON orders.id = delivery.order_id
    LEFT JOIN checkout_attempts checkout ON checkout.id = orders.checkout_id
    LEFT JOIN subscriptions subscription ON subscription.id = orders.subscription_id
    JOIN delivery_zones zone ON zone.id = COALESCE(checkout.delivery_zone_id, subscription.delivery_zone_id)
    JOIN retail_locations location ON location.id = orders.source_retail_location_id
    WHERE delivery.id = ?
  `).bind(deliveryId).first();
  if (!delivery) throw httpError(404, "delivery_not_found", "Delivery not found.");

  let statement;
  if (action === "schedule") {
    if (!["pending", "failed"].includes(delivery.status)) throw invalidTransition();
    const employeeRef = validateEmployeeRef(input.employeeRef);
    const scheduledAt = parseTimestamp(input.scheduledAt);
    if (scheduledAt < now + 15 * 60 * 1000 || scheduledAt > now + OPERATING_HORIZON_MS) {
      throw httpError(409, "schedule_outside_operating_window", "Choose a time inside the active 14-day operating window.");
    }
    await requireDeliveryAuthorization(delivery, env, scheduledAt);
    statement = env.DB.prepare(`
      UPDATE deliveries
      SET status = 'scheduled', assigned_employee_ref = ?, scheduled_at = ?, delivered_at = NULL,
        id_type_checked = NULL, recipient_age_checked_at = NULL, address_verified_at = NULL,
        failed_reason = NULL, updated_at = ?
      WHERE id = ? AND status IN ('pending', 'failed')
    `).bind(employeeRef, scheduledAt, now, deliveryId);
  } else if (action === "start") {
    assertAssignedEmployee(delivery, input.employeeRef);
    if (delivery.status !== "scheduled") throw invalidTransition();
    await requireDeliveryAuthorization(delivery, env, now);
    statement = env.DB.prepare("UPDATE deliveries SET status = 'out_for_delivery', updated_at = ? WHERE id = ? AND status = 'scheduled'")
      .bind(now, deliveryId);
  } else if (action === "delivered") {
    assertAssignedEmployee(delivery, input.employeeRef);
    if (delivery.status !== "out_for_delivery") throw invalidTransition();
    await requireDeliveryAuthorization(delivery, env, now);
    const idType = String(input.idTypeChecked || "");
    if (!ID_TYPES.has(idType) || input.recipientAgeConfirmed !== true || input.addressConfirmed !== true) {
      throw httpError(400, "handoff_checks_required", "Record the accepted ID type, adult recipient check, and address check.");
    }
    statement = env.DB.prepare(`
      UPDATE deliveries
      SET status = 'delivered', delivered_at = ?, id_type_checked = ?, recipient_age_checked_at = ?,
        address_verified_at = ?, failed_reason = NULL, updated_at = ?
      WHERE id = ? AND status = 'out_for_delivery'
    `).bind(now, idType, now, now, now, deliveryId);
  } else if (action === "failed") {
    assertAssignedEmployee(delivery, input.employeeRef);
    if (delivery.status !== "out_for_delivery") throw invalidTransition();
    const reason = String(input.failureReason || "");
    if (!FAILURE_REASONS.has(reason)) throw httpError(400, "failure_reason_required", "Choose a valid failed-delivery reason.");
    statement = env.DB.prepare(`
      UPDATE deliveries SET status = 'failed', failed_reason = ?, updated_at = ?
      WHERE id = ? AND status = 'out_for_delivery'
    `).bind(reason, now, deliveryId);
  } else {
    throw httpError(400, "invalid_delivery_action", "Choose a valid delivery action.");
  }

  const result = await statement.run();
  if (Number(result.meta?.changes || 0) !== 1) throw httpError(409, "delivery_changed", "The delivery changed. Refresh before trying again.");
  return jsonResponse({ updated: true, deliveryId, action });
}

async function requireOperator(request, env) {
  if (String(env.OPS_API_TOKEN || "").length < 32) throw httpError(503, "operations_unconfigured", "Operations access is unavailable.");
  const token = String(request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  if (!token) throw httpError(401, "operator_unauthorized", "Operator authorization required.");
  const [actual, expected] = await Promise.all([sha256(token), sha256(env.OPS_API_TOKEN)]);
  if (!constantTimeEqual(actual, expected)) throw httpError(401, "operator_unauthorized", "Operator authorization required.");
}

async function decryptOptional(cipher, iv, key, aad) {
  if (!cipher || !iv) return null;
  return decryptText(cipher, iv, key, aad);
}

function validateId(value, kind) {
  if (!/^[0-9a-f-]{36}$/i.test(String(value || ""))) throw httpError(400, `invalid_${kind}_id`, `Invalid ${kind} reference.`);
}

function validateEmployeeRef(value) {
  const ref = String(value || "").trim();
  if (!/^[A-Za-z0-9._:-]{2,80}$/.test(ref)) throw httpError(400, "employee_required", "Enter a valid employee reference.");
  return ref;
}

function assertAssignedEmployee(delivery, value) {
  const ref = validateEmployeeRef(value);
  if (ref !== delivery.assigned_employee_ref) throw httpError(403, "employee_mismatch", "The assigned employee reference does not match.");
}

function parseTimestamp(value) {
  const timestamp = typeof value === "number" ? value : Date.parse(String(value || ""));
  if (!Number.isFinite(timestamp)) throw httpError(400, "invalid_schedule", "Enter a valid delivery time.");
  return Math.trunc(timestamp);
}

function clampInteger(value, minimum, maximum, fallback) {
  const number = Number(value);
  return Number.isInteger(number) && number >= minimum && number <= maximum ? number : fallback;
}

function publicOrderReference(id) {
  return `SS-${String(id).replace(/-/g, "").slice(0, 12).toUpperCase()}`;
}

function invalidTransition() {
  return httpError(409, "invalid_delivery_transition", "That delivery action is not valid for the current status.");
}

async function requireDeliveryAuthorization(delivery, env, at) {
  if (
    delivery.zone_status !== "active" ||
    Number(delivery.zone_effective_at) > at ||
    (delivery.zone_expires_at !== null && Number(delivery.zone_expires_at) <= at) ||
    delivery.location_status !== "active" ||
    Number(delivery.license_expires_at) <= at ||
    Number(delivery.delivery_permit_expires_at) <= at
  ) {
    throw httpError(409, "delivery_authorization_inactive", "The route or retail delivery authorization is not active for that time.");
  }
  const controls = await env.DB.prepare(`
    SELECT COUNT(*) AS count FROM compliance_controls
    WHERE control IN ('state_retail_license', 'delivery_permit', 'service_zone')
      AND approved = 1 AND approved_at <= ? AND (expires_at IS NULL OR expires_at > ?)
  `).bind(at, at).first();
  if (Number(controls?.count) !== 3) {
    throw httpError(409, "delivery_controls_inactive", "A required delivery control is not active for that time.");
  }
}

function parseJson(value) {
  try { return JSON.parse(value); } catch { return null; }
}

function constantTimeEqual(left, right) {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  return difference === 0;
}
