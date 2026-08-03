const config = window.SNOOZE_CONFIG || { apiBase: "/api/v1" };
const pageUrl = new URL(window.location.href);
const sessionId = pageUrl.searchParams.get("session_id") || "";
pageUrl.searchParams.delete("session_id");
window.history.replaceState({}, "", `${pageUrl.pathname}${pageUrl.search}${pageUrl.hash}`);

const card = document.getElementById("order-status-card");
const reference = document.getElementById("order-reference");
const title = document.getElementById("order-status-title");
const message = document.getElementById("order-status-message");
const receipt = document.getElementById("order-receipt");

if (!/^cs_(?:test_|live_)?[A-Za-z0-9]+$/.test(sessionId)) {
  renderError("Order reference missing", "Open this page from the secure payment confirmation. No browser message is accepted as proof of payment.");
} else {
  checkUntilSettled();
}

async function checkUntilSettled() {
  let lastError;
  for (let attempt = 0; attempt < 12; attempt += 1) {
    try {
      const status = await fetchOrderStatus();
      renderStatus(status);
      if (status.paymentStatus !== "processing") return;
    } catch (error) {
      lastError = error;
      if (![404, 409, 503].includes(error.status)) break;
    }
    await delay(Math.min(5000, 900 + attempt * 450));
  }
  renderError(
    "Still confirming",
    lastError?.userMessage || "The processor response has not reached the order system yet. Do not pay again; refresh this page shortly."
  );
}

async function fetchOrderStatus() {
  const response = await fetch(`${config.apiBase}/orders/status?session_id=${encodeURIComponent(sessionId)}`, {
    credentials: "same-origin",
    cache: "no-store",
    headers: { Accept: "application/json" }
  });
  let payload = {};
  try { payload = await response.json(); } catch { /* Use the generic status error. */ }
  if (!response.ok) {
    const error = new Error(payload.error || `Request failed (${response.status})`);
    error.status = response.status;
    error.userMessage = payload.message;
    throw error;
  }
  return payload;
}

function renderStatus(status) {
  card.setAttribute("aria-busy", status.paymentStatus === "processing" ? "true" : "false");
  reference.textContent = `Order ${status.reference}`;
  const paymentStage = document.querySelector('[data-status-stage="payment"]');
  const reviewStage = document.querySelector('[data-status-stage="review"]');
  const deliveryStage = document.querySelector('[data-status-stage="delivery"]');

  if (status.paymentStatus === "confirmed") {
    title.textContent = status.totals.refundedAmount > 0
      ? "Partial refund recorded."
      : status.mode === "subscription" ? "Monthly plan started." : "Payment confirmed.";
    message.textContent = status.totals.refundedAmount > 0
      ? "Part of this charge has been refunded. Any remaining route activity is shown below; contact the operator if you have questions."
      : status.orderStatus === "scheduled"
      ? "Your route has been scheduled. The verified recipient and government ID are required at handoff."
      : status.mode === "subscription"
        ? "Your first order is awaiting route review. A private billing-management link was sent by email; future paid renewals still require catalog, route, and inventory review."
        : "Your order is recorded and awaiting route review. Delivery is not scheduled yet.";
    paymentStage.classList.add("is-complete");
    paymentStage.querySelector("span").textContent = "Confirmed by the payment webhook and order record.";
    if (["scheduled", "out_for_delivery", "delivered"].includes(status.orderStatus)) reviewStage.classList.add("is-complete");
    if (status.orderStatus === "delivered") deliveryStage.classList.add("is-complete");
    sessionStorage.removeItem("snooze-cart");
    sessionStorage.removeItem("snooze-checkout-key");
    sessionStorage.removeItem("snooze-checkout-return");
  } else if (status.paymentStatus === "paid_exception") {
    title.textContent = "Payment received; manual review required.";
    message.textContent = "Do not submit another payment. The charge is recorded for operator reconciliation, but no delivery is scheduled.";
    paymentStage.classList.add("is-complete");
  } else if (["refunded", "disputed"].includes(status.paymentStatus)) {
    title.textContent = status.paymentStatus === "refunded" ? "Payment refunded." : "Payment disputed.";
    message.textContent = "This order is not eligible to proceed to delivery while the payment is in this state.";
  } else if (["failed", "expired"].includes(status.paymentStatus)) {
    title.textContent = status.paymentStatus === "expired" ? "Payment session expired." : "Payment was not completed.";
    message.textContent = "No confirmed order was created. Return to the shop to start a new checkout when available.";
  } else {
    title.textContent = "Confirming payment...";
    message.textContent = "The server is waiting for the signed processor event. Do not submit another payment.";
  }
  renderReceipt(status);
}

function renderReceipt(status) {
  const items = Array.isArray(status.items) ? status.items : [];
  receipt.hidden = false;
  receipt.innerHTML = [
    ...(status.mode === "subscription" ? ['<div class="order-receipt__line"><span>Plan</span><strong>Every 30 days</strong></div>'] : []),
    ...items.map((item) => `<div class="order-receipt__line"><span>${escapeHtml(item.display_name)} × ${Number(item.quantity)}</span><strong>${formatMoney(Number(item.unit_amount) * Number(item.quantity), status.totals.currency)}</strong></div>`),
    `<div class="order-receipt__line"><span>Subtotal</span><strong>${formatMoney(status.totals.subtotalAmount, status.totals.currency)}</strong></div>`,
    ...(status.totals.discountAmount ? [`<div class="order-receipt__line"><span>Discount</span><strong>−${formatMoney(status.totals.discountAmount, status.totals.currency)}</strong></div>`] : []),
    ...(status.totals.refundedAmount ? [`<div class="order-receipt__line"><span>Refunded</span><strong>−${formatMoney(status.totals.refundedAmount, status.totals.currency)}</strong></div>`] : []),
    `<div class="order-receipt__line"><span>Delivery</span><strong>${formatMoney(status.totals.deliveryAmount, status.totals.currency)}</strong></div>`,
    `<div class="order-receipt__line"><span>Tax</span><strong>${formatMoney(status.totals.taxAmount, status.totals.currency)}</strong></div>`,
    `<div class="order-receipt__total"><span>${status.mode === "subscription" ? "Charged today" : "Total"}</span><strong>${formatMoney(status.totals.totalAmount, status.totals.currency)}</strong></div>`
  ].join("");
}

function renderError(heading, body) {
  card.setAttribute("aria-busy", "false");
  reference.textContent = "Secure order status";
  title.textContent = heading;
  message.textContent = body;
}

function formatMoney(amount, currency = "usd") {
  return new Intl.NumberFormat("en-US", { style: "currency", currency: String(currency).toUpperCase() }).format((Number(amount) || 0) / 100);
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
  })[character]);
}

function delay(milliseconds) {
  return new Promise((resolve) => window.setTimeout(resolve, milliseconds));
}
