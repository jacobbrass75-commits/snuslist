const config = window.SNOOZE_CONFIG || { apiBase: "/api/v1" };
const SESSION_STORAGE_KEY = "snooze-order-session-id";
const SUPPORT_STORAGE_KEY = "snooze-support-email";
const pageUrl = new URL(window.location.href);
const querySessionId = pageUrl.searchParams.get("session_id");
const sessionResolution = resolveSessionId(querySessionId);
const sessionId = sessionResolution.value;
if (pageUrl.searchParams.has("session_id") && (!isValidSessionId(querySessionId) || sessionResolution.persisted)) {
  pageUrl.searchParams.delete("session_id");
  window.history.replaceState({}, "", `${pageUrl.pathname}${pageUrl.search}${pageUrl.hash}`);
}

const card = document.getElementById("order-status-card");
const reference = document.getElementById("order-reference");
const title = document.getElementById("order-status-title");
const message = document.getElementById("order-status-message");
const receipt = document.getElementById("order-receipt");
const actions = document.getElementById("order-status-actions");
const retryButton = document.getElementById("order-status-retry");
const support = document.getElementById("order-support");
const supportLink = document.getElementById("order-support-link");
let polling = false;

restoreSupportContact();
hydrateSupportContact();

retryButton.addEventListener("click", checkUntilSettled);

if (!isValidSessionId(sessionId)) {
  renderError("Order reference missing", "Open this page from the secure payment confirmation. No browser message is accepted as proof of payment.");
} else {
  checkUntilSettled();
}

async function checkUntilSettled() {
  if (polling || !isValidSessionId(sessionId)) return;
  polling = true;
  actions.hidden = true;
  retryButton.disabled = true;
  card.setAttribute("aria-busy", "true");
  title.textContent = "Confirming payment...";
  message.textContent = "Checking the server-confirmed payment and order record. Do not submit another payment.";
  let lastError;
  try {
    for (let attempt = 0; attempt < 6; attempt += 1) {
      try {
        const status = await fetchOrderStatus();
        lastError = undefined;
        renderStatus(status);
        if (status.paymentStatus !== "processing") return;
      } catch (error) {
        lastError = error;
        if (!isRetryableStatusError(error) || error.status === 0) break;
      }
      await delay(Math.min(5000, 900 + attempt * 450));
    }
    const retryable = !lastError || isRetryableStatusError(lastError);
    renderError(
      retryable ? "Still confirming" : "Order status unavailable",
      lastError?.userMessage || "The processor response has not reached the order system yet. Do not pay again; check again or refresh this page shortly.",
      retryable
    );
  } finally {
    polling = false;
    retryButton.disabled = false;
  }
}

async function fetchOrderStatus() {
  const response = await fetchWithTimeout(`${config.apiBase}/orders/status?session_id=${encodeURIComponent(sessionId)}`, {
    credentials: "same-origin",
    cache: "no-store",
    headers: { Accept: "application/json" }
  }, 8_000);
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
  actions.hidden = true;
  reference.textContent = `Order ${status.reference}`;
  const paymentStage = document.querySelector('[data-status-stage="payment"]');
  const reviewStage = document.querySelector('[data-status-stage="review"]');
  const deliveryStage = document.querySelector('[data-status-stage="delivery"]');
  const deliveryStatus = String(status.deliveryStatus || status.orderStatus || "");
  const scheduledAt = formatScheduledAt(status.scheduledAt);
  const supportEmail = String(status.supportEmail || "").trim();
  showSupportContact(supportEmail);

  reviewStage.querySelector("span").textContent = scheduledAt
    ? `Scheduled for ${scheduledAt}.`
    : status.deliveryDay
      ? `Typical route: ${String(status.deliveryDay)}. Appointment pending.`
      : "Begins only after payment is confirmed.";
  deliveryStage.querySelector("span").textContent = deliveryStatus === "delivered"
    ? "Completed with the required attended handoff checks."
    : deliveryStatus === "out_for_delivery"
      ? "Out for attended delivery; the verified recipient and government ID are required."
      : deliveryStatus === "failed"
        ? "The delivery attempt was not completed."
        : scheduledAt
          ? `Attended handoff scheduled for ${scheduledAt}.`
          : "Scheduling and ID check still required.";

  if (status.paymentStatus === "confirmed") {
    title.textContent = status.totals.refundedAmount > 0
      ? "Partial refund recorded."
      : status.mode === "subscription" ? "Monthly plan started." : "Payment confirmed.";
    message.textContent = status.totals.refundedAmount > 0
      ? "Part of this charge has been refunded. Any remaining route activity is shown below; contact the operator if you have questions."
      : ["scheduled", "out_for_delivery"].includes(deliveryStatus)
      ? `${scheduledAt ? `Your route is scheduled for ${scheduledAt}.` : "Your route has been scheduled."} The verified recipient and government ID are required at handoff.`
      : deliveryStatus === "delivered"
        ? "Your attended delivery is complete."
      : status.mode === "subscription"
        ? "Your first order is awaiting route review. A private billing-management link was sent by email; future paid renewals still require catalog, route, and inventory review."
        : "Your order is recorded and awaiting route review. Delivery is not scheduled yet.";
    paymentStage.classList.add("is-complete");
    paymentStage.querySelector("span").textContent = "Confirmed by the payment webhook and order record.";
    if (["scheduled", "out_for_delivery", "delivered"].includes(deliveryStatus)) reviewStage.classList.add("is-complete");
    if (deliveryStatus === "delivered") deliveryStage.classList.add("is-complete");
    try {
      sessionStorage.removeItem("snooze-cart");
      sessionStorage.removeItem("snooze-checkout-key");
      sessionStorage.removeItem("snooze-checkout-return");
    } catch { /* Payment status remains usable when browser storage is unavailable. */ }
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

function renderError(heading, body, allowRetry = false) {
  card.setAttribute("aria-busy", "false");
  reference.textContent = "Secure order status";
  title.textContent = heading;
  message.textContent = body;
  actions.hidden = !allowRetry;
}

async function hydrateSupportContact() {
  try {
    const response = await fetchWithTimeout(`${config.apiBase}/storefront`, {
      credentials: "same-origin",
      cache: "no-store",
      headers: { Accept: "application/json" }
    }, 8_000);
    if (!response.ok) return;
    const payload = await response.json();
    showSupportContact(payload.support?.email);
  } catch { /* The checkout session can still restore the previously cached support contact. */ }
}

async function fetchWithTimeout(url, options, timeoutMs) {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } catch (error) {
    if (error?.name === "AbortError") {
      const timeoutError = new Error("status_timeout");
      timeoutError.status = 0;
      timeoutError.userMessage = "The status check timed out. Do not pay again; use Check again in a moment.";
      throw timeoutError;
    }
    throw error;
  } finally {
    window.clearTimeout(timeout);
  }
}

function restoreSupportContact() {
  try { showSupportContact(sessionStorage.getItem(SUPPORT_STORAGE_KEY)); } catch { /* Status lookup may still supply it. */ }
}

function showSupportContact(value) {
  const supportEmail = String(value || "").trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(supportEmail)) return;
  supportLink.textContent = supportEmail;
  supportLink.href = `mailto:${supportEmail}`;
  support.hidden = false;
  try { sessionStorage.setItem(SUPPORT_STORAGE_KEY, supportEmail); } catch { /* The visible contact remains usable. */ }
}

function resolveSessionId(queryValue) {
  if (queryValue !== null) {
    const value = String(queryValue);
    return { value, persisted: isValidSessionId(value) && storeSessionId(value) };
  }
  try {
    const stored = sessionStorage.getItem(SESSION_STORAGE_KEY) || "";
    return { value: isValidSessionId(stored) ? stored : "", persisted: true };
  } catch {
    return { value: "", persisted: false };
  }
}

function storeSessionId(value) {
  try {
    sessionStorage.setItem(SESSION_STORAGE_KEY, value);
    return sessionStorage.getItem(SESSION_STORAGE_KEY) === value;
  } catch {
    return false;
  }
}

function isValidSessionId(value) {
  return /^cs_(?:test_|live_)?[A-Za-z0-9]+$/.test(String(value || ""));
}

function isRetryableStatusError(error) {
  const status = Number(error?.status || 0);
  return status === 0 || status === 404 || status === 409 || status === 429 || status >= 500;
}

function formatScheduledAt(value) {
  const milliseconds = Number(value);
  if (!Number.isFinite(milliseconds) || milliseconds <= 0) return "";
  const date = new Date(milliseconds);
  if (Number.isNaN(date.getTime())) return "";
  return new Intl.DateTimeFormat("en-US", {
    year: "numeric",
    month: "long",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    timeZone: "America/Denver",
    timeZoneName: "short"
  }).format(date);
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
