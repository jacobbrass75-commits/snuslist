import {
  clearCheckoutSession,
  financialTerminalView,
  isValidCheckoutSessionId,
  isValidStatusToken,
  normalizeStatusLocator,
  persistStatusAccess,
  resolveCheckoutSession,
  resolveStatusAccess
} from "./order-status-state.js";

const config = window.SNUS_CONFIG || { apiBase: "/api/v1" };
const SESSION_STORAGE_KEY = "snus-order-session-id";
const SUPPORT_STORAGE_KEY = "snus-support-email";
const pageUrl = new URL(window.location.href);
const hasExplicitSession = pageUrl.searchParams.has("session_id");
const querySessionId = pageUrl.searchParams.get("session_id");
const statusResolution = resolveStatusAccess({ url: pageUrl, storage: sessionStorage, hasExplicitSession });
const hasStatusSource = pageUrl.searchParams.has("ref") || Boolean(pageUrl.hash);
const sessionResolution = resolveCheckoutSession({
  queryValue: querySessionId,
  storage: sessionStorage,
  storageKey: SESSION_STORAGE_KEY,
  hasStatusSource,
  conflictingSources: statusResolution.conflictingSources
});
const sessionId = sessionResolution.value;
let statusToken = statusResolution.value;
let statusLocator = statusResolution.locator;
if (pageUrl.searchParams.has("session_id") && (!isValidSessionId(querySessionId) || sessionResolution.persisted)) {
  pageUrl.searchParams.delete("session_id");
}
if (pageUrl.hash) pageUrl.hash = "";
window.history.replaceState({}, "", `${pageUrl.pathname}${pageUrl.search}`);

const card = document.getElementById("order-status-card");
const reference = document.getElementById("order-reference");
const title = document.getElementById("order-status-title");
const message = document.getElementById("order-status-message");
const receipt = document.getElementById("order-receipt");
const financialAnnouncement = document.getElementById("order-financial-announcement");
const actions = document.getElementById("order-status-actions");
const retryButton = document.getElementById("order-status-retry");
const support = document.getElementById("order-support");
const supportLink = document.getElementById("order-support-link");
let polling = false;
let lastFinancialAnnouncement = "";

showSupportContact(config.supportEmail);
restoreSupportContact();
hydrateSupportContact();

retryButton.addEventListener("click", checkUntilSettled);

if (statusResolution.conflictingSources) {
  renderError("Conflicting order-status link", "This page contains both checkout-session and email-link credentials, so no order is shown. Open the original confirmation email or payment return by itself.");
} else if (statusResolution.invalidLocator || statusResolution.invalidFragment) {
  renderError("Order-status link invalid", "This secure order-status link is malformed. Open the original confirmation email or contact support; no stored order is shown as a fallback.");
} else if (!statusToken && !isValidCheckoutSessionId(sessionId)) {
  renderError("Order reference missing", "Open this page from the secure payment confirmation. No browser message is accepted as proof of payment.");
} else {
  checkUntilSettled();
}

async function checkUntilSettled() {
  if (polling || (!statusToken && !isValidCheckoutSessionId(sessionId))) return;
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
        if (status.paymentStatus !== "processing") {
          if (!statusToken && status.referenceType === "order") await bootstrapStatusAccess();
          return;
        }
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
  const endpoint = statusToken
    ? `${config.apiBase}/orders/status`
    : `${config.apiBase}/orders/status?session_id=${encodeURIComponent(sessionId)}`;
  const response = await fetchWithTimeout(endpoint, {
    credentials: "same-origin",
    cache: "no-store",
    headers: { Accept: "application/json", ...(statusToken ? { Authorization: `Bearer ${statusToken}` } : {}) }
  }, 8_000);
  let payload = {};
  try { payload = await response.json(); } catch { /* Use the generic status error. */ }
  if (!response.ok) {
    const error = new Error(payload.error || `Request failed (${response.status})`);
    error.status = response.status;
    error.userMessage = payload.message;
    throw error;
  }
  if (statusToken && statusLocator && normalizeStatusLocator(payload.reference) !== statusLocator) {
    const error = new Error("order_status_reference_mismatch");
    error.status = 409;
    error.userMessage = "This saved status link does not match the requested order. Reopen the original confirmation email.";
    throw error;
  }
  return payload;
}

async function bootstrapStatusAccess() {
  if (!isValidCheckoutSessionId(sessionId) || statusToken) return;
  try {
    const response = await fetchWithTimeout(`${config.apiBase}/orders/status-access`, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({ sessionId })
    }, 8_000);
    if (!response.ok) return;
    const payload = await response.json();
    if (!isValidStatusToken(payload.token)) return;
    const locator = normalizeStatusLocator(payload.reference);
    if (!locator) return;
    statusToken = payload.token;
    statusLocator = locator;
    persistStatusAccess(sessionStorage, statusLocator, statusToken);
    clearCheckoutSession(sessionStorage, SESSION_STORAGE_KEY);
    const locatorUrl = new URL(window.location.href);
    locatorUrl.searchParams.delete("session_id");
    locatorUrl.searchParams.set("ref", statusLocator);
    locatorUrl.hash = "";
    window.history.replaceState({}, "", `${locatorUrl.pathname}${locatorUrl.search}`);
  } catch { /* Status bootstrap is best-effort; the confirmation email carries an independent link. */ }
}

function renderStatus(status) {
  card.setAttribute("aria-busy", status.paymentStatus === "processing" ? "true" : "false");
  actions.hidden = true;
  const paymentStage = document.querySelector('[data-status-stage="payment"]');
  const reviewStage = document.querySelector('[data-status-stage="review"]');
  const deliveryStage = document.querySelector('[data-status-stage="delivery"]');
  const deliveryStatus = String(status.deliveryStatus || status.orderStatus || "");
  const scheduledAt = formatScheduledAt(status.scheduledAt);
  const supportEmail = String(status.supportEmail || "").trim();
  showSupportContact(supportEmail);
  for (const stage of [paymentStage, reviewStage, deliveryStage]) stage.classList.remove("is-complete", "is-warning");
  reference.textContent = `${status.referenceType === "order" ? "Order" : "Checkout"} ${status.reference}`;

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
      : deliveryStatus === "cancelled"
        ? "Payment is confirmed, but the route was cancelled. No delivery is scheduled; contact support with questions."
      : deliveryStatus === "failed"
        ? "Payment is confirmed, but the attended delivery attempt was not completed. The route team must review it before any next step."
      : status.mode === "subscription"
        ? "Your first order is awaiting route review. A private billing-management link was sent by email; future paid renewals still require catalog, route, and inventory review."
        : "Your order is recorded and awaiting route review. Delivery is not scheduled yet.";
    paymentStage.classList.add("is-complete");
    paymentStage.querySelector("span").textContent = "Confirmed by the payment webhook and order record.";
    if (deliveryStatus === "cancelled") {
      setTimelineStage(reviewStage, "Route cancelled; this order will not be scheduled.", "is-warning");
      setTimelineStage(deliveryStage, "No delivery will occur while this order is cancelled.", "is-warning");
    } else {
      setTimelineStage(reviewStage, scheduledAt
        ? `Scheduled for ${scheduledAt}.`
        : status.deliveryDay
          ? `Typical route: ${String(status.deliveryDay)}. Appointment pending.`
          : "Awaiting route review; no appointment has been set.",
      ["scheduled", "out_for_delivery", "delivered"].includes(deliveryStatus) ? "is-complete" : "");
      setTimelineStage(deliveryStage, deliveryStatus === "delivered"
        ? "Completed with the required attended handoff checks."
        : deliveryStatus === "out_for_delivery"
          ? "Out for attended delivery; the verified recipient and government ID are required."
          : deliveryStatus === "failed"
            ? "The delivery attempt was not completed."
            : scheduledAt
              ? `Attended handoff scheduled for ${scheduledAt}.`
              : "Not scheduled; attended handoff and ID check are still required.",
      deliveryStatus === "delivered" ? "is-complete" : deliveryStatus === "failed" ? "is-warning" : "");
    }
    try {
      sessionStorage.removeItem("snus-cart");
      sessionStorage.removeItem("snus-checkout-key");
      sessionStorage.removeItem("snus-checkout-return");
    } catch { /* Payment status remains usable when browser storage is unavailable. */ }
  } else if (status.paymentStatus === "paid_exception") {
    const exceptionRefunded = Number(status.totals?.refundedAmount || 0);
    title.textContent = exceptionRefunded > 0 ? "Charge exception; refund recorded." : "Charge received; totals under review.";
    message.textContent = exceptionRefunded > 0
      ? "Do not pay again. Stripe reports a charge and a verified refund, but the remaining breakdown still requires reconciliation. No delivery is scheduled."
      : "Do not pay again. Stripe reports a charge, but it did not reconcile to the saved checkout. No delivery is scheduled.";
    paymentStage.classList.add("is-warning");
    paymentStage.querySelector("span").textContent = "Charge reported by Stripe; order reconciliation required.";
    setTimelineStage(reviewStage, "Reconciliation required; route review is blocked.", "is-warning");
    setTimelineStage(deliveryStage, "No delivery is scheduled for this exception.", "is-warning");
  } else if (["refunded", "disputed"].includes(status.paymentStatus)) {
    const terminalView = financialTerminalView(status.paymentStatus, deliveryStatus);
    title.textContent = status.paymentStatus === "refunded" ? "Payment refunded." : "Payment disputed.";
    message.textContent = terminalView.message;
    setTimelineStage(paymentStage, terminalView.paymentText, "is-warning");
    setTimelineStage(reviewStage, terminalView.reviewText, terminalView.reviewClass);
    setTimelineStage(deliveryStage, terminalView.deliveryText, terminalView.deliveryClass);
  } else if (["failed", "expired"].includes(status.paymentStatus)) {
    title.textContent = status.paymentStatus === "expired" ? "Checkout expired." : "No charge confirmed.";
    message.textContent = "No confirmed order was created. This estimate is not a receipt; return to the shop to start a new checkout when available.";
    setTimelineStage(paymentStage, "No charge was confirmed by the server.");
    setTimelineStage(reviewStage, "Route review did not start.");
    setTimelineStage(deliveryStage, "No delivery is scheduled.");
  } else {
    title.textContent = "Confirming the charge...";
    message.textContent = "We have not confirmed a charge or order yet. Do not pay again. Tax and the final charged amount appear only after the signed Stripe event creates the order record.";
    setTimelineStage(paymentStage, "Waiting for a signed payment event and saved order record.");
    setTimelineStage(reviewStage, "Route review has not started.");
    setTimelineStage(deliveryStage, "No delivery is scheduled.");
  }
  renderReceipt(status);
}

function renderReceipt(status) {
  const items = Array.isArray(status.items) ? status.items : [];
  const totals = status.totals || {};
  const state = String(status.financialState || "estimate");
  receipt.hidden = false;
  receipt.dataset.financialState = state;
  if (state === "exception") {
    const providerReported = totals.reportedChargedAmount != null;
    const refundedAmount = Number(totals.refundedAmount || 0);
    const rows = [{
      label: providerReported ? "Reported charge" : "Charge amount",
      value: providerReported ? formatMoney(totals.reportedChargedAmount, totals.currency) : "Under review",
      total: true
    }, ...(refundedAmount > 0 ? [
      { label: "Refund recorded", value: `−${formatMoney(refundedAmount, totals.currency)}` },
      { label: "Net amount", value: formatMoney(totals.netPaidAmount, totals.currency), total: true }
    ] : [])];
    receipt.innerHTML = `${providerReported ? "<h2>Amount reported by Stripe</h2>" : "<h2>Charge amount under review</h2>"}<p class="order-receipt__note">Breakdown unavailable while we reconcile this charge.</p>${receiptRows(rows)}`;
    announceFinancialStatus(providerReported
      ? `Stripe reported a charge of ${formatMoney(totals.reportedChargedAmount, totals.currency)}${refundedAmount > 0 ? ` and a refund of ${formatMoney(refundedAmount, totals.currency)}` : ""}. The breakdown is under review.`
      : "The charge amount and breakdown are under review.");
    return;
  }
  const estimate = state === "estimate";
  const refunded = state === "refunded";
  const disputed = state === "disputed";
  const heading = estimate ? "Checkout estimate — not a receipt" : disputed ? "Recorded charge — payment disputed" : "Server-confirmed receipt";
  const rows = [
    ...(status.mode === "subscription" ? [{ label: "Plan", value: "Once per calendar month" }] : []),
    ...items.map((item) => ({
      label: `${escapeHtml(item.display_name)} &times; ${Number(item.quantity)}`,
      value: formatMoney(Number(item.unit_amount) * Number(item.quantity), totals.currency),
      labelIsHtml: true
    })),
    { label: estimate ? "Estimated merchandise" : "Merchandise", value: formatMoney(totals.subtotalAmount, totals.currency) },
    ...(totals.discountAmount ? [{ label: "Discount", value: `&minus;${formatMoney(totals.discountAmount, totals.currency)}`, valueIsHtml: true }] : []),
    { label: "Delivery", value: formatMoney(totals.deliveryAmount, totals.currency) },
    { label: "Tax", value: estimate ? "Pending confirmation" : formatMoney(totals.taxAmount, totals.currency) }
  ];
  if (estimate) {
    rows.push({ label: "Final charged amount", value: "Not yet confirmed", total: true });
    announceFinancialStatus("The final charged amount is not yet confirmed.");
  } else if (refunded) {
    rows.push({ label: "Original charge", value: formatMoney(totals.chargedAmount, totals.currency) });
    rows.push({ label: "Refunded", value: `&minus;${formatMoney(totals.refundedAmount, totals.currency)}`, valueIsHtml: true });
    rows.push({ label: "Net paid", value: formatMoney(totals.netPaidAmount, totals.currency), total: true });
    announceFinancialStatus(`Net paid after refund: ${formatMoney(totals.netPaidAmount, totals.currency)}.`);
  } else {
    rows.push({
      label: disputed ? "Original charge" : status.mode === "subscription" ? "Charged today" : "Total charged",
      value: formatMoney(totals.chargedAmount, totals.currency),
      total: true
    });
    announceFinancialStatus(`${disputed ? "Original charge" : "Final total charged"}: ${formatMoney(totals.chargedAmount, totals.currency)}.`);
  }
  receipt.innerHTML = `<h2>${heading}</h2><p class="order-receipt__note">${estimate ? "Tax and the final charged amount are still pending server confirmation." : "Tax and total match the signed Stripe payment event and saved order record."}</p>${receiptRows(rows)}`;
}

function receiptRows(rows) {
  return `<dl class="order-receipt__rows">${rows.map((row) => `<div class="order-receipt__row${row.total ? " order-receipt__total" : ""}"><dt>${row.labelIsHtml ? row.label : escapeHtml(row.label)}</dt><dd>${row.valueIsHtml ? row.value : escapeHtml(row.value)}</dd></div>`).join("")}</dl>`;
}

function announceFinancialStatus(value) {
  if (!financialAnnouncement || value === lastFinancialAnnouncement) return;
  lastFinancialAnnouncement = value;
  financialAnnouncement.textContent = value;
}

function setTimelineStage(stage, text, stateClass = "") {
  stage.querySelector("span").textContent = text;
  if (stateClass) stage.classList.add(stateClass);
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
