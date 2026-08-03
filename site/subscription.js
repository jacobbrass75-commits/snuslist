const config = window.SNUS_CONFIG || { apiBase: "/api/v1" };

const token = readAndRemoveManageToken();
const main = document.getElementById("subscription-main");
const loading = document.getElementById("subscription-loading");
const content = document.getElementById("subscription-content");
const errorPanel = document.getElementById("subscription-error");
const errorCopy = document.getElementById("subscription-error-copy");
const portalButton = document.getElementById("subscription-portal");
const actionStatus = document.getElementById("subscription-action-status");
const support = document.getElementById("subscription-support");
const supportLink = document.getElementById("subscription-support-link");
const subscriptionAnnouncement = document.getElementById("subscription-announcement");

document.getElementById("subscription-retry").addEventListener("click", loadSubscription);
document.getElementById("subscription-refresh").addEventListener("click", loadSubscription);
portalButton.addEventListener("click", openPortal);
showSupportContact(config.supportEmail);
restoreSupportContact();
hydrateSupportContact();

if (token) loadSubscription();
else showError("Use the secure management link from your latest Snus Supply email.", false);

async function loadSubscription() {
  if (!token) return;
  setLoading(true);
  try {
    const subscription = await apiFetch("/subscriptions/status", {
      method: "POST",
      body: JSON.stringify({ token })
    });
    renderSubscription(subscription);
    showSupportContact(subscription.supportEmail);
    errorPanel.hidden = true;
    content.hidden = false;
    announceSubscriptionLoaded();
  } catch (error) {
    showError(error.userMessage || "This secure management link is invalid, expired, or temporarily unavailable.");
  } finally {
    setLoading(false);
  }
}

async function openPortal() {
  if (!token || portalButton.disabled) return;
  portalButton.disabled = true;
  portalButton.textContent = "Opening secure portal...";
  actionStatus.textContent = "Creating a processor-hosted management session.";
  try {
    const payload = await apiFetch("/subscriptions/portal", {
      method: "POST",
      body: JSON.stringify({ token })
    });
    const portalUrl = new URL(payload.url);
    if (portalUrl.protocol !== "https:") throw new Error("Invalid portal URL");
    window.location.assign(portalUrl.href);
  } catch (error) {
    actionStatus.textContent = error.userMessage || "Subscription management is temporarily unavailable. No change was made.";
    portalButton.disabled = false;
    portalButton.textContent = "Open secure billing portal";
  }
}

function renderSubscription(subscription) {
  const items = Array.isArray(subscription.items) ? subscription.items : [];
  const currency = "usd";
  const subtotal = items.reduce((sum, item) => sum + Number(item.unit_amount || 0) * positiveInteger(item.quantity), 0);
  const status = normalizedStatus(subscription.status);

  document.getElementById("subscription-reference").textContent = subscription.reference || "Monthly renewal";
  const statusElement = document.getElementById("subscription-status");
  statusElement.textContent = subscriptionStatusLabel(status, subscription.cancelAt);
  statusElement.dataset.status = status;
  document.getElementById("subscription-cadence").textContent = "Once per calendar month";
  document.getElementById("subscription-next-charge").textContent = subscription.nextChargeAt
    ? formatDate(subscription.nextChargeAt)
    : status === "active" ? "Pending processor schedule" : "No future charge scheduled";
  document.getElementById("subscription-subtotal").textContent = formatMoney(subtotal, currency);

  const cancelRow = document.getElementById("subscription-cancel-row");
  cancelRow.hidden = !subscription.cancelAt;
  document.getElementById("subscription-cancel-date").textContent = subscription.cancelAt
    ? `Ends ${formatDate(subscription.cancelAt)}`
    : "";

  const itemList = document.getElementById("subscription-items");
  itemList.replaceChildren(...items.map((item) => {
    const quantity = positiveInteger(item.quantity);
    const unitAmount = Number(item.unit_amount || 0);
    const row = document.createElement("li");
    const copy = document.createElement("span");
    const name = document.createElement("strong");
    const detail = document.createElement("small");
    const amount = document.createElement("b");
    name.textContent = String(item.product_name || item.sku || "Verified product");
    detail.textContent = `${formatMoney(unitAmount, currency)} x ${quantity} per calendar month`;
    amount.textContent = formatMoney(unitAmount * quantity, currency);
    copy.append(name, detail);
    row.append(copy, amount);
    return row;
  }));

  const latest = subscription.latestOrder;
  document.getElementById("latest-order-empty").hidden = Boolean(latest);
  document.getElementById("latest-order-details").hidden = !latest;
  if (latest) {
    document.getElementById("latest-order-reference").textContent = latest.reference || "Latest order";
    document.getElementById("latest-order-status").textContent = readableStatus(latest.status, "Order received");
    document.getElementById("latest-delivery-status").textContent = readableStatus(latest.deliveryStatus, "Route review pending");
    document.getElementById("latest-delivery-date").textContent = latest.scheduledAt ? formatDateTime(latest.scheduledAt) : "Not scheduled yet";
    document.getElementById("latest-order-total").textContent = formatMoney(latest.totalAmount, latest.currency || currency);
  }

  const inactive = ["cancelled", "ended"].includes(status);
  actionStatus.textContent = inactive
    ? "This renewal has no future charge scheduled. The billing portal remains available for records."
    : "Changes are completed in the secure billing portal.";
  portalButton.textContent = "Open secure billing portal";
  portalButton.disabled = false;
}

function readAndRemoveManageToken() {
  const storageKey = "snus-subscription-manage-token";
  const fragment = new URLSearchParams(window.location.hash.replace(/^#/, ""));
  const query = new URLSearchParams(window.location.search);
  if (query.has("token")) {
    try { sessionStorage.removeItem(storageKey); } catch { /* Fail closed even when storage is unavailable. */ }
    window.history.replaceState({}, document.title, window.location.pathname);
    return "";
  }
  const fragmentCredentialPresent = fragment.has("token");
  const supplied = fragment.get("token") || "";
  if (fragmentCredentialPresent && /^[A-Za-z0-9_-]{40,100}$/.test(supplied)) {
    let persisted = false;
    try {
      sessionStorage.setItem(storageKey, supplied);
      persisted = sessionStorage.getItem(storageKey) === supplied;
    } catch { /* Keep the no-referrer URL credential for reload recovery. */ }
    if (persisted) window.history.replaceState({}, document.title, window.location.pathname);
    return supplied;
  }
  if (fragmentCredentialPresent) {
    try { sessionStorage.removeItem(storageKey); } catch { /* Explicit invalid access still fails closed. */ }
    window.history.replaceState({}, document.title, window.location.pathname);
    return "";
  }
  let stored = "";
  try { stored = sessionStorage.getItem(storageKey) || ""; } catch { /* Require a fresh secure link. */ }
  if (/^[A-Za-z0-9_-]{40,100}$/.test(stored)) return stored;
  try { sessionStorage.removeItem(storageKey); } catch { /* Nothing usable was retained. */ }
  return "";
}

function setLoading(isLoading) {
  main.setAttribute("aria-busy", String(isLoading));
  loading.hidden = !isLoading;
  document.getElementById("subscription-refresh").disabled = isLoading;
  if (isLoading) subscriptionAnnouncement.textContent = "";
}

function announceSubscriptionLoaded() {
  const status = document.getElementById("subscription-status").textContent.trim();
  const nextCharge = document.getElementById("subscription-next-charge").textContent.trim();
  subscriptionAnnouncement.textContent = `Renewal loaded. ${status}. Next charge: ${nextCharge}.`;
}

function showError(message, allowRetry = true) {
  content.hidden = true;
  loading.hidden = true;
  main.setAttribute("aria-busy", "false");
  errorCopy.textContent = message;
  document.getElementById("subscription-retry").hidden = !allowRetry || !token;
  errorPanel.hidden = false;
  errorPanel.querySelector("h2")?.focus({ preventScroll: true });
}

async function apiFetch(path, options) {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 10_000);
  let response;
  try {
    response = await fetch(`${config.apiBase}${path}`, {
      credentials: "same-origin",
      cache: "no-store",
      ...options,
      signal: controller.signal,
      headers: { "Content-Type": "application/json", ...(options?.headers || {}) }
    });
  } catch (error) {
    if (error?.name === "AbortError") {
      const timeoutError = new Error("request_timeout");
      timeoutError.userMessage = "The secure request timed out. No change was made; try again in a moment.";
      throw timeoutError;
    }
    throw error;
  } finally {
    window.clearTimeout(timeout);
  }
  let payload = {};
  try { payload = await response.json(); } catch { payload = {}; }
  if (!response.ok) {
    const error = new Error(payload.error || `Request failed (${response.status})`);
    error.userMessage = payload.message;
    throw error;
  }
  return payload;
}

async function hydrateSupportContact() {
  try {
    const payload = await apiFetch("/storefront", { method: "GET" });
    showSupportContact(payload.support?.email);
  } catch { /* A prior page or subscription response may still supply support. */ }
}

function restoreSupportContact() {
  try { showSupportContact(sessionStorage.getItem("snus-support-email")); } catch { /* Network responses may still supply it. */ }
}

function showSupportContact(value) {
  const supportEmail = String(value || "").trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(supportEmail)) return;
  supportLink.textContent = supportEmail;
  supportLink.href = `mailto:${supportEmail}`;
  support.hidden = false;
  try { sessionStorage.setItem("snus-support-email", supportEmail); } catch { /* The visible contact remains usable. */ }
}

function normalizedStatus(value) {
  const status = String(value || "").toLowerCase();
  return ["active", "past_due", "paused", "cancelled", "ended"].includes(status) ? status : "ended";
}

function subscriptionStatusLabel(status, cancelAt) {
  if (cancelAt && status === "active") return "Cancels at period end";
  return ({ active: "Active", past_due: "Payment needs attention", paused: "Paused", cancelled: "Cancelled", ended: "Ended" })[status];
}

function readableStatus(value, fallback) {
  const text = String(value || "").replace(/_/g, " ").trim();
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : fallback;
}

function positiveInteger(value) {
  const number = Number(value);
  return Number.isInteger(number) && number > 0 ? number : 0;
}

function formatMoney(amount, currency = "usd") {
  return new Intl.NumberFormat("en-US", { style: "currency", currency: String(currency).toUpperCase() })
    .format((Number(amount) || 0) / 100);
}

function formatDate(value) {
  return new Intl.DateTimeFormat("en-US", { dateStyle: "long", timeZone: "America/Denver" }).format(new Date(Number(value)));
}

function formatDateTime(value) {
  return new Intl.DateTimeFormat("en-US", {
    year: "numeric",
    month: "long",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    timeZone: "America/Denver",
    timeZoneName: "short"
  }).format(new Date(Number(value)));
}
