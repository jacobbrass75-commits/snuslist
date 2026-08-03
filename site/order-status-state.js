const STATUS_TOKEN_STORAGE_PREFIX = "snus-order-status-token";
const LEGACY_STATUS_TOKEN_STORAGE_KEY = "snus-order-status-token";

export function normalizeStatusLocator(value) {
  const locator = String(value || "").trim().toUpperCase();
  return /^SS-[A-F0-9]{12}$/.test(locator) ? locator : "";
}

export function isValidStatusToken(value) {
  return /^ost_[A-Za-z0-9_-]{40,100}$/.test(String(value || ""));
}

export function isValidCheckoutSessionId(value) {
  return /^cs_(?:test_|live_)?[A-Za-z0-9]+$/.test(String(value || ""));
}

export function resolveCheckoutSession({ queryValue, storage, storageKey, hasStatusSource = false, conflictingSources = false }) {
  if (conflictingSources || hasStatusSource) {
    removeStorage(storage, storageKey);
    return { value: "", persisted: false };
  }
  if (queryValue !== null) {
    const value = String(queryValue);
    if (!isValidCheckoutSessionId(value)) return { value, persisted: false };
    const persisted = writeStorage(storage, storageKey, value);
    return { value, persisted };
  }
  const stored = readStorage(storage, storageKey);
  return { value: isValidCheckoutSessionId(stored) ? stored : "", persisted: true };
}

export function clearCheckoutSession(storage, storageKey) {
  removeStorage(storage, storageKey);
}

export function resolveStatusAccess({ url, storage, hasExplicitSession = false }) {
  const locatorParameterPresent = url.searchParams.has("ref");
  const locator = normalizeStatusLocator(url.searchParams.get("ref"));
  const fragment = new URLSearchParams(String(url.hash || "").replace(/^#/, ""));
  const hasFragmentToken = fragment.has("token");
  const fragmentToken = fragment.get("token") || "";
  if (locatorParameterPresent && !locator) {
    clearStatusAccess(storage, "");
    return { value: "", locator: "", fromFragment: false, invalidLocator: true, invalidFragment: false, conflictingSources: false };
  }
  if (hasExplicitSession && (hasFragmentToken || locatorParameterPresent)) {
    clearStatusAccess(storage, locator);
    return { value: "", locator, fromFragment: true, invalidLocator: false, invalidFragment: false, conflictingSources: true };
  }
  if (hasFragmentToken && !isValidStatusToken(fragmentToken)) {
    clearStatusAccess(storage, locator);
    return { value: "", locator, fromFragment: true, invalidLocator: false, invalidFragment: true, conflictingSources: false };
  }
  if (hasFragmentToken) {
    clearLegacyStatusAccess(storage);
    if (locator) persistStatusAccess(storage, locator, fragmentToken);
    return { value: fragmentToken, locator, fromFragment: true, invalidLocator: false, invalidFragment: false, conflictingSources: false };
  }
  clearLegacyStatusAccess(storage);
  if (hasExplicitSession || !locator) {
    return { value: "", locator, fromFragment: false, invalidLocator: false, invalidFragment: false, conflictingSources: false };
  }
  const stored = readStorage(storage, statusTokenStorageKey(locator));
  return {
    value: isValidStatusToken(stored) ? stored : "",
    locator,
    fromFragment: false,
    invalidLocator: false,
    invalidFragment: false,
    conflictingSources: false
  };
}

export function persistStatusAccess(storage, locator, token) {
  const normalized = normalizeStatusLocator(locator);
  if (!normalized || !isValidStatusToken(token)) return false;
  try {
    storage.setItem(statusTokenStorageKey(normalized), token);
    return storage.getItem(statusTokenStorageKey(normalized)) === token;
  } catch {
    return false;
  }
}

export function financialTerminalView(paymentStatus, deliveryStatus) {
  if (!["refunded", "disputed"].includes(paymentStatus)) return null;
  const refund = paymentStatus === "refunded";
  const paymentText = refund ? "The refund is recorded in the saved order." : "A payment dispute is recorded on this order.";
  if (deliveryStatus === "delivered") {
    return {
      message: `This financial update was recorded after the attended delivery was completed. Contact support with any ${refund ? "refund" : "dispute"} questions.`,
      paymentText,
      reviewText: "Route review was completed before this financial update.",
      deliveryText: "Attended delivery was completed before this financial update.",
      reviewClass: "is-complete",
      deliveryClass: "is-complete"
    };
  }
  if (deliveryStatus === "cancelled") {
    return {
      message: "This order is not eligible to proceed to delivery while the payment is in this state.",
      paymentText,
      reviewText: "Route activity is cancelled while this financial state applies.",
      deliveryText: "No delivery will occur for this cancelled order.",
      reviewClass: "is-warning",
      deliveryClass: "is-warning"
    };
  }
  return {
    message: "Further route activity is blocked while this financial state is reviewed.",
    paymentText,
    reviewText: "Route activity is paused; operator review is required.",
    deliveryText: deliveryStatus === "failed" ? "The prior delivery attempt was not completed." : "No further handoff may occur while payment review is open.",
    reviewClass: "is-warning",
    deliveryClass: "is-warning"
  };
}

function statusTokenStorageKey(locator) {
  return `${STATUS_TOKEN_STORAGE_PREFIX}:${locator}`;
}

function clearStatusAccess(storage, locator) {
  clearLegacyStatusAccess(storage);
  if (!locator) return;
  try { storage.removeItem(statusTokenStorageKey(locator)); } catch { /* Explicit invalid access still fails closed in memory. */ }
}

function clearLegacyStatusAccess(storage) {
  try { storage.removeItem(LEGACY_STATUS_TOKEN_STORAGE_KEY); } catch { /* Legacy access is never restored. */ }
}

function readStorage(storage, key) {
  try { return storage.getItem(key) || ""; } catch { return ""; }
}

function writeStorage(storage, key, value) {
  try {
    storage.setItem(key, value);
    return storage.getItem(key) === value;
  } catch {
    return false;
  }
}

function removeStorage(storage, key) {
  try { storage.removeItem(key); } catch { /* Explicit access isolation still fails closed in memory. */ }
}
