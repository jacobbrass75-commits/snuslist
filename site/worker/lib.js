export const API_PREFIX = "/api/v1";
export const MAX_BODY_BYTES = 16 * 1024;
export const WAITLIST_LANES = new Set(["mint", "citrus", "botanical", "coffee"]);
export const WAITLIST_CADENCES = new Set(["drops", "monthly"]);
export const REQUIRED_COMMERCE_CONTROLS = [
  "processor_approval",
  "state_retail_license",
  "delivery_permit",
  "exact_sku_catalog",
  "tax_configuration",
  "age_verification",
  "service_zone"
];

export function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...securityHeaders(),
      ...extraHeaders
    }
  });
}

export function securityHeaders() {
  return {
    "Content-Security-Policy": "default-src 'self'; base-uri 'self'; connect-src 'self' https://challenges.cloudflare.com; font-src 'self'; form-action 'self'; frame-ancestors 'none'; frame-src https://challenges.cloudflare.com; img-src 'self' data:; object-src 'none'; script-src 'self' https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline'; upgrade-insecure-requests",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=(), payment=()",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY"
  };
}

export function withSecurityHeaders(response, requestUrl) {
  const secured = new Response(response.body, response);
  for (const [key, value] of Object.entries(securityHeaders())) secured.headers.set(key, value);
  if (requestUrl.protocol === "https:") secured.headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  return secured;
}

export function assertSameOrigin(request) {
  const fetchSite = request.headers.get("Sec-Fetch-Site");
  if (fetchSite === "cross-site") throw httpError(403, "cross_site_request", "Request rejected.");
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(request.url).origin) throw httpError(403, "origin_mismatch", "Request rejected.");
}

export async function readJson(request) {
  const contentType = request.headers.get("Content-Type") || "";
  if (!contentType.toLowerCase().startsWith("application/json")) {
    throw httpError(415, "unsupported_media_type", "Send JSON content.");
  }
  const declaredLength = Number(request.headers.get("Content-Length") || 0);
  if (declaredLength > MAX_BODY_BYTES) throw httpError(413, "request_too_large", "Request is too large.");
  const body = await request.text();
  if (new TextEncoder().encode(body).byteLength > MAX_BODY_BYTES) throw httpError(413, "request_too_large", "Request is too large.");
  try {
    return JSON.parse(body);
  } catch {
    throw httpError(400, "invalid_json", "Request body is not valid JSON.");
  }
}

export function validateWaitlist(input, expectedConsentVersion) {
  const email = String(input?.email || "").trim().toLowerCase();
  const firstName = String(input?.firstName || "").trim();
  const postalCode = String(input?.postalCode || "").trim();
  const cadence = String(input?.cadence || "drops");
  const lanes = [...new Set(Array.isArray(input?.lanes) ? input.lanes.map(String) : [])];
  const website = String(input?.website || "").trim();

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    throw httpError(400, "invalid_email", "Enter a valid email address.");
  }
  if (firstName.length > 50) throw httpError(400, "invalid_first_name", "First name is too long.");
  if (!/^\d{5}$/.test(postalCode) || !postalCode.startsWith("8")) {
    throw httpError(400, "invalid_postal_code", "Enter a five-digit Colorado ZIP code.");
  }
  if (!WAITLIST_CADENCES.has(cadence)) throw httpError(400, "invalid_cadence", "Choose a valid update preference.");
  if (lanes.length > 4 || lanes.some((lane) => !WAITLIST_LANES.has(lane))) {
    throw httpError(400, "invalid_lanes", "Choose valid flavor interests.");
  }
  if (input?.ageAttested !== true) throw httpError(400, "age_attestation_required", "Confirm that you are at least 21.");
  if (input?.marketingConsent !== true) throw httpError(400, "consent_required", "Email consent is required to join the list.");
  if (input?.consentVersion !== expectedConsentVersion) throw httpError(409, "consent_version_changed", "The consent terms changed. Refresh and try again.");

  return { email, firstName, postalCode, cadence, lanes, website };
}

export function validatePostalCode(value) {
  const postalCode = String(value || "").trim();
  if (!/^\d{5}$/.test(postalCode)) throw httpError(400, "invalid_postal_code", "Enter a five-digit ZIP code.");
  return postalCode;
}

export function validateCart(input) {
  const mode = input?.mode === "one_time" ? "one_time" : null;
  const items = Array.isArray(input?.items) ? input.items : [];
  if (!mode) throw httpError(400, "invalid_checkout_mode", "Recurring checkout is not available.");
  if (!items.length || items.length > 20) throw httpError(400, "invalid_cart", "Your cart is empty or too large.");
  const normalized = items.map((item) => ({ sku: String(item?.sku || "").trim(), quantity: Number(item?.quantity) }));
  if (normalized.some((item) => !/^[A-Za-z0-9._-]{1,80}$/.test(item.sku) || !Number.isInteger(item.quantity) || item.quantity < 1 || item.quantity > 24)) {
    throw httpError(400, "invalid_cart", "Your cart contains an invalid item.");
  }
  if (new Set(normalized.map((item) => item.sku)).size !== normalized.length) throw httpError(400, "invalid_cart", "Combine duplicate cart items.");
  return { mode, items: normalized };
}

export function httpError(status, code, message) {
  const error = new Error(message);
  error.status = status;
  error.code = code;
  error.publicMessage = message;
  return error;
}

export function randomToken(bytes = 32) {
  const value = crypto.getRandomValues(new Uint8Array(bytes));
  return toBase64Url(value);
}

export async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(value)));
  return toHex(new Uint8Array(digest));
}

export async function hmac(value, encodedKey) {
  const keyBytes = fromBase64(encodedKey);
  if (keyBytes.byteLength < 32) throw new Error("HMAC key must decode to at least 32 bytes");
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(String(value)));
  return toHex(new Uint8Array(digest));
}

export async function encryptText(value, encodedKey) {
  if (value === "" || value == null) return { cipher: null, iv: null };
  const keyBytes = fromBase64(encodedKey);
  if (keyBytes.byteLength !== 32) throw new Error("PII encryption key must decode to exactly 32 bytes");
  const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(String(value)));
  return { cipher: toBase64Url(new Uint8Array(cipher)), iv: toBase64Url(iv) };
}

export function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64(value) {
  const normalized = String(value || "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
  const decoded = atob(padded);
  return Uint8Array.from(decoded, (character) => character.charCodeAt(0));
}

function toHex(bytes) {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}
