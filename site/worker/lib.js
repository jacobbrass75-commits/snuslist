export const API_PREFIX = "/api/v1";
import { POLICY_RELEASE } from "./policy-release.js";

export const MAX_BODY_BYTES = 16 * 1024;
export const MAX_WEBHOOK_BODY_BYTES = 256 * 1024;
export const WAITLIST_LANES = new Set(["mint", "citrus", "botanical", "coffee"]);
export const WAITLIST_CADENCES = new Set(["drops", "monthly"]);
export const REQUIRED_COMMERCE_CONTROLS = [
  "final_policies",
  "processor_approval",
  "state_retail_license",
  "delivery_permit",
  "exact_sku_catalog",
  "product_media_rights",
  "tax_configuration",
  "age_verification",
  "service_zone",
  "notification_delivery",
  "delivery_employee_eligibility",
  "non_event_delivery"
];
export const SUBSCRIPTION_CONTROL = "subscription_approval";

export function hasConfiguredBusinessContact(env) {
  const businessName = String(env.BUSINESS_NAME || "").trim();
  const postalAddress = String(env.BUSINESS_POSTAL_ADDRESS || "").trim();
  const supportEmail = String(env.SUPPORT_EMAIL || "").trim();
  const placeholderText = /(?:placeholder|replace[- _]?me|legal entity|licensed street address|your business|example\.(?:com|net|org|test))/i;
  return businessName.length >= 2 && businessName.length <= 100 &&
    postalAddress.length >= 10 && postalAddress.length <= 300 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(supportEmail) &&
    !placeholderText.test(`${businessName} ${postalAddress} ${supportEmail}`);
}

export function configuredPolicyEvidenceRef(env) {
  const digest = String(env.POLICY_DOCUMENT_DIGEST || "").trim().toLowerCase();
  return POLICY_RELEASE.status === "final" && digest === POLICY_RELEASE.sha256
    ? POLICY_RELEASE.evidenceRef
    : null;
}

export function policyReleaseVersionsMatch(privacyVersion, termsVersion) {
  const versions = Object.fromEntries(POLICY_RELEASE.documents.map((document) => [document.kind, document.version]));
  return POLICY_RELEASE.status === "final" && privacyVersion === versions.privacy && termsVersion === versions.terms;
}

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
  for (const [key, value] of Object.entries(securityHeaders())) {
    if (key === "Referrer-Policy" && secured.headers.get(key) === "no-referrer") continue;
    secured.headers.set(key, value);
  }
  if (requestUrl.protocol === "https:") secured.headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  return secured;
}

export function withStaticAssetHeaders(response, requestUrl) {
  const secured = withSecurityHeaders(response, requestUrl);
  const path = requestUrl.pathname;
  const immutableBuildAsset = /^\/assets\/[^/]+-[A-Za-z0-9_-]{8,}\.(?:css|js)$/i.test(path);
  const versionedMedia = /\.(?:avif|gif|ico|jpe?g|png|webp|woff2?)$/i.test(path);

  if (response.status >= 400) secured.headers.set("Cache-Control", "no-store");
  else if (immutableBuildAsset) secured.headers.set("Cache-Control", "public, max-age=31536000, immutable");
  else if (versionedMedia) secured.headers.set("Cache-Control", "public, max-age=86400, stale-while-revalidate=604800");
  else secured.headers.set("Cache-Control", "no-cache");

  secured.headers.set("X-Robots-Tag", "noindex, nofollow, noarchive");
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
  const body = new TextDecoder().decode(await readBoundedBytes(request, MAX_BODY_BYTES));
  try {
    return JSON.parse(body);
  } catch {
    throw httpError(400, "invalid_json", "Request body is not valid JSON.");
  }
}

export async function readRawBody(request, maximumBytes = MAX_WEBHOOK_BODY_BYTES) {
  return new TextDecoder().decode(await readBoundedBytes(request, maximumBytes));
}

export async function readBoundedFormData(request, maximumBytes) {
  const contentType = String(request.headers.get("Content-Type") || "");
  const body = await readBoundedBytes(request, maximumBytes);
  return new Request(request.url, {
    method: "POST",
    headers: { "Content-Type": contentType },
    body
  }).formData();
}

export async function readBoundedResponseJson(response, maximumBytes = 512 * 1024) {
  const tooLarge = () => {
    const error = new Error("Provider response is too large.");
    error.code = "provider_response_too_large";
    return error;
  };
  const body = new TextDecoder().decode(await readBoundedBytes(response, maximumBytes, tooLarge));
  try {
    return JSON.parse(body);
  } catch (error) {
    if (error?.code === "provider_response_too_large") throw error;
    const invalid = new Error("Provider response is not valid JSON.");
    invalid.code = "provider_response_invalid_json";
    throw invalid;
  }
}

async function readBoundedBytes(message, maximumBytes, tooLarge = () => httpError(413, "request_too_large", "Request is too large.")) {
  const declaredLength = Number(message.headers.get("Content-Length"));
  if (Number.isFinite(declaredLength) && declaredLength > maximumBytes) {
    try {
      await message.body?.cancel();
    } catch {
      // The size error remains authoritative if cancellation itself fails.
    }
    throw tooLarge();
  }
  if (!message.body) return new Uint8Array();

  const reader = message.body.getReader();
  const chunks = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > maximumBytes) {
        try {
          await reader.cancel();
        } catch {
          // The size error remains authoritative if cancellation itself fails.
        }
        throw tooLarge();
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const body = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return body;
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
  if (!/^803\d{2}$/.test(postalCode)) {
    throw httpError(400, "invalid_postal_code", "Enter a five-digit Boulder-area ZIP code beginning with 803.");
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
  if (!/^803\d{2}$/.test(postalCode)) {
    throw httpError(400, "invalid_postal_code", "Enter a five-digit Boulder-area ZIP code beginning with 803.");
  }
  return postalCode;
}

export function validateCart(input) {
  const mode = ["one_time", "subscription"].includes(input?.mode) ? input.mode : null;
  const items = Array.isArray(input?.items) ? input.items : [];
  if (!mode) throw httpError(400, "invalid_checkout_mode", "Choose a valid checkout option.");
  if (!items.length || items.length > 20) throw httpError(400, "invalid_cart", "Your cart is empty or too large.");
  const normalized = items.map((item) => ({ sku: String(item?.sku || "").trim(), quantity: Number(item?.quantity) }));
  if (normalized.some((item) => !/^[A-Za-z0-9._-]{1,80}$/.test(item.sku) || !Number.isInteger(item.quantity) || item.quantity < 1 || item.quantity > 24)) {
    throw httpError(400, "invalid_cart", "Your cart contains an invalid item.");
  }
  if (new Set(normalized.map((item) => item.sku)).size !== normalized.length) throw httpError(400, "invalid_cart", "Combine duplicate cart items.");
  const subscriptionTermsVersion = String(input?.subscriptionTermsVersion || "").trim();
  if (mode === "subscription" && (input?.recurringConsent !== true || !/^[A-Za-z0-9._:-]{8,100}$/.test(subscriptionTermsVersion))) {
    throw httpError(400, "recurring_consent_required", "Review and accept the monthly renewal terms.");
  }
  return {
    mode,
    items: normalized.sort((left, right) => left.sku.localeCompare(right.sku)),
    recurringConsent: mode === "subscription",
    subscriptionTermsVersion: mode === "subscription" ? subscriptionTermsVersion : null
  };
}

export function validateDeliveryDetails(input, expectedPolicies) {
  const recipientName = cleanText(input?.recipientName, 100);
  const email = String(input?.email || "").trim().toLowerCase();
  const phoneDigits = String(input?.phone || "").replace(/\D/g, "");
  const line1 = cleanText(input?.line1, 120);
  const line2 = cleanText(input?.line2, 80);
  const city = cleanText(input?.city, 80);
  const state = String(input?.state || "").trim().toUpperCase();
  const postalCode = validatePostalCode(input?.postalCode);
  const country = String(input?.country || "US").trim().toUpperCase();

  if (recipientName.length < 2) throw httpError(400, "invalid_recipient", "Enter the recipient's full name.");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) throw httpError(400, "invalid_email", "Enter a valid email address.");
  if (!(phoneDigits.length === 10 || (phoneDigits.length === 11 && phoneDigits.startsWith("1")))) throw httpError(400, "invalid_phone", "Enter a valid U.S. mobile number.");
  if (line1.length < 4 || /\bP\.?\s*O\.?\s*Box\b/i.test(line1)) throw httpError(400, "invalid_address", "Enter a physical Boulder-area delivery address, not a P.O. box.");
  if (city.length < 2 || state !== "CO" || country !== "US") throw httpError(400, "invalid_address", "Enter a physical Boulder-area delivery address.");
  if (input?.acceptPolicies !== true) throw httpError(400, "policy_consent_required", "Accept the Privacy Notice and Terms to continue.");
  if (input?.privacyPolicyVersion !== expectedPolicies?.privacyPolicyVersion || input?.termsVersion !== expectedPolicies?.termsVersion) {
    throw httpError(409, "policy_version_changed", "The checkout terms changed. Refresh and review them again.");
  }

  return {
    recipientName,
    email,
    phone: phoneDigits.length === 10 ? `+1${phoneDigits}` : `+${phoneDigits}`,
    address: { line1, line2, city, state: "CO", postalCode, country: "US" },
    privacyPolicyVersion: expectedPolicies.privacyPolicyVersion,
    termsVersion: expectedPolicies.termsVersion
  };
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

export async function hmacText(value, rawKey) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(String(rawKey)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(String(value)));
  return toHex(new Uint8Array(digest));
}

export async function verifyTimedSignature(payload, signatureHeader, secret, nowSeconds = Math.floor(Date.now() / 1000), toleranceSeconds = 300) {
  const parts = String(signatureHeader || "").split(",").map((part) => part.trim());
  const timestamp = Number(parts.find((part) => part.startsWith("t="))?.slice(2));
  const signatures = parts.filter((part) => part.startsWith("v1=")).map((part) => part.slice(3));
  if (!Number.isInteger(timestamp) || !signatures.length || Math.abs(nowSeconds - timestamp) > toleranceSeconds) return false;
  const expected = await hmacText(`${timestamp}.${payload}`, secret);
  return signatures.some((signature) => constantTimeEqual(signature, expected));
}

export async function encryptText(value, encodedKey, additionalData = "") {
  if (value === "" || value == null) return { cipher: null, iv: null };
  const keyBytes = fromBase64(encodedKey);
  if (keyBytes.byteLength !== 32) throw new Error("PII encryption key must decode to exactly 32 bytes");
  const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const algorithm = { name: "AES-GCM", iv };
  if (additionalData) algorithm.additionalData = new TextEncoder().encode(additionalData);
  const cipher = await crypto.subtle.encrypt(algorithm, key, new TextEncoder().encode(String(value)));
  return { cipher: toBase64Url(new Uint8Array(cipher)), iv: toBase64Url(iv) };
}

export async function decryptText(cipher, iv, encodedKey, additionalData = "") {
  const keyBytes = fromBase64(encodedKey);
  if (keyBytes.byteLength !== 32) throw new Error("PII encryption key must decode to exactly 32 bytes");
  const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
  const algorithm = { name: "AES-GCM", iv: fromBase64(iv) };
  if (additionalData) algorithm.additionalData = new TextEncoder().encode(additionalData);
  const plain = await crypto.subtle.decrypt(algorithm, key, fromBase64(cipher));
  return new TextDecoder().decode(plain);
}

export function piiKeyForVersion(env, version) {
  const requested = Number(version);
  const current = Number(env.PII_KEY_VERSION || 1);
  const encodedKey = requested === current ? env.PII_ENCRYPTION_KEY : env[`PII_ENCRYPTION_KEY_V${requested}`];
  if (!Number.isInteger(requested) || requested < 1 || !encodedKey) throw new Error(`PII key version ${requested || "unknown"} is unavailable`);
  return encodedKey;
}

export function lookupHmacKeyForVersion(env, version) {
  const requested = Number(version);
  const current = Number(env.PII_KEY_VERSION || 1);
  const encodedKey = requested === current ? env.PII_LOOKUP_HMAC_KEY : env[`PII_LOOKUP_HMAC_KEY_V${requested}`];
  if (!Number.isInteger(requested) || requested < 1 || !encodedKey) throw new Error(`PII lookup key version ${requested || "unknown"} is unavailable`);
  return encodedKey;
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

function cleanText(value, maximumLength) {
  const text = String(value || "").trim().replace(/\s+/g, " ");
  if (text.length > maximumLength) throw httpError(400, "invalid_field", "One of the submitted fields is too long.");
  return text;
}

function constantTimeEqual(left, right) {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  return difference === 0;
}
