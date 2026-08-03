import { sha256 } from "./lib.js";

export const STRIPE_WEBHOOK_PROBE_NAME = "stripe_webhook_configuration";
export const STRIPE_WEBHOOK_PROBE_TTL_MS = 24 * 60 * 60 * 1000;
export const REQUIRED_STRIPE_WEBHOOK_EVENTS = Object.freeze([
  "checkout.session.completed",
  "checkout.session.async_payment_succeeded",
  "invoice.created",
  "invoice.finalized",
  "invoice.finalization_failed",
  "invoice.paid",
  "invoice.payment_failed",
  "invoice.payment_action_required",
  "invoice.voided",
  "customer.subscription.updated",
  "customer.subscription.deleted",
  "checkout.session.expired",
  "checkout.session.async_payment_failed",
  "charge.refunded",
  "charge.dispute.created",
  "charge.dispute.closed"
]);

export function expectedStripeWebhookUrl(env) {
  try {
    const origin = new URL(String(env.PUBLIC_ORIGIN || ""));
    if (origin.protocol !== "https:" || origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash) return null;
    return `${origin.origin}/api/v1/webhooks/stripe`;
  } catch {
    return null;
  }
}

export function stripeWebhookProbeConfigurationIssues(env) {
  const issues = [];
  if (env.PAYMENT_PROVIDER !== "stripe") issues.push("unsupported_payment_provider");
  if (!/^(?:sk|rk)_(?:test|live)_[A-Za-z0-9_]+$/.test(String(env.PAYMENT_PROVIDER_SECRET || ""))) issues.push("payment_secret_invalid");
  if (!/^\d{4}-\d{2}-\d{2}\.[a-z]+$/.test(String(env.PAYMENT_PROVIDER_API_VERSION || ""))) issues.push("api_version_invalid");
  if (!/^we_[A-Za-z0-9]+$/.test(String(env.STRIPE_WEBHOOK_ENDPOINT_ID || ""))) issues.push("endpoint_id_invalid");
  if (!String(env.PAYMENT_WEBHOOK_SECRET || "").startsWith("whsec_")) issues.push("webhook_secret_invalid");
  if (!expectedStripeWebhookUrl(env)) issues.push("public_origin_invalid");
  if (!new Set(["true", "false"]).has(String(env.PAYMENT_EXPECT_LIVEMODE || ""))) issues.push("payment_mode_invalid");
  return issues;
}

export async function providerConfigurationDigest(env) {
  const [paymentSecretFingerprint, webhookSecretFingerprint] = await Promise.all([
    sha256(String(env.PAYMENT_PROVIDER_SECRET || "")),
    sha256(String(env.PAYMENT_WEBHOOK_SECRET || ""))
  ]);
  return sha256(JSON.stringify({
    version: 1,
    provider: String(env.PAYMENT_PROVIDER || ""),
    endpointId: String(env.STRIPE_WEBHOOK_ENDPOINT_ID || ""),
    apiVersion: String(env.PAYMENT_PROVIDER_API_VERSION || ""),
    expectedLivemode: String(env.PAYMENT_EXPECT_LIVEMODE || ""),
    expectedUrl: expectedStripeWebhookUrl(env),
    requiredEvents: REQUIRED_STRIPE_WEBHOOK_EVENTS,
    paymentSecretFingerprint,
    webhookSecretFingerprint
  }));
}

export function evaluateStripeWebhookEndpoint(endpoint, env) {
  const expectedUrl = expectedStripeWebhookUrl(env);
  const expectedEvents = [...REQUIRED_STRIPE_WEBHOOK_EVENTS].sort();
  const eventSetWellFormed = Array.isArray(endpoint?.enabled_events)
    && endpoint.enabled_events.every((event) => typeof event === "string")
    && endpoint.enabled_events.length === new Set(endpoint.enabled_events).size;
  const actualEvents = eventSetWellFormed ? [...endpoint.enabled_events].sort() : [];
  const actualEventSet = new Set(actualEvents);
  const missingEvents = expectedEvents.filter((event) => !actualEventSet.has(event));
  const unexpectedEvents = actualEvents.filter((event) => !expectedEvents.includes(event));
  const issues = [];
  if (endpoint?.id !== env.STRIPE_WEBHOOK_ENDPOINT_ID) issues.push("endpoint_id_mismatch");
  if (endpoint?.object !== "webhook_endpoint") issues.push("endpoint_object_invalid");
  if (endpoint?.status !== "enabled") issues.push("endpoint_disabled");
  if (endpoint?.url !== expectedUrl) issues.push("endpoint_url_mismatch");
  if (endpoint?.api_version !== env.PAYMENT_PROVIDER_API_VERSION) issues.push("api_version_mismatch");
  if (typeof endpoint?.livemode !== "boolean") issues.push("livemode_type_invalid");
  else if (endpoint.livemode !== (env.PAYMENT_EXPECT_LIVEMODE === "true")) issues.push("livemode_mismatch");
  if (!eventSetWellFormed) issues.push("event_set_invalid");
  else if (missingEvents.length || unexpectedEvents.length) issues.push("event_set_mismatch");
  return {
    status: issues.length ? "failed" : "passed",
    details: {
      issues,
      endpointId: typeof endpoint?.id === "string" ? endpoint.id : null,
      endpointStatus: typeof endpoint?.status === "string" ? endpoint.status : null,
      expectedUrl,
      actualUrl: typeof endpoint?.url === "string" ? endpoint.url : null,
      expectedApiVersion: String(env.PAYMENT_PROVIDER_API_VERSION || ""),
      actualApiVersion: typeof endpoint?.api_version === "string" ? endpoint.api_version : null,
      expectedLivemode: env.PAYMENT_EXPECT_LIVEMODE === "true",
      actualLivemode: typeof endpoint?.livemode === "boolean" ? endpoint.livemode : null,
      missingEvents,
      unexpectedEvents
    }
  };
}

export async function getStripeWebhookProbeState(env, now = Date.now()) {
  const configurationIssues = stripeWebhookProbeConfigurationIssues(env);
  if (configurationIssues.length) {
    return { ready: false, status: "unconfigured", checkedAt: null, validUntil: null, details: { issues: configurationIssues } };
  }
  const configDigest = await providerConfigurationDigest(env);
  const row = await env.DB.prepare(`
    SELECT status, details_json, actor_ref, checked_at, valid_until
    FROM provider_probe_results
    WHERE probe_name = ? AND config_digest = ?
    ORDER BY checked_at DESC, id DESC LIMIT 1
  `).bind(STRIPE_WEBHOOK_PROBE_NAME, configDigest).first();
  if (!row) return { ready: false, status: "missing", configDigest, checkedAt: null, validUntil: null, signatureVerifiedAt: null, details: { issues: ["probe_missing"] } };
  const checkedAt = Number(row.checked_at);
  const validUntil = Number(row.valid_until);
  if (
    !Number.isSafeInteger(checkedAt) || !Number.isSafeInteger(validUntil) || checkedAt < 0 ||
    validUntil <= checkedAt || validUntil > Number.MAX_SAFE_INTEGER
  ) {
    return { ready: false, status: "invalid", configDigest, checkedAt: null, validUntil: null, signatureVerifiedAt: null, details: { issues: ["probe_timestamp_invalid"] } };
  }
  const configDetails = safeDetails(row.details_json);
  const expired = validUntil <= now;
  if (row.status !== "passed" || expired) {
    return {
      ready: false,
      status: expired ? "expired" : "failed",
      configDigest,
      checkedAt,
      validUntil,
      signatureVerifiedAt: null,
      actorRef: row.actor_ref,
      details: configDetails
    };
  }
  const signature = await env.DB.prepare(`
    SELECT event_id, event_type, verified_at
    FROM provider_webhook_signature_verifications
    WHERE provider = 'stripe' AND config_digest = ? AND signature_source = 'current'
      AND verified_at >= ?
    ORDER BY verified_at DESC, id DESC LIMIT 1
  `).bind(configDigest, checkedAt).first();
  const signatureVerifiedAt = Number(signature?.verified_at);
  if (!signature || !Number.isSafeInteger(signatureVerifiedAt) || signatureVerifiedAt < checkedAt || signatureVerifiedAt > now + 5 * 60 * 1000) {
    return {
      ready: false,
      status: "awaiting_signed_event",
      configDigest,
      checkedAt,
      validUntil,
      signatureVerifiedAt: null,
      actorRef: row.actor_ref,
      details: { ...configDetails, issues: ["signed_event_required"] }
    };
  }
  return {
    ready: true,
    status: "passed",
    configDigest,
    checkedAt,
    validUntil,
    signatureVerifiedAt,
    signatureEventId: signature.event_id,
    signatureEventType: signature.event_type,
    actorRef: row.actor_ref,
    details: configDetails
  };
}

function safeDetails(value) {
  try {
    const parsed = JSON.parse(String(value || "{}"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : { issues: ["probe_details_invalid"] };
  } catch {
    return { issues: ["probe_details_invalid"] };
  }
}
