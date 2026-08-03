import {
  createStripePortalSession,
  createStripeSession,
  dispatchStripeSession,
  expireStripeSession,
  finalizeStripeInvoice,
  guardStripeSubscriptionCollection,
  listStripeDraftSubscriptionInvoices,
  payStripeInvoice,
  pauseStripeSubscriptionCollection,
  prepareStripeSession,
  retrieveStripeCharge,
  retrieveStripeInvoice,
  retrieveStripeSession,
  retrieveStripeSubscription,
  retrieveStripeWebhookEndpoint,
  voidStripeInvoice
} from "./stripe.js";

export function paymentAdapter(env) {
  if (env.PAYMENT_PROVIDER !== "stripe") throw unavailable();
  return {
    provider: "stripe",
    createSession: (input) => createStripeSession(input, env),
    prepareSession: (input) => prepareStripeSession(input, env),
    dispatchSession: (input) => dispatchStripeSession(input, env),
    retrieveSession: (sessionId) => retrieveStripeSession(sessionId, env),
    retrieveCharge: (chargeId) => retrieveStripeCharge(chargeId, env),
    retrieveInvoice: (invoiceId) => retrieveStripeInvoice(invoiceId, env),
    retrieveSubscription: (subscriptionId) => retrieveStripeSubscription(subscriptionId, env),
    retrieveWebhookEndpoint: (endpointId) => retrieveStripeWebhookEndpoint(endpointId, env),
    guardSubscriptionCollection: (input) => guardStripeSubscriptionCollection(input, env),
    listDraftSubscriptionInvoices: (input) => listStripeDraftSubscriptionInvoices(input, env),
    pauseSubscriptionCollection: (input) => pauseStripeSubscriptionCollection(input, env),
    finalizeInvoice: (input) => finalizeStripeInvoice(input, env),
    payInvoice: (input) => payStripeInvoice(input, env),
    voidInvoice: (input) => voidStripeInvoice(input, env),
    createPortalSession: (input) => createStripePortalSession(input, env),
    expireSession: (sessionId) => expireStripeSession(sessionId, env)
  };
}

function unavailable() {
  const error = new Error("Payment provider unavailable");
  error.status = 503;
  error.code = "payment_provider_unavailable";
  error.publicMessage = "Checkout is temporarily unavailable. No payment was made.";
  return error;
}
