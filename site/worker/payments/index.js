import {
  createStripePortalSession,
  createStripeSession,
  expireStripeSession,
  pauseStripeSubscriptionCollection,
  retrieveStripeCharge,
  retrieveStripeInvoice,
  retrieveStripeSession,
  retrieveStripeSubscription
} from "./stripe.js";

export function paymentAdapter(env) {
  if (env.PAYMENT_PROVIDER !== "stripe") throw unavailable();
  return {
    provider: "stripe",
    createSession: (input) => createStripeSession(input, env),
    retrieveSession: (sessionId) => retrieveStripeSession(sessionId, env),
    retrieveCharge: (chargeId) => retrieveStripeCharge(chargeId, env),
    retrieveInvoice: (invoiceId) => retrieveStripeInvoice(invoiceId, env),
    retrieveSubscription: (subscriptionId) => retrieveStripeSubscription(subscriptionId, env),
    pauseSubscriptionCollection: (input) => pauseStripeSubscriptionCollection(input, env),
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
