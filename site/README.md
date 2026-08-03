# Snooze Supply storefront

Snooze Supply is a private Colorado availability-list and local-delivery storefront for verified adults 21+. The interface is built on the repository's MIT-licensed `scroll-world` engine; the production package adds a same-origin Cloudflare Worker, D1 schema, encrypted waitlist, service-zone checks, server-owned catalog, and fail-closed commerce controls.

The purchase path is implemented but intentionally fail-closed. This repository does not represent a license or payment-processor approval to sell nicotine products.

## Local development

```powershell
npm install
npm run dev
```

Run the complete verification pipeline with:

```powershell
npm run verify
```

The build writes a Sites-compatible package to `dist/`, including `dist/server/index.js`, `dist/.openai/hosting.json`, and `dist/.openai/drizzle/`.

## Architecture

- `index.html`, `app.js`, `styles.css`, `scroll-world.js`: customer experience.
- `worker/index.js`: same-origin API, static-asset fallback, rate limiting, durable list email, delivery checks, and scheduled maintenance.
- `worker/commerce.js`: flow-bound delivery and 21+ grants, atomic inventory reservations, payment events, idempotent fulfillment, and private order status.
- `worker/payments/stripe.js`: provider-isolated Stripe Customer and hosted Checkout Session integration using server-owned Price IDs.
- `worker/lib.js`: validation, security headers, encryption, hashing, and request limits.
- `db/schema.ts`: Drizzle/D1 source schema for customer, catalog, inventory, compliance, payment, order, delivery, consent, and audit records.
- `drizzle/`: generated and reviewed D1 migration.
- `.openai/hosting.json`: Sites resource declaration for the `DB` binding.
- `docs/launch-runbook.md`: operational launch gates and required evidence.

## Required bindings and secrets

The Worker expects a D1 binding named `DB`. Waitlist activation also requires:

- `PUBLIC_ORIGIN`
- `WAITLIST_ENABLED=true` (runtime switch; the database switch must also be open)
- `PII_ENCRYPTION_KEY` (base64-encoded 32-byte key)
- `PII_KEY_VERSION`
- `PII_LOOKUP_HMAC_KEY` (base64-encoded, at least 32 bytes)
- `RATE_LIMIT_HMAC_KEY` (base64-encoded, at least 32 bytes)
- `EMAIL_PROVIDER_ENDPOINT`
- `EMAIL_PROVIDER_TOKEN`
- `TURNSTILE_SITE_KEY`
- `TURNSTILE_SECRET_KEY`
- `REQUIRE_TURNSTILE=true`
- `MAINTENANCE_TOKEN` (high-entropy bearer token for the scheduled-job fallback)

The email endpoint receives a server-to-server JSON request with the template name, recipient, first name, confirmation URL, and unsubscribe URL. The Worker keeps an encrypted D1 outbox and retries failures; the provider must still queue accepted mail durably.

Commerce remains unavailable unless `LIVE_CHECKOUT_ENABLED=true`, all payment, webhook, address, identity, encryption, location, and maintenance settings are present, policies are final, the source retail location and permits remain active through checkout, and every required control is approved and unexpired. Client configuration cannot override those controls.

The checkout API creates an HttpOnly host cookie, accepts only a provider-normalized Colorado address, requires a short-lived signed 21+ grant, reserves a single verified inventory lot atomically, and sends fixed Stripe Price IDs to hosted Checkout. The success page reads a flow-bound server order status; URL parameters never prove payment. Signed raw-body Stripe webhooks retrieve the session from Stripe and claim fulfillment exactly once.

Configure a platform schedule for the Worker's `scheduled` handler or call `POST /api/v1/internal/maintenance` with `Authorization: Bearer $MAINTENANCE_TOKEN`. This expires stale flows and reservations, restores eligible stock, retries the encrypted email outbox, and prunes rate-limit buckets.

## Schema changes

The checked-in migration is the deployment artifact. After changing `db/schema.ts`, generate a candidate migration with a pinned transient tool, inspect every statement, restore the seed and `PRAGMA optimize` footer if needed, then run the verification suite:

```powershell
npx drizzle-kit@0.31.10 generate
npm run verify
```

`drizzle-kit` is not retained as a dependency after schema generation so the production repository has a clean dependency audit.

## Launch status

The staging UI uses `noindex`, shows no fictional inventory, accepts no payment, and collects no street address or ID on the waitlist. The current database migration also closes the list during the upgrade. Before a public launch, complete the evidence and operator inputs in [docs/launch-runbook.md](./docs/launch-runbook.md), replace draft policy details, configure provider adapters and operational scheduling, run end-to-end sandbox tests, and obtain written legal and payment-provider approval.
