# Snooze Supply storefront

Snooze Supply is a private Colorado availability-list and local-delivery storefront for verified adults 21+. The interface is built on the repository's MIT-licensed `scroll-world` engine; the production package adds a same-origin Cloudflare Worker, D1 schema, encrypted waitlist, service-zone checks, server-owned catalog, and fail-closed commerce controls.

Checkout is intentionally disabled. This repository is production-shaped, not licensed or approved to sell nicotine products.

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
- `worker/index.js`: same-origin API, static-asset fallback, rate limiting, list confirmation, delivery checks, and checkout gates.
- `worker/lib.js`: validation, security headers, encryption, hashing, and request limits.
- `db/schema.ts`: Drizzle/D1 source schema for customer, catalog, inventory, compliance, payment, order, delivery, consent, and audit records.
- `drizzle/`: generated and reviewed D1 migration.
- `.openai/hosting.json`: Sites resource declaration for the `DB` binding.
- `docs/launch-runbook.md`: operational launch gates and required evidence.

## Required bindings and secrets

The Worker expects a D1 binding named `DB`. Waitlist activation also requires:

- `PUBLIC_ORIGIN`
- `PII_ENCRYPTION_KEY` (base64-encoded 32-byte key)
- `PII_KEY_VERSION`
- `PII_LOOKUP_HMAC_KEY` (base64-encoded, at least 32 bytes)
- `RATE_LIMIT_HMAC_KEY` (base64-encoded, at least 32 bytes)
- `EMAIL_PROVIDER_ENDPOINT`
- `EMAIL_PROVIDER_TOKEN`
- `TURNSTILE_SITE_KEY`
- `TURNSTILE_SECRET_KEY`
- `REQUIRE_TURNSTILE=true`

The email endpoint receives a server-to-server JSON request with the template name, recipient, first name, confirmation URL, and unsubscribe URL. It must queue transactional mail durably and return a successful HTTP status.

Commerce remains unavailable unless `LIVE_CHECKOUT_ENABLED=true`, the payment and age-verification adapters are configured, and every required, non-expired row in `compliance_controls` is approved. Client configuration cannot override those controls.

## Schema changes

The checked-in migration is the deployment artifact. After changing `db/schema.ts`, generate a candidate migration with a pinned transient tool, inspect every statement, restore the seed and `PRAGMA optimize` footer if needed, then run the verification suite:

```powershell
npx drizzle-kit@0.31.10 generate
npm run verify
```

`drizzle-kit` is not retained as a dependency so the production repository has a clean dependency audit.

## Launch status

The staging UI uses `noindex`, shows no fictional inventory, accepts no payment, and collects no street address or ID on the waitlist. Before a public launch, complete the evidence and operator inputs in [docs/launch-runbook.md](./docs/launch-runbook.md), replace draft policy details, configure the provider adapters, run end-to-end sandbox tests, and obtain written legal and payment-provider approval.
