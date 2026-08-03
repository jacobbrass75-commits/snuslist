# Snus Supply storefront

Snus Supply is a private, 100-person Boulder availability club and attended local-delivery storefront for verified adults 21+. The interface is built on the repository's MIT-licensed `scroll-world` engine; the production package adds a same-origin Cloudflare Worker, D1 schema, encrypted waitlist, service-zone checks, server-owned catalog, and fail-closed commerce controls.

The purchase path is implemented but intentionally fail-closed. This repository does not represent a license or payment-processor approval to sell nicotine products.

The locally cached SnusMe product photography is research-only reference media. Attribution is not a license; obtain written permission or replace every reference image with manufacturer/distributor-authorized media before a public commercial launch.
The dated integrity and provenance record lives at `public/product-reference/catalog.json`. Commerce requires both an approved, current portfolio-level `product_media_rights` control and current SKU-specific `catalog_skus.product_media_ref` / `product_media_review_expires_at` evidence. Existing rows migrate to null and remain unsaleable until exact-asset authorization is recorded; changing runtime switches cannot turn research imagery into a live sales catalog. The authenticated `/ops.html` preflight identifies each active SKU with missing or expiring evidence.
Run `npm run product:audit` to re-fetch every cited listing and original image, verify its recorded digest, and confirm every optimized local file still matches the manifest. A changed remote image is a review event, not an automatic manifest update.

## Local development

```powershell
npm install
npm run dev
```

Run the complete verification pipeline with:

```powershell
npm run verify
```

The build writes a Cloudflare/Sites-compatible package to `dist/`, with browser assets under `dist/client/`, the Worker at `dist/server/index.js`, and migrations under `dist/.openai/drizzle/`.

## Architecture

- `index.html`, `app.js`, `styles.css`, `scroll-world.js`: customer experience.
- `worker/index.js`: same-origin API, static-asset fallback, rate limiting, durable list email, delivery checks, and scheduled maintenance.
- `worker/commerce.js`: bot-gated checkout flows, route-capacity and inventory reservations, flow-bound delivery and 21+ grants, rotating webhook verification, payment events, idempotent fulfillment, and private order status.
- `worker/offers.js`: separately gated, server-owned automatic BOGO configuration and checkout snapshots.
- `worker/subscriptions.js`, `subscription.html`, `subscription.js`: recurring-invoice fulfillment and token-protected Stripe billing management.
- `worker/operations.js`, `ops.html`, `ops.js`: authenticated route desk, a durable audited pause-only checkout stop, invoice/count-backed lot receiving, immutable lot/custody ledgers, evidenced route capacity with close/cancel/completion lifecycle, one-send-per-campaign Snus List drops, minimum-necessary PII decryption, server-owned scheduling, handoff checks, and delivery audit transitions.
- `worker/notifications.js`: encrypted customer confirmations and operator alerts with durable retry and key-version-aware decryption.
- `worker/payments/stripe.js`, `worker/provider-readiness.js`: provider-isolated Stripe Customer and hosted Checkout Session integration plus an authenticated, persisted read-only webhook endpoint probe.
- `worker/lib.js`: validation, security headers, encryption, hashing, and request limits.
- `db/schema.ts`: Drizzle/D1 source schema for customer, catalog, inventory, compliance, payment, order, delivery, consent, and audit records.
- `drizzle/`: generated and reviewed D1 migration.
- `.openai/hosting.json`: Sites resource declaration for the `DB` binding.
- `docs/launch-runbook.md`: operational launch gates and required evidence.

## Required bindings and secrets

The Worker expects a D1 binding named `DB`. Waitlist activation also requires:

- `PUBLIC_ORIGIN`
- `WORKERS_PAID_PLAN_CONFIRMED=true` (required because the maintenance/recovery path can exceed D1's 50-query Free limit)
- `WAITLIST_ENABLED=true` (runtime switch; the database switch must also be open)
- `BUSINESS_NAME`, `BUSINESS_POSTAL_ADDRESS`, and `SUPPORT_EMAIL` (required in every confirmation/campaign payload and before either the list or checkout can open)
- `POLICY_DOCUMENT_DIGEST` (the 64-character digest printed by `npm run policy:digest` for the exact jointly reviewed Privacy Notice and Terms bundle)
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
- `OPS_API_TOKEN` (separate high-entropy credential for the route desk)
- `OPERATIONS_EMAIL` (monitored address for new-order and paid-exception alerts)
- `DELIVERY_EMPLOYEE_REFS` (comma-separated active internal driver references; scheduling rejects every other value)
- `AGE_VERIFICATION_REDIRECT_ORIGINS` (comma-separated exact HTTPS origins allowed for browser redirects returned by the identity provider)

The email endpoint receives server-to-server JSON for waitlist confirmation, authenticated private-drop campaigns, paid-order confirmation, delivery updates, new-order alerts, and paid-exception alerts. Requests have bounded deadlines and an outbox-based `Idempotency-Key`. A campaign is limited to 100 active confirmed members, stores a unique campaign/member claim, carries each member's unsubscribe link, and cannot be resent by reusing its campaign reference. Each drop email gets a deterministic, seven-day purchase capability in the URL fragment; only its HMAC is stored, a newer campaign supersedes an older invite, and unsubscribing revokes the capability. The Worker keeps encrypted D1 outboxes, prioritizes payment exceptions, and retries failures; the provider must still escape all supplied template data, queue accepted mail durably, and honor that key.

Commerce remains unavailable unless `LIVE_CHECKOUT_ENABLED=true`, the durable `site_settings.commerce_paused` latch has been cleared through the controlled restart procedure, all payment, webhook, address, identity, encryption, location, and maintenance settings are present, policies are final, the source retail location and permits remain active through checkout, and every required control is approved and unexpired. The authenticated route desk can immediately pause new checkout with an incident reason and evidence reference, but cannot resume it; the stop preserves paid orders, reservations, audit records, and fulfillment. `STRIPE_WEBHOOK_ENDPOINT_ID` must identify the one endpoint at `${PUBLIC_ORIGIN}/api/v1/webhooks/stripe`; the route desk must retrieve it from Stripe and persist a passing mode, API-version, URL, status, and exact-event-set probe within the last 24 hours. After that read-only check, Stripe itself must deliver a test event whose signature verifies with the current signing secret; a previous rotation secret does not satisfy readiness. Changing the endpoint, public origin, provider API version, payment mode, payment secret, or webhook secret invalidates both pieces of saved evidence. Test-mode checkout also requires the separate `ALLOW_TEST_CHECKOUT=true` sandbox switch; production must use approved live mode. Client configuration cannot override those controls.

`npm run policy:digest` validates the coordinated Privacy/Terms release metadata and prints the exact `policy-sha256:...` evidence reference. The production build also publishes that manifest at `/policy-release.json`. Before opening the list or checkout, verify the deployed manifest matches `POLICY_DOCUMENT_DIGEST` and the `final_policies` evidence record; the application rejects any mismatch.

Promotions and monthly plans have independent kill switches and approval records. BOGO requires `PROMOTIONS_ENABLED=true`, an unexpired `promotion_approval` control, and an active `fixed_bundle` row whose `configuration_json` has the exact form `{"label":"Buy one, get one","eligibleSku":"SKU","stripeCouponRef":"coupon_ref","buyQuantity":1,"freeQuantity":1,"priority":100}`. The coupon is never accepted from the browser, and the server snapshots its configuration and expected discount on the checkout attempt. Before creating a customer or Checkout Session, the payment adapter retrieves the coupon and eligible Price from Stripe and verifies the exact one-time amount, currency, active Price, and single-product scope.

Monthly plans additionally require `SUBSCRIPTIONS_ENABLED=true`, an unexpired `subscription_approval` control, final subscription terms, fixed recurring Stripe Price IDs for every eligible SKU and delivery zone, and `STRIPE_BILLING_PORTAL_CONFIGURATION_ID`. The customer must explicitly choose monthly renewal and consent to recurring charges. BOGO does not stack with a monthly plan. New provider subscriptions are guarded with Stripe `pause_collection[behavior]=keep_as_draft`. The pre-charge renewal allocator then claims exact receipt-backed inventory and one attended route stop, finalizes and validates the authoritative invoice, and only then pays it. Missing capacity or pre-charge drift finalizes and voids the invoice without charging; payment ambiguity is polled by its original idempotency key and is never retried as a second payment.

The checkout API verifies an action-bound Turnstile token and an active private-member capability before creating an HttpOnly host-cookie flow. The flow is bound to the confirmed member, delivery must use that member's confirmed email, and partial unique database indexes allow only one active flow and one creating or payable Checkout per member. The customer input validator, provider-normalized address validator, operator route queries, and D1 triggers all enforce the same `803xx` Boulder-area boundary; a configured route outside it cannot become purchasable. An unchanged normalized address reuses its still-valid delivery grant, while an atomic six-attempt flow budget bounds paid provider calls even if a client rotates IP addresses. It displays the provider-normalized Boulder-area address for explicit customer confirmation, snapshots the disclosed route fee and recurring delivery Price on the delivery grant, and requires a short-lived signed 21+ grant whose provider-signed subject binding matches that exact named recipient and delivery grant. It atomically reserves both a receipt-backed lot and one exact attended route stop before sending fixed Stripe Price IDs to hosted Checkout. It stores the exact provider Session body and idempotency key before an exclusive dispatch lease, so retries cannot drift with later configuration or release stock or capacity while a payable Session may exist. The success page reads a flow-bound server order status; URL parameters never prove payment. An operator-reissued email capability remains unusable while its encrypted notification is pending, and the prior working link remains active. After the email provider accepts the idempotent outbox request, one transaction activates the replacement, revokes prior email links, marks delivery sent, and audits the transition; an ambiguous response retries the same provider idempotency key without exposing either capability early. Signed raw-body Stripe webhooks support a bounded previous-secret rotation window, retrieve the session or invoice from Stripe, and claim fulfillment exactly once. The separate `/ops.html` route desk never persists its credential, queues one-time campaigns only for active confirmed members, exposes launch-blocking provider recovery with guarded exact-request replay, and records invoice-backed receipts, server-owned route transitions, and append-only physical-inventory events.

PII and waitlist lookup rows retain a key version. During a rotation, install the new `PII_ENCRYPTION_KEY` and `PII_LOOKUP_HMAC_KEY`, increment `PII_KEY_VERSION`, and retain old keys as `PII_ENCRYPTION_KEY_V1` / `PII_LOOKUP_HMAC_KEY_V1`, `..._V2`, and so on until every associated record has passed its retention window or been re-encrypted. Waitlist joins search every retained lookup-key version and atomically migrate a matching member to the current digest instead of creating a duplicate. A confirmed member with stale consent keeps the capped place while an email-authenticated confirmation challenge stages, then applies, the current consent version. New waitlist records bind each encrypted field to its member and purpose with AES-GCM additional authenticated data; legacy pre-AAD rows remain campaign-ineligible until a separately controlled, email-authenticated profile re-encryption process is completed.

Configure a one-minute platform schedule for the Worker's `scheduled` handler or call `POST /api/v1/internal/maintenance` with `Authorization: Bearer $MAINTENANCE_TOKEN`. Monitor public `GET /api/v1/health/maintenance` as a deadman: it returns 503 when no successful heartbeat exists within 15 minutes. This schedule is mandatory before subscriptions can be enabled: Stripe does not emit upcoming-invoice webhooks for `keep_as_draft`, so maintenance scans up to ten guarded subscriptions beginning 15 minutes before their next charge, lists their draft invoices, and starts allocation. An upcoming unscanned renewal warns readiness; an overdue, missing-charge-time, or still-unscanned renewal blocks readiness and new commerce. The separate payment-safety window remains five minutes. A pending email row also blocks signup, checkout, and readiness after three attempts or 15 minutes because both durable queues share one provider. A singleton lease prevents overlapping runs, and checkout/list readiness require a recent successful heartbeat. Maintenance uses bounded mail batches to remain within Worker/D1 subrequest limits, reconciles provider sessions and renewal attempts before releasing inventory, expires abandoned local attempts, clears unused address grants, retries both encrypted email outboxes, redacts terminal order/subscription PII at retention, applies short outbox retention, and prunes rate-limit buckets.

## Schema changes

The checked-in migrations are the deployment artifact. After changing `db/schema.ts`, generate a candidate migration with a pinned transient tool, inspect every statement, restore the seed and `PRAGMA optimize` footer if needed, then run the verification suite:

```powershell
npx drizzle-kit@0.31.10 generate
npm run verify
```

`drizzle-kit` is not retained as a dependency after schema generation so the production repository has a clean dependency audit.

Migration `0028_subscription_precharge_capacity.sql` is an intentional deployment checkpoint: it refuses to run if any legacy subscription is `active`, `paused`, or `past_due`, because those provider subscriptions may still collect outside the allocator. Keep checkout and subscriptions off, reconcile or stop those provider subscriptions first, take a D1 backup, and deploy the migration and compatible Worker together. Do not roll the Worker back independently while a provider subscription remains guarded with `keep_as_draft`; keep collection disabled, reconcile every renewal attempt and invoice, then use a reviewed provider-state and schema rollback plan.

Migration `0031_boulder_service_boundary.sql` refuses to run while an active or pending list member, or any configured delivery zone, has a ZIP outside `803xx`. Keep the list and checkout off, review and lawfully resolve any legacy out-of-area records, take a D1 backup, and rerun the migration. Do not weaken or bypass the guard: the client copy, operator desk, and checkout server all depend on the same Boulder-area invariant.

## Launch status

The staging UI uses `noindex`, shows no fictional inventory, accepts no payment, and collects no street address or ID on the waitlist. The current database migration also closes the list during the upgrade. Before a public launch, complete the evidence and operator inputs in [docs/launch-runbook.md](./docs/launch-runbook.md), replace draft policy details, configure provider adapters and operational scheduling, run end-to-end sandbox tests, and obtain written legal and payment-provider approval.

Local retention redacts D1 records only. Stripe Customer records contain the verified contact and delivery address and require a separately approved provider-side retention/deletion procedure, including cleanup of customers left by an interrupted Checkout Session. `SUBSCRIPTIONS_ENABLED=false` prevents new monthly checkouts and makes the compatible renewal reconciler void guarded draft invoices instead of paying them. An emergency recurring-billing stop must still be performed and verified in Stripe because provider state, a maintenance outage, or an incompatible deployment must never be assumed safe from the application switch alone.
