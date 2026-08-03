# Snooze Supply launch runbook

This is an operational gate, not a legal opinion. Checkout must remain disabled until every required item has an owner, dated evidence, expiry or review date, staging test, and production rollback plan.

## 1. Business and licensing

- Record the operating entity, trade name, physical retail location, support contact, and responsible operator.
- Obtain Colorado tobacco/nicotine retail licensing, the delivery permit, and every required city or county license.
- Have Colorado tobacco counsel review the exact delivery model, employee requirements, age checks, records, promotions, returns, and subscription proposal.
- Confirm tax registration and exact product/delivery tax configuration with a tax adviser.

Evidence maps to the server controls `state_retail_license`, `delivery_permit`, and `tax_configuration`.

## 2. Product and supply chain

- Load only exact SKUs purchased through an authorized commercial channel.
- Record brand, product class, format, strength, pouch count, distributor SKU, supplier invoice, lot, expiry, and tax class.
- Match each exact SKU to current federal marketing authority and record a dated review with an expiry.
- Prohibit catalog activation when evidence is missing, expired, or does not match the physical product.

Evidence maps to `exact_sku_catalog`; catalog rows and inventory lots remain inactive until reviewed.

## 3. Payments

- Obtain written approval from the selected processor for the fully disclosed nicotine business and delivery model.
- Keep the adapter provider-neutral. Do not assume a standard Stripe account permits tobacco or nicotine sales.
- Use hosted checkout, server-owned prices, idempotency keys, signed raw-body webhooks, and idempotent fulfillment.
- Test success, decline, delayed payment, duplicate webhook, expired session, refund, dispute, and processor outage cases.
- Configure fixed Stripe Price IDs for each exact SKU, automatic-tax product codes, the delivery tax code, expected live/test mode, and a raw-body webhook secret.
- Subscribe the webhook to `checkout.session.completed`, `checkout.session.async_payment_succeeded`, `checkout.session.async_payment_failed`, `checkout.session.expired`, `charge.refunded`, and `charge.dispute.created`.
- Verify that paid-exception records quarantine inventory and trigger an operator alert and reconciliation procedure; never ask the customer to pay again while status is uncertain.

Evidence maps to `processor_approval`. `LIVE_CHECKOUT_ENABLED` is the final emergency kill switch, not approval evidence.

## 4. Identity and delivery

- Select an age/identity provider and document its grant, expiry, retry, manual-review, privacy, and failure behavior.
- Bind each short-lived age grant and delivery-zone grant to an HttpOnly checkout-flow cookie.
- Collect the street address only during the verified checkout flow, encrypt it at rest, and never trust a browser-supplied zone result.
- Deliver only by eligible adults 21+ working for the licensed operator; no shipping, third-party couriers, events, or unattended drops.
- At handoff, record order received time, invoice/order number, delivery time, ID type checked, verified delivery address, employee, and result.
- Keep controls, retail and delivery permits, catalog authority reviews, delivery zones, and lot expiry valid through the server's 14-day operating horizon; never schedule a delivery beyond that checked horizon.
- The hosted age adapter must accept the server flow reference, opaque state, return/cancel URLs, and webhook URL. Its webhook must use `t=<unix>,v1=<hex HMAC-SHA256>` over `timestamp.raw_body`, echo the state, and return a non-PII provider reference, `over21`, verification time, and expiry.
- The address adapter must authenticate server-to-server and return a non-PII reference, `verified`, normalized U.S. address fields, and expiry. Its normalization and deliverability behavior must be documented and tested against apartment, typo, P.O. box, boundary, and unsupported-address cases.
- Issue a unique internal employee reference to every eligible driver. Test the route desk's pending → scheduled → out-for-delivery → delivered/failed transitions, mismatch rejection, rescheduling, and audit trail. Put the route desk behind an additional identity-aware access layer before public launch; its bearer credential is a second control, not a substitute for workforce authentication.

Evidence maps to `age_verification` and `service_zone`.

## 5. Waitlist and privacy

- Configure Turnstile, rate-limit secrets, encryption keys, key version, transactional email, public origin, and retention jobs.
- Verify double opt-in, generic duplicate/full responses, one-click unsubscribe, deletion scheduling, capacity enforcement, key rotation, and incident access logs.
- During PII-key rotation, retain each prior `PII_ENCRYPTION_KEY_V<n>` until its versioned waitlist, checkout, order, and outbox rows have been re-encrypted or deleted under the retention schedule.
- Replace the draft Privacy Notice with the operator identity, contact channel, vendors, purposes, retention periods, rights, and jurisdiction-specific disclosures.
- Keep both the database switch and `WAITLIST_ENABLED` off during migration. Exercise encrypted-outbox retry, stuck-send recovery, duplicate active signup, expired pending signup, and unsubscribe-token preservation before opening either switch.

## 6. Promotions and recurring orders

BOGO and recurring orders are out of scope for the first launch. Leave them disabled until pricing, tax, inventory limits, product restrictions, renewal consent, notices, and self-service pause/skip/cancel behavior are implemented and reviewed.

## 7. Release procedure

1. Back up D1, apply every reviewed migration to staging, and verify the migration guards before changing any live schema.
2. Configure staging secrets and seed only verified test records.
3. Run `npm audit`, `npm run verify`, migration integrity checks, and API negative-path tests.
4. Run the migrated-database integration test through address and age grants, Stripe session creation, signed fulfillment, duplicate webhook handling, route-desk scheduling, attended handoff, and public order status.
5. Complete sandbox end-to-end tests for the selected email, anti-bot, identity, delivery, tax, and payment providers.
6. Review all policy pages and remove `noindex` only when the public operation is authorized.
7. Configure the platform scheduled handler or an authenticated maintenance call at least every five minutes; verify stale reservations, flows, grants, pending signups, commerce notifications, unused-address cleanup, and email retries are processed.
8. Document secret rotation and rollback, and identify the operator who can disable `LIVE_CHECKOUT_ENABLED` and `WAITLIST_ENABLED` immediately.
9. Seed one licensed retail location, exact active delivery zones, fixed provider prices, exact catalog records, and invoice-backed lots. Never seed fictional production inventory.
10. Enable required D1 compliance controls with evidence and expiry dates.
11. Enable the environment kill switch last, monitor the first transactions manually, and reconcile payment, order, inventory, and delivery records.
