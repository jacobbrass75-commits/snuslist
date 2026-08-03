# Snus Supply launch runbook

This is an operational gate, not a legal opinion. Checkout must remain disabled until every required item has an owner, dated evidence, expiry or review date, staging test, and production rollback plan.

## Owner launch card

Complete this card for each release. Blank fields are a stop condition. The authenticated route desk at `/ops.html` provides the current read-only technical preflight; it never enables checkout.

| Decision | Owner | Evidence / ticket | Reviewed | Expires / next review |
| --- | --- | --- | --- | --- |
| Colorado retail and delivery authority |  |  |  |  |
| Processor approval for nicotine and local delivery |  |  |  |  |
| Exact catalog, supplier invoices, lots, and authority review |  |  |  |  |
| Per-SKU commercial product-media authorization |  |  |  |  |
| Tax configuration |  |  |  |  |
| Identity and address providers |  |  |  |  |
| Email, maintenance, and on-call operations |  |  |  |  |
| Final Snus-branded customer domain and social metadata |  |  |  |  |
| Final privacy, sales, promotion, and renewal terms |  |  |  |  |
| Go / no-go decision |  |  |  |  |

Controlled launch sequence: keep subscriptions and promotions off; confirm the route desk reports no blockers; enable one-time checkout for one preselected verified adult; place one low-value sandbox/live-authorized order; verify provider payment, D1 order, inventory lot, both emails, route scheduling, attended handoff, and the audit trail; then decide whether to continue.

Rollback immediately if there is a paid exception, provider/D1 mismatch, terminal notification, identity or address uncertainty, expired evidence, inventory mismatch, maintenance gap, or unexplained customer-status error. Use the route desk's pause-only emergency stop first, then disable `LIVE_CHECKOUT_ENABLED`; preserve payment and audit records, stop new scheduling, notify the owner/on-call operator, reconcile affected customers without requesting duplicate payment, and record the incident and restart approval.

The durable `site_settings.commerce_paused` latch defaults to paused and blocks new checkout independently of the deployment switch. The route desk can move it only from unpaused to paused and writes one immutable `commerce.checkout_paused` audit event with the incident reason and evidence reference. It never cancels paid orders, releases reservations, or interrupts fulfillment. Resuming requires a deployment administrator to confirm a blocker-free preflight, record a separate restart approval in the incident log and immutable audit trail, clear the latch through the controlled database procedure, and enable `LIVE_CHECKOUT_ENABLED` last. Never add a low-friction resume action to the route desk.

## 1. Business and licensing

- Record the operating entity, trade name, physical retail location, support contact, and responsible operator.
- Obtain the Colorado cigarette, tobacco product, or nicotine product retailer license, a retail sales-tax license, the delivery permit, and every required home-rule city or county approval. Confirm the exact Boulder requirements with the local licensing authority. Start with the Colorado Department of Revenue's current [retailer guidance](https://tax.colorado.gov/tobacco-products-retailers), then retain the actual approvals as evidence.
- Buy only from an appropriately licensed Colorado distributor with documented excise-tax treatment. If the business first receives or imports nicotine products into Colorado, or otherwise meets the distributor definition, obtain written tax advice and any required distributor license before receiving stock; the Department of Revenue's current [nicotine-products guidance](https://tax.colorado.gov/nicotine-products-distributors) is the operational starting point.
- Retain written commercial-use permission for every product photo, or replace the research-board images with manufacturer/distributor-authorized media before public launch.
- Have Colorado tobacco counsel review the exact delivery model, employee requirements, age checks, records, promotions, returns, and subscription proposal.
- Confirm tax registration and exact product/delivery tax configuration with a tax adviser.

Evidence maps to the server controls `state_retail_license`, `delivery_permit`, and `tax_configuration`.

Final counsel-approved Terms, Privacy Notice, delivery/refusal/refund rules, support contact, vendor disclosures, retention schedule, and the required nicotine warning map to `final_policies`. Store a dated evidence reference and expiry that identifies the exact deployed policy versions and a SHA-256 digest of the reviewed HTML; a non-preview version string alone is never sufficient to open the waitlist, a drop campaign, or checkout.

After counsel approves both pages, mark their release metadata `final`, assign non-preview versions, run `npm run policy:digest`, and store the printed `policy-sha256:...` value as the `final_policies.evidence_ref`. Set `POLICY_DOCUMENT_DIGEST` to the 64-character digest only. After deployment, fetch `/policy-release.json` and verify its status, document versions, digest, and evidence reference match the approved record before changing either runtime switch.

The private build intentionally ships `noindex,nofollow`, a response-level `X-Robots-Tag`, and a disallow-all `robots.txt`. Its Sites preview hostname still contains the deprecated prototype word `snooze`; never advertise or publicly launch on that hostname. Before an authorized public launch, attach a Snus-branded customer domain, update every canonical/Open Graph/Twitter origin to that exact domain, remove all three indexing blocks, add the public sitemap, and verify the resulting source through an external crawler before announcing the URL.

## 2. Product and supply chain

- Load only exact SKUs purchased through an authorized commercial channel.
- Record brand, product class, format, strength, pouch count, distributor SKU, supplier invoice, lot, expiry, and tax class.
- Match each exact SKU to current federal marketing authority and record a dated review with an expiry.
- Prohibit catalog activation when evidence is missing, expired, or does not match the physical product.

Evidence maps to `exact_sku_catalog`; catalog rows and inventory lots remain inactive until reviewed.

Commercial product-photo rights map separately to the portfolio control `product_media_rights` and the per-SKU `catalog_skus.product_media_ref` / `product_media_review_expires_at` fields. For every active SKU, the immutable evidence record must identify the internal and distributor SKU, exact local asset path and SHA-256 digest, grantor or rights holder, permitted usage/channel/territory, review owner, review date, and expiry or revocation terms. The research-only SnusMe manifest proves provenance and exact source bytes; attribution and provenance are not permission and cannot satisfy either rights control.

Null, incomplete, expired, revoked, or operating-horizon-short media evidence is a stop condition. The storefront, checkout, fulfillment, subscription renewal, database allocation triggers, and route-desk preflight all reject that SKU. The migration intentionally leaves existing rows null and therefore unsaleable until an operator records product-specific permission.

For a new grant, renewal, image replacement, or revocation: deactivate the SKU first; update the exact authorized asset and its immutable evidence record; record both per-SKU fields atomically; run the product-source audit and verify `/ops.html`; then reactivate only after owner review. For emergency removal, disable both the SKU and `LIVE_CHECKOUT_ENABLED` until the customer catalog and every promotional copy of the asset have been purged and rebuilt.

Receive every supplier invoice line through the route desk before offering it: choose the exact approved SKU, transcribe the manufacturer lot and package expiry, attach the supplier invoice and receiving evidence, and reconcile invoiced, physically counted, accepted, and rejected units. Any count variance or rejected unit requires an explanation. A repeated manufacturer lot on a later invoice is a separate batch; an unreceipted legacy lot is never saleable. Every later physical loss or count correction must be entered through the immutable lot-adjustment ledger with a witnessed count sheet, damage photo, destruction record, or expiry record. A refund never restocks a can. Terminal-order stock moves through the separate custody ledger: customer returns must enter `quarantine`, and only a later evidenced inspection may move them to `available`. Reconcile the route-desk receipt and custody warnings before launch or restart.

## 3. Payments

- Obtain written approval from the selected processor for the fully disclosed nicotine business and delivery model.
- Keep the adapter provider-neutral. Do not assume a standard Stripe account permits tobacco or nicotine sales.
- Use hosted checkout, server-owned prices, idempotency keys, signed raw-body webhooks, and idempotent fulfillment.
- Test success, decline, delayed payment, duplicate and out-of-order webhook, expired session, partial refund, full refund, dispute, and processor outage cases. Confirm a partial refund records the cumulative amount without changing fulfillment state, while a full refund or dispute cancels every non-delivered route state and cannot be overwritten by a later delivery transition.
- Configure fixed Stripe Price IDs for each exact SKU, automatic-tax product codes, the delivery tax code, expected live/test mode, a raw-body webhook secret, and the exact `STRIPE_WEBHOOK_ENDPOINT_ID`.
- Rotate Stripe and age-verification webhook secrets with the optional previous-secret fields only. The old and current values must differ, the overlap must have an explicit future expiry, and the overlap may not exceed seven days. Verify both signatures during the window, verify the expired value is rejected, then remove both previous-secret fields.
- Subscribe the webhook to `checkout.session.completed`, `checkout.session.async_payment_succeeded`, `checkout.session.async_payment_failed`, `checkout.session.expired`, `invoice.created`, `invoice.finalized`, `invoice.finalization_failed`, `invoice.paid`, `invoice.payment_failed`, `invoice.payment_action_required`, `invoice.voided`, `customer.subscription.updated`, `customer.subscription.deleted`, `charge.refunded`, `charge.dispute.created`, and `charge.dispute.closed`.
- From the authenticated route desk, run the read-only Stripe webhook preflight after every endpoint, origin, API-version, mode, API-key, or signing-secret change and again within 24 hours of launch. Then use Stripe Workbench to send a test event to that endpoint. Checkout remains blocked until Stripe reports the exact endpoint enabled at `${PUBLIC_ORIGIN}/api/v1/webhooks/stripe` with the pinned API version, expected live/test mode, and exactly the event set above, and the application records a later delivery signed by the current secret. A delivery accepted only by the bounded previous-secret rotation window does not satisfy this gate.
- Verify that paid-exception records quarantine inventory and trigger an operator alert and reconciliation procedure; never ask the customer to pay again while status is uncertain.
- Treat every route-desk `Checkout-session recovery` warning as unresolved provider state. Keep the reserved lot in place, use the displayed full Stripe lookup UUID (`metadata[checkout_id]` / `client_reference_id`), and use `Replay saved request` so the application submits the exact stored body and idempotency key. A legacy row without a snapshot is manual-lookup-only. Do not create a replacement checkout, release inventory, delete the provider Customer, or ask for another payment until Stripe or an authenticated webhook establishes the authoritative Session state. A recovery older than five minutes is a launch blocker; record the reconciliation result and incident owner.
- Exercise accepted-then-timeout, rate-limit, malformed-success, and retry-after-configuration-change cases in staging. Confirm retries use one Customer, byte-identical Session parameters, and the original idempotency key; maintenance must preserve inventory while Session creation is ambiguous.

Evidence maps to `processor_approval`. `LIVE_CHECKOUT_ENABLED` is the final emergency kill switch, not approval evidence.

## 4. Identity and delivery

- Select an age/identity provider and document its grant, expiry, retry, manual-review, privacy, and failure behavior. Its signed callback contract must echo the request's `subjectBinding` and assert `subjectMatch=true` for the exact provider-verified identity and named delivery recipient; a generic over-21 result is rejected.
- Make the production identity flow inspect a valid government-issued photo ID before every online purchase. This deliberately exceeds the federal under-30 photo-ID floor and must be validated against the FDA's current [Tobacco 21 retailer guidance](https://www.fda.gov/tobacco-products/retail-sales-tobacco-products/tobacco-21) before launch.
- Bind each short-lived age grant and delivery-zone grant to an HttpOnly checkout-flow cookie.
- Collect the street address only during the verified checkout flow, encrypt it at rest, and never trust a browser-supplied zone result.
- Deliver only by an owner or employee age 21+ working for the licensed operator; no shipping, third-party couriers, events, or unattended drops. Require the recipient's valid government-issued photo ID again at handoff, as reflected in Colorado's enacted [nicotine-product delivery requirements](https://leg.colorado.gov/bills/hb20-1001).
- At handoff, record order received time, invoice/order number, delivery time, ID type checked, verified delivery address, employee, and result.
- Keep controls, retail and delivery permits, catalog authority reviews, delivery zones, and lot expiry valid through the server's 14-day operating horizon; never schedule a delivery beyond that checked horizon.
- The hosted age adapter must accept the server flow reference, opaque state, return/cancel URLs, and webhook URL. Its webhook must use `t=<unix>,v1=<hex HMAC-SHA256>` over `timestamp.raw_body`, echo the state, and return a non-PII provider reference, `over21`, verification time, and expiry.
- The address adapter must authenticate server-to-server and return a non-PII reference, `verified`, normalized U.S. address fields, and expiry. Its normalization and deliverability behavior must be documented and tested against apartment, typo, P.O. box, boundary, and unsupported-address cases.
- Issue a unique internal employee reference to every eligible driver and load only active references into `DELIVERY_EMPLOYEE_REFS`. Test the route desk's pending → scheduled → out-for-delivery → delivered/failed transitions, ineligible/mismatch rejection, rescheduling, and audit trail. Put the route desk behind an additional identity-aware access layer before public launch; its bearer credential and roster are controls, not substitutes for workforce authentication.
- Until per-person workforce authentication is integrated, delivery-transition audit rows identify the authenticated principal as `operator:route-desk` and preserve the assigned employee separately in metadata. Never represent assignment as proof of who performed the API action; retain the identity-aware access log alongside the application audit trail.

Open an evidenced route slot before checkout: exact Boulder zone, start, end, cutoff, eligible driver, and attended-stop capacity. Checkout claims one database-enforced hold, and a full route rejects the purchase before Stripe. Close a route to stop new bookings while preserving confirmed stops; cancel only an empty route, with separate evidence, because cancellation is terminal. Dispatch is blocked before cutoff, outside the one-hour start window, while any hold remains, while a confirmed stop is unscheduled, or after the assigned driver leaves the active roster. The final delivered or failed stop completes the route automatically, and a pre-delivery full refund or dispute releases its confirmed capacity. A failed attempt must claim new capacity. Do not edit any route window that has booking history.

Evidence maps to `age_verification` and `service_zone`.

## 5. Waitlist and privacy

- Configure Turnstile, rate-limit secrets, encryption keys, key version, transactional email, public origin, and retention jobs. Use the exact actions `waitlist` and `checkout_flow`; verify the response hostname exactly matches `PUBLIC_ORIGIN`. Missing, reused, wrong-action, or wrong-host tokens must create neither a member nor a checkout flow.
- Send a test drop to a confirmed member and verify its checkout link uses `#invite=<capability>` with no query credential, expires after seven days, binds the flow to that member, rejects a different delivery email, and rejects a second concurrent payable checkout for the same membership.
- Submit the same normalized delivery details twice and verify the second request reuses the valid grant without calling the paid address provider. Then submit six distinct valid attempts, verify the counter persists atomically, and confirm attempt seven is rejected before any provider call.
- Change a route fee and recurring delivery Price after address verification in sandbox; verify checkout continues to show and authorize only the immutable delivery-grant snapshot, and fails closed if the snapshotted provider Price is no longer valid.
- Verify double opt-in, generic duplicate/full responses, a working unsubscribe action in every marketing message, deletion scheduling, capacity enforcement, key rotation, and incident access logs.
- Send the real confirmation, order, operator, and subscription templates through the production adapter to controlled customer and operator inboxes. Record the dated result as the `notification_delivery` compliance control; an empty queue is not delivery evidence.
- During PII-key rotation, retain each prior `PII_ENCRYPTION_KEY_V<n>` and `PII_LOOKUP_HMAC_KEY_V<n>` until its versioned waitlist, checkout, order, and outbox rows have been re-encrypted or deleted under the retention schedule. Re-consent any pre-AAD waitlist row before making it campaign-eligible.
- Define and test a Stripe Customer retention/deletion procedure. Local D1 redaction does not erase provider-held names, email addresses, phone numbers, or delivery addresses, and interrupted Session creation can leave a Customer without a local order.
- Replace the draft Privacy Notice with the operator identity, contact channel, vendors, purposes, retention periods, rights, and jurisdiction-specific disclosures.
- Keep both the database switch and `WAITLIST_ENABLED` off during migration. Exercise encrypted-outbox retry, stuck-send recovery, duplicate active signup, expired pending signup, and unsubscribe-token preservation before opening either switch.

## 6. Promotions and recurring orders

Promotions and recurring orders are implemented behind separate launch controls. Leave both disabled until this section is complete. The pre-charge allocator is implemented, but it is not launch evidence by itself: validate the exact provider lifecycle and operational schedule below before enabling recurring collection.

- Obtain written counsel and processor approval for the exact BOGO and recurring-sale terms. Record those approvals as unexpired `promotion_approval` and `subscription_approval` controls.
- For BOGO, create a Stripe coupon whose amount/product scope exactly matches the eligible SKU. Seed only the supported buy-one/get-one `fixed_bundle` configuration, verify its schedule and evidence reference, and turn on `PROMOTIONS_ENABLED` last. Confirm quantity one has no discount, quantity two has one exact unit discounted, other quantities do not qualify, and a browser-supplied coupon is ignored.
- Publish final subscription terms covering item price, recurring delivery fee, cadence, automatic renewal, taxes, inventory exceptions, delivery review, cancellation timing, refunds, and how to manage billing. Update `site_settings.subscription_terms_version` whenever those terms change.
- Create fixed monthly Stripe Price IDs for every eligible exact SKU and a recurring delivery Price ID for every eligible delivery zone. Configure automatic tax and verify the invoice line manifest, subtotal, discount, tax, total, customer, subscription, currency, and live/test mode in sandbox.
- Configure a Stripe customer portal that allows only counsel-approved payment-method, invoice-history, pause, and cancellation actions. Do not enable shipping-address changes, item or quantity changes, plan switching, or price changes: the encrypted local delivery manifest and verified route do not synchronize from portal edits. Set `STRIPE_BILLING_PORTAL_CONFIGURATION_ID`, then verify that the emailed management link opens the local plan summary and creates a fresh short-lived hosted portal session.
- Use Stripe Test Clocks to verify that every new subscription is guarded with `pause_collection[behavior]=keep_as_draft`, a draft cycle invoice is discovered by the one-minute maintenance job without relying on an upcoming-invoice webhook, exact stock and route capacity are held before finalization, final tax/discount/total drift voids before payment, and one authoritative payment creates exactly one order. Also test the initial `invoice.paid` race, duplicate events, cancellation after a transport-ambiguous payment response, payment failure/action required, catalog or route changes, no inventory, no route capacity, pause, and resumption. A paid renewal exception must remain quarantined for operator reconciliation; never silently substitute a SKU or recharge the customer.
- Monitor active/past-due/cancelled counts, next-charge timestamps, renewal paid exceptions, outbox failures, and Stripe/D1 reconciliation. Define who can disable `SUBSCRIPTIONS_ENABLED` and `PROMOTIONS_ENABLED` immediately; the master `LIVE_CHECKOUT_ENABLED` switch still stops new checkouts.
- Treat `SUBSCRIPTIONS_ENABLED` as a new-sales switch only. Document and rehearse the Stripe-side bulk pause/cancel action required to stop charges on subscriptions that already exist.

## 7. Release procedure

1. Back up D1, apply every reviewed migration to staging, and verify the migration guards before changing any live schema. Migration `0028_subscription_precharge_capacity.sql` must refuse any legacy `active`, `paused`, or `past_due` subscription; reconcile or stop those provider subscriptions before retrying. Deploy the compatible Worker and migration together, and never roll the Worker back alone while provider subscriptions remain `keep_as_draft`.
2. Configure staging secrets and seed only verified test records.
3. Run `npm audit`, `npm run verify`, migration integrity checks, and API negative-path tests.
4. Run `npm run release:check`. It must report `ready` before any public deployment; this static check supplements rather than replaces the route desk, owner launch card, licenses, provider evidence, and legal review. Confirm `config.js` contains the same durable public mailbox as hosted `SUPPORT_EMAIL`, then simulate a storefront API outage and verify that support remains visible on the storefront, order-status page, and subscription-management page.
5. Run the migrated-database integration tests through address and age grants, one-time and explicitly consented monthly Stripe sessions, signed initial and renewal fulfillment, duplicate webhook handling, billing-portal creation, route-desk scheduling, attended handoff, and public order status.
6. Complete sandbox end-to-end tests for the selected email, anti-bot, identity, delivery, tax, and payment providers.
7. Review all policy pages and remove `noindex` only when the public operation is authorized.
8. Configure the platform scheduled handler every minute or use an authenticated maintenance call; verify stale reservations, flows, grants, pending signups, commerce notifications, unused-address cleanup, and email retries are processed. Bounded batches intentionally spread a 100-member private drop over several invocations.
9. Confirm the production Worker is on Workers Paid before setting `WORKERS_PAID_PLAN_CONFIRMED=true`; the application stays fail-closed on the 50-query D1 Free limit.
10. Document secret rotation and rollback, identify the route-desk operators who can engage the durable checkout pause immediately, and identify the deployment administrator who can disable `LIVE_CHECKOUT_ENABLED` and `WAITLIST_ENABLED`.
11. Seed one licensed retail location, exact active delivery zones, fixed provider prices, exact catalog records, invoice-backed lots, and evidenced attended route slots. Never seed fictional production inventory or capacity.
12. Enable required D1 compliance controls with evidence and expiry dates.
13. After the owner go/no-go, record restart approval, clear the durable checkout pause through the controlled database procedure, enable the environment kill switch last, monitor the first transactions manually, and reconcile payment, order, inventory, route-capacity, and delivery records.
