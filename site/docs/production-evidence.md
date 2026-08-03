# Production evidence packet

This private, short-lived packet binds an exact source commit, migration-journal head, and deployment artifact to the authenticated production-readiness snapshot, deployed Worker provenance, deployed policy release, live non-secret configuration, and the existing compliance-control records. It is a final consistency check before an owner considers a controlled activation. It never enables a switch and never represents legal approval.

## Keep it private and non-secret

Copy `docs/production-evidence.example.json` to `production-evidence.launch-private.json`. Files ending in `.launch-private.json` are ignored by Git and must never be copied into `public/` or `dist/`. The packet stores only opaque ticket or evidence handles. Never paste a license image, customer or employee identity, address, API key, bearer token, Stripe key, webhook secret, encryption key, or signed URL into it.

Capture these two JSON inputs separately:

1. Authenticated `GET /api/v1/internal/readiness` output, saved as `readiness.launch-private.json`. Supply the operations token in an authorization header or secure client configuration, never in a URL, command-line argument, packet, or captured output.
2. Public `GET /policy-release.json` output from the exact proposed deployment, saved as `deployed-policy.launch-private.json`.

The capture, packet, and owner decision are intentionally short-lived. Once the exact clean commit is built, generate a bound draft instead of calculating hashes by hand:

```powershell
node scripts/production-evidence.mjs --draft --scope one_time_checkout --readiness readiness.launch-private.json --deployed-policy deployed-policy.launch-private.json --dist dist | Set-Content -Encoding utf8 production-evidence.launch-private.json
```

The draft copies the exact source commit and migration head, artifact, policy, catalog, deployed build provenance, switch, and live control bindings. The packaged Worker must report the same commit and migration head, a clean build marker, and a valid build timestamp. Retain the exact dist that was deployed: the evidence command reads its embedded provenance and rejects a stale or rebuilt package even when the checkout commit is unchanged. It deliberately leaves every owner reference and the go/no-go decision blank. Review the captured values, fill only the opaque owner/change-ticket references, and regenerate if the packet becomes more than 15 minutes old. `validUntil` may be no more than one hour after `generatedAt`; the external owner decision must follow the readiness capture.

The migration head is the schema expected by the packaged Worker, not independent proof that hosted D1 applied it. Keep commerce paused and every launch switch off, apply and verify the reviewed migrations first, deploy the compatible Worker, then capture successful authenticated readiness from that exact deployment.

## Evidence references

Use opaque `scheme:identifier` handles such as `license:internal-record-42`, `review:tax-2026-08`, or `role:launch-owner`. Do not use URLs, email addresses, secret values, or the underlying documents. Each of the twelve runtime controls must match the authenticated readiness output and remain current beyond the 14-day operating horizon. The two delivery controls must identify the reviewed 21+ owner/employee roster and the no-event delivery procedure; a list of environment-variable strings is not evidence. `final_policies` must use the exact generated `policy-sha256:...` reference.

For `scope: "promotions"`, also include `promotion_approval`. For `scope: "subscriptions"`, also include `subscription_approval`. Launch one-time checkout first; a passing one-time packet does not authorize either later scope.

## Run the check

Build the exact clean commit, keep every launch switch off and the durable commerce pause on, then run:

```powershell
npm run release:evidence -- --packet production-evidence.launch-private.json --readiness readiness.launch-private.json --deployed-policy deployed-policy.launch-private.json --dist dist
```

A zero exit code means the references, dates, build, deployed policies, authenticated runtime snapshot, and pre-activation switch state are technically consistent. It does not verify the underlying evidence, determine whether a product is lawful, approve a promotion or subscription, or replace the owner, counsel, regulator, tax adviser, or payment processor. Archive the packet, result, and referenced approvals in the external change ticket; activate only through the controlled runbook sequence.
