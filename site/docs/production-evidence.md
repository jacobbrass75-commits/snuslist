# Production evidence packet

This private, short-lived packet binds an exact source commit, migration-journal head, and deployment artifact to the authenticated production-readiness snapshot, deployed Worker provenance, deployed policy release, live non-secret configuration, and the existing compliance-control records. It is a final consistency check before an owner considers a controlled activation. It never enables a switch and never represents legal approval.

## Keep it private and non-secret

Copy `docs/production-evidence.example.json` to `production-evidence.launch-private.json`. Files ending in `.launch-private.json` are ignored by Git and must never be copied into `public/` or `dist/`. The packet stores only opaque ticket or evidence handles. Never paste a license image, customer or employee identity, address, API key, bearer token, Stripe key, webhook secret, encryption key, or signed URL into it.

Capture these six JSON inputs separately:

1. Authenticated `GET /api/v1/internal/readiness` output, saved as `readiness.launch-private.json`. Supply the operations token in an authorization header or secure client configuration, never in a URL, command-line argument, packet, or captured output.
2. Public `GET /policy-release.json` output from the exact proposed deployment, saved as `deployed-policy.launch-private.json`.
3. The Sites `get_site_version` result object for the exact saved version, including its source commit and `archive_storage.content_hash`, saved as `deployed-version.launch-private.json`.
4. The Sites `get_deployment_status` result object for the successful published deployment of that version, saved as `deployment-status.launch-private.json`.
5. The current Sites `get_site` result object, saved as `site-state.launch-private.json`, to bind the configured project, latest version, and current live URL.
6. The current Sites `get_environment_variables` result object, saved as `environment.launch-private.json`, to prove the deployed environment revision is still current. Secret values in this response must remain null.

Save only each connector's `result` object, not the surrounding tool envelope. Immediately add a top-level `capturedAt` epoch-millisecond timestamp to the `get_site` and `get_environment_variables` results. Capture those two current-state results after the deployment completes, then capture authenticated readiness last and within one minute. The checker compares the current project's `updated_at` with the successful deployment timestamp as a conservative drift signal. Connector result JSON and manually recorded capture times remain operator-attested inputs: this local checker cannot authenticate how they were acquired or independently prove the provider's current live-version identity. Preserve the original connector outputs and reviewer identity in the access-controlled external change ticket; if any state is uncertain, recapture and keep launch switches off. These captures contain provider identifiers and hashes, not credentials; keep them private with the rest of the release packet.

After saving the version and before deploying it, set the non-secret Sites environment values `DEPLOYED_SITE_VERSION_ID` and `DEPLOYED_SITE_ARCHIVE_SHA256` to the exact saved-version ID and the lowercase provider archive digest without the `sha256:` prefix. Deploy with that environment revision, then capture readiness from the live Worker. The Worker-reported values, current environment capture, saved version, uploaded archive, and successful deployment must all agree; a rollback or superseding environment revision fails the check.

The capture, packet, and owner decision are intentionally short-lived. Once the exact clean commit is built, generate a bound draft instead of calculating hashes by hand:

```powershell
node scripts/production-evidence.mjs --draft --scope one_time_checkout --readiness readiness.launch-private.json --deployed-policy deployed-policy.launch-private.json --deployed-version deployed-version.launch-private.json --deployment-status deployment-status.launch-private.json --site-state site-state.launch-private.json --environment environment.launch-private.json --dist dist --archive snus-supply-exact-upload.tar.gz | Set-Content -Encoding utf8 production-evidence.launch-private.json
```

The draft copies the exact source commit and migration head, local artifact, byte-for-byte upload digest and file count, provider-stored archive digest, saved-version and deployment identifiers, environment revision, policy, catalog, deployed build provenance, switch, and live control bindings. The packaged Worker must report the same commit and migration head, a clean build marker, and a valid build timestamp. The successful deployment must reference the captured saved version, whose provider-stored archive must reference that same source commit. Retain both the exact `dist` and exact tar archive uploaded to Sites: the evidence command hashes the upload byte-for-byte, verifies every archived file against `dist` plus the expected Sites metadata, and matches its file count to the provider-normalized archive. Sites normalizes the uploaded tar before storage, so the local upload SHA and provider storage SHA are intentionally independent digests and must not be equated. The checker reads the packaged Worker's embedded provenance and rejects a stale, rebuilt, or substituted local package even when the checkout commit is unchanged. It deliberately leaves every owner reference and the go/no-go decision blank. Review the captured values, fill only the opaque owner/change-ticket references, and regenerate if the packet becomes more than 15 minutes old. `validUntil` may be no more than one hour after `generatedAt`; the external owner decision must follow the readiness capture.

The migration head is the schema expected by the packaged Worker, not independent proof that hosted D1 applied it. Keep commerce paused and every launch switch off, apply and verify the reviewed migrations first, deploy the compatible Worker, then capture successful authenticated readiness from that exact deployment.

## Evidence references

Use opaque `scheme:identifier` handles such as `license:internal-record-42`, `review:tax-2026-08`, or `role:launch-owner`. Do not use URLs, email addresses, secret values, or the underlying documents. Each of the twelve runtime controls must match the authenticated readiness output and remain current beyond the 14-day operating horizon. The two delivery controls must identify the reviewed 21+ owner/employee roster and the no-event delivery procedure; a list of environment-variable strings is not evidence. `final_policies` must use the exact generated `policy-sha256:...` reference.

For `scope: "promotions"`, also include `promotion_approval`. For `scope: "subscriptions"`, also include `subscription_approval`. Launch one-time checkout first; a passing one-time packet does not authorize either later scope.

## Run the check

Build the exact clean commit, keep every launch switch off and the durable commerce pause on, then run:

```powershell
npm run release:evidence -- --packet production-evidence.launch-private.json --readiness readiness.launch-private.json --deployed-policy deployed-policy.launch-private.json --deployed-version deployed-version.launch-private.json --deployment-status deployment-status.launch-private.json --site-state site-state.launch-private.json --environment environment.launch-private.json --dist dist --archive snus-supply-exact-upload.tar.gz
```

A zero exit code means the references, dates, build, deployed policies, authenticated runtime snapshot, and pre-activation switch state are technically consistent. It does not verify the underlying evidence, determine whether a product is lawful, approve a promotion or subscription, or replace the owner, counsel, regulator, tax adviser, or payment processor. Archive the packet, result, and referenced approvals in the external change ticket; activate only through the controlled runbook sequence.
