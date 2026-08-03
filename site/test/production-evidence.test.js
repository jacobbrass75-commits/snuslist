import assert from "node:assert/strict";
import test from "node:test";
import { createProductionEvidenceDraft, inspectProductionEvidence, REQUIRED_EVIDENCE_CONTROLS } from "../scripts/production-evidence.mjs";

const NOW = 1_785_744_000_000;
const COMMIT = "a".repeat(40);
const ARTIFACT = "b".repeat(64);
const POLICY = "c".repeat(64);
const CATALOG = "d".repeat(64);
const PROVIDER = "e".repeat(64);
const ROSTER = "f".repeat(64);
const CATALOG_STATE = "1".repeat(64);
const MIGRATION_HEAD = "0039_delivery_compliance_evidence";
const BUILD_TIMESTAMP = NOW - 30 * 60 * 1000;
const POLICY_REF = `policy-sha256:${POLICY}`;

function fixture() {
  const controls = REQUIRED_EVIDENCE_CONTROLS.map((control) => ({
    control,
    jurisdiction: control === "final_policies" ? "US-CO" : "CO",
    evidenceRef: control === "final_policies" ? POLICY_REF : `record:${control.replaceAll("_", "-")}`,
    ownerRef: "role:launch-owner",
    approvedAt: NOW - 10 * 24 * 60 * 60 * 1000,
    lastReviewedAt: NOW - 24 * 60 * 60 * 1000,
    expiresAt: NOW + 15 * 24 * 60 * 60 * 1000
  }));
  const switches = {
    waitlistEnabled: false,
    liveCheckoutEnabled: false,
    promotionsEnabled: false,
    subscriptionsEnabled: false,
    allowTestCheckout: false,
    commercePaused: true
  };
  const releaseBinding = {
    buildGitCommit: COMMIT,
    buildDirty: false,
    buildTimestamp: BUILD_TIMESTAMP,
    migrationHead: MIGRATION_HEAD,
    publicOrigin: "https://snussupply.co",
    supportEmail: "help@snussupply.co",
    businessName: "Snus Supply LLC",
    sourceRetailLocationId: "boulder_store_1",
    paymentMode: "live",
    providerConfigDigest: PROVIDER,
    employeeRosterDigest: ROSTER,
    catalogStateDigest: CATALOG_STATE,
    switches
  };
  const policyRelease = {
    schemaVersion: 1,
    status: "final",
    sha256: POLICY,
    evidenceRef: POLICY_REF,
    documents: [
      { kind: "privacy", name: "privacy.html", status: "final", version: "2026-08-03" },
      { kind: "terms", name: "terms.html", status: "final", version: "2026-08-03" }
    ]
  };
  return {
    packet: {
      schemaVersion: 1,
      releaseId: "rel_20260803_001",
      scope: "one_time_checkout",
      generatedAt: NOW - 2 * 60 * 1000,
      validUntil: NOW + 30 * 60 * 1000,
      source: {
        gitCommit: COMMIT,
        migrationHead: MIGRATION_HEAD,
        artifactSha256: ARTIFACT,
        policySha256: POLICY,
        policyEvidenceRef: POLICY_REF,
        catalogSha256: CATALOG
      },
      deployment: structuredClone(releaseBinding),
      controls,
      ownerDecision: {
        status: "go",
        ownerRef: "role:launch-owner",
        decidedAt: NOW - 30 * 1000,
        evidenceRef: "change:release-20260803-001"
      }
    },
    readiness: {
      generatedAt: NOW - 60 * 1000,
      summary: { readyToEnable: true, paymentMode: "live", blockerCount: 0, warningCount: 0 },
      providerProbe: {
        ready: true,
        status: "passed",
        checkedAt: NOW - 60 * 60 * 1000,
        validUntil: NOW + 23 * 60 * 60 * 1000,
        signatureVerifiedAt: NOW - 2 * 60 * 1000
      },
      releaseBinding,
      controlEvidence: controls.map((control) => ({ ...control, approved: true }))
    },
    deployedPolicy: structuredClone(policyRelease),
    sourceContext: {
      gitCommit: COMMIT,
      clean: true,
      migrationHead: MIGRATION_HEAD,
      packagedBuildProvenance: {
        schemaVersion: 1,
        gitCommit: COMMIT,
        gitDirty: false,
        builtAt: BUILD_TIMESTAMP,
        migrationHead: MIGRATION_HEAD
      },
      artifactSha256: ARTIFACT,
      catalogSha256: CATALOG,
      localPolicy: policyRelease,
      staticBlockers: []
    }
  };
}

function codes(result) {
  return new Set(result.blockers.map((blocker) => blocker.code));
}

test("production evidence accepts a fresh, exact, pre-activation release binding", () => {
  const result = inspectProductionEvidence(fixture(), { now: NOW });
  assert.equal(result.status, "technically_consistent");
  assert.equal(result.technicalStatus, "passed");
  assert.equal(result.evidenceReferencesStatus, "recorded_and_matched");
  assert.match(result.note, /does not verify document contents/i);
  assert.doesNotMatch(result.note, /legal approval has been verified/i);
});

test("production evidence draft binds machine-derived release values and leaves human approval blank", () => {
  const input = fixture();
  const draft = createProductionEvidenceDraft(input, { now: NOW, scope: "one_time_checkout" });
  assert.equal(draft.source.gitCommit, COMMIT);
  assert.equal(draft.source.migrationHead, MIGRATION_HEAD);
  assert.equal(draft.source.artifactSha256, ARTIFACT);
  assert.equal(draft.deployment.buildGitCommit, COMMIT);
  assert.equal(draft.deployment.buildDirty, false);
  assert.equal(draft.deployment.buildTimestamp, BUILD_TIMESTAMP);
  assert.equal(draft.deployment.migrationHead, MIGRATION_HEAD);
  assert.equal(draft.deployment.catalogStateDigest, CATALOG_STATE);
  assert.deepEqual(draft.controls.map((control) => control.control), [...REQUIRED_EVIDENCE_CONTROLS]);
  assert.ok(draft.controls.every((control) => control.ownerRef === ""));
  assert.deepEqual(draft.ownerDecision, { status: "no_go", ownerRef: "", decidedAt: 0, evidenceRef: "" });
});

test("production evidence blocks early activation and a cleared durable pause", () => {
  const input = fixture();
  input.packet.deployment.switches.liveCheckoutEnabled = true;
  input.packet.deployment.switches.commercePaused = false;
  input.readiness.releaseBinding.switches = { ...input.packet.deployment.switches };
  const result = inspectProductionEvidence(input, { now: NOW });
  assert.equal(result.status, "blocked");
  assert(codes(result).has("preactivation_switch_unsafe"));
});

test("production evidence blocks missing, duplicate, expiring, and secret-like controls", () => {
  const input = fixture();
  input.packet.controls.pop();
  input.packet.controls.push({ ...input.packet.controls[0], evidenceRef: "record:whsec_not-a-secret", expiresAt: NOW + 14 * 24 * 60 * 60 * 1000 });
  const result = inspectProductionEvidence(input, { now: NOW });
  const resultCodes = codes(result);
  assert(resultCodes.has("control_duplicate"));
  assert(resultCodes.has("control_missing"));
  assert(resultCodes.has("control_expires_too_soon"));
  assert(resultCodes.has("secret_like_value"));
});

test("production evidence binds local, deployed, and authenticated release state", () => {
  const input = fixture();
  input.sourceContext.clean = false;
  input.sourceContext.staticBlockers = [{ code: "indexing_still_private", message: "Still private." }];
  input.readiness.generatedAt = NOW - 6 * 60 * 1000;
  input.readiness.releaseBinding.supportEmail = "different@snussupply.co";
  input.deployedPolicy.sha256 = "9".repeat(64);
  const resultCodes = codes(inspectProductionEvidence(input, { now: NOW }));
  assert(resultCodes.has("source_dirty"));
  assert(resultCodes.has("static_indexing_still_private"));
  assert(resultCodes.has("readiness_stale"));
  assert(resultCodes.has("deployment_binding_mismatch"));
  assert(resultCodes.has("deployed_policy_mismatch"));
});

test("production evidence rejects a dirty or differently versioned deployed Worker", () => {
  const input = fixture();
  input.packet.deployment.buildGitCommit = "9".repeat(40);
  input.packet.deployment.buildDirty = true;
  input.packet.deployment.migrationHead = "0038_delivery_operating_controls";
  input.readiness.releaseBinding.buildGitCommit = input.packet.deployment.buildGitCommit;
  input.readiness.releaseBinding.buildDirty = true;
  input.readiness.releaseBinding.migrationHead = input.packet.deployment.migrationHead;
  const resultCodes = codes(inspectProductionEvidence(input, { now: NOW }));
  assert(resultCodes.has("deployed_build_commit_mismatch"));
  assert(resultCodes.has("deployed_build_dirty"));
  assert(resultCodes.has("deployed_migration_head_mismatch"));
});

test("production evidence rejects a stale or rebuilt local dist", () => {
  const input = fixture();
  input.sourceContext.packagedBuildProvenance.gitCommit = "8".repeat(40);
  input.sourceContext.packagedBuildProvenance.builtAt = BUILD_TIMESTAMP - 1;
  const resultCodes = codes(inspectProductionEvidence(input, { now: NOW }));
  assert(resultCodes.has("packaged_build_commit_mismatch"));
  assert(resultCodes.has("deployed_packaged_commit_mismatch"));
  assert(resultCodes.has("deployed_packaged_timestamp_mismatch"));
});

test("production evidence rejects a packet migration head that differs from the local journal", () => {
  const input = fixture();
  input.packet.source.migrationHead = "0038_delivery_operating_controls";
  const resultCodes = codes(inspectProductionEvidence(input, { now: NOW }));
  assert(resultCodes.has("migration_head_mismatch"));
  assert(resultCodes.has("deployed_migration_head_mismatch"));
});

test("production evidence requires scope-specific approval", () => {
  const input = fixture();
  input.packet.scope = "subscriptions";
  const blocked = inspectProductionEvidence(input, { now: NOW });
  assert(codes(blocked).has("control_missing"));

  const subscription = {
    ...input.packet.controls[0],
    control: "subscription_approval",
    evidenceRef: "review:subscription-approval"
  };
  input.packet.controls.push(subscription);
  input.readiness.controlEvidence.push({ ...subscription, approved: true });
  assert.equal(inspectProductionEvidence(input, { now: NOW }).status, "technically_consistent");
});
