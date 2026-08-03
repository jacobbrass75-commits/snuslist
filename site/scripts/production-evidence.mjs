import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { resolve, relative, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { readMigrationJournalHead, readPackagedBuildProvenance } from "./build-provenance.mjs";
import { inspectStaticRelease, readStaticReleaseSources } from "./release-readiness.mjs";

export const REQUIRED_EVIDENCE_CONTROLS = Object.freeze([
  "final_policies",
  "processor_approval",
  "state_retail_license",
  "delivery_permit",
  "exact_sku_catalog",
  "product_media_rights",
  "tax_configuration",
  "age_verification",
  "service_zone",
  "notification_delivery",
  "delivery_employee_eligibility",
  "non_event_delivery"
]);

const PACKET_MAX_BYTES = 64 * 1024;
const PACKET_MAX_AGE_MS = 15 * 60 * 1000;
const PACKET_MAX_LIFETIME_MS = 60 * 60 * 1000;
const READINESS_MAX_AGE_MS = 5 * 60 * 1000;
const OPERATING_HORIZON_MS = 14 * 24 * 60 * 60 * 1000;
const HEX_40 = /^[a-f0-9]{40}$/;
const HEX_64 = /^[a-f0-9]{64}$/;
const MIGRATION_HEAD = /^\d{4}_[A-Za-z0-9_]+$/;
const RELEASE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{7,79}$/;
const OPAQUE_REF = /^[a-z][a-z0-9._-]{1,31}:[A-Za-z0-9][A-Za-z0-9._:/#-]{2,159}$/;
const FORBIDDEN_VALUE = /(?:\bBearer\s|\b(?:sk|rk)_(?:test|live)_|\bwhsec_|\b(?:token|password|secret|private[_-]?key|api[_-]?key)\b)/i;
const FORBIDDEN_KEY = /(?:secret|password|token|privateKey|apiKey|encryptionKey|webhookKey)/i;

const ROOT_KEYS = ["schemaVersion", "releaseId", "scope", "generatedAt", "validUntil", "source", "deployment", "controls", "ownerDecision"];
const SOURCE_KEYS = ["gitCommit", "migrationHead", "artifactSha256", "policySha256", "policyEvidenceRef", "catalogSha256"];
const DEPLOYMENT_KEYS = ["buildGitCommit", "buildDirty", "buildTimestamp", "migrationHead", "publicOrigin", "supportEmail", "businessName", "sourceRetailLocationId", "paymentMode", "providerConfigDigest", "employeeRosterDigest", "catalogStateDigest", "switches"];
const SWITCH_KEYS = ["waitlistEnabled", "liveCheckoutEnabled", "promotionsEnabled", "subscriptionsEnabled", "allowTestCheckout", "commercePaused"];
const CONTROL_KEYS = ["control", "jurisdiction", "evidenceRef", "ownerRef", "approvedAt", "lastReviewedAt", "expiresAt"];
const DECISION_KEYS = ["status", "ownerRef", "decidedAt", "evidenceRef"];

export function inspectProductionEvidence({ packet, readiness, deployedPolicy, sourceContext }, options = {}) {
  const now = options.now ?? Date.now();
  const blockers = [];
  const add = (code, path, message) => blockers.push({ code, path, message });

  rejectUnknownKeys(packet, ROOT_KEYS, "$", add);
  if (packet?.schemaVersion !== 1) add("schema_version_invalid", "$.schemaVersion", "Use production-evidence schemaVersion 1.");
  if (!isNormalized(packet?.releaseId) || !RELEASE_ID.test(packet.releaseId)) add("release_id_invalid", "$.releaseId", "Use an 8-80 character release identifier.");
  const scopeControls = expectedControls(packet?.scope, add);
  validatePacketWindow(packet, now, add);
  scanForForbiddenMaterial(packet, "$", add);

  rejectUnknownKeys(packet?.source, SOURCE_KEYS, "$.source", add);
  const source = packet?.source || {};
  if (!HEX_40.test(String(source.gitCommit || ""))) add("git_commit_invalid", "$.source.gitCommit", "Record the exact 40-character release commit.");
  if (!MIGRATION_HEAD.test(String(source.migrationHead || ""))) add("migration_head_invalid", "$.source.migrationHead", "Record the final checked-in Drizzle migration journal tag.");
  for (const field of ["artifactSha256", "policySha256", "catalogSha256"]) {
    if (!HEX_64.test(String(source[field] || ""))) add("digest_invalid", `$.source.${field}`, "Record a lowercase SHA-256 digest.");
  }
  if (source.policyEvidenceRef !== `policy-sha256:${source.policySha256 || ""}`) add("policy_ref_invalid", "$.source.policyEvidenceRef", "The policy evidence reference must bind the recorded policy digest.");
  if (sourceContext?.clean !== true) add("source_dirty", "sourceContext.clean", "Commit or remove every source change before recording launch evidence.");
  compare(source.gitCommit, sourceContext?.gitCommit, "git_commit_mismatch", "$.source.gitCommit", "The packet does not bind the checked source commit.", add);
  compare(source.migrationHead, sourceContext?.migrationHead, "migration_head_mismatch", "$.source.migrationHead", "The packet does not bind the checked migration journal head.", add);
  compare(source.artifactSha256, sourceContext?.artifactSha256, "artifact_digest_mismatch", "$.source.artifactSha256", "The packet does not bind the checked deployment artifact.", add);
  compare(source.catalogSha256, sourceContext?.catalogSha256, "catalog_digest_mismatch", "$.source.catalogSha256", "The packet does not bind the checked product manifest.", add);
  compare(source.policySha256, sourceContext?.localPolicy?.sha256, "local_policy_mismatch", "$.source.policySha256", "The packet does not bind the local policy release.", add);
  compare(source.policyEvidenceRef, sourceContext?.localPolicy?.evidenceRef, "local_policy_ref_mismatch", "$.source.policyEvidenceRef", "The packet policy reference differs from the local release.", add);
  validatePackagedBuildProvenance(sourceContext?.packagedBuildProvenance, sourceContext, source, add);
  if (sourceContext?.localPolicy?.status !== "final") add("local_policy_not_final", "sourceContext.localPolicy.status", "The local Privacy and Terms release is not final.");
  for (const blocker of sourceContext?.staticBlockers || []) add(`static_${blocker.code}`, "sourceContext.staticRelease", blocker.message);

  validateDeployedPolicy(deployedPolicy, sourceContext?.localPolicy, source, add);
  validateDeployment(packet?.deployment, readiness, source, sourceContext?.packagedBuildProvenance, add);
  validateReadiness(readiness, now, add);
  validateControls(packet?.controls, scopeControls, readiness?.controlEvidence, source.policyEvidenceRef, now, add);
  validateOwnerDecision(packet?.ownerDecision, packet, readiness, now, add);

  return {
    scope: "production_evidence",
    status: blockers.length ? "blocked" : "technically_consistent",
    technicalStatus: blockers.length ? "blocked" : "passed",
    evidenceReferencesStatus: blockers.length ? "incomplete_or_mismatched" : "recorded_and_matched",
    blockers,
    note: "This check verifies freshness, completeness, and technical consistency of evidence references. It does not verify document contents, establish legal approval, enable checkout, or replace owner, counsel, regulator, tax, or payment-provider review."
  };
}

function expectedControls(scope, add) {
  const extras = scope === "promotions" ? ["promotion_approval"] : scope === "subscriptions" ? ["subscription_approval"] : [];
  if (!new Set(["one_time_checkout", "promotions", "subscriptions"]).has(scope)) {
    add("scope_invalid", "$.scope", "Choose one_time_checkout, promotions, or subscriptions.");
  }
  return [...REQUIRED_EVIDENCE_CONTROLS, ...extras];
}

function validatePacketWindow(packet, now, add) {
  const generatedAt = packet?.generatedAt;
  const validUntil = packet?.validUntil;
  if (!isTimestamp(generatedAt)) add("generated_at_invalid", "$.generatedAt", "Record generatedAt as epoch milliseconds.");
  if (!isTimestamp(validUntil)) add("valid_until_invalid", "$.validUntil", "Record validUntil as epoch milliseconds.");
  if (!isTimestamp(generatedAt) || !isTimestamp(validUntil)) return;
  if (generatedAt > now + 60_000) add("packet_from_future", "$.generatedAt", "The packet timestamp is in the future.");
  if (generatedAt < now - PACKET_MAX_AGE_MS) add("packet_stale", "$.generatedAt", "Regenerate the packet; it is more than 15 minutes old.");
  if (validUntil <= now) add("packet_expired", "$.validUntil", "Regenerate the expired packet.");
  if (validUntil <= generatedAt || validUntil > generatedAt + PACKET_MAX_LIFETIME_MS) add("packet_window_invalid", "$.validUntil", "The packet may be valid for at most one hour.");
}

function validateDeployedPolicy(deployed, local, source, add) {
  if (!isPlainObject(deployed)) {
    add("deployed_policy_missing", "deployedPolicy", "Capture /policy-release.json from the exact deployment.");
    return;
  }
  if (deployed.status !== "final") add("deployed_policy_not_final", "deployedPolicy.status", "The deployed policy release is not final.");
  compare(deployed.sha256, source.policySha256, "deployed_policy_mismatch", "deployedPolicy.sha256", "The deployed policy digest differs from the packet.", add);
  compare(deployed.evidenceRef, source.policyEvidenceRef, "deployed_policy_ref_mismatch", "deployedPolicy.evidenceRef", "The deployed policy reference differs from the packet.", add);
  if (JSON.stringify(deployed.documents || []) !== JSON.stringify(local?.documents || [])) add("deployed_policy_versions_mismatch", "deployedPolicy.documents", "The deployed policy versions differ from the local release.");
}

function validatePackagedBuildProvenance(packaged, sourceContext, source, add) {
  if (!packaged || typeof packaged !== "object") {
    add("packaged_provenance_missing", "sourceContext.packagedBuildProvenance", "Read provenance from the exact retained dist before recording production evidence.");
    return;
  }
  if (!HEX_40.test(String(packaged.gitCommit || ""))) add("packaged_build_commit_invalid", "sourceContext.packagedBuildProvenance.gitCommit", "The retained dist has no valid build commit.");
  if (packaged.gitDirty !== false) add("packaged_build_dirty", "sourceContext.packagedBuildProvenance.gitDirty", "The retained dist was not built from a clean tree.");
  if (!isTimestamp(packaged.builtAt)) add("packaged_build_timestamp_invalid", "sourceContext.packagedBuildProvenance.builtAt", "The retained dist has no valid build timestamp.");
  if (!MIGRATION_HEAD.test(String(packaged.migrationHead || ""))) add("packaged_migration_head_invalid", "sourceContext.packagedBuildProvenance.migrationHead", "The retained dist has no valid migration head.");
  compare(packaged.gitCommit, sourceContext?.gitCommit, "packaged_build_commit_mismatch", "sourceContext.packagedBuildProvenance.gitCommit", "The retained dist commit differs from the checked source tree.", add);
  compare(packaged.gitCommit, source?.gitCommit, "packaged_packet_commit_mismatch", "sourceContext.packagedBuildProvenance.gitCommit", "The retained dist commit differs from the packet.", add);
  compare(packaged.migrationHead, sourceContext?.migrationHead, "packaged_migration_head_mismatch", "sourceContext.packagedBuildProvenance.migrationHead", "The retained dist migration head differs from the checked journal.", add);
}

function validateDeployment(deployment, readiness, source, packaged, add) {
  rejectUnknownKeys(deployment, DEPLOYMENT_KEYS, "$.deployment", add);
  rejectUnknownKeys(deployment?.switches, SWITCH_KEYS, "$.deployment.switches", add);
  const binding = readiness?.releaseBinding || {};
  if (!HEX_40.test(String(deployment?.buildGitCommit || ""))) add("deployed_build_commit_invalid", "$.deployment.buildGitCommit", "Authenticated readiness must expose the exact deployed build commit.");
  if (deployment?.buildDirty !== false) add("deployed_build_dirty", "$.deployment.buildDirty", "Production evidence requires an artifact built from a clean source tree.");
  if (!isTimestamp(deployment?.buildTimestamp)) add("deployed_build_timestamp_invalid", "$.deployment.buildTimestamp", "Authenticated readiness must expose a valid build timestamp.");
  if (isTimestamp(deployment?.buildTimestamp) && isTimestamp(readiness?.generatedAt) && deployment.buildTimestamp > readiness.generatedAt + 60_000) add("deployed_build_from_future", "$.deployment.buildTimestamp", "The deployed build timestamp is later than the readiness capture.");
  if (!MIGRATION_HEAD.test(String(deployment?.migrationHead || ""))) add("deployed_migration_head_invalid", "$.deployment.migrationHead", "Authenticated readiness must expose the packaged migration journal head.");
  compare(deployment?.buildGitCommit, source?.gitCommit, "deployed_build_commit_mismatch", "$.deployment.buildGitCommit", "The deployed Worker commit differs from the packet source commit.", add);
  compare(deployment?.migrationHead, source?.migrationHead, "deployed_migration_head_mismatch", "$.deployment.migrationHead", "The deployed migration head differs from the packet source release.", add);
  compare(deployment?.buildGitCommit, packaged?.gitCommit, "deployed_packaged_commit_mismatch", "$.deployment.buildGitCommit", "Authenticated readiness differs from the retained dist commit.", add);
  compare(deployment?.buildDirty, packaged?.gitDirty, "deployed_packaged_dirty_mismatch", "$.deployment.buildDirty", "Authenticated readiness differs from the retained dist dirty marker.", add);
  compare(deployment?.buildTimestamp, packaged?.builtAt, "deployed_packaged_timestamp_mismatch", "$.deployment.buildTimestamp", "Authenticated readiness differs from the retained dist build timestamp.", add);
  compare(deployment?.migrationHead, packaged?.migrationHead, "deployed_packaged_migration_mismatch", "$.deployment.migrationHead", "Authenticated readiness differs from the retained dist migration head.", add);
  const origin = parsePublicOrigin(deployment?.publicOrigin);
  if (!origin) add("public_origin_invalid", "$.deployment.publicOrigin", "Use the final Snus-branded HTTPS origin with no path, credentials, query, or fragment.");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(deployment?.supportEmail || "")) || /example\.|placeholder|replace/i.test(String(deployment?.supportEmail || ""))) add("support_email_invalid", "$.deployment.supportEmail", "Record the monitored public support mailbox.");
  if (!isNormalized(deployment?.businessName) || String(deployment.businessName).length < 2 || /placeholder|replace|example/i.test(deployment.businessName)) add("business_name_invalid", "$.deployment.businessName", "Record the disclosed legal business name.");
  if (!isOpaqueIdentifier(deployment?.sourceRetailLocationId)) add("retail_location_invalid", "$.deployment.sourceRetailLocationId", "Record the exact licensed source retail location identifier.");
  if (deployment?.paymentMode !== "live") add("payment_mode_not_live", "$.deployment.paymentMode", "Production evidence requires approved live payment mode.");
  for (const field of ["providerConfigDigest", "employeeRosterDigest", "catalogStateDigest"]) {
    if (!HEX_64.test(String(deployment?.[field] || ""))) add("deployment_digest_invalid", `$.deployment.${field}`, "Record the digest returned by authenticated readiness.");
  }
  const expectedSwitches = {
    waitlistEnabled: false,
    liveCheckoutEnabled: false,
    promotionsEnabled: false,
    subscriptionsEnabled: false,
    allowTestCheckout: false,
    commercePaused: true
  };
  for (const [key, expected] of Object.entries(expectedSwitches)) {
    if (deployment?.switches?.[key] !== expected) add("preactivation_switch_unsafe", `$.deployment.switches.${key}`, `Keep ${key} ${expected} while recording pre-activation evidence.`);
  }
  for (const field of ["buildGitCommit", "buildDirty", "buildTimestamp", "migrationHead", "publicOrigin", "supportEmail", "businessName", "sourceRetailLocationId", "paymentMode", "providerConfigDigest", "employeeRosterDigest", "catalogStateDigest"]) {
    compare(deployment?.[field], binding?.[field], "deployment_binding_mismatch", `$.deployment.${field}`, `${field} differs from authenticated readiness.`, add);
  }
  for (const key of SWITCH_KEYS) compare(deployment?.switches?.[key], binding?.switches?.[key], "switch_binding_mismatch", `$.deployment.switches.${key}`, `${key} differs from authenticated readiness.`, add);
}

function validateReadiness(readiness, now, add) {
  if (!isPlainObject(readiness)) {
    add("readiness_missing", "readiness", "Capture authenticated /api/v1/internal/readiness output.");
    return;
  }
  if (!isTimestamp(readiness.generatedAt) || readiness.generatedAt < now - READINESS_MAX_AGE_MS || readiness.generatedAt > now + 60_000) add("readiness_stale", "readiness.generatedAt", "Capture authenticated readiness again; the snapshot must be no more than five minutes old.");
  if (readiness.summary?.readyToEnable !== true) add("runtime_not_ready", "readiness.summary.readyToEnable", "Authenticated readiness is not ready for controlled activation.");
  if (readiness.summary?.paymentMode !== "live") add("runtime_payment_mode_not_live", "readiness.summary.paymentMode", "Authenticated readiness is not in live payment mode.");
  if (readiness.summary?.blockerCount !== 0) add("runtime_blockers_present", "readiness.summary.blockerCount", "Authenticated readiness still reports blockers.");
  if (readiness.summary?.warningCount !== 0) add("runtime_warnings_present", "readiness.summary.warningCount", "Resolve authenticated readiness warnings before activation.");
  const probe = readiness.providerProbe || {};
  if (probe.ready !== true || probe.status !== "passed") add("provider_probe_not_ready", "readiness.providerProbe", "The Stripe endpoint probe and signed-event proof are not ready.");
  if (!isTimestamp(probe.checkedAt) || probe.checkedAt > now || !isTimestamp(probe.validUntil) || probe.validUntil <= now || !isTimestamp(probe.signatureVerifiedAt) || probe.signatureVerifiedAt < probe.checkedAt || probe.signatureVerifiedAt > now + 60_000) add("provider_probe_timing_invalid", "readiness.providerProbe", "The Stripe endpoint proof is missing, expired, or temporally inconsistent.");
}

function validateControls(controls, requiredNames, liveControls, policyRef, now, add) {
  if (!Array.isArray(controls)) {
    add("controls_missing", "$.controls", "Record every required control.");
    return;
  }
  const liveMap = new Map((Array.isArray(liveControls) ? liveControls : []).map((row) => [row.control, row]));
  const seen = new Set();
  controls.forEach((control, index) => {
    const path = `$.controls[${index}]`;
    rejectUnknownKeys(control, CONTROL_KEYS, path, add);
    if (!requiredNames.includes(control?.control)) add("control_unexpected", `${path}.control`, "This control is not required for the selected scope.");
    if (seen.has(control?.control)) add("control_duplicate", `${path}.control`, "Each control may appear only once.");
    seen.add(control?.control);
    if (!isNormalized(control?.jurisdiction) || String(control.jurisdiction).length > 80) add("jurisdiction_invalid", `${path}.jurisdiction`, "Record the control jurisdiction.");
    if (!validEvidenceRef(control?.evidenceRef)) add("evidence_ref_invalid", `${path}.evidenceRef`, "Use a non-secret opaque scheme:identifier evidence reference.");
    if (!validEvidenceRef(control?.ownerRef)) add("owner_ref_invalid", `${path}.ownerRef`, "Use a non-secret opaque role or owner reference.");
    for (const field of ["approvedAt", "lastReviewedAt", "expiresAt"]) if (!isTimestamp(control?.[field])) add("control_timestamp_invalid", `${path}.${field}`, "Record epoch milliseconds.");
    if (isTimestamp(control?.approvedAt) && isTimestamp(control?.lastReviewedAt) && (control.approvedAt > control.lastReviewedAt || control.lastReviewedAt > now + 60_000)) add("control_review_order_invalid", path, "Control approval and review timestamps are inconsistent.");
    if (isTimestamp(control?.expiresAt) && control.expiresAt <= now + OPERATING_HORIZON_MS) add("control_expires_too_soon", `${path}.expiresAt`, "Control evidence must remain current beyond the 14-day operating horizon.");
    if (control?.control === "final_policies" && control.evidenceRef !== policyRef) add("policy_control_ref_mismatch", `${path}.evidenceRef`, "The final_policies control must bind the exact policy digest.");
    const live = liveMap.get(control?.control);
    if (!live || live.approved !== true) add("live_control_missing", path, "Authenticated readiness does not contain a matching approved control.");
    else {
      for (const [packetField, liveField] of [["jurisdiction", "jurisdiction"], ["evidenceRef", "evidenceRef"], ["approvedAt", "approvedAt"], ["lastReviewedAt", "lastReviewedAt"], ["expiresAt", "expiresAt"]]) {
        compare(control?.[packetField], live?.[liveField], "live_control_mismatch", `${path}.${packetField}`, `${packetField} differs from authenticated readiness.`, add);
      }
    }
  });
  for (const required of requiredNames) if (!seen.has(required)) add("control_missing", "$.controls", `Missing required control: ${required}.`);
  for (const live of liveMap.values()) {
    if (requiredNames.includes(live.control) && !seen.has(live.control)) add("live_control_unbound", "readiness.controlEvidence", `The live ${live.control} record is not bound into the packet.`);
  }
}

function validateOwnerDecision(decision, packet, readiness, now, add) {
  rejectUnknownKeys(decision, DECISION_KEYS, "$.ownerDecision", add);
  if (decision?.status !== "go") add("owner_decision_not_go", "$.ownerDecision.status", "Record an external owner go decision for this exact packet.");
  if (!validEvidenceRef(decision?.ownerRef)) add("decision_owner_invalid", "$.ownerDecision.ownerRef", "Use a non-secret opaque owner reference.");
  if (!validEvidenceRef(decision?.evidenceRef)) add("decision_ref_invalid", "$.ownerDecision.evidenceRef", "Use the external change-ticket reference, not a URL or document contents.");
  if (!isTimestamp(decision?.decidedAt)) add("decision_time_invalid", "$.ownerDecision.decidedAt", "Record the decision time as epoch milliseconds.");
  else {
    if (decision.decidedAt < Number(readiness?.generatedAt || 0)) add("decision_before_readiness", "$.ownerDecision.decidedAt", "The owner decision must follow the authenticated readiness capture.");
    if (decision.decidedAt > now + 60_000 || decision.decidedAt > Number(packet?.validUntil || 0)) add("decision_time_outside_window", "$.ownerDecision.decidedAt", "The owner decision is outside the packet window.");
  }
}

function rejectUnknownKeys(value, allowed, path, add) {
  if (!isPlainObject(value)) {
    add("object_missing", path, "Expected an object.");
    return;
  }
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(value)) if (!allowedSet.has(key)) add("unknown_field", `${path}.${key}`, "Remove unknown fields from the evidence packet.");
  for (const key of allowed) if (!(key in value)) add("missing_field", `${path}.${key}`, "Add the required field.");
}

function scanForForbiddenMaterial(value, path, add) {
  if (Array.isArray(value)) return value.forEach((item, index) => scanForForbiddenMaterial(item, `${path}[${index}]`, add));
  if (!isPlainObject(value)) {
    if (typeof value === "string" && FORBIDDEN_VALUE.test(value)) add("secret_like_value", path, "Do not put credentials, tokens, passwords, or secret material in this packet.");
    return;
  }
  for (const [key, child] of Object.entries(value)) {
    if (FORBIDDEN_KEY.test(key)) add("secret_like_field", `${path}.${key}`, "Secret-bearing fields are forbidden in this packet.");
    scanForForbiddenMaterial(child, `${path}.${key}`, add);
  }
}

function parsePublicOrigin(value) {
  try {
    const url = new URL(String(value || ""));
    if (url.protocol !== "https:" || url.username || url.password || url.pathname !== "/" || url.search || url.hash) return null;
    if (/snooze|jabis2cool\.chatgpt\.site|example\.(?:com|net|org|test)/i.test(url.hostname)) return null;
    return url.origin;
  } catch {
    return null;
  }
}

function validEvidenceRef(value) {
  return isNormalized(value) && OPAQUE_REF.test(value) && !/[?@]/.test(value) && !/^https?:/i.test(value) && !FORBIDDEN_VALUE.test(value);
}

function isOpaqueIdentifier(value) {
  return isNormalized(value) && /^[A-Za-z0-9][A-Za-z0-9._:-]{2,79}$/.test(value) && !FORBIDDEN_VALUE.test(value);
}

function isNormalized(value) {
  return typeof value === "string" && value === value.trim() && value === value.normalize("NFC") && value.length > 0;
}

function isTimestamp(value) {
  return Number.isSafeInteger(value) && value > 0;
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function compare(actual, expected, code, path, message, add) {
  if (actual !== expected) add(code, path, message);
}

export function createProductionEvidenceDraft({ readiness, sourceContext }, options = {}) {
  const now = options.now ?? Date.now();
  const scope = options.scope || "one_time_checkout";
  const requiredControls = expectedControls(scope, (code, path, message) => {
    throw new Error(`${path}: ${message} (${code})`);
  });
  if (sourceContext?.clean !== true) throw new Error("The source tree must be clean before generating an evidence draft.");
  const binding = readiness?.releaseBinding || {};
  const liveControls = new Map((readiness?.controlEvidence || []).map((control) => [control.control, control]));
  const date = new Date(now).toISOString().slice(0, 10).replaceAll("-", "");
  return {
    schemaVersion: 1,
    releaseId: `rel_${date}_${String(sourceContext.gitCommit || "").slice(0, 8) || "release"}`,
    scope,
    generatedAt: now,
    validUntil: now + PACKET_MAX_LIFETIME_MS,
    source: {
      gitCommit: sourceContext.gitCommit || "",
      migrationHead: sourceContext.migrationHead || "",
      artifactSha256: sourceContext.artifactSha256 || "",
      policySha256: sourceContext.localPolicy?.sha256 || "",
      policyEvidenceRef: sourceContext.localPolicy?.evidenceRef || "",
      catalogSha256: sourceContext.catalogSha256 || ""
    },
    deployment: {
      buildGitCommit: binding.buildGitCommit || "",
      buildDirty: binding.buildDirty ?? null,
      buildTimestamp: binding.buildTimestamp || 0,
      migrationHead: binding.migrationHead || "",
      publicOrigin: binding.publicOrigin || "",
      supportEmail: binding.supportEmail || "",
      businessName: binding.businessName || "",
      sourceRetailLocationId: binding.sourceRetailLocationId || "",
      paymentMode: binding.paymentMode || "",
      providerConfigDigest: binding.providerConfigDigest || "",
      employeeRosterDigest: binding.employeeRosterDigest || "",
      catalogStateDigest: binding.catalogStateDigest || "",
      switches: {
        waitlistEnabled: binding.switches?.waitlistEnabled ?? null,
        liveCheckoutEnabled: binding.switches?.liveCheckoutEnabled ?? null,
        promotionsEnabled: binding.switches?.promotionsEnabled ?? null,
        subscriptionsEnabled: binding.switches?.subscriptionsEnabled ?? null,
        allowTestCheckout: binding.switches?.allowTestCheckout ?? null,
        commercePaused: binding.switches?.commercePaused ?? null
      }
    },
    controls: requiredControls.map((name) => {
      const control = liveControls.get(name) || {};
      return {
        control: name,
        jurisdiction: control.jurisdiction || "",
        evidenceRef: control.evidenceRef || "",
        ownerRef: "",
        approvedAt: control.approvedAt || 0,
        lastReviewedAt: control.lastReviewedAt || 0,
        expiresAt: control.expiresAt || 0
      };
    }),
    ownerDecision: {
      status: "no_go",
      ownerRef: "",
      decidedAt: 0,
      evidenceRef: ""
    }
  };
}

export function hashFile(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

export function hashArtifact(root) {
  const files = [];
  walkFiles(root, root, files);
  const manifest = files.sort((left, right) => left.path.localeCompare(right.path));
  return createHash("sha256").update(JSON.stringify({ schemaVersion: 1, files: manifest })).digest("hex");
}

function walkFiles(root, current, files) {
  for (const name of readdirSync(current).sort()) {
    const absolute = resolve(current, name);
    const stat = statSync(absolute);
    if (stat.isDirectory()) walkFiles(root, absolute, files);
    else if (stat.isFile()) files.push({ path: relative(root, absolute).split(sep).join("/"), sha256: hashFile(absolute) });
  }
}

function parseArgs(argv) {
  const result = {};
  for (let index = 0; index < argv.length;) {
    const key = argv[index];
    if (key === "--draft") {
      result.draft = true;
      index += 1;
      continue;
    }
    const value = argv[index + 1];
    if (!new Set(["--packet", "--readiness", "--deployed-policy", "--dist", "--scope"]).has(key) || !value) throw new Error(evidenceUsage());
    result[key.slice(2)] = value;
    index += 2;
  }
  for (const key of ["readiness", "deployed-policy", "dist"]) if (!result[key]) throw new Error(evidenceUsage());
  if (!result.draft && !result.packet) throw new Error(evidenceUsage());
  return result;
}

function evidenceUsage() {
  return "Usage: npm run release:evidence -- [--draft] [--scope one_time_checkout] [--packet <private.json>] --readiness <capture.json> --deployed-policy <capture.json> --dist dist";
}

function readJson(path, maximumBytes = Infinity) {
  const bytes = readFileSync(path);
  if (bytes.byteLength > maximumBytes) throw new Error(`Evidence packet exceeds ${maximumBytes} bytes.`);
  return JSON.parse(bytes.toString("utf8").replace(/^\uFEFF/, ""));
}

async function runCli() {
  const args = parseArgs(process.argv.slice(2));
  const root = resolve(import.meta.dirname, "..");
  const policyModule = await import(`${pathToFileURL(resolve(root, "worker", "policy-release.js")).href}?evidence=${Date.now()}`);
  const gitCommit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).trim();
  const gitStatus = execFileSync("git", ["status", "--porcelain", "--untracked-files=all"], { cwd: root, encoding: "utf8" }).trim();
  const readiness = readJson(resolve(args.readiness));
  const deployedPolicy = readJson(resolve(args["deployed-policy"]));
  const distRoot = resolve(args.dist);
  const sourceContext = {
    gitCommit,
    clean: gitStatus.length === 0,
    migrationHead: readMigrationJournalHead(root),
    packagedBuildProvenance: readPackagedBuildProvenance(distRoot),
    artifactSha256: hashArtifact(distRoot),
    catalogSha256: hashFile(resolve(root, "public", "product-reference", "catalog.json")),
    localPolicy: policyModule.POLICY_RELEASE,
    staticBlockers: inspectStaticRelease(readStaticReleaseSources(root))
  };
  if (args.draft) {
    console.log(JSON.stringify(createProductionEvidenceDraft({ readiness, deployedPolicy, sourceContext }, {
      scope: args.scope || "one_time_checkout"
    }), null, 2));
    return;
  }
  const packet = readJson(resolve(args.packet), PACKET_MAX_BYTES);
  const result = inspectProductionEvidence({ packet, readiness, deployedPolicy, sourceContext });
  console.log(JSON.stringify(result, null, 2));
  if (result.status !== "technically_consistent") process.exitCode = 1;
}

const invokedPath = process.argv[1] ? resolve(process.argv[1]) : "";
if (invokedPath === fileURLToPath(import.meta.url)) {
  runCli().catch((error) => {
    console.error(JSON.stringify({ scope: "production_evidence", status: "error", message: error.message }));
    process.exitCode = 1;
  });
}
