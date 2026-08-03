import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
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
const DEPLOYMENT_MAX_AGE_MS = 24 * 60 * 60 * 1000;
const OPERATING_HORIZON_MS = 14 * 24 * 60 * 60 * 1000;
const HEX_40 = /^[a-f0-9]{40}$/;
const HEX_64 = /^[a-f0-9]{64}$/;
const MIGRATION_HEAD = /^\d{4}_[A-Za-z0-9_]+$/;
const RELEASE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{7,79}$/;
const PROVIDER_ID = /^[A-Za-z0-9][A-Za-z0-9._~-]{7,199}$/;
const PROVIDER_CONTENT_HASH = /^sha256:([a-f0-9]{64})$/;
const OPAQUE_REF = /^[a-z][a-z0-9._-]{1,31}:[A-Za-z0-9][A-Za-z0-9._:/#-]{2,159}$/;
const FORBIDDEN_VALUE = /(?:\bBearer\s|\b(?:sk|rk)_(?:test|live)_|\bwhsec_|\b(?:token|password|secret|private[_-]?key|api[_-]?key)\b)/i;
const FORBIDDEN_KEY = /(?:secret|password|token|privateKey|apiKey|encryptionKey|webhookKey)/i;

const ROOT_KEYS = ["schemaVersion", "releaseId", "scope", "generatedAt", "validUntil", "source", "deployment", "controls", "ownerDecision"];
const SOURCE_KEYS = ["gitCommit", "migrationHead", "artifactSha256", "uploadedArchiveSha256", "uploadedArchiveFileCount", "policySha256", "policyEvidenceRef", "catalogSha256"];
const DEPLOYMENT_KEYS = ["buildGitCommit", "buildDirty", "buildTimestamp", "migrationHead", "publicOrigin", "supportEmail", "businessName", "sourceRetailLocationId", "paymentMode", "providerConfigDigest", "employeeRosterDigest", "catalogStateDigest", "providerProjectId", "providerVersionId", "providerVersionNumber", "providerArchiveSha256", "providerDeploymentId", "providerEnvRevision", "switches"];
const SWITCH_KEYS = ["waitlistEnabled", "liveCheckoutEnabled", "promotionsEnabled", "subscriptionsEnabled", "allowTestCheckout", "commercePaused"];
const CONTROL_KEYS = ["control", "jurisdiction", "evidenceRef", "ownerRef", "approvedAt", "lastReviewedAt", "expiresAt"];
const DECISION_KEYS = ["status", "ownerRef", "decidedAt", "evidenceRef"];

export function inspectProductionEvidence({ packet, readiness, deployedPolicy, deployedVersion, deploymentStatus, siteState, environmentState, sourceContext }, options = {}) {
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
  if (!HEX_64.test(String(source.uploadedArchiveSha256 || ""))) add("uploaded_archive_digest_invalid", "$.source.uploadedArchiveSha256", "Record the exact retained upload's lowercase SHA-256 digest.");
  if (!Number.isSafeInteger(source.uploadedArchiveFileCount) || source.uploadedArchiveFileCount < 1) add("uploaded_archive_file_count_invalid", "$.source.uploadedArchiveFileCount", "Record the exact retained upload's positive file count.");
  if (source.policyEvidenceRef !== `policy-sha256:${source.policySha256 || ""}`) add("policy_ref_invalid", "$.source.policyEvidenceRef", "The policy evidence reference must bind the recorded policy digest.");
  if (sourceContext?.clean !== true) add("source_dirty", "sourceContext.clean", "Commit or remove every source change before recording launch evidence.");
  compare(source.gitCommit, sourceContext?.gitCommit, "git_commit_mismatch", "$.source.gitCommit", "The packet does not bind the checked source commit.", add);
  compare(source.migrationHead, sourceContext?.migrationHead, "migration_head_mismatch", "$.source.migrationHead", "The packet does not bind the checked migration journal head.", add);
  compare(source.artifactSha256, sourceContext?.artifactSha256, "artifact_digest_mismatch", "$.source.artifactSha256", "The packet does not bind the checked deployment artifact.", add);
  compare(source.uploadedArchiveSha256, sourceContext?.uploadedArchiveSha256, "uploaded_archive_digest_mismatch", "$.source.uploadedArchiveSha256", "The packet does not bind the exact retained upload bytes.", add);
  compare(source.uploadedArchiveFileCount, sourceContext?.uploadedArchiveFileCount, "uploaded_archive_file_count_mismatch", "$.source.uploadedArchiveFileCount", "The packet does not bind the exact retained upload file count.", add);
  compare(source.catalogSha256, sourceContext?.catalogSha256, "catalog_digest_mismatch", "$.source.catalogSha256", "The packet does not bind the checked product manifest.", add);
  compare(source.policySha256, sourceContext?.localPolicy?.sha256, "local_policy_mismatch", "$.source.policySha256", "The packet does not bind the local policy release.", add);
  compare(source.policyEvidenceRef, sourceContext?.localPolicy?.evidenceRef, "local_policy_ref_mismatch", "$.source.policyEvidenceRef", "The packet policy reference differs from the local release.", add);
  validatePackagedBuildProvenance(sourceContext?.packagedBuildProvenance, sourceContext, source, add);
  if (sourceContext?.localPolicy?.status !== "final") add("local_policy_not_final", "sourceContext.localPolicy.status", "The local Privacy and Terms release is not final.");
  for (const blocker of sourceContext?.staticBlockers || []) add(`static_${blocker.code}`, "sourceContext.staticRelease", blocker.message);

  validateDeployedPolicy(deployedPolicy, sourceContext?.localPolicy, source, add);
  validateDeployment(packet?.deployment, readiness, source, sourceContext?.packagedBuildProvenance, add);
  validateProviderDeployment(packet?.deployment, deployedVersion, deploymentStatus, siteState, environmentState, readiness, source, sourceContext, now, add);
  validateReadiness(readiness, now, add);
  validateControls(packet?.controls, scopeControls, readiness?.controlEvidence, source.policyEvidenceRef, now, add);
  validateOwnerDecision(packet?.ownerDecision, packet, readiness, now, add);

  return {
    scope: "production_evidence",
    status: blockers.length ? "blocked" : "technically_consistent",
    technicalStatus: blockers.length ? "blocked" : "passed",
    evidenceReferencesStatus: blockers.length ? "incomplete_or_mismatched" : "recorded_and_matched",
    blockers,
    note: "This check verifies freshness, completeness, and technical consistency of supplied evidence references. Sites connector result JSON and capturedAt values are operator-attested inputs: this local checker cannot authenticate their acquisition provenance or independently prove the provider's current live-version identity. It does not verify document contents, establish legal approval, enable checkout, or replace owner, counsel, regulator, tax, or payment-provider review."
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

function validateProviderDeployment(deployment, deployedVersion, deploymentStatus, siteState, environmentState, readiness, source, sourceContext, now, add) {
  if (!isPlainObject(deployedVersion)) {
    add("deployed_version_missing", "deployedVersion", "Capture the exact Sites saved-version result used for this deployment.");
    return;
  }
  if (!isPlainObject(deploymentStatus)) {
    add("deployment_status_missing", "deploymentStatus", "Capture the successful Sites deployment result for the saved version.");
    return;
  }
  const archive = deployedVersion.archive_storage;
  const versionSource = deployedVersion.source;
  if (!PROVIDER_ID.test(String(deployedVersion.id || ""))) add("provider_version_id_invalid", "deployedVersion.id", "The Sites version capture has no valid version identifier.");
  if (!PROVIDER_ID.test(String(deployedVersion.project_id || ""))) add("provider_project_id_invalid", "deployedVersion.project_id", "The Sites version capture has no valid project identifier.");
  if (!Number.isSafeInteger(deployedVersion.version_number) || deployedVersion.version_number < 1) add("provider_version_number_invalid", "deployedVersion.version_number", "The Sites version number must be a positive integer.");
  if (!isPlainObject(versionSource) || !HEX_40.test(String(versionSource?.commit_sha || ""))) add("provider_version_commit_invalid", "deployedVersion.source.commit_sha", "The Sites version must expose its exact source commit.");
  if (!isPlainObject(archive) || !PROVIDER_CONTENT_HASH.test(String(archive?.content_hash || ""))) add("provider_archive_digest_invalid", "deployedVersion.archive_storage.content_hash", "The Sites version must expose a SHA-256 archive content hash.");
  if (archive?.file_count != null && (!Number.isSafeInteger(archive.file_count) || archive.file_count < 1)) add("provider_archive_file_count_invalid", "deployedVersion.archive_storage.file_count", "When present, the Sites archive file count must be a positive integer.");
  if (archive?.size_bytes != null && (!Number.isSafeInteger(archive.size_bytes) || archive.size_bytes < 1)) add("provider_archive_size_invalid", "deployedVersion.archive_storage.size_bytes", "When present, the Sites archive byte size must be a positive integer.");

  compare(deployment?.providerProjectId, deployedVersion.project_id, "provider_project_binding_mismatch", "$.deployment.providerProjectId", "The packet does not bind the captured Sites project.", add);
  compare(deployedVersion.project_id, sourceContext?.siteProjectId, "configured_project_mismatch", "deployedVersion.project_id", "The saved version does not belong to the Sites project configured in .openai/hosting.json.", add);
  compare(deployment?.providerVersionId, deployedVersion.id, "provider_version_binding_mismatch", "$.deployment.providerVersionId", "The packet does not bind the captured Sites version.", add);
  compare(deployment?.providerVersionNumber, deployedVersion.version_number, "provider_version_number_mismatch", "$.deployment.providerVersionNumber", "The packet does not bind the captured Sites version number.", add);
  compare(deployment?.providerArchiveSha256, String(archive?.content_hash || "").replace(/^sha256:/, ""), "provider_archive_binding_mismatch", "$.deployment.providerArchiveSha256", "The packet does not bind the provider-stored deployment archive.", add);
  if (archive?.file_count != null) compare(archive.file_count, source?.uploadedArchiveFileCount, "provider_archive_file_count_mismatch", "deployedVersion.archive_storage.file_count", "The provider-stored archive file count differs from the exact retained upload.", add);
  if (sourceContext?.archiveMatchesDist !== true) add("uploaded_archive_dist_mismatch", "sourceContext.archiveMatchesDist", "The retained upload does not contain the exact retained dist plus only the expected Sites metadata.");
  compare(versionSource?.commit_sha, source?.gitCommit, "provider_version_commit_mismatch", "deployedVersion.source.commit_sha", "The provider-stored version was not built from the packet source commit.", add);
  compare(readiness?.releaseBinding?.providerVersionId, deployedVersion.id, "runtime_version_binding_mismatch", "readiness.releaseBinding.providerVersionId", "The current Worker does not report the captured saved version.", add);
  compare(readiness?.releaseBinding?.providerArchiveSha256, String(archive?.content_hash || "").replace(/^sha256:/, ""), "runtime_archive_binding_mismatch", "readiness.releaseBinding.providerArchiveSha256", "The current Worker does not report the provider-stored archive digest.", add);
  if (!HEX_64.test(String(deployment?.providerArchiveSha256 || ""))) add("provider_archive_packet_digest_invalid", "$.deployment.providerArchiveSha256", "Record the provider-stored archive SHA-256 digest.");

  if (!PROVIDER_ID.test(String(deploymentStatus.id || ""))) add("provider_deployment_id_invalid", "deploymentStatus.id", "The Sites deployment capture has no valid deployment identifier.");
  if (deploymentStatus.status !== "succeeded" || deploymentStatus.type !== "publish") add("provider_deployment_not_live", "deploymentStatus.status", "Production evidence requires a successful published Sites deployment.");
  if (!Number.isSafeInteger(deploymentStatus.env_set_revision) || deploymentStatus.env_set_revision < 1) add("provider_env_revision_invalid", "deploymentStatus.env_set_revision", "The Sites deployment must expose a positive environment revision.");
  compare(deployment?.providerDeploymentId, deploymentStatus.id, "provider_deployment_binding_mismatch", "$.deployment.providerDeploymentId", "The packet does not bind the captured Sites deployment.", add);
  compare(deployment?.providerEnvRevision, deploymentStatus.env_set_revision, "provider_env_revision_mismatch", "$.deployment.providerEnvRevision", "The packet does not bind the deployed environment revision.", add);
  compare(deploymentStatus.version_id, deployedVersion.id, "provider_deployed_version_mismatch", "deploymentStatus.version_id", "The successful deployment does not reference the captured saved version.", add);
  compare(deploymentStatus.project_id, deployedVersion.project_id, "provider_deployment_project_mismatch", "deploymentStatus.project_id", "The version and deployment belong to different Sites projects.", add);
  if (!parseCapturedDeploymentOrigin(deploymentStatus.url)) add("provider_deployment_url_invalid", "deploymentStatus.url", "The successful deployment must expose an HTTPS provider URL.");
  const deploymentUpdatedAt = Date.parse(String(deploymentStatus.updated_at || ""));
  if (!Number.isFinite(deploymentUpdatedAt)) add("provider_deployment_time_invalid", "deploymentStatus.updated_at", "The Sites deployment must expose a valid update timestamp.");
  else if (isTimestamp(readiness?.generatedAt) && (deploymentUpdatedAt > readiness.generatedAt || deploymentUpdatedAt < readiness.generatedAt - DEPLOYMENT_MAX_AGE_MS)) add("provider_deployment_stale", "deploymentStatus.updated_at", "Capture readiness within 24 hours of the successful deployment and after it completed.");

  validateCurrentSiteState(siteState, deployedVersion, deploymentStatus, sourceContext, readiness, deploymentUpdatedAt, now, add);
  validateCurrentEnvironmentState(environmentState, deployedVersion, deploymentStatus, deployment, archive, readiness, deploymentUpdatedAt, now, add);
}

function validateCurrentSiteState(siteState, deployedVersion, deploymentStatus, sourceContext, readiness, deploymentUpdatedAt, now, add) {
  if (!isPlainObject(siteState)) {
    add("site_state_missing", "siteState", "Capture the current Sites project result after deployment.");
    return;
  }
  compare(siteState.id, sourceContext?.siteProjectId, "site_state_project_mismatch", "siteState.id", "The current Sites state does not match .openai/hosting.json.", add);
  compare(siteState.id, deployedVersion?.project_id, "site_version_project_mismatch", "siteState.id", "The current Sites state and saved version belong to different projects.", add);
  compare(siteState.latest_version_number, deployedVersion?.version_number, "site_latest_version_mismatch", "siteState.latest_version_number", "The captured saved version is not the current latest Sites version.", add);
  if (siteState.status !== "active" || siteState.disabled_by != null) add("site_state_inactive", "siteState.status", "The Sites project is not active.");
  validateCaptureFreshness(siteState.capturedAt, readiness?.generatedAt, deploymentUpdatedAt, now, "siteState.capturedAt", add);
  const siteUpdatedAt = Date.parse(String(siteState.updated_at || ""));
  if (!Number.isFinite(siteUpdatedAt) || !Number.isFinite(deploymentUpdatedAt) || Math.abs(siteUpdatedAt - deploymentUpdatedAt) > 5_000) {
    add("site_live_deployment_time_mismatch", "siteState.updated_at", "The current Sites project update does not match the captured successful deployment; capture the deployment that is live now.");
  }
  const currentLive = parseCapturedDeploymentUrl(siteState.current_live_url);
  const deployedLive = parseCapturedDeploymentUrl(deploymentStatus?.url);
  if (!currentLive || currentLive !== deployedLive) add("site_live_deployment_mismatch", "siteState.current_live_url", "The current live Sites URL does not match the captured successful deployment.");
}

function validateCurrentEnvironmentState(environmentState, deployedVersion, deploymentStatus, deployment, archive, readiness, deploymentUpdatedAt, now, add) {
  if (!isPlainObject(environmentState)) {
    add("environment_state_missing", "environmentState", "Capture the current Sites environment result after deployment.");
    return;
  }
  compare(environmentState.project_id, deployedVersion?.project_id, "environment_project_mismatch", "environmentState.project_id", "The current environment and saved version belong to different Sites projects.", add);
  compare(environmentState.revision, deploymentStatus?.env_set_revision, "environment_revision_deployment_mismatch", "environmentState.revision", "The current Sites environment revision differs from the deployed revision.", add);
  compare(environmentState.revision, deployment?.providerEnvRevision, "environment_revision_packet_mismatch", "environmentState.revision", "The packet does not bind the current Sites environment revision.", add);
  validateCaptureFreshness(environmentState.capturedAt, readiness?.generatedAt, deploymentUpdatedAt, now, "environmentState.capturedAt", add);
  if (!Number.isSafeInteger(environmentState.revision) || environmentState.revision < 1) add("environment_revision_invalid", "environmentState.revision", "The current Sites environment revision must be a positive integer.");
  if (!Array.isArray(environmentState.entries)) add("environment_entries_invalid", "environmentState.entries", "The current Sites environment capture is incomplete.");
  else {
    if (environmentState.entries.some((entry) => entry?.is_secret === true && entry.value != null)) add("environment_secret_exposed", "environmentState.entries", "The environment capture must not contain secret values.");
    const values = new Map(environmentState.entries.map((entry) => [entry?.key, entry?.value]));
    compare(values.get("DEPLOYED_SITE_VERSION_ID"), deployedVersion?.id, "environment_version_binding_mismatch", "environmentState.entries", "The current Sites environment does not bind the deployed saved version.", add);
    compare(values.get("DEPLOYED_SITE_ARCHIVE_SHA256"), String(archive?.content_hash || "").replace(/^sha256:/, ""), "environment_archive_binding_mismatch", "environmentState.entries", "The current Sites environment does not bind the deployed archive digest.", add);
  }
}

function validateCaptureFreshness(capturedAt, readinessAt, deploymentUpdatedAt, now, path, add) {
  if (
    !isTimestamp(capturedAt) || !isTimestamp(readinessAt) || !Number.isFinite(deploymentUpdatedAt) ||
    capturedAt < now - READINESS_MAX_AGE_MS || capturedAt > readinessAt ||
    capturedAt < readinessAt - 60_000 || capturedAt < deploymentUpdatedAt
  ) {
    add("provider_capture_stale", path, "Capture current provider state after deployment and no more than one minute before the live readiness snapshot.");
  }
}

function parseCapturedDeploymentOrigin(value) {
  try {
    const url = new URL(String(value || ""));
    if (url.protocol !== "https:" || url.username || url.password) return null;
    return url.origin;
  } catch {
    return null;
  }
}

function parseCapturedDeploymentUrl(value) {
  try {
    const url = new URL(String(value || ""));
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) return null;
    return `${url.origin}${url.pathname.replace(/\/$/, "") || "/"}`;
  } catch {
    return null;
  }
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

export function createProductionEvidenceDraft({ readiness, deployedVersion, deploymentStatus, sourceContext }, options = {}) {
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
      uploadedArchiveSha256: sourceContext.uploadedArchiveSha256 || "",
      uploadedArchiveFileCount: sourceContext.uploadedArchiveFileCount || 0,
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
      providerProjectId: deployedVersion?.project_id || "",
      providerVersionId: deployedVersion?.id || "",
      providerVersionNumber: deployedVersion?.version_number || 0,
      providerArchiveSha256: String(deployedVersion?.archive_storage?.content_hash || "").replace(/^sha256:/, ""),
      providerDeploymentId: deploymentStatus?.id || "",
      providerEnvRevision: deploymentStatus?.env_set_revision || 0,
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

export function archiveContainsExactDist(archivePath, distRoot, projectRoot) {
  const expectedFiles = [];
  walkFiles(distRoot, distRoot, expectedFiles);
  const expectedByArchivePath = new Map(expectedFiles.map((file) => [`dist/${file.path}`, file.sha256]));
  const hostingPath = resolve(projectRoot, ".openai", "hosting.json");
  if (!existsSync(hostingPath)) return false;
  expectedByArchivePath.set("dist/.openai/hosting.json", hashFile(hostingPath));
  const drizzleRoot = resolve(projectRoot, "drizzle");
  if (existsSync(drizzleRoot)) {
    const drizzleFiles = [];
    walkFiles(drizzleRoot, drizzleRoot, drizzleFiles);
    for (const file of drizzleFiles) expectedByArchivePath.set(`dist/.openai/drizzle/${file.path}`, file.sha256);
  }
  const listing = archiveListing(archivePath);
  if (listing.length !== new Set(listing).size) return false;
  const archivedFiles = listing.filter((entry) => !entry.endsWith("/"));
  if (archivedFiles.some((entry) => !expectedByArchivePath.has(entry))) return false;
  if ([...expectedByArchivePath.keys()].some((entry) => !archivedFiles.includes(entry))) return false;
  for (const [entry, expectedHash] of expectedByArchivePath) {
    const bytes = execFileSync("tar", ["-xOzf", archivePath, entry], { encoding: null, maxBuffer: 32 * 1024 * 1024 });
    if (createHash("sha256").update(bytes).digest("hex") !== expectedHash) return false;
  }
  return true;
}

export function archiveFileCount(archivePath) {
  const listing = archiveListing(archivePath);
  if (listing.length !== new Set(listing).size) throw new Error("The retained upload contains duplicate archive entries.");
  return listing.filter((entry) => !entry.endsWith("/")).length;
}

function archiveListing(archivePath) {
  return execFileSync("tar", ["-tzf", archivePath], { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 })
    .split(/\r?\n/).filter(Boolean);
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
    if (!new Set(["--packet", "--readiness", "--deployed-policy", "--deployed-version", "--deployment-status", "--site-state", "--environment", "--dist", "--archive", "--scope"]).has(key) || !value) throw new Error(evidenceUsage());
    result[key.slice(2)] = value;
    index += 2;
  }
  for (const key of ["readiness", "deployed-policy", "deployed-version", "deployment-status", "site-state", "environment", "dist", "archive"]) if (!result[key]) throw new Error(evidenceUsage());
  if (!result.draft && !result.packet) throw new Error(evidenceUsage());
  return result;
}

function evidenceUsage() {
  return "Usage: npm run release:evidence -- [--draft] [--scope one_time_checkout] [--packet <private.json>] --readiness <capture.json> --deployed-policy <capture.json> --deployed-version <capture.json> --deployment-status <capture.json> --site-state <capture.json> --environment <capture.json> --dist dist --archive <exact-upload.tar.gz>";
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
  const deployedVersion = readJson(resolve(args["deployed-version"]));
  const deploymentStatus = readJson(resolve(args["deployment-status"]));
  const siteState = readJson(resolve(args["site-state"]));
  const environmentState = readJson(resolve(args.environment));
  const distRoot = resolve(args.dist);
  const archivePath = resolve(args.archive);
  const hosting = readJson(resolve(root, ".openai", "hosting.json"));
  const sourceContext = {
    gitCommit,
    clean: gitStatus.length === 0,
    migrationHead: readMigrationJournalHead(root),
    packagedBuildProvenance: readPackagedBuildProvenance(distRoot),
    artifactSha256: hashArtifact(distRoot),
    uploadedArchiveSha256: hashFile(archivePath),
    uploadedArchiveFileCount: archiveFileCount(archivePath),
    archiveMatchesDist: archiveContainsExactDist(archivePath, distRoot, root),
    siteProjectId: hosting.project_id,
    catalogSha256: hashFile(resolve(root, "public", "product-reference", "catalog.json")),
    localPolicy: policyModule.POLICY_RELEASE,
    staticBlockers: inspectStaticRelease(readStaticReleaseSources(root))
  };
  if (args.draft) {
    console.log(JSON.stringify(createProductionEvidenceDraft({ readiness, deployedPolicy, deployedVersion, deploymentStatus, siteState, environmentState, sourceContext }, {
      scope: args.scope || "one_time_checkout"
    }), null, 2));
    return;
  }
  const packet = readJson(resolve(args.packet), PACKET_MAX_BYTES);
  const result = inspectProductionEvidence({ packet, readiness, deployedPolicy, deployedVersion, deploymentStatus, siteState, environmentState, sourceContext });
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
