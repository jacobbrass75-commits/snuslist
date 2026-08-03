import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const GIT_COMMIT = /^[a-f0-9]{40}$/;
const MIGRATION_HEAD = /^\d{4}_[A-Za-z0-9_]+$/;

export function readMigrationJournalHead(root) {
  const journal = JSON.parse(readFileSync(resolve(root, "drizzle", "meta", "_journal.json"), "utf8"));
  if (!Array.isArray(journal.entries) || journal.entries.length === 0) {
    throw new Error("The Drizzle migration journal has no entries.");
  }
  journal.entries.forEach((entry, index) => {
    if (entry?.idx !== index || !MIGRATION_HEAD.test(String(entry?.tag || ""))) {
      throw new Error(`The Drizzle migration journal entry at index ${index} is invalid.`);
    }
  });
  return journal.entries.at(-1).tag;
}

export function collectBuildProvenance(root, builtAt = Date.now()) {
  const gitCommit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).trim();
  const gitStatus = execFileSync("git", ["status", "--porcelain", "--untracked-files=all"], { cwd: root, encoding: "utf8" }).trim();
  const provenance = {
    schemaVersion: 1,
    gitCommit,
    gitDirty: gitStatus.length > 0,
    builtAt,
    migrationHead: readMigrationJournalHead(root)
  };
  validateBuildProvenance(provenance);
  return Object.freeze(provenance);
}

export function renderBuildProvenanceModule(provenance) {
  validateBuildProvenance(provenance);
  return `export const BUILD_PROVENANCE = Object.freeze(${JSON.stringify(provenance, null, 2)});\n`;
}

export function parseBuildProvenanceModule(source) {
  const match = String(source || "").match(/export const BUILD_PROVENANCE = Object\.freeze\((\{[\s\S]*\})\);\s*$/);
  if (!match) throw new Error("The packaged build provenance module is malformed.");
  const provenance = JSON.parse(match[1]);
  validateBuildProvenance(provenance);
  return Object.freeze(provenance);
}

export function readPackagedBuildProvenance(distRoot) {
  return parseBuildProvenanceModule(readFileSync(resolve(distRoot, "server", "build-provenance.js"), "utf8"));
}

function validateBuildProvenance(provenance) {
  if (provenance?.schemaVersion !== 1) throw new Error("Build provenance schema version is invalid.");
  if (!GIT_COMMIT.test(String(provenance.gitCommit || ""))) throw new Error("Build provenance Git commit is invalid.");
  if (typeof provenance.gitDirty !== "boolean") throw new Error("Build provenance dirty marker is invalid.");
  if (!Number.isSafeInteger(provenance.builtAt) || provenance.builtAt <= 0) throw new Error("Build provenance timestamp is invalid.");
  if (!MIGRATION_HEAD.test(String(provenance.migrationHead || ""))) throw new Error("Build provenance migration head is invalid.");
}
