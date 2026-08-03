import assert from "node:assert/strict";
import { resolve } from "node:path";
import test from "node:test";
import { collectBuildProvenance, parseBuildProvenanceModule, readMigrationJournalHead, renderBuildProvenanceModule } from "../scripts/build-provenance.mjs";
import { BUILD_PROVENANCE as SOURCE_FALLBACK } from "../worker/build-provenance.js";

const root = resolve(import.meta.dirname, "..");

test("source build provenance is a fail-closed test fallback", () => {
  assert.deepEqual(SOURCE_FALLBACK, {
    schemaVersion: 1,
    gitCommit: null,
    gitDirty: true,
    builtAt: null,
    migrationHead: null
  });
  assert(Object.isFrozen(SOURCE_FALLBACK));
});

test("build provenance binds Git state and the final migration journal entry", () => {
  const builtAt = 1_785_744_000_000;
  assert.equal(readMigrationJournalHead(root), "0039_delivery_compliance_evidence");
  const provenance = collectBuildProvenance(root, builtAt);
  assert.match(provenance.gitCommit, /^[a-f0-9]{40}$/);
  assert.equal(typeof provenance.gitDirty, "boolean");
  assert.equal(provenance.builtAt, builtAt);
  assert.equal(provenance.migrationHead, "0039_delivery_compliance_evidence");
  const moduleSource = renderBuildProvenanceModule(provenance);
  assert.match(moduleSource, /export const BUILD_PROVENANCE = Object\.freeze/);
  assert.deepEqual(parseBuildProvenanceModule(moduleSource), provenance);
});
