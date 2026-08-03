// Source and test fallback. The production package replaces this module during
// prepare-dist; these values must never satisfy release evidence on their own.
export const BUILD_PROVENANCE = Object.freeze({
  schemaVersion: 1,
  gitCommit: null,
  gitDirty: true,
  builtAt: null,
  migrationHead: null
});
