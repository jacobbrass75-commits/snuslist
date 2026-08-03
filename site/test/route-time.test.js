import assert from "node:assert/strict";
import test from "node:test";
import { parseMountainRouteTimestamp } from "../worker/operations.js";

test("route entry resolves ordinary Mountain Time independently of the operator browser", () => {
  assert.equal(
    parseMountainRouteTimestamp("2026-08-07T17:00", "America/Denver"),
    Date.parse("2026-08-07T23:00:00.000Z")
  );
  assert.equal(
    parseMountainRouteTimestamp("2026-12-07T17:00", "America/Denver"),
    Date.parse("2026-12-08T00:00:00.000Z")
  );
});

test("route entry rejects browser zones, spring gaps, fall ambiguity, and invalid dates", () => {
  assert.throws(
    () => parseMountainRouteTimestamp("2026-08-07T17:00", "America/Los_Angeles"),
    (error) => error.code === "route_slot_timezone_invalid"
  );
  assert.throws(
    () => parseMountainRouteTimestamp("2026-03-08T02:30", "America/Denver"),
    (error) => error.code === "route_slot_time_nonexistent"
  );
  assert.throws(
    () => parseMountainRouteTimestamp("2026-11-01T01:30", "America/Denver"),
    (error) => error.code === "route_slot_time_ambiguous"
  );
  assert.throws(
    () => parseMountainRouteTimestamp("2026-02-30T17:00", "America/Denver"),
    (error) => error.code === "route_slot_time_invalid"
  );
});
