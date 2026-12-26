import test from "node:test";
import assert from "node:assert/strict";
import { durationBody, presets, timeLeft } from "../src/bans.ts";

test("manual bans always send an explicit duration", () => {
  assert.deepEqual(durationBody(null), { permanent: true });
  assert.deepEqual(presets, [1800, 3600, 86400, 604800, 2592000]);
  for (const seconds of [...presets, 60, 61 * 60, 365 * 86400]) {
    assert.deepEqual(durationBody(seconds), { permanent: false, ttl_sec: seconds });
  }
  for (const value of [undefined, NaN, 0, -60, 61, 365 * 86400 + 60]) {
    assert.throws(() => durationBody(value), RangeError);
  }
});

test("remaining time crosses day boundaries and expires at the exact instant", () => {
  const expires = "2026-01-31T08:00:00+08:00";
  const start = Date.parse("2026-01-01T00:00:00Z");
  assert.equal(timeLeft(expires, start), "30d 00:00:00");
  assert.equal(timeLeft(expires, Date.parse(expires) - 1), "00:00:01");
  assert.equal(timeLeft(expires, Date.parse(expires)), "");
});
