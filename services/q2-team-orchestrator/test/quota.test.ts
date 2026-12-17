import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  computeQuotaResetAt,
  createQuotaMonitor,
  DEFAULT_QUOTA_RESET_WINDOW_MS,
  isQuotaResetDue,
} from "../src/quota.js";

describe("quota recovery", () => {
  it("computeQuotaResetAt prefers the CLI hint and falls back to the default window", () => {
    const now = new Date("2026-12-17T00:00:00Z");
    const hinted = computeQuotaResetAt(now, "2026-12-17T01:30:00Z");
    assert.equal(hinted, "2026-12-17T01:30:00.000Z");
    const fallback = computeQuotaResetAt(now, null);
    assert.equal(
      Date.parse(fallback) - now.getTime(),
      DEFAULT_QUOTA_RESET_WINDOW_MS,
    );
    const invalid = computeQuotaResetAt(now, "not-a-date");
    assert.equal(Date.parse(invalid) - now.getTime(), DEFAULT_QUOTA_RESET_WINDOW_MS);
  });

  it("isQuotaResetDue is false without a reset time and true once the reset passes", () => {
    const now = new Date("2026-12-17T00:00:00Z");
    assert.equal(isQuotaResetDue(null, now), false);
    assert.equal(isQuotaResetDue("2026-12-17T01:00:00Z", now), false);
    assert.equal(isQuotaResetDue("2026-12-16T23:00:00Z", now), true);
    assert.equal(isQuotaResetDue("not-a-date", now), false);
  });

  it("stays paused until the reset passes, then resumes exactly once (no circular no-op)", async () => {
    let available = false;
    let resumeCalls = 0;
    const monitor = createQuotaMonitor(
      async () => available,
      {
        minIntervalSeconds: 0,
        onResume: () => {
          resumeCalls += 1;
        },
      },
    );

    // Paused state: check() observes unavailability and never calls onResume.
    assert.equal(await monitor.check(), false);
    assert.equal(monitor.paused, true);
    assert.equal(resumeCalls, 0);
    assert.equal(await monitor.check(), false);
    assert.equal(resumeCalls, 0);

    // Reset passes: availability flips, onResume fires exactly once.
    available = true;
    assert.equal(await monitor.check(), true);
    assert.equal(monitor.paused, false);
    assert.equal(resumeCalls, 1);

    // Subsequent checks stay resumed without re-firing onResume.
    assert.equal(await monitor.check(), true);
    assert.equal(resumeCalls, 1);
  });

  it("throttles checks inside the minimum interval", async () => {
    let probes = 0;
    const monitor = createQuotaMonitor(
      async () => {
        probes += 1;
        return true;
      },
      { minIntervalSeconds: 60 },
    );
    await monitor.check();
    await monitor.check();
    assert.equal(probes, 1);
  });
});
