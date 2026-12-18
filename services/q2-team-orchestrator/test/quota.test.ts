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

  it("ignores past reset hints when computing a new pause window", () => {
    const now = new Date("2026-12-17T00:00:00Z");
    const past = computeQuotaResetAt(now, "2026-12-16T23:00:00Z");
    assert.equal(Date.parse(past) - now.getTime(), DEFAULT_QUOTA_RESET_WINDOW_MS);
    const exactlyNow = computeQuotaResetAt(now, now.toISOString());
    assert.equal(Date.parse(exactlyNow) - now.getTime(), DEFAULT_QUOTA_RESET_WINDOW_MS);
  });

  it("reconciles a persisted pause whose reset already passed before boot", async () => {
    let persistedQuotaPaused = true;
    const persistedResetAt = new Date(Date.now() - 60_000).toISOString();
    let resumeCalls = 0;
    const monitor = createQuotaMonitor(
      async () => {
        if (!persistedQuotaPaused) return true;
        return isQuotaResetDue(persistedResetAt, new Date());
      },
      {
        minIntervalSeconds: 0,
        onResume: () => {
          resumeCalls += 1;
          persistedQuotaPaused = false;
        },
      },
    );

    assert.equal(await monitor.check(), true);
    assert.equal(resumeCalls, 1, "boot after reset must fire onResume exactly once");
    assert.equal(persistedQuotaPaused, false);
    assert.equal(monitor.paused, false);
    assert.equal(await monitor.check(), true);
    assert.equal(await monitor.check(), true);
    assert.equal(resumeCalls, 1);
  });

  it("reconciles persisted pause on boot even inside the throttle interval", async () => {
    let persistedQuotaPaused = true;
    let resumeCalls = 0;
    const monitor = createQuotaMonitor(
      async () => !persistedQuotaPaused || isQuotaResetDue(new Date(Date.now() - 1000).toISOString(), new Date()),
      {
        minIntervalSeconds: 60,
        onResume: () => {
          resumeCalls += 1;
          persistedQuotaPaused = false;
        },
      },
    );
    assert.equal(await monitor.check(), true);
    assert.equal(resumeCalls, 1);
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
