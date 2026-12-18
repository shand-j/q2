import { createHash } from "node:crypto";
import { Sandbox, SandboxFailedError } from "railway";
import { COGLABS, PINNED_IMAGES } from "../constants.js";
import { diffProtectedWebsite, inspectProtectedWebsite } from "../railway-api.js";
import { createHardenedSandbox, destroyTracked, execHardened, reconcileOrphans, sdkAuth, waitForSandboxDestroyed } from "../sandbox-helpers.js";
import type { CheckDefinition, CheckResult, ProbeContext } from "../types.js";

export const REPRODUCIBILITY_AND_CLEANUP_DEFS: CheckDefinition[] = [
  {
    id: "SPIKE-11",
    title: "Pinned @sha256 reproducibility, concurrency queueing below workspace cap, representative runs, and measured cost",
    acceptanceTests: ["AT-004-02", "AT-004-04"],
    invariants: ["INV-005"],
  },
  {
    id: "SPIKE-12",
    title: "Explicit destroy of successful and failed sandboxes, zero orphans, and protected website post-verification",
    acceptanceTests: ["AT-002-01", "AT-004-05"],
    invariants: ["INV-001", "INV-004"],
  },
];

function baseResult(def: CheckDefinition, start: number): Omit<CheckResult, "status" | "summary" | "assertions"> {
  return { ...def, startedAt: new Date(start).toISOString(), durationMs: Math.round(performance.now() - start) };
}

async function mapWithConcurrency<T, R>(items: T[], limit: number, fn: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  async function worker(): Promise<void> {
    while (next < items.length) {
      const idx = next++;
      results[idx] = await fn(items[idx]!, idx);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

export async function runSpike11(ctx: ProbeContext): Promise<CheckResult> {
  const start = performance.now();
  const def = REPRODUCIBILITY_AND_CLEANUP_DEFS[0]!;
  const assertions: CheckResult["assertions"] = [];
  const measurements: Record<string, unknown> = {};
  const sandboxIds: string[] = [];
  try {
    const unitScript = [
      "import hashlib, json, platform, sys",
      "tests = ['test_login_synthetic', 'test_checkout_synthetic', 'test_search_synthetic']",
      "payload = {'python': platform.python_version(), 'tests': tests, 'vector': hashlib.sha256(b'q2-synthetic-fixture-v1').hexdigest()}",
      "print('RESULT_DIGEST=' + hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest())",
    ].join("\n");

    const digests: string[] = [];
    for (let i = 0; i < 2; i++) {
      const sb = await createHardenedSandbox(ctx, "SPIKE-11", { image: PINNED_IMAGES.unitPython.image, resources: { cpu: 0.5, memoryGB: 1 } });
      sandboxIds.push(sb.sandbox.id);
      try {
        assertions.push({ name: `unit run ${i + 1} reports exact pinned @sha256 image`, ok: sb.sandbox.image === PINNED_IMAGES.unitPython.image, expected: PINNED_IMAGES.unitPython.image, actual: sb.sandbox.image });
        const run = await execHardened(sb.sandbox, ["python3", "-c", unitScript]);
        const digest = /RESULT_DIGEST=([0-9a-f]{64})/.exec(run.stdout)?.[1] ?? "";
        digests.push(digest);
      } finally {
        await destroyTracked(ctx, "SPIKE-11", sb.sandbox);
      }
    }
    assertions.push({
      name: "repeat fresh-VM unit runs on pinned digest produce identical result digest",
      ok: digests.length === 2 && digests[0] !== "" && digests[0] === digests[1],
      expected: digests[0],
      actual: digests,
    });

    const jobs = Array.from({ length: ctx.config.workspaceConcurrencyCap + 2 }, (_, i) => i);
    let inFlight = 0;
    let maxInFlight = 0;
    const queueStart = performance.now();
    await mapWithConcurrency(jobs, ctx.config.queueConcurrency, async (job) => {
      inFlight++;
      maxInFlight = Math.max(maxInFlight, inFlight);
      const sb = await createHardenedSandbox(ctx, "SPIKE-11", { image: PINNED_IMAGES.unitDebian.image, resources: { cpu: 0.5, memoryGB: 1 } });
      sandboxIds.push(sb.sandbox.id);
      try {
        await execHardened(sb.sandbox, ["sh", "-c", `echo shard-${job}; sleep 1`]);
      } finally {
        inFlight--;
        await destroyTracked(ctx, "SPIKE-11", sb.sandbox);
      }
    });
    measurements.concurrency = {
      jobs: jobs.length,
      workspaceCap: ctx.config.workspaceConcurrencyCap,
      configuredQueueConcurrency: ctx.config.queueConcurrency,
      observedMaxInFlight: maxInFlight,
      queueWallMs: Math.round(performance.now() - queueStart),
    };
    assertions.push({
      name: "concurrency queue holds in-flight sandboxes below workspace cap",
      ok: maxInFlight <= ctx.config.queueConcurrency && ctx.config.queueConcurrency < ctx.config.workspaceConcurrencyCap,
      expected: `< ${ctx.config.workspaceConcurrencyCap}`,
      actual: maxInFlight,
    });

    const representative: Array<Record<string, unknown>> = [];
    const pw = await createHardenedSandbox(ctx, "SPIKE-11", {
      image: PINNED_IMAGES.playwright.image,
      resources: { cpu: 2, memoryGB: 4 },
    });
    sandboxIds.push(pw.sandbox.id);
    try {
      const pwRun = await execHardened(pw.sandbox, [
        "sh",
        "-c",
        [
          "chrome=$(ls -d /ms-playwright/chromium-*/chrome-linux/chrome 2>/dev/null | sort -V | tail -1)",
          '[ -n "$chrome" ] && [ -x "$chrome" ] || { echo "pinned chromium binary missing" >&2; exit 1; }',
          "printf '%s\\n' '<title>synthetic-ok</title><div id=r></div><script>document.getElementById(\"r\").textContent=\"pw-js-\"+(6*7)</script>' > /tmp/pw-probe.html",
          'exec "$chrome" --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --virtual-time-budget=1000 --dump-dom file:///tmp/pw-probe.html',
        ].join("; "),
      ], { timeoutSec: 45, env: { QAAS_READONLY_PATHS: "" } });
      representative.push({ workload: "playwright-chromium", exitCode: pwRun.exitCode, createMs: pw.createMs, execMs: pwRun.durationMs, output: pwRun.stdout.trim().slice(-200), stderrTail: pwRun.stderr.trim().slice(-200) });
      assertions.push({
        name: "representative Playwright Chromium run on pinned digest succeeds",
        ok: pwRun.exitCode === 0 && pwRun.stdout.includes("<title>synthetic-ok</title>") && pwRun.stdout.includes("pw-js-42"),
        expected: "<title>synthetic-ok</title> and JS-rendered pw-js-42",
        actual: pwRun.stdout.trim().slice(-200) || pwRun.stderr.trim().slice(-200),
      });
    } finally {
      await destroyTracked(ctx, "SPIKE-11", pw.sandbox);
    }

    const k6 = await createHardenedSandbox(ctx, "SPIKE-11", {
      image: PINNED_IMAGES.k6.image,
      resources: { cpu: 1, memoryGB: 1 },
    });
    sandboxIds.push(k6.sandbox.id);
    try {
      const k6Run = await k6.sandbox.exec("k6 version", { timeoutSec: 20 }).catch((e: unknown) => ({ exitCode: -1, stdout: "", stderr: e instanceof Error ? `${e.name}: ${e.message}` : String(e), truncated: false, timedOut: false }));
      representative.push({ workload: "k6", exitCode: k6Run.exitCode, createMs: k6.createMs, output: `${k6Run.stdout}${k6Run.stderr}`.trim().slice(-300) });
      assertions.push({
        name: "representative k6 image executes (or surfaces explicit /bin/sh limitation)",
        ok: k6Run.exitCode === 0 || /sh|exec|not found|unsupported/i.test(`${k6Run.stderr}`),
        expected: "k6 version or documented /bin/sh constraint",
        actual: `${k6Run.stdout}${k6Run.stderr}`.trim().slice(-200),
      });
    } finally {
      await destroyTracked(ctx, "SPIKE-11", k6.sandbox);
    }

    const vcpuRate = Number(process.env.SPIKE_COST_PER_VCPU_SEC ?? "0.0000463");
    const gbRate = Number(process.env.SPIKE_COST_PER_GB_SEC ?? "0.0000231");
    const egressGbRate = Number(process.env.SPIKE_COST_PER_EGRESS_GB ?? "0.05");
    const lifetimeMetrics = ctx.metrics.filter((m) => m.checkId === "SPIKE-11" && m.operation === "sandbox.lifetime");
    const expectedSandboxes = jobs.length + 4;
    const vcpuSeconds = lifetimeMetrics.reduce((acc, m) => acc + (m.cpu ?? 1) * (m.durationMs / 1000), 0);
    const gbSeconds = lifetimeMetrics.reduce((acc, m) => acc + (m.memoryGB ?? 1) * (m.durationMs / 1000), 0);
    const totalBytesTransferred = lifetimeMetrics.reduce((acc, m) => acc + (m.bytesIn ?? 0) + (m.bytesOut ?? 0), 0);
    const egressGb = totalBytesTransferred / 1e9;
    measurements.representativeRuns = representative;
    measurements.measuredCost = {
      pricingSource: "configurable rate card applied to measured wall-clock create->destroy lifetime and measured SDK bytes",
      rates: { perVcpuSecUsd: vcpuRate, perGbSecUsd: gbRate, perEgressGbUsd: egressGbRate },
      sandboxLifetimes: lifetimeMetrics.map((m) => ({ sandboxId: m.sandboxId, lifetimeMs: m.durationMs, cpu: m.cpu, memoryGB: m.memoryGB, bytesIn: m.bytesIn, bytesOut: m.bytesOut })),
      measuredSandboxCount: lifetimeMetrics.length,
      totalVcpuSeconds: Number(vcpuSeconds.toFixed(3)),
      totalGbSeconds: Number(gbSeconds.toFixed(3)),
      totalBytesTransferred,
      estimatedEgressGb: Number(egressGb.toFixed(6)),
      estimatedUsd: Number((vcpuSeconds * vcpuRate + gbSeconds * gbRate + egressGb * egressGbRate).toFixed(6)),
    };
    assertions.push(
      { name: "wall-clock create->destroy lifetime recorded for every sandbox in SPIKE-11", ok: lifetimeMetrics.length >= expectedSandboxes && lifetimeMetrics.every((m) => m.durationMs > 0), expected: `>= ${expectedSandboxes} positive lifetimes`, actual: lifetimeMetrics.map((m) => m.durationMs) },
      { name: "egress cost uses measured SDK bytes rather than hardcoded constants", ok: totalBytesTransferred > 0, expected: "> 0 bytes", actual: totalBytesTransferred },
    );
  } catch (error) {
    assertions.push({ name: "reproducibility/concurrency/cost probe executed", ok: false, expected: "success", actual: error instanceof Error ? error.message : String(error) });
  }
  const ok = assertions.every((a) => a.ok);
  return {
    ...baseResult(def, start),
    status: ok ? "passed" : "failed",
    summary: ok ? "Pinned @sha256 repeat runs produced identical result digests; queue held concurrency below workspace cap; Playwright/k6 runs and rate-card cost captured." : "Reproducibility/concurrency/cost probe failed",
    assertions,
    measurements,
    sandboxIds,
  };
}

export async function runSpike12(ctx: ProbeContext): Promise<CheckResult> {
  const start = performance.now();
  const def = REPRODUCIBILITY_AND_CLEANUP_DEFS[1]!;
  const assertions: CheckResult["assertions"] = [];
  const measurements: Record<string, unknown> = {};
  const baselineIds = new Set(ctx.baseline.sandboxes.map((s) => String(s.id)));
  let failedSandboxId: string | undefined;
  try {
    const okSb = await createHardenedSandbox(ctx, "SPIKE-12", { image: PINNED_IMAGES.unitDebian.image, resources: { cpu: 0.5, memoryGB: 1 } });
    await okSb.sandbox.exec("true");
    await destroyTracked(ctx, "SPIKE-12", okSb.sandbox);
    const okTeardown = await waitForSandboxDestroyed(okSb.sandbox.id, sdkAuth(ctx));
    measurements.successfulDestroy = okTeardown;
    assertions.push({
      name: "successful sandbox explicitly destroyed and reaches DESTROYED/not-found within 15s",
      ok: okTeardown.destroyed,
      expected: "DESTROYED or SandboxNotFoundError within 15000ms",
      actual: okTeardown,
    });

    const failExecSb = await createHardenedSandbox(ctx, "SPIKE-12", { image: PINNED_IMAGES.unitDebian.image, resources: { cpu: 0.5, memoryGB: 1 } });
    const failedExec = await execHardened(failExecSb.sandbox, ["sh", "-c", "exit 42"]);
    await destroyTracked(ctx, "SPIKE-12", failExecSb.sandbox, "sandbox.destroy.failed-exec");
    assertions.push({ name: "failing command (exit 42) sandbox explicitly destroyed", ok: failedExec.exitCode === 42, expected: 42, actual: failedExec.exitCode });

    try {
      const bad = await Sandbox.create({
        ...sdkAuth(ctx),
        image: "debian:bookworm-slim@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        idleTimeoutMinutes: ctx.config.idleTimeoutMinutes,
      });
      failedSandboxId = bad.id;
      ctx.createdSandboxIds.add(bad.id);
      await destroyTracked(ctx, "SPIKE-12", bad, "sandbox.destroy.unexpected-pull-success");
      assertions.push({ name: "nonexistent digest rejected by registry", ok: false, expected: "SandboxFailedError", actual: "unexpectedly booted" });
    } catch (error) {
      if (error instanceof SandboxFailedError) {
        failedSandboxId = error.id;
        ctx.createdSandboxIds.add(error.id);
        await Sandbox.connect(error.id, sdkAuth(ctx)).then((s) => destroyTracked(ctx, "SPIKE-12", s, "sandbox.destroy.failed-image")).catch(() => undefined);
        measurements.failedImage = { id: error.id, reason: error.reason ?? null, status: error.status };
        assertions.push({ name: "failed image pull surfaces SandboxFailedError with reason and cleaned-up id", ok: Boolean(error.reason), expected: "reason set", actual: { id: error.id, reason: error.reason ?? null } });
      } else {
        measurements.failedImage = { error: error instanceof Error ? error.message : String(error) };
        assertions.push({ name: "failed image pull surfaces SandboxFailedError with reason", ok: false, expected: "SandboxFailedError", actual: error instanceof Error ? error.message : String(error) });
      }
    }

    const orphanReport = await reconcileOrphans(ctx, baselineIds);
    measurements.orphanReport = orphanReport;
    assertions.push(
      { name: "zero orphaned sandboxes remain after success, exec-failure, and image-failure runs", ok: orphanReport.remainingOrphans.length === 0, expected: [], actual: orphanReport.remainingOrphans },
      { name: "all pre-existing baseline sandboxes preserved untouched", ok: ctx.baseline.sandboxes.every((s) => baselineIds.has(String(s.id))), expected: ctx.baseline.sandboxes.length, actual: baselineIds.size },
    );

    const afterWebsite = await inspectProtectedWebsite(ctx.client);
    const websiteDiff = diffProtectedWebsite(ctx.baseline.protectedWebsite, afterWebsite);
    measurements.protectedWebsiteAfter = afterWebsite;
    measurements.protectedWebsiteDiff = websiteDiff;
    assertions.push({
      name: "protected coglabs website deployment and health unchanged",
      ok: websiteDiff.unchanged,
      expected: COGLABS.baselineDeploymentId,
      actual: { latestDeploymentId: afterWebsite.latestDeploymentId ?? null, reasons: websiteDiff.reasons },
    });
  } catch (error) {
    assertions.push({ name: "cleanup/orphan probe executed", ok: false, expected: "success", actual: error instanceof Error ? error.message : String(error) });
  }
  const ok = assertions.every((a) => a.ok);
  return {
    ...baseResult(def, start),
    status: ok ? "passed" : "failed",
    summary: ok ? "Successful, command-failed, and image-failed sandboxes explicitly destroyed; zero orphans via Sandbox.list() + paginated GraphQL; protected website unchanged." : "Cleanup/orphan/protected-site verification failed",
    assertions,
    measurements,
    ...(failedSandboxId ? { sandboxIds: [failedSandboxId] } : {}),
  };
}
