import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { analyzeSequenceLines, evaluateCpuCeiling, isValidIdleTimeoutBackstop } from "../assertions.js";
import { PINNED_IMAGES } from "../constants.js";
import { parseHostPort, renderEgressRuleset, runnerAssetPaths } from "../egress.js";
import { classifyShardOutcome, validateRunSpecPolicy } from "../policy.js";
import { runPreflight } from "../preflight.js";
import { listAllSandboxesPaginated } from "../railway-api.js";
import { computeSuiteStatus } from "../suite-status.js";
import { EXIT_CODES, SPIKE_IDS } from "../types.js";
import type { CheckResult, RunSpecInput, SpikeId } from "../types.js";

const execFileAsync = promisify(execFile);

const baseSpec: RunSpecInput = {
  image: PINNED_IMAGES.unitPython.image,
  command: ["pytest", "-q", "/tests"],
  resources: { cpu: 1, memoryGB: 2 },
  networkIsolation: "ISOLATED",
  egressAllowlist: ["pypi.org:443"],
  idleTimeoutMinutes: 10,
};

const allowed = ["pypi.org:443"];

test("policy accepts digest-pinned signed RunSpec", () => {
  const decision = validateRunSpecPolicy(baseSpec, { allowedEgressDestinations: allowed });
  assert.equal(decision.ok, true, decision.violations.join("; "));
});

test("policy rejects mutable images, arbitrary shell, host mounts, credentials, and unapproved egress", () => {
  const bad: RunSpecInput[] = [
    { ...baseSpec, image: "python:3.11-slim" },
    { ...baseSpec, image: "python@sha256:xyz" },
    { ...baseSpec, command: ["sh", "-c", "id"] },
    { ...baseSpec, command: ["pytest", "$(id)"] },
    { ...baseSpec, mounts: [{ type: "bind", source: "/var/run/docker.sock", target: "/var/run/docker.sock" }] },
    { ...baseSpec, env: { RAILWAY_TOKEN: "abc" } },
    { ...baseSpec, env: { AWS_SECRET_ACCESS_KEY: "abc" } },
    { ...baseSpec, egressAllowlist: ["evil.example:443"] },
    { ...baseSpec, networkIsolation: "PRIVATE" },
    { ...baseSpec, idleTimeoutMinutes: 0 },
  ];
  for (const spec of bad) {
    assert.equal(validateRunSpecPolicy(spec, { allowedEgressDestinations: allowed }).ok, false, JSON.stringify(spec));
  }
});

test("missing or unknown shard results never classify as passed", () => {
  assert.equal(classifyShardOutcome({ exitCode: null, expectedArtifacts: [], presentArtifacts: [] }), "incomplete");
  assert.equal(classifyShardOutcome({ missingShard: true, exitCode: 0, expectedArtifacts: [], presentArtifacts: [] }), "incomplete");
  assert.equal(classifyShardOutcome({ exitCode: 0, expectedArtifacts: ["report.xml"], presentArtifacts: [] }), "incomplete");
  assert.equal(classifyShardOutcome({ exitCode: 1, expectedArtifacts: ["report.xml"], presentArtifacts: ["report.xml"] }), "failed");
  assert.equal(classifyShardOutcome({ exitCode: 0, expectedArtifacts: ["report.xml"], presentArtifacts: ["report.xml"] }), "passed");
});

test("egress ruleset renderer expands all placeholders and rejects nft syntax injection", async () => {
  const { template } = runnerAssetPaths();
  const rendered = await renderEgressRuleset(template, {
    allowedTcp: [{ host: "127.0.0.1", port: 8080 }],
    deniedControlHosts: ["127.0.0.2"],
    pinHosts: true,
  });
  assert.match(rendered.ruleset, /policy drop/);
  assert.match(rendered.ruleset, /127\.0\.0\.1 \. 8080/);
  assert.match(rendered.ruleset, /127\.0\.0\.2/);
  assert.doesNotMatch(rendered.ruleset, /\{\{[A-Z0-9_]+\}\}/);

  await assert.rejects(
    renderEgressRuleset(template, {
      allowedTcp: [{ host: "127.0.0.1; flush ruleset", port: 8080 }],
      deniedControlHosts: [],
      pinHosts: false,
    }),
    /Invalid hostname/,
  );
  await assert.rejects(
    renderEgressRuleset(template, {
      allowedTcp: [{ host: "127.0.0.1", port: 99999 }],
      deniedControlHosts: [],
      pinHosts: false,
    }),
    /Invalid port/,
  );
});

test("per-destination (ip, proto, port) tuple sets prevent IP x port cross-product", async () => {
  const { template } = runnerAssetPaths();
  const rendered = await renderEgressRuleset(template, {
    allowedTcp: [
      { host: "203.0.113.10/32", port: 443 },
      { host: "10.0.0.0/8", port: 443 },
    ],
    allowedUdp: [{ host: "9.9.9.9", port: 53 }],
    deniedControlHosts: [],
    pinHosts: false,
  });
  assert.deepEqual(rendered.allowedTcpV4, ["203.0.113.10/32 . 443", "10.0.0.0/8 . 443"]);
  assert.deepEqual(rendered.allowedUdpV4, ["9.9.9.9 . 53"]);
  assert.match(rendered.ruleset, /ip daddr \. tcp dport @allowed_tcp_v4/);
  assert.match(rendered.ruleset, /ip daddr \. udp dport @allowed_udp_v4/);
  assert.doesNotMatch(rendered.ruleset, /203\.0\.113\.10\/32 \. 53/);
  const ctRuleIdx = rendered.ruleset.indexOf("ct state established,related counter accept");
  assert.ok(ctRuleIdx > 0);
  assert.ok(rendered.ruleset.indexOf("ip daddr . tcp dport @allowed_tcp_v4") < ctRuleIdx);
  assert.ok(rendered.ruleset.indexOf("ip daddr @metadata_exact_v4") < ctRuleIdx);
  assert.ok(rendered.ruleset.indexOf("ip daddr @private_v4") < ctRuleIdx);

  await assert.rejects(
    renderEgressRuleset(template, {
      allowedTcp: [
        { host: "10.0.0.0/8", port: 443 },
        { host: "10.1.0.0/16", port: 443 },
      ],
      deniedControlHosts: [],
      pinHosts: false,
    }),
    /Overlapping IPv4 CIDRs/,
  );

  assert.deepEqual(parseHostPort("peer.railway.internal:8080", 80), { host: "peer.railway.internal", port: 8080 });
  assert.deepEqual(parseHostPort("peer.railway.internal", 80), { host: "peer.railway.internal", port: 80 });
  assert.throws(() => parseHostPort("peer:99999", 80), /Invalid port/);
});

test("probe assertion helpers reject null/zero idle timeout, unlimited CPU quota, and sequence gaps", () => {
  assert.equal(isValidIdleTimeoutBackstop(null), false);
  assert.equal(isValidIdleTimeoutBackstop(undefined), false);
  assert.equal(isValidIdleTimeoutBackstop(0), false);
  assert.equal(isValidIdleTimeoutBackstop(-1), false);
  assert.equal(isValidIdleTimeoutBackstop(1.5), false);
  assert.equal(isValidIdleTimeoutBackstop(10), true);

  assert.equal(evaluateCpuCeiling({ cpuMax: "max 100000" }, 0.5).ok, false);
  assert.equal(evaluateCpuCeiling({ cpuMax: "100000 100000" }, 0.5).ok, false);
  assert.equal(evaluateCpuCeiling({ cpuMax: "50000 100000" }, 0.5).ok, true);
  assert.equal(evaluateCpuCeiling({ cfsQuotaUs: "-1", cfsPeriodUs: "100000" }, 0.5).ok, false);
  assert.equal(evaluateCpuCeiling({ cfsQuotaUs: "50000", cfsPeriodUs: "100000" }, 0.5).ok, true);
  assert.equal(evaluateCpuCeiling({}, 0.5).ok, false);

  const line = (i: number) => `${String(i).padStart(8, "0")}:` + "B".repeat(56);
  const complete = Array.from({ length: 10 }, (_, i) => line(i)).join("\n") + "\n";
  const completeReport = analyzeSequenceLines(complete, 65, 10);
  assert.equal(completeReport.gapDetected, false);
  assert.equal(completeReport.contiguous, true);

  const withMiddleGap = [line(0), line(1), line(5), line(6)].join("\n") + "\n";
  const gapReport = analyzeSequenceLines(withMiddleGap, 65, 10);
  assert.equal(gapReport.gapDetected, true);
  assert.equal(gapReport.contiguous, false);
  assert.equal(gapReport.missingLines, 3);

  const prefixDropped = Array.from({ length: 5 }, (_, i) => line(i + 5)).join("\n") + "\n";
  assert.equal(analyzeSequenceLines(prefixDropped, 65, 10).gapDetected, true);
});

test("computeSuiteStatus reports PARTIAL for subset/blocked runs and FAILED on failures/orphans/drift", () => {
  const mk = (status: CheckResult["status"]): CheckResult => ({
    id: "SPIKE-01",
    title: "t",
    acceptanceTests: ["AT-002-01"],
    invariants: ["INV-001"],
    status,
    summary: "",
    startedAt: "",
    durationMs: 0,
    assertions: [],
  });
  const allPassed = Object.fromEntries(SPIKE_IDS.map((id) => [id, mk("passed")])) as Record<SpikeId, CheckResult>;
  const clean = { anySelectedFailed: false, remainingOrphans: 0, websiteUnchanged: true };
  assert.equal(computeSuiteStatus(allPassed, clean), "PASSED");
  const subset = { ...allPassed, "SPIKE-02": mk("not_run") };
  assert.equal(computeSuiteStatus(subset, clean), "PARTIAL");
  const blocked = { ...allPassed, "SPIKE-07": mk("blocked") };
  assert.equal(computeSuiteStatus(blocked, clean), "PARTIAL");
  assert.equal(computeSuiteStatus(allPassed, { ...clean, remainingOrphans: 1 }), "FAILED");
  assert.equal(computeSuiteStatus(allPassed, { ...clean, websiteUnchanged: false }), "FAILED");
  assert.equal(computeSuiteStatus(allPassed, { ...clean, anySelectedFailed: true }), "FAILED");
});

test("listAllSandboxesPaginated fails closed instead of truncating at the 100-page cap", async () => {
  const originalFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = (async () => {
    calls += 1;
    return new Response(JSON.stringify({
      data: {
        sandboxes: {
          edges: [{ node: { id: `sbx_${calls}`, status: "RUNNING" } }],
          pageInfo: { hasNextPage: true, endCursor: `cursor_${calls}` },
        },
      },
    }), { status: 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  try {
    await assert.rejects(
      listAllSandboxesPaginated({ token: "synthetic-test-token", authType: "project-token", endpoint: "https://example.invalid/graphql" }, "env-1"),
      /pagination exceeded 100 pages/,
    );
    assert.equal(calls, 100);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("preflight without Railway credentials returns BLOCKED_MISSING_RAILWAY_CREDENTIALS (exit 20)", async () => {
  const result = await runPreflight({});
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.status, "BLOCKED_MISSING_RAILWAY_CREDENTIALS");
    assert.equal(result.exitCode, EXIT_CODES.BLOCKED_MISSING_RAILWAY_CREDENTIALS);
  }
});

test("run-bounded.sh bounds output without SIGPIPE, preserves exit codes, and escalates TERM->KILL", async () => {
  const { bounded } = runnerAssetPaths();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "qaas-bounded-test-"));
  fs.chmodSync(tmp, 0o755);
  const stagedScript = path.join(tmp, "run-bounded.sh");
  fs.copyFileSync(bounded, stagedScript);
  fs.chmodSync(stagedScript, 0o755);
  try {
    const prefix = process.getuid?.() === 0 ? ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs"] : [];
    const run = async (args: string[], env: Record<string, string>) => {
      const work = fs.mkdtempSync(path.join(tmp, "case-"));
      fs.chmodSync(work, 0o777);
      try {
        await execFileAsync(prefix[0] ?? "sh", [...prefix.slice(1), stagedScript, ...args], {
          env: { ...process.env, ...env, QAAS_WORK_DIR: work, QAAS_RESULT_PATH: path.join(work, "result.json") },
          maxBuffer: 4 * 1024 * 1024,
        });
      } catch (error) {
        const e = error as { code?: number };
        assert.notEqual(e.code, undefined);
      }
      return JSON.parse(fs.readFileSync(path.join(work, "result.json"), "utf8")) as {
        exitCode: number;
        timedOut: boolean;
        truncated: boolean;
        stdoutHeadBytes: number;
        stdoutFullBytes: number;
        stdoutCapturedBytes: number;
        uid: number;
        noNewPrivs: string;
      };
    };

    const big = await run(["sh", "-c", "i=0; while [ $i -lt 10000 ]; do echo '0123456789abcdef'; i=$((i+1)); done"], {
      QAAS_TIMEOUT_SEC: "10",
      QAAS_MAX_OUTPUT_BYTES: "4096",
      QAAS_MAX_ARTIFACT_BYTES: "262144",
    });
    assert.equal(big.exitCode, 0);
    assert.equal(big.truncated, true);
    assert.equal(big.stdoutHeadBytes, 4097);
    assert.equal(big.stdoutFullBytes, 170000);
    assert.equal(big.stdoutCapturedBytes, 4096);
    if (process.getuid?.() === 0) {
      assert.equal(big.uid, 65534);
      assert.equal(big.noNewPrivs, "1");
    }

    const exit42 = await run(["sh", "-c", "exit 42"], { QAAS_TIMEOUT_SEC: "5", QAAS_MAX_OUTPUT_BYTES: "1024" });
    assert.equal(exit42.exitCode, 42);
    assert.equal(exit42.timedOut, false);

    const t0 = Date.now();
    const killed = await run(["sh", "-c", "trap '' TERM; while true; do sleep 1; done"], {
      QAAS_TIMEOUT_SEC: "1",
      QAAS_KILL_AFTER_SEC: "2",
      QAAS_MAX_OUTPUT_BYTES: "1024",
    });
    const elapsed = Date.now() - t0;
    assert.equal(killed.timedOut, true);
    assert.notEqual(killed.exitCode, 0);
    assert.ok(elapsed >= 2500 && elapsed < 8000, `expected TERM->KILL ~3s, got ${elapsed}ms`);

    const t1 = Date.now();
    const groupKill = await run(["sh", "-c", "sleep 20"], {
      QAAS_TIMEOUT_SEC: "1",
      QAAS_KILL_AFTER_SEC: "2",
      QAAS_MAX_OUTPUT_BYTES: "1024",
    });
    const groupElapsed = Date.now() - t1;
    assert.equal(groupKill.timedOut, true);
    assert.ok(groupElapsed < 5000, `expected process-group TERM to kill sh + sleep 20 in ~1s, got ${groupElapsed}ms`);

    for (const payload of ["sleep 30 & wait", "trap '' TERM; while true; do sleep 1; done"]) {
      const work = fs.mkdtempSync(path.join(tmp, "sig-"));
      fs.chmodSync(work, 0o777);
      const child = spawn(prefix[0] ?? "sh", [...prefix.slice(1), stagedScript, "sh", "-c", payload], {
        env: { ...process.env, QAAS_WORK_DIR: work, QAAS_TIMEOUT_SEC: "60", QAAS_KILL_AFTER_SEC: "1", QAAS_MAX_ARTIFACT_BYTES: "262144" },
        stdio: "ignore",
      });
      await new Promise((r) => setTimeout(r, 300));
      const tSig = Date.now();
      child.kill("SIGTERM");
      const rc = await new Promise<number | null>((resolve) => child.on("exit", resolve));
      const sigElapsed = Date.now() - tSig;
      const res = JSON.parse(fs.readFileSync(path.join(work, "result.json"), "utf8")) as { cancelled: boolean; exitCode: number };
      assert.equal(rc, 143);
      assert.equal(res.cancelled, true);
      assert.equal(res.exitCode, 143);
      assert.ok(sigElapsed < 4000, `expected prompt SIGTERM cancel, got ${sigElapsed}ms`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
