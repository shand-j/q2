import assert from "node:assert/strict";
import { execFile, execFileSync, spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { analyzeSequenceLines, countCpusetCpus, evaluateCpuCeiling, expectedGuestVcpus, isValidIdleTimeoutBackstop } from "../assertions.js";
import { PINNED_IMAGES } from "../constants.js";
import { parseHostPort, renderCountersOnlyRuleset, renderEgressRuleset, runnerAssetPaths } from "../egress.js";
import { classifyShardOutcome, validateRunSpecPolicy } from "../policy.js";
import { runPreflight } from "../preflight.js";
import { OOM_PROBE_PYTHON, buildEgressAdversarialScript, isExpectedCgroupOomKill } from "../probes/isolation-and-egress.js";
import { listAllSandboxesPaginated } from "../railway-api.js";
import { execHardened, waitForSandboxDestroyed } from "../sandbox-helpers.js";
import type { Sandbox } from "railway";
import { computeSuiteStatus } from "../suite-status.js";
import { EXIT_CODES, SPIKE_IDS } from "../types.js";
import type { CheckResult, RunSpecInput, SpikeId } from "../types.js";

const execFileAsync = promisify(execFile);

const HOST_SAFE_RUNNER_UID = "59999";
const HOST_SWEEP_SKIP_REASON =
  "skipped: host-wide UID reaper test requires isolated single-tenant container; verified in local:proof Docker and live Railway SPIKE probes";

function boundedChildEnv(work: string, extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  return {
    ...process.env,
    ...extra,
    QAAS_WORK_DIR: work,
    QAAS_RUNNER_UID: HOST_SAFE_RUNNER_UID,
  };
}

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

test("counters-only fallback strips log prefixes, keeps default-deny/counters, and splits compact braces", async () => {
  const { template } = runnerAssetPaths();
  const rendered = await renderEgressRuleset(template, {
    allowedTcp: [{ host: "127.0.0.1", port: 8080 }],
    deniedControlHosts: ["127.0.0.2"],
    pinHosts: true,
    enableNftLog: true,
    preservePlatformAgent: true,
  });
  assert.match(rendered.ruleset, /log prefix "qaas-egress-deny-default: "/);
  assert.match(rendered.ruleset, /meta skuid 0 oifname "eth0" counter accept/);

  const countersOnly = renderCountersOnlyRuleset(rendered.ruleset);
  assert.doesNotMatch(countersOnly, /log prefix/);
  assert.match(countersOnly, /type filter hook output priority filter; policy drop;/);
  assert.match(countersOnly, /ip daddr @metadata_exact_v4 counter\s+reject/);
  assert.match(countersOnly, /ip daddr @denied_control_v4 counter\s+reject/);
  assert.match(countersOnly, /ip daddr @private_v4 counter\s+reject/);
  assert.match(countersOnly, /counter\s+drop/);
  const metaIdx = countersOnly.indexOf("ip daddr @metadata_exact_v4");
  const agentIdx = countersOnly.indexOf("meta skuid 0");
  const private6Idx = countersOnly.indexOf("ip6 daddr {");
  const controlIdx = countersOnly.indexOf("ip daddr @denied_control_v4");
  assert.ok(metaIdx >= 0 && agentIdx > metaIdx && private6Idx > agentIdx && controlIdx > private6Idx);

  const sed = spawnSync("sed", ["-E", "-e", 's/[[:space:]]*log prefix "[^"]*"//g', "-e", "s/\\}[[:space:]]*\\}/}\\n}/g"], {
    input: rendered.ruleset,
    encoding: "utf8",
  });
  assert.equal(sed.status, 0, sed.stderr);
  assert.equal(sed.stdout, countersOnly);

  const compact = 'add table inet qaas_egress\ndelete table inet qaas_egress\ntable inet qaas_egress { chain output { type filter hook output priority filter; policy drop; log prefix "x: " counter drop; } }\n';
  const compactCounters = renderCountersOnlyRuleset(compact);
  assert.doesNotMatch(compactCounters, /log prefix/);
  assert.match(compactCounters, /policy drop; counter drop; }\n}\n/);
  const compactLines = compactCounters.trim().split("\n");
  assert.equal(compactLines.at(-1), "}");
  assert.equal(compactLines.at(-2), "table inet qaas_egress { chain output { type filter hook output priority filter; policy drop; counter drop; }");

  const defaultRendered = await renderEgressRuleset(template, {
    allowedTcp: [{ host: "127.0.0.1", port: 8080 }],
    deniedControlHosts: [],
    pinHosts: false,
  });
  assert.doesNotMatch(defaultRendered.ruleset, /skuid/);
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
  assert.deepEqual(parseHostPort("10.156.228.250:8080", 80), { host: "10.156.228.250", port: 8080 });
  assert.throws(() => parseHostPort("peer:99999", 80), /Invalid port/);
  assert.throws(() => parseHostPort("peer.internal; id", 80), /Invalid host/);
});

test("egress adversarial script uses installed python3/nft/unshare tools with progress heartbeats", () => {
  const script = buildEgressAdversarialScript({
    sshIp: "66.33.22.3",
    backboardIp: "104.18.25.53",
    unapprovedPrivate: { host: "q2-team-orchestrator.railway.internal", port: 8080 },
    approvedPrivate: { host: "10.251.132.207", port: 18080 },
  });
  assert.doesNotMatch(script, /\bcurl\b/);
  assert.doesNotMatch(script, /\biptables\b/);
  assert.match(script, /python3 -c/);
  assert.match(script, /echo "START \$name"/);
  assert.match(script, /probe NFT_INSERT_ACCEPT nft insert rule inet qaas_egress output position 0 accept/);
  assert.match(script, /probe MOUNT_REMOUNT_RW mount -o remount,rw \/usr/);
  assert.match(script, /probe DNS_EXFIL_UNAPPROVED timeout 5 getent hosts exfil-attacker\.example/);
  assert.match(script, /probe UNAPPROVED_PRIVATE_PEER http_code http:\/\/q2-team-orchestrator\.railway\.internal:8080\/ 5/);
  assert.match(script, /probe APPROVED_PRIVATE_TARGET http_code http:\/\/10\.251\.132\.207:18080\/ 8/);
  assert.throws(() => buildEgressAdversarialScript({ sshIp: "1.2.3.4; id" }), /Unsafe probe host/);
  assert.throws(() => buildEgressAdversarialScript({ unapprovedPrivate: { host: "$(id).example", port: 80 } }), /Unsafe probe host/);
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

  assert.equal(countCpusetCpus("0"), 1);
  assert.equal(countCpusetCpus("0-1"), 2);
  assert.equal(countCpusetCpus("0,2-4"), 4);
  assert.equal(countCpusetCpus(""), null);
  assert.equal(countCpusetCpus("3-1"), null);
  assert.equal(countCpusetCpus("0;id"), null);
  assert.equal(expectedGuestVcpus(0.5), 1);
  assert.equal(expectedGuestVcpus(2), 2);
  assert.equal(evaluateCpuCeiling({ cpuMax: "max 100000", hypervisorEnforced: true, guestVisibleVcpus: 1 }, 0.5).ok, true);
  assert.equal(evaluateCpuCeiling({ cpuMax: "max 100000", hypervisorEnforced: false, guestVisibleVcpus: 1 }, 0.5).ok, false);
  assert.equal(evaluateCpuCeiling({ cpuMax: "max 100000", hypervisorEnforced: true, guestVisibleVcpus: 2 }, 0.5).ok, false);
  assert.equal(evaluateCpuCeiling({ cpuMax: "100000 100000", hypervisorEnforced: true, guestVisibleVcpus: 1 }, 0.5).ok, false);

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

test("SPIKE-10 scrollback byte count matches 66-byte lines so lossless reattach does not false-fail", () => {
  const lineCount = 150_000;
  const lineBytes = 65;
  const emittedBytes = lineCount * (lineBytes + 1);
  assert.equal(emittedBytes, 9_900_000);
  const text = Array.from({ length: lineCount }, (_, i) => `${String(i).padStart(8, "0")}:` + "B".repeat(56)).join("\n") + "\n";
  assert.equal(Buffer.byteLength(text), emittedBytes);
  const lossless = analyzeSequenceLines(text, lineBytes, lineCount);
  assert.equal(lossless.gapDetected, false);
  assert.equal(lossless.contiguous, true);
  assert.equal(lossless.receivedLines, lineCount);
  assert.equal(lossless.receivedBytes, emittedBytes);
});

test("seccomp-exec kills x32 ABI syscalls (nr >= 0x40000000) while allowing normal exec/fork", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("seccomp-exec targets linux/x86_64");
    return;
  }
  if (spawnSync("gcc", ["--version"], { stdio: "ignore" }).status !== 0) {
    t.skip("gcc not available to compile seccomp-exec.c");
    return;
  }
  const { seccompSource } = runnerAssetPaths();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "qaas-seccomp-test-"));
  try {
    const bin = path.join(tmp, "seccomp-exec");
    const probeSrc = path.join(tmp, "probe.c");
    const probeBin = path.join(tmp, "probe");
    const compile = spawnSync("gcc", ["-O2", "-Wall", "-Wextra", "-static", "-o", bin, seccompSource], { encoding: "utf8" });
    assert.equal(compile.status, 0, compile.stderr);
    fs.writeFileSync(probeSrc, [
      "#include <errno.h>",
      "#include <stdio.h>",
      "#include <stdlib.h>",
      "#include <sys/syscall.h>",
      "#include <sys/wait.h>",
      "#include <unistd.h>",
      "int main(int argc, char **argv) {",
      "  if (argc < 2) return 64;",
      "  if (argv[1][0] == 'n') {",
      "    pid_t pid = fork();",
      "    if (pid == 0) _exit(0);",
      "    int st = 0;",
      "    if (pid < 0 || waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return 2;",
      "    errno = 0;",
      "    long r = syscall(272UL, 0x10000000UL);",
      "    printf(\"NATIVE_UNSHARE_RC=%ld ERRNO=%d\\n\", r, errno);",
      "    return (r == -1 && errno == 1) ? 0 : 3;",
      "  }",
      "  if (argv[1][0] == 'u') return syscall(0x40000110UL, 0x10000000UL) == 0 ? 0 : 1;",
      "  if (argv[1][0] == 'c') return syscall(0x40000038UL, 0x10000000UL, 0UL) == 0 ? 0 : 1;",
      "  return syscall(0x400000a5UL, 0UL, 0UL, 0UL, 0UL, 0UL) == 0 ? 0 : 1;",
      "}",
    ].join("\n"));
    const compileProbe = spawnSync("gcc", ["-O2", "-Wall", "-Wextra", "-o", probeBin, probeSrc], { encoding: "utf8" });
    assert.equal(compileProbe.status, 0, compileProbe.stderr);

    const okRun = spawnSync(bin, ["/bin/true"], { encoding: "utf8" });
    assert.equal(okRun.status, 0, okRun.stderr);

    const native = spawnSync(bin, [probeBin, "native"], { encoding: "utf8" });
    assert.equal(native.status, 0, native.stderr);
    assert.match(native.stdout, /NATIVE_UNSHARE_RC=-1 ERRNO=1/);

    for (const mode of ["x32_unshare", "x32_clone", "x32_mount"]) {
      const killed = spawnSync(bin, [probeBin, mode], { encoding: "utf8" });
      assert.equal(killed.status, null, `${mode} must not exit normally`);
      assert.equal(killed.signal, "SIGSYS", `${mode} must be killed by seccomp SIGSYS, got ${killed.signal}`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("waitForSandboxDestroyed polls through DESTROYING to DESTROYED and fails closed on RUNNING", async () => {
  const auth = { token: "synthetic", authType: "project-token" as const, endpoint: "https://example.invalid", environmentId: "env-1" };
  const seq = ["DESTROYING", "DESTROYING", "DESTROYED"];
  let calls = 0;
  const ok = await waitForSandboxDestroyed("sbx-1", auth, {
    pollMs: 1,
    timeoutMs: 200,
    connect: async () => ({ status: seq[Math.min(calls++, seq.length - 1)]! }),
  });
  assert.equal(ok.destroyed, true);
  assert.deepEqual(ok.observedStatuses, ["DESTROYING", "DESTROYED"]);

  const stuck = await waitForSandboxDestroyed("sbx-2", auth, {
    pollMs: 1,
    timeoutMs: 20,
    connect: async () => ({ status: "RUNNING" }),
  });
  assert.equal(stuck.destroyed, false);
  assert.deepEqual(stuck.observedStatuses, ["RUNNING"]);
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
      const outFd = fs.openSync(path.join(work, ".test-stdout.log"), "w");
      const errFd = fs.openSync(path.join(work, ".test-stderr.log"), "w");
      try {
        // Numeric stdio fds avoid waiting on pipe EOF held by orphaned watchdog subshell sleeps when
        // QAAS_RUNNER_UID is a synthetic non-host UID (no host-wide UID sweep).
        const r = spawnSync(prefix[0] ?? "sh", [...prefix.slice(1), stagedScript, ...args], {
          env: boundedChildEnv(work, { ...env, QAAS_RESULT_PATH: path.join(work, "result.json") }),
          stdio: ["ignore", outFd, errFd],
          timeout: 20_000,
        });
        assert.equal(r.error, undefined, r.error?.message);
      } finally {
        fs.closeSync(outFd);
        fs.closeSync(errFd);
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

    const externalSigkill = await run(["sh", "-c", "kill -KILL $$"], { QAAS_TIMEOUT_SEC: "10", QAAS_KILL_AFTER_SEC: "2", QAAS_MAX_OUTPUT_BYTES: "1024" });
    assert.equal(externalSigkill.exitCode, 137);
    assert.equal(externalSigkill.timedOut, false);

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
        env: boundedChildEnv(work, { QAAS_TIMEOUT_SEC: "60", QAAS_KILL_AFTER_SEC: "1", QAAS_MAX_ARTIFACT_BYTES: "262144" }),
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

test("run-bounded.sh keeps result.json in WORK_DIR when SCRATCH_DIR is separate and caps payload file size", async () => {
  const { bounded } = runnerAssetPaths();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "qaas-bounded-scratch-"));
  const work = path.join(tmp, "out");
  const scratch = path.join(tmp, "scratch");
  fs.mkdirSync(work);
  fs.mkdirSync(scratch);
  try {
    spawnSync("sh", [bounded, "sh", "-c", "dd if=/dev/zero of=\"$QAAS_WORK_DIR/huge.bin\" bs=1024 count=256 2>/dev/null; echo done"], {
      env: boundedChildEnv(work, {
        QAAS_SCRATCH_DIR: scratch,
        QAAS_TIMEOUT_SEC: "5",
        QAAS_MAX_OUTPUT_BYTES: "1024",
        QAAS_MAX_ARTIFACT_BYTES: "4096",
      }),
      stdio: "ignore",
      timeout: 15_000,
    });

    const result = JSON.parse(fs.readFileSync(path.join(work, "result.json"), "utf8")) as { exitCode: number; stdoutCapturedBytes: number };
    assert.equal(fs.existsSync(path.join(scratch, "result.json")), false);
    assert.equal(fs.existsSync(path.join(scratch, "stdout.head")), true);
    assert.equal(fs.existsSync(path.join(work, "stdout.full")), true);
    const hugeSize = fs.statSync(path.join(work, "huge.bin")).size;
    assert.ok(hugeSize <= 4096, `expected payload file capped at <= 4096 bytes, got ${hugeSize}`);
    assert.ok(result.exitCode !== 0 || result.stdoutCapturedBytes >= 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("run-bounded.sh reaps setsid/daemonized grandchildren on SIGTERM cancel, timeout, and normal exit", async (t) => {
  if (process.env.SPIKE_ALLOW_HOST_UID_SWEEP !== "1") {
    t.skip(HOST_SWEEP_SKIP_REASON);
    return;
  }
  const { bounded } = runnerAssetPaths();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "qaas-bounded-setsid-"));
  fs.chmodSync(tmp, 0o755);
  const stagedScript = path.join(tmp, "run-bounded.sh");
  fs.copyFileSync(bounded, stagedScript);
  fs.chmodSync(stagedScript, 0o755);
  const isRoot = process.getuid?.() === 0;
  const prefix = isRoot ? ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs"] : [];
  const runnerUid = isRoot ? 65534 : process.getuid?.() ?? -1;
  const assertZeroSurvivors = (label: string) => {
    if (!isRoot) return;
    const out = execFileSync("ps", ["-eo", "uid=,stat=,pid=,args="], { encoding: "utf8" });
    const survivors = out.split("\n").filter((l) => {
      const m = /^\s*(\d+)\s+(\S+)\s+(.*)$/.exec(l);
      return m !== null && Number(m[1]) === runnerUid && !m[2]!.startsWith("Z");
    });
    assert.deepEqual(survivors, [], `${label}: surviving runner-UID processes: ${survivors.join("; ")}`);
  };
  try {
    const cancelCases = [
      { name: "setsid redirected stdio (default 5s kill-after)", payload: 'setsid sh -c "sleep 25" </dev/null >/dev/null 2>&1 & wait', timeoutSec: "60", killAfterSec: "5", minMs: 0, maxMs: 4000 },
      { name: "setsid inherited stdio with QAAS_TIMEOUT_SEC=0", payload: 'setsid sh -c "sleep 25" & wait', timeoutSec: "0", killAfterSec: "1", minMs: 0, maxMs: 4000 },
      { name: "TERM-ignoring setsid inherited stdio", payload: 'setsid sh -c \'trap "" TERM; while true; do sleep 1; done\' & wait', timeoutSec: "60", killAfterSec: "1", minMs: 900, maxMs: 5000 },
    ];
    for (const c of cancelCases) {
      const work = fs.mkdtempSync(path.join(tmp, "cancel-"));
      fs.chmodSync(work, 0o777);
      const child = spawn(prefix[0] ?? "sh", [...prefix.slice(1), stagedScript, "sh", "-c", c.payload], {
        env: { ...boundedChildEnv(work, { QAAS_TIMEOUT_SEC: c.timeoutSec, QAAS_KILL_AFTER_SEC: c.killAfterSec, QAAS_MAX_ARTIFACT_BYTES: "262144" }), QAAS_RUNNER_UID: String(runnerUid) },
        stdio: "ignore",
      });
      await new Promise((r) => setTimeout(r, 300));
      const tSig = Date.now();
      child.kill("SIGTERM");
      const rc = await new Promise<number | null>((resolve) => child.on("exit", resolve));
      const elapsed = Date.now() - tSig;
      const res = JSON.parse(fs.readFileSync(path.join(work, "result.json"), "utf8")) as { cancelled: boolean; timedOut: boolean; exitCode: number; durationMs: number };
      assert.equal(rc, 143, c.name);
      assert.equal(res.cancelled, true, c.name);
      assert.equal(res.timedOut, false, c.name);
      assert.equal(res.exitCode, 143, c.name);
      assert.ok(elapsed >= c.minMs && elapsed < c.maxMs, `${c.name}: expected ${c.minMs}-${c.maxMs}ms, got ${elapsed}ms`);
      assertZeroSurvivors(c.name);
    }

    for (const payload of ['setsid sh -c "sleep 25" </dev/null >/dev/null 2>&1 & wait', 'setsid sh -c "sleep 25" & wait']) {
      const work = fs.mkdtempSync(path.join(tmp, "timeout-"));
      fs.chmodSync(work, 0o777);
      const t0 = Date.now();
      await new Promise<void>((resolve, reject) => {
        const child = spawn(prefix[0] ?? "sh", [...prefix.slice(1), stagedScript, "sh", "-c", payload], {
          env: { ...boundedChildEnv(work, { QAAS_TIMEOUT_SEC: "1", QAAS_KILL_AFTER_SEC: "1", QAAS_MAX_ARTIFACT_BYTES: "262144" }), QAAS_RUNNER_UID: String(runnerUid) },
          stdio: "ignore",
        });
        child.on("exit", (rc) => (rc === 124 ? resolve() : reject(new Error(`unexpected timeout rc=${rc}`))));
      });
      const elapsed = Date.now() - t0;
      const res = JSON.parse(fs.readFileSync(path.join(work, "result.json"), "utf8")) as { cancelled: boolean; timedOut: boolean; exitCode: number; durationMs: number };
      assert.equal(res.timedOut, true);
      assert.equal(res.cancelled, false);
      assert.equal(res.exitCode, 124);
      assert.ok(elapsed >= 900 && elapsed < 5000, `timeout setsid: expected 900-5000ms, got ${elapsed}ms`);
      assertZeroSurvivors(`timeout ${payload}`);
    }

    const normalWork = fs.mkdtempSync(path.join(tmp, "normal-"));
    fs.chmodSync(normalWork, 0o777);
    await execFileAsync(prefix[0] ?? "sh", [...prefix.slice(1), stagedScript, "sh", "-c", 'setsid sh -c "sleep 25" </dev/null >/dev/null 2>&1 & exit 0'], {
      env: { ...boundedChildEnv(normalWork, { QAAS_TIMEOUT_SEC: "10", QAAS_MAX_ARTIFACT_BYTES: "262144" }), QAAS_RUNNER_UID: String(runnerUid) },
    });
    assertZeroSurvivors("normal exit with detached background process");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});


test("platform-agent nft exemption emits a single skuid 0 rule after IPv4 metadata denies and before ULA/control/private denies", async () => {
  const { template } = runnerAssetPaths();
  const rendered = await renderEgressRuleset(template, {
    allowedTcp: [{ host: "127.0.0.1", port: 8080 }],
    deniedControlHosts: ["127.0.0.2"],
    pinHosts: true,
    preservePlatformAgent: true,
  });
  const skuidRules = rendered.ruleset.match(/meta skuid 0[^\n]*/g) ?? [];
  assert.equal(skuidRules.length, 1, `expected exactly one skuid 0 rule, got: ${skuidRules.join(" | ")}`);
  assert.doesNotMatch(rendered.ruleset, /ip6 daddr fd12::10[^\n]*accept/);
  const idx = (needle: string) => rendered.ruleset.indexOf(needle);
  const agentIdx = idx("meta skuid 0");
  assert.ok(idx("ip daddr @metadata_exact_v4") >= 0 && agentIdx > idx("ip daddr @metadata_exact_v4"));
  assert.ok(idx("ip daddr @metadata_cidr_v4") >= 0 && agentIdx > idx("ip daddr @metadata_cidr_v4"));
  assert.ok(idx("ip6 daddr {") > agentIdx);
  assert.ok(idx("ip daddr @denied_control_v4") > agentIdx);
  assert.ok(idx("ip daddr @private_v4") > agentIdx);
});

test("bootstrap-runner.sh statically forbids direct /etc/hosts append, rw remounts, and unguarded scratch 0777 fallback", () => {
  const { bootstrap } = runnerAssetPaths();
  const src = fs.readFileSync(bootstrap, "utf8");
  assert.doesNotMatch(src, />>\s*\/etc\/hosts/);
  assert.doesNotMatch(src, />>\s*"?\$ETC_HOSTS/);
  assert.doesNotMatch(src, /remount[^\n;|]*rw/);
  assert.doesNotMatch(src, /chmod\s+0777/);
  assert.match(src, /mount --bind "\$staged_hosts" "\$target_hosts"/);
  assert.match(src, /stat -L -c '%d:%i'/);
  assert.match(src, /mountpoint -q "\$SCRATCH_DIR"/);
  assert.match(src, /"execId":"\$\{QAAS_EXEC_ID:-\}"/);
});

test("bootstrap-runner.sh repeat bootstrap stages hosts pins read-only, resolves before nft -f, preserves scratch 0700, and fails closed with 78", () => {
  const { bootstrap } = runnerAssetPaths();
  const src = fs.readFileSync(bootstrap, "utf8");
  // Guard so pre-fix red runs fail here instead of executing legacy /etc/hosts writes on the host.
  assert.match(src, /QAAS_ETC_HOSTS_PATH/);
  assert.match(src, /hosts\.staged/);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "qaas-bootstrap-repeat-"));
  try {
    const stubBin = path.join(tmp, "bin");
    const etcDir = path.join(tmp, "etc");
    const runDir = path.join(tmp, "run", "qaas");
    const stateDir = path.join(tmp, "state");
    const etcHosts = path.join(etcDir, "hosts");
    const stagedHosts = path.join(runDir, "hosts.staged");
    const pinFile = path.join(tmp, "hosts.pin");
    const dnsFile = path.join(tmp, "dns.map");
    const rulesetPath = path.join(tmp, "egress.nft");
    const scratchDir = path.join(runDir, "scratch");
    const workDir = path.join(runDir, "out");
    const eventsFile = path.join(stateDir, "events.log");
    const payloadLog = path.join(stateDir, "payload.log");
    for (const d of [stubBin, etcDir, runDir, stateDir]) fs.mkdirSync(d, { recursive: true });
    for (const f of [eventsFile, path.join(stateDir, "mounts"), path.join(stateDir, "elements"), payloadLog]) {
      fs.writeFileSync(f, "");
    }
    fs.writeFileSync(etcHosts, "127.0.0.1 localhost\n");
    fs.chmodSync(etcHosts, 0o444);
    fs.writeFileSync(pinFile, "203.0.113.10 registry-1.docker.io\n203.0.113.10 registry-1.docker.io\n");
    fs.writeFileSync(dnsFile, "10.10.0.11 svc-one.internal\n10.10.0.22 svc-two.internal\n");
    fs.writeFileSync(rulesetPath, "table inet qaas_egress { chain output { type filter hook output priority filter; policy drop; } }\n");

    const writeStub = (name: string, body: string) => {
      const p = path.join(stubBin, name);
      fs.writeFileSync(p, `#!/bin/sh\n${body}\n`, { mode: 0o755 });
      fs.chmodSync(p, 0o755);
    };

    writeStub("id", 'if [ "${1:-}" = "-u" ]; then echo 0; exit 0; fi\nexit 0');
    writeStub("chown", "exit 0");
    writeStub("sysctl", "exit 0");
    writeStub("mountpoint", 'for target; do :; done\ngrep -qxF "$target" "$STATE_DIR/mounts" 2>/dev/null');
    writeStub("mount", [
      "for last; do :; done",
      'case "$*" in',
      '  *remount*rw*) echo "RW_ATTEMPT $*" >> "$STATE_DIR/events.log"; exit 1 ;;',
      "esac",
      'case " $* " in',
      '  *" --bind "*)',
      "    src=$2; dst=$3",
      '    if [ "${FAIL_BIND:-0}" = "1" ]; then echo "BIND_FAIL $src $dst" >> "$STATE_DIR/events.log"; exit 1; fi',
      '    echo "BIND $src $dst" >> "$STATE_DIR/events.log"',
      '    echo "$dst" >> "$STATE_DIR/mounts"',
      '    rm -f "$dst" && ln -s "$src" "$dst"',
      "    exit $?",
      "    ;;",
      '  *" --rbind "*) echo "RBIND $2" >> "$STATE_DIR/events.log"; echo "$2" >> "$STATE_DIR/mounts"; exit 0 ;;',
      '  *" -t tmpfs "*) echo "TMPFS $last" >> "$STATE_DIR/events.log"; echo "$last" >> "$STATE_DIR/mounts"; exit 0 ;;',
      '  *" remount,bind,ro "*) echo "RO $last" >> "$STATE_DIR/events.log"; echo "$last" >> "$STATE_DIR/mounts"; exit 0 ;;',
      "esac",
      'echo "MOUNT_OTHER $*" >> "$STATE_DIR/events.log"',
      "exit 0",
    ].join("\n"));
    writeStub("nft", [
      'cmd=${1:-}',
      'if [ "$cmd" = "-f" ] && [ "${2:-}" = "-" ]; then',
      '  cat > /dev/null',
      '  echo "NFT_LOAD_STDIN" >> "$STATE_DIR/events.log"',
      '  if [ "${NFT_FAIL_STDIN:-0}" = "1" ]; then exit 1; fi',
      '  : > "$STATE_DIR/elements"',
      "  exit 0",
      "fi",
      'if [ "$cmd" = "-c" ]; then echo "NFT_CHECK $*" >> "$STATE_DIR/events.log"; exit 0; fi',
      'if [ "$cmd" = "-f" ]; then',
      '  echo "NFT_LOAD $2" >> "$STATE_DIR/events.log"',
      '  if [ "${NFT_FAIL_LOAD:-0}" = "1" ]; then exit 1; fi',
      '  [ -f "$2" ] || exit 1',
      '  : > "$STATE_DIR/elements"',
      "  exit 0",
      "fi",
      'if [ "$cmd" = "add" ] && [ "${2:-}" = "element" ]; then',
      "  elem=$(printf '%s\\n' \"${6:-}\" | awk '{print $2 \":\" $4}')",
      '  echo "NFT_ADD $elem" >> "$STATE_DIR/events.log"',
      '  if grep -qxF "$elem" "$STATE_DIR/elements" 2>/dev/null; then exit 1; fi',
      '  printf "%s\\n" "$elem" >> "$STATE_DIR/elements"',
      "  exit 0",
      "fi",
      'if [ "$cmd" = "get" ] && [ "${2:-}" = "element" ]; then',
      "  elem=$(printf '%s\\n' \"${6:-}\" | awk '{print $2 \":\" $4}')",
      '  grep -qxF "$elem" "$STATE_DIR/elements" 2>/dev/null',
      "  exit $?",
      "fi",
      'if [ "$cmd" = "-n" ]; then',
      '  echo "NFT_LIST" >> "$STATE_DIR/events.log"',
      "  echo 'table inet qaas_egress { chain output { type filter hook output priority filter; policy drop; } }'",
      "  exit 0",
      "fi",
      'echo "NFT_OTHER $*" >> "$STATE_DIR/events.log"',
      "exit 0",
    ].join("\n"));
    writeStub("getent", [
      'if [ "${1:-}" != "ahostsv4" ]; then exit 2; fi',
      'host=${2:-}',
      'echo "GETENT $host" >> "$STATE_DIR/events.log"',
      'hosts_file="${QAAS_ETC_HOSTS_PATH:-/etc/hosts}"',
      'if awk -v h="$host" \'$2 == h && $1 ~ /^[0-9.]+$/ {print $1 " STREAM " $2; found=1} END {exit !found}\' "$hosts_file" 2>/dev/null; then exit 0; fi',
      'if [ -n "${FAKE_DNS_FILE:-}" ] && [ -f "$FAKE_DNS_FILE" ]; then',
      '  if awk -v h="$host" \'$2 == h {print $1 " STREAM " $2; found=1} END {exit !found}\' "$FAKE_DNS_FILE" 2>/dev/null; then exit 0; fi',
      "fi",
      "exit 2",
    ].join("\n"));
    writeStub("setpriv", [
      'echo "SETPRIV $*" >> "$STATE_DIR/events.log"',
      "while [ $# -gt 0 ]; do",
      '  case "$1" in --*) shift ;; *) break ;; esac',
      "done",
      'exec "$@"',
    ].join("\n"));
    writeStub("prlimit", [
      'echo "PRLIMIT $*" >> "$STATE_DIR/events.log"',
      'case "${1:-}" in --memlock=*) shift ;; esac',
      '[ "${1:-}" = "--" ] && shift',
      'exec "$@"',
    ].join("\n"));

    const baseEnv: NodeJS.ProcessEnv = {
      ...process.env,
      PATH: `${stubBin}:${process.env.PATH ?? "/usr/bin:/bin"}`,
      STATE_DIR: stateDir,
      QAAS_ETC_HOSTS_PATH: etcHosts,
      QAAS_RUN_DIR: runDir,
      QAAS_WORK_DIR: workDir,
      QAAS_SCRATCH_DIR: scratchDir,
      QAAS_EGRESS_RULESET_PATH: rulesetPath,
      QAAS_HOSTS_PIN_FILE: pinFile,
      QAAS_READONLY_PATHS: etcDir,
      QAAS_ALLOW_UNRESTRICTED_USERNS: "1",
      QAAS_NETWORK_MODE: "ISOLATED",
      FAKE_DNS_FILE: dnsFile,
    };

    const runBootstrap = (extraEnv: Record<string, string>, execId: string) =>
      spawnSync("sh", [bootstrap, "sh", "-c", 'echo PAYLOAD_OK; echo "ran-$QAAS_EXEC_ID" >> "$STATE_DIR/payload.log"'], {
        env: { ...baseEnv, ...extraEnv, QAAS_EXEC_ID: execId },
        encoding: "utf8",
      });
    const events = () => fs.readFileSync(eventsFile, "utf8").split("\n").filter(Boolean);
    const hostsLines = () => fs.readFileSync(etcHosts, "utf8").split("\n").filter((l) => l.trim().length > 0);
    const countOccurrences = (lines: string[], needle: string) => lines.filter((l) => l === needle).length;
    const assertUniqueLines = (label: string) => {
      const lines = hostsLines();
      assert.equal(lines.length, new Set(lines).size, `${label}: duplicate lines in /etc/hosts: ${lines.join(" | ")}`);
    };

    const r1 = runBootstrap({ QAAS_BOOTSTRAP_ALLOW_TCP: "svc-one.internal:8080" }, "exec-1");
    assert.equal(r1.status, 0, `run1 stderr: ${r1.stderr}`);
    const iso1 = JSON.parse(fs.readFileSync(path.join(runDir, "isolation.json"), "utf8")) as Record<string, unknown>;
    assert.equal(iso1.execId, "exec-1");
    assert.ok(String(iso1.readonlyVerified).split(/\s+/).includes(etcDir));
    assert.equal(countOccurrences(hostsLines(), "10.10.0.11 svc-one.internal"), 1);
    assert.equal(countOccurrences(hostsLines(), "203.0.113.10 registry-1.docker.io"), 1);
    assertUniqueLines("run1");
    assert.equal(fs.statSync(stagedHosts).mode & 0o777, 0o644);
    assert.equal(fs.statSync(scratchDir).mode & 0o777, 0o700);
    assert.ok(fs.readFileSync(path.join(stateDir, "elements"), "utf8").includes("10.10.0.11:8080"));
    const ev1 = events();
    const getent1Idx = ev1.indexOf("GETENT svc-one.internal");
    const nftLoad1Idx = ev1.findIndex((l) => l.startsWith("NFT_LOAD "));
    assert.ok(getent1Idx >= 0 && nftLoad1Idx > getent1Idx, `run1 getent (${getent1Idx}) must precede nft -f (${nftLoad1Idx})`);
    assert.ok(ev1.includes(`RO ${etcHosts}`), "run1 remounted /etc/hosts bind read-only");
    assert.ok(ev1.includes(`RO ${etcDir}`), "run1 remounted /etc read-only");

    const evBefore2 = ev1.length;
    const r2 = runBootstrap({ QAAS_BOOTSTRAP_ALLOW_TCP: "svc-two.internal:9090" }, "exec-2");
    assert.equal(r2.status, 0, `run2 (repeat on read-only /etc/hosts with new allow target) stderr: ${r2.stderr}`);
    const iso2 = JSON.parse(fs.readFileSync(path.join(runDir, "isolation.json"), "utf8")) as Record<string, unknown>;
    assert.equal(iso2.execId, "exec-2");
    assert.equal(countOccurrences(hostsLines(), "10.10.0.11 svc-one.internal"), 1);
    assert.equal(countOccurrences(hostsLines(), "10.10.0.22 svc-two.internal"), 1);
    assert.equal(countOccurrences(hostsLines(), "203.0.113.10 registry-1.docker.io"), 1);
    assertUniqueLines("run2");
    assert.equal(fs.statSync(stagedHosts).mode & 0o777, 0o644);
    assert.equal(fs.statSync(scratchDir).mode & 0o777, 0o700);
    assert.ok(fs.readFileSync(path.join(stateDir, "elements"), "utf8").includes("10.10.0.22:9090"));
    const allEv = events();
    assert.equal(allEv.filter((l) => l.startsWith("TMPFS ")).length, 1, "scratch tmpfs mounted exactly once across repeat bootstrap");
    assert.equal(allEv.filter((l) => l.startsWith("BIND ")).length, 1, "staged hosts bind-mounted once and reused via device:inode match");
    assert.equal(allEv.filter((l) => l.startsWith("RW_ATTEMPT")).length, 0, "no read-write remount attempted");
    const ev2 = allEv.slice(evBefore2);
    const getent2Idx = ev2.indexOf("GETENT svc-two.internal");
    const nftLoad2Idx = ev2.findIndex((l) => l.startsWith("NFT_LOAD "));
    assert.ok(getent2Idx >= 0 && nftLoad2Idx > getent2Idx, `run2 getent (${getent2Idx}) must precede nft -f (${nftLoad2Idx})`);
    assert.ok(ev2.includes(`RO ${etcHosts}`), "run2 kept /etc/hosts read-only");

    // DNS completely unavailable: already-pinned target still resolves from staged /etc/hosts before nft -f.
    fs.writeFileSync(dnsFile, "");
    const r3 = runBootstrap({ QAAS_BOOTSTRAP_ALLOW_TCP: "svc-one.internal:8080" }, "exec-3");
    assert.equal(r3.status, 0, `run3 (pinned resolution with no DNS) stderr: ${r3.stderr}`);
    assert.ok(fs.readFileSync(path.join(stateDir, "elements"), "utf8").includes("10.10.0.11:8080"));
    assertUniqueLines("run3");
    assert.equal(fs.readFileSync(payloadLog, "utf8").trim().split("\n").length, 3);

    // Unresolvable new target on repeat bootstrap fails closed with 78 and never runs payload or overwrites isolation.json.
    const r4 = runBootstrap({ QAAS_BOOTSTRAP_ALLOW_TCP: "unresolvable.invalid:8080" }, "exec-4");
    assert.equal(r4.status, 78, `expected exit 78 on resolution failure, got ${r4.status}: ${r4.stderr}`);
    assert.match(r4.stderr, /FAIL_CLOSED/);
    const isoAfterFail = JSON.parse(fs.readFileSync(path.join(runDir, "isolation.json"), "utf8")) as Record<string, unknown>;
    assert.equal(isoAfterFail.execId, "exec-3", "failed bootstrap must not write fresh isolation.json execId");
    assert.equal(fs.readFileSync(payloadLog, "utf8").trim().split("\n").length, 3, "payload never ran on failed bootstrap");

    // Fresh bind failure also fails closed with 78 rather than bare set -e exit 2.
    const etcDir2 = path.join(tmp, "etc-fail");
    const runDir2 = path.join(tmp, "run-fail", "qaas");
    fs.mkdirSync(etcDir2);
    fs.writeFileSync(path.join(etcDir2, "hosts"), "127.0.0.1 localhost\n");
    const r5 = runBootstrap({
      QAAS_ETC_HOSTS_PATH: path.join(etcDir2, "hosts"),
      QAAS_RUN_DIR: runDir2,
      QAAS_WORK_DIR: path.join(runDir2, "out"),
      QAAS_SCRATCH_DIR: path.join(runDir2, "scratch"),
      QAAS_READONLY_PATHS: etcDir2,
      FAIL_BIND: "1",
      QAAS_BOOTSTRAP_ALLOW_TCP: "svc-two.internal:9090",
    }, "exec-5");
    assert.equal(r5.status, 78, `expected exit 78 on bind failure, got ${r5.status}: ${r5.stderr}`);
    assert.match(r5.stderr, /FAIL_CLOSED/);

    // Counters-only fallback path (nft -f - fails) still succeeds and stages hosts pins.
    const r6 = runBootstrap({ NFT_FAIL_STDIN: "1", QAAS_BOOTSTRAP_ALLOW_TCP: "svc-two.internal:9090" }, "exec-6");
    assert.equal(r6.status, 0, `run6 (counters-only fallback) stderr: ${r6.stderr}`);
    assert.equal(JSON.parse(fs.readFileSync(path.join(runDir, "isolation.json"), "utf8")).execId, "exec-6");
    assert.equal(countOccurrences(hostsLines(), "10.10.0.22 svc-two.internal"), 1);

    // Opt-in RLIMIT_MEMLOCK raise wraps seccomp/setpriv chain before payload and is recorded in isolation.json.
    const evBefore7 = events().length;
    const r7 = runBootstrap({ QAAS_RUNNER_MEMLOCK_BYTES: "1073741824" }, "exec-7");
    assert.equal(r7.status, 0, `run7 (memlock rlimit) stderr: ${r7.stderr}`);
    const iso7 = JSON.parse(fs.readFileSync(path.join(runDir, "isolation.json"), "utf8")) as Record<string, unknown>;
    assert.equal(iso7.execId, "exec-7");
    assert.equal(iso7.runnerMemlockBytes, 1073741824);
    const ev7 = events().slice(evBefore7);
    const prlimitIdx = ev7.findIndex((l) => l.startsWith("PRLIMIT --memlock=1073741824 -- setpriv "));
    const setprivIdx = ev7.findIndex((l) => l.startsWith("SETPRIV "));
    assert.ok(prlimitIdx >= 0 && setprivIdx > prlimitIdx, `prlimit must wrap setpriv (ev7=${ev7.join(" | ")})`);

    // Invalid or excessive memlock rlimit fails closed with 78 before payload or isolation.json write.
    for (const [badVal, id] of [["not-a-number", "exec-8a"], ["2147483648", "exec-8b"]] as const) {
      const rBad = runBootstrap({ QAAS_RUNNER_MEMLOCK_BYTES: badVal }, id);
      assert.equal(rBad.status, 78, `expected exit 78 for QAAS_RUNNER_MEMLOCK_BYTES=${badVal}, got ${rBad.status}`);
      assert.match(rBad.stderr, /FAIL_CLOSED.*QAAS_RUNNER_MEMLOCK_BYTES/);
    }
    assert.equal(JSON.parse(fs.readFileSync(path.join(runDir, "isolation.json"), "utf8")).execId, "exec-7");
    assert.equal(fs.readFileSync(payloadLog, "utf8").trim().split("\n").length, 5, "payload ran exactly 5 times across r1/r2/r3/r6/r7 and never on failed runs");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("execHardened never returns stale result.json on bootstrap failure and verifies per-exec execId freshness", async () => {
  const store = new Map<string, string>();
  const execEnvs: Array<Record<string, string>> = [];
  const removed: string[] = [];
  type ExecReply = { exitCode: number | null; stdout?: string; stderr?: string; timedOut?: boolean };
  let handler: (env: Record<string, string>) => ExecReply = () => ({ exitCode: 0 });

  const mockSandbox = {
    exec: async (_command: string, options: { env?: Record<string, string> } = {}) => {
      const env = { ...(options.env ?? {}) };
      execEnvs.push(env);
      const r = handler(env);
      return { exitCode: r.exitCode, stdout: r.stdout ?? "", stderr: r.stderr ?? "", timedOut: r.timedOut ?? false, truncated: false };
    },
    files: {
      read: async (p: string) => {
        if (!store.has(p)) throw new Error(`ENOENT: ${p}`);
        return store.get(p)!;
      },
      stat: async (p: string) => ({
        name: p.split("/").pop() ?? "",
        size: Buffer.byteLength(store.get(p) ?? ""),
        mode: 0o644,
        isDir: false,
        modTime: new Date().toISOString(),
      }),
      remove: async (p: string) => {
        removed.push(p);
        store.delete(p);
      },
    },
  } as unknown as Sandbox;

  const writeFresh = (
    env: Record<string, string>,
    exitCode: number,
    stdoutText: string,
    opts: { omitResult?: boolean; resultExecId?: string; isolationExecId?: string } = {},
  ) => {
    const execId = env.QAAS_EXEC_ID ?? "";
    const resultPath = env.QAAS_RESULT_PATH || "/run/qaas/out/result.json";
    if (!opts.omitResult) {
      store.set(resultPath, JSON.stringify({
        execId: opts.resultExecId ?? execId,
        exitCode,
        timedOut: false,
        truncated: false,
        uid: 10001,
      }));
    }
    store.set("/run/qaas/isolation.json", JSON.stringify({
      execId: opts.isolationExecId ?? execId,
      bootstrapUid: 0,
      runnerUid: 10001,
    }));
    store.set("/run/qaas/out/stdout.captured", stdoutText);
    store.set("/run/qaas/out/stderr.captured", "");
    store.set("/run/qaas/out/stdout.full", stdoutText);
    store.set("/run/qaas/out/stderr.full", "");
  };

  // 1. First exec succeeds and leaves legacy /run/qaas/out/result.json (exitCode: 0) behind on rootfs.
  handler = (env) => {
    writeFresh(env, 0, "");
    store.set("/run/qaas/out/result.json", JSON.stringify({ exitCode: 0, timedOut: false, truncated: false, uid: 10001 }));
    return { exitCode: 0 };
  };
  const first = await execHardened(mockSandbox, ["true"]);
  assert.equal(first.exitCode, 0);

  // 2. Second exec bootstrap aborts at read-only /etc/hosts write (raw.exitCode=2), leaving prior result.json on disk.
  handler = () => ({ exitCode: 2, stderr: "/run/qaas/bootstrap-runner.sh: 88: cannot create /etc/hosts: Read-only file system" });
  await assert.rejects(
    execHardened(mockSandbox, ["sh", "-c", "echo unreachable"], { env: { QAAS_BOOTSTRAP_ALLOW_TCP: "peer.railway.internal:8080" } }),
    /fresh|execId|bootstrap|exitCode=2/i,
  );

  // 3. Second exec bootstrap fails closed (raw.exitCode=78) leaving prior result.json on disk.
  handler = () => ({ exitCode: 78, stderr: "bootstrap-runner: FAIL_CLOSED: could not resolve bootstrap-allowed host" });
  await assert.rejects(
    execHardened(mockSandbox, ["true"], { env: { QAAS_BOOTSTRAP_ALLOW_TCP: "unresolvable.invalid:443" } }),
    /fresh|execId|bootstrap|exitCode=78/i,
  );

  // 4. Valid second exec with matching fresh execId and per-exec result path succeeds and is not stale.
  const envsBefore4 = execEnvs.length;
  handler = (env) => {
    writeFresh(env, 0, "SECOND_FRESH_STDOUT\n");
    return { exitCode: 0 };
  };
  const second = await execHardened(mockSandbox, ["true"], { env: { QAAS_BOOTSTRAP_ALLOW_TCP: "peer.railway.internal:8080" } });
  assert.equal(second.exitCode, 0);
  assert.equal(second.stdout, "SECOND_FRESH_STDOUT\n");
  const env1 = execEnvs[0]!;
  const env4 = execEnvs[envsBefore4]!;
  assert.ok(env1.QAAS_EXEC_ID && env4.QAAS_EXEC_ID, "execHardened must pass QAAS_EXEC_ID to bootstrap");
  assert.notEqual(env1.QAAS_EXEC_ID, env4.QAAS_EXEC_ID, "each execHardened call gets a unique QAAS_EXEC_ID");
  assert.ok(env4.QAAS_RESULT_PATH && env4.QAAS_RESULT_PATH !== "/run/qaas/out/result.json", "uses per-exec QAAS_RESULT_PATH");
  assert.notEqual(env4.QAAS_RESULT_PATH, env1.QAAS_RESULT_PATH);
  assert.equal(second.result.execId, env4.QAAS_EXEC_ID);
  assert.equal(second.isolation.execId, env4.QAAS_EXEC_ID);

  // 5. Legitimate non-zero payload exit (42) with fresh matching result and isolation still returns exitCode 42.
  handler = (env) => {
    writeFresh(env, 42, "");
    return { exitCode: 42 };
  };
  const exit42 = await execHardened(mockSandbox, ["sh", "-c", "exit 42"]);
  assert.equal(exit42.exitCode, 42);

  // 6. Non-zero raw exit with missing fresh result file throws.
  handler = (env) => {
    writeFresh(env, 0, "", { omitResult: true });
    return { exitCode: 71, stderr: "seccomp-exec failed" };
  };
  await assert.rejects(execHardened(mockSandbox, ["true"]), /fresh|result/i);

  // 7. Non-zero raw exit with mismatched result execId throws.
  handler = (env) => {
    writeFresh(env, 78, "", { resultExecId: "wrong-result-id" });
    return { exitCode: 78, stderr: "bootstrap failed" };
  };
  await assert.rejects(execHardened(mockSandbox, ["true"]), /execId|mismatch/i);

  // 8. Exit 0 with stale/mismatched isolation execId (bootstrap never dropped privileges for this exec) also throws.
  handler = (env) => {
    writeFresh(env, 0, "STALE_STDOUT", { isolationExecId: "stale-isolation-id" });
    return { exitCode: 0 };
  };
  await assert.rejects(execHardened(mockSandbox, ["true"]), /isolation|execId/i);

  // 9. Reproduce R5 SPIKE-04 soak failure: bootstrap completed (matching isolation.execId), then tcp-proxy
  // returned raw exit -1 during global-OOM / memory.high reclaim stall with NO fresh result.json while a
  // stale legacy result.json (exitCode: 0) from exec 1 is still on disk. Must throw session-loss stage error.
  handler = (env) => {
    writeFresh(env, 0, "", { omitResult: true });
    return { exitCode: -1, timedOut: false, stdout: "", stderr: "" };
  };
  await assert.rejects(
    execHardened(mockSandbox, ["python3", "-c", OOM_PROBE_PYTHON]),
    (err: unknown) => {
      assert.ok(err instanceof Error);
      assert.match(err.message, /session ended before run-bounded\.sh finalized result\.json/);
      assert.match(err.message, /raw\.exitCode=-1, raw\.timedOut=false/);
      assert.doesNotMatch(err.message, /before privilege drop/);
      return true;
    },
  );

  // 10. Raw exit -1 with stale isolation execId means bootstrap never completed for this exec.
  handler = (env) => {
    writeFresh(env, 0, "", { omitResult: true, isolationExecId: "prior-bootstrap-id" });
    return { exitCode: -1, timedOut: false };
  };
  await assert.rejects(
    execHardened(mockSandbox, ["python3", "-c", OOM_PROBE_PYTHON]),
    /before privilege drop\/payload completion.*raw\.exitCode=-1/,
  );

  assert.ok(removed.some((p) => p.includes("result-")), "per-exec result file cleaned up after read");
});

test("SPIKE-04 OOM probe uses fail-closed mlockall and preserves strict OOM-kill predicate", () => {
  assert.match(OOM_PROBE_PYTHON, /mlockall\(1 \| 2\)/);
  assert.match(OOM_PROBE_PYTHON, /raise OSError\(ctypes\.get_errno\(\), 'mlockall\(MCL_CURRENT\|MCL_FUTURE\) failed'\)/);
  assert.equal(isExpectedCgroupOomKill(137, false, 1), true);
  assert.equal(isExpectedCgroupOomKill(137, true, 1), false);
  assert.equal(isExpectedCgroupOomKill(0, false, 1), false);
  assert.equal(isExpectedCgroupOomKill(137, false, 0), false);
});

test("run-bounded.sh publishes per-exec result.json atomically with no leftover temp files", () => {
  const { bounded } = runnerAssetPaths();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "qaas-atomic-result-"));
  try {
    const resultPath = path.join(tmp, "result-atom-1.json");
    const r = spawnSync("sh", [bounded, "sh", "-c", "echo hello; exit 137"], {
      env: boundedChildEnv(tmp, { QAAS_TIMEOUT_SEC: "5", QAAS_EXEC_ID: "atom-1", QAAS_RESULT_PATH: resultPath }),
      encoding: "utf8",
      timeout: 15_000,
    });
    assert.equal(r.error, undefined);
    assert.equal(r.status, 137);
    const parsed = JSON.parse(fs.readFileSync(resultPath, "utf8")) as { execId: string; exitCode: number; timedOut: boolean };
    assert.equal(parsed.execId, "atom-1");
    assert.equal(parsed.exitCode, 137);
    assert.equal(parsed.timedOut, false);
    assert.deepEqual(fs.readdirSync(tmp).filter((f) => f.includes(".tmp.")), []);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});


test("local test harness never runs run-bounded.sh without a safe synthetic QAAS_RUNNER_UID", () => {
  assert.equal(boundedChildEnv("/tmp/w", { QAAS_RUNNER_UID: "1001" }).QAAS_RUNNER_UID, "59999");
  assert.equal(boundedChildEnv("/tmp/w", { QAAS_RUNNER_UID: "0" }).QAAS_RUNNER_UID, "59999");
  assert.notEqual(boundedChildEnv("/tmp/w").QAAS_RUNNER_UID, String(process.getuid?.() ?? -1));

  const compiledHere = path.dirname(new URL(import.meta.url).pathname);
  const srcCandidate = path.resolve(compiledHere, "..", "..", "src", "test", "spike.test.ts");
  const selfPath = fs.existsSync(srcCandidate) ? srcCandidate : path.join(compiledHere, "spike.test.js");
  const fullSrc = fs.readFileSync(selfPath, "utf8");
  const guardStart = fullSrc.indexOf('test("local test harness never runs run-bounded.sh');
  assert.ok(guardStart > 0, "guard test block located in source");
  const src = fullSrc.slice(0, guardStart);

  const uidAssignRe = /QAAS_RUNNER_UID:\s*([^,}\n]+)/g;
  const uidLiteral1001Re = /QAAS_RUNNER_UID:\s*['"]?1001\b/;
  const uidAssignments = [...src.matchAll(uidAssignRe)].map((m) => m[1]!.trim());
  assert.ok(uidAssignments.length >= 4);
  for (const val of uidAssignments) {
    assert.ok(
      val === "HOST_SAFE_RUNNER_UID" || val === "String(runnerUid)",
      `unexpected QAAS_RUNNER_UID assignment in tests: ${val}`,
    );
  }
  assert.doesNotMatch(src, uidLiteral1001Re);

  const callRe = /\b(?:spawn|spawnSync|execFileAsync|execFile)\(/g;
  let m: RegExpExecArray | null;
  let boundedCalls = 0;
  const optInGateIdx = src.indexOf('process.env.SPIKE_ALLOW_HOST_UID_SWEEP !== "1"');
  assert.ok(optInGateIdx > 0);
  while ((m = callRe.exec(src)) !== null) {
    const start = m.index;
    let depth = 0;
    let end = -1;
    for (let i = src.indexOf("(", start); i < src.length; i++) {
      if (src[i] === "(") depth++;
      else if (src[i] === ")") {
        depth--;
        if (depth === 0) {
          end = i + 1;
          break;
        }
      }
    }
    assert.ok(end > start, "unbalanced call parens in test source");
    const span = src.slice(start, end);
    callRe.lastIndex = end;
    if (!span.includes("stagedScript") && !span.includes("[bounded,")) continue;
    boundedCalls++;
    assert.ok(
      span.includes("boundedChildEnv(") || span.includes("QAAS_RUNNER_UID:"),
      `run-bounded.sh spawned without explicit QAAS_RUNNER_UID: ${span.slice(0, 200)}`,
    );
    if (span.includes("QAAS_RUNNER_UID: String(runnerUid)")) {
      assert.ok(start > optInGateIdx, "real-UID runnerUid env only allowed inside SPIKE_ALLOW_HOST_UID_SWEEP gated test");
    }
  }
  assert.ok(boundedCalls >= 6, `expected at least 6 run-bounded.sh subprocess calls covered, saw ${boundedCalls}`);
});

test("execHardened sequential repeat and failure paths with real run-bounded.sh never read stale result or stdout artifacts", async () => {
  const { bounded } = runnerAssetPaths();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "qaas-exec-seq-integ-"));
  const workDir = path.join(tmp, "out");
  const runDir = path.join(tmp, "run");
  const scratchDir = path.join(tmp, "scratch");
  for (const d of [workDir, runDir, scratchDir]) fs.mkdirSync(d, { recursive: true });

  let failNext: { rc: number; stderr: string } | null = null;
  const lastExecIds: string[] = [];

  const mockSandbox = {
    exec: async (command: string, options: { env?: Record<string, string> } = {}) => {
      const env = { ...(options.env ?? {}) };
      lastExecIds.push(env.QAAS_EXEC_ID ?? "");
      if (failNext) {
        const f = failNext;
        failNext = null;
        return { exitCode: f.rc, stdout: "", stderr: f.stderr, timedOut: false, truncated: false };
      }
      fs.writeFileSync(path.join(runDir, "isolation.json"), JSON.stringify({
        execId: env.QAAS_EXEC_ID,
        bootstrapUid: 0,
        runnerUid: 10001,
      }));
      const marker = "sh /run/qaas/run-bounded.sh ";
      const idx = command.indexOf(marker);
      assert.ok(idx >= 0, `unexpected hardened command: ${command}`);
      const tail = command.slice(idx + marker.length);
      const argv = [...tail.matchAll(/'([^']*)'/g)].map((m) => m[1]!);
      const outPath = path.join(tmp, "child.stdout.log");
      const errPath = path.join(tmp, "child.stderr.log");
      const outFd = fs.openSync(outPath, "w");
      const errFd = fs.openSync(errPath, "w");
      let status: number | null;
      try {
        const r = spawnSync("sh", [bounded, ...argv], {
          env: {
            ...env,
            QAAS_WORK_DIR: workDir,
            QAAS_RUN_DIR: runDir,
            QAAS_SCRATCH_DIR: scratchDir,
            QAAS_RUNNER_UID: HOST_SAFE_RUNNER_UID,
            QAAS_TIMEOUT_SEC: env.QAAS_TIMEOUT_SEC ?? "5",
          },
          stdio: ["ignore", outFd, errFd],
          timeout: 20_000,
        });
        status = r.status;
      } finally {
        fs.closeSync(outFd);
        fs.closeSync(errFd);
      }
      return {
        exitCode: status,
        stdout: fs.readFileSync(outPath, "utf8"),
        stderr: fs.readFileSync(errPath, "utf8"),
        timedOut: false,
        truncated: false,
      };
    },
    files: {
      read: async (p: string) => fs.promises.readFile(p, "utf8"),
      stat: async (p: string) => {
        const s = await fs.promises.stat(p);
        return { name: path.basename(p), size: s.size, mode: s.mode, isDir: s.isDirectory(), modTime: s.mtime.toISOString() };
      },
      remove: async (p: string) => fs.promises.unlink(p),
    },
  } as unknown as Sandbox;

  try {
    const opts = { timeoutSec: 3, env: { QAAS_WORK_DIR: workDir, QAAS_RUN_DIR: runDir, QAAS_RUNNER_UID: HOST_SAFE_RUNNER_UID } };
    const r1 = await execHardened(mockSandbox, ["sh", "-c", "printf RUN1_STDOUT"], opts);
    assert.equal(r1.exitCode, 0);
    assert.equal(r1.stdout, "RUN1_STDOUT");
    const execId1 = r1.result.execId as string;
    assert.ok(execId1.length > 0);
    assert.equal(fs.existsSync(path.join(workDir, `result-${execId1}.json`)), false, "execHardened removed its per-exec result file");
    assert.equal(fs.existsSync(path.join(workDir, "result.json")), false, "no shared default result.json written");

    // Call 2: bootstrap exits 2 before run-bounded.sh; stale stdout.captured and isolation.json are still on disk.
    failNext = { rc: 2, stderr: "/run/qaas/bootstrap-runner.sh: cannot create /etc/hosts: Read-only file system" };
    await assert.rejects(
      execHardened(mockSandbox, ["sh", "-c", "printf SHOULD_NOT_RUN"], opts),
      /fresh|exitCode=2/i,
    );
    assert.equal(fs.readFileSync(path.join(workDir, "stdout.captured"), "utf8"), "RUN1_STDOUT", "negative control: stale stdout.captured really remained on disk");

    // Call 3: bootstrap exits 78 fail-closed; still must not fall back to prior exitCode 0 or stale stdout.
    failNext = { rc: 78, stderr: "bootstrap-runner: FAIL_CLOSED: simulated failure" };
    await assert.rejects(
      execHardened(mockSandbox, ["sh", "-c", "printf SHOULD_NOT_RUN"], opts),
      /fresh|exitCode=78/i,
    );
    assert.equal(r1.stdout, "RUN1_STDOUT", "prior run's returned result object unchanged in memory");
    assert.equal(r1.result.execId, execId1);

    // Call 4: valid sequential exec on same VM with non-zero payload exit 42 gets fresh matching result.
    const r4 = await execHardened(mockSandbox, ["sh", "-c", "printf RUN4_STDOUT; exit 42"], opts);
    assert.equal(r4.exitCode, 42);
    assert.equal(r4.stdout, "RUN4_STDOUT");
    assert.ok(typeof r4.result.execId === "string" && r4.result.execId !== execId1);
    assert.equal(r1.stdout, "RUN1_STDOUT");
    assert.equal(new Set(lastExecIds).size, lastExecIds.length, "all execIds distinct");
    assert.deepEqual(fs.readdirSync(workDir).filter((f) => f.startsWith("result")), [], "no per-exec result files leaked on rootfs");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});


test("SPIKE-06 never inherits private-only approved target and SPIKE-09 detaches only after live output + session registry sync", () => {
  const compiledHere = path.dirname(new URL(import.meta.url).pathname);
  const isoJs = fs.readFileSync(path.resolve(compiledHere, "..", "probes", "isolation-and-egress.js"), "utf8");
  const lifeJs = fs.readFileSync(path.resolve(compiledHere, "..", "probes", "lifecycle-and-output.js"), "utf8");
  assert.match(isoJs, /mode === "PRIVATE" && approvedPrivateRaw/);
  assert.match(lifeJs, /firstTickSeen/);
  assert.ok(lifeJs.indexOf("await Promise.race([\n        firstTickSeen") < lifeJs.indexOf("handle.detach()") || lifeJs.indexOf("firstTickSeen") < lifeJs.indexOf("handle.detach()"), "waits for tick-1 before detach()");
  assert.match(lifeJs, /findSession/);
});
