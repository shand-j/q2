import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { PINNED_IMAGES } from "../constants.js";
import { renderEgressRuleset, runnerAssetPaths } from "../egress.js";
import { classifyShardOutcome, validateRunSpecPolicy } from "../policy.js";
import { runPreflight } from "../preflight.js";
import { EXIT_CODES } from "../types.js";
import type { RunSpecInput } from "../types.js";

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
    extraAllowedV4: ["203.0.113.10/32"],
  });
  assert.match(rendered.ruleset, /policy drop/);
  assert.match(rendered.ruleset, /203\.0\.113\.10\/32/);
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
        uid: number;
        noNewPrivs: string;
      };
    };

    const big = await run(["sh", "-c", "i=0; while [ $i -lt 10000 ]; do echo '0123456789abcdef'; i=$((i+1)); done"], {
      QAAS_TIMEOUT_SEC: "10",
      QAAS_MAX_OUTPUT_BYTES: "4096",
    });
    assert.equal(big.exitCode, 0);
    assert.equal(big.truncated, true);
    assert.equal(big.stdoutHeadBytes, 4097);
    assert.equal(big.stdoutFullBytes, 170000);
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
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
