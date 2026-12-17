import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { createSupervisor, evaluatePrimaryRoles, type RoleLiveness } from "../src/supervisor.js";
import { createStateManager, type SessionState } from "../src/state.js";
import { createLocker } from "../src/lock.js";
import { createQuotaMonitor } from "../src/quota.js";
import { createKimiOAuthManager } from "../src/kimi-oauth.js";
import type { OrchestratorConfig } from "../src/config.js";

const baseCfg: OrchestratorConfig = {
  port: 0,
  larkWebhookPort: 0,
  stateDir: "/tmp",
  repository: "shand-j/q2",
  kimiCodeHome: "/tmp/kimi",
  xdgConfigHome: "/tmp/config",
  kimiDisableTelemetry: true,
  agentSwarmMaxConcurrency: 12,
  larkAppId: null,
  larkAllowlistChatIds: new Set(),
  larkAllowlistSenderIds: new Set(),
  requiredSecretNames: {
    githubAppId: "GITHUB_APP_ID",
    githubAppInstallationId: "GITHUB_APP_INSTALLATION_ID",
    githubAppPrivateKey: "GITHUB_APP_PRIVATE_KEY",
    larkAppSecret: "LARK_APP_SECRET",
  },
};

function session(partial: Partial<SessionState> & { role: string }): SessionState {
  return {
    sessionId: `session_${partial.role}`,
    branch: `feat/${partial.role}`,
    worktreePath: `/tmp/worktrees/${partial.role}`,
    startedAt: "2026-12-16T20:00:00.000Z",
    lastHeartbeatAt: "2026-12-16T21:00:00.000Z",
    status: "running",
    ...partial,
  };
}

function liveness(
  entries: Array<[string, SessionState | undefined, boolean]>,
): RoleLiveness[] {
  return entries.map(([role, sess, childAlive]) => ({ role, session: sess, childAlive }));
}

describe("evaluatePrimaryRoles readiness matrix", () => {
  it("ready when every role is running with a live process", () => {
    const result = evaluatePrimaryRoles(
      liveness([
        ["technical-lead", session({ role: "technical-lead" }), true],
        ["delivery-manager", session({ role: "delivery-manager" }), true],
      ]),
    );
    assert.equal(result, "ready");
  });

  it("ready when a primary role intentionally completed, even without a live process", () => {
    const result = evaluatePrimaryRoles(
      liveness([
        ["technical-lead", session({ role: "technical-lead", status: "completed" }), false],
        ["delivery-manager", session({ role: "delivery-manager" }), true],
      ]),
    );
    assert.equal(result, "ready");
  });

  it("degraded when a role is blocked, paused, failed, or running without a process", () => {
    for (const [status, childAlive] of [
      ["blocked", true],
      ["paused", true],
      ["failed", false],
      ["running", false],
    ] as const) {
      const result = evaluatePrimaryRoles(
        liveness([
          ["technical-lead", session({ role: "technical-lead", status }), childAlive],
          ["delivery-manager", session({ role: "delivery-manager" }), true],
        ]),
      );
      assert.equal(result, "degraded", `expected degraded for status=${status}`);
    }
  });

  it("degraded when a role has no persisted session yet", () => {
    const result = evaluatePrimaryRoles(
      liveness([
        ["technical-lead", undefined, false],
        ["delivery-manager", session({ role: "delivery-manager" }), true],
      ]),
    );
    assert.equal(result, "degraded");
  });
});

describe("supervisor", () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-sup-"));
  });

  afterEach(async () => {
    await rm(tmpDir, { recursive: true, force: true });
  });

  it("starts in waiting-for-credentials when credentials are missing", async () => {
    const cfg = { ...baseCfg, stateDir: tmpDir, port: 0, larkWebhookPort: 0 };
    const stateManager = createStateManager(tmpDir);
    const lock = await createLocker().acquire(tmpDir);
    const quotaMonitor = createQuotaMonitor(async () => true);
    const kimiOAuth = createKimiOAuthManager(path.join(tmpDir, "kimi"));
    const supervisor = createSupervisor({
      cfg,
      stateManager,
      lock,
      quotaMonitor,
      kimiOAuth,
      credentialsPresent: false,
      missingCredentials: ["GITHUB_APP_ID"],
    });

    await supervisor.start();
    assert.equal(supervisor.status, "waiting-for-credentials");
    await supervisor.shutdown("SIGTERM");
  });

  it("waits for Kimi OAuth when non-Kimi credentials are present", async () => {
    const cfg = { ...baseCfg, stateDir: tmpDir, port: 0, larkWebhookPort: 0 };
    const stateManager = createStateManager(tmpDir);
    const lock = await createLocker().acquire(tmpDir);
    const quotaMonitor = createQuotaMonitor(async () => true);
    const kimiOAuth = createKimiOAuthManager(path.join(tmpDir, "kimi"));
    const supervisor = createSupervisor({
      cfg,
      stateManager,
      lock,
      quotaMonitor,
      kimiOAuth,
      credentialsPresent: true,
      missingCredentials: [],
    });

    await supervisor.start();
    assert.equal(supervisor.status, "waiting-for-kimi-oauth");
    await supervisor.shutdown("SIGTERM");
  });

  it("shuts down gracefully and releases the lock", async () => {
    const cfg = { ...baseCfg, stateDir: tmpDir, port: 0, larkWebhookPort: 0 };
    const stateManager = createStateManager(tmpDir);
    const lock = await createLocker().acquire(tmpDir);
    const quotaMonitor = createQuotaMonitor(async () => true);
    const kimiOAuth = createKimiOAuthManager(path.join(tmpDir, "kimi"));
    const supervisor = createSupervisor({
      cfg,
      stateManager,
      lock,
      quotaMonitor,
      kimiOAuth,
      credentialsPresent: false,
      missingCredentials: ["GITHUB_APP_ID"],
    });

    await supervisor.start();
    await supervisor.shutdown("SIGTERM");

    // Lock should be released; we can re-acquire it.
    const secondLock = await createLocker().acquire(tmpDir);
    await secondLock.release();
  });

  it("retries a failing Lark consumer with bounded backoff and surfaces the redacted error", async () => {
    const kimiDir = path.join(tmpDir, "kimi");
    await mkdir(kimiDir, { recursive: true });
    await writeFile(path.join(kimiDir, "credentials.json"), "{}");

    const invocationLog = path.join(tmpDir, "lark-invocations.jsonl");
    const larkBin = path.join(tmpDir, "lark-cli");
    await writeFile(
      larkBin,
      `#!/usr/bin/env node
const fs = require("node:fs");
fs.appendFileSync(process.env.Q2_LARK_INVOCATIONS, JSON.stringify({ at: Date.now() }) + "\\n");
console.error(JSON.stringify({ ok: false, error: { type: "config", subtype: "not_configured", hint: "run lark-cli config init --new" } }));
console.error("leaked " + process.env.LARK_APP_SECRET);
process.exit(1);
`,
      { mode: 0o755 },
    );
    await chmod(larkBin, 0o755);

    const appSecret = "larkappsecretvalue0123456789abcdefgh";
    process.env.LARK_APP_SECRET = appSecret;
    process.env.Q2_LARK_INVOCATIONS = invocationLog;
    try {
      const cfg = {
        ...baseCfg,
        stateDir: tmpDir,
        port: 0,
        larkWebhookPort: 0,
        larkAppId: "cli_test",
      };
      const stateManager = createStateManager(tmpDir);
      const lock = await createLocker().acquire(tmpDir);
      const quotaMonitor = createQuotaMonitor(async () => true, { minIntervalSeconds: 0 });
      const kimiOAuth = createKimiOAuthManager(kimiDir);
      const supervisor = createSupervisor({
        cfg,
        stateManager,
        lock,
        quotaMonitor,
        kimiOAuth,
        credentialsPresent: true,
        missingCredentials: [],
        larkBin,
        larkRetryBaseMs: 50,
        larkRetryCapMs: 200,
      });

      await supervisor.start();
      // base=50ms doubling: attempts at ~50/100/200/200ms; wait for >= 3.
      const deadline = Date.now() + 3000;
      let attempts = 0;
      while (Date.now() < deadline) {
        try {
          attempts = (await readFile(invocationLog, "utf8"))
            .split("\n")
            .filter(Boolean).length;
        } catch {
          attempts = 0;
        }
        if (attempts >= 3) break;
        await new Promise((r) => setTimeout(r, 25));
      }
      assert.ok(attempts >= 3, `expected >= 3 lark consumer attempts, got ${attempts}`);

      const state = supervisor.getStateSnapshot();
      assert.ok(state !== null);
      assert.equal(state.larkConfigured, true);
      assert.equal(state.larkConsumerReady, false);
      assert.ok(
        state.larkError !== null && state.larkError.includes("not_configured"),
        `larkError must surface the real error, got ${state.larkError}`,
      );
      assert.ok(
        !state.larkError!.includes(appSecret),
        "larkError must be redacted",
      );

      await supervisor.shutdown("SIGTERM");
    } finally {
      delete process.env.LARK_APP_SECRET;
      delete process.env.Q2_LARK_INVOCATIONS;
    }
  });
});
