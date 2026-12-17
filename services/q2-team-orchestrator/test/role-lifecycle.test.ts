import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { createSupervisor, type Supervisor } from "../src/supervisor.js";
import { createStateManager, newestSessionForRole } from "../src/state.js";
import { createLocker } from "../src/lock.js";
import { createQuotaMonitor } from "../src/quota.js";
import { createKimiOAuthManager } from "../src/kimi-oauth.js";
import type { OrchestratorConfig } from "../src/config.js";

const ENV_KEYS = [
  "KIMI_BIN",
  "Q2_MOCK_KIMI_LOG",
  "GITHUB_APP_ID",
  "GITHUB_APP_INSTALLATION_ID",
  "GITHUB_APP_PRIVATE_KEY",
  "LARK_APP_ID",
  "LARK_APP_SECRET",
] as const;

interface MockInvocation {
  args: string[];
}

async function waitFor(
  condition: () => boolean | Promise<boolean>,
  label: string,
  timeoutMs = 8000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await condition()) return;
    await new Promise((r) => setTimeout(r, 40));
  }
  throw new Error(`timed out waiting for ${label}`);
}

async function readInvocations(logPath: string): Promise<MockInvocation[]> {
  try {
    return (await readFile(logPath, "utf8"))
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line) as MockInvocation);
  } catch {
    return [];
  }
}

describe("supervisor end-to-end role lifecycle across service boots", () => {
  let tmpDir: string;
  let savedEnv: Record<string, string | undefined>;
  let activeSupervisor: Supervisor | null = null;

  beforeEach(async () => {
    tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-lifecycle-"));
    savedEnv = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));
    for (const key of ["GITHUB_APP_ID", "GITHUB_APP_INSTALLATION_ID", "GITHUB_APP_PRIVATE_KEY", "LARK_APP_ID", "LARK_APP_SECRET"] as const) {
      delete process.env[key];
    }
  });

  afterEach(async () => {
    if (activeSupervisor) {
      await activeSupervisor.shutdown("SIGTERM");
      activeSupervisor = null;
    }
    for (const key of ENV_KEYS) {
      const value = savedEnv[key];
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    await rm(tmpDir, { recursive: true, force: true });
  });

  async function bootSupervisor(stateDir: string, kimiDir: string): Promise<Supervisor> {
    const cfg: OrchestratorConfig = {
      port: 0,
      larkWebhookPort: 0,
      stateDir,
      repository: "shand-j/q2",
      kimiCodeHome: kimiDir,
      xdgConfigHome: path.join(stateDir, "config"),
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
    const supervisor = createSupervisor({
      cfg,
      stateManager: createStateManager(stateDir),
      lock: await createLocker().acquire(stateDir),
      quotaMonitor: createQuotaMonitor(async () => true, { minIntervalSeconds: 0 }),
      kimiOAuth: createKimiOAuthManager(kimiDir),
      credentialsPresent: true,
      missingCredentials: [],
      statusCheckIntervalMs: 80,
      roleRestartBaseMs: 100,
    });
    activeSupervisor = supervisor;
    await supervisor.start();
    return supervisor;
  }

  it("resumes prior-boot completed sessions once per boot without in-process hot-looping", async () => {
    const kimiDir = path.join(tmpDir, "kimi");
    const stateManager = createStateManager(tmpDir);
    const mockKimi = path.join(tmpDir, "kimi-mock");
    const invocationLog = path.join(tmpDir, "kimi-invocations.jsonl");

    await writeFile(
      mockKimi,
      `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
let sessionId = "session_fresh_" + Math.random().toString(36).slice(2, 10);
for (let i = 0; i < args.length; i++) {
  if (args[i] === "-S") { sessionId = args[i + 1]; i++; }
}
fs.appendFileSync(process.env.Q2_MOCK_KIMI_LOG, JSON.stringify({ args }) + "\\n");
console.log(JSON.stringify({ role: "assistant", content: "cycle done [GOAL_COMPLETED]" }));
console.log(JSON.stringify({ role: "meta", type: "session.resume_hint", session_id: sessionId }));
process.exit(0);
`,
      { mode: 0o755 },
    );
    await chmod(mockKimi, 0o755);

    await mkdir(kimiDir, { recursive: true });
    await writeFile(path.join(kimiDir, "credentials.json"), "{}");

    for (const [role, sessionId] of [
      ["technical-lead", "session_old_lead"],
      ["delivery-manager", "session_old_tdm"],
    ] as const) {
      await stateManager.saveSession({
        sessionId,
        role,
        branch: `feat/${role}`,
        worktreePath: path.join(tmpDir, "worktrees", role),
        startedAt: "2026-12-16T22:00:00.000Z",
        lastHeartbeatAt: "2026-12-16T23:00:00.000Z",
        status: "completed",
      });
    }

    process.env.KIMI_BIN = mockKimi;
    process.env.Q2_MOCK_KIMI_LOG = invocationLog;

    // Boot 1: must launch both roles despite old completed records.
    const sup1 = await bootSupervisor(tmpDir, kimiDir);
    await waitFor(async () => (await readInvocations(invocationLog)).length === 2, "boot 1 kimi runs");
    await waitFor(async () => {
      const sessions = await stateManager.scanSessions();
      return (
        newestSessionForRole(sessions, "technical-lead")?.lastHeartbeatAt !== "2026-12-16T23:00:00.000Z" &&
        newestSessionForRole(sessions, "delivery-manager")?.lastHeartbeatAt !== "2026-12-16T23:00:00.000Z"
      );
    }, "boot 1 sessions persisted as completed");
    await new Promise((r) => setTimeout(r, 400));
    const afterBoot1 = await readInvocations(invocationLog);
    assert.equal(afterBoot1.length, 2, "completed roles must not hot-loop inside one supervisor");
    for (const [role, oldId] of [
      ["technical-lead", "session_old_lead"],
      ["delivery-manager", "session_old_tdm"],
    ] as const) {
      const call = afterBoot1.find((c) => c.args[c.args.indexOf("-S") + 1] === oldId);
      assert.ok(call, `expected ${role} to resume ${oldId}`);
      const prompt = call.args[call.args.indexOf("-p") + 1]!;
      assert.match(prompt, /next delivery cycle/);
    }
    assert.equal(sup1.status, "ready");
    await sup1.shutdown("SIGTERM");
    activeSupervisor = null;

    // Boot 2: a fresh supervisor over the same state must continue again.
    await bootSupervisor(tmpDir, kimiDir);
    await waitFor(async () => (await readInvocations(invocationLog)).length === 4, "boot 2 kimi runs");
    await new Promise((r) => setTimeout(r, 300));
    const afterBoot2 = await readInvocations(invocationLog);
    assert.equal(afterBoot2.length, 4, "boot 2 runs each role once without hot-looping");
    assert.equal(
      afterBoot2.filter((c) => c.args[c.args.indexOf("-S") + 1] === "session_old_lead").length,
      2,
    );
    assert.equal(
      afterBoot2.filter((c) => c.args[c.args.indexOf("-S") + 1] === "session_old_tdm").length,
      2,
    );
    const sessions = await stateManager.scanSessions();
    assert.equal(sessions.length, 2, "resuming persisted sessions creates no duplicate session files");
  });
});
