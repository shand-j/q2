import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import type { ChildProcess } from "node:child_process";
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { spawn } from "node:child_process";
import { createSupervisor, evaluatePrimaryRoles, type RoleLiveness, type Supervisor, type SupervisorOptions } from "../src/supervisor.js";
import { createStateManager, newestSessionForRole, type OrchestratorState, type SessionState, type StateManager } from "../src/state.js";
import { createLocker } from "../src/lock.js";
import { createQuotaMonitor, isQuotaResetDue } from "../src/quota.js";
import { createKimiOAuthManager } from "../src/kimi-oauth.js";
import type { OrchestratorConfig } from "../src/config.js";

const baseCfg: OrchestratorConfig = {
  port: 0,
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

interface MockChild {
  child: ChildProcess;
  stdout: PassThrough;
  stderr: PassThrough;
  stdin: PassThrough;
  exit(code: number | null, signal?: string | null): void;
}

function createMockChild(): MockChild {
  const emitter = new EventEmitter() as ChildProcess;
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const stdin = new PassThrough();
  Object.assign(emitter, { stdout, stderr, stdin, killed: false });
  emitter.kill = (() => {
    (emitter as { killed: boolean }).killed = true;
    setImmediate(() => emitter.emit("exit", 0, "SIGTERM"));
    return true;
  }) as ChildProcess["kill"];
  return {
    child: emitter,
    stdout,
    stderr,
    stdin,
    exit(code, signal = null) {
      stdout.end();
      stderr.end();
      emitter.emit("exit", code, signal);
    },
  };
}

async function waitFor(
  condition: () => boolean | Promise<boolean>,
  timeoutMs = 3000,
  label = "condition",
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await condition()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error(`timed out waiting for ${label}`);
}

async function prepareOAuth(stateDir: string): Promise<string> {
  const kimiDir = path.join(stateDir, "kimi");
  await mkdir(kimiDir, { recursive: true });
  await writeFile(path.join(kimiDir, "credentials.json"), "{}");
  return kimiDir;
}

function updateState(
  sm: StateManager,
  mutator: (state: OrchestratorState) => void,
): Promise<OrchestratorState> {
  const fn = (sm as unknown as { updateState?: (m: typeof mutator) => Promise<OrchestratorState> }).updateState;
  if (!fn) throw new Error("StateManager.updateState is not implemented");
  return fn.call(sm, mutator);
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
  const openSupervisors = new Set<Supervisor>();

  const makeSupervisor = (opts: SupervisorOptions): Supervisor => {
    const sup = createSupervisor(opts);
    openSupervisors.add(sup);
    return sup;
  };

  beforeEach(async () => {
    tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-sup-"));
  });

  afterEach(async () => {
    for (const sup of Array.from(openSupervisors)) {
      await sup.shutdown("SIGTERM").catch(() => {});
    }
    openSupervisors.clear();
    await rm(tmpDir, { recursive: true, force: true });
  });

  it("starts in waiting-for-credentials when credentials are missing", async () => {
    const cfg = { ...baseCfg, stateDir: tmpDir, port: 0 };
    const stateManager = createStateManager(tmpDir);
    const lock = await createLocker().acquire(tmpDir);
    const quotaMonitor = createQuotaMonitor(async () => true);
    const kimiOAuth = createKimiOAuthManager(path.join(tmpDir, "kimi"));
    const supervisor = makeSupervisor({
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
    const cfg = { ...baseCfg, stateDir: tmpDir, port: 0 };
    const stateManager = createStateManager(tmpDir);
    const lock = await createLocker().acquire(tmpDir);
    const quotaMonitor = createQuotaMonitor(async () => true);
    const kimiOAuth = createKimiOAuthManager(path.join(tmpDir, "kimi"));
    const supervisor = makeSupervisor({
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
    const cfg = { ...baseCfg, stateDir: tmpDir, port: 0 };
    const stateManager = createStateManager(tmpDir);
    const lock = await createLocker().acquire(tmpDir);
    const quotaMonitor = createQuotaMonitor(async () => true);
    const kimiOAuth = createKimiOAuthManager(path.join(tmpDir, "kimi"));
    const supervisor = makeSupervisor({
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
        larkAppId: "cli_test",
      };
      const stateManager = createStateManager(tmpDir);
      const lock = await createLocker().acquire(tmpDir);
      const quotaMonitor = createQuotaMonitor(async () => true, { minIntervalSeconds: 0 });
      const kimiOAuth = createKimiOAuthManager(kimiDir);
      const supervisor = makeSupervisor({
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
        roleSpawner: () => createMockChild().child,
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

  it("starts roles on a fresh boot even when latest persisted sessions are completed", async () => {
    const kimiDir = await prepareOAuth(tmpDir);
    const stateManager = createStateManager(tmpDir);
    // Alphabetically last but chronologically older: must not win over the
    // newer completed Lead session via readdir order.
    await stateManager.saveSession(
      session({
        sessionId: "session_zzzz_older_lead",
        role: "technical-lead",
        status: "running",
        startedAt: "2026-12-16T21:00:00.000Z",
        lastHeartbeatAt: "2026-12-16T21:05:00.000Z",
      }),
    );
    await stateManager.saveSession(
      session({
        sessionId: "session_lead_done",
        role: "technical-lead",
        status: "completed",
        startedAt: "2026-12-16T22:00:00.000Z",
        lastHeartbeatAt: "2026-12-16T22:50:00.000Z",
      }),
    );
    await stateManager.saveSession(
      session({
        sessionId: "session_tdm_done",
        role: "delivery-manager",
        status: "completed",
        startedAt: "2026-12-16T23:10:00.000Z",
        lastHeartbeatAt: "2026-12-16T23:16:00.000Z",
      }),
    );

    const spawns: string[] = [];
    const lock = await createLocker().acquire(tmpDir);
    const supervisor = makeSupervisor({
      cfg: { ...baseCfg, stateDir: tmpDir, kimiCodeHome: kimiDir },
      stateManager,
      lock,
      quotaMonitor: createQuotaMonitor(async () => true, { minIntervalSeconds: 0 }),
      kimiOAuth: createKimiOAuthManager(kimiDir),
      credentialsPresent: true,
      missingCredentials: [],
      statusCheckIntervalMs: 40,
      roleSpawner: (role) => {
        spawns.push(role);
        return createMockChild().child;
      },
    });

    await supervisor.start();
    assert.deepEqual(spawns.sort(), ["delivery-manager", "technical-lead"]);
    await new Promise((r) => setTimeout(r, 220));
    assert.equal(spawns.length, 2, "live children must not be respawned on ticks");
    await supervisor.shutdown("SIGTERM");
  });

  it("never hot-loops same-process completed roles, then a fresh boot starts a new cycle", async () => {
    const kimiDir = await prepareOAuth(tmpDir);
    const stateManager = createStateManager(tmpDir);
    const cycle1Spawns: string[] = [];
    const pendingWrites = new Set<Promise<void>>();

    const sup1 = makeSupervisor({
      cfg: { ...baseCfg, stateDir: tmpDir, kimiCodeHome: kimiDir },
      stateManager,
      lock: await createLocker().acquire(tmpDir),
      quotaMonitor: createQuotaMonitor(async () => true, { minIntervalSeconds: 0 }),
      kimiOAuth: createKimiOAuthManager(kimiDir),
      credentialsPresent: true,
      missingCredentials: [],
      statusCheckIntervalMs: 30,
      roleSpawner: (role) => {
        cycle1Spawns.push(role);
        const mock = createMockChild();
        const sessionId = `session_${role}_cycle1`;
        const write = (async () => {
          await new Promise((r) => setImmediate(r));
          const now = new Date().toISOString();
          await stateManager.saveSession({
            sessionId,
            role,
            branch: `feat/${role}`,
            worktreePath: path.join(tmpDir, "worktrees", role),
            startedAt: now,
            lastHeartbeatAt: now,
            status: "completed",
          });
          mock.stdout.write(JSON.stringify({ type: "role.completed", role, sessionId }) + "\n");
          mock.exit(0);
        })();
        pendingWrites.add(write);
        void write.finally(() => pendingWrites.delete(write));
        return mock.child;
      },
    });

    await sup1.start();
    await waitFor(async () => {
      const sessions = await stateManager.scanSessions();
      return (
        cycle1Spawns.length === 2 &&
        newestSessionForRole(sessions, "technical-lead")?.status === "completed" &&
        newestSessionForRole(sessions, "delivery-manager")?.status === "completed"
      );
    }, 3000, "both roles to complete cycle 1");
    await waitFor(() => sup1.status === "ready", 2000, "ready status after completion");
    await new Promise((r) => setTimeout(r, 250));
    assert.equal(cycle1Spawns.length, 2, "completed roles must never be relaunched in-process");
    await Promise.all(pendingWrites);
    await sup1.shutdown("SIGTERM");

    // Fresh service boot over the same volume: prior-boot completed sessions
    // must start a new controlled cycle rather than suppressing all work.
    const cycle2Spawns: string[] = [];
    const sup2 = createSupervisor({
      cfg: { ...baseCfg, stateDir: tmpDir, kimiCodeHome: kimiDir },
      stateManager,
      lock: await createLocker().acquire(tmpDir),
      quotaMonitor: createQuotaMonitor(async () => true, { minIntervalSeconds: 0 }),
      kimiOAuth: createKimiOAuthManager(kimiDir),
      credentialsPresent: true,
      missingCredentials: [],
      statusCheckIntervalMs: 30,
      roleSpawner: (role) => {
        cycle2Spawns.push(role);
        return createMockChild().child;
      },
    });
    await sup2.start();
    assert.deepEqual(cycle2Spawns.sort(), ["delivery-manager", "technical-lead"]);
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(cycle2Spawns.length, 2);
    await sup2.shutdown("SIGTERM");
  });

  it("does not hot-loop roles that block during the current process", async () => {
    const kimiDir = await prepareOAuth(tmpDir);
    const stateManager = createStateManager(tmpDir);
    const spawns: string[] = [];
    const pendingWrites = new Set<Promise<void>>();
    const supervisor = makeSupervisor({
      cfg: { ...baseCfg, stateDir: tmpDir, kimiCodeHome: kimiDir },
      stateManager,
      lock: await createLocker().acquire(tmpDir),
      quotaMonitor: createQuotaMonitor(async () => true, { minIntervalSeconds: 0 }),
      kimiOAuth: createKimiOAuthManager(kimiDir),
      credentialsPresent: true,
      missingCredentials: [],
      statusCheckIntervalMs: 30,
      roleSpawner: (role) => {
        spawns.push(role);
        const mock = createMockChild();
        const write = (async () => {
          await new Promise((r) => setImmediate(r));
          const now = new Date().toISOString();
          await stateManager.saveSession({
            sessionId: `session_${role}_blocked`,
            role,
            branch: `feat/${role}`,
            worktreePath: path.join(tmpDir, "worktrees", role),
            startedAt: now,
            lastHeartbeatAt: now,
            status: "blocked",
          });
          mock.exit(1);
        })();
        pendingWrites.add(write);
        void write.finally(() => pendingWrites.delete(write));
        return mock.child;
      },
    });

    await supervisor.start();
    await waitFor(() => spawns.length === 2, 2000, "initial role spawns");
    await new Promise((r) => setTimeout(r, 220));
    assert.equal(spawns.length, 2, "blocked roles must not hot-loop");
    assert.equal(supervisor.status, "degraded");
    await Promise.all(pendingWrites);
    await supervisor.shutdown("SIGTERM");
  });

  it("reconciles a persisted pause whose reset already passed on boot and spawns roles", async () => {
    const kimiDir = await prepareOAuth(tmpDir);
    const stateManager = createStateManager(tmpDir);
    const past = new Date(Date.now() - 60_000).toISOString();
    const st = await stateManager.load();
    st.quotaPaused = true;
    st.quotaResetAt = past;
    st.kimiOAuthReady = true;
    await stateManager.save(st);
    await stateManager.saveSession(
      session({ role: "technical-lead", status: "paused", quotaResetAt: past }),
    );
    await stateManager.saveSession(
      session({ role: "delivery-manager", status: "completed" }),
    );

    const spawns: string[] = [];
    const supervisor = makeSupervisor({
      cfg: { ...baseCfg, stateDir: tmpDir, kimiCodeHome: kimiDir },
      stateManager,
      lock: await createLocker().acquire(tmpDir),
      quotaMonitor: createQuotaMonitor(
        async () => {
          const s = await stateManager.load();
          if (!s.quotaPaused) return true;
          return isQuotaResetDue(s.quotaResetAt, new Date());
        },
        {
          minIntervalSeconds: 0,
          onResume: async () => {
            await updateState(stateManager, (s) => {
              s.quotaPaused = false;
              s.quotaResetAt = null;
            });
            for (const sess of await stateManager.scanSessions()) {
              if (sess.status === "paused") {
                sess.status = "running";
                sess.quotaResetAt = null;
                await stateManager.saveSession(sess);
              }
            }
          },
        },
      ),
      kimiOAuth: createKimiOAuthManager(kimiDir),
      credentialsPresent: true,
      missingCredentials: [],
      statusCheckIntervalMs: 40,
      roleSpawner: (role) => {
        spawns.push(role);
        return createMockChild().child;
      },
    });

    await supervisor.start();
    await waitFor(() => spawns.length === 2, 2000, "both roles spawn after boot reconciliation");
    await waitFor(async () => !(await stateManager.load()).quotaPaused, 1000, "quotaPaused cleared");
    assert.equal(supervisor.status, "ready");
    await supervisor.shutdown("SIGTERM");
  });

  it("does not hot-loop when a resumed turn pauses again on exit 6 without a reset hint", async () => {
    const kimiDir = await prepareOAuth(tmpDir);
    const invocationLog = path.join(tmpDir, "kimi-invocations.jsonl");
    const mockKimi = path.join(tmpDir, "kimi-repeat-pause");
    await writeFile(
      mockKimi,
      `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
const resumed = args.includes("-S");
const prompt = args[args.indexOf("-p") + 1] || "";
const sid = resumed ? args[args.indexOf("-S") + 1] : "session_repeat_1";
fs.appendFileSync(process.env.Q2_INV_LOG, JSON.stringify({ at: Date.now(), resumed, prompt }) + "\\n");
if (prompt.includes("next delivery cycle")) {
  console.log(JSON.stringify({ role: "assistant", content: "tdm done [GOAL_COMPLETED]" }));
  console.log(JSON.stringify({ role: "meta", type: "session.resume_hint", session_id: sid }));
  process.exit(0);
}
if (!resumed) {
  console.log(JSON.stringify({ role: "meta", type: "quota.pause", reset_after_seconds: 0.7 }));
  console.log(JSON.stringify({ role: "meta", type: "session.resume_hint", session_id: sid }));
  process.exit(0);
}
process.exit(6);
`,
      { mode: 0o755 },
    );
    await chmod(mockKimi, 0o755);

    const stateManager = createStateManager(tmpDir);
    const st = await stateManager.load();
    st.kimiOAuthReady = true;
    await stateManager.save(st);
    await stateManager.saveSession(session({ role: "delivery-manager", status: "completed" }));

    const savedEnv = { KIMI_BIN: process.env.KIMI_BIN, Q2_INV_LOG: process.env.Q2_INV_LOG };
    process.env.KIMI_BIN = mockKimi;
    process.env.Q2_INV_LOG = invocationLog;
    let supervisor: Supervisor | undefined;
    try {
      supervisor = makeSupervisor({
        cfg: { ...baseCfg, stateDir: tmpDir, kimiCodeHome: kimiDir },
        stateManager,
        lock: await createLocker().acquire(tmpDir),
        quotaMonitor: createQuotaMonitor(
          async () => {
            const s = await stateManager.load();
            if (!s.quotaPaused) return true;
            return isQuotaResetDue(s.quotaResetAt, new Date());
          },
          {
            minIntervalSeconds: 0,
            onResume: async () => {
              await updateState(stateManager, (s) => {
                s.quotaPaused = false;
                s.quotaResetAt = null;
              });
              for (const sess of await stateManager.scanSessions()) {
                if (sess.status === "paused") {
                  sess.status = "running";
                  sess.quotaResetAt = null;
                  await stateManager.saveSession(sess);
                }
              }
            },
          },
        ),
        kimiOAuth: createKimiOAuthManager(kimiDir),
        credentialsPresent: true,
        missingCredentials: [],
        statusCheckIntervalMs: 40,
        roleRestartBaseMs: 40,
      });
      await supervisor.start();
      await new Promise((r) => setTimeout(r, 1800));
      const finalState = await stateManager.load();
      const invocations = (await readFile(invocationLog, "utf8"))
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((l) => JSON.parse(l) as { resumed: boolean; prompt: string })
        .filter((c) => !c.prompt.includes("next delivery cycle"));
      assert.equal(invocations.length, 2, `expected 1 initial + 1 resumed Lead turn, got ${invocations.length}`);
      assert.equal(finalState.quotaPaused, true);
      assert.ok(
        Date.parse(finalState.quotaResetAt ?? "") > Date.now() + 60_000,
        `re-pause must use a future reset window, got ${finalState.quotaResetAt}`,
      );
      const lead = newestSessionForRole(await stateManager.scanSessions(), "technical-lead");
      assert.equal(lead?.status, "paused");
      assert.equal(lead?.quotaResetAt, null);
    } finally {
      if (supervisor) await supervisor.shutdown("SIGTERM");
      if (savedEnv.KIMI_BIN === undefined) delete process.env.KIMI_BIN;
      else process.env.KIMI_BIN = savedEnv.KIMI_BIN;
      if (savedEnv.Q2_INV_LOG === undefined) delete process.env.Q2_INV_LOG;
      else process.env.Q2_INV_LOG = savedEnv.Q2_INV_LOG;
    }
  });

  it("does not spawn a duplicate role while a prior in-flight turn process is still alive", async () => {
    const kimiDir = await prepareOAuth(tmpDir);
    const stateManager = createStateManager(tmpDir);
    // A live process whose cmdline contains "kimi" simulates an in-flight turn
    // whose parent supervisor was killed before the turn finished.
    const liveTurn = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)", "kimi-live-probe"], {
      stdio: "ignore",
    });
    try {
      await waitFor(() => liveTurn.pid !== undefined, 1000, "live turn pid");
      const now = new Date().toISOString();
      await stateManager.saveSession({
        sessionId: "session_inflight_lead",
        role: "technical-lead",
        branch: "feat/technical-lead",
        worktreePath: path.join(tmpDir, "worktrees", "technical-lead"),
        startedAt: now,
        lastHeartbeatAt: new Date(Date.now() - 120_000).toISOString(),
        status: "running",
        pid: liveTurn.pid,
        bootId: "prior-boot",
      } as SessionState);

      const spawns: string[] = [];
      const supervisor = makeSupervisor({
        cfg: { ...baseCfg, stateDir: tmpDir, kimiCodeHome: kimiDir },
        stateManager,
        lock: await createLocker().acquire(tmpDir),
        quotaMonitor: createQuotaMonitor(async () => true, { minIntervalSeconds: 0 }),
        kimiOAuth: createKimiOAuthManager(kimiDir),
        credentialsPresent: true,
        missingCredentials: [],
        statusCheckIntervalMs: 40,
        roleSpawner: (role) => {
          spawns.push(role);
          return createMockChild().child;
        },
      });
      await supervisor.start();
      await new Promise((r) => setTimeout(r, 150));
      assert.deepEqual(spawns, ["delivery-manager"], "must not spawn duplicate for live in-flight Lead turn");
      await supervisor.shutdown("SIGTERM");
    } finally {
      liveTurn.kill("SIGKILL");
      await new Promise((r) => liveTurn.once("exit", r));
    }
  });

  it("resets stale persisted larkConsumerReady on boot before the new consumer is ready", async () => {
    const kimiDir = await prepareOAuth(tmpDir);
    const stateManager = createStateManager(tmpDir);
    const st = await stateManager.load();
    st.larkConfigured = true;
    st.larkConsumerReady = true;
    await stateManager.save(st);
    for (const role of ["technical-lead", "delivery-manager"]) {
      await stateManager.saveSession(session({ role, status: "completed" }));
    }
    const larkBin = path.join(tmpDir, "lark-slow");
    await writeFile(
      larkBin,
      `#!/usr/bin/env node
setTimeout(() => console.error("[event] ready event_key=im.message.receive_v1"), 500);
setInterval(() => {}, 1000);
`,
      { mode: 0o755 },
    );
    await chmod(larkBin, 0o755);
    process.env.LARK_APP_SECRET = "larksecretvalue0123456789abcdefgh";
    try {
      const supervisor = makeSupervisor({
        cfg: {
          ...baseCfg,
          stateDir: tmpDir,
          kimiCodeHome: kimiDir,
          larkAppId: "cli_test",
          larkAllowlistChatIds: new Set(["oc_ba42c7c2ea968a629ee06fdb19fcf914"]),
        },
        stateManager,
        lock: await createLocker().acquire(tmpDir),
        quotaMonitor: createQuotaMonitor(async () => true, { minIntervalSeconds: 0 }),
        kimiOAuth: createKimiOAuthManager(kimiDir),
        credentialsPresent: true,
        missingCredentials: [],
        larkBin,
        roleSpawner: () => createMockChild().child,
      });
      await supervisor.start();
      assert.equal(supervisor.getStateSnapshot()?.larkConsumerReady, false);
      assert.notEqual(supervisor.status, "ready");
      await waitFor(() => supervisor.getStateSnapshot()?.larkConsumerReady === true, 2000, "lark ready");
      await supervisor.shutdown("SIGTERM");
    } finally {
      delete process.env.LARK_APP_SECRET;
    }
  });

  it("survives a fast-failing Lark consumer racing a fast status tick without unhandled rejections", async () => {
    const kimiDir = await prepareOAuth(tmpDir);
    const stateManager = createStateManager(tmpDir);
    for (const role of ["technical-lead", "delivery-manager"]) {
      await stateManager.saveSession(session({ role, status: "completed" }));
    }
    const larkBin = path.join(tmpDir, "lark-fail");
    await writeFile(
      larkBin,
      `#!/usr/bin/env node
console.error(JSON.stringify({ ok: false, error: { type: "config", subtype: "invalid_client", hint: "run lark-cli config init --new" } }));
process.exit(3);
`,
      { mode: 0o755 },
    );
    await chmod(larkBin, 0o755);
    const unhandled: unknown[] = [];
    const onUnhandled = (err: unknown): void => {
      unhandled.push(err);
    };
    process.on("unhandledRejection", onUnhandled);
    process.env.LARK_APP_SECRET = "larksecretvalue0123456789abcdefgh";
    try {
      const supervisor = makeSupervisor({
        cfg: {
          ...baseCfg,
          stateDir: tmpDir,
          kimiCodeHome: kimiDir,
          larkAppId: "cli_test",
        },
        stateManager,
        lock: await createLocker().acquire(tmpDir),
        quotaMonitor: createQuotaMonitor(async () => true, { minIntervalSeconds: 0 }),
        kimiOAuth: createKimiOAuthManager(kimiDir),
        credentialsPresent: true,
        missingCredentials: [],
        larkBin,
        larkRetryBaseMs: 5,
        larkRetryCapMs: 10,
        statusCheckIntervalMs: 5,
        roleSpawner: () => createMockChild().child,
      });
      await supervisor.start();
      await new Promise((r) => setTimeout(r, 500));
      await supervisor.shutdown("SIGTERM");
      assert.deepEqual(unhandled, [], `unexpected unhandled rejections: ${unhandled.map(String).join("; ")}`);
      const reloaded = await stateManager.load();
      assert.equal(reloaded.larkConsumerReady, false);
      assert.ok(reloaded.larkError?.includes("invalid_client"));
    } finally {
      process.removeListener("unhandledRejection", onUnhandled);
      delete process.env.LARK_APP_SECRET;
    }
  });

  it("marks Lark messages seen only after stdin handoff, queueing durably while the role is down", async () => {
    const kimiDir = await prepareOAuth(tmpDir);
    const stateManager = createStateManager(tmpDir);
    for (const role of ["technical-lead", "delivery-manager"]) {
      await stateManager.saveSession(session({ role, status: "completed" }));
    }
    const event = {
      type: "im.message.receive_v1",
      message_id: "om_during_downtime",
      chat_id: "oc_ba42c7c2ea968a629ee06fdb19fcf914",
      chat_type: "group",
      sender_id: "ou_b4e5e30c9ad1131706598c71c1c25013",
      sender_type: "user",
      content: "TDM: status while role is down?",
    };
    const triggerFile = path.join(tmpDir, "emit-lark");
    const larkBin = path.join(tmpDir, "lark-events");
    await writeFile(
      larkBin,
      `#!/usr/bin/env node
const fs = require("node:fs");
console.error("[event] ready event_key=im.message.receive_v1");
const timer = setInterval(() => {
  if (fs.existsSync(process.env.Q2_LARK_TRIGGER)) {
    clearInterval(timer);
    const line = ${JSON.stringify(JSON.stringify(event))} + "\\n";
    process.stdout.write(line + line);
  }
}, 10);
setInterval(() => {}, 1000);
`,
      { mode: 0o755 },
    );
    await chmod(larkBin, 0o755);

    let leadMock: MockChild | null = null;
    let leadPrompts: string[] = [];
    process.env.LARK_APP_SECRET = "larksecretvalue0123456789abcdefgh";
    process.env.Q2_LARK_TRIGGER = triggerFile;
    try {
      const supervisor = makeSupervisor({
        cfg: {
          ...baseCfg,
          stateDir: tmpDir,
          kimiCodeHome: kimiDir,
          larkAppId: "cli_test",
          larkAllowlistChatIds: new Set(["oc_ba42c7c2ea968a629ee06fdb19fcf914"]),
        },
        stateManager,
        lock: await createLocker().acquire(tmpDir),
        quotaMonitor: createQuotaMonitor(async () => true, { minIntervalSeconds: 0 }),
        kimiOAuth: createKimiOAuthManager(kimiDir),
        credentialsPresent: true,
        missingCredentials: [],
        larkBin,
        statusCheckIntervalMs: 40,
        roleRestartBaseMs: 60000,
        roleSpawner: (role) => {
          const mock = createMockChild();
          if (role === "technical-lead") {
            leadMock = mock;
            mock.stdin.on("data", (d: Buffer) => leadPrompts.push(d.toString("utf8")));
          }
          return mock.child;
        },
      });
      await supervisor.start();
      await waitFor(() => leadMock !== null, 1000, "initial lead spawn");
      await waitFor(
        () => supervisor.getStateSnapshot()?.larkConsumerReady === true,
        2000,
        "lark consumer ready",
      );
      // Crash Lead into a 60s backoff, then deliver the Lark event twice in one chunk.
      (leadMock as MockChild | null)!.exit(1);
      await new Promise((r) => setTimeout(r, 60));
      await writeFile(triggerFile, "go");
      await new Promise((r) => setTimeout(r, 150));

      const whileDown = await stateManager.load();
      assert.equal(
        whileDown.larkSeenMessageIds.includes("om_during_downtime"),
        false,
        "message must NOT be marked seen while target role is unavailable",
      );

      // Reboot the supervisor over the same volume: the durable queue must be
      // handed off to the recovered Lead exactly once, then marked seen.
      await supervisor.shutdown("SIGTERM");
      leadPrompts = [];
      const sup2 = makeSupervisor({
        cfg: {
          ...baseCfg,
          stateDir: tmpDir,
          kimiCodeHome: kimiDir,
          larkAppId: "cli_test",
          larkAllowlistChatIds: new Set(["oc_ba42c7c2ea968a629ee06fdb19fcf914"]),
        },
        stateManager,
        lock: await createLocker().acquire(tmpDir),
        quotaMonitor: createQuotaMonitor(async () => true, { minIntervalSeconds: 0 }),
        kimiOAuth: createKimiOAuthManager(kimiDir),
        credentialsPresent: true,
        missingCredentials: [],
        larkBin,
        statusCheckIntervalMs: 40,
        roleSpawner: (role) => {
          const mock = createMockChild();
          if (role === "technical-lead") {
            leadMock = mock;
            mock.stdin.on("data", (d: Buffer) => leadPrompts.push(d.toString("utf8")));
          }
          return mock.child;
        },
      });
      await sup2.start();
      await waitFor(
        async () => (await stateManager.load()).larkSeenMessageIds.includes("om_during_downtime"),
        2000,
        "message marked seen only after successful handoff",
      );
      await new Promise((r) => setTimeout(r, 100));
      const afterHandoff = await stateManager.load();
      assert.equal(leadPrompts.length, 1, `expected exactly one handoff, got ${leadPrompts.length}`);
      assert.deepEqual(afterHandoff.larkSeenMessageIds, ["om_during_downtime"]);
      assert.deepEqual(
        (afterHandoff as { larkPendingPrompts?: unknown[] }).larkPendingPrompts ?? [],
        [],
      );
      await sup2.shutdown("SIGTERM");
    } finally {
      delete process.env.LARK_APP_SECRET;
      delete process.env.Q2_LARK_TRIGGER;
    }
  });

  it("routes a duplicate message_id in one chunk exactly once without unhandled rejections", async () => {
    const kimiDir = await prepareOAuth(tmpDir);
    const stateManager = createStateManager(tmpDir);
    for (const role of ["technical-lead", "delivery-manager"]) {
      await stateManager.saveSession(session({ role, status: "completed" }));
    }
    const event = {
      type: "im.message.receive_v1",
      message_id: "om_dup_chunk",
      chat_id: "oc_ba42c7c2ea968a629ee06fdb19fcf914",
      chat_type: "group",
      sender_id: "ou_b4e5e30c9ad1131706598c71c1c25013",
      sender_type: "user",
      content: "TDM: dedupe me",
    };
    const larkBin = path.join(tmpDir, "lark-dup");
    await writeFile(
      larkBin,
      `#!/usr/bin/env node
console.error("[event] ready event_key=im.message.receive_v1");
const line = ${JSON.stringify(JSON.stringify(event))} + "\\n";
process.stdout.write(line + line);
setInterval(() => {}, 1000);
`,
      { mode: 0o755 },
    );
    await chmod(larkBin, 0o755);
    const written: string[] = [];
    const unhandled: unknown[] = [];
    const onUnhandled = (err: unknown): void => {
      unhandled.push(err);
    };
    process.on("unhandledRejection", onUnhandled);
    process.env.LARK_APP_SECRET = "larksecretvalue0123456789abcdefgh";
    try {
      const supervisor = makeSupervisor({
        cfg: {
          ...baseCfg,
          stateDir: tmpDir,
          kimiCodeHome: kimiDir,
          larkAppId: "cli_test",
          larkAllowlistChatIds: new Set(["oc_ba42c7c2ea968a629ee06fdb19fcf914"]),
        },
        stateManager,
        lock: await createLocker().acquire(tmpDir),
        quotaMonitor: createQuotaMonitor(async () => true, { minIntervalSeconds: 0 }),
        kimiOAuth: createKimiOAuthManager(kimiDir),
        credentialsPresent: true,
        missingCredentials: [],
        larkBin,
        statusCheckIntervalMs: 20,
        roleSpawner: () => {
          const mock = createMockChild();
          mock.stdin.on("data", (d: Buffer) => written.push(d.toString("utf8")));
          return mock.child;
        },
      });
      await supervisor.start();
      await waitFor(
        async () => (await stateManager.load()).larkSeenMessageIds.includes("om_dup_chunk"),
        2000,
        "dedup message marked seen",
      );
      await new Promise((r) => setTimeout(r, 100));
      await supervisor.shutdown("SIGTERM");
      assert.deepEqual(unhandled, []);
      assert.equal(written.length, 1, `duplicate event routed ${written.length} times`);
      assert.deepEqual((await stateManager.load()).larkSeenMessageIds, ["om_dup_chunk"]);
    } finally {
      process.removeListener("unhandledRejection", onUnhandled);
      delete process.env.LARK_APP_SECRET;
    }
  });
});
