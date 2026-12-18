import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import * as runnerModule from "../src/roles/runner.js";
import type { KimiRunResult } from "../src/kimi.js";

async function createMockKimi(tmpDir: string): Promise<string> {
  const script = path.join(tmpDir, "kimi");
  const body = `#!/usr/bin/env node
const args = process.argv.slice(2);
let sessionId = process.env.Q2_ROLE ? \`session_\${process.env.Q2_ROLE}_\${Date.now()}\` : "session_test";
let prompt = "";
for (let i = 0; i < args.length; i++) {
  if (args[i] === "-S" || args[i] === "--session") {
    sessionId = args[i + 1];
    i++;
  } else if (args[i] === "-p" || args[i] === "--prompt") {
    prompt = args[i + 1] ?? "";
    i++;
  }
}
if (process.env.Q2_ARGV_LOG) {
  require("node:fs").appendFileSync(process.env.Q2_ARGV_LOG, JSON.stringify({ args }) + "\\n");
}
if (process.env.Q2_MOCK_MISSING_SESSION && sessionId === process.env.Q2_MOCK_MISSING_SESSION && args.includes("-S")) {
  console.error(JSON.stringify({ error: { type: "session_not_found", message: "session not found" } }));
  process.exit(1);
}
if (process.env.Q2_MOCK_RESUME_ID) {
  sessionId = process.env.Q2_MOCK_RESUME_ID;
}
if (process.env.Q2_MOCK_COMPLETE === "1") {
  console.log(JSON.stringify({ role: "assistant", content: "cycle complete [GOAL_COMPLETED]" }));
} else if (prompt.includes("Q2_TEST_QUOTA")) {
  console.log(JSON.stringify({ role: "assistant", content: "quota hit" }));
  console.log(JSON.stringify({ role: "meta", type: "quota.pause", content: "Quota exhausted" }));
} else if (prompt.includes("Q2_TEST_COMPLETE")) {
  console.log(JSON.stringify({ role: "assistant", content: "goal complete [GOAL_COMPLETED]" }));
} else {
  console.log(JSON.stringify({ role: "assistant", content: "working" }));
}
console.log(JSON.stringify({ role: "meta", type: "session.resume_hint", session_id: sessionId }));
process.exit(0);
`;
  await writeFile(script, body, { mode: 0o755 });
  await chmod(script, 0o755);
  return script;
}

function spawnRole(tmpDir: string, role: string, kimiBin: string, extraEnv: NodeJS.ProcessEnv = {}): ChildProcess {
  return spawn(process.execPath, ["dist/src/roles/index.js", role], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      KIMI_BIN: kimiBin,
      Q2_STATE_DIR: tmpDir,
      Q2_REPOSITORY: "shand-j/q2",
      KIMI_CODE_HOME: path.join(tmpDir, "kimi"),
      XDG_CONFIG_HOME: path.join(tmpDir, "config"),
      KIMI_DISABLE_TELEMETRY: "1",
      Q2_ROLE: role,
      GITHUB_APP_ID: "",
      GITHUB_APP_INSTALLATION_ID: "",
      GITHUB_APP_PRIVATE_KEY: "",
      ...extraEnv,
    },
    stdio: ["pipe", "pipe", "pipe"],
  });
}

function killIfRunning(child: ChildProcess): void {
  if (child.exitCode === null && child.signalCode === null) {
    try {
      child.kill("SIGKILL");
    } catch {
      // already exited
    }
  }
}

function collect(child: ChildProcess): {
  stdout: string[];
  stderr: string[];
  exit: Promise<{ code: number | null; signal: string | null }>;
} {
  const stdout: string[] = [];
  const stderr: string[] = [];
  child.stdout?.on("data", (chunk: Buffer) => {
    for (const line of chunk.toString("utf8").split("\n")) {
      if (line.trim()) stdout.push(line.trim());
    }
  });
  child.stderr?.on("data", (chunk: Buffer) => {
    for (const line of chunk.toString("utf8").split("\n")) {
      if (line.trim()) stderr.push(line.trim());
    }
  });
  const exit = new Promise<{ code: number | null; signal: string | null }>((resolve) => {
    child.once("exit", (code, signal) => {
      resolve({ code, signal });
    });
  });
  return { stdout, stderr, exit };
}

async function waitForSessionFile(tmpDir: string, timeoutMs = 5000): Promise<void> {
  const sessionFile = path.join(tmpDir, "orchestrator", "sessions");
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const files = await readdir(sessionFile);
      if (files.length > 0) return;
    } catch {
      // directory may not exist yet
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error("session file was not written in time");
}

async function seedSession(
  tmpDir: string,
  session: Record<string, unknown>,
): Promise<void> {
  const sessionsDir = path.join(tmpDir, "orchestrator", "sessions");
  await mkdir(sessionsDir, { recursive: true });
  await writeFile(
    path.join(sessionsDir, `${session.sessionId}.json`),
    JSON.stringify(session, null, 2),
  );
}

describe("role runner", () => {
  it("starts a real Kimi session and emits role.started", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-runner-"));
    const kimiBin = await createMockKimi(tmpDir);
    const child = spawnRole(tmpDir, "technical-lead", kimiBin);
    const collected = collect(child);
    // Wait for role.started as evidence the full boot sequence completed.
    const deadline = Date.now() + 5000;
    let startedSeen = false;
    while (Date.now() < deadline) {
      if (collected.stdout.some((line) => line.includes('"type":"role.started"'))) {
        startedSeen = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(startedSeen, `expected role.started before shutdown, got ${collected.stdout.join("\n")}`);
    child.kill("SIGTERM");
    await collected.exit;
    const started = collected.stdout.find((line) => line.includes('"type":"role.started"'));
    assert.ok(started);
    const sessionsDir = path.join(tmpDir, "orchestrator", "sessions");
    const files = await readdir(sessionsDir);
    assert.ok(files.length > 0, "expected a persisted session file");
    const sessionState = JSON.parse(await readFile(path.join(sessionsDir, files[0]!), "utf8"));
    assert.equal(sessionState.role, "technical-lead");
    assert.equal(sessionState.status, "running");
    await rm(tmpDir, { recursive: true, force: true });
  });

  it("completes the goal on [GOAL_COMPLETED] and exits 0", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-runner-"));
    const kimiBin = await createMockKimi(tmpDir);
    const child = spawnRole(tmpDir, "delivery-manager", kimiBin);
    const collected = collect(child);
    child.stdin?.write(JSON.stringify({ type: "prompt", content: "Q2_TEST_COMPLETE" }) + "\n");
    child.stdin?.end();
    const result = await collected.exit;
    assert.equal(result.code, 0);
    const completed = collected.stdout.find((line) => line.includes('"type":"role.completed"'));
    assert.ok(completed);
    await rm(tmpDir, { recursive: true, force: true });
  });

  it("pauses on the structured quota signal and exits non-zero", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-runner-"));
    const kimiBin = await createMockKimi(tmpDir);
    const child = spawnRole(tmpDir, "technical-lead", kimiBin);
    const collected = collect(child);
    child.stdin?.write(JSON.stringify({ type: "prompt", content: "Q2_TEST_QUOTA" }) + "\n");
    child.stdin?.end();
    const result = await collected.exit;
    assert.notEqual(result.code, 0);
    const paused = collected.stderr.find((line) => line.includes('"type":"role.paused"'));
    assert.ok(paused);
    await rm(tmpDir, { recursive: true, force: true });
  });

  it("resumes the persisted paused session with -S instead of creating a duplicate", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-runner-"));
    const kimiBin = await createMockKimi(tmpDir);
    const argvLog = path.join(tmpDir, "argv.jsonl");
    const seeded = {
      sessionId: "session_paused_0001",
      role: "technical-lead",
      branch: "feat/technical-lead",
      worktreePath: path.join(tmpDir, "worktrees", "technical-lead"),
      startedAt: "2026-12-16T20:00:00.000Z",
      lastHeartbeatAt: "2026-12-16T22:00:00.000Z",
      status: "paused",
      quotaResetAt: "2026-12-17T03:00:00.000Z",
    };
    await seedSession(tmpDir, seeded);

    const child = spawnRole(tmpDir, "technical-lead", kimiBin, { Q2_ARGV_LOG: argvLog });
    const collected = collect(child);
    // Wait until the resumed session is established and persisted before
    // signalling shutdown, so the test never races the initial Kimi turn.
    const deadline = Date.now() + 5000;
    let started = false;
    while (Date.now() < deadline) {
      if (collected.stdout.some((line) => line.includes('"type":"role.started"'))) {
        started = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 30));
    }
    assert.ok(started, "runner must establish the resumed session before shutdown");
    child.kill("SIGTERM");
    await collected.exit;

    const invocations = (await readFile(argvLog, "utf8"))
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line) as { args: string[] });
    assert.equal(invocations.length, 1, "runner must invoke kimi exactly once");
    const args = invocations[0]!.args;
    const sIdx = args.indexOf("-S");
    assert.notEqual(sIdx, -1, `expected -S in argv, got ${args.join(" ")}`);
    assert.equal(args[sIdx + 1], "session_paused_0001");

    const sessionsDir = path.join(tmpDir, "orchestrator", "sessions");
    const files = await readdir(sessionsDir);
    assert.deepEqual(files.sort(), ["session_paused_0001.json"], "no duplicate session files");
    const sessionState = JSON.parse(
      await readFile(path.join(sessionsDir, "session_paused_0001.json"), "utf8"),
    );
    assert.equal(sessionState.sessionId, "session_paused_0001");
    assert.equal(sessionState.status, "running");
    assert.equal(sessionState.startedAt, seeded.startedAt, "resume preserves original start time");
    await rm(tmpDir, { recursive: true, force: true });
  });

  it("starts a new delivery cycle by resuming a completed persisted session with -S", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-runner-"));
    try {
      const kimiBin = await createMockKimi(tmpDir);
      const argvLog = path.join(tmpDir, "argv.jsonl");
      await seedSession(tmpDir, {
        sessionId: "session_done_0001",
        role: "delivery-manager",
        branch: "feat/delivery-manager",
        worktreePath: path.join(tmpDir, "worktrees", "delivery-manager"),
        startedAt: "2026-12-16T20:00:00.000Z",
        lastHeartbeatAt: "2026-12-16T23:00:00.000Z",
        status: "completed",
      });

      const child = spawnRole(tmpDir, "delivery-manager", kimiBin, {
        Q2_ARGV_LOG: argvLog,
        Q2_MOCK_RESUME_ID: "session_done_0001",
        Q2_MOCK_COMPLETE: "1",
      });
      const collected = collect(child);
      const result = await collected.exit;
      assert.equal(result.code, 0, collected.stderr.join("\n"));
      const completed = collected.stdout.find((line) => line.includes('"type":"role.completed"'));
      assert.ok(completed, `expected role.completed, got ${collected.stdout.join(" ")}`);
      assert.equal(JSON.parse(completed).resumed, true);

      const invocations = (await readFile(argvLog, "utf8"))
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as { args: string[] });
      assert.equal(invocations.length, 1);
      const args = invocations[0]!.args;
      const sIdx = args.indexOf("-S");
      assert.notEqual(sIdx, -1, `expected -S in argv, got ${args.join(" ")}`);
      assert.equal(args[sIdx + 1], "session_done_0001");
      const prompt = args[args.indexOf("-p") + 1]!;
      assert.match(prompt, /next delivery cycle/);
      assert.match(prompt, /Delivery Manager/);

      const sessionsDir = path.join(tmpDir, "orchestrator", "sessions");
      assert.deepEqual(await readdir(sessionsDir), ["session_done_0001.json"]);
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("persists running session state with pid/bootId before the initial turn finishes and heartbeats", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-runner-"));
    let child: ChildProcess | undefined;
    try {
      const mockKimi = path.join(tmpDir, "kimi-slow");
      await writeFile(
        mockKimi,
        `#!/usr/bin/env node
setTimeout(() => {
  console.log(JSON.stringify({ role: "assistant", content: "still working" }));
  console.log(JSON.stringify({ role: "meta", type: "session.resume_hint", session_id: "session_slow_1" }));
}, 700);
`,
        { mode: 0o755 },
      );
      await chmod(mockKimi, 0o755);

      child = spawnRole(tmpDir, "technical-lead", mockKimi, {
        Q2_SUPERVISOR_BOOT_ID: "boot-test-123",
      });
      const collected = collect(child);
      // Wait well before the 700ms turn ends: a running session record must exist.
      await new Promise((r) => setTimeout(r, 300));
      const sessionsDir = path.join(tmpDir, "orchestrator", "sessions");
      const files = await readdir(sessionsDir);
      assert.ok(files.length > 0, "running session record must be persisted before turn exit");
      const midTurn = JSON.parse(
        await readFile(path.join(sessionsDir, files[0]!), "utf8"),
      ) as Record<string, unknown>;
      assert.equal(midTurn.status, "running");
      assert.equal(typeof midTurn.pid, "number", "running record must include the kimi child pid");
      assert.equal(midTurn.bootId, "boot-test-123");
      const firstHeartbeat = Date.parse(midTurn.lastHeartbeatAt as string);

      await new Promise((r) => setTimeout(r, 450));
      const filesAfter = await readdir(sessionsDir);
      const latest = JSON.parse(
        await readFile(path.join(sessionsDir, filesAfter[0]!), "utf8"),
      ) as Record<string, unknown>;
      assert.ok(Date.parse(latest.lastHeartbeatAt as string) >= firstHeartbeat);

      child.kill("SIGTERM");
      await collected.exit;
    } finally {
      if (child) killIfRunning(child);
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  for (const mode of ["real-cli", "exit6"] as const) {
    it(`persists paused session state when quota exhausts with no resume hint (${mode})`, async () => {
      const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-runner-"));
      let child: ChildProcess | undefined;
      try {
        const mockKimi = path.join(tmpDir, `kimi-${mode}`);
        await writeFile(
          mockKimi,
          mode === "real-cli"
            ? `#!/usr/bin/env node
console.log(JSON.stringify({ role: "meta", type: "turn.step.retrying", failed_attempt: 1, next_attempt: 2, max_attempts: 3, delay_ms: 1000, error_name: "APIProviderQuotaExhaustedError", error_message: "exceeded_current_quota_error: quota exhausted", status_code: 429 }));
console.error("error: failed to run prompt: provider.api_error: exceeded_current_quota_error: quota exhausted");
process.exit(1);
`
            : `#!/usr/bin/env node
process.exit(6);
`,
          { mode: 0o755 },
        );
        await chmod(mockKimi, 0o755);
        await seedSession(tmpDir, {
          sessionId: "session_prior_known",
          role: "technical-lead",
          branch: "feat/technical-lead",
          worktreePath: path.join(tmpDir, "worktrees", "technical-lead"),
          startedAt: "2026-12-16T20:00:00.000Z",
          lastHeartbeatAt: "2026-12-16T22:00:00.000Z",
          status: "paused",
          quotaResetAt: "2026-12-17T03:00:00.000Z",
        });

        child = spawnRole(tmpDir, "technical-lead", mockKimi);
        const collected = collect(child);
        const result = await collected.exit;
        assert.notEqual(result.code, 0);
        assert.ok(
          collected.stderr.some((l) => l.includes('"type":"role.paused"')),
          `expected role.paused, got ${collected.stderr.join("\n")}`,
        );
        const sessionsDir = path.join(tmpDir, "orchestrator", "sessions");
        assert.deepEqual(await readdir(sessionsDir), ["session_prior_known.json"]);
        const saved = JSON.parse(
          await readFile(path.join(sessionsDir, "session_prior_known.json"), "utf8"),
        ) as Record<string, unknown>;
        assert.equal(saved.sessionId, "session_prior_known");
        assert.equal(saved.status, "paused");
        assert.equal(saved.quotaResetAt, null, "stale past quotaResetAt must be cleared");
      } finally {
        if (child) killIfRunning(child);
        await rm(tmpDir, { recursive: true, force: true });
      }
    });
  }

  it("persists a paused record even on a brand-new role with no resume hint", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-runner-"));
    let child: ChildProcess | undefined;
    try {
      const mockKimi = path.join(tmpDir, "kimi-exit6-fresh");
      await writeFile(mockKimi, "#!/usr/bin/env node\nprocess.exit(6);\n", { mode: 0o755 });
      await chmod(mockKimi, 0o755);
      child = spawnRole(tmpDir, "delivery-manager", mockKimi);
      const collected = collect(child);
      const result = await collected.exit;
      assert.notEqual(result.code, 0);
      assert.ok(collected.stderr.some((l) => l.includes('"type":"role.paused"')));
      const sessionsDir = path.join(tmpDir, "orchestrator", "sessions");
      const files = await readdir(sessionsDir);
      assert.equal(files.length, 1, "paused record must be persisted even without a resume hint");
      const saved = JSON.parse(await readFile(path.join(sessionsDir, files[0]!), "utf8")) as Record<string, unknown>;
      assert.equal(saved.status, "paused");
    } finally {
      if (child) killIfRunning(child);
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("drains stdin prompts queued during a turn that completes with [GOAL_COMPLETED]", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-runner-"));
    let child: ChildProcess | undefined;
    try {
      const argvLog = path.join(tmpDir, "argv.jsonl");
      const mockKimi = path.join(tmpDir, "kimi-queued");
      await writeFile(
        mockKimi,
        `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
fs.appendFileSync(process.env.Q2_ARGV_LOG, JSON.stringify({ args }) + "\\n");
const prompt = args[args.indexOf("-p") + 1] || "";
const sid = args.includes("-S") ? args[args.indexOf("-S") + 1] : "session_queued_1";
if (prompt.includes("FIRST")) {
  setTimeout(() => {
    console.log(JSON.stringify({ role: "assistant", content: "first done [GOAL_COMPLETED]" }));
    console.log(JSON.stringify({ role: "meta", type: "session.resume_hint", session_id: sid }));
    process.exit(0);
  }, 150);
} else {
  console.log(JSON.stringify({ role: "assistant", content: "second done [GOAL_COMPLETED]" }));
  console.log(JSON.stringify({ role: "meta", type: "session.resume_hint", session_id: sid }));
  process.exit(0);
}
`,
        { mode: 0o755 },
      );
      await chmod(mockKimi, 0o755);
      child = spawnRole(tmpDir, "technical-lead", mockKimi, { Q2_ARGV_LOG: argvLog });
      const collected = collect(child);
      child.stdin?.write(JSON.stringify({ type: "prompt", content: "SECOND_QUEUED" }) + "\n");
      child.stdin?.end();
      const result = await collected.exit;
      assert.equal(result.code, 0, collected.stderr.join("\n"));
      const invocations = (await readFile(argvLog, "utf8")).trim().split("\n").map((l) => JSON.parse(l));
      assert.equal(invocations.length, 2, "queued prompt must run instead of being dropped on completion");
      const completedEvents = collected.stdout.filter((l) => l.includes('"type":"role.completed"'));
      assert.equal(completedEvents.length, 1, "role.completed emitted once after queue drains");
    } finally {
      if (child) killIfRunning(child);
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("does not pause the fleet when a transient 429 retry recovers with exit 0 (R2-1)", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-runner-"));
    let child: ChildProcess | undefined;
    try {
      const mockKimi = path.join(tmpDir, "kimi-429-recovered");
      await writeFile(
        mockKimi,
        `#!/usr/bin/env node
console.log(JSON.stringify({ role: "meta", type: "turn.step.retrying", failed_attempt: 1, next_attempt: 2, max_attempts: 3, delay_ms: 500, error_name: "APIProviderRateLimitError", error_message: "provider.rate_limit: 429 rate limit reached for requests, retrying", status_code: 429 }));
console.log(JSON.stringify({ role: "assistant", content: "Completed successfully after one transient retry." }));
console.log(JSON.stringify({ role: "meta", type: "session.resume_hint", session_id: "session_recovered_429" }));
process.exit(0);
`,
        { mode: 0o755 },
      );
      await chmod(mockKimi, 0o755);
      child = spawnRole(tmpDir, "technical-lead", mockKimi);
      const collected = collect(child);
      child.stdin?.end();
      const result = await collected.exit;
      assert.equal(result.code, 0, collected.stderr.join("\n"));
      assert.equal(
        collected.stderr.some((l) => l.includes('"type":"role.paused"')),
        false,
        "recovered transient 429 must not emit role.paused",
      );
      assert.ok(collected.stdout.some((l) => l.includes('"type":"role.started"')));
      const sessionsDir = path.join(tmpDir, "orchestrator", "sessions");
      assert.deepEqual(await readdir(sessionsDir), ["session_recovered_429.json"]);
      const saved = JSON.parse(
        await readFile(path.join(sessionsDir, "session_recovered_429.json"), "utf8"),
      ) as Record<string, unknown>;
      assert.equal(saved.status, "running");
      assert.equal(saved.quotaResetAt, null);
    } finally {
      if (child) killIfRunning(child);
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("pauses when a quota-exhaustion retry event fails with exit 1 and no resume hint (R2-1 control)", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-runner-"));
    let child: ChildProcess | undefined;
    try {
      const mockKimi = path.join(tmpDir, "kimi-quota-retry-fail");
      await writeFile(
        mockKimi,
        `#!/usr/bin/env node
console.log(JSON.stringify({ role: "meta", type: "turn.step.retrying", failed_attempt: 1, next_attempt: 2, max_attempts: 3, delay_ms: 500, error_name: "APIProviderQuotaExhaustedError", error_message: "exceeded_current_quota_error: quota exhausted", status_code: 429 }));
process.exit(1);
`,
        { mode: 0o755 },
      );
      await chmod(mockKimi, 0o755);
      child = spawnRole(tmpDir, "technical-lead", mockKimi);
      const collected = collect(child);
      const result = await collected.exit;
      assert.equal(result.code, 1);
      assert.ok(collected.stderr.some((l) => l.includes('"type":"role.paused"')));
      const sessionsDir = path.join(tmpDir, "orchestrator", "sessions");
      const files = await readdir(sessionsDir);
      const saved = JSON.parse(await readFile(path.join(sessionsDir, files[0]!), "utf8")) as Record<string, unknown>;
      assert.equal(saved.status, "paused");
    } finally {
      if (child) killIfRunning(child);
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("deriveStatus never lets a retry-only observation override exitCode 0", () => {
    const deriveStatus = (runnerModule as unknown as {
      deriveStatus?: (result: KimiRunResult) => string;
    }).deriveStatus;
    assert.equal(typeof deriveStatus, "function", "runner must export deriveStatus");
    const base: KimiRunResult = {
      sessionId: "session_recovered_429",
      finalContent: "done",
      quotaPaused: false,
      quotaResetAt: null,
      exitCode: 0,
      signal: null,
      failed: false,
    };
    assert.equal(deriveStatus!(base), "running");
    assert.equal(deriveStatus!({ ...base, finalContent: "done [GOAL_COMPLETED]" }), "completed");
    // Explicit terminal quota.pause meta event with exit 0 still pauses.
    assert.equal(deriveStatus!({ ...base, quotaPaused: true }), "paused");
    assert.equal(deriveStatus!({ ...base, exitCode: 1, failed: true, quotaPaused: true }), "paused");
    assert.equal(deriveStatus!({ ...base, exitCode: 1, failed: true, quotaPaused: false }), "failed");
  });

  it("falls back to a controlled new mission when a completed session cannot be resumed", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-runner-"));
    try {
      const kimiBin = await createMockKimi(tmpDir);
      const argvLog = path.join(tmpDir, "argv.jsonl");
      await seedSession(tmpDir, {
        sessionId: "session_gone_0001",
        role: "technical-lead",
        branch: "feat/technical-lead",
        worktreePath: path.join(tmpDir, "worktrees", "technical-lead"),
        startedAt: "2026-12-16T20:00:00.000Z",
        lastHeartbeatAt: "2026-12-16T23:00:00.000Z",
        status: "completed",
      });

      const child = spawnRole(tmpDir, "technical-lead", kimiBin, {
        Q2_ARGV_LOG: argvLog,
        Q2_MOCK_MISSING_SESSION: "session_gone_0001",
      });
      const collected = collect(child);
      const deadline = Date.now() + 5000;
      while (Date.now() < deadline) {
        if (collected.stdout.some((line) => line.includes('"type":"role.started"'))) break;
        await new Promise((r) => setTimeout(r, 30));
      }
      child.kill("SIGTERM");
      const result = await collected.exit;
      assert.equal(result.code, 0, collected.stderr.join("\n"));

      const started = collected.stdout.find((line) => line.includes('"type":"role.started"'));
      assert.ok(started, `expected role.started, got ${collected.stdout.join(" ")}`);
      assert.equal(JSON.parse(started).resumed, false);

      const invocations = (await readFile(argvLog, "utf8"))
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as { args: string[] });
      assert.equal(invocations.length, 2, "one failed resume + one controlled new mission");
      assert.equal(invocations[0]!.args[invocations[0]!.args.indexOf("-S") + 1], "session_gone_0001");
      assert.equal(invocations[1]!.args.includes("-S"), false, "fallback must start a fresh session");
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });
});
