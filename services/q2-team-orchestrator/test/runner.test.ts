import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import os from "node:os";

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
