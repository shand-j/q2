import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { chmod, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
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
if (prompt.includes("quota")) {
  console.log(JSON.stringify({ role: "assistant", content: "quota hit" }));
  console.log(JSON.stringify({ role: "meta", type: "quota.pause", content: "Quota exhausted" }));
} else if (prompt.includes("complete")) {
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

function spawnRole(tmpDir: string, role: string, kimiBin: string): ChildProcess {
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
    },
    stdio: ["pipe", "pipe", "pipe"],
  });
}

async function collectExit(child: ChildProcess): Promise<{
  stdout: string[];
  stderr: string[];
  code: number | null;
  signal: string | null;
}> {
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
  return new Promise((resolve) => {
    child.once("exit", (code, signal) => {
      resolve({ stdout, stderr, code, signal });
    });
  });
}

describe("role runner", () => {
  it("starts a real Kimi session and emits role.started", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-runner-"));
    const kimiBin = await createMockKimi(tmpDir);
    const child = spawnRole(tmpDir, "technical-lead", kimiBin);
    const exitPromise = collectExit(child);
    // Wait for the session state file as evidence that Kimi emitted a session hint.
    const sessionFile = path.join(tmpDir, "orchestrator", "sessions");
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline) {
      try {
        const files = await readdir(sessionFile);
        if (files.length > 0) break;
      } catch {
        // directory may not exist yet
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    child.kill("SIGTERM");
    const result = await exitPromise;
    const started = result.stdout.find((line) => line.includes('"type":"role.started"'));
    assert.ok(started, `expected role.started in stdout, got ${result.stdout.join("\n")}`);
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
    const exitPromise = collectExit(child);
    child.stdin?.write(JSON.stringify({ type: "prompt", content: "complete" }) + "\n");
    child.stdin?.end();
    const result = await exitPromise;
    assert.equal(result.code, 0);
    const completed = result.stdout.find((line) => line.includes('"type":"role.completed"'));
    assert.ok(completed);
    await rm(tmpDir, { recursive: true, force: true });
  });

  it("pauses on quota signal and exits non-zero", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-runner-"));
    const kimiBin = await createMockKimi(tmpDir);
    const child = spawnRole(tmpDir, "technical-lead", kimiBin);
    const exitPromise = collectExit(child);
    child.stdin?.write(JSON.stringify({ type: "prompt", content: "quota" }) + "\n");
    child.stdin?.end();
    const result = await exitPromise;
    assert.notEqual(result.code, 0);
    const paused = result.stderr.find((line) => line.includes('"type":"role.paused"'));
    assert.ok(paused);
    await rm(tmpDir, { recursive: true, force: true });
  });
});
