import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import path from "node:path";
import os from "node:os";

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
  } catch {
    return false;
  }
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
    return stat.split(" ")[2] !== "Z";
  } catch {
    return true;
  }
}

async function waitFor(
  condition: () => boolean | Promise<boolean>,
  label: string,
  timeoutMs = 6000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await condition()) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`timed out waiting for ${label}`);
}

function spawnRoleRunner(tmpDir: string, kimiBin: string, extraEnv: NodeJS.ProcessEnv = {}): {
  child: ChildProcess;
  stdout: string[];
  stderr: string[];
  exit: Promise<{ code: number | null; signal: string | null }>;
} {
  const child = spawn(process.execPath, ["dist/src/roles/index.js", "technical-lead"], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      KIMI_BIN: kimiBin,
      Q2_STATE_DIR: tmpDir,
      KIMI_CODE_HOME: path.join(tmpDir, "kimi"),
      XDG_CONFIG_HOME: path.join(tmpDir, "config"),
      GITHUB_APP_ID: "",
      GITHUB_APP_INSTALLATION_ID: "",
      GITHUB_APP_PRIVATE_KEY: "",
      LARK_APP_SECRET: "",
      ...extraEnv,
    },
    stdio: ["pipe", "pipe", "pipe"],
  });
  const stdout: string[] = [];
  const stderr: string[] = [];
  child.stdout?.on("data", (c: Buffer) => {
    for (const line of c.toString("utf8").split("\n")) if (line.trim()) stdout.push(line.trim());
  });
  child.stderr?.on("data", (c: Buffer) => {
    for (const line of c.toString("utf8").split("\n")) if (line.trim()) stderr.push(line.trim());
  });
  const exit = new Promise<{ code: number | null; signal: string | null }>((resolve) => {
    child.once("exit", (code, signal) => resolve({ code, signal }));
  });
  return { child, stdout, stderr, exit };
}

describe("role runner SIGTERM/SIGINT child cleanup", () => {
  let tmpDir: string;
  const leftoverPids: number[] = [];

  beforeEach(async () => {
    tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-shutdown-"));
  });

  afterEach(async () => {
    for (const pid of leftoverPids.splice(0)) {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // already dead
      }
    }
    await rm(tmpDir, { recursive: true, force: true });
  });

  it("terminates a SIGTERM-ignoring kimi process group during the initial turn", async () => {
    const kimiPidFile = path.join(tmpDir, "kimi.pid");
    const grandchildPidFile = path.join(tmpDir, "grandchild.pid");
    const mockKimi = path.join(tmpDir, "kimi-stubborn");
    await writeFile(
      mockKimi,
      `#!/usr/bin/env node
const fs = require("node:fs");
const { spawn } = require("node:child_process");
fs.writeFileSync(process.env.Q2_KIMI_PID_FILE, String(process.pid));
const grandchild = spawn(process.execPath, ["-e", "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000);"], { stdio: "ignore" });
fs.writeFileSync(process.env.Q2_GRANDCHILD_PID_FILE, String(grandchild.pid));
process.on("SIGTERM", () => {});
setInterval(() => {}, 1000);
`,
      { mode: 0o755 },
    );
    await chmod(mockKimi, 0o755);

    const runner = spawnRoleRunner(tmpDir, mockKimi, {
      Q2_KIMI_PID_FILE: kimiPidFile,
      Q2_GRANDCHILD_PID_FILE: grandchildPidFile,
      KIMI_KILL_GRACE_MS: "300",
    });
    await waitFor(async () => {
      try {
        await readFile(grandchildPidFile, "utf8");
        return true;
      } catch {
        return false;
      }
    }, "mock kimi and tool grandchild to start");
    const kimiPid = Number(await readFile(kimiPidFile, "utf8"));
    const grandchildPid = Number(await readFile(grandchildPidFile, "utf8"));
    leftoverPids.push(kimiPid, grandchildPid);

    runner.child.kill("SIGTERM");
    const result = await Promise.race([
      runner.exit,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error("runner did not exit within 5s of SIGTERM")), 5000),
      ),
    ]);
    assert.equal(result.signal, null, `runner must exit normally, got signal ${result.signal}`);
    await waitFor(() => !isAlive(kimiPid), "kimi child to exit");
    await waitFor(() => !isAlive(grandchildPid), "kimi tool grandchild to exit");
    assert.equal(isAlive(kimiPid), false, "kimi child must not survive runner SIGTERM");
    assert.equal(isAlive(grandchildPid), false, "kimi tool grandchild must not survive runner SIGTERM");
  });

  it("terminates the active kimi child on SIGTERM during a follow-up turn", async () => {
    const kimiPidFile = path.join(tmpDir, "kimi-followup.pid");
    const mockKimi = path.join(tmpDir, "kimi-followup");
    await writeFile(
      mockKimi,
      `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
const prompt = args[args.indexOf("-p") + 1] || "";
const sid = args.includes("-S") ? args[args.indexOf("-S") + 1] : "session_followup_1";
if (prompt.includes("LONG_FOLLOWUP")) {
  fs.writeFileSync(process.env.Q2_KIMI_PID_FILE, String(process.pid));
  process.on("SIGTERM", () => {});
  setInterval(() => {}, 1000);
} else {
  console.log(JSON.stringify({ role: "assistant", content: "initial turn done" }));
  console.log(JSON.stringify({ role: "meta", type: "session.resume_hint", session_id: sid }));
  process.exit(0);
}
`,
      { mode: 0o755 },
    );
    await chmod(mockKimi, 0o755);

    const runner = spawnRoleRunner(tmpDir, mockKimi, {
      Q2_KIMI_PID_FILE: kimiPidFile,
      KIMI_KILL_GRACE_MS: "300",
    });
    await waitFor(
      () => runner.stdout.some((l) => l.includes('"type":"role.started"')),
      "role.started",
    );
    runner.child.stdin?.write(JSON.stringify({ type: "prompt", content: "LONG_FOLLOWUP" }) + "\n");
    await waitFor(async () => {
      try {
        await readFile(kimiPidFile, "utf8");
        return true;
      } catch {
        return false;
      }
    }, "follow-up kimi to start");
    const kimiPid = Number(await readFile(kimiPidFile, "utf8"));
    leftoverPids.push(kimiPid);

    runner.child.kill("SIGTERM");
    const result = await Promise.race([
      runner.exit,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error("runner did not exit within 5s of SIGTERM")), 5000),
      ),
    ]);
    assert.equal(result.code, 0);
    await waitFor(() => !isAlive(kimiPid), "follow-up kimi to exit");
    assert.equal(isAlive(kimiPid), false, "follow-up kimi must not survive runner SIGTERM");
  });
});
