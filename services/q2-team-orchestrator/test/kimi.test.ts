import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import path from "node:path";
import os from "node:os";
import { runKimiPrompt } from "../src/kimi.js";

const exec = promisify(execFile);

async function createMockKimi(tmpDir: string, behavior: "ok" | "quota" | "nohint"): Promise<string> {
  const script = path.join(tmpDir, "kimi");
  let body = "";
  if (behavior === "nohint") {
    body = `console.log(JSON.stringify({role:"assistant",content:"no hint"})); process.exit(0);`;
  } else if (behavior === "quota") {
    body = `
const sid = process.argv.includes('-S') ? process.argv[process.argv.indexOf('-S')+1] : 'session_quota';
console.log(JSON.stringify({role:"assistant",content:"quota hit"}));
console.log(JSON.stringify({role:"meta",type:"quota.pause",content:"Quota exhausted"}));
console.log(JSON.stringify({role:"meta",type:"session.resume_hint",session_id:sid}));
process.exit(0);
`;
  } else {
    body = `
const sid = process.argv.includes('-S') ? process.argv[process.argv.indexOf('-S')+1] : 'session_ok';
console.log(JSON.stringify({role:"assistant",content:"hello"}));
console.log(JSON.stringify({role:"meta",type:"session.resume_hint",session_id:sid}));
process.exit(0);
`;
  }
  await writeFile(script, `#!/usr/bin/env node\n${body}\n`, { mode: 0o755 });
  return script;
}

describe("kimi runner", () => {
  it("captures session.resume_hint from stdout", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-kimi-"));
    const bin = await createMockKimi(tmpDir, "ok");
    const result = await runKimiPrompt({
      kimiBin: bin,
      prompt: "test",
    });
    assert.equal(result.sessionId, "session_ok");
    assert.equal(result.failed, false);
    assert.equal(result.quotaPaused, false);
  });

  it("detects quota pause from meta event", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-kimi-"));
    const bin = await createMockKimi(tmpDir, "quota");
    const result = await runKimiPrompt({
      kimiBin: bin,
      prompt: "test",
    });
    assert.equal(result.quotaPaused, true);
    assert.equal(result.sessionId, "session_quota");
  });

  it("fails when no session.resume_hint is emitted", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-kimi-"));
    const bin = await createMockKimi(tmpDir, "nohint");
    const result = await runKimiPrompt({
      kimiBin: bin,
      prompt: "test",
    });
    assert.equal(result.sessionId, null);
  });

  it("writes redacted logs", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-kimi-"));
    const bin = await createMockKimi(tmpDir, "ok");
    const logPath = path.join(tmpDir, "kimi.log");
    await runKimiPrompt({
      kimiBin: bin,
      prompt: "test",
      logPath,
      redact: (line) => line.replace(/session_ok/g, "[REDACTED]"),
    });
    const { stdout } = await exec("cat", [logPath]);
    assert.ok(stdout.includes("[REDACTED]"));
    assert.ok(!stdout.includes("session_ok"));
  });
});
