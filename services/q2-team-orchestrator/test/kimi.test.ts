import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import path from "node:path";
import os from "node:os";
import { runKimiPrompt } from "../src/kimi.js";

const exec = promisify(execFile);

type Behavior = "ok" | "quota" | "nohint" | "prose" | "stderr-quota" | "stderr-prose" | "exit6";

async function createMockKimi(tmpDir: string, behavior: Behavior): Promise<string> {
  const script = path.join(tmpDir, "kimi");
  let body = "";
  if (behavior === "nohint") {
    body = `console.log(JSON.stringify({role:"assistant",content:"no hint"})); process.exit(0);`;
  } else if (behavior === "quota") {
    body = `
const sid = process.argv.includes('-S') ? process.argv[process.argv.indexOf('-S')+1] : 'session_quota';
console.log(JSON.stringify({role:"assistant",content:"quota hit"}));
console.log(JSON.stringify({role:"meta",type:"quota.pause",content:"Quota exhausted",reset_after_seconds:30}));
console.log(JSON.stringify({role:"meta",type:"session.resume_hint",session_id:sid}));
process.exit(0);
`;
  } else if (behavior === "prose") {
    body = `
console.log(JSON.stringify({role:"assistant",content:"Status check complete. No quota issues at all; budget is healthy."}));
console.log(JSON.stringify({role:"meta",type:"session.resume_hint",session_id:"session_prose"}));
process.exit(0);
`;
  } else if (behavior === "stderr-quota") {
    body = `
console.error(JSON.stringify({ok:false,error:{type:"usage",subtype:"quota_exhausted",hint:"retry later",reset_after_seconds:60}}));
console.log(JSON.stringify({role:"meta",type:"session.resume_hint",session_id:"session_stderr"}));
process.exit(1);
`;
  } else if (behavior === "stderr-prose") {
    body = `
console.error("human readable note: the word quota appears in plain stderr text");
console.log(JSON.stringify({role:"meta",type:"session.resume_hint",session_id:"session_stderr_prose"}));
process.exit(0);
`;
  } else if (behavior === "exit6") {
    body = `
console.log(JSON.stringify({role:"meta",type:"session.resume_hint",session_id:"session_exit6"}));
process.exit(6);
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

  it("detects quota pause from the structured meta event and parses the reset hint", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-kimi-"));
    const bin = await createMockKimi(tmpDir, "quota");
    const before = Date.now();
    const result = await runKimiPrompt({
      kimiBin: bin,
      prompt: "test",
    });
    assert.equal(result.quotaPaused, true);
    assert.equal(result.sessionId, "session_quota");
    assert.ok(result.quotaResetAt !== null, "reset hint must be captured");
    const resetMs = Date.parse(result.quotaResetAt!);
    assert.ok(resetMs >= before + 29_000 && resetMs <= Date.now() + 31_000);
  });

  it("never treats assistant prose mentioning quota as a quota pause", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-kimi-"));
    const bin = await createMockKimi(tmpDir, "prose");
    const result = await runKimiPrompt({
      kimiBin: bin,
      prompt: "test",
    });
    assert.equal(result.quotaPaused, false);
    assert.equal(result.sessionId, "session_prose");
  });

  it("detects quota from a structured CLI error on stderr with a reset hint", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-kimi-"));
    const bin = await createMockKimi(tmpDir, "stderr-quota");
    const result = await runKimiPrompt({
      kimiBin: bin,
      prompt: "test",
    });
    assert.equal(result.quotaPaused, true);
    assert.ok(result.quotaResetAt !== null);
  });

  it("ignores plain-text stderr mentioning quota (no structured payload)", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-kimi-"));
    const bin = await createMockKimi(tmpDir, "stderr-prose");
    const result = await runKimiPrompt({
      kimiBin: bin,
      prompt: "test",
    });
    assert.equal(result.quotaPaused, false);
    assert.equal(result.sessionId, "session_stderr_prose");
  });

  it("treats documented exit code 6 as a quota pause", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-kimi-"));
    const bin = await createMockKimi(tmpDir, "exit6");
    const result = await runKimiPrompt({
      kimiBin: bin,
      prompt: "test",
    });
    assert.equal(result.exitCode, 6);
    assert.equal(result.quotaPaused, true);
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
