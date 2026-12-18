import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import path from "node:path";
import os from "node:os";
import { runKimiPrompt } from "../src/kimi.js";

const exec = promisify(execFile);

type Behavior =
  | "ok"
  | "quota"
  | "nohint"
  | "prose"
  | "stderr-quota"
  | "stderr-prose"
  | "exit6"
  | "real-quota-stderr"
  | "real-quota-retrying"
  | "real-quota-multiline"
  | "real-error-message"
  | "real-nonquota-stderr"
  | "transient-429-retry-ok"
  | "bare-rate-limit-retry-ok"
  | "quota-retry-then-recovered"
  | "quota-retry-exit1-nohint"
  | "rate-limit-retries-exhausted-exit1";

async function createMockKimi(tmpDir: string, behavior: Behavior): Promise<string> {
  const script = path.join(tmpDir, "kimi");
  let body = "";
  if (behavior === "real-quota-stderr") {
    body = `
console.error("error: failed to run prompt: provider.api_error: exceeded_current_quota_error: You have exceeded your current quota limit.");
console.error("See log: /tmp/kimi.log");
process.exit(1);
`;
  } else if (behavior === "real-quota-retrying") {
    body = `
console.log(JSON.stringify({ role: "meta", type: "turn.step.retrying", failed_attempt: 1, next_attempt: 2, max_attempts: 3, delay_ms: 1000, error_name: "APIProviderQuotaExhaustedError", error_message: "exceeded_current_quota_error: quota exhausted", status_code: 429 }));
console.error("error: failed to run prompt: provider.api_error: exceeded_current_quota_error: quota exhausted");
process.exit(1);
`;
  } else if (behavior === "real-quota-multiline") {
    body = `
console.error("error: Provider API error");
console.error("");
console.error("message:");
console.error("exceeded_current_quota_error: subscription quota exhausted");
process.exit(1);
`;
  } else if (behavior === "real-error-message") {
    body = `
console.log(JSON.stringify({ type: "error", code: "provider.api_error", message: "exceeded_current_quota_error: quota exhausted", details: { statusCode: 429 } }));
process.exit(1);
`;
  } else if (behavior === "real-nonquota-stderr") {
    body = `
console.log(JSON.stringify({ role: "meta", type: "turn.step.retrying", failed_attempt: 1, next_attempt: 2, max_attempts: 3, delay_ms: 1000, error_name: "APIConnectionError", error_message: "socket hang up", status_code: 500 }));
console.error("error: failed to run prompt: provider.api_error: connection reset by peer");
process.exit(1);
`;
  } else if (behavior === "transient-429-retry-ok") {
    body = `
console.log(JSON.stringify({ role: "meta", type: "turn.step.retrying", failed_attempt: 1, next_attempt: 2, max_attempts: 3, delay_ms: 500, error_name: "APIProviderRateLimitError", error_message: "provider.rate_limit: 429 rate limit reached for requests, retrying", status_code: 429 }));
console.log(JSON.stringify({ role: "assistant", content: "Completed successfully after one transient retry." }));
console.log(JSON.stringify({ role: "meta", type: "session.resume_hint", session_id: "session_recovered_429" }));
process.exit(0);
`;
  } else if (behavior === "bare-rate-limit-retry-ok") {
    body = `
console.log(JSON.stringify({ role: "meta", type: "turn.step.retrying", failed_attempt: 1, next_attempt: 2, max_attempts: 3, delay_ms: 500, error_message: "429 rate limit exceeded, retrying shortly", status_code: 429 }));
console.log(JSON.stringify({ role: "assistant", content: "recovered after retry [GOAL_COMPLETED]" }));
console.log(JSON.stringify({ role: "meta", type: "session.resume_hint", session_id: "session_bare_429" }));
process.exit(0);
`;
  } else if (behavior === "quota-retry-then-recovered") {
    body = `
console.log(JSON.stringify({ role: "meta", type: "turn.step.retrying", failed_attempt: 1, next_attempt: 2, max_attempts: 3, delay_ms: 500, error_name: "APIProviderQuotaExhaustedError", error_message: "exceeded_current_quota_error: quota exhausted", status_code: 429 }));
console.log(JSON.stringify({ role: "assistant", content: "recovered on retry" }));
console.log(JSON.stringify({ role: "meta", type: "session.resume_hint", session_id: "session_retry_recovered" }));
process.exit(0);
`;
  } else if (behavior === "quota-retry-exit1-nohint") {
    body = `
console.log(JSON.stringify({ role: "meta", type: "turn.step.retrying", failed_attempt: 1, next_attempt: 2, max_attempts: 3, delay_ms: 500, error_name: "APIProviderQuotaExhaustedError", error_message: "exceeded_current_quota_error: quota exhausted", status_code: 429 }));
process.exit(1);
`;
  } else if (behavior === "rate-limit-retries-exhausted-exit1") {
    body = `
console.log(JSON.stringify({ role: "meta", type: "turn.step.retrying", failed_attempt: 3, next_attempt: 4, max_attempts: 3, delay_ms: 500, error_name: "APIProviderRateLimitError", error_message: "provider.rate_limit: 429 rate limit reached for requests", status_code: 429 }));
console.error("error: failed to run prompt: provider.rate_limit: 429 rate limit reached for requests");
process.exit(1);
`;
  } else if (behavior === "nohint") {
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

  for (const [behavior, label] of [
    ["real-quota-stderr", "plain CLI provider.api_error quota stderr + exit 1"],
    ["real-quota-retrying", "turn.step.retrying APIProviderQuotaExhaustedError + exit 1"],
    ["real-quota-multiline", "multi-line error: Provider API error block + exit 1"],
    ["real-error-message", "top-level type:error message/code quota payload + exit 1"],
  ] as const) {
    it(`detects real Kimi 2.10.0 quota exhaustion: ${label}`, async () => {
      const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-kimi-"));
      const bin = await createMockKimi(tmpDir, behavior);
      const result = await runKimiPrompt({ kimiBin: bin, prompt: "test" });
      assert.equal(result.quotaPaused, true, `${label} must set quotaPaused`);
      assert.equal(result.failed, true);
      assert.equal(result.exitCode, 1);
      assert.equal(result.sessionId, null);
    });
  }

  it("does not pause on non-quota provider errors in real CLI retry/stderr shapes", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-kimi-"));
    const bin = await createMockKimi(tmpDir, "real-nonquota-stderr");
    const result = await runKimiPrompt({ kimiBin: bin, prompt: "test" });
    assert.equal(result.quotaPaused, false);
    assert.equal(result.failed, true);
  });

  for (const [behavior, label] of [
    ["transient-429-retry-ok", "APIProviderRateLimitError retry followed by exit 0"],
    ["bare-rate-limit-retry-ok", "bare 429 rate-limit retry message followed by exit 0"],
    ["quota-retry-then-recovered", "quota-named retry event that recovers with exit 0"],
  ] as const) {
    it(`does not pause on recovered retry-only signal (R2-1): ${label}`, async () => {
      const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-kimi-"));
      const bin = await createMockKimi(tmpDir, behavior);
      const result = await runKimiPrompt({ kimiBin: bin, prompt: "test" });
      assert.equal(result.exitCode, 0);
      assert.equal(result.failed, false);
      assert.equal(result.quotaPaused, false, `${label} must not set quotaPaused`);
      assert.equal(result.quotaResetAt, null);
    });
  }

  it("still pauses when a quota-exhaustion retry event fails with exit 1 and no stderr/hint", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-kimi-"));
    const bin = await createMockKimi(tmpDir, "quota-retry-exit1-nohint");
    const result = await runKimiPrompt({ kimiBin: bin, prompt: "test" });
    assert.equal(result.exitCode, 1);
    assert.equal(result.quotaPaused, true);
  });

  it("does not treat exhausted transient rate-limit retries (exit 1, provider.rate_limit) as a 5h quota pause", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-kimi-"));
    const bin = await createMockKimi(tmpDir, "rate-limit-retries-exhausted-exit1");
    const result = await runKimiPrompt({ kimiBin: bin, prompt: "test" });
    assert.equal(result.exitCode, 1);
    assert.equal(result.failed, true);
    assert.equal(result.quotaPaused, false);
  });

  it("resolves cleanly with failed=true when the kimi binary cannot be spawned", async () => {
    const result = await runKimiPrompt({
      kimiBin: path.join(os.tmpdir(), `missing-kimi-${process.pid}-${Date.now()}`),
      prompt: "test",
    });
    assert.equal(result.failed, true);
    assert.equal(result.exitCode, null);
    assert.ok((result as { error?: string | null }).error, "spawn failure must surface an error message");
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
