/**
 * Low-level Kimi CLI runner.
 *
 * Spawns `kimi -p ... --output-format stream-json`, parses the JSONL stdout,
 * captures the session.resume_hint, detects quota-pause signals from
 * structured CLI events only (never from assistant prose), and writes redacted
 * bounded logs. This module does not contain business logic about which prompt
 * to run; that lives in the role runner.
 *
 * Documented prompt/goal exit codes: 0 complete, 3 blocked, 6 paused.
 */

import { spawn, type ChildProcess } from "node:child_process";
import { createWriteStream } from "node:fs";
import { mkdir } from "node:fs/promises";
import path from "node:path";

export interface KimiRunOptions {
  /** Kimi executable; defaults to "kimi" on PATH. */
  kimiBin?: string;
  /** Working directory for the Kimi process. */
  cwd?: string;
  /** Additional environment for the child. */
  env?: NodeJS.ProcessEnv;
  /** The prompt to run. */
  prompt: string;
  /** Resume an existing session instead of starting a new one. */
  sessionId?: string | null;
  /** File to append redacted stdout/stderr lines to. Created if missing. */
  logPath?: string;
  /** Redaction function applied to every logged line. */
  redact?: (line: string) => string;
}

export interface KimiStreamEvent {
  role?: string;
  type?: string;
  session_id?: string;
  content?: string;
  tool_calls?: unknown[];
  [key: string]: unknown;
}

export interface KimiRunResult {
  /** Captured session ID from the resume hint, if any. */
  sessionId: string | null;
  /** Final assistant text content from the stream, if any. */
  finalContent: string | null;
  /** Whether a structured CLI signal indicated a quota pause. */
  quotaPaused: boolean;
  /** Reset hint parsed from the quota signal, if one was provided. */
  quotaResetAt: string | null;
  /** Process exit code; null if killed by signal. */
  exitCode: number | null;
  /** Signal name if the process was killed, otherwise null. */
  signal: string | null;
  /** True if the process did not exit cleanly (non-zero or signal). */
  failed: boolean;
}

function defaultRedact(line: string): string {
  return line;
}

/**
 * Markers that identify a genuine quota/limit error when they appear inside a
 * structured CLI error payload. Assistant prose is never inspected for these.
 */
const QUOTA_ERROR_MARKER_RE =
  /quota|usage[ _-]?limit|usage[ _-]?cap|rate[ _-]?limit|insufficient[ _-]?quota|payment[ _-]?required|extra[ _-]?usage/i;

function parseResetHint(value: unknown): string | null {
  if (typeof value !== "object" || value === null) return null;
  const rec = value as Record<string, unknown>;
  const direct = rec["reset_at"] ?? rec["resetAt"];
  if (typeof direct === "string") {
    const parsed = Date.parse(direct);
    if (!Number.isNaN(parsed)) return new Date(parsed).toISOString();
  }
  const seconds = rec["reset_after_seconds"] ?? rec["resetAfterSeconds"];
  if (typeof seconds === "number" && Number.isFinite(seconds) && seconds >= 0) {
    return new Date(Date.now() + seconds * 1000).toISOString();
  }
  const millis = rec["retry_after_ms"] ?? rec["retryAfterMs"];
  if (typeof millis === "number" && Number.isFinite(millis) && millis >= 0) {
    return new Date(Date.now() + millis).toISOString();
  }
  return null;
}

/**
 * Inspect one structured CLI value (parsed JSON line) for a quota error.
 * Returns the parsed reset hint when the value is a quota error, `undefined`
 * when it is a non-quota structured value, or null when the line is not
 * structured at all.
 */
function inspectStructuredQuotaError(value: unknown): {
  isQuota: boolean;
  resetAt: string | null;
  structured: boolean;
} {
  if (typeof value !== "object" || value === null) {
    return { isQuota: false, resetAt: null, structured: false };
  }
  const rec = value as Record<string, unknown>;
  const error = rec["error"];
  const hasErrorField = error !== undefined && error !== null;
  if (!hasErrorField) {
    return { isQuota: false, resetAt: null, structured: true };
  }
  const haystack =
    typeof error === "string" ? error : JSON.stringify(error ?? {});
  const isQuota = QUOTA_ERROR_MARKER_RE.test(haystack);
  return { isQuota, resetAt: isQuota ? parseResetHint(error) : null, structured: true };
}

function looksLikeCompletedGoal(content: string): boolean {
  return content.includes("[GOAL_COMPLETED]");
}

export async function runKimiPrompt(opts: KimiRunOptions): Promise<KimiRunResult> {
  const kimiBin = opts.kimiBin ?? "kimi";
  const args = ["-p", opts.prompt, "--output-format", "stream-json"];
  if (opts.sessionId) {
    args.unshift("-S", opts.sessionId);
  }

  const child = spawn(kimiBin, args, {
    cwd: opts.cwd,
    env: { ...process.env, ...opts.env },
    stdio: ["ignore", "pipe", "pipe"],
    detached: false,
  });

  return collectKimiRun(child, opts);
}

async function collectKimiRun(
  child: ChildProcess,
  opts: KimiRunOptions,
): Promise<KimiRunResult> {
  const redact = opts.redact ?? defaultRedact;
  let logStream: ReturnType<typeof createWriteStream> | undefined;
  if (opts.logPath) {
    await mkdir(path.dirname(opts.logPath), { recursive: true });
    logStream = createWriteStream(opts.logPath, { flags: "a" });
  }

  const appendLog = (prefix: string, line: string): void => {
    if (!line.trim()) return;
    const safe = redact(line);
    logStream?.write(`${prefix} ${safe}\n`);
  };

  let sessionId: string | null = null;
  let finalContent: string | null = null;
  let quotaPaused = false;
  let quotaResetAt: string | null = null;

  const consume = (
    source: NodeJS.ReadableStream | null,
    prefix: "O" | "E",
  ): Promise<void> => {
    if (!source) return Promise.resolve();
    let buffer = "";
    return new Promise<void>((resolve) => {
      source.on("data", (chunk: Buffer) => {
        buffer += chunk.toString("utf8");
        const lines = buffer.split("\n");
        buffer = lines.pop() ?? "";
        for (const raw of lines) {
          appendLog(prefix, raw);
          if (prefix === "E") {
            // Only structured CLI errors count; free prose on stderr (or any
            // assistant text) mentioning "quota" must not trigger a pause.
            let parsed: unknown;
            try {
              parsed = JSON.parse(raw) as unknown;
            } catch {
              continue;
            }
            const inspected = inspectStructuredQuotaError(parsed);
            if (inspected.structured && inspected.isQuota) {
              quotaPaused = true;
              quotaResetAt = inspected.resetAt ?? quotaResetAt;
            }
            continue;
          }
          let event: KimiStreamEvent | undefined;
          try {
            event = JSON.parse(raw) as KimiStreamEvent;
          } catch {
            // Not every stdout line is JSON (e.g., CLI warnings).
          }
          if (!event) continue;
          if (event.role === "meta" && event.type === "session.resume_hint") {
            sessionId = event.session_id ?? null;
          }
          if (event.role === "assistant" && typeof event.content === "string") {
            finalContent = event.content;
          }
          if (event.type === "quota.pause") {
            // Structured meta signal emitted by the CLI on quota exhaustion.
            quotaPaused = true;
            quotaResetAt = parseResetHint(event) ?? quotaResetAt;
          }
          if (event.type === "error") {
            const inspected = inspectStructuredQuotaError(event);
            if (inspected.isQuota) {
              quotaPaused = true;
              quotaResetAt = inspected.resetAt ?? quotaResetAt;
            }
          }
        }
      });
      source.on("end", () => {
        if (buffer) appendLog(prefix, buffer);
        resolve();
      });
    });
  };

  await Promise.all([consume(child.stdout, "O"), consume(child.stderr, "E")]);

  const exitResult = await new Promise<{ code: number | null; signal: string | null }>(
    (resolve) => {
      child.once("exit", (code, signal) => {
        resolve({ code, signal: signal ?? null });
      });
    },
  );

  if (logStream) {
    await new Promise<void>((resolve) => logStream?.end(() => resolve()));
  }

  const failed = exitResult.code !== 0 || exitResult.signal !== null;
  // Documented prompt/goal exit code 6 means the CLI paused itself (quota).
  if (exitResult.code === 6) {
    quotaPaused = true;
  }

  return {
    sessionId,
    finalContent,
    quotaPaused,
    quotaResetAt,
    exitCode: exitResult.code,
    signal: exitResult.signal,
    failed,
  };
}
