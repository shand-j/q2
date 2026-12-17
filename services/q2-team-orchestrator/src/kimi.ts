/**
 * Low-level Kimi CLI runner.
 *
 * Spawns `kimi -p ... --output-format stream-json`, parses the JSONL stdout,
 * captures the session.resume_hint, detects quota-pause signals from
 * structured CLI events and the CLI's own provider-quota diagnostics (never
 * from assistant prose), terminates the child process group on abort, and
 * writes redacted bounded logs. This module does not contain business logic
 * about which prompt to run; that lives in the role runner.
 *
 * Documented prompt/goal exit codes: 0 complete, 3 blocked, 6 paused.
 * Kimi CLI 2.10.0 also exits 1 with `turn.step.retrying`
 * (`APIProviderQuotaExhaustedError`) and/or plain stderr
 * `error: failed to run prompt: provider.api_error: ...` without a resume hint.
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
  /** Abort signal that terminates the active kimi process group. */
  signal?: AbortSignal;
  /** Grace period before escalating SIGTERM to SIGKILL (default 3000ms). */
  killGraceMs?: number;
  /** Invoked synchronously once the child process is spawned. */
  onSpawn?: (child: ChildProcess) => void;
  /** Invoked for each parsed stdout JSON event. */
  onEvent?: (event: KimiStreamEvent) => void;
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
  /** Process exit code; null if killed by signal or failed to spawn. */
  exitCode: number | null;
  /** Signal name if the process was killed, otherwise null. */
  signal: string | null;
  /** True if the process did not exit cleanly (non-zero, signal, or spawn error). */
  failed: boolean;
  /** Child process PID, if spawned. */
  pid?: number | null;
  /** Spawn error message, if the process failed to start. */
  error?: string | null;
}

function defaultRedact(line: string): string {
  return line;
}

const DEFAULT_KILL_GRACE_MS = 3000;
const STDERR_TAIL_LINES = 40;

/**
 * Markers that identify genuine subscription quota/usage-cap exhaustion inside
 * a structured CLI error payload. Transient retryable rate limits (HTTP 429
 * RPM, `APIProviderRateLimitError`, bare "rate limit") are intentionally
 * excluded: Kimi CLI backs off and retries those internally, often succeeding.
 * Assistant prose is never inspected for these.
 */
const QUOTA_EXHAUSTION_MARKER_RE =
  /quota|usage[ _-]?limit|usage[ _-]?cap|insufficient[ _-]?quota|exceeded_current_quota|payment[ _-]?required|extra[ _-]?usage/i;

/**
 * CLI-generated stderr diagnostics from @moonshot-ai/kimi-code@2.10.0
 * (`formatStartupError` and `bootstrap().catch`). These prefixes are emitted by
 * the CLI runtime itself, never by assistant prose.
 */
const CLI_QUOTA_STDERR_RES = [
  /error:\s*failed to (?:run prompt|start shell):\s*provider\.api_error:[^\n]*(?:quota|usage[ _-]?limit|insufficient[ _-]?quota|exceeded_current_quota)/i,
  /error:\s*Provider API error\s*\n\s*message:\s*\n?[^\n]*(?:quota|exceeded_current_quota|insufficient[ _-]?quota)/i,
  /\bAPIProviderQuotaExhaustedError\b/,
];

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
  if (rec["details"] && typeof rec["details"] === "object") {
    return parseResetHint(rec["details"]);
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
  const type = typeof rec["type"] === "string" ? rec["type"] : "";

  // Kimi 2.10.0 PromptJsonWriter.writeRetrying emits error_name / error_message
  // / status_code rather than an `error` field. Only non-retryable quota
  // exhaustion markers count here; APIProviderRateLimitError does not.
  if (type === "turn.step.retrying") {
    const errorName = typeof rec["error_name"] === "string" ? rec["error_name"] : "";
    const errorMessage =
      typeof rec["error_message"] === "string" ? rec["error_message"] : "";
    const isQuota =
      errorName === "APIProviderQuotaExhaustedError" ||
      QUOTA_EXHAUSTION_MARKER_RE.test(errorName) ||
      QUOTA_EXHAUSTION_MARKER_RE.test(errorMessage);
    return { isQuota, resetAt: isQuota ? parseResetHint(rec) : null, structured: true };
  }

  // Top-level `{ type: "error", code, message, details }` (e.g. native CLI errors).
  if (type === "error" && rec["error"] === undefined && (rec["message"] !== undefined || rec["code"] !== undefined)) {
    const haystack = `${typeof rec["code"] === "string" ? rec["code"] : ""} ${
      typeof rec["message"] === "string" ? rec["message"] : ""
    }`;
    const isQuota = QUOTA_EXHAUSTION_MARKER_RE.test(haystack);
    return { isQuota, resetAt: isQuota ? parseResetHint(rec) : null, structured: true };
  }

  const error = rec["error"];
  const hasErrorField = error !== undefined && error !== null;
  if (!hasErrorField) {
    return { isQuota: false, resetAt: null, structured: true };
  }
  const haystack =
    typeof error === "string" ? error : JSON.stringify(error ?? {});
  const isQuota = QUOTA_EXHAUSTION_MARKER_RE.test(haystack);
  return { isQuota, resetAt: isQuota ? parseResetHint(error) : null, structured: true };
}

function inspectCliStderrTail(lines: string[]): boolean {
  if (lines.length === 0) return false;
  const tail = lines.slice(-STDERR_TAIL_LINES).join("\n");
  return CLI_QUOTA_STDERR_RES.some((re) => re.test(tail));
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
    // Own process group on POSIX so abort terminates kimi and its tool children.
    detached: process.platform !== "win32",
  });
  opts.onSpawn?.(child);

  return collectKimiRun(child, opts);
}

function signalProcessGroup(child: ChildProcess, signal: NodeJS.Signals): void {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const pid = child.pid;
  if (pid !== undefined && pid > 0 && process.platform !== "win32") {
    try {
      process.kill(-pid, signal);
      return;
    } catch {
      // Fall back to signalling the direct child below.
    }
  }
  try {
    child.kill(signal);
  } catch {
    // Already exited.
  }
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
  // Retry events (`turn.step.retrying`) are emitted before backoff and may
  // still recover with exit 0; only honor them if the turn exits non-zero.
  let retryQuotaPaused = false;
  let retryQuotaResetAt: string | null = null;
  let spawnError: string | null = null;
  const stderrTail: string[] = [];

  let killTimer: ReturnType<typeof setTimeout> | null = null;
  const onAbort = (): void => {
    signalProcessGroup(child, "SIGTERM");
    if (killTimer) return;
    killTimer = setTimeout(() => {
      signalProcessGroup(child, "SIGKILL");
    }, opts.killGraceMs ?? DEFAULT_KILL_GRACE_MS);
  };
  if (opts.signal) {
    if (opts.signal.aborted) onAbort();
    else opts.signal.addEventListener("abort", onAbort, { once: true });
  }

  const exitPromise = new Promise<{ code: number | null; signal: string | null }>(
    (resolve) => {
      child.once("error", (err) => {
        spawnError = err.message;
        appendLog("E", `kimi spawn error: ${err.message}`);
        resolve({ code: null, signal: null });
      });
      child.once("exit", (code, signal) => {
        resolve({ code, signal: signal ?? null });
      });
    },
  );

  const consume = (
    source: NodeJS.ReadableStream | null,
    prefix: "O" | "E",
  ): Promise<void> => {
    if (!source) return Promise.resolve();
    let buffer = "";
    return new Promise<void>((resolve) => {
      let finished = false;
      const finish = (): void => {
        if (finished) return;
        finished = true;
        if (buffer) {
          appendLog(prefix, buffer);
          if (prefix === "E" && buffer.trim()) {
            stderrTail.push(buffer.trim().slice(0, 1000));
          }
        }
        resolve();
      };
      source.on("data", (chunk: Buffer) => {
        buffer += chunk.toString("utf8");
        const lines = buffer.split("\n");
        buffer = lines.pop() ?? "";
        for (const raw of lines) {
          appendLog(prefix, raw);
          if (prefix === "E") {
            const trimmed = raw.trim();
            if (trimmed) {
              stderrTail.push(trimmed.slice(0, 1000));
              if (stderrTail.length > STDERR_TAIL_LINES) stderrTail.shift();
            }
            // Only structured CLI errors count here; free prose on stderr (or
            // any assistant text) mentioning "quota" must not trigger a pause.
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
          if (event.type === "turn.step.retrying") {
            const inspected = inspectStructuredQuotaError(event);
            if (inspected.isQuota) {
              retryQuotaPaused = true;
              retryQuotaResetAt = inspected.resetAt ?? retryQuotaResetAt;
            }
          } else if (event.type === "error" || event.error !== undefined) {
            const inspected = inspectStructuredQuotaError(event);
            if (inspected.isQuota) {
              quotaPaused = true;
              quotaResetAt = inspected.resetAt ?? quotaResetAt;
            }
          }
          try {
            opts.onEvent?.(event);
          } catch {
            // Observer errors must never break CLI stream consumption.
          }
        }
      });
      source.on("end", finish);
      source.on("close", finish);
      source.on("error", finish);
      child.once("error", finish);
    });
  };

  try {
    const [exitResult] = await Promise.all([
      exitPromise,
      consume(child.stdout, "O"),
      consume(child.stderr, "E"),
    ]);

    if (exitResult.code === 6 || inspectCliStderrTail(stderrTail)) {
      quotaPaused = true;
    } else if (exitResult.code !== null && exitResult.code !== 0 && retryQuotaPaused) {
      quotaPaused = true;
      quotaResetAt = quotaResetAt ?? retryQuotaResetAt;
    }
    if (exitResult.code === 0 && !quotaPaused) {
      quotaResetAt = null;
    }

    const failed =
      exitResult.code !== 0 || exitResult.signal !== null || spawnError !== null;

    return {
      sessionId,
      finalContent,
      quotaPaused,
      quotaResetAt,
      exitCode: exitResult.code,
      signal: exitResult.signal,
      failed,
      pid: child.pid ?? null,
      error: spawnError,
    };
  } finally {
    if (killTimer) clearTimeout(killTimer);
    opts.signal?.removeEventListener("abort", onAbort);
    if (logStream) {
      await new Promise<void>((resolve) => logStream?.end(() => resolve()));
    }
  }
}
