/**
 * Low-level Kimi CLI runner.
 *
 * Spawns `kimi -p ... --output-format stream-json`, parses the JSONL stdout,
 * captures the session.resume_hint, detects quota-pause signals, and writes
 * redacted bounded logs. This module does not contain business logic about
 * which prompt to run; that lives in the role runner.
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
  /** Whether the stream or stderr indicated a quota pause. */
  quotaPaused: boolean;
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

function looksLikeQuotaPause(line: string): boolean {
  const lower = line.toLowerCase();
  return (
    lower.includes("quota") ||
    lower.includes("usage cap") ||
    lower.includes("limit exceeded") ||
    lower.includes("billing") ||
    lower.includes("payment required")
  );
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
          if (prefix === "E" && looksLikeQuotaPause(raw)) {
            quotaPaused = true;
          }
          if (prefix === "O") {
            let event: KimiStreamEvent | undefined;
            try {
              event = JSON.parse(raw) as KimiStreamEvent;
            } catch {
              // Not every stdout line is JSON (e.g., CLI warnings).
            }
            if (event) {
              if (event.role === "meta" && event.type === "session.resume_hint") {
                sessionId = event.session_id ?? null;
              }
              if (event.role === "assistant" && typeof event.content === "string") {
                finalContent = event.content;
                if (looksLikeCompletedGoal(event.content)) {
                  quotaPaused = false; // completion marker overrides any incidental hits
                }
              }
              if (
                event.type === "quota.pause" ||
                (typeof event.content === "string" && looksLikeQuotaPause(event.content))
              ) {
                quotaPaused = true;
              }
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
  if (failed && !quotaPaused) {
    // Some CLI failures are themselves quota/limit errors; let the explicit
    // signal take precedence, otherwise we only know it failed.
  }

  return {
    sessionId,
    finalContent,
    quotaPaused,
    exitCode: exitResult.code,
    signal: exitResult.signal,
    failed,
  };
}
