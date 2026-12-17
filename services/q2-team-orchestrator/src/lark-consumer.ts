/**
 * Official Lark event consumer using `lark-cli event consume`.
 *
 * Spawns `lark-cli event consume im.message.receive_v1 --as bot`, parses the
 * NDJSON stdout stream, detects the exact ready marker on stderr, and forwards
 * only im.message.receive_v1 events. Credentials are passed through environment
 * variables and never logged.
 *
 * The consumer treats stdin EOF as a graceful exit, so we keep stdin open as a
 * pipe and close it on SIGTERM to allow a clean shutdown.
 *
 * Startup failures surface the CLI's actual error output (structured
 * `{"ok":false,"error":{...}}` payloads are summarized by type/subtype/hint)
 * so operators see the real remediation instead of a generic failure.
 */

import { spawn, type ChildProcess } from "node:child_process";
import { redactSecrets } from "./config.js";

export interface LarkMessageEvent {
  type: string;
  event_id?: string;
  message_id: string;
  chat_id: string;
  chat_type: "p2p" | "group";
  sender_id: string;
  sender_type: "user" | "bot";
  content: string;
  mentions?: Array<{ id: string; key: string; name: string }>;
}

export interface LarkConsumerCallbacks {
  onReady(): void;
  onEvent(event: LarkMessageEvent): void;
  onError(message: string): void;
}

export interface LarkConsumerOptions {
  larkBin?: string;
  appId: string;
  appSecret: string;
  callbacks: LarkConsumerCallbacks;
  /** Grace period before escalating stop() SIGTERM to SIGKILL (default 3000ms). */
  killGraceMs?: number;
}

export interface LarkConsumer {
  child: ChildProcess;
  stop(): Promise<void>;
}

const READY_MARKER = "[event] ready event_key=im.message.receive_v1";
const MAX_ERROR_LINES = 40;
const DEFAULT_STOP_GRACE_MS = 3000;

function isLarkMessageEvent(value: unknown): value is LarkMessageEvent {
  if (typeof value !== "object" || value === null) return false;
  const e = value as Record<string, unknown>;
  return (
    e.type === "im.message.receive_v1" &&
    typeof e.message_id === "string" &&
    typeof e.chat_id === "string" &&
    typeof e.sender_id === "string"
  );
}

function oneLine(value: string): string {
  return redactSecrets(value).replace(/\s*\n\s*/g, " ").trim();
}

function summarizeParsedJson(parsed: unknown): string | null {
  if (typeof parsed !== "object" || parsed === null) return null;
  const rec = parsed as Record<string, unknown>;
  const error = rec["error"];
  if (typeof error === "object" && error !== null) {
    const e = error as Record<string, unknown>;
    const parts = [
      typeof e["type"] === "string" ? e["type"] : null,
      typeof e["subtype"] === "string" ? e["subtype"] : null,
    ].filter((p): p is string => p !== null);
    const hint = typeof e["hint"] === "string" ? oneLine(e["hint"]) : null;
    const message = typeof e["message"] === "string" ? oneLine(e["message"]) : null;
    if (parts.length > 0) {
      const head = `lark-cli error: ${parts.join("/")}${hint ? ` (${hint})` : ""}`;
      return message ? `${head}: ${message}` : head;
    }
    if (hint) return message ? `lark-cli error: ${hint}: ${message}` : `lark-cli error: ${hint}`;
    if (message) return `lark-cli error: ${message}`;
    return null;
  }
  if (rec["ok"] === false && typeof error === "string") {
    return `lark-cli error: ${oneLine(error)}`;
  }
  if (typeof rec["message"] === "string" && (rec["ok"] === false || rec["level"] === "error")) {
    return `lark-cli error: ${oneLine(rec["message"])}`;
  }
  return null;
}

/**
 * Extract candidate JSON documents from stderr: the whole tail at once (real
 * `lark-cli` pretty-prints one multi-line JSON object), any balanced top-level
 * `{...}` blocks mixed with plain lines, and individual lines.
 */
function extractJsonCandidates(lines: string[]): Array<{ parsed: unknown; raw: string }> {
  const candidates: Array<{ parsed: unknown; raw: string }> = [];
  const tryParse = (raw: string): boolean => {
    const trimmed = raw.trim();
    if (!trimmed.startsWith("{")) return false;
    try {
      candidates.push({ parsed: JSON.parse(trimmed) as unknown, raw: trimmed });
      return true;
    } catch {
      return false;
    }
  };

  const joined = lines.join("\n");
  if (tryParse(joined)) return candidates;

  let depth = 0;
  let inString = false;
  let escaped = false;
  let start = -1;
  const consumed = new Set<number>();
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    for (let j = 0; j < line.length; j++) {
      const ch = line[j]!;
      if (inString) {
        if (escaped) escaped = false;
        else if (ch === "\\") escaped = true;
        else if (ch === '"') inString = false;
        continue;
      }
      if (ch === '"') {
        inString = true;
      } else if (ch === "{") {
        if (depth === 0) start = i;
        depth += 1;
      } else if (ch === "}" && depth > 0) {
        depth -= 1;
        if (depth === 0 && start >= 0) {
          if (tryParse(lines.slice(start, i + 1).join("\n"))) {
            for (let k = start; k <= i; k++) consumed.add(k);
          }
          start = -1;
        }
      }
    }
  }
  for (let i = 0; i < lines.length; i++) {
    if (!consumed.has(i)) tryParse(lines[i]!);
  }
  return candidates;
}

/**
 * Render the CLI's stderr output into a compact, actionable single-line
 * summary. Multi-line pretty-printed JSON error payloads are parsed as whole
 * documents and reduced to type/subtype/hint/message (redacted) so secrets and
 * raw JSON punctuation never propagate to /status.
 */
export function summarizeLarkError(lines: string[]): string {
  const nonEmpty = lines.map((l) => l.trim()).filter(Boolean);
  if (nonEmpty.length === 0) return "";

  const candidates = extractJsonCandidates(nonEmpty);
  const summaries: string[] = [];
  for (const candidate of candidates) {
    const summary = summarizeParsedJson(candidate.parsed);
    if (summary) summaries.push(summary);
  }
  if (summaries.length > 0) {
    return Array.from(new Set(summaries)).slice(-MAX_ERROR_LINES).join(" | ");
  }
  return nonEmpty.map(oneLine).filter(Boolean).slice(-MAX_ERROR_LINES).join(" | ");
}

export function createLarkConsumer(opts: LarkConsumerOptions): LarkConsumer {
  const child = spawn(
    opts.larkBin ?? "lark-cli",
    ["event", "consume", "im.message.receive_v1", "--as", "bot"],
    {
      env: {
        ...process.env,
        LARK_APP_ID: opts.appId,
        LARK_APP_SECRET: opts.appSecret,
      },
      stdio: ["pipe", "pipe", "pipe"],
      detached: false,
    },
  );

  let ready = false;
  let stopped = false;
  let errorReported = false;
  let stdoutBuffer = "";
  let stderrBuffer = "";
  let stderrLines: string[] = [];

  const reportError = (message: string): void => {
    if (stopped || errorReported) return;
    errorReported = true;
    opts.callbacks.onError(message);
  };

  child.stdout?.on("data", (chunk: Buffer) => {
    stdoutBuffer += chunk.toString("utf8");
    const lines = stdoutBuffer.split("\n");
    stdoutBuffer = lines.pop() ?? "";
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        const parsed = JSON.parse(line) as unknown;
        if (isLarkMessageEvent(parsed)) {
          opts.callbacks.onEvent(parsed);
        }
      } catch {
        // Ignore malformed lines; the CLI may emit diagnostics.
      }
    }
  });

  child.stderr?.on("data", (chunk: Buffer) => {
    stderrBuffer += chunk.toString("utf8");
    const lines = stderrBuffer.split("\n");
    stderrBuffer = lines.pop() ?? "";
    for (const line of lines) {
      if (!line.trim()) continue;
      if (!ready && line.trim() === READY_MARKER) {
        ready = true;
        opts.callbacks.onReady();
        continue;
      }
      stderrLines.push(line.trim());
      if (stderrLines.length > MAX_ERROR_LINES) {
        stderrLines.shift();
      }
    }
  });

  child.once("error", (err) => {
    reportError(`lark consumer failed to start: ${err.message}`);
  });

  child.once("exit", (code, signal) => {
    if (stopped || errorReported) return;
    const detail = summarizeLarkError(stderrLines);
    if (!ready) {
      reportError(
        `lark consumer exited before ready marker (code=${code}, signal=${signal})` +
          (detail ? `: ${detail}` : ""),
      );
      return;
    }
    // A post-ready exit ends the event stream; report it so the supervisor can
    // restart the consumer instead of silently losing chat routing.
    reportError(
      `lark consumer exited after ready marker (code=${code}, signal=${signal})` +
        (detail ? `: ${detail}` : ""),
    );
  });

  return {
    child,
    async stop(): Promise<void> {
      stopped = true;
      if (child.exitCode !== null || child.signalCode !== null) {
        child.stdin?.end();
        return;
      }
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          try {
            child.kill("SIGKILL");
          } catch {
            // Already exited.
          }
        }, opts.killGraceMs ?? DEFAULT_STOP_GRACE_MS);
        const done = (): void => {
          clearTimeout(timer);
          resolve();
        };
        child.once("exit", done);
        child.once("error", done);
        child.stdin?.end();
        try {
          child.kill("SIGTERM");
        } catch {
          done();
        }
      });
    },
  };
}
