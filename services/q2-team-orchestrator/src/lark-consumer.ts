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
}

export interface LarkConsumer {
  child: ChildProcess;
  stop(): void;
}

const READY_MARKER = "[event] ready event_key=im.message.receive_v1";
const MAX_ERROR_LINES = 20;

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

/**
 * Render the CLI's stderr output into a compact, actionable summary. JSON
 * error payloads are reduced to type/subtype/hint so secrets and noise never
 * propagate; plain lines are kept verbatim (callers redact before persisting).
 */
export function summarizeLarkError(lines: string[]): string {
  const summaries: string[] = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed) as unknown;
    } catch {
      summaries.push(trimmed);
      continue;
    }
    if (typeof parsed !== "object" || parsed === null) {
      summaries.push(trimmed);
      continue;
    }
    const rec = parsed as Record<string, unknown>;
    const error = rec["error"];
    if (typeof error === "object" && error !== null) {
      const e = error as Record<string, unknown>;
      const parts = [
        typeof e["type"] === "string" ? e["type"] : null,
        typeof e["subtype"] === "string" ? e["subtype"] : null,
      ].filter(Boolean);
      const hint = typeof e["hint"] === "string" ? e["hint"] : null;
      summaries.push(
        parts.length > 0
          ? `lark-cli error: ${parts.join("/")}${hint ? ` (${hint})` : ""}`
          : hint ?? trimmed,
      );
      continue;
    }
    if (rec["ok"] === false && typeof rec["error"] === "string") {
      summaries.push(`lark-cli error: ${rec["error"]}`);
      continue;
    }
    summaries.push(trimmed);
  }
  return summaries.slice(-MAX_ERROR_LINES).join(" | ");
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
    stop() {
      stopped = true;
      child.stdin?.end();
      child.kill("SIGTERM");
    },
  };
}
