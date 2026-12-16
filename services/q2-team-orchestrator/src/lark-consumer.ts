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
  let stdoutBuffer = "";
  let stderrBuffer = "";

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
      }
    }
  });

  child.once("error", (err) => {
    opts.callbacks.onError(`lark consumer failed to start: ${err.message}`);
  });

  child.once("exit", (code, signal) => {
    if (!ready) {
      opts.callbacks.onError(
        `lark consumer exited before ready marker (code=${code}, signal=${signal})`,
      );
    }
  });

  return {
    child,
    stop() {
      child.stdin?.end();
      child.kill("SIGTERM");
    },
  };
}
