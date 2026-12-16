/**
 * Process supervisor for the q2 team orchestrator.
 *
 * Manages the health server, single-writer state lock, real Kimi primary role
 * processes, the official `lark-cli event consume` consumer, Kimi OAuth
 * readiness polling, quota recovery, and graceful shutdown. Status is never
 * reported ready until real primary role sessions and the Lark consumer (when
 * configured) are independently true.
 */

import { spawn, type ChildProcess } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import http from "node:http";
import type { OrchestratorConfig, OrchestratorStatus } from "./config.js";
import type { StateManager, OrchestratorState } from "./state.js";
import type { LockHandle } from "./lock.js";
import type { QuotaMonitor } from "./quota.js";
import type { KimiOAuthManager } from "./kimi-oauth.js";
import { kimiOAuthInstructions } from "./kimi-oauth.js";
import { createServer } from "./server.js";
import { createLarkConsumer, type LarkMessageEvent } from "./lark-consumer.js";
import { createLarkRouter, type RoleTarget } from "./lark-router.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export interface SupervisorOptions {
  cfg: OrchestratorConfig;
  stateManager: StateManager;
  lock: LockHandle;
  quotaMonitor: QuotaMonitor;
  kimiOAuth: KimiOAuthManager;
  credentialsPresent: boolean;
  missingCredentials: string[];
}

export interface Supervisor {
  readonly status: OrchestratorStatus;
  start(): Promise<void>;
  shutdown(signal: string): Promise<void>;
  getStateSnapshot(): OrchestratorState | null;
}

// Only the Technical Lead and Delivery Manager are durable primary roles.
// The Lead is responsible for dispatching independent QA/security/developer
// subagents inside its own Kimi session; we do not launch fake standalone
// roles for those specialities.
const PRIMARY_ROLES = ["technical-lead", "delivery-manager"] as const;

const KIMI_OAUTH_POLL_INTERVAL_MS = 30000;
const STATUS_CHECK_INTERVAL_MS = 10000;
const MAX_SEEN_MESSAGE_IDS = 1000;

export function createSupervisor(opts: SupervisorOptions): Supervisor {
  let status: OrchestratorStatus = opts.credentialsPresent
    ? "initializing"
    : "waiting-for-credentials";
  let server: http.Server | null = null;
  let larkConsumer: { child: ChildProcess; stop(): void } | null = null;
  const children = new Map<string, ChildProcess>();
  let state: OrchestratorState | null = null;
  let shutdownInProgress = false;
  let oauthPollTimer: ReturnType<typeof setInterval> | null = null;
  let statusCheckTimer: ReturnType<typeof setInterval> | null = null;

  const updateStatus = (next: OrchestratorStatus): void => {
    status = next;
  };

  const spawnRole = (role: string): ChildProcess => {
    const script = path.resolve(__dirname, "roles", "index.js");
    const child = spawn(process.execPath, [script, role], {
      env: {
        ...process.env,
        HOME: opts.cfg.stateDir,
        Q2_REPOSITORY: opts.cfg.repository,
        Q2_STATE_DIR: opts.cfg.stateDir,
        KIMI_CODE_HOME: opts.cfg.kimiCodeHome,
        XDG_CONFIG_HOME: opts.cfg.xdgConfigHome,
        KIMI_DISABLE_TELEMETRY: opts.cfg.kimiDisableTelemetry ? "1" : "0",
      },
      stdio: ["pipe", "pipe", "pipe"],
      detached: false,
    });
    child.stdout?.on("data", (chunk: Buffer) => {
      for (const line of chunk.toString("utf8").split("\n")) {
        if (line.trim()) {
          process.stdout.write(`[${role}] ${line}\n`);
        }
      }
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      for (const line of chunk.toString("utf8").split("\n")) {
        if (line.trim()) {
          process.stderr.write(`[${role}] ${line}\n`);
        }
      }
    });
    child.once("exit", (code, signal) => {
      children.delete(role);
      if (!shutdownInProgress) {
        process.stderr.write(
          `[supervisor] role ${role} exited code=${code} signal=${signal}\n`,
        );
        updateStatus("degraded");
      }
    });
    return child;
  };

  const startRoles = async (): Promise<void> => {
    const sessions = await opts.stateManager.scanSessions();
    const sessionByRole = new Map(sessions.map((s) => [s.role, s]));
    for (const role of PRIMARY_ROLES) {
      if (children.has(role)) continue;
      const existing = sessionByRole.get(role);
      // Never restart a completed goal into duplicate work.
      if (existing?.status === "completed") continue;
      children.set(role, spawnRole(role));
    }
  };

  const stopChildren = async (): Promise<void> => {
    shutdownInProgress = true;
    if (oauthPollTimer) {
      clearInterval(oauthPollTimer);
      oauthPollTimer = null;
    }
    if (statusCheckTimer) {
      clearInterval(statusCheckTimer);
      statusCheckTimer = null;
    }
    larkConsumer?.stop();
    larkConsumer = null;
    const procs = Array.from(children.entries());
    children.clear();
    for (const [, child] of procs) {
      child.kill("SIGTERM");
    }
    const timeouts = procs.map(
      ([, child]) =>
        new Promise<void>((resolve) => {
          const timer = setTimeout(() => {
            child.kill("SIGKILL");
            resolve();
          }, 10000);
          child.once("exit", () => {
            clearTimeout(timer);
            resolve();
          });
        }),
    );
    await Promise.all(timeouts);
  };

  const larkConfigured = (): boolean =>
    Boolean(opts.cfg.larkAppId && process.env.LARK_APP_SECRET);

  const formatLarkPrompt = (event: LarkMessageEvent, target: RoleTarget): string => {
    const who = event.sender_id;
    const where = event.chat_id;
    return `Lark ${event.chat_type} message to ${target} from ${who} in ${where}: ${event.content}`;
  };

  const startLarkConsumer = async (): Promise<void> => {
    state = await opts.stateManager.load();
    state.larkConfigured = larkConfigured();
    await opts.stateManager.save(state);

    if (!state.larkConfigured) {
      process.stdout.write(
        "[orchestrator] Lark not configured; chat routing unavailable\n",
      );
      return;
    }

    if (larkConsumer) return;

    const router = createLarkRouter({
      allowedChatIds: opts.cfg.larkAllowlistChatIds,
      allowedSenderIds: opts.cfg.larkAllowlistSenderIds,
      callbacks: {
        onRoute: (event, target) => {
          const child = children.get(target);
          if (child?.stdin?.writable) {
            const prompt = formatLarkPrompt(event, target);
            child.stdin.write(JSON.stringify({ type: "prompt", content: prompt }) + "\n");
          } else {
            process.stderr.write(
              `[orchestrator] cannot route Lark message to ${target}: process unavailable\n`,
            );
          }
        },
        onIgnored: (event, reason) => {
          process.stdout.write(
            `[orchestrator] ignored Lark message ${event.message_id}: ${reason}\n`,
          );
        },
      },
    });

    larkConsumer = createLarkConsumer({
      appId: opts.cfg.larkAppId!,
      appSecret: process.env.LARK_APP_SECRET!,
      callbacks: {
        onReady: async () => {
          process.stdout.write("[orchestrator] lark consumer ready\n");
          state = await opts.stateManager.load();
          state.larkConsumerReady = true;
          await opts.stateManager.save(state);
        },
        onEvent: async (event) => {
          state = await opts.stateManager.load();
          if (state.larkSeenMessageIds.includes(event.message_id)) {
            return;
          }
          state.larkSeenMessageIds.push(event.message_id);
          if (state.larkSeenMessageIds.length > MAX_SEEN_MESSAGE_IDS) {
            state.larkSeenMessageIds.shift();
          }
          await opts.stateManager.save(state);
          router.handle(event);
        },
        onError: async (message) => {
          process.stderr.write(`[orchestrator] lark consumer error: ${message}\n`);
          state = await opts.stateManager.load();
          state.larkConsumerReady = false;
          await opts.stateManager.save(state);
          updateStatus("degraded");
        },
      },
    });
  };

  const evaluateStatus = async (): Promise<void> => {
    state = await opts.stateManager.load();

    if (!state.kimiOAuthReady) {
      updateStatus("waiting-for-kimi-oauth");
      return;
    }

    const sessions = await opts.stateManager.scanSessions();
    const sessionByRole = new Map(sessions.map((s) => [s.role, s]));

    // Detect quota pause from any primary role session.
    let anyPaused = false;
    for (const role of PRIMARY_ROLES) {
      const s = sessionByRole.get(role);
      if (s?.status === "paused") {
        anyPaused = true;
        break;
      }
    }
    if (anyPaused && !state.quotaPaused) {
      state.quotaPaused = true;
      await opts.stateManager.save(state);
    }

    if (state.quotaPaused) {
      updateStatus("degraded");
      return;
    }

    // Require a running real session for every primary role.
    for (const role of PRIMARY_ROLES) {
      const s = sessionByRole.get(role);
      const child = children.get(role);
      if (s?.status !== "running" || !child) {
        updateStatus("degraded");
        return;
      }
    }

    if (state.larkConfigured && !state.larkConsumerReady) {
      updateStatus("degraded");
      return;
    }

    updateStatus("ready");
  };

  const scheduleStatusChecks = (): void => {
    if (statusCheckTimer) return;
    statusCheckTimer = setInterval(async () => {
      try {
        await startRoles();
        await startLarkConsumer();
        await opts.quotaMonitor.check();
        await evaluateStatus();
      } catch (err) {
        process.stderr.write(`[orchestrator] status check error: ${err}\n`);
      }
    }, STATUS_CHECK_INTERVAL_MS);
  };

  const checkOAuthAndBoot = async (): Promise<void> => {
    await opts.kimiOAuth.ensureDirectory();
    const ready = await opts.kimiOAuth.hasValidSession();
    state = await opts.stateManager.load();
    state.kimiOAuthReady = ready;
    state.lastKimiOAuthCheckAt = new Date().toISOString();
    await opts.stateManager.save(state);

    if (ready) {
      if (oauthPollTimer) {
        clearInterval(oauthPollTimer);
        oauthPollTimer = null;
      }
      await startLarkConsumer();
      await startRoles();
      scheduleStatusChecks();
      await evaluateStatus();
      return;
    }

    updateStatus("waiting-for-kimi-oauth");
    process.stdout.write(`[orchestrator] ${kimiOAuthInstructions(opts.cfg.kimiCodeHome)}\n`);

    if (!oauthPollTimer) {
      oauthPollTimer = setInterval(async () => {
        try {
          await checkOAuthAndBoot();
        } catch (err) {
          process.stderr.write(`[orchestrator] OAuth poll error: ${err}\n`);
        }
      }, KIMI_OAUTH_POLL_INTERVAL_MS);
    }
  };

  return {
    get status() {
      return status;
    },

    getStateSnapshot(): OrchestratorState | null {
      return state;
    },

    async start(): Promise<void> {
      server = createServer({
        cfg: opts.cfg,
        status: () => status,
        missingCredentials: () => opts.missingCredentials,
        state: () => state,
      });
      await new Promise<void>((resolve, reject) => {
        server?.listen(opts.cfg.port, "0.0.0.0", () => {
          resolve();
        });
        server?.once("error", reject);
      });

      if (!opts.credentialsPresent) {
        updateStatus("waiting-for-credentials");
        return;
      }

      await checkOAuthAndBoot();
    },

    async shutdown(signal: string): Promise<void> {
      updateStatus("shutting-down");
      await stopChildren();
      if (server) {
        await new Promise<void>((resolve) => server?.close(() => resolve()));
        server = null;
      }
      await opts.lock.release();
    },
  };
}
