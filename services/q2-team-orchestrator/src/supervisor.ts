/**
 * Process supervisor for the q2 team orchestrator.
 *
 * Manages the health server, single-writer state lock, child role processes,
 * Lark webhook listener, Kimi OAuth readiness polling, and graceful shutdown.
 * If non-Kimi credentials are missing the supervisor stays alive without
 * spawning agents. If the Kimi OAuth session is missing it waits for an admin
 * to complete a fresh cloud device login inside the service.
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
import { createLarkServer } from "./lark-server.js";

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

export function createSupervisor(opts: SupervisorOptions): Supervisor {
  let status: OrchestratorStatus = opts.credentialsPresent
    ? "initializing"
    : "waiting-for-credentials";
  let server: http.Server | null = null;
  let larkServer: http.Server | null = null;
  const children = new Map<string, ChildProcess>();
  let state: OrchestratorState | null = null;
  let shutdownInProgress = false;
  let oauthPollTimer: ReturnType<typeof setInterval> | null = null;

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
    child.once("exit", (code) => {
      children.delete(role);
      if (!shutdownInProgress && code !== 0) {
        process.stderr.write(`[supervisor] role ${role} exited ${code}, marking degraded\n`);
        updateStatus("degraded");
      }
    });
    return child;
  };

  const startRoles = async (): Promise<void> => {
    state = await opts.stateManager.load();
    state.bootedAt = new Date().toISOString();
    await opts.stateManager.save(state);
    for (const role of PRIMARY_ROLES) {
      if (children.has(role)) continue;
      children.set(role, spawnRole(role));
    }
    updateStatus("ready");
  };

  const stopChildren = async (): Promise<void> => {
    shutdownInProgress = true;
    if (oauthPollTimer) {
      clearInterval(oauthPollTimer);
      oauthPollTimer = null;
    }
    const procs = Array.from(children.entries());
    children.clear();
    for (const [role, child] of procs) {
      child.kill("SIGTERM");
    }
    const timeouts = procs.map(
      ([role, child]) =>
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

  const maybeStartLarkServer = async (): Promise<void> => {
    if (opts.cfg.larkAppId && process.env.LARK_APP_SECRET) {
      larkServer = createLarkServer({
        port: opts.cfg.larkWebhookPort,
        host: "0.0.0.0",
        cfg: {
          appId: opts.cfg.larkAppId,
          appSecret: process.env.LARK_APP_SECRET,
        },
      });
      await new Promise<void>((resolve, reject) => {
        larkServer?.listen(opts.cfg.larkWebhookPort, "0.0.0.0", () => {
          resolve();
        });
        larkServer?.once("error", reject);
      });
    }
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
      await maybeStartLarkServer();
      await startRoles();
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
      if (larkServer) {
        await new Promise<void>((resolve) => larkServer?.close(() => resolve()));
        larkServer = null;
      }
      await opts.lock.release();
    },
  };
}
