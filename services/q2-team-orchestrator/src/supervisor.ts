/**
 * Process supervisor for the q2 team orchestrator.
 *
 * Manages the health server, single-writer state lock, child role processes,
 * Lark webhook listener, and graceful shutdown. If credentials are missing the
 * supervisor stays alive without spawning agents.
 */

import { spawn, type ChildProcess } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import http from "node:http";
import type { OrchestratorConfig, OrchestratorStatus } from "./config.js";
import type { StateManager, OrchestratorState } from "./state.js";
import type { LockHandle } from "./lock.js";
import type { QuotaMonitor } from "./quota.js";
import { createServer } from "./server.js";
import { createLarkServer } from "./lark-server.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export interface SupervisorOptions {
  cfg: OrchestratorConfig;
  stateManager: StateManager;
  lock: LockHandle;
  quotaMonitor: QuotaMonitor;
  credentialsPresent: boolean;
  missingCredentials: string[];
}

export interface Supervisor {
  readonly status: OrchestratorStatus;
  start(): Promise<void>;
  shutdown(signal: string): Promise<void>;
  getStateSnapshot(): OrchestratorState | null;
}

const ROLES = [
  "technical-lead",
  "delivery-manager",
  "independent-qa",
  "security-reviewer",
  "quota-recovery",
] as const;

export function createSupervisor(opts: SupervisorOptions): Supervisor {
  let status: OrchestratorStatus = opts.credentialsPresent
    ? "initializing"
    : "waiting-for-credentials";
  let server: http.Server | null = null;
  let larkServer: http.Server | null = null;
  const children = new Map<string, ChildProcess>();
  let state: OrchestratorState | null = null;
  let shutdownInProgress = false;

  const updateStatus = (next: OrchestratorStatus): void => {
    status = next;
  };

  const spawnRole = (role: string): ChildProcess => {
    const script = path.resolve(__dirname, "roles", "index.js");
    const child = spawn(process.execPath, [script, role], {
      env: {
        ...process.env,
        Q2_REPOSITORY: opts.cfg.repository,
        Q2_STATE_DIR: opts.cfg.stateDir,
        KIMI_CODE_HOME: opts.cfg.kimiCodeHome,
        XDG_CONFIG_HOME: opts.cfg.xdgConfigHome,
        KIMI_MODEL_API_KEY: process.env.KIMI_MODEL_API_KEY ?? "",
        KIMI_MODEL_API_BASE: process.env.KIMI_MODEL_API_BASE ?? "",
        KIMI_MODEL_NAME: process.env.KIMI_MODEL_NAME ?? "",
        KIMI_DISABLE_TELEMETRY: opts.cfg.kimiDisableTelemetry ? "1" : "0",
      },
      stdio: ["ignore", "pipe", "pipe"],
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
    if (!opts.credentialsPresent) return;
    state = await opts.stateManager.load();
    state.bootedAt = new Date().toISOString();
    await opts.stateManager.save(state);
    for (const role of ROLES) {
      if (children.has(role)) continue;
      children.set(role, spawnRole(role));
    }
    updateStatus("ready");
  };

  const stopChildren = async (): Promise<void> => {
    shutdownInProgress = true;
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

      if (opts.credentialsPresent) {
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
        await startRoles();
      } else {
        updateStatus("waiting-for-credentials");
      }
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
