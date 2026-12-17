/**
 * Process supervisor for the q2 team orchestrator.
 *
 * Manages the health server, single-writer state lock, real Kimi primary role
 * processes, the official `lark-cli event consume` consumer, Kimi OAuth
 * readiness polling, quota recovery, and graceful shutdown. Status is never
 * reported ready until real primary role sessions and the Lark consumer (when
 * configured) are independently true. Intentionally completed roles are
 * healthy; blocked, failed, or quota-paused roles degrade readiness truthfully.
 */

import { spawn, type ChildProcess } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import http from "node:http";
import type { OrchestratorConfig, OrchestratorStatus } from "./config.js";
import { redactSecrets } from "./config.js";
import {
  newestSessionForRole,
  newestSessionsByRole,
  type StateManager,
  type OrchestratorState,
  type SessionState,
} from "./state.js";
import { buildGitHubAuthEnv } from "./github-auth.js";
import type { LockHandle } from "./lock.js";
import type { QuotaMonitor } from "./quota.js";
import { computeQuotaResetAt } from "./quota.js";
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
  /** Lark CLI binary override (tests inject a mock here). */
  larkBin?: string;
  /** First Lark consumer retry delay; doubles per attempt. */
  larkRetryBaseMs?: number;
  /** Upper bound for the Lark consumer retry backoff. */
  larkRetryCapMs?: number;
  /** Role child factory override (tests inject mock children here). */
  roleSpawner?: (role: string) => ChildProcess;
  /** Override for the periodic status/supervision tick. */
  statusCheckIntervalMs?: number;
  /** Base delay before relaunching a role that exited abnormally. */
  roleRestartBaseMs?: number;
  /** Upper bound for abnormal role exit backoff. */
  roleRestartCapMs?: number;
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
const LARK_RETRY_BASE_MS = 2000;
const LARK_RETRY_CAP_MS = 60000;
const ROLE_RESTART_BASE_MS = 5000;
const ROLE_RESTART_CAP_MS = 60000;

export interface RoleLiveness {
  role: string;
  session: SessionState | undefined;
  childAlive: boolean;
}

/**
 * Truthful readiness for the durable primary roles:
 * - "completed" is an intentional terminal state and stays healthy;
 * - "blocked" and "failed" need attention and degrade readiness;
 * - "paused" means quota recovery (or an operator hold) and is degraded;
 * - "running" is only healthy while its process is actually alive.
 */
export function evaluatePrimaryRoles(entries: RoleLiveness[]): "ready" | "degraded" {
  for (const entry of entries) {
    const status = entry.session?.status;
    if (status === "completed") continue;
    if (status === "blocked" || status === "failed") return "degraded";
    if (status === "paused") return "degraded";
    if (status === "running" && entry.childAlive) continue;
    return "degraded";
  }
  return "ready";
}

function parseRoleEvent(line: string): { type?: string } | null {
  try {
    const parsed: unknown = JSON.parse(line);
    if (typeof parsed === "object" && parsed !== null && "type" in parsed) {
      return parsed as { type?: string };
    }
  } catch {
    // Non-JSON child output is forwarded to logs unchanged.
  }
  return null;
}

export function createSupervisor(opts: SupervisorOptions): Supervisor {
  const supervisorStartedAtMs = Date.now();
  let status: OrchestratorStatus = opts.credentialsPresent
    ? "initializing"
    : "waiting-for-credentials";
  let server: http.Server | null = null;
  let larkConsumer: { child: ChildProcess; stop(): void } | null = null;
  const pendingLarkCallbacks = new Set<Promise<void>>();
  let larkRetryTimer: ReturnType<typeof setTimeout> | null = null;
  let larkRetryAttempt = 0;
  const larkRetryBaseMs = opts.larkRetryBaseMs ?? LARK_RETRY_BASE_MS;
  const larkRetryCapMs = opts.larkRetryCapMs ?? LARK_RETRY_CAP_MS;
  const roleRestartBaseMs = opts.roleRestartBaseMs ?? ROLE_RESTART_BASE_MS;
  const roleRestartCapMs = opts.roleRestartCapMs ?? ROLE_RESTART_CAP_MS;
  const children = new Map<string, ChildProcess>();
  // Terminal states reached during THIS supervisor process are never
  // relaunched by the periodic tick (no hot-looping completed roles). A fresh
  // service boot creates a fresh supervisor with empty sets, so completed
  // sessions from an earlier boot always start a new delivery cycle.
  const completedRoles = new Set<string>();
  const blockedRoles = new Set<string>();
  const roleFailures = new Map<string, number>();
  const roleRetryAt = new Map<string, number>();
  let state: OrchestratorState | null = null;
  let shutdownInProgress = false;
  let oauthPollTimer: ReturnType<typeof setInterval> | null = null;
  let statusCheckTimer: ReturnType<typeof setInterval> | null = null;
  let activeStatusTick: Promise<void> | null = null;

  const updateStatus = (next: OrchestratorStatus): void => {
    status = next;
  };

  const spawnRole = async (role: string): Promise<ChildProcess> => {
    const script = path.resolve(__dirname, "roles", "index.js");
    const env = await buildGitHubAuthEnv(
      {
        ...process.env,
        HOME: opts.cfg.stateDir,
        Q2_REPOSITORY: opts.cfg.repository,
        Q2_STATE_DIR: opts.cfg.stateDir,
        KIMI_CODE_HOME: opts.cfg.kimiCodeHome,
        XDG_CONFIG_HOME: opts.cfg.xdgConfigHome,
        KIMI_DISABLE_TELEMETRY: opts.cfg.kimiDisableTelemetry ? "1" : "0",
      },
      { repository: opts.cfg.repository, stateDir: opts.cfg.stateDir },
    );
    return spawn(process.execPath, [script, role], {
      env,
      stdio: ["pipe", "pipe", "pipe"],
      detached: false,
    });
  };

  const attachRoleLifecycle = (role: string, child: ChildProcess): void => {
    const startedAtMs = Date.now();
    const runState = { sawCompleted: false, sawStarted: false };
    child.stdout?.on("data", (chunk: Buffer) => {
      for (const line of chunk.toString("utf8").split("\n")) {
        if (line.trim()) {
          process.stdout.write(`[${role}] ${line}\n`);
          const event = parseRoleEvent(line);
          if (event?.type === "role.completed") runState.sawCompleted = true;
          if (event?.type === "role.started") {
            runState.sawStarted = true;
            roleFailures.delete(role);
            roleRetryAt.delete(role);
          }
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
      if (shutdownInProgress) return;
      process.stderr.write(
        `[supervisor] role ${role} exited code=${code} signal=${signal}\n`,
      );
      void recordRoleExit(role, startedAtMs, runState);
    });
  };

  const recordRoleExit = async (
    role: string,
    startedAtMs: number,
    runState: { sawCompleted: boolean; sawStarted: boolean },
  ): Promise<void> => {
    try {
      const latest = newestSessionForRole(await opts.stateManager.scanSessions(), role);
      const touchedThisRun =
        latest !== undefined && Date.parse(latest.lastHeartbeatAt) >= startedAtMs;
      if (runState.sawCompleted || (touchedThisRun && latest.status === "completed")) {
        completedRoles.add(role);
        roleFailures.delete(role);
        roleRetryAt.delete(role);
        await evaluateStatus();
        return;
      }
      if (touchedThisRun && latest.status === "blocked") {
        // Blocked goals need attention; relaunching every 10s would hot-loop.
        blockedRoles.add(role);
        updateStatus("degraded");
        return;
      }
      if (touchedThisRun && latest.status === "paused") {
        await evaluateStatus();
        return;
      }
      if (!runState.sawStarted) {
        const attempt = (roleFailures.get(role) ?? 0) + 1;
        roleFailures.set(role, attempt);
        const delay = Math.min(
          roleRestartCapMs,
          roleRestartBaseMs * 2 ** Math.min(attempt - 1, 10),
        );
        roleRetryAt.set(role, Date.now() + delay);
      }
      updateStatus("degraded");
    } catch (err) {
      process.stderr.write(`[supervisor] post-exit check failed for ${role}: ${err}\n`);
      updateStatus("degraded");
    }
  };

  const startRoles = async (): Promise<void> => {
    if (shutdownInProgress) return;
    const st = await opts.stateManager.load();
    const sessions = await opts.stateManager.scanSessions();
    const sessionByRole = newestSessionsByRole(sessions);
    for (const role of PRIMARY_ROLES) {
      if (children.has(role) || completedRoles.has(role) || blockedRoles.has(role)) continue;
      const existing = sessionByRole.get(role);
      const touchedThisBoot =
        existing !== undefined && Date.parse(existing.lastHeartbeatAt) >= supervisorStartedAtMs;
      if (touchedThisBoot && existing.status === "completed") {
        completedRoles.add(role);
        continue;
      }
      if (touchedThisBoot && existing.status === "blocked") {
        blockedRoles.add(role);
        continue;
      }
      // While quota is paused, paused roles wait for reset-aware recovery
      // instead of hot-looping fresh sessions against an exhausted quota.
      if (st.quotaPaused && existing?.status === "paused") continue;
      const retryAt = roleRetryAt.get(role);
      if (retryAt !== undefined && Date.now() < retryAt) continue;
      const child = opts.roleSpawner
        ? opts.roleSpawner(role)
        : await spawnRole(role);
      if (shutdownInProgress) {
        child.kill("SIGTERM");
        continue;
      }
      children.set(role, child);
      attachRoleLifecycle(role, child);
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
    if (larkRetryTimer) {
      clearTimeout(larkRetryTimer);
      larkRetryTimer = null;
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
    if (activeStatusTick) {
      await activeStatusTick;
    }
    if (pendingLarkCallbacks.size > 0) {
      await Promise.allSettled(Array.from(pendingLarkCallbacks));
    }
  };

  const larkConfigured = (): boolean =>
    Boolean(opts.cfg.larkAppId && process.env.LARK_APP_SECRET);

  const formatLarkPrompt = (event: LarkMessageEvent, target: RoleTarget): string => {
    const who = event.sender_id;
    const where = event.chat_id;
    return `Lark ${event.chat_type} message to ${target} from ${who} in ${where}: ${event.content}`;
  };

  const launchLarkConsumer = (): void => {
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

    const track = (work: () => Promise<void>): void => {
      const promise = work().finally(() => {
        pendingLarkCallbacks.delete(promise);
      });
      pendingLarkCallbacks.add(promise);
    };

    const consumer = createLarkConsumer({
      larkBin: opts.larkBin,
      appId: opts.cfg.larkAppId!,
      appSecret: process.env.LARK_APP_SECRET!,
      callbacks: {
        onReady: () => {
          track(async () => {
            if (shutdownInProgress || larkConsumer !== consumer) return;
            process.stdout.write("[orchestrator] lark consumer ready\n");
            larkRetryAttempt = 0;
            const next = await opts.stateManager.load();
            if (shutdownInProgress || larkConsumer !== consumer) return;
            next.larkConsumerReady = true;
            next.larkError = null;
            state = next;
            await opts.stateManager.save(next);
          });
        },
        onEvent: (event) => {
          track(async () => {
            if (shutdownInProgress || larkConsumer !== consumer) return;
            const next = await opts.stateManager.load();
            if (next.larkSeenMessageIds.includes(event.message_id)) {
              return;
            }
            next.larkSeenMessageIds.push(event.message_id);
            if (next.larkSeenMessageIds.length > MAX_SEEN_MESSAGE_IDS) {
              next.larkSeenMessageIds.shift();
            }
            state = next;
            await opts.stateManager.save(next);
            if (!shutdownInProgress) router.handle(event);
          });
        },
        onError: (message) => {
          track(async () => {
            const redacted = redactSecrets(message);
            process.stderr.write(`[orchestrator] lark consumer error: ${redacted}\n`);
            const next = await opts.stateManager.load();
            next.larkConsumerReady = false;
            next.larkError = redacted;
            state = next;
            if (!shutdownInProgress) {
              await opts.stateManager.save(next);
            }
            if (larkConsumer === consumer) {
              larkConsumer = null;
            }
            if (shutdownInProgress) return;
            updateStatus("degraded");
            scheduleLarkRetry();
          });
        },
      },
    });
    larkConsumer = consumer;
  };

  // Bounded backoff: the delay doubles per attempt up to a fixed cap. The
  // retry timer is the only restart path, so a startup/network failure never
  // permanently disables Lark routing until redeploy.
  const scheduleLarkRetry = (): void => {
    if (shutdownInProgress || !larkConfigured()) return;
    if (larkRetryTimer) return;
    const delay = Math.min(larkRetryCapMs, larkRetryBaseMs * 2 ** larkRetryAttempt);
    larkRetryAttempt += 1;
    larkRetryTimer = setTimeout(() => {
      larkRetryTimer = null;
      if (!larkConsumer && !shutdownInProgress) {
        launchLarkConsumer();
      }
    }, delay);
  };

  const startLarkConsumer = async (): Promise<void> => {
    state = await opts.stateManager.load();
    state.larkConfigured = larkConfigured();
    if (state.larkError === undefined) state.larkError = null;
    if (state.quotaResetAt === undefined) state.quotaResetAt = null;
    await opts.stateManager.save(state);

    if (!state.larkConfigured) {
      process.stdout.write(
        "[orchestrator] Lark not configured; chat routing unavailable\n",
      );
      return;
    }

    if (larkConsumer || larkRetryTimer) return;
    launchLarkConsumer();
  };

  const evaluateStatus = async (): Promise<void> => {
    state = await opts.stateManager.load();

    if (!state.kimiOAuthReady) {
      updateStatus("waiting-for-kimi-oauth");
      return;
    }

    const sessions = await opts.stateManager.scanSessions();
    const sessionByRole = newestSessionsByRole(sessions);

    // Keep the persisted session mirror truthful for /status consumers.
    const sessionsChanged =
      JSON.stringify(state.sessions) !== JSON.stringify(sessions);
    if (sessionsChanged) {
      state.sessions = sessions;
      await opts.stateManager.save(state);
    }

    // Detect quota pause from any primary role session and latch the reset
    // window from the structured CLI signal (or the default window).
    let pausedSession: SessionState | undefined;
    for (const role of PRIMARY_ROLES) {
      const s = sessionByRole.get(role);
      if (s?.status === "paused") {
        pausedSession = s;
        break;
      }
    }
    if (pausedSession && !state.quotaPaused) {
      state.quotaPaused = true;
      state.quotaResetAt = computeQuotaResetAt(new Date(), pausedSession.quotaResetAt);
      await opts.stateManager.save(state);
    }

    if (state.quotaPaused) {
      updateStatus("degraded");
      return;
    }

    const liveness: RoleLiveness[] = PRIMARY_ROLES.map((role) => ({
      role,
      session: sessionByRole.get(role),
      childAlive: children.has(role),
    }));
    if (evaluatePrimaryRoles(liveness) !== "ready") {
      updateStatus("degraded");
      return;
    }

    if (state.larkConfigured && !state.larkConsumerReady) {
      updateStatus("degraded");
      return;
    }

    updateStatus("ready");
  };

  const scheduleStatusChecks = (): void => {
    if (statusCheckTimer) return;
    statusCheckTimer = setInterval(() => {
      if (shutdownInProgress || activeStatusTick) return;
      activeStatusTick = (async () => {
        try {
          await startRoles();
          if (shutdownInProgress) return;
          await startLarkConsumer();
          await opts.quotaMonitor.check();
          await evaluateStatus();
        } catch (err) {
          if (!shutdownInProgress) {
            process.stderr.write(`[orchestrator] status check error: ${err}\n`);
          }
        }
      })().finally(() => {
        activeStatusTick = null;
      });
    }, opts.statusCheckIntervalMs ?? STATUS_CHECK_INTERVAL_MS);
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
