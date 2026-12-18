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
import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import http from "node:http";
import type { OrchestratorConfig, OrchestratorStatus } from "./config.js";
import { redactSecrets } from "./config.js";
import {
  newestSessionsByRole,
  type PendingLarkPrompt,
  type StateManager,
  type OrchestratorState,
  type SessionState,
} from "./state.js";
import { buildGitHubAuthEnv, redactGitHubToken } from "./github-auth.js";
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
const ROLE_SHUTDOWN_GRACE_MS = 10000;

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

function hasExited(child: ChildProcess): boolean {
  return child.exitCode != null || child.signalCode != null;
}

/**
 * Detect a still-running in-flight turn recorded by an earlier supervisor boot
 * so a redeploy never spawns a duplicate `kimi -S` against the same session.
 * On Linux, verifies /proc state (excluding zombies) and cmdline to guard
 * against PID reuse; elsewhere requires a recent heartbeat.
 */
export function isLiveTurnProcess(session: SessionState | undefined): boolean {
  if (
    !session ||
    session.status !== "running" ||
    typeof session.pid !== "number" ||
    session.pid <= 1
  ) {
    return false;
  }
  const pid = session.pid;
  try {
    process.kill(pid, 0);
  } catch {
    return false;
  }
  if (existsSync("/proc")) {
    try {
      const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
      if (stat.split(" ")[2] === "Z") return false;
      const cmd = readFileSync(`/proc/${pid}/cmdline`, "utf8");
      return cmd.length > 0 && /kimi|roles\/index\.js/.test(cmd);
    } catch {
      return false;
    }
  }
  const heartbeatMs = Date.parse(session.lastHeartbeatAt);
  return !Number.isNaN(heartbeatMs) && Date.now() - heartbeatMs < 30000;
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
  const bootId = randomUUID();
  let status: OrchestratorStatus = opts.credentialsPresent
    ? "initializing"
    : "waiting-for-credentials";
  let server: http.Server | null = null;
  let larkConsumer: { child: ChildProcess; stop(): Promise<void> } | null = null;
  const pendingLarkCallbacks = new Set<Promise<void>>();
  let larkEventChain: Promise<void> = Promise.resolve();
  const inFlightLarkIds = new Set<string>();
  let larkRetryTimer: ReturnType<typeof setTimeout> | null = null;
  let larkRetryAttempt = 0;
  const larkRetryBaseMs = opts.larkRetryBaseMs ?? LARK_RETRY_BASE_MS;
  const larkRetryCapMs = opts.larkRetryCapMs ?? LARK_RETRY_CAP_MS;
  const roleRestartBaseMs = opts.roleRestartBaseMs ?? ROLE_RESTART_BASE_MS;
  const roleRestartCapMs = opts.roleRestartCapMs ?? ROLE_RESTART_CAP_MS;
  const children = new Map<string, ChildProcess>();
  const spawningRoles = new Set<string>();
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
  // Serializes periodic supervision ticks with child-exit reconciliation so a
  // quota resume and a newly latched pause can never interleave.
  let supervisionChain: Promise<void> = Promise.resolve();
  let roleToken: string | null = null;

  const enqueueSupervision = <T>(work: () => Promise<T>): Promise<T> => {
    const next = supervisionChain.then(work, work);
    supervisionChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  };

  const redactLog = (line: string): string => redactGitHubToken(line, roleToken);

  const redactLarkError = (message: string): string => {
    let redacted = redactLog(message);
    const appSecret = process.env.LARK_APP_SECRET;
    if (appSecret && appSecret.length >= 6) {
      redacted = redacted.split(appSecret).join("[REDACTED]");
    }
    return redacted;
  };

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
        Q2_SUPERVISOR_BOOT_ID: bootId,
        KIMI_CODE_HOME: opts.cfg.kimiCodeHome,
        XDG_CONFIG_HOME: opts.cfg.xdgConfigHome,
        KIMI_DISABLE_TELEMETRY: opts.cfg.kimiDisableTelemetry ? "1" : "0",
      },
      { repository: opts.cfg.repository, stateDir: opts.cfg.stateDir },
    );
    roleToken = env.GH_TOKEN ?? env.GITHUB_TOKEN ?? roleToken;
    return spawn(process.execPath, [script, role], {
      env,
      stdio: ["pipe", "pipe", "pipe"],
      detached: false,
    });
  };

  const attachRoleLifecycle = (role: string, child: ChildProcess): void => {
    const startedAtMs = Date.now();
    const runState = { sawCompleted: false };
    child.stdout?.on("data", (chunk: Buffer) => {
      for (const line of chunk.toString("utf8").split("\n")) {
        if (line.trim()) {
          process.stdout.write(`[${role}] ${redactLog(line)}\n`);
          const event = parseRoleEvent(line);
          if (event?.type === "role.completed") runState.sawCompleted = true;
        }
      }
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      for (const line of chunk.toString("utf8").split("\n")) {
        if (line.trim()) {
          process.stderr.write(`[${role}] ${redactLog(line)}\n`);
        }
      }
    });
    child.once("error", (err) => {
      process.stderr.write(`[supervisor] role ${role} spawn error: ${redactLog(err.message)}\n`);
    });
    child.once("exit", (code, signal) => {
      children.delete(role);
      if (shutdownInProgress) return;
      // Set a provisional backoff synchronously so a concurrent status tick
      // cannot respawn the role before the async post-exit check completes.
      if (!runState.sawCompleted) {
        roleRetryAt.set(role, Date.now() + roleRestartBaseMs);
      }
      process.stderr.write(
        `[supervisor] role ${role} exited code=${code} signal=${signal}\n`,
      );
      void enqueueSupervision(() => recordRoleExit(role, startedAtMs, runState));
    });
  };

  const recordRoleExit = async (
    role: string,
    startedAtMs: number,
    runState: { sawCompleted: boolean },
  ): Promise<void> => {
    if (shutdownInProgress) return;
    try {
      const latest = newestSessionsByRole(await opts.stateManager.scanSessions()).get(role);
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
        roleFailures.delete(role);
        roleRetryAt.delete(role);
        updateStatus("degraded");
        return;
      }
      if (touchedThisRun && latest.status === "paused") {
        roleFailures.delete(role);
        roleRetryAt.delete(role);
        await evaluateStatus();
        return;
      }
      // Any abnormal exit (including after role.started) backs off
      // exponentially so a crash-looping role never spins every tick.
      const attempt = (roleFailures.get(role) ?? 0) + 1;
      roleFailures.set(role, attempt);
      const delay = Math.min(
        roleRestartCapMs,
        roleRestartBaseMs * 2 ** Math.min(attempt - 1, 10),
      );
      roleRetryAt.set(role, Date.now() + delay);
      updateStatus("degraded");
    } catch (err) {
      process.stderr.write(`[supervisor] post-exit check failed for ${role}: ${redactLog(String(err))}\n`);
      updateStatus("degraded");
    }
  };

  const startRoles = async (): Promise<void> => {
    if (shutdownInProgress) return;
    const st = await opts.stateManager.load();
    // Never spawn any role turn while the subscription quota is paused.
    if (st.quotaPaused) return;
    const sessions = await opts.stateManager.scanSessions();
    const sessionByRole = newestSessionsByRole(sessions);
    for (const role of PRIMARY_ROLES) {
      if (
        children.has(role) ||
        spawningRoles.has(role) ||
        completedRoles.has(role) ||
        blockedRoles.has(role)
      ) {
        continue;
      }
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
      if (isLiveTurnProcess(existing)) {
        // A turn from a prior boot is still running against this session;
        // never spawn a duplicate `kimi -S` while its process is alive.
        continue;
      }
      const retryAt = roleRetryAt.get(role);
      if (retryAt !== undefined && Date.now() < retryAt) continue;
      spawningRoles.add(role);
      let child: ChildProcess;
      try {
        child = opts.roleSpawner
          ? opts.roleSpawner(role)
          : await spawnRole(role);
      } finally {
        spawningRoles.delete(role);
      }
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
    const consumerStop = larkConsumer ? larkConsumer.stop() : Promise.resolve();
    larkConsumer = null;
    const procs = Array.from(children.entries());
    children.clear();
    for (const [, child] of procs) {
      if (!hasExited(child)) child.kill("SIGTERM");
    }
    const timeouts = procs.map(
      ([, child]) =>
        new Promise<void>((resolve) => {
          if (hasExited(child)) {
            resolve();
            return;
          }
          const timer = setTimeout(() => {
            try {
              child.kill("SIGKILL");
            } catch {
              // Already exited.
            }
            resolve();
          }, ROLE_SHUTDOWN_GRACE_MS);
          child.once("exit", () => {
            clearTimeout(timer);
            resolve();
          });
        }),
    );
    await Promise.all([consumerStop, ...timeouts]);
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

  const writePromptToRole = (target: RoleTarget, prompt: string): Promise<boolean> => {
    const child = children.get(target);
    const stdin = child?.stdin;
    if (!child || hasExited(child) || !stdin || !stdin.writable) {
      return Promise.resolve(false);
    }
    const line = JSON.stringify({ type: "prompt", content: prompt }) + "\n";
    return new Promise<boolean>((resolve) => {
      let settled = false;
      const done = (ok: boolean): void => {
        if (settled) return;
        settled = true;
        resolve(ok);
      };
      try {
        stdin.write(line, (err?: Error | null) => {
          if (err) {
            process.stderr.write(
              `[orchestrator] Lark handoff to ${target} failed: ${redactLog(err.message)}\n`,
            );
            done(false);
          } else {
            done(true);
          }
        });
      } catch (err) {
        done(false);
      }
    });
  };

  const appendSeenId = (st: OrchestratorState, messageId: string): boolean => {
    if (st.larkSeenMessageIds.includes(messageId)) return false;
    st.larkSeenMessageIds.push(messageId);
    if (st.larkSeenMessageIds.length > MAX_SEEN_MESSAGE_IDS) {
      st.larkSeenMessageIds.shift();
    }
    return true;
  };

  const flushPendingLarkPrompts = (): Promise<void> => {
    return track(async () => {
      if (shutdownInProgress) return;
      const snapshot = await opts.stateManager.load();
      const pending = snapshot.larkPendingPrompts ?? [];
      if (pending.length === 0) return;
      const remaining: PendingLarkPrompt[] = [];
      const handedOff = new Set<string>();
      for (const item of pending) {
        if (await writePromptToRole(item.target, item.prompt)) {
          handedOff.add(item.messageId);
        } else {
          remaining.push(item);
        }
      }
      state = await opts.stateManager.updateState((st) => {
        st.larkPendingPrompts = remaining;
        for (const messageId of handedOff) {
          if (!remaining.some((p) => p.messageId === messageId)) {
            appendSeenId(st, messageId);
          }
        }
      });
    });
  };

  const launchLarkConsumer = (): void => {
    const router = createLarkRouter({
      allowedChatIds: opts.cfg.larkAllowlistChatIds,
      allowedSenderIds: opts.cfg.larkAllowlistSenderIds,
      callbacks: {
        onRoute: () => {},
        onIgnored: (event, reason) => {
          process.stdout.write(
            `[orchestrator] ignored Lark message ${event.message_id}: ${reason}\n`,
          );
        },
      },
    });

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
            state = await opts.stateManager.updateState((st) => {
              if (st.larkConsumerReady && st.larkError === null) return false;
              st.larkConsumerReady = true;
              st.larkError = null;
            });
            await evaluateStatus();
          });
        },
        onEvent: (event) => {
          if (inFlightLarkIds.has(event.message_id)) return;
          inFlightLarkIds.add(event.message_id);
          track(async () => {
            try {
              if (shutdownInProgress || larkConsumer !== consumer) return;
              const current = await opts.stateManager.load();
              if (current.larkSeenMessageIds.includes(event.message_id)) return;

              const decision = router.decide(event);
              if (decision.action === "ignore") {
                process.stdout.write(
                  `[orchestrator] ignored Lark message ${event.message_id}: ${decision.reason}\n`,
                );
                state = await opts.stateManager.updateState((st) => {
                  st.larkPendingPrompts = (st.larkPendingPrompts ?? []).filter(
                    (p) => p.messageId !== event.message_id,
                  );
                  return appendSeenId(st, event.message_id);
                });
                return;
              }

              const undelivered: RoleTarget[] = [];
              for (const target of decision.targets) {
                const delivered = await writePromptToRole(
                  target,
                  formatLarkPrompt(event, target),
                );
                if (!delivered) undelivered.push(target);
              }

              state = await opts.stateManager.updateState((st) => {
                const pending = (st.larkPendingPrompts ?? []).filter(
                  (p) => p.messageId !== event.message_id,
                );
                for (const target of undelivered) {
                  pending.push({
                    messageId: event.message_id,
                    target,
                    prompt: formatLarkPrompt(event, target),
                    queuedAt: new Date().toISOString(),
                  });
                }
                st.larkPendingPrompts = pending;
                if (undelivered.length === 0) {
                  appendSeenId(st, event.message_id);
                }
              });

              if (undelivered.length > 0) {
                process.stderr.write(
                  `[orchestrator] Lark message ${event.message_id} queued for unavailable target(s): ${undelivered.join(", ")}\n`,
                );
              }
            } finally {
              inFlightLarkIds.delete(event.message_id);
            }
          });
        },
        onError: (message) => {
          track(async () => {
            const redacted = redactLarkError(message);
            process.stderr.write(`[orchestrator] lark consumer error: ${redacted}\n`);
            if (!shutdownInProgress) {
              state = await opts.stateManager.updateState((st) => {
                if (!st.larkConsumerReady && st.larkError === redacted) return false;
                st.larkConsumerReady = false;
                st.larkError = redacted;
              });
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

  // Serialize Lark callbacks in arrival order and always catch/log rejections
  // (redacted) so a failed state write never becomes an unhandled rejection.
  function track(work: () => Promise<void>): Promise<void> {
    const promise = larkEventChain.then(work, work).catch((err: unknown) => {
      if (!shutdownInProgress) {
        const message = err instanceof Error ? err.message : String(err);
        process.stderr.write(`[orchestrator] lark callback error: ${redactLarkError(message)}\n`);
      }
    });
    larkEventChain = promise;
    pendingLarkCallbacks.add(promise);
    void promise.finally(() => {
      pendingLarkCallbacks.delete(promise);
    });
    return promise;
  }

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

  const startLarkConsumer = async (resetReadiness = false): Promise<void> => {
    const configured = larkConfigured();
    state = await opts.stateManager.updateState((st) => {
      let changed = false;
      if (st.larkConfigured !== configured) {
        st.larkConfigured = configured;
        changed = true;
      }
      if (st.larkError === undefined) {
        st.larkError = null;
        changed = true;
      }
      if (st.quotaResetAt === undefined) {
        st.quotaResetAt = null;
        changed = true;
      }
      if ((resetReadiness || !configured) && st.larkConsumerReady) {
        st.larkConsumerReady = false;
        changed = true;
      }
      return changed;
    });

    if (!configured) {
      process.stdout.write(
        "[orchestrator] Lark not configured; chat routing unavailable\n",
      );
      return;
    }

    if (larkConsumer || larkRetryTimer) return;
    launchLarkConsumer();
  };

  const evaluateStatus = async (): Promise<void> => {
    const sessions = await opts.stateManager.scanSessions();
    const sessionByRole = newestSessionsByRole(sessions);

    let pausedSession: SessionState | undefined;
    for (const role of PRIMARY_ROLES) {
      const s = sessionByRole.get(role);
      if (s?.status === "paused") {
        pausedSession = s;
        break;
      }
    }

    state = await opts.stateManager.updateState((st) => {
      let changed = false;
      // Keep the persisted session mirror truthful for /status consumers.
      if (JSON.stringify(st.sessions) !== JSON.stringify(sessions)) {
        st.sessions = sessions;
        changed = true;
      }
      // Detect quota pause from any primary role session and latch the reset
      // window from the structured CLI signal (or the default window).
      if (pausedSession && !st.quotaPaused) {
        st.quotaPaused = true;
        st.quotaResetAt = computeQuotaResetAt(new Date(), pausedSession.quotaResetAt);
        changed = true;
      }
      return changed;
    });

    if (!state.kimiOAuthReady) {
      updateStatus("waiting-for-kimi-oauth");
      return;
    }

    if (state.quotaPaused) {
      updateStatus("degraded");
      return;
    }

    const liveness: RoleLiveness[] = PRIMARY_ROLES.map((role) => {
      const session = sessionByRole.get(role);
      return {
        role,
        session,
        childAlive: children.has(role) || isLiveTurnProcess(session),
      };
    });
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
      activeStatusTick = enqueueSupervision(async () => {
        try {
          await opts.quotaMonitor.check();
          if (shutdownInProgress) return;
          await startRoles();
          if (shutdownInProgress) return;
          await startLarkConsumer();
          await flushPendingLarkPrompts();
          await evaluateStatus();
        } catch (err) {
          if (!shutdownInProgress) {
            process.stderr.write(`[orchestrator] status check error: ${redactLog(String(err))}\n`);
          }
        }
      }).finally(() => {
        activeStatusTick = null;
      });
    }, opts.statusCheckIntervalMs ?? STATUS_CHECK_INTERVAL_MS);
  };

  const checkOAuthAndBoot = async (): Promise<void> => {
    await opts.kimiOAuth.ensureDirectory();
    const ready = await opts.kimiOAuth.hasValidSession();
    state = await opts.stateManager.updateState((st) => {
      st.kimiOAuthReady = ready;
      st.lastKimiOAuthCheckAt = new Date().toISOString();
    });

    if (ready) {
      if (oauthPollTimer) {
        clearInterval(oauthPollTimer);
        oauthPollTimer = null;
      }
      // Reconcile any persisted quota pause whose reset already passed before
      // deciding which roles to spawn on this boot.
      await opts.quotaMonitor.check();
      await startLarkConsumer(true);
      await startRoles();
      await flushPendingLarkPrompts();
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
          process.stderr.write(`[orchestrator] OAuth poll error: ${redactLog(String(err))}\n`);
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
