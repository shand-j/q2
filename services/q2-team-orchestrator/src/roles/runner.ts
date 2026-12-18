/**
 * Real Kimi-backed role runner.
 *
 * Each role is spawned as a separate Node process. It loads a role prompt,
 * starts or resumes a real Kimi CLI session with
 * `kimi -p ... --output-format stream-json` (`-S <sessionId>` when a persisted
 * session exists, so a restart or quota recovery never creates a duplicate
 * session), captures session_id from the resume hint, persists redacted logs,
 * and then waits on stdin for follow-up prompts (resuming the same session).
 *
 * Lifecycle policy:
 * - SIGTERM/SIGINT handlers are installed before the initial turn; a shutdown
 *   signal aborts the active kimi process group (SIGTERM, then SIGKILL after a
 *   grace period) and awaits child exit before the runner exits.
 * - A `running` session record (with child PID, supervisor boot ID, and fresh
 *   heartbeat) is persisted before every turn and heartbeated during long turns.
 * - The supervisor owns the per-boot guard that never relaunches a role after
 *   it completes inside the same supervisor process.
 * - When a fresh supervisor boot spawns a role whose latest persisted session
 *   is `completed`, this runner starts the next delivery cycle by resuming that
 *   persisted session (`-S <sessionId>`) with a new-cycle prompt. If the old
 *   Kimi session cannot be resumed at all, it falls back once to a controlled
 *   new mission session.
 * - Prompts queued on stdin during a turn are drained before a completed turn
 *   exits, so messages handed off mid-turn are never dropped.
 *
 * Documented prompt/goal exit codes: 0 complete, 3 blocked, 6 paused.
 * Kimi CLI 2.10.0 may also exit 1 on provider quota exhaustion with no resume
 * hint; that is checkpointed as `paused` before any missing-hint failure.
 */

import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";
import type { ChildProcess } from "node:child_process";
import { runKimiPrompt, type KimiRunResult, type KimiStreamEvent } from "../kimi.js";
import {
  createStateManager,
  newestSessionForRole,
  type SessionState,
  type StateManager,
} from "../state.js";
import { redactGitHubToken } from "../github-auth.js";
import { buildGitHubAuthEnv } from "../github-auth.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const UNASSIGNED_PREFIX = "unassigned:";
const HEARTBEAT_INTERVAL_MS = 2000;
const DEFAULT_KILL_GRACE_MS = 3000;

export interface RoleContext {
  role: string;
  repository: string;
  stateDir: string;
  kimiCodeHome: string;
  xdgConfigHome: string;
  kimiDisableTelemetry: boolean;
}

async function roleEnv(ctx: RoleContext): Promise<NodeJS.ProcessEnv> {
  return buildGitHubAuthEnv(
    {
      ...process.env,
      HOME: ctx.stateDir,
      Q2_REPOSITORY: ctx.repository,
      Q2_STATE_DIR: ctx.stateDir,
      KIMI_CODE_HOME: ctx.kimiCodeHome,
      XDG_CONFIG_HOME: ctx.xdgConfigHome,
      KIMI_DISABLE_TELEMETRY: ctx.kimiDisableTelemetry ? "1" : "0",
    },
    { repository: ctx.repository, stateDir: ctx.stateDir },
  );
}

export async function loadPrompt(role: string): Promise<string> {
  const promptPath = path.resolve(__dirname, "prompts", `${role}.txt`);
  try {
    return await readFile(promptPath, "utf8");
  } catch {
    return `You are the ${role} for ${process.env.Q2_REPOSITORY ?? "shand-j/q2"}. End with [GOAL_COMPLETED] when finished.`;
  }
}

/** Instruction used when resuming a session that quota recovery un-paused. */
function quotaRecoveryPrompt(role: string): string {
  return (
    `You are the ${role}. Your previous turn was paused because the Kimi ` +
    "subscription quota was exhausted. The quota window has reset. Resume your " +
    "current delivery cycle from your last checkpoint under /var/lib/q2. Do not " +
    "restart work that is already complete, and end your final message with " +
    "[GOAL_COMPLETED] when the current cycle is finished."
  );
}

/** Instruction used when a fresh boot continues a previously completed session. */
function newCyclePrompt(role: string, missionPrompt: string): string {
  return (
    `You are the ${role}. A fresh service boot is starting the next delivery ` +
    "cycle after your previous cycle completed in an earlier supervisor process. " +
    "Continue from your persisted session context, re-check current git, GitHub " +
    "PR, and /var/lib/q2 state before acting, and do not repeat work that is " +
    "already merged or complete. Carry the mission forward and end your final " +
    "message with [GOAL_COMPLETED] when this delivery cycle is finished.\n\n" +
    missionPrompt
  );
}

function unassignedSessionId(role: string): string {
  return `${UNASSIGNED_PREFIX}${role}`;
}

function isRealSessionId(sessionId: string | null | undefined): sessionId is string {
  return Boolean(sessionId) && !sessionId!.startsWith(UNASSIGNED_PREFIX);
}

function parseKillGraceMs(raw: string | undefined): number {
  if (!raw) return DEFAULT_KILL_GRACE_MS;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : DEFAULT_KILL_GRACE_MS;
}

export function deriveStatus(result: KimiRunResult): SessionState["status"] {
  if (result.exitCode === 6) return "paused";
  if (result.exitCode === 0) {
    // A clean exit is never paused by a retry-only observation (cleared in
    // collectKimiRun); only an explicit terminal quota.pause signal pauses it.
    if (result.quotaPaused) return "paused";
    return result.finalContent?.includes("[GOAL_COMPLETED]") ? "completed" : "running";
  }
  if (result.quotaPaused) return "paused";
  if (result.exitCode === 3) return "blocked";
  if (result.failed) return "failed";
  return "running";
}

async function writeSessionState(
  stateManager: StateManager,
  ctx: RoleContext,
  bootId: string,
  existing: SessionState | undefined,
  sessionId: string,
  status: SessionState["status"],
  result: KimiRunResult,
  activePid?: number | null,
): Promise<SessionState> {
  const now = new Date().toISOString();
  const sessionState: SessionState = {
    sessionId,
    role: ctx.role,
    branch: existing?.branch ?? `feat/${ctx.role}`,
    worktreePath:
      existing?.worktreePath ?? path.join(ctx.stateDir, "worktrees", ctx.role),
    startedAt: existing?.startedAt ?? now,
    lastHeartbeatAt: now,
    status,
    // Only a fresh future hint from THIS pause may be persisted; non-paused
    // turns and hint-less re-pauses must never carry forward a stale reset.
    quotaResetAt: status === "paused" ? result.quotaResetAt ?? null : null,
    pid: status === "running" ? activePid ?? null : null,
    bootId,
  };
  await stateManager.saveSession(sessionState);
  if (existing && existing.sessionId !== sessionId && !isRealSessionId(existing.sessionId)) {
    await stateManager.removeSession(existing.sessionId);
  }
  return sessionState;
}

function logRoleEvent(level: "log" | "error", event: Record<string, unknown>): void {
  const line = JSON.stringify({ ...event, at: new Date().toISOString() });
  if (level === "log") {
    console.log(line);
  } else {
    console.error(line);
  }
}

export async function runRole(ctx: RoleContext): Promise<void> {
  const stateManager = createStateManager(ctx.stateDir);
  const logPath = path.join(ctx.stateDir, "orchestrator", "logs", `${ctx.role}.log`);
  const bootId = process.env.Q2_SUPERVISOR_BOOT_ID ?? randomUUID();
  const killGraceMs = parseKillGraceMs(process.env.KIMI_KILL_GRACE_MS);

  let shuttingDown = false;
  let shutdownSignal = "stdin-closed";
  let activeAbort: AbortController | null = null;
  let activeChild: ChildProcess | null = null;

  // Queue stdin prompts from the very beginning so messages handed off during
  // the initial turn are never lost.
  const pendingPrompts: string[] = [];
  let stdinEnded = false;
  let wakeWaiter: (() => void) | null = null;
  const notifyWork = (): void => {
    const wake = wakeWaiter;
    wakeWaiter = null;
    wake?.();
  };
  const rl = createInterface({ input: process.stdin });
  rl.on("line", (line) => {
    try {
      const command: unknown = JSON.parse(line);
      if (
        typeof command === "object" &&
        command !== null &&
        (command as { type?: string }).type === "prompt" &&
        typeof (command as { content?: string }).content === "string"
      ) {
        pendingPrompts.push((command as { content: string }).content);
        notifyWork();
      }
    } catch {
      // Ignore malformed stdin lines.
    }
  });
  rl.on("close", () => {
    stdinEnded = true;
    notifyWork();
  });

  const nextPrompt = async (): Promise<string | null> => {
    while (pendingPrompts.length === 0 && !stdinEnded && !shuttingDown) {
      await new Promise<void>((resolve) => {
        wakeWaiter = resolve;
      });
    }
    return pendingPrompts.shift() ?? null;
  };

  const onSignal = (signal: string): void => {
    shuttingDown = true;
    shutdownSignal = signal;
    activeAbort?.abort();
    notifyWork();
  };
  const onSigterm = (): void => onSignal("SIGTERM");
  const onSigint = (): void => onSignal("SIGINT");
  // Install signal handlers before any async boot work or the initial turn.
  process.on("SIGTERM", onSigterm);
  process.on("SIGINT", onSigint);

  const env = await roleEnv(ctx);
  const redact = (line: string): string =>
    redactGitHubToken(line, env.GH_TOKEN ?? env.GITHUB_TOKEN);
  const prompt = await loadPrompt(ctx.role);

  const existing = newestSessionForRole(await stateManager.scanSessions(), ctx.role);
  const startingNewCycle = existing?.status === "completed";
  // Resume the persisted session for running/paused/blocked work and for a new
  // cycle after completion (#25: never create a duplicate session on resume).
  // A failed session or an unassigned placeholder starts fresh.
  const resume =
    existing && isRealSessionId(existing.sessionId) && existing.status !== "failed"
      ? existing
      : undefined;
  const initialPrompt =
    resume?.status === "paused"
      ? quotaRecoveryPrompt(ctx.role)
      : startingNewCycle
        ? newCyclePrompt(ctx.role, prompt)
        : prompt;

  let current: SessionState | undefined = existing;

  const persistTurn = (
    sessionId: string,
    status: SessionState["status"],
    result: KimiRunResult,
    pid?: number | null,
  ): Promise<SessionState> =>
    writeSessionState(stateManager, ctx, bootId, current, sessionId, status, result, pid);

  const runTurn = async (
    turnPrompt: string,
    resumeSessionId: string | null,
  ): Promise<KimiRunResult | null> => {
    if (shuttingDown) return null;
    const abort = new AbortController();
    activeAbort = abort;
    let turnSessionKey =
      resumeSessionId ?? current?.sessionId ?? unassignedSessionId(ctx.role);
    let heartbeatTimer: ReturnType<typeof setInterval> | null = null;

    // Persist a running record BEFORE the turn starts so a mid-turn restart
    // never mistakes a stale completed record for an idle session.
    current = await persistTurn(turnSessionKey, "running", {
      sessionId: resumeSessionId,
      finalContent: null,
      quotaPaused: false,
      quotaResetAt: null,
      exitCode: 0,
      signal: null,
      failed: false,
    });
    heartbeatTimer = setInterval(() => {
      if (!current || shuttingDown) return;
      const heartbeat: SessionState = {
        ...current,
        lastHeartbeatAt: new Date().toISOString(),
        pid: activeChild?.pid ?? current.pid ?? null,
      };
      void stateManager.saveSession(heartbeat).catch(() => {});
    }, HEARTBEAT_INTERVAL_MS);
    heartbeatTimer.unref();

    const adoptSessionId = (candidate: string | undefined): void => {
      if (!isRealSessionId(candidate) || candidate === turnSessionKey) return;
      turnSessionKey = candidate;
      if (current) {
        const previousKey = current.sessionId;
        const adopted: SessionState = {
          ...current,
          sessionId: candidate,
          pid: activeChild?.pid ?? current.pid ?? null,
          lastHeartbeatAt: new Date().toISOString(),
        };
        current = adopted;
        void stateManager
          .saveSession(adopted)
          .then(() =>
            !isRealSessionId(previousKey) && previousKey !== candidate
              ? stateManager.removeSession(previousKey)
              : undefined,
          )
          .catch(() => {});
      }
    };

    try {
      const result = await runKimiPrompt({
        kimiBin: process.env.KIMI_BIN,
        cwd: ctx.stateDir,
        env,
        prompt: turnPrompt,
        sessionId: resumeSessionId,
        logPath,
        redact,
        signal: abort.signal,
        killGraceMs,
        onSpawn: (child) => {
          activeChild = child;
          if (current) {
            const spawned: SessionState = {
              ...current,
              pid: child.pid ?? null,
              bootId,
              lastHeartbeatAt: new Date().toISOString(),
            };
            current = spawned;
            void stateManager.saveSession(spawned).catch(() => {});
          }
        },
        onEvent: (event: KimiStreamEvent) => {
          if (typeof event.session_id === "string") adoptSessionId(event.session_id);
        },
      });
      if (result.sessionId) adoptSessionId(result.sessionId);
      return result;
    } finally {
      if (heartbeatTimer) clearInterval(heartbeatTimer);
      activeChild = null;
      if (activeAbort === abort) activeAbort = null;
    }
  };

  const exitForShutdown = async (): Promise<void> => {
    rl.close();
    process.removeListener("SIGTERM", onSigterm);
    process.removeListener("SIGINT", onSigint);
    const sessionId = current?.sessionId ?? unassignedSessionId(ctx.role);
    await persistTurn(sessionId, "running", {
      sessionId: isRealSessionId(sessionId) ? sessionId : null,
      finalContent: null,
      quotaPaused: false,
      quotaResetAt: null,
      exitCode: 0,
      signal: shutdownSignal,
      failed: false,
    });
    process.exit(0);
  };

  const finishTurn = async (
    result: KimiRunResult,
    fallbackSessionId: string | null,
  ): Promise<{ sessionId: string; status: SessionState["status"] }> => {
    const sessionId =
      result.sessionId ??
      (isRealSessionId(fallbackSessionId) ? fallbackSessionId : null) ??
      (isRealSessionId(current?.sessionId) ? current.sessionId : null) ??
      unassignedSessionId(ctx.role);
    const status = deriveStatus(result);
    current = await persistTurn(sessionId, status, result);
    return { sessionId, status };
  };

  const failOrPause = (
    status: "paused" | "failed" | "blocked",
    sessionId: string,
    exitCode: number | null,
  ): never => {
    logRoleEvent("error", {
      type: `role.${status}`,
      role: ctx.role,
      sessionId,
      exitCode,
    });
    process.exit(1);
  };

  let initial = await runTurn(initialPrompt, resume?.sessionId ?? null);
  if (shuttingDown || !initial) {
    await exitForShutdown();
    return;
  }

  // A completed session from a prior deployment may no longer exist in the
  // Kimi store. Only when resume failed before establishing any session (and
  // not on quota exhaustion) do we fall back to one controlled new mission.
  if (
    startingNewCycle &&
    resume &&
    !initial.sessionId &&
    initial.failed &&
    !initial.quotaPaused
  ) {
    logRoleEvent("log", {
      type: "role.session_unrecoverable",
      role: ctx.role,
      previousSessionId: resume.sessionId,
      action: "start-new-mission",
    });
    current = undefined;
    initial = await runTurn(newCyclePrompt(ctx.role, prompt), null);
    if (shuttingDown || !initial) {
      await exitForShutdown();
      return;
    }
  }

  let { sessionId, status } = await finishTurn(
    initial,
    resume?.sessionId ?? current?.sessionId ?? null,
  );

  // Quota pauses (including real CLI 2.10.0 exit-1 quota errors and exit 6
  // without a resume hint) are checkpointed BEFORE any missing-hint failure.
  if (status === "paused" || status === "failed" || status === "blocked") {
    failOrPause(status, sessionId, initial.exitCode);
  }

  if (!isRealSessionId(sessionId)) {
    logRoleEvent("error", {
      type: "role.error",
      role: ctx.role,
      error: "kimi did not emit a session.resume_hint",
      quotaPaused: false,
    });
    process.exit(1);
  }

  if (status !== "completed") {
    logRoleEvent("log", {
      type: "role.started",
      role: ctx.role,
      sessionId,
      resumed: Boolean(resume && sessionId === resume.sessionId),
      newCycle: startingNewCycle,
    });
  }

  while (!shuttingDown) {
    if (status === "completed" && pendingPrompts.length === 0) {
      logRoleEvent("log", {
        type: "role.completed",
        role: ctx.role,
        sessionId,
        resumed: sessionId === resume?.sessionId,
      });
      process.exit(0);
    }

    const followUp = await nextPrompt();
    if (followUp === null || shuttingDown) break;

    const result = await runTurn(followUp, sessionId);
    if (shuttingDown || !result) break;

    ({ sessionId, status } = await finishTurn(result, sessionId));
    if (status === "paused" || status === "failed" || status === "blocked") {
      failOrPause(status, sessionId, result.exitCode);
    }
  }

  await exitForShutdown();
}
