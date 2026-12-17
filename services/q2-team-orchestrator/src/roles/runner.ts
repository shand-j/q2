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
 * - The supervisor owns the per-boot guard that never relaunches a role after
 *   it completes inside the same supervisor process.
 * - When a fresh supervisor boot spawns a role whose latest persisted session
 *   is `completed`, this runner starts the next delivery cycle by resuming that
 *   persisted session (`-S <sessionId>`) with a new-cycle prompt. If the old
 *   Kimi session cannot be resumed at all, it falls back once to a controlled
 *   new mission session.
 *
 * Documented prompt/goal exit codes: 0 complete, 3 blocked, 6 paused.
 */

import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";
import { runKimiPrompt, type KimiRunResult } from "../kimi.js";
import {
  createStateManager,
  newestSessionForRole,
  type SessionState,
} from "../state.js";
import { redactSecrets } from "../config.js";
import { buildGitHubAuthEnv } from "../github-auth.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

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

function deriveStatus(result: KimiRunResult): SessionState["status"] {
  if (result.quotaPaused || result.exitCode === 6) return "paused";
  if (result.exitCode === 3) return "blocked";
  if (result.failed) return "failed";
  if (result.exitCode === 0 && result.finalContent?.includes("[GOAL_COMPLETED]")) {
    return "completed";
  }
  return "running";
}

async function writeSessionState(
  stateManager: ReturnType<typeof createStateManager>,
  ctx: RoleContext,
  existing: SessionState | undefined,
  sessionId: string,
  status: SessionState["status"],
  result: KimiRunResult,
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
    quotaResetAt: result.quotaResetAt ?? existing?.quotaResetAt ?? null,
  };
  await stateManager.saveSession(sessionState);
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
  const prompt = await loadPrompt(ctx.role);

  const existing = newestSessionForRole(await stateManager.scanSessions(), ctx.role);
  const startingNewCycle = existing?.status === "completed";
  // Resume the persisted session for running/paused/blocked work and for a new
  // cycle after completion (#25: never create a duplicate session on resume).
  // A failed session is started fresh to escape a crash-looping context.
  const resume =
    existing && existing.sessionId && existing.status !== "failed"
      ? existing
      : undefined;
  const initialPrompt =
    resume?.status === "paused"
      ? quotaRecoveryPrompt(ctx.role)
      : startingNewCycle
        ? newCyclePrompt(ctx.role, prompt)
        : prompt;

  let current: SessionState | undefined = resume;
  let initial = await runKimiPrompt({
    kimiBin: process.env.KIMI_BIN,
    cwd: ctx.stateDir,
    env: await roleEnv(ctx),
    prompt: initialPrompt,
    sessionId: resume?.sessionId ?? null,
    logPath,
    redact: redactSecrets,
  });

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
    initial = await runKimiPrompt({
      kimiBin: process.env.KIMI_BIN,
      cwd: ctx.stateDir,
      env: await roleEnv(ctx),
      prompt: newCyclePrompt(ctx.role, prompt),
      sessionId: null,
      logPath,
      redact: redactSecrets,
    });
  }

  if (!initial.sessionId) {
    logRoleEvent("error", {
      type: "role.error",
      role: ctx.role,
      error: "kimi did not emit a session.resume_hint",
      quotaPaused: initial.quotaPaused,
    });
    process.exit(1);
  }

  let sessionId = initial.sessionId;
  let status = deriveStatus(initial);
  current = await writeSessionState(stateManager, ctx, current, sessionId, status, initial);

  if (status === "completed") {
    logRoleEvent("log", {
      type: "role.completed",
      role: ctx.role,
      sessionId,
      resumed: sessionId === resume?.sessionId,
    });
    process.exit(0);
  }

  if (status === "paused" || status === "failed" || status === "blocked") {
    logRoleEvent("error", {
      type:
        status === "paused"
          ? "role.paused"
          : status === "blocked"
            ? "role.blocked"
            : "role.failed",
      role: ctx.role,
      sessionId,
      exitCode: initial.exitCode,
    });
    process.exit(1);
  }

  logRoleEvent("log", {
    type: "role.started",
    role: ctx.role,
    sessionId,
    resumed: Boolean(resume && sessionId === resume.sessionId),
    newCycle: startingNewCycle,
  });

  // Durable loop: read follow-up prompts from stdin and resume the session.
  const rl = createInterface({ input: process.stdin });
  let shuttingDown = false;

  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    rl.close();
    current = await writeSessionState(stateManager, ctx, current, sessionId, "running", {
      ...initial,
      exitCode: 0,
      signal,
      failed: false,
      quotaPaused: false,
      finalContent: null,
    });
    process.exit(0);
  };

  process.once("SIGTERM", () => void shutdown("SIGTERM"));
  process.once("SIGINT", () => void shutdown("SIGINT"));

  for await (const line of rl) {
    if (shuttingDown) break;
    let command: unknown;
    try {
      command = JSON.parse(line);
    } catch {
      continue;
    }
    if (
      typeof command === "object" &&
      command !== null &&
      (command as { type?: string }).type === "prompt" &&
      typeof (command as { content?: string }).content === "string"
    ) {
      const result = await runKimiPrompt({
        kimiBin: process.env.KIMI_BIN,
        cwd: ctx.stateDir,
        env: await roleEnv(ctx),
        prompt: (command as { content: string }).content,
        sessionId,
        logPath,
        redact: redactSecrets,
      });
      if (result.sessionId) {
        sessionId = result.sessionId;
      }
      status = deriveStatus(result);
      current = await writeSessionState(stateManager, ctx, current, sessionId, status, result);

      if (status === "completed") {
        logRoleEvent("log", {
          type: "role.completed",
          role: ctx.role,
          sessionId,
        });
        process.exit(0);
      }
      if (status === "paused" || status === "failed" || status === "blocked") {
        logRoleEvent("error", {
          type:
            status === "paused"
              ? "role.paused"
              : status === "blocked"
                ? "role.blocked"
                : "role.failed",
          role: ctx.role,
          sessionId,
          exitCode: result.exitCode,
        });
        process.exit(1);
      }
    }
  }

  await shutdown("stdin-closed");
}
