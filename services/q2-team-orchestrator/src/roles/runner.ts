/**
 * Real Kimi-backed role runner.
 *
 * Each role is spawned as a separate Node process. It loads a role prompt,
 * starts a real Kimi CLI session with `kimi -p ... --output-format stream-json`,
 * captures session_id from the resume hint, persists redacted logs, and then
 * waits on stdin for follow-up prompts (resuming the same session). The role
 * exits when the goal is completed, quota is paused, or the process is
 * signalled. Completed goals are never restarted into duplicate work.
 */

import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";
import { runKimiPrompt, type KimiRunResult } from "../kimi.js";
import { createStateManager, type SessionState } from "../state.js";
import { redactSecrets } from "../config.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export interface RoleContext {
  role: string;
  repository: string;
  stateDir: string;
  kimiCodeHome: string;
  xdgConfigHome: string;
  kimiDisableTelemetry: boolean;
}

function roleEnv(ctx: RoleContext): NodeJS.ProcessEnv {
  return {
    ...process.env,
    HOME: ctx.stateDir,
    Q2_REPOSITORY: ctx.repository,
    Q2_STATE_DIR: ctx.stateDir,
    KIMI_CODE_HOME: ctx.kimiCodeHome,
    XDG_CONFIG_HOME: ctx.xdgConfigHome,
    KIMI_DISABLE_TELEMETRY: ctx.kimiDisableTelemetry ? "1" : "0",
  };
}

async function loadPrompt(role: string): Promise<string> {
  const promptPath = path.resolve(__dirname, "prompts", `${role}.txt`);
  try {
    return await readFile(promptPath, "utf8");
  } catch {
    return `You are the ${role} for ${process.env.Q2_REPOSITORY ?? "shand-j/q2"}. End with [GOAL_COMPLETED] when finished.`;
  }
}

function deriveStatus(result: KimiRunResult): SessionState["status"] {
  if (result.quotaPaused) return "paused";
  if (result.failed) return "failed";
  if (result.exitCode === 0 && result.finalContent?.includes("[GOAL_COMPLETED]")) {
    return "completed";
  }
  return "running";
}

async function writeSessionState(
  stateManager: ReturnType<typeof createStateManager>,
  ctx: RoleContext,
  sessionId: string,
  status: SessionState["status"],
  result: KimiRunResult,
): Promise<void> {
  await stateManager.ensureDirectories();
  const sessionState: SessionState = {
    sessionId,
    role: ctx.role,
    branch: `feat/${ctx.role}`,
    worktreePath: path.join(ctx.stateDir, "worktrees", ctx.role),
    startedAt: new Date().toISOString(),
    lastHeartbeatAt: new Date().toISOString(),
    status,
  };
  const filePath = stateManager.sessionPath(sessionId);
  await writeFile(filePath, JSON.stringify(sessionState, null, 2));
}

export async function runRole(ctx: RoleContext): Promise<void> {
  const stateManager = createStateManager(ctx.stateDir);
  const logPath = path.join(ctx.stateDir, "orchestrator", "logs", `${ctx.role}.log`);
  const prompt = await loadPrompt(ctx.role);

  const initial = await runKimiPrompt({
    kimiBin: process.env.KIMI_BIN,
    cwd: ctx.stateDir,
    env: roleEnv(ctx),
    prompt,
    logPath,
    redact: redactSecrets,
  });

  if (!initial.sessionId) {
    console.error(
      JSON.stringify({
        type: "role.error",
        role: ctx.role,
        error: "kimi did not emit a session.resume_hint",
        quotaPaused: initial.quotaPaused,
        at: new Date().toISOString(),
      }),
    );
    process.exit(1);
  }

  let sessionId = initial.sessionId;
  let status = deriveStatus(initial);
  await writeSessionState(stateManager, ctx, sessionId, status, initial);

  if (status === "completed") {
    console.log(
      JSON.stringify({
        type: "role.completed",
        role: ctx.role,
        sessionId,
        at: new Date().toISOString(),
      }),
    );
    process.exit(0);
  }

  if (status === "paused" || status === "failed") {
    console.error(
      JSON.stringify({
        type: status === "paused" ? "role.paused" : "role.failed",
        role: ctx.role,
        sessionId,
        exitCode: initial.exitCode,
        at: new Date().toISOString(),
      }),
    );
    process.exit(1);
  }

  console.log(
    JSON.stringify({
      type: "role.started",
      role: ctx.role,
      sessionId,
      at: new Date().toISOString(),
    }),
  );

  // Durable loop: read follow-up prompts from stdin and resume the session.
  const rl = createInterface({ input: process.stdin });
  let shuttingDown = false;

  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    rl.close();
    await writeSessionState(stateManager, ctx, sessionId, "running", {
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
        env: roleEnv(ctx),
        prompt: (command as { content: string }).content,
        sessionId,
        logPath,
        redact: redactSecrets,
      });
      if (result.sessionId) {
        sessionId = result.sessionId;
      }
      status = deriveStatus(result);
      await writeSessionState(stateManager, ctx, sessionId, status, result);

      if (status === "completed") {
        console.log(
          JSON.stringify({
            type: "role.completed",
            role: ctx.role,
            sessionId,
            at: new Date().toISOString(),
          }),
        );
        process.exit(0);
      }
      if (status === "paused" || status === "failed") {
        console.error(
          JSON.stringify({
            type: status === "paused" ? "role.paused" : "role.failed",
            role: ctx.role,
            sessionId,
            exitCode: result.exitCode,
            at: new Date().toISOString(),
          }),
        );
        process.exit(1);
      }
    }
  }

  await shutdown("stdin-closed");
}
