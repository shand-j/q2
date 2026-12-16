/**
 * Generic role runner subprocess library.
 *
 * Each role is spawned as a separate Node process so a failure in one role
 * cannot corrupt the supervisor or other roles. Roles report heartbeats on
 * stdout and exit cleanly on SIGTERM.
 */

import { setInterval } from "node:timers";

export interface RoleContext {
  role: string;
  sessionId: string;
  repository: string;
  stateDir: string;
}

export async function runRole(ctx: RoleContext): Promise<never> {
  console.log(
    JSON.stringify({
      type: "role.started",
      role: ctx.role,
      sessionId: ctx.sessionId,
      at: new Date().toISOString(),
    }),
  );

  const heartbeat = setInterval(() => {
    console.log(
      JSON.stringify({
        type: "role.heartbeat",
        role: ctx.role,
        sessionId: ctx.sessionId,
        at: new Date().toISOString(),
      }),
    );
  }, 30000);

  const shutdown = (): void => {
    clearInterval(heartbeat);
    console.log(
      JSON.stringify({
        type: "role.stopped",
        role: ctx.role,
        sessionId: ctx.sessionId,
        at: new Date().toISOString(),
      }),
    );
    process.exit(0);
  };

  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);

  // Keep the process alive until signalled.
  return new Promise(() => {});
}
