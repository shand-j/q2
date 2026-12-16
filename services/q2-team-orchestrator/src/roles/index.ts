/**
 * Subprocess entry point for orchestrator role workers.
 *
 * Usage: node dist/src/roles/index.js <role-name>
 */

import { runRole } from "./runner.js";

function generateSessionId(role: string): string {
  const ts = Date.now().toString(36);
  const random = Math.random().toString(36).slice(2, 8);
  return `${role}-${ts}-${random}`;
}

async function main(): Promise<void> {
  const role = process.argv[2];
  if (!role) {
    throw new Error("role name required as first argument");
  }
  await runRole({
    role,
    sessionId: generateSessionId(role),
    repository: process.env.Q2_REPOSITORY ?? "shand-j/q2",
    stateDir: process.env.Q2_STATE_DIR ?? "/var/lib/q2",
  });
}

main().catch((err: unknown) => {
  console.error(err);
  process.exit(1);
});
