/**
 * Subprocess entry point for orchestrator role workers.
 *
 * Usage: node dist/src/roles/index.js <role-name>
 */

import { runRole } from "./runner.js";

async function main(): Promise<void> {
  const role = process.argv[2];
  if (!role) {
    throw new Error("role name required as first argument");
  }
  await runRole({
    role,
    repository: process.env.Q2_REPOSITORY ?? "shand-j/q2",
    stateDir: process.env.Q2_STATE_DIR ?? "/var/lib/q2",
    kimiCodeHome: process.env.KIMI_CODE_HOME ?? "/var/lib/q2/kimi",
    xdgConfigHome: process.env.XDG_CONFIG_HOME ?? "/var/lib/q2/config",
    kimiDisableTelemetry: process.env.KIMI_DISABLE_TELEMETRY !== "0",
  });
}

main().catch((err: unknown) => {
  console.error(err);
  process.exit(1);
});
