/**
 * q2-team-orchestrator entry point.
 *
 * Loads configuration, acquires the single-writer state lock, starts the
 * private health server, and boots supervised role workers when all required
 * credentials are present.
 */

import { loadConfig, missingCredentialNames, redactSecrets } from "./config.js";
import { createStateManager } from "./state.js";
import { createLocker } from "./lock.js";
import { createQuotaMonitor, isQuotaResetDue } from "./quota.js";
import { createKimiOAuthManager } from "./kimi-oauth.js";
import { createSupervisor } from "./supervisor.js";

async function main(): Promise<void> {
  const cfg = loadConfig();
  const missing = missingCredentialNames(cfg);
  const credentialsPresent = missing.length === 0;

  // Always redact process arguments and environment in logs.
  process.on("warning", (warning) => {
    process.stderr.write(redactSecrets(warning.message) + "\n");
  });

  const stateManager = createStateManager(cfg.stateDir);
  await stateManager.ensureDirectories();
  const lock = await createLocker().acquire(cfg.stateDir);

  // Quota availability is reset-aware: a paused state stays unavailable until
  // its persisted reset time passes, so the monitor never circularly re-pauses
  // and onResume fires exactly once per reset.
  const quotaMonitor = createQuotaMonitor(
    async () => {
      const st = await stateManager.load();
      if (!st.quotaPaused) return true;
      return isQuotaResetDue(st.quotaResetAt, new Date());
    },
    {
      onResume: async () => {
        await stateManager.updateState((st) => {
          st.quotaPaused = false;
          st.quotaResetAt = null;
          st.lastQuotaCheckAt = new Date().toISOString();
        });
        // Clear paused session statuses and stale reset hints so evaluateStatus
        // does not immediately re-pause; the supervisor then restarts each role,
        // which resumes its persisted session with -S instead of a duplicate.
        const sessions = await stateManager.scanSessions();
        for (const session of sessions) {
          if (session.status === "paused") {
            session.status = "running";
            session.quotaResetAt = null;
            session.pid = null;
            session.bootId = null;
            session.lastHeartbeatAt = new Date().toISOString();
            await stateManager.saveSession(session);
          }
        }
      },
    },
  );

  const kimiOAuth = createKimiOAuthManager(cfg.kimiCodeHome);

  const supervisor = createSupervisor({
    cfg,
    stateManager,
    lock,
    quotaMonitor,
    kimiOAuth,
    credentialsPresent,
    missingCredentials: missing,
  });

  const shutdown = async (signal: string): Promise<void> => {
    process.stdout.write(`[orchestrator] received ${signal}, shutting down\n`);
    await supervisor.shutdown(signal);
    process.exit(0);
  };

  process.once("SIGTERM", () => void shutdown("SIGTERM"));
  process.once("SIGINT", () => void shutdown("SIGINT"));

  await supervisor.start();

  process.stdout.write(
    `[orchestrator] status=${supervisor.status} port=${cfg.port} state=${cfg.stateDir}\n`,
  );
  if (!credentialsPresent) {
    process.stdout.write(
      `[orchestrator] waiting for credentials: ${missing.join(", ")}\n`,
    );
  }
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(redactSecrets(message) + "\n");
  process.exit(1);
});
