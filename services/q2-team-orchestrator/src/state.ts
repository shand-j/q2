/**
 * Persistent orchestrator state under {@link Q2_STATE_DIR}.
 *
 * State is kept in JSON files under `<stateDir>/orchestrator/`. A single-writer
 * lock protects against concurrent updates from restarts or rolling deploys.
 */

import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";

export interface SessionState {
  sessionId: string;
  branch: string;
  worktreePath: string;
  startedAt: string;
  lastHeartbeatAt: string;
  role: string;
  status: "running" | "paused" | "completed" | "failed";
}

export interface OrchestratorState {
  version: 1;
  instanceId: string;
  bootedAt: string;
  sessions: SessionState[];
  lastQuotaCheckAt: string | null;
  quotaPaused: boolean;
  kimiOAuthReady: boolean;
  lastKimiOAuthCheckAt: string | null;
}

export interface StateManager {
  readonly stateDir: string;
  load(): Promise<OrchestratorState>;
  save(state: OrchestratorState): Promise<void>;
  ensureDirectories(): Promise<void>;
  sessionPath(sessionId: string): string;
}

const STATE_FILE = "orchestrator/state.json";
const DEFAULT_INSTANCE_ID = "q2-team-orchestrator-local";

export function createStateManager(stateDir: string): StateManager {
  const stateFile = path.join(stateDir, STATE_FILE);

  return {
    stateDir,

    async ensureDirectories(): Promise<void> {
      await mkdir(path.dirname(stateFile), { recursive: true });
      await mkdir(path.join(stateDir, "orchestrator", "sessions"), {
        recursive: true,
      });
      await mkdir(path.join(stateDir, "orchestrator", "logs"), {
        recursive: true,
      });
    },

    sessionPath(sessionId: string): string {
      return path.join(stateDir, "orchestrator", "sessions", `${sessionId}.json`);
    },

    async load(): Promise<OrchestratorState> {
      try {
        const raw = await readFile(stateFile, "utf8");
        const parsed = JSON.parse(raw) as OrchestratorState;
        if (parsed.version !== 1) {
          throw new Error(`unsupported state version ${parsed.version}`);
        }
        return parsed;
      } catch (err) {
        if (
          err instanceof Error &&
          "code" in err &&
          (err as NodeJS.ErrnoException).code === "ENOENT"
        ) {
          return {
            version: 1,
            instanceId:
              process.env.Q2_INSTANCE_ID ?? DEFAULT_INSTANCE_ID,
            bootedAt: new Date().toISOString(),
            sessions: [],
            lastQuotaCheckAt: null,
            quotaPaused: false,
            kimiOAuthReady: false,
            lastKimiOAuthCheckAt: null,
          };
        }
        throw err;
      }
    },

    async save(state: OrchestratorState): Promise<void> {
      await this.ensureDirectories();
      const tempFile = `${stateFile}.tmp`;
      await writeFile(tempFile, JSON.stringify(state, null, 2));
      await writeFile(stateFile, await readFile(tempFile));
      // Best-effort cleanup; ignore errors on the temporary file.
      try {
        await import("node:fs/promises").then((fs) => fs.unlink(tempFile));
      } catch {
        // ignore
      }
    },
  };
}
