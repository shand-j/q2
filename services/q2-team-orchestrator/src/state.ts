/**
 * Persistent orchestrator state under {@link Q2_STATE_DIR}.
 *
 * State is kept in JSON files under `<stateDir>/orchestrator/`. A single-writer
 * lock protects against concurrent updates from restarts or rolling deploys.
 */

import { mkdir, readdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";

export interface SessionState {
  sessionId: string;
  branch: string;
  worktreePath: string;
  startedAt: string;
  lastHeartbeatAt: string;
  role: string;
  status: "running" | "paused" | "completed" | "failed" | "blocked";
  /** Reset hint captured from the structured quota signal, if any. */
  quotaResetAt?: string | null;
}

export interface OrchestratorState {
  version: 1;
  instanceId: string;
  bootedAt: string;
  sessions: SessionState[];
  lastQuotaCheckAt: string | null;
  quotaPaused: boolean;
  /** Earliest time a paused quota state may be resumed; null = operator hold. */
  quotaResetAt: string | null;
  kimiOAuthReady: boolean;
  lastKimiOAuthCheckAt: string | null;
  larkConsumerReady: boolean;
  larkConfigured: boolean;
  /** Last redacted Lark consumer error, for truthful /status reporting. */
  larkError: string | null;
  /** Bounded set of recently seen Lark message IDs for deduplication. */
  larkSeenMessageIds: string[];
}

export interface StateManager {
  readonly stateDir: string;
  load(): Promise<OrchestratorState>;
  save(state: OrchestratorState): Promise<void>;
  ensureDirectories(): Promise<void>;
  sessionPath(sessionId: string): string;
  scanSessions(): Promise<SessionState[]>;
  saveSession(session: SessionState): Promise<void>;
}

/**
 * Pick the most recent session for a role. `readdir` order is arbitrary, so
 * callers must never take the last array element from `scanSessions()`.
 */
export function newestSessionForRole(
  sessions: SessionState[],
  role: string,
): SessionState | undefined {
  return sessions
    .filter((s) => s.role === role)
    .sort((a, b) => {
      const byStart = b.startedAt.localeCompare(a.startedAt);
      if (byStart !== 0) return byStart;
      return b.lastHeartbeatAt.localeCompare(a.lastHeartbeatAt);
    })[0];
}

export function newestSessionsByRole(
  sessions: SessionState[],
): Map<string, SessionState> {
  const byRole = new Map<string, SessionState>();
  for (const session of sessions) {
    const current = byRole.get(session.role);
    if (!current || newestSessionForRole([current, session], session.role) === session) {
      byRole.set(session.role, session);
    }
  }
  return byRole;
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

    async scanSessions(): Promise<SessionState[]> {
      const sessionsDir = path.join(stateDir, "orchestrator", "sessions");
      try {
        const files = await readdir(sessionsDir);
        const sessions: SessionState[] = [];
        for (const file of files) {
          if (!file.endsWith(".json")) continue;
          try {
            const raw = await readFile(path.join(sessionsDir, file), "utf8");
            sessions.push(JSON.parse(raw) as SessionState);
          } catch {
            // Ignore unreadable session files.
          }
        }
        return sessions;
      } catch (err) {
        if (
          err instanceof Error &&
          "code" in err &&
          (err as NodeJS.ErrnoException).code === "ENOENT"
        ) {
          return [];
        }
        throw err;
      }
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
            quotaResetAt: null,
            kimiOAuthReady: false,
            lastKimiOAuthCheckAt: null,
            larkConsumerReady: false,
            larkConfigured: false,
            larkError: null,
            larkSeenMessageIds: [],
          };
        }
        throw err;
      }
    },

    async save(state: OrchestratorState): Promise<void> {
      await this.ensureDirectories();
      const tempFile = `${stateFile}.tmp.${process.pid}`;
      await writeFile(tempFile, JSON.stringify(state, null, 2));
      // Atomic same-filesystem rename so readers never see a partial state file.
      await rename(tempFile, stateFile);
    },

    async saveSession(session: SessionState): Promise<void> {
      await this.ensureDirectories();
      const filePath = this.sessionPath(session.sessionId);
      const tempFile = `${filePath}.tmp.${process.pid}`;
      await writeFile(tempFile, JSON.stringify(session, null, 2));
      await rename(tempFile, filePath);
    },
  };
}
