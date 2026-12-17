/**
 * Persistent orchestrator state under {@link Q2_STATE_DIR}.
 *
 * State is kept in JSON files under `<stateDir>/orchestrator/`. A single-writer
 * lock protects against concurrent updates from restarts or rolling deploys.
 */

import { randomUUID } from "node:crypto";
import { mkdir, readdir, readFile, rename, rm, writeFile } from "node:fs/promises";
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
  /** Active kimi child PID while a turn is running. */
  pid?: number | null;
  /** Supervisor boot ID that owns the active turn. */
  bootId?: string | null;
}

export interface PendingLarkPrompt {
  messageId: string;
  target: "technical-lead" | "delivery-manager";
  prompt: string;
  queuedAt: string;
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
  /** Lark prompts awaiting a live target role before they are marked seen. */
  larkPendingPrompts?: PendingLarkPrompt[];
}

export type StateMutator = (
  state: OrchestratorState,
) => void | boolean | Promise<void | boolean>;

export interface StateManager {
  readonly stateDir: string;
  load(): Promise<OrchestratorState>;
  save(state: OrchestratorState): Promise<void>;
  updateState(mutator: StateMutator): Promise<OrchestratorState>;
  ensureDirectories(): Promise<void>;
  sessionPath(sessionId: string): string;
  scanSessions(): Promise<SessionState[]>;
  saveSession(session: SessionState): Promise<void>;
  removeSession(sessionId: string): Promise<void>;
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

function enqueueKeyed<T>(
  queues: Map<string, Promise<void>>,
  key: string,
  work: () => Promise<T>,
): Promise<T> {
  const previous = queues.get(key) ?? Promise.resolve();
  const next = previous.then(work, work);
  const tail = next.then(
    () => undefined,
    () => undefined,
  );
  queues.set(key, tail);
  void tail.finally(() => {
    if (queues.get(key) === tail) queues.delete(key);
  });
  return next;
}

async function writeJsonAtomic(filePath: string, value: unknown): Promise<void> {
  const tempFile = `${filePath}.tmp.${process.pid}.${randomUUID()}`;
  try {
    await writeFile(tempFile, JSON.stringify(value, null, 2));
    // Atomic same-filesystem rename so readers never see a partial state file.
    await rename(tempFile, filePath);
  } catch (err) {
    await rm(tempFile, { force: true }).catch(() => {});
    throw err;
  }
}

export function createStateManager(stateDir: string): StateManager {
  const stateFile = path.join(stateDir, STATE_FILE);
  const freshBootedAt = new Date().toISOString();
  const stateQueue = new Map<string, Promise<void>>();
  const sessionQueues = new Map<string, Promise<void>>();

  const ensureDirectories = async (): Promise<void> => {
    await mkdir(path.dirname(stateFile), { recursive: true });
    await mkdir(path.join(stateDir, "orchestrator", "sessions"), {
      recursive: true,
    });
    await mkdir(path.join(stateDir, "orchestrator", "logs"), {
      recursive: true,
    });
  };

  const sessionPath = (sessionId: string): string =>
    path.join(stateDir, "orchestrator", "sessions", `${sessionId}.json`);

  const loadUnlocked = async (): Promise<OrchestratorState> => {
    try {
      const raw = await readFile(stateFile, "utf8");
      const parsed = JSON.parse(raw) as OrchestratorState;
      if (parsed.version !== 1) {
        throw new Error(`unsupported state version ${parsed.version}`);
      }
      return {
        ...parsed,
        larkSeenMessageIds: parsed.larkSeenMessageIds ?? [],
        larkPendingPrompts: parsed.larkPendingPrompts ?? [],
      };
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
          bootedAt: freshBootedAt,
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
          larkPendingPrompts: [],
        };
      }
      throw err;
    }
  };

  const saveUnlocked = async (state: OrchestratorState): Promise<void> => {
    await ensureDirectories();
    await writeJsonAtomic(stateFile, state);
  };

  return {
    stateDir,

    ensureDirectories,

    sessionPath,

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
      return enqueueKeyed(stateQueue, "state", loadUnlocked);
    },

    async save(state: OrchestratorState): Promise<void> {
      await enqueueKeyed(stateQueue, "state", () => saveUnlocked(state));
    },

    async updateState(mutator: StateMutator): Promise<OrchestratorState> {
      return enqueueKeyed(stateQueue, "state", async () => {
        const current = await loadUnlocked();
        const shouldSave = await mutator(current);
        if (shouldSave === false) {
          return loadUnlocked();
        }
        await saveUnlocked(current);
        return current;
      });
    },

    async saveSession(session: SessionState): Promise<void> {
      await enqueueKeyed(sessionQueues, session.sessionId, async () => {
        await ensureDirectories();
        await writeJsonAtomic(sessionPath(session.sessionId), session);
      });
    },

    async removeSession(sessionId: string): Promise<void> {
      await enqueueKeyed(sessionQueues, sessionId, async () => {
        await rm(sessionPath(sessionId), { force: true });
      });
    },
  };
}
