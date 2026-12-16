/**
 * Single-writer advisory lock for the orchestrator state directory.
 *
 * Uses proper-lockfile to prevent concurrent writes from multiple processes or
 * rolling deployments. The lock is released on graceful shutdown.
 */

import lockfile from "proper-lockfile";
import path from "node:path";
import { mkdir } from "node:fs/promises";

export interface LockHandle {
  release(): Promise<void>;
}

export interface Locker {
  acquire(stateDir: string): Promise<LockHandle>;
}

export function createLocker(): Locker {
  return {
    async acquire(stateDir: string): Promise<LockHandle> {
      const lockDir = path.join(stateDir, "orchestrator");
      await mkdir(lockDir, { recursive: true });
      const lockPath = path.join(lockDir, "orchestrator.lock");
      const release = await lockfile.lock(lockPath, {
        retries: {
          retries: 10,
          factor: 2,
          minTimeout: 100,
          maxTimeout: 2000,
        },
        stale: 30000,
        update: 5000,
        realpath: false,
      });
      return {
        async release(): Promise<void> {
          await release();
        },
      };
    },
  };
}
