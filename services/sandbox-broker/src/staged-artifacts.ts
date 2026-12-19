import { randomUUID, createHash, timingSafeEqual } from "node:crypto";
import { constants } from "node:fs";
import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readdir,
  realpath,
  rename,
  rm,
  statfs as fsStatfs,
  unlink,
  type FileHandle,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { sha256Hex } from "./canonical.js";
import type { BrokerConfig } from "./config.js";
import { BrokerError } from "./errors.js";
import type { StateStore, StagedArtifactRecord } from "./store.js";

export const STAGED_DIR_NAME = "staged-artifacts";
const BARE_SHA_PATTERN = /^[0-9a-f]{64}$/;
const STAGED_SHA_PATTERN = /^sha256:[0-9a-f]{64}$/;
const STAGED_FILE_PATTERN = /^[0-9a-f]{64}\.bin$/;
const TEMP_FILE_PATTERN = /^\.tmp-[0-9a-f-]{36}\.bin$/;

export interface StagedTempFile {
  readonly path: string;
  write(chunk: Uint8Array): Promise<void>;
  finish(): Promise<void>;
  discard(): Promise<void>;
}

export interface OpenedStagedArtifact {
  readonly fd: FileHandle;
  readonly size: number;
  readonly sha256: string;
  readonly release: () => void;
}

export class StagedArtifactCeilingError extends BrokerError {
  constructor() {
    super("STATE_UNAVAILABLE", "Staged artifact total byte ceiling exceeded", { retryable: true });
    this.name = "StagedArtifactCeilingError";
  }
}

export interface StagedStatFs {
  readonly bavail: number;
  readonly bsize: number;
}

export type StagedStatFsFn = (dir: string) => Promise<StagedStatFs>;

export interface StagedSpaceReservation {
  readonly id: string;
  readonly bytes: number;
  release(): Promise<void>;
}

type StagedManagerConfig = Pick<
  BrokerConfig,
  "statePath" | "stagedMaxTotalBytes" | "stagedMinFreeBytes" | "stagedRetentionSec"
>;

function isRecordExpired(record: StagedArtifactRecord, nowMs: number, retentionSec: number): boolean {
  const createdMs = Date.parse(record.created_at);
  return !Number.isFinite(createdMs) || nowMs - createdMs >= retentionSec * 1000;
}

export class StagedArtifactManager {
  readonly #store: StateStore;
  readonly #config: StagedManagerConfig;
  readonly #explicitRoot: string | null;
  #rootDir: string | null = null;
  #tempRoot = false;
  #ready: Promise<void> | null = null;
  #mutexTail: Promise<void> = Promise.resolve();
  readonly #activeReads = new Map<string, number>();
  readonly #reservations = new Map<string, number>();
  readonly #statfs: StagedStatFsFn;

  constructor(options: { store: StateStore; config: StagedManagerConfig; statfs?: StagedStatFsFn }) {
    this.#store = options.store;
    this.#config = options.config;
    this.#statfs =
      options.statfs ??
      (async (dir: string): Promise<StagedStatFs> => {
        const s = await fsStatfs(dir);
        return { bavail: s.bavail, bsize: s.bsize };
      });
    this.#explicitRoot = options.config.statePath
      ? path.join(path.dirname(path.resolve(options.config.statePath)), STAGED_DIR_NAME)
      : null;
  }

  init(): Promise<void> {
    this.#ready ??= this.#initInternal().catch((error: unknown) => {
      this.#ready = null;
      throw error;
    });
    return this.#ready;
  }

  async close(): Promise<void> {
    if (this.#tempRoot && this.#rootDir) {
      await rm(this.#rootDir, { recursive: true, force: true }).catch(() => undefined);
    }
  }

  async #initInternal(): Promise<void> {
    if (this.#explicitRoot) {
      await this.#ensureSecureRoot(this.#explicitRoot);
      this.#rootDir = this.#explicitRoot;
      this.#tempRoot = false;
    } else {
      const dir = await mkdtemp(path.join(tmpdir(), "qaas-staged-artifacts-"));
      await chmod(dir, 0o700);
      this.#rootDir = dir;
      this.#tempRoot = true;
    }
    await this.#locked(async () => {
      await this.#pruneExpiredLocked();
      await this.#cleanupStartupLocked();
    });
  }

  async #ensureSecureRoot(dir: string): Promise<void> {
    try {
      const resolved = path.resolve(dir);
      const parsed = path.parse(resolved);
      const parts = resolved
        .slice(parsed.root.length)
        .split(path.sep)
        .filter(Boolean);
      let cursor = parsed.root;
      for (const part of parts) {
        cursor = path.join(cursor, part);
        let info;
        try {
          info = await lstat(cursor);
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code === "ENOENT") break;
          throw error;
        }
        if (info.isSymbolicLink()) {
          throw new BrokerError(
            "STATE_UNAVAILABLE",
            "Staged artifact directory path contains a symlink component",
          );
        }
        if (cursor !== resolved && !info.isDirectory()) {
          throw new BrokerError(
            "STATE_UNAVAILABLE",
            "Staged artifact directory parent component is not a directory",
          );
        }
      }
      await mkdir(resolved, { recursive: true, mode: 0o700 });
      await chmod(resolved, 0o700);
      const after = await lstat(resolved);
      if (after.isSymbolicLink() || !after.isDirectory()) {
        throw new BrokerError("STATE_UNAVAILABLE", "Staged artifact root must be a non-symlink directory");
      }
      if ((await realpath(resolved)) !== resolved) {
        throw new BrokerError("STATE_UNAVAILABLE", "Staged artifact root resolves through a symlink");
      }
    } catch (error) {
      if (error instanceof BrokerError) throw error;
      throw new BrokerError("STATE_UNAVAILABLE", "Cannot prepare staged artifact directory", {
        cause: error,
      });
    }
  }

  async #locked<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.#mutexTail.then(fn, fn);
    this.#mutexTail = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  #requireRoot(): string {
    if (!this.#rootDir) {
      throw new BrokerError("STATE_UNAVAILABLE", "Staged artifact manager is not initialized");
    }
    return this.#rootDir;
  }

  async #syncDir(dir: string): Promise<void> {
    const handle = await open(dir, "r");
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  }

  async #unlinkQuietly(target: string): Promise<void> {
    await unlink(target).catch(() => undefined);
  }

  async #pruneExpiredLocked(): Promise<void> {
    const nowMs = Date.now();
    const retentionSec = this.#config.stagedRetentionSec;
    const candidates = (await this.#store.listStagedArtifacts()).filter(
      (rec) =>
        isRecordExpired(rec, nowMs, retentionSec) &&
        (this.#activeReads.get(rec.relative_path) ?? 0) === 0,
    );
    if (candidates.length === 0) return;
    const candidatePaths = new Set(candidates.map((rec) => rec.relative_path));
    const removed = await this.#store.removeStagedArtifactsWhere(
      (rec) =>
        candidatePaths.has(rec.relative_path) &&
        isRecordExpired(rec, Date.now(), retentionSec) &&
        (this.#activeReads.get(rec.relative_path) ?? 0) === 0,
    );
    const root = this.#requireRoot();
    for (const rec of removed) {
      if (STAGED_FILE_PATTERN.test(rec.relative_path)) {
        await this.#unlinkQuietly(path.join(root, rec.relative_path));
      }
    }
  }

  async #cleanupStartupLocked(): Promise<void> {
    const root = this.#requireRoot();
    const all = await this.#store.listStagedArtifacts();
    const referenced = new Set<string>();
    const missingPaths = new Set<string>();
    for (const rec of all) {
      if (!STAGED_FILE_PATTERN.test(rec.relative_path)) continue;
      try {
        const info = await lstat(path.join(root, rec.relative_path));
        if (info.isSymbolicLink() || !info.isFile()) {
          missingPaths.add(rec.relative_path);
          continue;
        }
        referenced.add(rec.relative_path);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") {
          missingPaths.add(rec.relative_path);
        }
      }
    }
    if (missingPaths.size > 0) {
      await this.#store.removeStagedArtifactsWhere((rec) => missingPaths.has(rec.relative_path));
    }
    for (const rel of missingPaths) {
      await this.#unlinkQuietly(path.join(root, rel));
    }

    const entries = await readdir(root);
    for (const name of entries) {
      if (TEMP_FILE_PATTERN.test(name)) {
        await this.#unlinkQuietly(path.join(root, name));
      } else if (STAGED_FILE_PATTERN.test(name) && !referenced.has(name)) {
        await this.#unlinkQuietly(path.join(root, name));
      }
    }
    await this.#syncDir(root).catch(() => undefined);
  }

  async createTempFile(): Promise<StagedTempFile> {
    await this.init();
    const root = this.#requireRoot();
    const tmpPath = path.join(root, `.tmp-${randomUUID()}.bin`);
    const handle = await open(
      tmpPath,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
      0o600,
    ).catch((error: unknown) => {
      throw new BrokerError("STATE_UNAVAILABLE", "Cannot create staged temp file", { cause: error });
    });
    await handle.chmod(0o600).catch(async (error: unknown) => {
      await handle.close().catch(() => undefined);
      await this.#unlinkQuietly(tmpPath);
      throw new BrokerError("STATE_UNAVAILABLE", "Cannot chmod staged temp file", { cause: error });
    });
    let position = 0;
    let closed = false;
    let finished = false;
    let discarded = false;
    return {
      path: tmpPath,
      write: async (chunk: Uint8Array): Promise<void> => {
        if (closed) {
          throw new BrokerError("STATE_UNAVAILABLE", "Staged temp file is already closed");
        }
        try {
          let offset = 0;
          while (offset < chunk.byteLength) {
            const { bytesWritten } = await handle.write(
              chunk,
              offset,
              chunk.byteLength - offset,
              position,
            );
            if (bytesWritten <= 0) {
              throw new Error("zero-byte staged write");
            }
            offset += bytesWritten;
            position += bytesWritten;
          }
        } catch (error) {
          throw new BrokerError("STATE_UNAVAILABLE", "Failed to write staged artifact bytes", {
            cause: error,
          });
        }
      },
      finish: async (): Promise<void> => {
        if (discarded) {
          throw new BrokerError("STATE_UNAVAILABLE", "Staged temp file was discarded");
        }
        if (finished) return;
        try {
          await handle.chmod(0o600);
          await handle.sync();
        } catch (error) {
          throw new BrokerError("STATE_UNAVAILABLE", "Failed to fsync staged artifact bytes", {
            cause: error,
          });
        } finally {
          closed = true;
          await handle.close().catch(() => undefined);
        }
        finished = true;
      },
      discard: async (): Promise<void> => {
        if (discarded) return;
        discarded = true;
        if (!closed) {
          closed = true;
          await handle.close().catch(() => undefined);
        }
        await this.#unlinkQuietly(tmpPath);
      },
    };
  }

  async commitTempFile(input: {
    tmpPath: string;
    executionId: string;
    bareHex: string;
    stagedSha256: string;
    stagedSizeBytes: number;
    reservationId?: string;
  }): Promise<{ relativePath: string; downloadPath: string }> {
    await this.init();
    if (
      !input.executionId ||
      !BARE_SHA_PATTERN.test(input.bareHex) ||
      !STAGED_SHA_PATTERN.test(input.stagedSha256) ||
      !Number.isSafeInteger(input.stagedSizeBytes) ||
      input.stagedSizeBytes < 0
    ) {
      throw new BrokerError("VALIDATION_FAILED", "Invalid staged artifact commit metadata");
    }
    return this.#locked(async () => {
      if (input.reservationId) {
        this.#reservations.delete(input.reservationId);
      }
      await this.#pruneExpiredLocked();
      const root = this.#requireRoot();
      const relativePath = `${sha256Hex(`${input.executionId}\0${input.bareHex}`)}.bin`;
      const existing = await this.#store.getStagedArtifact(input.executionId, input.bareHex);

      const finalPath = path.join(root, relativePath);
      const resolvedTmp = path.resolve(input.tmpPath);
      if (path.dirname(resolvedTmp) !== root) {
        throw new BrokerError("VALIDATION_FAILED", "Staged temp file is outside managed root");
      }
      const tmpStat = await lstat(resolvedTmp);
      if (tmpStat.isSymbolicLink() || !tmpStat.isFile() || tmpStat.size !== input.stagedSizeBytes) {
        throw new BrokerError("STATE_UNAVAILABLE", "Staged temp file size mismatch before commit", {
          retryable: true,
        });
      }

      const otherReserved = await this.#reservedSum();
      const currentTotal = await this.#committedTotalLocked(relativePath);
      const nextTotal = currentTotal + input.stagedSizeBytes + otherReserved;
      if (!Number.isSafeInteger(nextTotal) || nextTotal > this.#config.stagedMaxTotalBytes) {
        throw new StagedArtifactCeilingError();
      }

      const freeBytes = await this.#freeBytesLocked();
      const requiredFree = this.#config.stagedMinFreeBytes + otherReserved;
      if (!Number.isSafeInteger(requiredFree) || freeBytes < requiredFree) {
        throw new BrokerError(
          "STATE_UNAVAILABLE",
          "Insufficient free space on staged artifact volume at commit above minimum free reserve",
          { retryable: true },
        );
      }

      try {
        await rename(resolvedTmp, finalPath);
        await this.#syncDir(root);
      } catch (error) {
        throw new BrokerError("STATE_UNAVAILABLE", "Failed to atomically rename staged artifact", {
          cause: error,
        });
      }

      try {
        await this.#store.putStagedArtifact({
          execution_id: input.executionId,
          bare_sha256: input.bareHex,
          relative_path: relativePath,
          staged_sha256: input.stagedSha256,
          staged_size_bytes: input.stagedSizeBytes,
          created_at: new Date().toISOString(),
        });
      } catch (error) {
        if (!existing) await this.#unlinkQuietly(finalPath);
        throw error instanceof BrokerError
          ? error
          : new BrokerError("STATE_UNAVAILABLE", "Failed to persist staged artifact index", {
              cause: error,
            });
      }

      return {
        relativePath,
        downloadPath: `/v1/executions/${encodeURIComponent(input.executionId)}/artifacts/${input.bareHex}`,
      };
    });
  }

  async #reservedSum(): Promise<number> {
    let sum = 0;
    for (const value of this.#reservations.values()) {
      sum += value;
      if (!Number.isSafeInteger(sum)) {
        throw new BrokerError("STATE_UNAVAILABLE", "Staged reservation byte total overflowed safe integer", {
          retryable: true,
        });
      }
    }
    return sum;
  }

  async #committedTotalLocked(excludeRelativePath?: string): Promise<number> {
    const all = await this.#store.listStagedArtifacts();
    const seenPaths = new Set<string>();
    let total = 0;
    for (const rec of all) {
      if (rec.relative_path === excludeRelativePath || seenPaths.has(rec.relative_path)) continue;
      seenPaths.add(rec.relative_path);
      total += rec.staged_size_bytes;
      if (!Number.isSafeInteger(total)) {
        throw new BrokerError("STATE_UNAVAILABLE", "Committed staged byte total overflowed safe integer", {
          retryable: true,
        });
      }
    }
    return total;
  }

  async #freeBytesLocked(): Promise<number> {
    const root = this.#requireRoot();
    let s: StagedStatFs;
    try {
      s = await this.#statfs(root);
    } catch (error) {
      throw new BrokerError("STATE_UNAVAILABLE", "Failed to stat staged filesystem free space", {
        retryable: true,
        cause: error,
      });
    }
    if (
      !s ||
      typeof s.bavail !== "number" ||
      typeof s.bsize !== "number" ||
      !Number.isFinite(s.bavail) ||
      !Number.isFinite(s.bsize) ||
      !Number.isInteger(s.bavail) ||
      !Number.isInteger(s.bsize) ||
      s.bavail < 0 ||
      s.bsize <= 0
    ) {
      throw new BrokerError("STATE_UNAVAILABLE", "Staged filesystem statfs free-space fields are invalid", {
        retryable: true,
      });
    }
    const freeBytes = s.bavail * s.bsize;
    if (!Number.isSafeInteger(freeBytes) || freeBytes < 0) {
      throw new BrokerError("STATE_UNAVAILABLE", "Staged filesystem free byte count is unsafe", {
        retryable: true,
      });
    }
    return freeBytes;
  }

  async #assertSpaceAvailableForReservationLocked(bytes: number): Promise<void> {
    await this.#pruneExpiredLocked();
    const reserved = await this.#reservedSum();
    const committed = await this.#committedTotalLocked();
    const projectedTotal = committed + reserved + bytes;
    if (!Number.isSafeInteger(projectedTotal) || projectedTotal > this.#config.stagedMaxTotalBytes) {
      throw new StagedArtifactCeilingError();
    }
    const freeBytes = await this.#freeBytesLocked();
    const requiredFree = this.#config.stagedMinFreeBytes + reserved + bytes;
    if (!Number.isSafeInteger(requiredFree) || freeBytes < requiredFree) {
      throw new BrokerError(
        "STATE_UNAVAILABLE",
        "Insufficient free space on staged artifact volume above minimum free reserve",
        { retryable: true },
      );
    }
  }

  async acquireReservation(bytes: number): Promise<StagedSpaceReservation> {
    await this.init();
    if (!Number.isSafeInteger(bytes) || bytes < 0) {
      throw new BrokerError("VALIDATION_FAILED", "Staged reservation bytes must be a non-negative safe integer");
    }
    const id = await this.#locked(async () => {
      await this.#assertSpaceAvailableForReservationLocked(bytes);
      const reservationId = randomUUID();
      this.#reservations.set(reservationId, bytes);
      return reservationId;
    });
    let released = false;
    return {
      id,
      bytes,
      release: async (): Promise<void> => {
        if (released) return;
        released = true;
        this.#reservations.delete(id);
      },
    };
  }

  async sweepExpired(): Promise<void> {
    await this.init();
    await this.#locked(() => this.#pruneExpiredLocked());
  }

  async openVerified(executionId: string, bareHex: string): Promise<OpenedStagedArtifact> {
    await this.init();
    if (!executionId || !BARE_SHA_PATTERN.test(bareHex)) {
      throw new BrokerError("VALIDATION_FAILED", "Invalid staged artifact lookup key");
    }

    const lookup = await this.#locked(async () => {
      const rec = await this.#store.getStagedArtifact(executionId, bareHex);
      if (!rec) return { kind: "missing" as const };
      if (isRecordExpired(rec, Date.now(), this.#config.stagedRetentionSec)) {
        if ((this.#activeReads.get(rec.relative_path) ?? 0) === 0) {
          const removed = await this.#store.removeStagedArtifactsWhere(
            (candidate) =>
              candidate.execution_id === executionId &&
              candidate.bare_sha256 === bareHex &&
              isRecordExpired(candidate, Date.now(), this.#config.stagedRetentionSec) &&
              (this.#activeReads.get(candidate.relative_path) ?? 0) === 0,
          );
          const root = this.#requireRoot();
          for (const gone of removed) {
            if (STAGED_FILE_PATTERN.test(gone.relative_path)) {
              await this.#unlinkQuietly(path.join(root, gone.relative_path));
            }
          }
        }
        return { kind: "missing" as const };
      }
      if (
        rec.execution_id !== executionId ||
        rec.bare_sha256 !== bareHex ||
        !STAGED_FILE_PATTERN.test(rec.relative_path) ||
        !STAGED_SHA_PATTERN.test(rec.staged_sha256)
      ) {
        return { kind: "invalid" as const };
      }
      this.#activeReads.set(rec.relative_path, (this.#activeReads.get(rec.relative_path) ?? 0) + 1);
      return { kind: "found" as const, record: rec };
    });

    if (lookup.kind === "missing") {
      throw new BrokerError("EXECUTION_NOT_FOUND", "Staged artifact not found");
    }
    if (lookup.kind === "invalid") {
      throw new BrokerError("STATE_UNAVAILABLE", "Staged artifact record is invalid", { retryable: false });
    }

    const record = lookup.record;
    let released = false;
    const release = (): void => {
      if (released) return;
      released = true;
      const key = record.relative_path;
      const next = (this.#activeReads.get(key) ?? 1) - 1;
      if (next <= 0) this.#activeReads.delete(key);
      else this.#activeReads.set(key, next);
    };

    let fd: FileHandle | undefined;
    try {
      const fullPath = path.join(this.#requireRoot(), record.relative_path);
      fd = await open(fullPath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      const before = await fd.stat();
      if (!before.isFile() || before.isSymbolicLink() || before.size !== record.staged_size_bytes) {
        throw new BrokerError("MALFORMED_RESPONSE", "Staged artifact integrity verification failed");
      }
      const hash = createHash("sha256");
      const buffer = Buffer.allocUnsafe(64 * 1024);
      let offset = 0;
      while (offset < record.staged_size_bytes) {
        const toRead = Math.min(buffer.byteLength, record.staged_size_bytes - offset);
        const { bytesRead } = await fd.read(buffer, 0, toRead, offset);
        if (bytesRead <= 0) {
          throw new BrokerError("MALFORMED_RESPONSE", "Staged artifact integrity verification failed");
        }
        hash.update(buffer.subarray(0, bytesRead));
        offset += bytesRead;
      }
      const after = await fd.stat();
      if (after.size !== record.staged_size_bytes || after.ino !== before.ino || after.dev !== before.dev) {
        throw new BrokerError("MALFORMED_RESPONSE", "Staged artifact integrity verification failed");
      }
      const digestHex = hash.digest("hex");
      const expectedHex = record.staged_sha256.slice("sha256:".length);
      const actualBytes = Buffer.from(digestHex, "hex");
      const expectedBytes = Buffer.from(expectedHex, "hex");
      if (
        actualBytes.byteLength !== expectedBytes.byteLength ||
        !timingSafeEqual(actualBytes, expectedBytes)
      ) {
        throw new BrokerError("MALFORMED_RESPONSE", "Staged artifact integrity verification failed");
      }
      return { fd, size: record.staged_size_bytes, sha256: record.staged_sha256, release };
    } catch (error) {
      if (fd) await fd.close().catch(() => undefined);
      release();
      if (error instanceof BrokerError) throw error;
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        throw new BrokerError("EXECUTION_NOT_FOUND", "Staged artifact not found");
      }
      throw new BrokerError("STATE_UNAVAILABLE", "Failed to open staged artifact for verified read", {
        retryable: true,
        cause: error,
      });
    }
  }
}
