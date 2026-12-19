import { randomUUID } from "node:crypto";
import {
  lstat,
  mkdir,
  open,
  readFile,
  realpath,
  readdir,
  rename,
  rm,
} from "node:fs/promises";
import { hostname } from "node:os";
import path from "node:path";
import type { ExecutionRecord, LogChunk } from "./contracts.js";
import { TERMINAL_OUTCOMES } from "./contracts.js";
import { BrokerError } from "./errors.js";

export const STATE_SCHEMA_VERSION = "1.1.0";

export interface StagedArtifactRecord {
  execution_id: string;
  bare_sha256: string;
  relative_path: string;
  staged_sha256: string;
  staged_size_bytes: number;
  created_at: string;
}

export interface PersistedSnapshot {
  schema_version: typeof STATE_SCHEMA_VERSION;
  executions: ExecutionRecord[];
  run_idempotency: Record<string, string>;
  logs: Record<string, LogChunk[]>;
  staged_artifacts?: Record<string, Record<string, StagedArtifactRecord>>;
}

function emptySnapshot(): PersistedSnapshot {
  return {
    schema_version: STATE_SCHEMA_VERSION,
    executions: [],
    run_idempotency: {},
    logs: {},
  };
}

export interface LogQuery {
  shardKey?: string;
  afterSequence?: number;
  limit?: number;
}

export function executionScope(
  instanceId: string,
  runId: string,
  idempotencyKey: string,
  attempt: number,
): string {
  return `${instanceId}:${runId}:${idempotencyKey}:attempt:${attempt}`;
}

export class StateStore {
  #snapshot: PersistedSnapshot = emptySnapshot();
  #mutex: Promise<void> = Promise.resolve();
  protected readonly maxLogChunksPerExecution: number;

  constructor(options: { maxLogChunks?: number } = {}) {
    this.maxLogChunksPerExecution = options.maxLogChunks ?? 4000;
  }

  async init(): Promise<void> {
    await this.#locked(async () => {
      await this.load();
    });
  }

  async close(): Promise<void> {
    return Promise.resolve();
  }

  protected load(): Promise<void> {
    return Promise.resolve();
  }

  protected persist(_draft: PersistedSnapshot): Promise<void> {
    return Promise.resolve();
  }

  protected throwIfUnhealthy(): void {
    return undefined;
  }

  protected replaceSnapshot(snapshot: PersistedSnapshot): void {
    this.#snapshot = snapshot;
  }

  protected async locked<T>(fn: () => Promise<T>): Promise<T> {
    return this.#locked(fn);
  }

  async #locked<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.#mutex.then(fn, fn);
    this.#mutex = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  protected async read<T>(fn: (snapshot: Readonly<PersistedSnapshot>) => T): Promise<T> {
    return this.#locked(() => {
      const result = fn(this.#snapshot);
      return Promise.resolve(result === undefined ? result : structuredClone(result));
    });
  }

  protected async mutate<T>(fn: (draft: PersistedSnapshot) => T | Promise<T>): Promise<T> {
    return this.#locked(async () => {
      this.throwIfUnhealthy();
      const draft = structuredClone(this.#snapshot);
      const result = await fn(draft);
      await this.persist(draft);
      this.#snapshot = draft;
      return result === undefined ? result : structuredClone(result);
    });
  }

  getExecution(id: string): Promise<ExecutionRecord | undefined> {
    return this.read((snap) => snap.executions.find((e) => e.execution_id === id));
  }

  findByRunIdempotency(
    instanceId: string,
    runId: string,
    idempotencyKey: string,
    attempt = 1,
  ): Promise<ExecutionRecord | undefined> {
    return this.read((snap) => {
      const id = snap.run_idempotency[executionScope(instanceId, runId, idempotencyKey, attempt)];
      return id ? snap.executions.find((e) => e.execution_id === id) : undefined;
    });
  }

  insertExecution(record: ExecutionRecord): Promise<void> {
    return this.mutate((draft) => {
      const scope = executionScope(
        record.instance_id,
        record.run_id,
        record.idempotency_key,
        record.attempt,
      );
      if (draft.run_idempotency[scope]) {
        throw new BrokerError("IDEMPOTENCY_CONFLICT", "Duplicate execution idempotency scope");
      }
      if (draft.executions.some((e) => e.execution_id === record.execution_id)) {
        throw new BrokerError("IDEMPOTENCY_CONFLICT", "Duplicate execution_id");
      }
      draft.executions.push(structuredClone(record));
      draft.run_idempotency[scope] = record.execution_id;
      draft.logs[record.execution_id] ??= [];
    });
  }

  updateExecution(
    id: string,
    mutator: (record: ExecutionRecord) => void,
  ): Promise<ExecutionRecord> {
    return this.mutate((draft) => {
      const record = draft.executions.find((e) => e.execution_id === id);
      if (!record) {
        throw new BrokerError("EXECUTION_NOT_FOUND", `Execution ${id} not found`);
      }
      mutator(record);
      record.updated_at = new Date().toISOString();
      return record;
    });
  }

  listExecutions(): Promise<ExecutionRecord[]> {
    return this.read((snap) => snap.executions);
  }

  appendLog(chunk: Omit<LogChunk, "sequence">): Promise<LogChunk> {
    return this.mutate((draft) => {
      if (!draft.executions.some((e) => e.execution_id === chunk.execution_id)) {
        throw new BrokerError("EXECUTION_NOT_FOUND", `Execution ${chunk.execution_id} not found`);
      }
      const list = (draft.logs[chunk.execution_id] ??= []);
      const last = list[list.length - 1];
      const entry: LogChunk = {
        ...chunk,
        sequence: (last?.sequence ?? 0) + 1,
      };
      list.push(entry);
      if (list.length > this.maxLogChunksPerExecution) {
        list.splice(0, list.length - this.maxLogChunksPerExecution);
      }
      return entry;
    });
  }

  getLogs(executionId: string, query: LogQuery = {}): Promise<LogChunk[]> {
    return this.read((snap) => {
      if (!snap.executions.some((e) => e.execution_id === executionId)) {
        throw new BrokerError("EXECUTION_NOT_FOUND", `Execution ${executionId} not found`);
      }
      const rawLimit = query.limit ?? 500;
      if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 2000) {
        throw new BrokerError("VALIDATION_FAILED", "Log limit must be an integer in [1, 2000]");
      }
      if (
        query.afterSequence !== undefined &&
        (!Number.isInteger(query.afterSequence) || query.afterSequence < 0)
      ) {
        throw new BrokerError("VALIDATION_FAILED", "after_sequence must be a non-negative integer");
      }
      const all = snap.logs[executionId] ?? [];
      const filtered = all.filter(
        (entry) =>
          (query.shardKey === undefined || entry.shard_key === query.shardKey) &&
          (query.afterSequence === undefined || entry.sequence > query.afterSequence),
      );
      return filtered.slice(-rawLimit);
    });
  }

  listStagedArtifacts(): Promise<StagedArtifactRecord[]> {
    return this.read((snap) => {
      const out: StagedArtifactRecord[] = [];
      for (const bySha of Object.values(snap.staged_artifacts ?? {})) {
        for (const record of Object.values(bySha)) {
          out.push(record);
        }
      }
      return out;
    });
  }

  getStagedArtifact(executionId: string, bareSha256: string): Promise<StagedArtifactRecord | undefined> {
    return this.read((snap) => {
      if (!snap.staged_artifacts || !Object.hasOwn(snap.staged_artifacts, executionId)) return undefined;
      const bySha = snap.staged_artifacts[executionId];
      if (!bySha || !Object.hasOwn(bySha, bareSha256)) return undefined;
      return bySha[bareSha256];
    });
  }

  putStagedArtifact(record: StagedArtifactRecord): Promise<void> {
    return this.mutate((draft) => {
      const all = (draft.staged_artifacts ??= {});
      let bySha = Object.hasOwn(all, record.execution_id) ? all[record.execution_id] : undefined;
      if (!bySha) {
        bySha = {};
        Object.defineProperty(all, record.execution_id, {
          value: bySha,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      bySha[record.bare_sha256] = { ...record };
    });
  }

  removeStagedArtifactsWhere(
    shouldRemove: (record: StagedArtifactRecord) => boolean,
  ): Promise<StagedArtifactRecord[]> {
    return this.mutate((draft) => {
      const removed: StagedArtifactRecord[] = [];
      const all = draft.staged_artifacts;
      if (!all) return removed;
      for (const [execId, bySha] of Object.entries(all)) {
        if (!bySha || typeof bySha !== "object") continue;
        for (const [bareSha, record] of Object.entries(bySha)) {
          if (shouldRemove({ ...record })) {
            removed.push({ ...record });
            delete bySha[bareSha];
          }
        }
        if (Object.keys(bySha).length === 0) {
          delete all[execId];
        }
      }
      return removed;
    });
  }
}

export const PERSISTENT_FS_TYPES: ReadonlySet<string> = new Set([
  "ext4",
  "xfs",
  "btrfs",
  "zfs",
  "f2fs",
  "reiserfs",
  "jfs",
]);

const EPHEMERAL_PATH_PREFIXES = ["/tmp", "/var/tmp", "/dev/shm", "/run", "/proc", "/sys", "/dev"];

export interface FileStateStoreOptions {
  requireDedicatedMount?: boolean;
  productionMode?: boolean;
  lockPath?: string;
  staleLockMs?: number;
  heartbeatMs?: number;
  maxLogChunks?: number;
  readMountInfo?: () => Promise<string>;
  readBootId?: () => Promise<string>;
  readProcessStartTime?: (pid: number) => Promise<string | null>;
  isProcessAlive?: (pid: number) => boolean;
  onFatal?: (error: BrokerError) => void;
}

interface LockOwner {
  lock_id: string;
  pid: number;
  hostname: string;
  boot_id: string;
  process_start_time: string | null;
  acquired_at: string;
}

export async function readLinuxProcessStartTime(pid: number): Promise<string | null> {
  try {
    const stat = await readFile(`/proc/${pid}/stat`, "utf8");
    const closeParen = stat.lastIndexOf(")");
    if (closeParen === -1) return null;
    const fields = stat.slice(closeParen + 2).trim().split(/\s+/);
    return fields[19] ?? null;
  } catch {
    return null;
  }
}

export async function readLinuxBootId(): Promise<string> {
  try {
    return (await readFile("/proc/sys/kernel/random/boot_id", "utf8")).trim();
  } catch {
    return "unknown-boot";
  }
}

export function defaultIsProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== "ESRCH";
  }
}

export interface PathProbe {
  lstat: (target: string) => Promise<{ isSymbolicLink(): boolean }>;
  realpath: (target: string) => Promise<string>;
}

export async function assertDedicatedPersistentPath(
  targetDir: string,
  readMountInfo: () => Promise<string> = () => readFile("/proc/self/mountinfo", "utf8"),
  probe: PathProbe = { lstat, realpath },
): Promise<void> {
  const resolved = path.resolve(targetDir);
  for (const prefix of EPHEMERAL_PATH_PREFIXES) {
    if (resolved === prefix || resolved.startsWith(`${prefix}/`)) {
      throw new BrokerError(
        "STATE_UNAVAILABLE",
        `State path ${resolved} is under ephemeral directory ${prefix}; mount a persistent Railway Volume`,
      );
    }
  }
  const parts = resolved.split("/").filter(Boolean);
  let cursor = "/";
  for (const part of parts) {
    cursor = path.join(cursor, part);
    try {
      const info = await probe.lstat(cursor);
      if (info.isSymbolicLink()) {
        throw new BrokerError(
          "STATE_UNAVAILABLE",
          `State path component ${cursor} is a symlink; symlinked state paths are forbidden`,
        );
      }
    } catch (error) {
      if (error instanceof BrokerError) throw error;
      if ((error as NodeJS.ErrnoException).code === "ENOENT") break;
      throw new BrokerError("STATE_UNAVAILABLE", `Cannot inspect state path component ${cursor}`, {
        cause: error,
      });
    }
  }
  const canonical = await probe.realpath(resolved);
  if (canonical !== resolved) {
    throw new BrokerError(
      "STATE_UNAVAILABLE",
      `State path ${resolved} resolves through a symlink to ${canonical}; symlinked state paths are forbidden`,
    );
  }

  if (process.platform !== "linux" && readMountInfo === undefined) {
    return;
  }
  const mountInfo = await readMountInfo();
  let bestMount = "/";
  let bestFsType = "";
  let bestOptions = "";
  let bestSource = "";
  for (const line of mountInfo.split("\n")) {
    const sep = line.indexOf(" - ");
    if (sep === -1) continue;
    const left = line.slice(0, sep).split(" ");
    const right = line.slice(sep + 3).split(" ");
    const mountPoint = unescapeMountField(left[4] ?? "");
    const fsType = right[0] ?? "";
    const source = unescapeMountField(right[1] ?? "");
    const options = left[5] ?? "";
    if (!mountPoint || !fsType) continue;
    const normalized = mountPoint === "/" ? "/" : mountPoint.replace(/\/+$/, "");
    const matches =
      normalized === "/"
        ? resolved.startsWith("/")
        : resolved === normalized || resolved.startsWith(`${normalized}/`);
    if (matches && normalized.length >= bestMount.length) {
      bestMount = normalized;
      bestFsType = fsType;
      bestOptions = options;
      bestSource = source;
    }
  }
  if (bestMount === "/") {
    throw new BrokerError(
      "STATE_UNAVAILABLE",
      `State path ${resolved} is on the container root filesystem (${bestFsType || "unknown"}); mount a dedicated persistent Railway Volume`,
    );
  }
  if (
    !PERSISTENT_FS_TYPES.has(bestFsType) ||
    bestSource === "overlay" ||
    bestSource === "tmpfs" ||
    bestSource === "none"
  ) {
    throw new BrokerError(
      "STATE_UNAVAILABLE",
      `State path ${resolved} is on non-persistent or unsupported filesystem '${bestFsType}' (${bestSource}); mount a persistent block-backed Railway Volume`,
    );
  }
  if (bestOptions.split(",").includes("ro")) {
    throw new BrokerError("STATE_UNAVAILABLE", `State mount ${bestMount} is read-only`);
  }
}

function unescapeMountField(field: string): string {
  return field
    .replace(/\\040/g, " ")
    .replace(/\\011/g, "\t")
    .replace(/\\012/g, "\n")
    .replace(/\\134/g, "\\");
}

export class FileStateStore extends StateStore {
  readonly #filePath: string;
  readonly #lockDir: string;
  readonly #requireDedicatedMount: boolean;
  readonly #staleLockMs: number;
  readonly #heartbeatMs: number;
  readonly #readMountInfo: () => Promise<string>;
  readonly #readBootId: () => Promise<string>;
  readonly #readProcessStartTime: (pid: number) => Promise<string | null>;
  readonly #isProcessAlive: (pid: number) => boolean;
  readonly #onFatal: ((error: BrokerError) => void) | undefined;
  #lockHeld = false;
  #lockId: string | null = null;
  #writeSeq = 0;
  #heartbeatTimer: NodeJS.Timeout | null = null;
  #heartbeatInFlight = false;
  #fatalError: BrokerError | null = null;
  #loadedExisting = false;

  constructor(filePath: string, options: FileStateStoreOptions = {}) {
    super({ maxLogChunks: options.maxLogChunks });
    const requireMount = options.requireDedicatedMount ?? true;
    if (options.productionMode && !requireMount) {
      throw new BrokerError(
        "VALIDATION_FAILED",
        "requireDedicatedMount=false is forbidden in production mode",
      );
    }
    this.#filePath = path.resolve(filePath);
    this.#lockDir = path.resolve(options.lockPath ?? `${this.#filePath}.lock.d`);
    this.#requireDedicatedMount = requireMount;
    this.#staleLockMs = options.staleLockMs ?? 30_000;
    this.#heartbeatMs = options.heartbeatMs ?? 5_000;
    this.#readMountInfo =
      options.readMountInfo ?? (() => readFile("/proc/self/mountinfo", "utf8"));
    this.#readBootId = options.readBootId ?? readLinuxBootId;
    this.#readProcessStartTime = options.readProcessStartTime ?? readLinuxProcessStartTime;
    this.#isProcessAlive = options.isProcessAlive ?? defaultIsProcessAlive;
    this.#onFatal = options.onFatal;
  }

  override async init(): Promise<void> {
    if (this.#lockHeld) {
      return;
    }
    await this.#acquireLock();
    try {
      const dir = path.dirname(this.#filePath);
      await mkdir(dir, { recursive: true, mode: 0o700 });
      await this.#assertStateFileIsRegular();
      if (this.#requireDedicatedMount) {
        await assertDedicatedPersistentPath(dir, this.#readMountInfo);
      } else {
        const canonical = await realpath(dir);
        if (canonical !== dir) {
          throw new BrokerError(
            "STATE_UNAVAILABLE",
            `State directory ${dir} resolves through a symlink to ${canonical}`,
          );
        }
      }
      await this.#cleanupStaleTempFiles();
      await super.init();
      if (!this.#loadedExisting) {
        await this.persistStructured(emptySnapshot());
      }
    } catch (error) {
      await this.close();
      throw error;
    }
  }

  override async close(): Promise<void> {
    if (this.#heartbeatTimer) {
      clearInterval(this.#heartbeatTimer);
      this.#heartbeatTimer = null;
    }
    if (!this.#lockHeld) {
      return;
    }
    this.#lockHeld = false;
    const lockId = this.#lockId;
    this.#lockId = null;
    try {
      const owner = await this.#readLockOwner();
      if (owner && lockId && owner.lock_id === lockId) {
        await rm(this.#lockDir, { recursive: true, force: true });
      }
    } catch {
      // Best-effort teardown; a stale same-host lock is reclaimed only after verified PID death.
    }
  }

  protected override throwIfUnhealthy(): void {
    if (this.#fatalError) {
      throw this.#fatalError;
    }
  }

  protected override async load(): Promise<void> {
    let raw: string;
    try {
      raw = await readFile(this.#filePath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        return;
      }
      throw new BrokerError("STATE_UNAVAILABLE", "Failed to read durable state file", { cause: error });
    }
    if (raw.trim().length === 0) {
      throw new BrokerError("STATE_UNAVAILABLE", "Durable state file is empty; refusing to start");
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      throw new BrokerError("STATE_UNAVAILABLE", "Durable state file is not valid JSON", { cause: error });
    }
    this.replaceSnapshot(validatePersistedSnapshot(parsed));
    this.#loadedExisting = true;
  }

  protected override async persist(draft: PersistedSnapshot): Promise<void> {
    this.throwIfUnhealthy();
    const dir = path.dirname(this.#filePath);
    this.#writeSeq += 1;
    const tmp = `${this.#filePath}.${process.pid}.${this.#writeSeq}.tmp`;
    try {
      const handle = await open(tmp, "w", 0o600);
      try {
        await handle.writeFile(JSON.stringify(draft), "utf8");
        await handle.sync();
      } finally {
        await handle.close();
      }
      await rename(tmp, this.#filePath);
      const dirHandle = await open(dir, "r");
      try {
        await dirHandle.sync();
      } finally {
        await dirHandle.close();
      }
    } catch (error) {
      await rm(tmp, { force: true }).catch((cleanupError: unknown) => {
        this.#onFatal?.(
          new BrokerError("STATE_UNAVAILABLE", "Failed to clean up temporary state file", {
            cause: cleanupError,
          }),
        );
      });
      throw new BrokerError(
        "STATE_UNAVAILABLE",
        `Failed to persist durable state to ${this.#filePath}`,
        { cause: error },
      );
    }
  }

  protected async persistStructured(snapshot: PersistedSnapshot): Promise<void> {
    await this.locked(async () => {
      await this.persist(snapshot);
      this.replaceSnapshot(snapshot);
      this.#loadedExisting = true;
    });
  }

  async #assertStateFileIsRegular(): Promise<void> {
    try {
      const info = await lstat(this.#filePath);
      if (info.isSymbolicLink() || !info.isFile()) {
        throw new BrokerError(
          "STATE_UNAVAILABLE",
          `State file ${this.#filePath} must be a regular file, not a symlink or special file`,
        );
      }
    } catch (error) {
      if (error instanceof BrokerError) throw error;
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        throw new BrokerError("STATE_UNAVAILABLE", `Cannot stat state file ${this.#filePath}`, {
          cause: error,
        });
      }
    }
  }

  async #cleanupStaleTempFiles(): Promise<void> {
    const dir = path.dirname(this.#filePath);
    const prefix = `${path.basename(this.#filePath)}.`;
    const entries = await readdir(dir);
    for (const name of entries) {
      if (name.startsWith(prefix) && name.endsWith(".tmp")) {
        await rm(path.join(dir, name), { force: true });
      }
    }
  }

  async #acquireLock(): Promise<void> {
    try {
      await mkdir(path.dirname(this.#lockDir), { recursive: true, mode: 0o700 });
    } catch (error) {
      throw new BrokerError("STATE_UNAVAILABLE", `Cannot create state directory for ${this.#filePath}`, {
        cause: error,
      });
    }
    for (let attempt = 0; attempt < 3; attempt += 1) {
      let createdLockDir = false;
      try {
        await mkdir(this.#lockDir, { mode: 0o700 });
        createdLockDir = true;
        const lockId = randomUUID();
        const owner: LockOwner = {
          lock_id: lockId,
          pid: process.pid,
          hostname: hostname(),
          boot_id: await this.#readBootId(),
          process_start_time: await this.#readProcessStartTime(process.pid),
          acquired_at: new Date().toISOString(),
        };
        await this.#writeJsonAtomic(path.join(this.#lockDir, "owner.json"), owner);
        this.#lockHeld = true;
        this.#lockId = lockId;
        await this.#heartbeat();
        this.throwIfUnhealthy();
        this.#heartbeatTimer = setInterval(() => {
          void this.#heartbeat();
        }, this.#heartbeatMs);
        this.#heartbeatTimer.unref();
        return;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") {
          if (this.#heartbeatTimer) {
            clearInterval(this.#heartbeatTimer);
            this.#heartbeatTimer = null;
          }
          if (createdLockDir || this.#lockHeld) {
            this.#lockHeld = false;
            this.#lockId = null;
            await rm(this.#lockDir, { recursive: true, force: true }).catch(() => undefined);
          }
          if (error instanceof BrokerError) throw error;
          throw new BrokerError("STATE_UNAVAILABLE", "Cannot acquire state store lock", { cause: error });
        }
        if (attempt < 2 && (await this.#reclaimVerifiedDeadLocalLock())) {
          continue;
        }
        throw new BrokerError(
          "STATE_LOCK_HELD",
          `State store ${this.#filePath} is locked by another broker writer; cross-hostname locks are never auto-reclaimed without verified fencing. Confirm the other replica is stopped before removing ${this.#lockDir}`,
        );
      }
    }
  }

  async #reclaimVerifiedDeadLocalLock(): Promise<boolean> {
    const owner = await this.#readLockOwner();
    if (!owner) {
      return false;
    }
    if (owner.hostname !== hostname()) {
      return false;
    }
    const currentBoot = await this.#readBootId();
    if (owner.boot_id === "unknown-boot" || owner.boot_id !== currentBoot) {
      return false;
    }
    if (!Number.isInteger(owner.pid) || owner.pid <= 1) {
      return false;
    }
    if (this.#isProcessAlive(owner.pid)) {
      const liveStart = await this.#readProcessStartTime(owner.pid);
      if (liveStart === null || liveStart === owner.process_start_time) {
        return false;
      }
    }
    const reclaimPath = `${this.#lockDir}.reclaim.${randomUUID()}`;
    try {
      await rename(this.#lockDir, reclaimPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        return true;
      }
      return false;
    }
    await rm(reclaimPath, { recursive: true, force: true });
    return true;
  }

  async #readLockOwner(): Promise<LockOwner | null> {
    try {
      const parsed = JSON.parse(
        await readFile(path.join(this.#lockDir, "owner.json"), "utf8"),
      ) as Partial<LockOwner>;
      if (
        typeof parsed.lock_id !== "string" ||
        typeof parsed.hostname !== "string" ||
        !Number.isInteger(parsed.pid)
      ) {
        return null;
      }
      return {
        lock_id: parsed.lock_id,
        pid: parsed.pid as number,
        hostname: parsed.hostname,
        boot_id: typeof parsed.boot_id === "string" ? parsed.boot_id : "unknown-boot",
        process_start_time:
          typeof parsed.process_start_time === "string" ? parsed.process_start_time : null,
        acquired_at: typeof parsed.acquired_at === "string" ? parsed.acquired_at : "",
      };
    } catch {
      return null;
    }
  }

  async #heartbeat(): Promise<void> {
    if (!this.#lockHeld || !this.#lockId || this.#heartbeatInFlight || this.#fatalError) {
      return;
    }
    this.#heartbeatInFlight = true;
    try {
      await this.#writeJsonAtomic(path.join(this.#lockDir, "heartbeat.json"), {
        lock_id: this.#lockId,
        pid: process.pid,
        hostname: hostname(),
        beat_at: new Date().toISOString(),
      });
    } catch (error) {
      const fatal = new BrokerError(
        "STATE_UNAVAILABLE",
        "State store lock heartbeat failed; refusing further mutations to prevent split-brain writes",
        { cause: error },
      );
      this.#fatalError = fatal;
      if (this.#heartbeatTimer) {
        clearInterval(this.#heartbeatTimer);
        this.#heartbeatTimer = null;
      }
      this.#onFatal?.(fatal);
    } finally {
      this.#heartbeatInFlight = false;
    }
  }

  async #writeJsonAtomic(targetPath: string, value: unknown): Promise<void> {
    const dir = path.dirname(targetPath);
    const tmp = `${targetPath}.${process.pid}.tmp`;
    const handle = await open(tmp, "w", 0o600);
    try {
      await handle.writeFile(JSON.stringify(value), "utf8");
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(tmp, targetPath);
    const dirHandle = await open(dir, "r");
    try {
      await dirHandle.sync();
    } finally {
      await dirHandle.close();
    }
  }
}

export function validatePersistedSnapshot(raw: unknown): PersistedSnapshot {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new BrokerError("STATE_UNAVAILABLE", "Persisted state must be a JSON object");
  }
  const doc = raw as Partial<PersistedSnapshot>;
  if (doc.schema_version !== STATE_SCHEMA_VERSION) {
    throw new BrokerError(
      "STATE_UNAVAILABLE",
      `Unsupported state schema_version ${String(doc.schema_version)}; expected ${STATE_SCHEMA_VERSION}`,
    );
  }
  if (!Array.isArray(doc.executions) || typeof doc.run_idempotency !== "object" || doc.run_idempotency === null || typeof doc.logs !== "object" || doc.logs === null) {
    throw new BrokerError("STATE_UNAVAILABLE", "Persisted state is missing required collections");
  }
  const seenIds = new Set<string>();
  for (const exec of doc.executions) {
    if (
      !exec ||
      typeof exec.execution_id !== "string" ||
      typeof exec.instance_id !== "string" ||
      typeof exec.run_id !== "string" ||
      !Array.isArray(exec.shards)
    ) {
      throw new BrokerError("STATE_UNAVAILABLE", "Persisted state contains a malformed execution record");
    }
    if (seenIds.has(exec.execution_id)) {
      throw new BrokerError("STATE_UNAVAILABLE", `Duplicate execution_id ${exec.execution_id} in state`);
    }
    seenIds.add(exec.execution_id);
    for (const shard of exec.shards) {
      if (!shard || typeof shard.shard_key !== "string" || !Array.isArray(shard.attempts) || shard.attempts.length === 0) {
        throw new BrokerError("STATE_UNAVAILABLE", "Persisted state contains a malformed shard record");
      }
      for (const attempt of shard.attempts) {
        if (
          !Number.isInteger(attempt.attempt) ||
          attempt.attempt < 1 ||
          (attempt.outcome !== null &&
            attempt.outcome !== "unknown" &&
            !(TERMINAL_OUTCOMES as readonly string[]).includes(attempt.outcome))
        ) {
          throw new BrokerError("STATE_UNAVAILABLE", "Persisted state contains a malformed shard attempt");
        }
      }
    }
  }
  let stagedArtifacts: Record<string, Record<string, StagedArtifactRecord>> | undefined;
  if (doc.staged_artifacts !== undefined) {
    if (
      typeof doc.staged_artifacts !== "object" ||
      doc.staged_artifacts === null ||
      Array.isArray(doc.staged_artifacts)
    ) {
      throw new BrokerError("STATE_UNAVAILABLE", "Persisted state contains malformed staged artifact records");
    }
    stagedArtifacts = {};
    for (const [execId, bySha] of Object.entries(doc.staged_artifacts)) {
      if (!execId || typeof bySha !== "object" || bySha === null || Array.isArray(bySha)) {
        throw new BrokerError("STATE_UNAVAILABLE", "Persisted state contains malformed staged artifact records");
      }
      const normalizedBySha: Record<string, StagedArtifactRecord> = {};
      for (const [bareSha, rec] of Object.entries(bySha)) {
        if (
          !/^[0-9a-f]{64}$/.test(bareSha) ||
          !rec ||
          typeof rec !== "object" ||
          rec.execution_id !== execId ||
          rec.bare_sha256 !== bareSha ||
          typeof rec.relative_path !== "string" ||
          !/^[0-9a-f]{64}\.bin$/.test(rec.relative_path) ||
          typeof rec.staged_sha256 !== "string" ||
          !/^sha256:[0-9a-f]{64}$/.test(rec.staged_sha256) ||
          !Number.isSafeInteger(rec.staged_size_bytes) ||
          rec.staged_size_bytes < 0 ||
          typeof rec.created_at !== "string" ||
          !Number.isFinite(Date.parse(rec.created_at))
        ) {
          throw new BrokerError("STATE_UNAVAILABLE", "Persisted state contains a malformed staged artifact record");
        }
        Object.defineProperty(normalizedBySha, bareSha, {
          value: { ...rec },
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      Object.defineProperty(stagedArtifacts, execId, {
        value: normalizedBySha,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }
  return {
    schema_version: STATE_SCHEMA_VERSION,
    executions: doc.executions,
    run_idempotency: doc.run_idempotency,
    logs: doc.logs,
    ...(stagedArtifacts ? { staged_artifacts: stagedArtifacts } : {}),
  };
}
