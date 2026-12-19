import type { NetworkIsolation } from "../contracts.js";

export type SandboxStatus = "PENDING" | "RUNNING" | "FAILED" | "DESTROYING" | "DESTROYED";
export type ExecSignal = "TERM" | "KILL" | "INT";

export interface ExecResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  truncated: boolean;
  timedOut: boolean;
}

export interface ExecOptions {
  cwd?: string;
  env?: Record<string, string>;
  timeoutSec?: number;
  maxOutputBytes?: number;
  idleTimeoutMs?: number;
  captureOutput?: boolean;
  ephemeral?: boolean;
  sessionName?: string;
  resumeFromLastRead?: boolean;
  signal?: AbortSignal;
  onStdout?: (chunk: string) => void;
  onStderr?: (chunk: string) => void;
}

export interface ExecHandleLike extends Promise<ExecResult> {
  readonly sessionName: Promise<string>;
  kill(signal?: ExecSignal): Promise<boolean>;
  detach(): Promise<string>;
}

export interface FileReadRange {
  offset?: number;
  length?: number;
  fromEnd?: boolean;
}

export interface SandboxFileEntry {
  name: string;
  size: number;
  mode: number;
  isDir: boolean;
  modTime: string;
}

export interface SandboxSessionInfo {
  name: string;
  kind: string;
  running: boolean;
  exitCode: number | null;
  exitedAt: string | null;
  attached: boolean;
  command: string;
  createdAt: string | null;
}

export interface SandboxHandleLike {
  readonly id: string;
  readonly stagedEvidenceOnly?: boolean;
  readonly status: SandboxStatus;
  readonly image: string | null;
  readonly region: string;
  readonly networkIsolation: NetworkIsolation;
  readonly failureReason: string | null;
  refresh(): Promise<SandboxHandleLike>;
  heartbeat(): Promise<SandboxHandleLike>;
  destroy(): Promise<void>;
  sessions(): Promise<SandboxSessionInfo[] | null>;
  exec(command: string, options?: ExecOptions): ExecHandleLike;
  reattach(sessionName: string, options?: ExecOptions): ExecHandleLike;
  readFileText(path: string, range?: FileReadRange): Promise<string>;
  readFileStream(
    path: string,
    options?: { maxBytes?: number; signal?: AbortSignal },
  ): Promise<ReadableStream<Uint8Array>>;
  writeFile(path: string, data: string | Uint8Array, options?: { mode?: number }): Promise<void>;
  listFiles(path: string): Promise<SandboxFileEntry[]>;
  statFile(path: string): Promise<SandboxFileEntry>;
}

export interface CreateSandboxRequest {
  image: string;
  resources: { cpu: number; memoryGB: number };
  region?: string;
  idleTimeoutMinutes: number;
  networkIsolation: NetworkIsolation;
  env: Record<string, string>;
  intentId: string;
  idempotencyKey: string;
  signal?: AbortSignal;
}

export interface SandboxInfo {
  id: string;
  status: SandboxStatus;
  networkIsolation: NetworkIsolation;
  environmentId: string;
  region: string;
  idleTimeoutMinutes: number | null;
  createdAt: string;
  image: string | null;
  failureReason: string | null;
  labels?: Record<string, string>;
}

export interface SandboxListPage {
  items: SandboxInfo[];
  nextCursor: string | null;
}

export interface SandboxClient {
  create(options: CreateSandboxRequest): Promise<SandboxHandleLike>;
  connect(id: string): Promise<SandboxHandleLike>;
  list(options?: { first?: number; after?: string }): Promise<SandboxListPage>;
}

export class RailwayAuthError extends Error {
  readonly variable: string;
  constructor(variable: string, message?: string) {
    super(message ?? `Missing or invalid Railway credential: ${variable}`);
    this.name = "RailwayAuthError";
    this.variable = variable;
  }
}

export class RailwayConnectionError extends Error {
  readonly closeCode?: number;
  constructor(message: string, options?: { closeCode?: number; cause?: unknown }) {
    super(message, options?.cause === undefined ? undefined : { cause: options.cause });
    this.name = "RailwayConnectionError";
    if (options?.closeCode !== undefined) this.closeCode = options.closeCode;
  }
}

export class RailwayRateLimitError extends Error {
  readonly retryAfterMs?: number;
  constructor(message = "Railway API rate limited", options?: { retryAfterMs?: number }) {
    super(message);
    this.name = "RailwayRateLimitError";
    if (options?.retryAfterMs !== undefined) this.retryAfterMs = options.retryAfterMs;
  }
}

export class RailwayGraphQLError extends Error {
  readonly status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "RailwayGraphQLError";
    this.status = status;
  }
}

export class SandboxNotFoundError extends Error {
  readonly id: string;
  constructor(id: string) {
    super(`Sandbox ${id} not found in the configured Railway environment`);
    this.name = "SandboxNotFoundError";
    this.id = id;
  }
}

export class SandboxFailedError extends Error {
  readonly id: string;
  readonly status: SandboxStatus;
  readonly reason: string | null;
  constructor(id: string, status: SandboxStatus, reason: string | null) {
    super(`Sandbox ${id} reached terminal status ${status}${reason ? ` (${reason})` : ""}`);
    this.name = "SandboxFailedError";
    this.id = id;
    this.status = status;
    this.reason = reason;
  }
}

export class ExecNotStartedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ExecNotStartedError";
  }
}

export class ExecInterruptedError extends Error {
  readonly stdout: string;
  readonly stderr: string;
  readonly timedOut: boolean;
  constructor(message: string, options?: { stdout?: string; stderr?: string; timedOut?: boolean }) {
    super(message);
    this.name = "ExecInterruptedError";
    this.stdout = options?.stdout ?? "";
    this.stderr = options?.stderr ?? "";
    this.timedOut = options?.timedOut ?? false;
  }
}
