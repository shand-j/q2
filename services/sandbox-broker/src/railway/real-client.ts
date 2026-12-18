import { subscribe, unsubscribe } from "node:diagnostics_channel";
import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import type { NetworkIsolation } from "../contracts.js";
import {
  ExecInterruptedError,
  ExecNotStartedError,
  RailwayAuthError,
  RailwayConnectionError,
  RailwayGraphQLError,
  RailwayRateLimitError,
  SandboxFailedError,
  SandboxNotFoundError,
  type CreateSandboxRequest,
  type ExecHandleLike,
  type ExecOptions,
  type ExecResult,
  type ExecSignal,
  type FileReadRange,
  type SandboxClient,
  type SandboxFileEntry,
  type SandboxHandleLike,
  type SandboxInfo,
  type SandboxListPage,
  type SandboxSessionInfo,
  type SandboxStatus,
} from "./types.js";

const SANDBOX_FIELDS = `
  id
  status
  networkIsolation
  environmentId
  region
  idleTimeoutMinutes
  createdAt
  image
  failureReason
`;

const SESSION_FIELDS = `
  name
  kind
  runState { running exitCode exitedAt }
  attached
  command
  createdAt
`;

export interface RealRailwayClientOptions {
  token?: string;
  authType?: "project-token" | "bearer";
  environmentId?: string;
  endpoint?: string;
  fetchImpl?: typeof fetch;
  webSocketImpl?: typeof WebSocket;
  readinessTimeoutMs?: number;
  killGraceMs?: number;
  execSettleTimeoutMs?: number;
  destroyTimeoutMs?: number;
  destroyPollMs?: number;
  filesTimeoutMs?: number;
}

interface GraphQLResponse<T> {
  data?: T;
  errors?: Array<{ message?: string }>;
}

interface RawSandbox {
  id: string;
  status: SandboxStatus;
  networkIsolation: NetworkIsolation;
  environmentId: string;
  region: string;
  idleTimeoutMinutes?: number | null;
  createdAt: string;
  image?: string | null;
  failureReason?: string | null;
}

interface RawSession {
  name: string;
  kind: string;
  runState: { running: boolean; exitCode: number | null; exitedAt?: string | null };
  attached: boolean;
  command: string;
  createdAt?: string | null;
}

interface PendingHandshake {
  status?: number;
  retryAfter?: string;
}

const SHELL_SUBPROTOCOL = "railway-shell";
const STDOUT_FRAME = 0x01;
const STDERR_FRAME = 0x03;
const FILES_READ_END = 0x02;
const FILES_WRITE_CHUNK = 0x03;
const FILES_WRITE_END = 0x04;
const MAX_CAPTURE_BYTES_DEFAULT = 1024 * 1024;
const MAX_FILE_TEXT_BYTES_DEFAULT = 16 * 1024 * 1024;

function parseRetryAfter(raw: string | undefined): number | undefined {
  if (!raw) return undefined;
  const seconds = Number(raw);
  return Number.isFinite(seconds) && seconds >= 0 ? seconds * 1000 : undefined;
}

export class RealRailwayClient implements SandboxClient {
  readonly #token: string;
  readonly #authType: "project-token" | "bearer";
  readonly #explicitEnvironmentId: string | undefined;
  readonly #endpoint: string;
  readonly #fetch: typeof fetch;
  readonly #WebSocketImpl: typeof WebSocket;
  readonly #readinessTimeoutMs: number;
  readonly #killGraceMs: number;
  readonly #execSettleTimeoutMs: number;
  readonly #destroyTimeoutMs: number;
  readonly #destroyPollMs: number;
  readonly #filesTimeoutMs: number;
  #environmentPromise: Promise<string> | undefined;
  readonly #pendingHandshakes = new Map<string, PendingHandshake>();

  constructor(options: RealRailwayClientOptions = {}) {
    const token = options.token?.trim();
    if (!token) {
      throw new RailwayAuthError("RAILWAY_TOKEN", "Scoped Railway token is required for RealRailwayClient");
    }
    if (/^(synthetic|dummy|changeme|placeholder|your[-_]?token)/i.test(token)) {
      throw new RailwayAuthError("RAILWAY_TOKEN", "Placeholder or synthetic Railway token is forbidden");
    }
    const authType = options.authType ?? "project-token";
    if (authType !== "project-token" && authType !== "bearer") {
      throw new RailwayAuthError("RAILWAY_AUTH_TYPE", "Railway authType must be project-token or bearer");
    }
    const endpoint = options.endpoint ?? "https://backboard.railway.com/graphql/v2";
    const url = new URL(endpoint);
    if (url.protocol !== "https:") {
      throw new RailwayAuthError("RAILWAY_GRAPHQL_ENDPOINT", "Railway GraphQL endpoint must use HTTPS");
    }
    if (authType === "bearer" && !options.environmentId?.trim()) {
      throw new RailwayAuthError(
        "RAILWAY_ENVIRONMENT_ID",
        "RAILWAY_ENVIRONMENT_ID is required for bearer Railway API tokens",
      );
    }
    this.#token = token;
    this.#authType = authType;
    this.#explicitEnvironmentId = options.environmentId?.trim() || undefined;
    this.#endpoint = endpoint;
    this.#fetch = options.fetchImpl ?? globalThis.fetch;
    this.#WebSocketImpl = options.webSocketImpl ?? globalThis.WebSocket;
    this.#readinessTimeoutMs = options.readinessTimeoutMs ?? 300_000;
    this.#killGraceMs = options.killGraceMs ?? 5_000;
    this.#execSettleTimeoutMs =
      options.execSettleTimeoutMs ?? Math.min(this.#killGraceMs, 5_000);
    this.#destroyTimeoutMs = options.destroyTimeoutMs ?? 15_000;
    this.#destroyPollMs = options.destroyPollMs ?? 250;
    this.#filesTimeoutMs = options.filesTimeoutMs ?? 30_000;
  }

  async #resolveEnvironmentId(): Promise<string> {
    if (this.#explicitEnvironmentId) {
      return this.#explicitEnvironmentId;
    }
    this.#environmentPromise ??= (async () => {
      const data = await this.#graphql<{ projectToken?: { environmentId?: string } | null }>(
        "query RailwayProjectToken { projectToken { projectId environmentId } }",
        {},
      );
      const envId = data.projectToken?.environmentId;
      if (!envId) {
        throw new RailwayAuthError(
          "RAILWAY_ENVIRONMENT_ID",
          "Railway did not return an environment for the project token",
        );
      }
      return envId;
    })();
    try {
      return await this.#environmentPromise;
    } catch (error) {
      this.#environmentPromise = undefined;
      throw error;
    }
  }

  async #graphql<T>(query: string, variables: Record<string, unknown>): Promise<T> {
    let response: Response;
    try {
      response = await this.#fetch(this.#endpoint, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${this.#token}`,
        },
        body: JSON.stringify({ query, variables }),
      });
    } catch (error) {
      throw new RailwayConnectionError("Railway GraphQL transport failed", { cause: error });
    }
    if (response.status === 429) {
      throw new RailwayRateLimitError("Railway GraphQL rate limited", {
        retryAfterMs: parseRetryAfter(response.headers.get("retry-after") ?? undefined),
      });
    }
    if (response.status === 401 || response.status === 403) {
      throw new RailwayAuthError("RAILWAY_TOKEN", `Railway rejected scoped credentials (HTTP ${response.status})`);
    }
    let payload: GraphQLResponse<T>;
    try {
      payload = (await response.json()) as GraphQLResponse<T>;
    } catch (error) {
      throw new RailwayGraphQLError(`Railway GraphQL returned non-JSON (HTTP ${response.status})`, response.status);
    }
    if (!response.ok || (payload.errors && payload.errors.length > 0) || !payload.data) {
      const message = payload.errors?.map((e) => e.message ?? "unknown").join("; ") || `HTTP ${response.status}`;
      throw new RailwayGraphQLError(`Railway GraphQL error: ${message}`, response.status);
    }
    return payload.data;
  }

  async #mintShellToken(
    sandboxId: string,
    scope: "shell" | "files:read" | "files:read files:write",
  ): Promise<string> {
    const environmentId = await this.#resolveEnvironmentId();
    const data = await this.#graphql<{ generateShellToken?: string }>(
      `mutation RailwayGenerateShellToken($input: ShellTokenInput!) {
        generateShellToken(input: $input)
      }`,
      { input: { environmentId, instanceId: sandboxId, kind: "sandbox", scope } },
    );
    if (!data.generateShellToken) {
      throw new RailwayGraphQLError("Railway did not return a shell token", 200);
    }
    return data.generateShellToken;
  }

  #toInfo(raw: RawSandbox): SandboxInfo {
    return {
      id: raw.id,
      status: raw.status,
      networkIsolation: raw.networkIsolation,
      environmentId: raw.environmentId,
      region: raw.region,
      idleTimeoutMinutes: raw.idleTimeoutMinutes ?? null,
      createdAt: raw.createdAt,
      image: raw.image ?? null,
      failureReason: raw.failureReason ?? null,
    };
  }

  async create(options: CreateSandboxRequest): Promise<SandboxHandleLike> {
    if (!/^sha256:[0-9a-f]{64}$/.test(options.image.split("@")[1] ?? "")) {
      throw new SandboxFailedError("uncreated", "FAILED", "IMAGE_NOT_DIGEST_PINNED");
    }
    const environmentId = await this.#resolveEnvironmentId();
    const input: Record<string, unknown> = {
      environmentId,
      image: options.image,
      resources: { cpu: options.resources.cpu, memoryGB: options.resources.memoryGB },
      idleTimeoutMinutes: options.idleTimeoutMinutes,
      networkIsolation: options.networkIsolation,
      variables: options.env,
    };
    if (options.region) input["region"] = options.region;
    const data = await this.#graphql<{ sandboxCreate: RawSandbox }>(
      `mutation RailwaySandboxCreate($input: SandboxCreateInput!) {
        sandboxCreate(input: $input) { ${SANDBOX_FIELDS} }
      }`,
      { input },
    );
    try {
      const ready = await this.#waitForRunning(data.sandboxCreate, options.signal);
      return new RealSandboxHandle(this, ready);
    } catch (error) {
      if (options.signal?.aborted && data.sandboxCreate.id) {
        return new RealSandboxHandle(this, data.sandboxCreate);
      }
      throw error;
    }
  }

  async #waitForRunning(initial: RawSandbox, signal?: AbortSignal): Promise<RawSandbox> {
    let current = initial;
    const startedAt = Date.now();
    while (current.status !== "RUNNING") {
      if (signal?.aborted) {
        throw signal.reason instanceof Error ? signal.reason : new Error("Sandbox create aborted");
      }
      if (current.status === "FAILED" || current.status === "DESTROYED" || current.status === "DESTROYING") {
        throw new SandboxFailedError(current.id, current.status, current.failureReason ?? null);
      }
      if (Date.now() - startedAt > this.#readinessTimeoutMs) {
        throw new RailwayConnectionError(`Sandbox ${current.id} did not become RUNNING before deadline`);
      }
      await delay(250, undefined, signal ? { signal } : undefined).catch((error: unknown) => {
        if (signal?.aborted) return undefined;
        throw error;
      });
      if (signal?.aborted) {
        throw signal.reason instanceof Error ? signal.reason : new Error("Sandbox create aborted");
      }
      current = (await this._getRaw(current.id)) ?? current;
    }
    return current;
  }

  async _getRaw(id: string): Promise<RawSandbox | null> {
    const environmentId = await this.#resolveEnvironmentId();
    const data = await this.#graphql<{ sandbox: RawSandbox | null }>(
      `query RailwaySandbox($id: String!, $environmentId: String!) {
        sandbox(id: $id, environmentId: $environmentId) { ${SANDBOX_FIELDS} }
      }`,
      { id, environmentId },
    );
    return data.sandbox;
  }

  async connect(id: string): Promise<SandboxHandleLike> {
    const raw = await this._getRaw(id);
    if (!raw || raw.status === "DESTROYED") {
      throw new SandboxNotFoundError(id);
    }
    return new RealSandboxHandle(this, raw);
  }

  async list(options: { first?: number; after?: string } = {}): Promise<SandboxListPage> {
    const environmentId = await this.#resolveEnvironmentId();
    const first = Math.min(Math.max(options.first ?? 50, 1), 100);
    const data = await this.#graphql<{
      sandboxes: {
        edges: Array<{ node: RawSandbox }>;
        pageInfo: { hasNextPage: boolean; endCursor: string | null };
      };
    }>(
      `query RailwaySandboxes($environmentId: String!, $first: Int, $after: String) {
        sandboxes(environmentId: $environmentId, first: $first, after: $after) {
          edges { node { ${SANDBOX_FIELDS} } }
          pageInfo { hasNextPage endCursor }
        }
      }`,
      { environmentId, first, ...(options.after ? { after: options.after } : {}) },
    );
    return {
      items: data.sandboxes.edges.map((edge) => this.#toInfo(edge.node)),
      nextCursor: data.sandboxes.pageInfo.hasNextPage ? data.sandboxes.pageInfo.endCursor : null,
    };
  }

  _watchHandshake(endpoint: "exec" | "files"): { protocol: string; dispose: () => void; rateLimit: () => RailwayRateLimitError | undefined } {
    const protocol = `railway-conn.${randomUUID()}`;
    const entry: PendingHandshake = {};
    const onHeaders = (message: unknown): void => {
      const msg = message as {
        request?: { headers?: unknown };
        response?: { statusCode?: unknown; headers?: unknown };
      };
      if (!Array.isArray(msg.request?.headers) || typeof msg.response?.statusCode !== "number") return;
      const protocols = headerValue(msg.request.headers, "sec-websocket-protocol")?.split(",").map((p) => p.trim()) ?? [];
      if (protocols.includes(protocol)) {
        entry.status = msg.response.statusCode;
        if (Array.isArray(msg.response.headers)) {
          entry.retryAfter = headerValue(msg.response.headers, "retry-after");
        }
      }
    };
    this.#pendingHandshakes.set(protocol, entry);
    subscribe("undici:request:headers", onHeaders);
    return {
      protocol,
      dispose: () => {
        this.#pendingHandshakes.delete(protocol);
        unsubscribe("undici:request:headers", onHeaders);
      },
      rateLimit: () =>
        entry.status === 429
          ? new RailwayRateLimitError(`tcp-proxy rate-limited ${endpoint} connection`, {
              retryAfterMs: parseRetryAfter(entry.retryAfter),
            })
          : undefined,
    };
  }

  _wsEndpoint(kind: "exec" | "files"): string {
    const url = new URL(this.#endpoint);
    const host = url.hostname.startsWith("backboard.")
      ? `ssh.${url.hostname.slice("backboard.".length)}`
      : `ssh.${url.hostname}`;
    return `wss://${host}:2226/ws/${kind}`;
  }

  get WebSocketCtor(): typeof WebSocket {
    if (!this.#WebSocketImpl) {
      throw new RailwayConnectionError("No WebSocket implementation available in this runtime");
    }
    return this.#WebSocketImpl;
  }

  _mint(sandboxId: string, scope: "shell" | "files:read" | "files:read files:write"): Promise<string> {
    return this.#mintShellToken(sandboxId, scope);
  }

  async _destroy(id: string): Promise<void> {
    const environmentId = await this.#resolveEnvironmentId();
    await this.#graphql(
      `mutation RailwaySandboxDestroy($id: String!, $environmentId: String!) {
        sandboxDestroy(id: $id, environmentId: $environmentId)
      }`,
      { id, environmentId },
    );
  }

  async _heartbeat(id: string): Promise<RawSandbox> {
    const environmentId = await this.#resolveEnvironmentId();
    const data = await this.#graphql<{ sandboxHeartbeat: RawSandbox | null }>(
      `mutation RailwaySandboxHeartbeat($id: String!, $environmentId: String!) {
        sandboxHeartbeat(id: $id, environmentId: $environmentId) { ${SANDBOX_FIELDS} }
      }`,
      { id, environmentId },
    );
    if (!data.sandboxHeartbeat) throw new SandboxNotFoundError(id);
    return data.sandboxHeartbeat;
  }

  async _sessions(id: string): Promise<SandboxSessionInfo[] | null> {
    const environmentId = await this.#resolveEnvironmentId();
    const sessions: SandboxSessionInfo[] = [];
    let after: string | undefined;
    for (let page = 0; page < 20; page += 1) {
      const data: {
        sandboxSessions: {
          edges: Array<{ node: RawSession }>;
          pageInfo: { hasNextPage: boolean; endCursor: string | null };
        } | null;
      } = await this.#graphql(
        `query RailwaySandboxSessions($environmentId: String!, $id: String!, $after: String) {
          sandboxSessions(environmentId: $environmentId, id: $id, after: $after) {
            edges { node { ${SESSION_FIELDS} } }
            pageInfo { hasNextPage endCursor }
          }
        }`,
        { environmentId, id, ...(after ? { after } : {}) },
      );
      if (!data.sandboxSessions) return null;
      for (const { node } of data.sandboxSessions.edges) {
        sessions.push({
          name: node.name,
          kind: node.kind,
          running: node.runState.running,
          exitCode: node.runState.running ? null : node.runState.exitCode,
          exitedAt: node.runState.exitedAt ?? null,
          attached: node.attached,
          command: node.command,
          createdAt: node.createdAt ?? null,
        });
      }
      if (!data.sandboxSessions.pageInfo.hasNextPage || !data.sandboxSessions.pageInfo.endCursor) {
        return sessions;
      }
      after = data.sandboxSessions.pageInfo.endCursor;
    }
    return sessions;
  }

  get killGraceMs(): number {
    return this.#killGraceMs;
  }

  get execSettleTimeoutMs(): number {
    return this.#execSettleTimeoutMs;
  }

  get destroyTimeoutMs(): number {
    return this.#destroyTimeoutMs;
  }

  get destroyPollMs(): number {
    return this.#destroyPollMs;
  }

  get filesTimeoutMs(): number {
    return this.#filesTimeoutMs;
  }
}

function headerValue(pairs: readonly unknown[], name: string): string | undefined {
  for (let i = 0; i + 1 < pairs.length; i += 2) {
    if (String(pairs[i]).toLowerCase() === name) return String(pairs[i + 1]);
  }
  return undefined;
}

class RealExecHandle implements ExecHandleLike {
  readonly sessionName: Promise<string>;
  readonly #result: Promise<ExecResult>;
  readonly #kill: (signal?: ExecSignal) => Promise<boolean>;
  readonly #detach: () => Promise<string>;

  constructor(parts: {
    sessionName: Promise<string>;
    result: Promise<ExecResult>;
    kill: (signal?: ExecSignal) => Promise<boolean>;
    detach: () => Promise<string>;
  }) {
    this.sessionName = parts.sessionName;
    this.#result = parts.result;
    this.#kill = parts.kill;
    this.#detach = parts.detach;
    this.sessionName.catch(() => undefined);
    this.#result.catch(() => undefined);
  }

  get [Symbol.toStringTag](): string {
    return "RealExecHandle";
  }
  then<TResult1 = ExecResult, TResult2 = never>(
    onfulfilled?: ((value: ExecResult) => TResult1 | PromiseLike<TResult1>) | null,
    onrejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null,
  ): Promise<TResult1 | TResult2> {
    return this.#result.then(onfulfilled, onrejected);
  }
  catch<TResult = never>(
    onrejected?: ((reason: unknown) => TResult | PromiseLike<TResult>) | null,
  ): Promise<ExecResult | TResult> {
    return this.#result.catch(onrejected);
  }
  finally(onfinally?: (() => void) | null): Promise<ExecResult> {
    return this.#result.finally(onfinally);
  }
  kill(signal?: ExecSignal): Promise<boolean> {
    return this.#kill(signal);
  }
  detach(): Promise<string> {
    return this.#detach();
  }
}

class RealSandboxHandle implements SandboxHandleLike {
  readonly #client: RealRailwayClient;
  #info: RawSandbox;

  constructor(client: RealRailwayClient, info: RawSandbox) {
    this.#client = client;
    this.#info = info;
  }

  get id(): string {
    return this.#info.id;
  }
  get status(): SandboxStatus {
    return this.#info.status;
  }
  get image(): string | null {
    return this.#info.image ?? null;
  }
  get region(): string {
    return this.#info.region;
  }
  get networkIsolation(): NetworkIsolation {
    return this.#info.networkIsolation;
  }
  get failureReason(): string | null {
    return this.#info.failureReason ?? null;
  }

  async refresh(): Promise<SandboxHandleLike> {
    const raw = await this.#client._getRaw(this.id);
    if (!raw) throw new SandboxNotFoundError(this.id);
    this.#info = raw;
    return this;
  }

  async heartbeat(): Promise<SandboxHandleLike> {
    this.#info = await this.#client._heartbeat(this.id);
    return this;
  }

  async destroy(): Promise<void> {
    await this.#client._destroy(this.id);
    const startedAt = Date.now();
    const timeoutMs = this.#client.destroyTimeoutMs;
    for (;;) {
      const raw = await this.#client._getRaw(this.id);
      if (!raw || raw.status === "DESTROYED") {
        this.#info = { ...this.#info, status: "DESTROYED" };
        return;
      }
      if (raw.status === "FAILED") {
        throw new RailwayConnectionError(
          `Sandbox ${this.id} entered FAILED while awaiting DESTROYED`,
        );
      }
      if (Date.now() - startedAt >= timeoutMs) {
        throw new RailwayConnectionError(
          `Sandbox ${this.id} did not reach DESTROYED within ${timeoutMs}ms (last status ${raw.status})`,
        );
      }
      await delay(this.#client.destroyPollMs);
    }
  }

  sessions(): Promise<SandboxSessionInfo[] | null> {
    return this.#client._sessions(this.id);
  }

  exec(command: string, options: ExecOptions = {}): ExecHandleLike {
    return this.#startExec(command, options);
  }

  reattach(sessionName: string, options: ExecOptions = {}): ExecHandleLike {
    return this.#startExec(":", { ...options, sessionName });
  }

  #startExec(command: string, options: ExecOptions): ExecHandleLike {
    if (options.ephemeral && options.sessionName) {
      throw new ExecNotStartedError("Ephemeral execs cannot specify a durable sessionName");
    }
    const sandbox = this;
    let socket: WebSocket | null = null;
    let sessionResolve!: (name: string) => void;
    let sessionReject!: (error: unknown) => void;
    const sessionName = new Promise<string>((resolve, reject) => {
      sessionResolve = resolve;
      sessionReject = reject;
    });
    let started = false;
    let finished = false;
    let armSettleDeadline: (() => void) | undefined;

    const kill = async (signal: ExecSignal = "TERM"): Promise<boolean> => {
      if (finished || !socket || socket.readyState !== WebSocket.OPEN) return false;
      try {
        socket.send(JSON.stringify({ type: "signal", data: { signal } }));
        if (signal === "KILL") armSettleDeadline?.();
        return true;
      } catch {
        return false;
      }
    };

    const result = new Promise<ExecResult>((resolve, reject) => {
      let watch: { protocol: string; dispose(): void; rateLimit(): RailwayRateLimitError | undefined } | undefined;
      let timeoutTimer: NodeJS.Timeout | undefined;
      let hardDeadlineTimer: NodeJS.Timeout | undefined;
      let killTimer: NodeJS.Timeout | undefined;
      let settleTimer: NodeJS.Timeout | undefined;
      let idleTimer: NodeJS.Timeout | undefined;
      let settled = false;
      let terminating = false;
      let timedOut = false;
      let stdout = "";
      let stderr = "";

      const cleanup = (): void => {
        armSettleDeadline = undefined;
        watch?.dispose();
        if (timeoutTimer) clearTimeout(timeoutTimer);
        if (hardDeadlineTimer) clearTimeout(hardDeadlineTimer);
        if (killTimer) clearTimeout(killTimer);
        if (settleTimer) clearTimeout(settleTimer);
        if (idleTimer) clearTimeout(idleTimer);
        options.signal?.removeEventListener("abort", onAbort);
      };

      const finish = (fn: () => void): void => {
        if (settled) return;
        settled = true;
        finished = true;
        cleanup();
        fn();
      };

      armSettleDeadline = () => {
        if (settled || settleTimer) return;
        const settleMs = sandbox.#client.execSettleTimeoutMs;
        settleTimer = setTimeout(() => {
          finish(() => {
            try {
              socket?.close(1000, "");
            } catch {
              // already closed
            }
            sessionResolve(options.sessionName ?? "unknown");
            reject(
              new ExecInterruptedError(
                `Exec did not settle within ${settleMs}ms after KILL`,
                { stdout, stderr, timedOut },
              ),
            );
          });
        }, settleMs);
        settleTimer.unref();
      };

      const beginTermination = (kind: "timeout" | "abort" | "idle"): void => {
        if (settled || terminating) return;
        terminating = true;
        if (kind === "timeout") timedOut = true;
        void kill("TERM");
        const graceMs = sandbox.#client.killGraceMs;
        killTimer = setTimeout(() => {
          void kill("KILL");
        }, graceMs);
        killTimer.unref();
        settleTimer = setTimeout(() => {
          finish(() => {
            try {
              socket?.close(1000, "");
            } catch {
              // already closed
            }
            sessionResolve(options.sessionName ?? "unknown");
            reject(
              new ExecInterruptedError(
                `Exec did not settle within ${graceMs + sandbox.#client.execSettleTimeoutMs}ms after TERM/KILL escalation (${kind})`,
                { stdout, stderr, timedOut },
              ),
            );
          });
        }, graceMs + sandbox.#client.execSettleTimeoutMs);
        settleTimer.unref();
      };

      const onAbort = (): void => {
        beginTermination("abort");
      };

      void (async () => {
        try {
          const jwt = await sandbox.#client._mint(sandbox.id, "shell");
          const activeWatch = sandbox.#client._watchHandshake("exec");
          watch = activeWatch;
          const WS = sandbox.#client.WebSocketCtor;
          const ws = new WS(sandbox.#client._wsEndpoint("exec"), [
            SHELL_SUBPROTOCOL,
            activeWatch.protocol,
            jwt,
          ]);
          socket = ws;
          ws.binaryType = "arraybuffer";
          const maxBytes = Math.max(0, options.maxOutputBytes ?? MAX_CAPTURE_BYTES_DEFAULT);
          const stdoutDecoder = new TextDecoder();
          const stderrDecoder = new TextDecoder();
          let captured = 0;
          let truncated = false;

          const resetIdleTimer = (): void => {
            const idleMs = options.idleTimeoutMs;
            if (!idleMs || idleMs <= 0 || settled || terminating) return;
            if (idleTimer) clearTimeout(idleTimer);
            idleTimer = setTimeout(() => beginTermination("idle"), idleMs);
            idleTimer.unref();
          };

          options.signal?.addEventListener("abort", onAbort, { once: true });
          resetIdleTimer();

          ws.onopen = () => {
            activeWatch.dispose();
            ws.send(JSON.stringify({ type: "exec_hello" }));
          };

          ws.onmessage = (event: MessageEvent) => {
            if (settled) return;
            resetIdleTimer();
            const data: unknown = event.data;
            if (data instanceof ArrayBuffer) {
              const view = new Uint8Array(data);
              if (view.length <= 1) return;
              const isStdout = view[0] === STDOUT_FRAME;
              const isStderr = view[0] === STDERR_FRAME;
              if (!isStdout && !isStderr) return;
              const remaining = maxBytes - captured;
              if (remaining <= 0) {
                truncated = true;
                return;
              }
              const rawBytes = view.subarray(1);
              const slice = rawBytes.byteLength > remaining ? rawBytes.subarray(0, remaining) : rawBytes;
              if (slice.byteLength < rawBytes.byteLength) truncated = true;
              captured += slice.byteLength;
              if (isStdout) {
                const text = stdoutDecoder.decode(slice, { stream: true });
                stdout += text;
                if (text) options.onStdout?.(text);
              } else {
                const text = stderrDecoder.decode(slice, { stream: true });
                stderr += text;
                if (text) options.onStderr?.(text);
              }
              return;
            }
            if (typeof data !== "string") return;
            let frame: { type?: string; data?: Record<string, unknown> };
            try {
              frame = JSON.parse(data) as { type?: string; data?: Record<string, unknown> };
            } catch {
              return;
            }
            if (frame.type === "exec_capabilities") {
              const initData: Record<string, unknown> = { command };
              if (options.cwd) initData["cwd"] = options.cwd;
              if (options.env && Object.keys(options.env).length > 0) initData["env"] = options.env;
              if (options.sessionName) initData["durable_session_name"] = options.sessionName;
              if (options.resumeFromLastRead) initData["resume_from_last_read"] = true;
              if (options.ephemeral) initData["ephemeral"] = true;
              ws.send(JSON.stringify({ type: "init_exec", data: initData }));
              if (settled) return;
              if (options.sessionName) sessionResolve(options.sessionName);
              if (options.signal?.aborted) {
                beginTermination("abort");
                return;
              }
              if (!terminating && options.timeoutSec && options.timeoutSec > 0) {
                const timeoutMs = options.timeoutSec * 1000;
                timeoutTimer = setTimeout(() => beginTermination("timeout"), timeoutMs);
                timeoutTimer.unref();
                hardDeadlineTimer = setTimeout(
                  () => beginTermination("timeout"),
                  timeoutMs + sandbox.#client.killGraceMs + sandbox.#client.execSettleTimeoutMs,
                );
                hardDeadlineTimer.unref();
              }
              return;
            }
            if (frame.type === "durable_session" && typeof frame.data?.["durable_session_name"] === "string") {
              sessionResolve(frame.data["durable_session_name"]);
              return;
            }
            if (frame.type === "exec_started") {
              started = true;
              return;
            }
            if (frame.type === "exit") {
              const code = typeof frame.data?.["exit_code"] === "number" ? frame.data["exit_code"] : null;
              finish(() => {
                if (!truncated) {
                  stdout += stdoutDecoder.decode();
                  stderr += stderrDecoder.decode();
                }
                try {
                  ws.close(1000, "");
                } catch {
                  // already closed
                }
                resolve({ exitCode: code, stdout, stderr, truncated, timedOut });
              });
              return;
            }
            if (frame.type === "error") {
              const detail = typeof frame.data?.["message"] === "string" ? frame.data["message"] : "exec error";
              finish(() => {
                if (!started) sessionReject(new ExecNotStartedError(detail));
                reject(new ExecInterruptedError(detail, { stdout, stderr, timedOut }));
              });
            }
          };

          ws.onclose = (event: { code: number; reason: string }) => {
            if (settled) return;
            const rateLimited = watch?.rateLimit();
            finish(() => {
              if (rateLimited) {
                sessionReject(rateLimited);
                reject(rateLimited);
                return;
              }
              if (!started) {
                const err = new ExecNotStartedError(
                  `Exec socket closed before command started (code ${event.code}${event.reason ? `: ${event.reason}` : ""})`,
                );
                sessionReject(err);
                reject(err);
              } else {
                sessionResolve(options.sessionName ?? "unknown");
                reject(
                  new ExecInterruptedError(`Exec socket closed mid-command (code ${event.code})`, {
                    stdout,
                    stderr,
                    timedOut,
                  }),
                );
              }
            });
          };

          ws.onerror = () => {
            if (settled) return;
            const rateLimited = watch?.rateLimit();
            finish(() => {
              const err = rateLimited ?? new ExecNotStartedError("Exec WebSocket connection failed before start");
              sessionReject(err);
              reject(err);
            });
          };
        } catch (error) {
          finish(() => {
            sessionReject(error);
            reject(error);
          });
        }
      })();
    });

    return new RealExecHandle({
      sessionName,
      result,
      kill,
      detach: async () => {
        const name = await sessionName;
        finished = true;
        socket?.close(1000, "");
        return name;
      },
    });
  }

  async #withFiles<T>(
    scope: "files:read" | "files:read files:write",
    fn: (call: (type: string, data: unknown) => Promise<unknown>, ws: WebSocket) => Promise<T>,
  ): Promise<T> {
    const jwt = await this.#client._mint(this.id, scope);
    const watch = this.#client._watchHandshake("files");
    const WS = this.#client.WebSocketCtor;
    const ws = new WS(this.#client._wsEndpoint("files"), [SHELL_SUBPROTOCOL, watch.protocol, jwt]);
    ws.binaryType = "arraybuffer";
    const timeoutMs = this.#client.filesTimeoutMs;
    try {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          try {
            ws.close(1000, "");
          } catch {
            // already closed
          }
          reject(new RailwayConnectionError(`Files WebSocket open timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        timer.unref();
        ws.onopen = () => {
          clearTimeout(timer);
          watch.dispose();
          resolve();
        };
        ws.onclose = (event: { code: number; reason: string }) => {
          clearTimeout(timer);
          const limited = watch.rateLimit();
          watch.dispose();
          reject(limited ?? new RailwayConnectionError(`Files WebSocket closed before open (${event.code})`));
        };
        ws.onerror = () => {
          clearTimeout(timer);
          const limited = watch.rateLimit();
          watch.dispose();
          reject(limited ?? new RailwayConnectionError("Files WebSocket failed before open"));
        };
      });
      let nextId = 1;
      const call = (type: string, data: unknown): Promise<unknown> => {
        const id = String(nextId);
        nextId = nextId >= 65535 ? 1 : nextId + 1;
        return new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            ws.removeEventListener("message", onMessage);
            reject(new RailwayConnectionError(`Files RPC ${type} timed out after ${timeoutMs}ms`));
          }, timeoutMs);
          timer.unref();
          const onMessage = (event: MessageEvent): void => {
            if (typeof event.data !== "string") return;
            try {
              const frame = JSON.parse(event.data) as { id?: string; type?: string; data?: unknown };
              if (frame.id !== id) return;
              clearTimeout(timer);
              ws.removeEventListener("message", onMessage);
              if (frame.type === "error") {
                reject(new RailwayConnectionError(`Remote files error: ${JSON.stringify(frame.data)}`));
              } else {
                resolve(frame.data);
              }
            } catch {
              clearTimeout(timer);
              ws.removeEventListener("message", onMessage);
              reject(new RailwayConnectionError(`Malformed files ${type} response frame`));
            }
          };
          ws.addEventListener("message", onMessage);
          ws.send(JSON.stringify({ type, id, data }));
        });
      };
      return await fn(call, ws);
    } finally {
      try {
        ws.close(1000, "");
      } catch {
        // already closed
      }
    }
  }

  async readFileText(path: string, range?: FileReadRange): Promise<string> {
    const maxBytes =
      range?.length !== undefined
        ? Math.max(0, Math.floor(range.length))
        : MAX_FILE_TEXT_BYTES_DEFAULT;
    const chunks: Uint8Array[] = [];
    let received = 0;
    await this.#withFiles("files:read", (_call, ws) => {
      return new Promise<void>((resolve, reject) => {
        const id = "1";
        const timeoutMs = this.#client.filesTimeoutMs;
        const timer = setTimeout(() => {
          cleanup();
          reject(new RailwayConnectionError(`File read timed out after ${timeoutMs}ms: ${path}`));
        }, timeoutMs);
        timer.unref();
        const cleanup = (): void => {
          clearTimeout(timer);
          ws.removeEventListener("message", onMessage);
          ws.removeEventListener("close", onClose);
        };
        const onClose = (): void => {
          cleanup();
          reject(new RailwayConnectionError(`Files WebSocket closed while reading ${path}`));
        };
        const onMessage = (event: MessageEvent): void => {
          if (event.data instanceof ArrayBuffer) {
            const view = new DataView(event.data);
            if (view.byteLength < 12) return;
            const frameType = view.getUint16(2);
            const len = Math.min(view.getUint32(8), event.data.byteLength - 12);
            if (received + len > maxBytes) {
              cleanup();
              reject(
                new RailwayConnectionError(
                  `Remote file ${path} exceeds read bound of ${maxBytes} bytes`,
                ),
              );
              return;
            }
            if (len > 0) {
              chunks.push(new Uint8Array(event.data.slice(12, 12 + len)));
              received += len;
            }
            if (frameType === FILES_READ_END) {
              cleanup();
              resolve();
            }
          } else if (typeof event.data === "string") {
            let frame: { id?: string; type?: string };
            try {
              frame = JSON.parse(event.data) as { id?: string; type?: string };
            } catch {
              cleanup();
              reject(new RailwayConnectionError("Malformed files WebSocket frame"));
              return;
            }
            if (frame.id === id && frame.type === "error") {
              cleanup();
              reject(new RailwayConnectionError(`File not found or unreadable: ${path}`));
            }
          }
        };
        ws.addEventListener("message", onMessage);
        ws.addEventListener("close", onClose);
        const reqData: Record<string, unknown> = { path };
        if (range?.offset !== undefined) reqData["offset"] = range.offset;
        if (range?.fromEnd !== undefined) reqData["fromEnd"] = range.fromEnd;
        reqData["length"] = maxBytes;
        ws.send(JSON.stringify({ type: "read", id, data: reqData }));
      });
    });
    const merged = new Uint8Array(received);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder().decode(merged);
  }

  async readFileStream(path: string, options?: { maxBytes?: number }): Promise<ReadableStream<Uint8Array>> {
    const stat = await this.statFile(path);
    const maxBytes =
      options?.maxBytes !== undefined ? Math.max(0, Math.floor(options.maxBytes)) : undefined;
    if (stat.size === 0) {
      return new ReadableStream<Uint8Array>({
        start(controller) {
          controller.close();
        },
      });
    }
    const limit = maxBytes !== undefined ? Math.min(stat.size, maxBytes + 1) : stat.size;
    const jwt = await this.#client._mint(this.id, "files:read");
    const watch = this.#client._watchHandshake("files");
    const WS = this.#client.WebSocketCtor;
    const ws = new WS(this.#client._wsEndpoint("files"), [SHELL_SUBPROTOCOL, watch.protocol, jwt]);
    ws.binaryType = "arraybuffer";
    let received = 0;
    let ended = false;
    let idleTimer: NodeJS.Timeout | undefined;
    const closeWs = (): void => {
      if (ws.readyState === 3) return;
      try {
        ws.close(1000, "");
      } catch {
        // already closed
      }
    };
    const idleMs = this.#client.filesTimeoutMs;
    return new ReadableStream<Uint8Array>({
      start: (controller) => {
        const armIdle = (): void => {
          if (idleTimer) clearTimeout(idleTimer);
          idleTimer = setTimeout(() => {
            fail(new RailwayConnectionError(`File stream idle timeout after ${idleMs}ms: ${path}`));
          }, idleMs);
          idleTimer.unref();
        };
        const fail = (error: unknown): void => {
          if (ended) return;
          ended = true;
          if (idleTimer) clearTimeout(idleTimer);
          watch.dispose();
          closeWs();
          controller.error(error);
        };
        armIdle();
        ws.onopen = () => {
          watch.dispose();
          ws.send(JSON.stringify({ type: "read", id: "1", data: { path, offset: 0, length: limit } }));
        };
        ws.onmessage = (event: MessageEvent) => {
          if (ended) return;
          armIdle();
          if (event.data instanceof ArrayBuffer) {
            if (event.data.byteLength < 12) return;
            const view = new DataView(event.data);
            const frameType = view.getUint16(2);
            const len = Math.min(view.getUint32(8), event.data.byteLength - 12);
            if (len > 0 && received < limit) {
              const take = Math.min(len, limit - received);
              controller.enqueue(new Uint8Array(event.data.slice(12, 12 + take)));
              received += take;
            }
            if (frameType === FILES_READ_END || received >= limit) {
              ended = true;
              if (idleTimer) clearTimeout(idleTimer);
              watch.dispose();
              closeWs();
              controller.close();
            }
            return;
          }
          if (typeof event.data === "string") {
            let frame: { id?: string; type?: string };
            try {
              frame = JSON.parse(event.data) as { id?: string; type?: string };
            } catch {
              fail(new RailwayConnectionError("Malformed files WebSocket frame"));
              return;
            }
            if (frame.id === "1" && frame.type === "error") {
              fail(new RailwayConnectionError(`File not found or unreadable: ${path}`));
            }
          }
        };
        ws.onerror = () => {
          watch.dispose();
          fail(new RailwayConnectionError(`Files WebSocket failed reading ${path}`));
        };
        ws.onclose = (event: { code: number; reason: string }) => {
          if (ended) return;
          const limited = watch.rateLimit();
          watch.dispose();
          fail(limited ?? new RailwayConnectionError(`Files WebSocket closed mid-read (${event.code})`));
        };
      },
      cancel: () => {
        ended = true;
        if (idleTimer) clearTimeout(idleTimer);
        watch.dispose();
        closeWs();
      },
    });
  }

  async writeFile(path: string, data: string | Uint8Array, options?: { mode?: number }): Promise<void> {
    const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
    await this.#withFiles("files:read files:write", async (_call, ws) => {
      const ready = new Promise<void>((resolve, reject) => {
        const onMessage = (event: MessageEvent): void => {
          if (typeof event.data !== "string") return;
          let frame: { id?: string; type?: string };
          try {
            frame = JSON.parse(event.data) as { id?: string; type?: string };
          } catch {
            ws.removeEventListener("message", onMessage);
            reject(new RailwayConnectionError("Malformed files WebSocket frame"));
            return;
          }
          if (frame.id !== "1") return;
          if (frame.type === "write_ready") {
            ws.removeEventListener("message", onMessage);
            resolve();
          } else if (frame.type === "error") {
            ws.removeEventListener("message", onMessage);
            reject(new RailwayConnectionError("Remote write_start failed"));
          }
        };
        ws.addEventListener("message", onMessage);
        ws.send(JSON.stringify({ type: "write_start", id: "1", data: { path, mode: options?.mode ?? 0, size: bytes.byteLength } }));
      });
      await ready;
      const done = new Promise<void>((resolve, reject) => {
        const onMessage = (event: MessageEvent): void => {
          if (typeof event.data !== "string") return;
          let frame: { id?: string; type?: string };
          try {
            frame = JSON.parse(event.data) as { id?: string; type?: string };
          } catch {
            ws.removeEventListener("message", onMessage);
            reject(new RailwayConnectionError("Malformed files WebSocket frame"));
            return;
          }
          if (frame.id !== "1") return;
          if (frame.type === "ok") {
            ws.removeEventListener("message", onMessage);
            resolve();
          } else if (frame.type === "error") {
            ws.removeEventListener("message", onMessage);
            reject(new RailwayConnectionError("Remote file write failed"));
          }
        };
        ws.addEventListener("message", onMessage);
      });
      for (let offset = 0; offset < bytes.byteLength; offset += 65536) {
        const chunk = bytes.subarray(offset, Math.min(offset + 65536, bytes.byteLength));
        const isLast = offset + 65536 >= bytes.byteLength;
        const frame = new Uint8Array(12 + chunk.byteLength);
        const view = new DataView(frame.buffer);
        view.setUint16(0, 1);
        view.setUint16(2, isLast ? FILES_WRITE_END : FILES_WRITE_CHUNK);
        view.setUint32(4, offset / 65536);
        view.setUint32(8, chunk.byteLength);
        frame.set(chunk, 12);
        ws.send(frame);
      }
      if (bytes.byteLength === 0) {
        const frame = new Uint8Array(12);
        const view = new DataView(frame.buffer);
        view.setUint16(0, 1);
        view.setUint16(2, FILES_WRITE_END);
        ws.send(frame);
      }
      await done;
    });
  }

  async listFiles(path: string): Promise<SandboxFileEntry[]> {
    return this.#withFiles("files:read", async (call) => {
      const data = (await call("ls", { path })) as { entries?: SandboxFileEntry[] } | undefined;
      return data?.entries ?? [];
    });
  }

  async statFile(path: string): Promise<SandboxFileEntry> {
    return this.#withFiles("files:read", async (call) => {
      return (await call("stat", { path })) as SandboxFileEntry;
    });
  }
}
