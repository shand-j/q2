import { createHash, randomUUID } from "node:crypto";
import {
  buildEgressDenialProbeCommand,
  EVIDENCE_DIR,
  OUT_DIR,
  RUNNER_GID,
  RUNNER_UID,
  validateEvidenceRelativePath,
} from "./bootstrap.js";
import { canonicalSha256 } from "./canonical.js";
import { CapacityController, type WorkloadDemand } from "./capacity.js";
import { effectiveConcurrencyLimit, type BrokerConfig } from "./config.js";
import type {
  ArtifactManifestEntry,
  ExecutionRecord,
  HealthResult,
  LogChunk,
  OperationResult,
  ProvisionIntent,
  ResourceSize,
  SandboxProvenance,
  ShardAttemptRecord,
  ShardRecord,
  TerminalOutcome,
} from "./contracts.js";
import { CONTRACT_VERSION } from "./contracts.js";
import { InMemoryTaskCredentialBroker, type TaskCredentialBroker } from "./credentials.js";
import { BrokerError, safeErrorMessage } from "./errors.js";
import {
  compileExecutionRequest,
  type CompiledShard,
  type PolicyContext,
} from "./policy.js";
import type { LoadedRunnerProfile } from "./profiles.js";
import {
  ExecInterruptedError,
  ExecNotStartedError,
  RailwayConnectionError,
  RailwayRateLimitError,
  SandboxFailedError,
  SandboxNotFoundError,
  type ExecResult,
  type SandboxClient,
  type SandboxFileEntry,
  type SandboxHandleLike,
  type SandboxInfo,
} from "./railway/types.js";
import { FakeRailwayClient } from "./railway/fake-client.js";
import {
  mergeK6Summaries,
  mergePlaywrightReports,
  normalizePlaywrightReport,
  parsePlaywrightBlobZip,
  type MergedK6Report,
  type MergedPlaywrightReport,
} from "./reports.js";
import { RealRailwayClient } from "./railway/real-client.js";
import {
  StagedArtifactManager,
  type OpenedStagedArtifact,
  type StagedSpaceReservation,
  type StagedStatFsFn,
  type StagedTempFile,
} from "./staged-artifacts.js";
import { FileStateStore, StateStore } from "./store.js";

const RECOVERABLE_STATES = new Set<ShardAttemptRecord["state"]>([
  "queued",
  "provisioning",
  "bootstrapping",
  "running",
  "reconciling",
  "unknown",
]);
const ACTIVE_STATES = new Set<ShardAttemptRecord["state"]>([
  "queued",
  "provisioning",
  "bootstrapping",
  "running",
  "reconciling",
]);
const CLOCK_SKEW_MS = 10_000;
const MAX_SMALL_JSON_BYTES = 64 * 1024;
const MAX_REPORT_JSON_BYTES = 256 * 1024;
const MAX_REPORT_XML_SUMMARY_BYTES = 4 * 1024 * 1024;

export class CancelledError extends Error {
  constructor(reason: string) {
    super(reason);
    this.name = "CancelledError";
  }
}

interface ActiveHandle {
  executionId: string;
  shardKey: string;
  attempt: number;
  controller: AbortController;
  handle: { kill(signal?: "TERM" | "KILL"): Promise<boolean> } | null;
  cancelled: boolean;
  killTimer: NodeJS.Timeout | null;
}

export interface StartExecutionResult {
  execution: ExecutionRecord;
  duplicate: boolean;
}

export interface ReconcileResult {
  reconciled: Array<{ execution_id: string; shard_key: string; outcome: string | null }>;
  adopted_sandboxes: Array<{ execution_id: string; shard_key: string; sandbox_id: string }>;
  destroyed_orphans: string[];
  destroyed_bound: Array<{ execution_id: string; shard_key: string; attempt: number; sandbox_id: string }>;
  still_unknown: Array<{ execution_id: string; shard_key: string }>;
}

export interface BrokerMetrics {
  executions_started_total: number;
  duplicate_starts_total: number;
  sandboxes_created_total: number;
  sandboxes_destroyed_total: number;
  orphan_count: number;
  quota_denials_total: number;
  policy_rejections_total: number;
  infrastructure_failures_total: number;
  cancellations_total: number;
  active_sandboxes: number;
  peak_active_sandboxes: number;
  queued_shards: number;
}

export type RunReport =
  | ({ workload: "playwright" } & MergedPlaywrightReport)
  | ({ workload: "k6" } & MergedK6Report)
  | { workload: string; shards_reported: number; shards_total: number };

class LogSink {
  #tail: Promise<void> = Promise.resolve();
  #error: unknown = null;
  readonly #write: (stream: LogChunk["stream"], text: string) => Promise<void>;
  readonly #onError: (error: unknown) => void;

  constructor(
    write: (stream: LogChunk["stream"], text: string) => Promise<void>,
    onError: (error: unknown) => void,
  ) {
    this.#write = write;
    this.#onError = onError;
  }

  push(stream: LogChunk["stream"], text: string): void {
    if (this.#error) return;
    this.#tail = this.#tail
      .then(() => this.#write(stream, text))
      .catch((error: unknown) => {
        if (!this.#error) {
          this.#error = error;
          this.#onError(error);
        }
      });
  }

  async flush(): Promise<void> {
    await this.#tail;
    if (this.#error) {
      throw this.#error;
    }
  }
}

export class BrokerService {
  readonly config: BrokerConfig;
  readonly client: SandboxClient;
  readonly store: StateStore;
  readonly #staged: StagedArtifactManager;
  readonly policyContext: PolicyContext;
  readonly capacity: CapacityController;
  readonly credentials: TaskCredentialBroker;
  readonly #activeHandles = new Map<string, ActiveHandle>();
  readonly #inFlight = new Set<Promise<void>>();
  readonly #reconcileInFlight = new Map<string, Promise<void>>();
  readonly #reattachControllers = new Map<string, AbortController>();
  readonly #logger: (event: Record<string, unknown>) => void;
  #initialized = false;
  #closing = false;
  #storeClosed = false;
  #closePromise: Promise<void> | null = null;
  readonly metrics: BrokerMetrics = {
    executions_started_total: 0,
    duplicate_starts_total: 0,
    sandboxes_created_total: 0,
    sandboxes_destroyed_total: 0,
    orphan_count: 0,
    quota_denials_total: 0,
    policy_rejections_total: 0,
    infrastructure_failures_total: 0,
    cancellations_total: 0,
    active_sandboxes: 0,
    peak_active_sandboxes: 0,
    queued_shards: 0,
  };

  constructor(options: {
    config: BrokerConfig;
    profiles: Map<string, LoadedRunnerProfile>;
    store: StateStore;
    client?: SandboxClient;
    credentials?: TaskCredentialBroker;
    stagedStatFs?: StagedStatFsFn;
    logger?: (event: Record<string, unknown>) => void;
  }) {
    this.config = options.config;
    this.store = options.store;
    if (
      (this.config.productionMode || this.config.railwayMode === "railway") &&
      this.config.approvedTargets.length === 0
    ) {
      throw new BrokerError(
        "VALIDATION_FAILED",
        "BROKER_APPROVED_TARGETS_JSON must contain at least 1 target in railway/production mode",
      );
    }
    if (
      (this.config.productionMode || this.config.railwayMode === "railway") &&
      !(this.store instanceof FileStateStore)
    ) {
      throw new BrokerError(
        "STATE_UNAVAILABLE",
        "Memory-only state is forbidden in railway/production mode; a durable FileStateStore is required",
      );
    }
    this.policyContext = { config: options.config, profiles: options.profiles };
    this.client =
      options.client ??
      (options.config.railwayMode === "fake"
        ? new FakeRailwayClient({
            killGraceMs: options.config.killGraceMs,
            ...(options.config.fakeScenarios ? { scenarios: options.config.fakeScenarios } : {}),
          })
        : new RealRailwayClient({
            token: options.config.railwayToken,
            authType: options.config.railwayAuthType,
            ...(options.config.railwayEnvironmentId
              ? { environmentId: options.config.railwayEnvironmentId }
              : {}),
            endpoint: options.config.railwayEndpoint,
            killGraceMs: options.config.killGraceMs,
            readinessTimeoutMs: options.config.readinessTimeoutMs ?? 300_000,
            ...(options.config.execSettleTimeoutMs !== undefined
              ? { execSettleTimeoutMs: options.config.execSettleTimeoutMs }
              : {}),
            destroyTimeoutMs: options.config.destroyTimeoutMs,
            filesTimeoutMs: options.config.filesTimeoutMs,
          }));
    this.credentials = options.credentials ?? new InMemoryTaskCredentialBroker();
    this.capacity = new CapacityController({
      maxGlobal: effectiveConcurrencyLimit(options.config),
      maxInstance: options.config.maxInstanceConcurrency,
      maxSource: options.config.maxSourceConcurrency,
      maxBrowsers: options.config.maxBrowsers,
      maxLoadGenerators: options.config.maxLoadGenerators,
      maxFuzzers: options.config.maxFuzzers,
      maxTargetConcurrency: options.config.maxTargetConcurrency,
    });
    this.#staged = new StagedArtifactManager({
      store: this.store,
      config: this.config,
      ...(options.stagedStatFs ? { statfs: options.stagedStatFs } : {}),
    });
    this.#logger = options.logger ?? (() => undefined);
  }

  async init(): Promise<void> {
    if (this.#initialized) return;
    await this.store.init();
    await this.#staged.init();
    this.#initialized = true;
    const interrupted: Array<{ executionId: string; shardKey: string }> = [];
    for (const execution of await this.store.listExecutions()) {
      for (const shard of execution.shards) {
        const attempt = latestAttempt(shard);
        if (!attempt || !RECOVERABLE_STATES.has(attempt.state) || isTerminalOutcome(attempt.outcome)) {
          continue;
        }
        if (!attempt.sandbox_id && (!attempt.provision_intent || attempt.provision_intent.state === "intended")) {
          if (execution.cancellation_requested) {
            await this.#setShardOutcome(execution.execution_id, shard.shard_key, attempt.attempt, {
              state: "cancelled",
              outcome: "cancelled",
              classification: "product_failure",
              error_code: null,
              message: `Cancelled before start: ${execution.cancellation_reason ?? "cancelled"}`,
              retryable: false,
            });
          } else {
            await this.#setShardOutcome(execution.execution_id, shard.shard_key, attempt.attempt, {
              state: "infrastructure_failed",
              outcome: "infrastructure_failed",
              classification: "infrastructure_failure",
              error_code: "INFRASTRUCTURE_FAILURE",
              message: "Broker restarted before sandbox provisioning began; safe to retry",
              retryable: true,
            });
          }
          continue;
        }
        await this.#setShardOutcome(execution.execution_id, shard.shard_key, attempt.attempt, {
          state: "unknown",
          outcome: "unknown",
          classification: "unknown",
          error_code: "UNKNOWN_OUTCOME",
          message: attempt.sandbox_id
            ? "Broker restarted while shard was active; reconciling persisted sandbox before any retry"
            : "Broker restarted with an open provision intent; scanning Railway sandboxes before any retry",
          retryable: false,
        });
        interrupted.push({ executionId: execution.execution_id, shardKey: shard.shard_key });
      }
    }
    if (interrupted.length > 0 || this.client) {
      await this.reconcile({
        instance_id: this.config.instanceId,
        reason: "startup_recovery",
        include_orphans: true,
      });
    }
  }

  async waitForIdle(): Promise<void> {
    for (let tick = 0; tick < 1000; tick += 1) {
      if (this.#inFlight.size > 0 || this.#reconcileInFlight.size > 0) {
        await Promise.allSettled([...this.#inFlight, ...this.#reconcileInFlight.values()]);
        continue;
      }
      if (this.capacity.activeCount === 0 && this.capacity.queuedCount === 0) {
        await new Promise((resolve) => setImmediate(resolve));
        if (
          this.#inFlight.size === 0 &&
          this.#reconcileInFlight.size === 0 &&
          this.capacity.activeCount === 0 &&
          this.capacity.queuedCount === 0
        ) {
          return;
        }
      }
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    throw new BrokerError("INFRASTRUCTURE_FAILURE", "Broker did not become idle within timeout");
  }

  close(): Promise<void> {
    this.#closePromise ??= this.#closeInternal();
    return this.#closePromise;
  }

  async #closeInternal(): Promise<void> {
    this.#closing = true;
    const reason = new CancelledError("broker shutting down");
    for (const active of this.#activeHandles.values()) {
      active.cancelled = true;
      if (!active.controller.signal.aborted) active.controller.abort(reason);
      const handle = active.handle;
      if (handle) void handle.kill("TERM").catch(() => undefined);
    }
    for (const controller of this.#reattachControllers.values()) {
      if (!controller.signal.aborted) controller.abort(reason);
    }
    this.capacity.cancelAllQueued();
    const drainTasks = [...this.#inFlight, ...this.#reconcileInFlight.values()];
    if (drainTasks.length > 0) {
      let timer: NodeJS.Timeout | undefined;
      try {
        await Promise.race([
          Promise.allSettled(drainTasks),
          new Promise<void>((resolve) => {
            timer = setTimeout(resolve, 75);
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    }
    for (const active of this.#activeHandles.values()) {
      if (active.killTimer) clearTimeout(active.killTimer);
      active.killTimer = null;
    }
    this.#activeHandles.clear();
    this.#reattachControllers.clear();
    this.capacity.releaseAll();
    await this.#staged.close();
    this.#storeClosed = true;
    await this.store.close();
  }

  compile(rawBody: unknown): {
    run_spec_sha256: string;
    profile_id: string;
    profile_version: string;
    profile_digest: string;
    suite_digest: string;
    attempt: number;
    shards: Array<{
      ordinal: number;
      total: number;
      shard_key: string;
      idempotency_key: string;
      session_name: string;
      egress_policy_sha256: string;
      bootstrap_sha256: string;
      argv: string[];
      resource_size: ResourceSize;
      network_isolation: "ISOLATED" | "PRIVATE";
    }>;
  } {
    const compiled = this.#compileWithPolicyMetrics(rawBody);
    return {
      run_spec_sha256: compiled.runSpecSha256,
      profile_id: compiled.profile.profile.profile_id,
      profile_version: compiled.profile.profile.version,
      profile_digest: compiled.profile.digest,
      suite_digest: compiled.shards[0]?.suiteDigest ?? "",
      attempt: compiled.attempt,
      shards: compiled.shards.map((s) => ({
        ordinal: s.ordinal,
        total: s.total,
        shard_key: s.shardKey,
        idempotency_key: s.idempotencyKey,
        session_name: s.sessionName,
        egress_policy_sha256: s.egressPolicySha256,
        bootstrap_sha256: canonicalSha256(s.bootstrapScript),
        argv: s.argv,
        resource_size: s.resourceSize,
        network_isolation: s.egressPlan.networkIsolation,
      })),
    };
  }

  #compileWithPolicyMetrics(rawBody: unknown): ReturnType<typeof compileExecutionRequest> {
    try {
      return compileExecutionRequest(rawBody, this.policyContext);
    } catch (error) {
      if (error instanceof BrokerError && error.status === 429) {
        this.metrics.quota_denials_total += 1;
      } else if (error instanceof BrokerError && error.status === 403) {
        this.metrics.policy_rejections_total += 1;
      }
      throw error;
    }
  }

  async startExecution(rawBody: unknown): Promise<StartExecutionResult> {
    const compiled = this.#compileWithPolicyMetrics(rawBody);
    const normalized = compiled.request;
    const { runSpec } = compiled;

    const existing = await this.store.findByRunIdempotency(
      this.config.instanceId,
      runSpec.run_id,
      runSpec.idempotency_key,
      compiled.attempt,
    );
    const compiledShardFingerprint = shardSelectionFingerprint(
      compiled.shards.map((s) => ({
        shard_key: s.shardKey,
        ordinal: s.ordinal,
        total: s.total,
        parameters: s.parameters,
      })),
    );
    if (existing) {
      if (
        existing.run_spec_sha256 !== compiled.runSpecSha256 ||
        existing.profile_digest !== compiled.profile.digest ||
        shardSelectionFingerprint(existing.shards) !== compiledShardFingerprint
      ) {
        throw new BrokerError("IDEMPOTENCY_CONFLICT", "Idempotency key was already used with a different RunSpec or shard selection");
      }
      this.metrics.duplicate_starts_total += 1;
      return { execution: existing, duplicate: true };
    }

    let previousExecutionId = compiled.previousExecutionId;
    if (compiled.attempt > 1) {
      const previous = previousExecutionId
        ? await this.store.getExecution(previousExecutionId)
        : await this.store.findByRunIdempotency(
            this.config.instanceId,
            runSpec.run_id,
            runSpec.idempotency_key,
            compiled.attempt - 1,
          );
      if (!previous) {
        throw new BrokerError(
          "VALIDATION_FAILED",
          "A prior attempt is required when starting attempt > 1",
        );
      }
      previousExecutionId = previous.execution_id;
      if (
        previous.run_id !== runSpec.run_id ||
        previous.run_spec_sha256 !== compiled.runSpecSha256 ||
        previous.instance_id !== this.config.instanceId
      ) {
        throw new BrokerError("IDEMPOTENCY_CONFLICT", "previous_execution_id does not match run_id and RunSpec digest");
      }
      if (!isRetryableInfrastructureExecution(previous)) {
        throw new BrokerError(
          "RETRY_NOT_PERMITTED",
          "Only terminal, retryable infrastructure_failed or incomplete runs may create linked retries; reconcile unknown runs first",
        );
      }
    } else if (normalized.previous_execution_id) {
      throw new BrokerError("VALIDATION_FAILED", "previous_execution_id is only valid for attempt > 1");
    }

    const executionId = `exec_${randomUUID()}`;
    const now = new Date().toISOString();
    const record: ExecutionRecord = {
      execution_id: executionId,
      instance_id: this.config.instanceId,
      run_id: runSpec.run_id,
      intent_id: runSpec.intent_id,
      idempotency_key: runSpec.idempotency_key,
      run_spec_sha256: compiled.runSpecSha256,
      attempt: compiled.attempt,
      previous_execution_id: previousExecutionId,
      source_key: compiled.sourceKey,
      source_revision: runSpec.source.revision,
      dependencies: structuredClone(runSpec.environment.dependencies ?? []),
      workload: compiled.profile.profile.workload,
      profile_id: compiled.profile.profile.profile_id,
      profile_version: compiled.profile.profile.version,
      profile_digest: compiled.profile.digest,
      state: "queued",
      outcome: null,
      complete: false,
      missing_required: [],
      cancellation_requested: false,
      cancellation_reason: null,
      deadline_at: compiled.deadlineAt,
      created_at: now,
      updated_at: now,
      shards: compiled.shards.map((shard) => ({
        shard_key: shard.shardKey,
        ordinal: shard.ordinal,
        total: shard.total,
        suite_digest: shard.suiteDigest,
        current_attempt: compiled.attempt,
        state: "queued",
        outcome: null,
        parameters: shard.parameters,
        attempts: [
          {
            attempt: compiled.attempt,
            shard_key: shard.shardKey,
            idempotency_key: shard.idempotencyKey,
            state: "queued",
            outcome: null,
            classification: null,
            error_code: null,
            message: null,
            retryable: false,
            retry_of_execution_id: previousExecutionId,
            provision_intent: null,
            sandbox_id: null,
            session_name: shard.sessionName,
            exit_code: null,
            timed_out: false,
            truncated: false,
            started_at: now,
            ended_at: null,
            artifacts: [],
            missing_evidence: [],
            egress_denials: 0,
            provenance: null,
          },
        ],
      })),
    };
    try {
      await this.store.insertExecution(record);
    } catch (error) {
      if (error instanceof BrokerError && error.code === "IDEMPOTENCY_CONFLICT") {
        const winner = await this.store.findByRunIdempotency(
          this.config.instanceId,
          runSpec.run_id,
          runSpec.idempotency_key,
          compiled.attempt,
        );
        if (winner) {
          if (
            winner.run_spec_sha256 !== compiled.runSpecSha256 ||
            winner.profile_digest !== compiled.profile.digest ||
            shardSelectionFingerprint(winner.shards) !== compiledShardFingerprint
          ) {
            throw new BrokerError(
              "IDEMPOTENCY_CONFLICT",
              "Idempotency key was already used with a different RunSpec or shard selection",
            );
          }
          this.metrics.duplicate_starts_total += 1;
          return { execution: winner, duplicate: true };
        }
      }
      throw error;
    }
    await this.#log(executionId, "", compiled.attempt, "broker", "execution accepted and persisted");
    this.metrics.executions_started_total += 1;
    for (const shard of compiled.shards) {
      await this.#scheduleShard(executionId, shard);
    }
    const current = await this.store.getExecution(executionId);
    return { execution: current ?? record, duplicate: false };
  }

  async getExecution(id: string): Promise<ExecutionRecord> {
    const record = await this.store.getExecution(id);
    if (!record) {
      throw new BrokerError("EXECUTION_NOT_FOUND", `Execution ${id} not found`);
    }
    return record;
  }

  async findExecutionByIdentity(identity: {
    instance_id: string;
    run_id: string;
    idempotency_key: string;
    attempt: number;
    shard_id?: string | null;
  }): Promise<ExecutionRecord> {
    if (identity.instance_id !== this.config.instanceId) {
      throw new BrokerError("CROSS_ENGAGEMENT", "Identity instance_id does not match broker engagement");
    }
    const record = await this.store.findByRunIdempotency(
      identity.instance_id,
      identity.run_id,
      identity.idempotency_key,
      identity.attempt,
    );
    if (!record) {
      throw new BrokerError("EXECUTION_NOT_FOUND", "No execution recorded for the given identity");
    }
    return record;
  }

  async listShards(id: string): Promise<ShardRecord[]> {
    const record = await this.getExecution(id);
    return record.shards;
  }

  async openStagedArtifactForDownload(executionId: string, bareHex: string): Promise<OpenedStagedArtifact> {
    if (!executionId || executionId.trim().length === 0) {
      throw new BrokerError("VALIDATION_FAILED", "executionId must be non-empty");
    }
    if (!/^[0-9a-f]{64}$/.test(bareHex)) {
      throw new BrokerError("VALIDATION_FAILED", "Artifact hash segment must be 64 lowercase hex characters");
    }
    await this.getExecution(executionId);
    return this.#staged.openVerified(executionId, bareHex);
  }

  async getRunReport(id: string): Promise<RunReport> {
    const record = await this.getExecution(id);
    const total = record.shards[0]?.total ?? record.shards.length;
    if (record.workload === "playwright") {
      const reports = record.shards.flatMap((shard) => {
        const data = latestAttempt(shard)?.report_data?.["playwright_json"];
        if (!data || typeof data !== "object" || Array.isArray(data)) return [];
        return [normalizePlaywrightReport(data as Record<string, unknown>, shard.ordinal, total)];
      });
      return { workload: "playwright", ...mergePlaywrightReports(reports, total) };
    }
    if (record.workload === "k6") {
      const summaries = record.shards.flatMap((shard) => {
        const data = latestAttempt(shard)?.report_data?.["k6_summary"];
        return data && typeof data === "object" && !Array.isArray(data)
          ? [data as Record<string, unknown>]
          : [];
      });
      return {
        workload: "k6",
        ...mergeK6Summaries(summaries, { expectedInstances: total }),
      };
    }
    const reported = record.shards.filter((shard) => {
      const data = latestAttempt(shard)?.report_data?.["junit_xml"];
      if (typeof data === "string") return data.length > 0;
      return Boolean(
        data &&
          typeof data === "object" &&
          !Array.isArray(data) &&
          (data as Record<string, unknown>)["present"] === true,
      );
    }).length;
    return { workload: record.workload, shards_reported: reported, shards_total: total };
  }

  fakeDebugSandboxes(): unknown {
    if (this.config.railwayMode !== "fake" || this.config.productionMode || !(this.client instanceof FakeRailwayClient)) {
      throw new BrokerError("EXECUTION_NOT_FOUND", "Route not found");
    }
    return {
      stats: structuredClone(this.client.stats),
      sandboxes: this.client.debugSnapshot(),
    };
  }

  async getLogs(
    id: string,
    query: { shardKey?: string; afterSequence?: number; limit?: number } = {},
  ): Promise<LogChunk[]> {
    return this.store.getLogs(id, query);
  }

  async cancelExecution(id: string, reason: string, termGraceMs?: number): Promise<ExecutionRecord> {
    const record = await this.getExecution(id);
    if (record.instance_id !== this.config.instanceId) {
      throw new BrokerError("CROSS_ENGAGEMENT", "Execution belongs to another engagement");
    }
    if (record.state === "terminal") {
      for (const shard of record.shards) {
        const attempt = latestAttempt(shard);
        if (
          (attempt?.sandbox_id ?? attempt?.provenance?.sandbox_id) &&
          attempt?.provenance &&
          !attempt.provenance.destroyed
        ) {
          await this.#reconcileShardSingleFlight(id, shard.shard_key, attempt.attempt);
        }
      }
      return this.getExecution(id);
    }
    await this.store.updateExecution(id, (draft) => {
      draft.cancellation_requested = true;
      draft.cancellation_reason = reason;
    });

    const graceMs = termGraceMs ?? this.config.killGraceMs;
    for (const active of this.#activeHandles.values()) {
      if (active.executionId !== id) continue;
      active.cancelled = true;
      if (!active.controller.signal.aborted) active.controller.abort(new CancelledError(reason));
      const handle = active.handle;
      if (handle) {
        void handle.kill("TERM").catch(() => undefined);
        if (active.killTimer) clearTimeout(active.killTimer);
        active.killTimer = setTimeout(() => {
          void handle.kill("KILL").catch((error: unknown) => {
            this.#logger({ level: "warn", event: "kill_signal_failed", execution_id: id, error: safeErrorMessage(error) });
          });
        }, graceMs);
        active.killTimer.unref();
      }
    }
    for (const [key, controller] of this.#reattachControllers) {
      let matchesExecution = false;
      try {
        const parsed = JSON.parse(key) as unknown;
        matchesExecution = Array.isArray(parsed) && parsed[0] === id;
      } catch {
        matchesExecution = false;
      }
      if (matchesExecution && !controller.signal.aborted) {
        controller.abort(new CancelledError(reason));
      }
    }

    const removed = this.capacity.cancelQueued(id);
    if (removed > 0 && !this.#storeClosed) {
      await this.store.updateExecution(id, (draft) => {
        for (const shard of draft.shards) {
          if (shard.state === "queued") {
            const attempt = latestAttempt(shard);
            if (attempt && !isTerminalState(attempt.state)) {
              Object.assign(attempt, {
                state: "cancelled",
                outcome: "cancelled",
                classification: "product_failure",
                error_code: null,
                message: `Cancelled before start: ${reason}`,
                ended_at: new Date().toISOString(),
              });
              if (attempt.provision_intent) {
                attempt.provision_intent = { ...attempt.provision_intent, state: "destroyed" };
              }
            }
            shard.state = "cancelled";
            shard.outcome = "cancelled";
          }
        }
        this.#refreshExecutionSummary(draft);
      });
    }
    try {
      await this.#log(id, "", record.attempt, "broker", `cancellation requested: ${reason}`);
    } catch (error) {
      this.#logger({
        level: "warn",
        event: "cancel_log_failed",
        execution_id: id,
        error: safeErrorMessage(error),
      });
    }
    this.metrics.cancellations_total += 1;
    await this.credentials.revokeForExecution(id);
    return this.getExecution(id);
  }

  async reconcile(rawBody: unknown): Promise<ReconcileResult> {
    if (typeof rawBody !== "object" || rawBody === null || Array.isArray(rawBody)) {
      throw new BrokerError("VALIDATION_FAILED", "Reconcile request must be an object");
    }
    const body = rawBody as Record<string, unknown>;
    const allowed = new Set(["instance_id", "execution_id", "include_orphans", "reason"]);
    for (const key of Object.keys(body)) {
      if (!allowed.has(key)) {
        throw new BrokerError("VALIDATION_FAILED", `Unknown reconcile field '${key}'`);
      }
    }
    if (body["instance_id"] !== this.config.instanceId) {
      throw new BrokerError("CROSS_ENGAGEMENT", "Reconcile instance_id mismatch");
    }
    const executionId = typeof body["execution_id"] === "string" ? body["execution_id"] : undefined;
    const includeOrphans = body["include_orphans"] ?? true;
    if (typeof includeOrphans !== "boolean") {
      throw new BrokerError("VALIDATION_FAILED", "include_orphans must be a boolean");
    }
    const executions = await this.store.listExecutions();
    const hasTarget = executions.some((e) => !executionId || e.execution_id === executionId);
    if (executionId && !hasTarget) {
      throw new BrokerError("EXECUTION_NOT_FOUND", `Execution ${executionId} not found`);
    }
    const result: ReconcileResult = {
      reconciled: [],
      adopted_sandboxes: [],
      destroyed_orphans: [],
      destroyed_bound: [],
      still_unknown: [],
    };

    if (includeOrphans) {
      await this.#reconcileRemoteSandboxes({ sweepOrphans: true }, result);
    }

    const refreshedTargets = (await this.store.listExecutions()).filter(
      (e) => !executionId || e.execution_id === executionId,
    );
    for (const execution of refreshedTargets) {
      for (const shard of execution.shards) {
        for (const attempt of shard.attempts) {
          if (isTerminalState(attempt.state) || isTerminalOutcome(attempt.outcome)) {
            const boundId = attempt.sandbox_id ?? attempt.provenance?.sandbox_id;
            if (boundId && attempt.provenance && !attempt.provenance.destroyed) {
              const pinnedAttempt = attempt.attempt;
              await this.#reconcileShardSingleFlight(execution.execution_id, shard.shard_key, pinnedAttempt);
              const settled = await this.store.getExecution(execution.execution_id);
              const settledAttempt = settled?.shards
                .find((s) => s.shard_key === shard.shard_key)
                ?.attempts.find((a) => a.attempt === pinnedAttempt);
              if (settledAttempt?.provenance?.destroyed === true) {
                result.destroyed_bound.push({
                  execution_id: execution.execution_id,
                  shard_key: shard.shard_key,
                  attempt: pinnedAttempt,
                  sandbox_id: boundId,
                });
              }
            }
            continue;
          }
          if (
            attempt.attempt === shard.current_attempt &&
            (attempt.state === "unknown" || attempt.state === "reconciling" || attempt.outcome === "unknown")
          ) {
            const pinnedAttempt = attempt.attempt;
            await this.reconcileShard(execution.execution_id, shard.shard_key);
            const updated = await this.getExecution(execution.execution_id);
            const updatedShard = updated.shards.find((s) => s.shard_key === shard.shard_key);
            const updatedAttempt = updatedShard?.attempts.find((a) => a.attempt === pinnedAttempt);
            if (
              !updatedShard ||
              !updatedAttempt ||
              updatedShard.state === "unknown" ||
              updatedAttempt.state === "unknown" ||
              updatedAttempt.outcome === "unknown"
            ) {
              result.still_unknown.push({ execution_id: execution.execution_id, shard_key: shard.shard_key });
            } else {
              result.reconciled.push({
                execution_id: execution.execution_id,
                shard_key: shard.shard_key,
                outcome: updatedAttempt.outcome,
              });
            }
          }
        }
      }
    }
    this.#syncCapacityMetrics();
    return result;
  }

  #syncCapacityMetrics(): void {
    this.metrics.active_sandboxes = this.capacity.activeCount;
    this.metrics.peak_active_sandboxes = Math.max(
      this.metrics.peak_active_sandboxes,
      this.capacity.activeCount,
    );
    this.metrics.queued_shards = this.capacity.queuedCount;
  }

  async #listAllRemoteSandboxes(): Promise<SandboxInfo[]> {
    const all: SandboxInfo[] = [];
    let after: string | undefined;
    for (let page = 0; page < 200; page += 1) {
      const response = await this.client.list({ first: 50, ...(after ? { after } : {}) });
      all.push(...response.items);
      if (!response.nextCursor) {
        return all;
      }
      after = response.nextCursor;
    }
    throw new BrokerError("MALFORMED_RESPONSE", "Sandbox list pagination exceeded 200 pages");
  }

  async #reconcileRemoteSandboxes(
    options: {
      sweepOrphans: boolean;
      onlyIntent?: { executionId: string; shardKey: string; attempt: number };
    },
    result: ReconcileResult,
  ): Promise<void> {
    const allExecutions = await this.store.listExecutions();
    const listed = await this.#listAllRemoteSandboxes();
    const remote = [...new Map(listed.map((item) => [item.id, item])).values()];
    const liveTrackedIds = new Set<string>();
    const boundOrReservedIds = new Set<string>();
    const adoptedInThisPass = new Set<string>();
    const openIntents: Array<{ execution: ExecutionRecord; shard: ShardRecord; attempt: ShardAttemptRecord }> = [];

    for (const execution of allExecutions) {
      for (const shard of execution.shards) {
        for (const attempt of shard.attempts) {
          const nonTerminal = !isTerminalState(attempt.state) && !isTerminalOutcome(attempt.outcome);
          if (attempt.sandbox_id) {
            if (!attempt.provenance?.destroyed) boundOrReservedIds.add(attempt.sandbox_id);
            if (nonTerminal && !attempt.provenance?.destroyed) liveTrackedIds.add(attempt.sandbox_id);
          }
          if (attempt.provenance?.sandbox_id && !attempt.provenance.destroyed) {
            boundOrReservedIds.add(attempt.provenance.sandbox_id);
            if (nonTerminal) liveTrackedIds.add(attempt.provenance.sandbox_id);
          }
          const intent = attempt.provision_intent;
          if (
            !options.onlyIntent &&
            intent &&
            intent.state === "creating" &&
            !attempt.sandbox_id &&
            nonTerminal &&
            attempt.attempt === shard.current_attempt &&
            !execution.cancellation_requested
          ) {
            openIntents.push({ execution, shard, attempt });
          }
        }
      }
    }

    if (options.onlyIntent) {
      const target = options.onlyIntent;
      for (const execution of allExecutions) {
        if (execution.execution_id !== target.executionId || execution.cancellation_requested) continue;
        for (const shard of execution.shards) {
          if (shard.shard_key !== target.shardKey || shard.current_attempt !== target.attempt) continue;
          const attempt = shard.attempts.find((a) => a.attempt === target.attempt);
          if (!attempt || isTerminalState(attempt.state) || isTerminalOutcome(attempt.outcome)) continue;
          const intent = attempt.provision_intent;
          if (intent && intent.state === "creating" && !attempt.sandbox_id) {
            openIntents.push({ execution, shard, attempt });
          }
        }
      }
    }

    openIntents.sort(
      (a, b) =>
        Date.parse(a.attempt.provision_intent?.created_at ?? "").valueOf() -
          Date.parse(b.attempt.provision_intent?.created_at ?? "").valueOf() ||
        a.execution.execution_id.localeCompare(b.execution.execution_id) ||
        a.shard.shard_key.localeCompare(b.shard.shard_key),
    );

    const graceMs = Math.max(0, this.config.openIntentGraceMs ?? 30_000);
    const createWindowMs = Math.min(900_000, Math.max(1_000, this.config.readinessTimeoutMs ?? 300_000));

    for (const { execution, shard, attempt } of openIntents) {
      const intent = attempt.provision_intent;
      if (!intent || intent.state !== "creating" || attempt.sandbox_id) continue;
      const rawIntentMs = Date.parse(intent.created_at);
      const intentMs = Number.isFinite(rawIntentMs) ? rawIntentMs : 0;
      const matches = remote.filter((item) => {
        if (item.status === "DESTROYED" || item.status === "DESTROYING") return false;
        if (liveTrackedIds.has(item.id) || boundOrReservedIds.has(item.id) || adoptedInThisPass.has(item.id)) {
          return false;
        }
        const labelIntent = item.labels?.["qaas.provision_intent_id"];
        if (labelIntent) {
          return labelIntent === intent.intent_id;
        }
        if (!Number.isFinite(rawIntentMs)) return false;
        const createdMs = Date.parse(item.createdAt);
        return (
          item.image === intent.image &&
          item.networkIsolation === intent.network_isolation &&
          (intent.region == null || item.region === intent.region) &&
          Number.isFinite(createdMs) &&
          createdMs >= intentMs - CLOCK_SKEW_MS &&
          createdMs <= intentMs + createWindowMs
        );
      });
      const guards = { onlyIfNonTerminal: true, requireUnbound: true, requireCurrentAttempt: true } as const;
      if (matches.length === 1) {
        const candidate = matches[0];
        if (!candidate) continue;
        const adoptResult = await this.#adoptSandbox(
          execution.execution_id,
          shard.shard_key,
          attempt.attempt,
          intent,
          candidate,
        );
        if (adoptResult === "adopted") {
          adoptedInThisPass.add(candidate.id);
          liveTrackedIds.add(candidate.id);
          result.adopted_sandboxes.push({
            execution_id: execution.execution_id,
            shard_key: shard.shard_key,
            sandbox_id: candidate.id,
          });
        } else if (adoptResult === "already") {
          adoptedInThisPass.add(candidate.id);
          liveTrackedIds.add(candidate.id);
        }
      } else if (matches.length > 1) {
        this.#logger({
          level: "warn",
          event: "ambiguous_orphan_match",
          execution_id: execution.execution_id,
          shard_key: shard.shard_key,
          candidates: matches.map((m) => m.id),
        });
        await this.#setShardOutcome(
          execution.execution_id,
          shard.shard_key,
          attempt.attempt,
          {
            state: "infrastructure_failed",
            outcome: "infrastructure_failed",
            classification: "infrastructure_failure",
            error_code: "INFRASTRUCTURE_FAILURE",
            message: "ambiguous multi-match provision intent; candidates left to orphan sweep",
            retryable: true,
            provision_intent: { ...intent, state: "destroyed" },
          },
          guards,
        );
      } else if (!Number.isFinite(rawIntentMs) || Date.now() - intentMs > graceMs) {
        await this.#setShardOutcome(
          execution.execution_id,
          shard.shard_key,
          attempt.attempt,
          {
            state: "infrastructure_failed",
            outcome: "infrastructure_failed",
            classification: "infrastructure_failure",
            error_code: "INFRASTRUCTURE_FAILURE",
            message: "Authoritative Railway sandbox list confirmed no VM exists for provision intent; safe to retry",
            retryable: true,
            provision_intent: { ...intent, state: "destroyed" },
          },
          guards,
        );
      }
    }

    if (!options.sweepOrphans) return;

    const freshProtectedIds = new Set(liveTrackedIds);
    for (const execution of await this.store.listExecutions()) {
      for (const shard of execution.shards) {
        for (const attempt of shard.attempts) {
          if (
            attempt.sandbox_id &&
            !isTerminalState(attempt.state) &&
            !isTerminalOutcome(attempt.outcome) &&
            !attempt.provenance?.destroyed
          ) {
            freshProtectedIds.add(attempt.sandbox_id);
          }
        }
      }
    }

    for (const item of remote) {
      if (item.status === "DESTROYED" || item.status === "DESTROYING") continue;
      if (freshProtectedIds.has(item.id)) continue;
      try {
        const handle = await this.client.connect(item.id);
        await handle.destroy();
        this.metrics.sandboxes_destroyed_total += 1;
        this.metrics.orphan_count += 1;
        result.destroyed_orphans.push(item.id);
        await this.#markSandboxDestroyedById(item.id);
        this.#logger({
          level: "warn",
          event: "orphan_sandbox_destroyed",
          sandbox_id: item.id,
          image: item.image,
        });
      } catch (error) {
        if (error instanceof SandboxNotFoundError) {
          await this.#markSandboxDestroyedById(item.id);
        } else {
          this.#logger({
            level: "error",
            event: "orphan_destroy_failed",
            sandbox_id: item.id,
            error: safeErrorMessage(error),
          });
        }
      }
    }
  }

  async #adoptSandbox(
    executionId: string,
    shardKey: string,
    attemptNumber: number,
    intent: ProvisionIntent,
    remote: SandboxInfo,
  ): Promise<"adopted" | "already" | "no"> {
    const execution = await this.store.getExecution(executionId);
    if (!execution || execution.cancellation_requested) return "no";
    const profile = this.policyContext.profiles.get(execution.profile_id)?.profile;
    if (!profile) return "no";
    const provenance: SandboxProvenance = {
      sandbox_id: remote.id,
      provision_intent_id: intent.intent_id,
      image: intent.image,
      region: remote.region,
      resource_size: intent.resource_size,
      network_isolation: intent.network_isolation,
      runner_uid: -1,
      runner_gid: -1,
      egress_policy_sha256: intent.egress_policy_sha256,
      egress_ruleset_sha256: null,
      toolchain: structuredClone(profile.toolchain),
      dependencies: structuredClone(execution.dependencies),
      source_revision: execution.source_revision,
      suite_digest: execution.shards.find((s) => s.shard_key === shardKey)?.suite_digest ?? "",
      destroyed: false,
      variations: ["sandbox adopted from write-ahead intent after restart"],
    };
    let outcome: "adopted" | "already" | "no" = "no";
    await this.store.updateExecution(executionId, (draft) => {
      if (draft.cancellation_requested) return;
      const shard = draft.shards.find((s) => s.shard_key === shardKey);
      const attempt = shard?.attempts.find((a) => a.attempt === attemptNumber);
      if (!shard || !attempt) return;
      if (shard.current_attempt !== attemptNumber) return;
      if (isTerminalState(attempt.state) || isTerminalOutcome(attempt.outcome)) return;
      if (attempt.sandbox_id === remote.id && attempt.provision_intent?.state === "bound") {
        outcome = "already";
        return;
      }
      if (attempt.sandbox_id) return;
      if (!attempt.provision_intent || attempt.provision_intent.intent_id !== intent.intent_id) return;
      if (attempt.provision_intent.state !== "creating") return;
      attempt.sandbox_id = remote.id;
      attempt.session_name = intent.session_name;
      attempt.provision_intent = { ...intent, state: "bound" };
      attempt.provenance = provenance;
      shard.state = "unknown";
      shard.outcome = "unknown";
      attempt.state = "unknown";
      attempt.outcome = "unknown";
      this.#refreshExecutionSummary(draft);
      outcome = "adopted";
    });
    return outcome;
  }

  async reconcileShard(executionId: string, shardKey: string): Promise<void> {
    const execution = await this.getExecution(executionId);
    const shard = execution.shards.find((s) => s.shard_key === shardKey);
    const attempt = shard ? latestAttempt(shard) : undefined;
    if (!shard || !attempt) return;
    return this.#reconcileShardSingleFlight(executionId, shardKey, attempt.attempt);
  }

  #reconcileShardSingleFlight(executionId: string, shardKey: string, attemptNumber: number): Promise<void> {
    const key = JSON.stringify([executionId, shardKey, attemptNumber]);
    const existing = this.#reconcileInFlight.get(key);
    if (existing) return existing;
    const run = this.#reconcileShardPinned(executionId, shardKey, attemptNumber);
    const tracked: Promise<void> = run.finally(() => {
      if (this.#reconcileInFlight.get(key) === tracked) this.#reconcileInFlight.delete(key);
    });
    this.#reconcileInFlight.set(key, tracked);
    return tracked;
  }

  async #reconcileShardPinned(executionId: string, shardKey: string, attemptNumber: number): Promise<void> {
    let execution = await this.getExecution(executionId);
    let shard = execution.shards.find((s) => s.shard_key === shardKey);
    let attempt = shard?.attempts.find((a) => a.attempt === attemptNumber);
    if (!shard || !attempt) return;
    if (isTerminalState(attempt.state) || isTerminalOutcome(attempt.outcome)) {
      await this.#retryTerminalDestroy(executionId, shardKey, attemptNumber);
      return;
    }
    if (shard.current_attempt !== attemptNumber) return;

    if (!attempt.sandbox_id) {
      if (execution.cancellation_requested) {
        await this.#setShardOutcome(executionId, shardKey, attemptNumber, {
          state: "cancelled",
          outcome: "cancelled",
          classification: "product_failure",
          error_code: null,
          message: `Cancelled before start: ${execution.cancellation_reason ?? "cancelled"}`,
          retryable: false,
        });
        return;
      }
      if (
        !attempt.provision_intent ||
        attempt.provision_intent.state === "intended" ||
        attempt.provision_intent.state === "destroyed"
      ) {
        await this.#setShardOutcome(
          executionId,
          shardKey,
          attemptNumber,
          {
            state: "infrastructure_failed",
            outcome: "infrastructure_failed",
            classification: "infrastructure_failure",
            error_code: "INFRASTRUCTURE_FAILURE",
            message: "No sandbox identity is bound to this never-provisioned attempt; safe to retry",
            retryable: true,
            ...(attempt.provision_intent
              ? { provision_intent: { ...attempt.provision_intent, state: "destroyed" } }
              : {}),
          },
          { onlyIfNonTerminal: true, requireUnbound: true, requireCurrentAttempt: true },
        );
        return;
      }

      const adoption: ReconcileResult = {
        reconciled: [],
        adopted_sandboxes: [],
        destroyed_orphans: [],
        destroyed_bound: [],
        still_unknown: [],
      };
      await this.#reconcileRemoteSandboxes(
        { sweepOrphans: false, onlyIntent: { executionId, shardKey, attempt: attemptNumber } },
        adoption,
      );
      execution = await this.getExecution(executionId);
      shard = execution.shards.find((s) => s.shard_key === shardKey);
      attempt = shard?.attempts.find((a) => a.attempt === attemptNumber);
      if (!shard || !attempt || shard.current_attempt !== attemptNumber) return;
      if (isTerminalState(attempt.state) || isTerminalOutcome(attempt.outcome)) return;
      if (!attempt.sandbox_id) {
        if (execution.cancellation_requested) {
          await this.#setShardOutcome(executionId, shardKey, attemptNumber, {
            state: "cancelled",
            outcome: "cancelled",
            classification: "product_failure",
            error_code: null,
            message: `Cancelled before start: ${execution.cancellation_reason ?? "cancelled"}`,
            retryable: false,
          });
          return;
        }
        await this.#setShardOutcome(
          executionId,
          shardKey,
          attemptNumber,
          {
            state: "unknown",
            outcome: "unknown",
            classification: "unknown",
            error_code: "UNKNOWN_OUTCOME",
            message: "Open provision intent within grace window or awaiting unambiguous remote match; outcome remains unknown",
            retryable: false,
          },
          { onlyIfNonTerminal: true, requireUnbound: true, requireCurrentAttempt: true },
        );
        return;
      }
    }

    const sandboxId = attempt.sandbox_id;
    await this.store.updateExecution(executionId, (draft) => {
      const s = draft.shards.find((item) => item.shard_key === shardKey);
      if (!s || s.current_attempt !== attemptNumber) return;
      const a = s.attempts.find((item) => item.attempt === attemptNumber);
      if (!a || isTerminalState(a.state) || isTerminalOutcome(a.outcome)) return;
      s.state = "reconciling";
      a.state = "reconciling";
      this.#refreshExecutionSummary(draft);
    });

    let sandbox: SandboxHandleLike | null = null;
    let reattachController: AbortController | null = null;
    let onActiveAbort: (() => void) | null = null;
    let linkedActiveSignal: AbortSignal | null = null;
    let cancelledDuringReconcile = Boolean(execution.cancellation_requested);
    const activeHandleKey = `${executionId}:${shardKey}`;
    const reattachKey = JSON.stringify([executionId, shardKey, attemptNumber]);

    try {
      execution = await this.getExecution(executionId);
      if (isTerminalState(attempt.state)) return;
      sandbox = await this.client.connect(sandboxId);
      await sandbox.refresh();
      const sessions = await sandbox.sessions();
      execution = await this.getExecution(executionId);
      const currentShard = execution.shards.find((s) => s.shard_key === shardKey);
      const currentAttempt = currentShard?.attempts.find((a) => a.attempt === attemptNumber);
      if (currentAttempt && !currentAttempt.session_name) {
        const foundSession = sessions?.find((s) => s.command.includes("# qaas-runner-exec-v1"));
        if (foundSession) {
          await this.store.updateExecution(executionId, (draft) => {
            const s = draft.shards.find((item) => item.shard_key === shardKey);
            const a = s?.attempts.find((item) => item.attempt === attemptNumber);
            if (s && a && s.current_attempt === attemptNumber && !isTerminalState(a.state)) {
              a.session_name = foundSession.name;
            }
          });
        }
      }
      const effectiveSessionName = currentAttempt?.session_name ?? attempt.session_name;
      const session = effectiveSessionName
        ? sessions?.find((s) => s.name === effectiveSessionName)
        : sessions?.find((s) => s.command.includes("# qaas-runner-exec-v1"));
      let result: ExecResult | null = null;
      cancelledDuringReconcile = Boolean(execution.cancellation_requested);
      const active = this.#activeHandles.get(activeHandleKey);
      if (active && active.attempt === attemptNumber && (active.cancelled || active.controller.signal.aborted)) {
        cancelledDuringReconcile = true;
      }

      if (session?.running && sandbox) {
        reattachController = new AbortController();
        this.#reattachControllers.set(reattachKey, reattachController);
        const activeForLink = this.#activeHandles.get(activeHandleKey);
        if (activeForLink && activeForLink.attempt === attemptNumber) {
          onActiveAbort = () => {
            reattachController?.abort(new CancelledError("active shard aborted"));
          };
          linkedActiveSignal = activeForLink.controller.signal;
          if (activeForLink.controller.signal.aborted) onActiveAbort();
          else activeForLink.controller.signal.addEventListener("abort", onActiveAbort, { once: true });
        }
        if (cancelledDuringReconcile || reattachController.signal.aborted) {
          cancelledDuringReconcile = true;
          reattachController.abort(
            new CancelledError(execution.cancellation_reason ?? "cancelled"),
          );
        }
        const profile = this.policyContext.profiles.get(execution.profile_id)?.profile;
        const runnerTimeoutSec = profile?.timeout_sec ?? 60;
        const startedMs = Date.parse(attempt.started_at);
        const runnerDeadlineMs = Number.isFinite(startedMs)
          ? startedMs + runnerTimeoutSec * 1000
          : Date.now() + runnerTimeoutSec * 1000;
        const execDeadlineMs = execution.deadline_at ? Date.parse(execution.deadline_at) : NaN;
        const effectiveDeadlineMs = Number.isFinite(execDeadlineMs)
          ? Math.min(runnerDeadlineMs, execDeadlineMs)
          : runnerDeadlineMs;
        const remainingMs = effectiveDeadlineMs - Date.now();
        const reattachTimeoutSec = Math.max(5, Math.ceil(remainingMs / 1000));
        const handle = sandbox.reattach(session.name, {
          resumeFromLastRead: true,
          captureOutput: true,
          maxOutputBytes: 1024 * 1024,
          timeoutSec: reattachTimeoutSec,
          idleTimeoutMs: Math.max(reattachTimeoutSec * 1000, 120_000),
          signal: reattachController.signal,
        });
        if (reattachController.signal.aborted || cancelledDuringReconcile) {
          cancelledDuringReconcile = true;
          await handle.kill("TERM").catch(() => false);
          const killTimer = setTimeout(() => {
            void handle.kill("KILL").catch(() => undefined);
          }, this.config.killGraceMs);
          killTimer.unref();
          try {
            await handle;
          } catch {
            // cancellation settles below via #finalizeCancelled
          } finally {
            clearTimeout(killTimer);
          }
        } else {
          try {
            result = await handle;
          } catch (error) {
            if (reattachController.signal.aborted) {
              cancelledDuringReconcile = true;
            } else {
              throw error;
            }
          }
        }
      } else if (session && !session.running) {
        result = {
          exitCode: session.exitCode,
          stdout: "",
          stderr: "",
          truncated: false,
          timedOut: false,
        };
      }

      const latestForCancel = await this.getExecution(executionId);
      if (cancelledDuringReconcile || latestForCancel.cancellation_requested || reattachController?.signal.aborted) {
        if (sandbox) {
          await this.#finalizeCancelled(executionId, shardKey, attemptNumber, sandbox);
        }
        return;
      }
      const hasResult = await this.#evidenceExists(sandbox, "result.json");
      if ((await this.getExecution(executionId)).cancellation_requested) {
        await this.#finalizeCancelled(executionId, shardKey, attemptNumber, sandbox);
        return;
      }
      if (result || hasResult) {
        await this.#finalizeFromSandbox(
          executionId,
          shardKey,
          attemptNumber,
          sandbox,
          result ?? { exitCode: null, stdout: "", stderr: "", truncated: false, timedOut: false },
        );
      } else {
        await this.#setShardOutcome(
          executionId,
          shardKey,
          attemptNumber,
          {
            state: "incomplete",
            outcome: "incomplete",
            classification: "infrastructure_failure",
            error_code: "INFRASTRUCTURE_FAILURE",
            message: "Worker/sandbox lost before producing result.json; no test result exists",
            retryable: true,
            exit_code: null,
            missing_evidence: ["result_json"],
          },
          { onlyIfNonTerminal: true, requireCurrentAttempt: true },
        );
      }
    } catch (error) {
      const latestExec = await this.store.getExecution(executionId);
      const isCancelled =
        error instanceof CancelledError ||
        Boolean(latestExec?.cancellation_requested) ||
        Boolean(reattachController?.signal.aborted);
      if (isCancelled) {
        if (sandbox) {
          await this.#finalizeCancelled(executionId, shardKey, attemptNumber, sandbox);
        } else {
          await this.#setShardOutcome(
            executionId,
            shardKey,
            attemptNumber,
            {
              state: "cancelled",
              outcome: "cancelled",
              classification: "product_failure",
              error_code: null,
              message: `Cancelled: ${latestExec?.cancellation_reason ?? "cancelled"}`,
              retryable: false,
            },
            { onlyIfNonTerminal: true, requireCurrentAttempt: true },
          );
        }
      } else if (error instanceof SandboxNotFoundError) {
        await this.#setShardOutcome(
          executionId,
          shardKey,
          attemptNumber,
          {
            state: "infrastructure_failed",
            outcome: "infrastructure_failed",
            classification: "infrastructure_failure",
            error_code: "INFRASTRUCTURE_FAILURE",
            message: "Sandbox no longer exists and no result was recovered; safe to retry",
            retryable: true,
          },
          { onlyIfNonTerminal: true, requireCurrentAttempt: true },
        );
      } else if (error instanceof ExecInterruptedError && error.timedOut) {
        if (error.stdout) await this.#log(executionId, shardKey, attemptNumber, "stdout", error.stdout);
        if (error.stderr) await this.#log(executionId, shardKey, attemptNumber, "stderr", error.stderr);
        await this.#setShardOutcome(
          executionId,
          shardKey,
          attemptNumber,
          {
            state: "infrastructure_failed",
            outcome: "infrastructure_failed",
            classification: "infrastructure_failure",
            error_code: "INFRASTRUCTURE_FAILURE",
            message: "Reattached command deadline exceeded (TERM then KILL); sandbox destroyed",
            retryable: true,
            timed_out: true,
            exit_code: null,
          },
          { onlyIfNonTerminal: true, requireCurrentAttempt: true },
        );
      } else {
        await this.#setShardOutcome(
          executionId,
          shardKey,
          attemptNumber,
          {
            state: "unknown",
            outcome: "unknown",
            classification: "unknown",
            error_code: "UNKNOWN_OUTCOME",
            message: `Reconciliation incomplete: ${safeErrorMessage(error)}`,
            retryable: false,
          },
          { onlyIfNonTerminal: true, requireCurrentAttempt: true },
        );
      }
    } finally {
      if (onActiveAbort && linkedActiveSignal) {
        linkedActiveSignal.removeEventListener("abort", onActiveAbort);
      }
      this.#reattachControllers.delete(reattachKey);
      if (sandbox) {
        await this.#destroySandbox(executionId, shardKey, attemptNumber, sandbox);
        if (!this.#storeClosed && !cancelledDuringReconcile) {
          const settledExec = await this.getExecution(executionId);
          const settledShard = settledExec.shards.find((s) => s.shard_key === shardKey);
          const settledAttempt = settledShard?.attempts.find((a) => a.attempt === attemptNumber);
          if (
            !settledExec.cancellation_requested &&
            settledShard?.current_attempt === attemptNumber &&
            settledAttempt?.state === "unknown" &&
            settledAttempt.provenance?.destroyed === true
          ) {
            await this.#setShardOutcome(
              executionId,
              shardKey,
              attemptNumber,
              {
                state: "infrastructure_failed",
                outcome: "infrastructure_failed",
                classification: "infrastructure_failure",
                error_code: "INFRASTRUCTURE_FAILURE",
                message: "Reconciliation could not recover a result before broker destroyed the sandbox; safe to retry",
                retryable: true,
                exit_code: null,
              },
              { onlyIfNonTerminal: true, requireCurrentAttempt: true },
            );
          }
        }
      }
    }
  }

  async #retryTerminalDestroy(executionId: string, shardKey: string, attemptNumber: number): Promise<void> {
    if (this.#storeClosed) return;
    const execution = await this.store.getExecution(executionId);
    const shard = execution?.shards.find((s) => s.shard_key === shardKey);
    const attempt = shard?.attempts.find((a) => a.attempt === attemptNumber);
    if (!execution || !shard || !attempt) return;
    if (!isTerminalState(attempt.state) && !isTerminalOutcome(attempt.outcome)) return;
    const sandboxId = attempt.sandbox_id ?? attempt.provenance?.sandbox_id ?? null;
    if (!sandboxId || !attempt.provenance || attempt.provenance.destroyed) return;

    try {
      const sandbox = await this.client.connect(sandboxId);
      await this.#destroySandbox(executionId, shardKey, attemptNumber, sandbox);
    } catch (error) {
      if (error instanceof SandboxNotFoundError) {
        await this.#markSandboxDestroyedById(sandboxId);
        await this.#log(
          executionId,
          shardKey,
          attemptNumber,
          "broker",
          `sandbox ${sandboxId} confirmed absent during terminal teardown retry`,
        );
      } else {
        this.#logger({
          level: "warn",
          event: "terminal_destroy_retry_failed",
          execution_id: executionId,
          shard_key: shardKey,
          attempt: attemptNumber,
          sandbox_id: sandboxId,
          error: safeErrorMessage(error),
        });
        await this.#log(
          executionId,
          shardKey,
          attemptNumber,
          "broker",
          `sandbox ${sandboxId} terminal destroy retry failed; teardown still unconfirmed: ${safeErrorMessage(error)}`,
        );
      }
    }
  }

  async #scheduleShard(executionId: string, shard: CompiledShard): Promise<void> {
    const execution = await this.getExecution(executionId);
    const profile = this.policyContext.profiles.get(execution.profile_id)?.profile;
    if (!profile) {
      throw new BrokerError("PROFILE_NOT_FOUND", `Profile ${execution.profile_id} missing`);
    }
    const demand: WorkloadDemand = {
      executionId,
      shardKey: shard.shardKey,
      instanceId: execution.instance_id,
      sourceKey: execution.source_key,
      workload: profile.workload,
      browsers: profile.workload === "playwright" ? Number(shard.parameters["workers"] ?? 1) : 0,
      loadGenerators: profile.workload === "k6" ? 1 : 0,
      fuzzers: profile.workload === "security" || profile.workload === "api_contract" ? 1 : 0,
      targets: shard.targetHost ? [`${shard.targetHost}:${String(shard.targetPort ?? 443)}`] : [],
      vus: Number(shard.parameters["vus"] ?? 0),
      rps: Number(shard.parameters["rate_limit"] ?? 0),
      ceilings: {
        browsers: profile.ceilings.browsers,
        loadGenerators: profile.ceilings.load_generators,
        fuzzers: profile.ceilings.fuzzers,
        maxVus: profile.ceilings.max_vus,
        maxRps: profile.ceilings.max_rps,
      },
    };
    try {
      this.capacity.enqueue(demand, async () => {
        if (this.#closing) return;
        const task = this.#executeShard(executionId, shard);
        this.#inFlight.add(task);
        try {
          await task;
        } finally {
          this.#inFlight.delete(task);
        }
      });
    } catch (error) {
      if (error instanceof BrokerError && error.code === "WORKLOAD_CEILING_EXCEEDED") {
        this.metrics.quota_denials_total += 1;
        await this.#setShardOutcome(executionId, shard.shardKey, execution.attempt, {
          state: "infrastructure_failed",
          outcome: "infrastructure_failed",
          classification: "provider_throttle",
          error_code: "WORKLOAD_CEILING_EXCEEDED",
          message: error.message,
          retryable: true,
        });
        return;
      }
      throw error;
    }
    this.#syncCapacityMetrics();
  }

  async #throwIfCancelled(executionId: string, active: ActiveHandle): Promise<void> {
    if (active.cancelled || active.controller.signal.aborted) {
      const reason = active.controller.signal.reason;
      throw reason instanceof CancelledError
        ? reason
        : new CancelledError(reason instanceof Error ? reason.message : "cancelled");
    }
    const current = await this.getExecution(executionId);
    if (current.cancellation_requested) {
      active.cancelled = true;
      const err = new CancelledError(current.cancellation_reason ?? "cancelled");
      active.controller.abort(err);
      throw err;
    }
  }

  async #executeShard(executionId: string, shard: CompiledShard): Promise<void> {
    const execution = await this.getExecution(executionId);
    const key = `${executionId}:${shard.shardKey}`;
    const controller = new AbortController();
    const active: ActiveHandle = {
      executionId,
      shardKey: shard.shardKey,
      attempt: execution.attempt,
      controller,
      handle: null,
      cancelled: execution.cancellation_requested,
      killTimer: null,
    };
    this.#activeHandles.set(key, active);
    const profile = this.policyContext.profiles.get(execution.profile_id)?.profile;
    if (!profile) {
      this.#activeHandles.delete(key);
      return;
    }
    const attemptNumber = execution.attempt;
    let sandbox: SandboxHandleLike | null = null;
    let failedSandboxId: string | null = null;
    let keepForReconcile = false;
    const intentId = `intent_${randomUUID()}`;
    const now = new Date().toISOString();
    const intent: ProvisionIntent = {
      intent_id: intentId,
      idempotency_key: shard.idempotencyKey,
      execution_id: executionId,
      shard_key: shard.shardKey,
      attempt: attemptNumber,
      profile_digest: execution.profile_digest,
      image: profile.image,
      region: shard.region,
      network_isolation: shard.egressPlan.networkIsolation,
      resource_size: shard.resourceSize,
      egress_policy_sha256: shard.egressPolicySha256,
      session_name: shard.sessionName,
      state: "intended",
      created_at: now,
    };

    try {
      await this.#throwIfCancelled(executionId, active);
      await this.#setShardOutcome(executionId, shard.shardKey, attemptNumber, {
        state: "provisioning",
        outcome: null,
      });
      await this.store.updateExecution(executionId, (draft) => {
        const a = draft.shards.find((s) => s.shard_key === shard.shardKey)?.attempts.find((x) => x.attempt === attemptNumber);
        if (a) a.provision_intent = structuredClone(intent);
      });
      await this.#log(executionId, shard.shardKey, attemptNumber, "broker", `write-ahead provision intent ${intentId} persisted`);

      await this.store.updateExecution(executionId, (draft) => {
        const a = draft.shards.find((s) => s.shard_key === shard.shardKey)?.attempts.find((x) => x.attempt === attemptNumber);
        if (a?.provision_intent) a.provision_intent.state = "creating";
      });
      await this.#throwIfCancelled(executionId, active);

      sandbox = await this.client.create({
        image: profile.image,
        resources: { cpu: profile.resources.cpu, memoryGB: profile.resources.memoryGB },
        ...(shard.region ? { region: shard.region } : {}),
        idleTimeoutMinutes: this.config.idleTimeoutMinutes,
        networkIsolation: shard.egressPlan.networkIsolation,
        env: {
          ...shard.sandboxEnv,
          QAAS_EXECUTION_ID: executionId,
          QAAS_PROVISION_INTENT_ID: intentId,
        },
        intentId,
        idempotencyKey: shard.idempotencyKey,
        signal: controller.signal,
      });
      if (this.#storeClosed) {
        await sandbox.destroy().catch((error: unknown) => {
          this.#logger({
            level: "warn",
            event: "late_create_destroy_failed",
            execution_id: executionId,
            sandbox_id: sandbox?.id,
            error: safeErrorMessage(error),
          });
        });
        return;
      }
      this.metrics.sandboxes_created_total += 1;
      const provenance: SandboxProvenance = {
        sandbox_id: sandbox.id,
        provision_intent_id: intentId,
        image: profile.image,
        region: sandbox.region,
        resource_size: shard.resourceSize,
        network_isolation: sandbox.networkIsolation,
        runner_uid: -1,
        runner_gid: -1,
        egress_policy_sha256: shard.egressPolicySha256,
        egress_ruleset_sha256: null,
        toolchain: structuredClone(profile.toolchain),
        dependencies: structuredClone(execution.dependencies),
        source_revision: execution.source_revision,
        suite_digest: shard.suiteDigest,
        destroyed: false,
        variations: [],
      };
      await this.store.updateExecution(executionId, (draft) => {
        const s = draft.shards.find((item) => item.shard_key === shard.shardKey);
        const a = s?.attempts.find((item) => item.attempt === attemptNumber);
        if (a) {
          a.sandbox_id = sandbox?.id ?? null;
          a.session_name = shard.sessionName;
          a.provision_intent = { ...intent, state: "bound" };
          a.provenance = structuredClone(provenance);
        }
      });
      await this.#log(executionId, shard.shardKey, attemptNumber, "broker", `fresh sandbox ${sandbox.id} provisioned`);
      await this.#throwIfCancelled(executionId, active);

      await this.#setShardOutcome(executionId, shard.shardKey, attemptNumber, {
        state: "bootstrapping",
        outcome: null,
      });
      const bootResult = await sandbox.exec(shard.bootstrapScript, {
        cwd: "/",
        timeoutSec: 180,
        idleTimeoutMs: 60_000,
        maxOutputBytes: 65536,
        captureOutput: true,
        ephemeral: true,
        signal: controller.signal,
      });
      await this.#throwIfCancelled(executionId, active);
      if (bootResult.exitCode !== 0) {
        throw new BrokerError(
          "INFRASTRUCTURE_FAILURE",
          `Sandbox root bootstrap failed with exit code ${String(bootResult.exitCode)}: ${bootResult.stderr.slice(0, 200)}`,
        );
      }
      await this.#verifyEgressProof(executionId, shard.shardKey, attemptNumber, sandbox, provenance);
      await this.#throwIfCancelled(executionId, active);

      const sink = new LogSink(
        async (stream, text) => {
          await this.#log(executionId, shard.shardKey, attemptNumber, stream, text);
        },
        () => {
          controller.abort(new BrokerError("STATE_UNAVAILABLE", "Durable log persistence failed; aborting shard"));
        },
      );

      await this.#setShardOutcome(executionId, shard.shardKey, attemptNumber, {
        state: "running",
        outcome: null,
      });
      await this.#throwIfCancelled(executionId, active);
      let runnerTimeoutSec = profile.timeout_sec;
      if (execution.deadline_at) {
        const remainingSec = Math.floor((Date.parse(execution.deadline_at) - Date.now()) / 1000);
        if (remainingSec < 1) {
          throw new BrokerError("INFRASTRUCTURE_FAILURE", "Execution deadline expired before runner start");
        }
        runnerTimeoutSec = Math.min(runnerTimeoutSec, remainingSec);
      }
      await this.#throwIfCancelled(executionId, active);
      const handle = sandbox.exec(shard.runnerCommand, {
        cwd: "/",
        env: {},
        timeoutSec: runnerTimeoutSec,
        idleTimeoutMs: Math.max(60_000, Math.min(runnerTimeoutSec * 1000, 120_000)),
        maxOutputBytes: profile.max_output_bytes,
        captureOutput: true,
        ephemeral: false,
        sessionName: shard.sessionName,
        signal: controller.signal,
        onStdout: (chunk) => sink.push("stdout", chunk),
        onStderr: (chunk) => sink.push("stderr", chunk),
      });
      active.handle = handle;
      if (active.cancelled) {
        const latest = await this.getExecution(executionId);
        const reason = latest.cancellation_reason ?? "cancelled";
        controller.abort(new CancelledError(reason));
        await handle.kill("TERM");
        active.killTimer = setTimeout(() => {
          void handle.kill("KILL").catch((error: unknown) => {
            this.#logger({ level: "warn", event: "kill_signal_failed", execution_id: executionId, error: safeErrorMessage(error) });
          });
        }, this.config.killGraceMs);
        active.killTimer.unref();
      }
      const result = await handle;
      await sink.flush();
      await this.#throwIfCancelled(executionId, active);
      await this.#finalizeFromSandbox(executionId, shard.shardKey, attemptNumber, sandbox, result);
    } catch (error) {
      if (
        error instanceof CancelledError ||
        active.cancelled ||
        (controller.signal.aborted && error === controller.signal.reason && !(error instanceof BrokerError))
      ) {
        if (sandbox) {
          await this.#finalizeCancelled(executionId, shard.shardKey, attemptNumber, sandbox);
        } else {
          await this.#setShardOutcome(executionId, shard.shardKey, attemptNumber, {
            state: "cancelled",
            outcome: "cancelled",
            classification: "product_failure",
            error_code: null,
            message: `Cancelled: ${safeErrorMessage(error)}`,
            retryable: false,
          });
        }
      } else if (error instanceof SandboxFailedError) {
        failedSandboxId = error.id;
        await this.#setShardOutcome(executionId, shard.shardKey, attemptNumber, {
          state: "infrastructure_failed",
          outcome: "infrastructure_failed",
          classification: "infrastructure_failure",
          error_code: "INFRASTRUCTURE_FAILURE",
          message: `Sandbox provisioning failed: ${error.reason ?? error.status}`,
          retryable: true,
        });
      } else if (error instanceof ExecNotStartedError) {
        await this.#setShardOutcome(executionId, shard.shardKey, attemptNumber, {
          state: "infrastructure_failed",
          outcome: "infrastructure_failed",
          classification: "infrastructure_failure",
          error_code: "INFRASTRUCTURE_FAILURE",
          message: `Exec failed before command start: ${safeErrorMessage(error)}`,
          retryable: true,
        });
      } else if (error instanceof ExecInterruptedError && error.timedOut) {
        await this.#setShardOutcome(executionId, shard.shardKey, attemptNumber, {
          state: "infrastructure_failed",
          outcome: "infrastructure_failed",
          classification: "infrastructure_failure",
          error_code: "INFRASTRUCTURE_FAILURE",
          message: "Command deadline exceeded (TERM then KILL)",
          retryable: true,
          timed_out: true,
        });
      } else if (error instanceof ExecInterruptedError || error instanceof RailwayConnectionError) {
        if (error instanceof ExecInterruptedError) {
          if (error.stdout) await this.#log(executionId, shard.shardKey, attemptNumber, "stdout", error.stdout);
          if (error.stderr) await this.#log(executionId, shard.shardKey, attemptNumber, "stderr", error.stderr);
        }
        await this.#setShardOutcome(executionId, shard.shardKey, attemptNumber, {
          state: "unknown",
          outcome: "unknown",
          classification: "unknown",
          error_code: "UNKNOWN_OUTCOME",
          message: sandbox
            ? "Exec connection interrupted; reconciling persisted session and result.json before any retry"
            : "Sandbox create connection interrupted; reconciling write-ahead intent via paginated sandbox list before any retry",
          retryable: false,
        });
        keepForReconcile = true;
        await this.reconcileShard(executionId, shard.shardKey);
      } else if (error instanceof BrokerError && error.code === "STATE_UNAVAILABLE") {
        this.metrics.infrastructure_failures_total += 1;
        await this.#setShardOutcome(executionId, shard.shardKey, attemptNumber, {
          state: "infrastructure_failed",
          outcome: "infrastructure_failed",
          classification: "infrastructure_failure",
          error_code: "STATE_UNAVAILABLE",
          message: safeErrorMessage(error),
          retryable: true,
        });
      } else if (error instanceof RailwayRateLimitError) {
        await this.#setShardOutcome(executionId, shard.shardKey, attemptNumber, {
          state: "infrastructure_failed",
          outcome: "infrastructure_failed",
          classification: "provider_throttle",
          error_code: "PROVIDER_THROTTLE",
          message: "Railway provider rate limit encountered",
          retryable: true,
        });
      } else {
        this.metrics.infrastructure_failures_total += 1;
        await this.#setShardOutcome(executionId, shard.shardKey, attemptNumber, {
          state: "infrastructure_failed",
          outcome: "infrastructure_failed",
          classification: "infrastructure_failure",
          error_code: "INFRASTRUCTURE_FAILURE",
          message: safeErrorMessage(error),
          retryable: true,
        });
      }
    } finally {
      if (active) {
        if (active.killTimer) clearTimeout(active.killTimer);
        active.killTimer = null;
        this.#activeHandles.delete(key);
      }
      await this.credentials.revokeForExecution(executionId);
      if (sandbox && !keepForReconcile && !this.#storeClosed) {
        const latest = await this.getExecution(executionId);
        const destroyedAlready = latest.shards
          .find((s) => s.shard_key === shard.shardKey)
          ?.attempts.find((a) => a.attempt === attemptNumber)?.provenance?.destroyed;
        if (!destroyedAlready) {
          await this.#destroySandbox(executionId, shard.shardKey, attemptNumber, sandbox);
        }
      }
      if (failedSandboxId) {
        try {
          const failed = await this.client.connect(failedSandboxId);
          await failed.destroy();
          await this.#markSandboxDestroyedById(failedSandboxId);
        } catch (cleanupError) {
          this.#logger({
            level: "warn",
            event: "failed_sandbox_cleanup_failed",
            execution_id: executionId,
            sandbox_id: failedSandboxId,
            error: safeErrorMessage(cleanupError),
          });
        }
      }
      this.#syncCapacityMetrics();
    }
  }

  async #verifyEgressProof(
    executionId: string,
    shardKey: string,
    attemptNumber: number,
    sandbox: SandboxHandleLike,
    provenance: SandboxProvenance,
  ): Promise<void> {
    let proof: Record<string, unknown>;
    try {
      this.#assertRegularEvidence(await sandbox.statFile("/etc/qaas/egress-proof.json"));
      proof = JSON.parse(
        await sandbox.readFileText("/etc/qaas/egress-proof.json", { length: MAX_SMALL_JSON_BYTES }),
      ) as Record<string, unknown>;
    } catch (error) {
      throw new BrokerError("POLICY_REJECTED", "Sandbox egress proof is missing or unreadable", { cause: error });
    }
    if (
      proof["policy_sha256"] !== provenance.egress_policy_sha256 ||
      proof["default_policy"] !== "drop" ||
      proof["nft_active"] !== 1
    ) {
      throw new BrokerError("POLICY_REJECTED", "Sandbox egress firewall proof does not match the approved default-deny policy");
    }
    await this.store.updateExecution(executionId, (draft) => {
      const a = draft.shards.find((s) => s.shard_key === shardKey)?.attempts.find((x) => x.attempt === attemptNumber);
      if (a?.provenance) {
        a.provenance.egress_ruleset_sha256 = typeof proof["ruleset_sha256"] === "string" ? proof["ruleset_sha256"] : null;
      }
    });
  }

  async #finalizeCancelled(
    executionId: string,
    shardKey: string,
    attemptNumber: number,
    sandbox: SandboxHandleLike,
  ): Promise<void> {
    const execution = await this.getExecution(executionId);
    const profile = this.policyContext.profiles.get(execution.profile_id)?.profile;
    const artifacts: ArtifactManifestEntry[] = [];
    const missing: string[] = [];
    if (profile) {
      try {
        await this.#collectArtifacts(executionId, sandbox, {}, profile.required_evidence, artifacts, missing);
      } catch {
        missing.push("artifact_staging");
      }
    }
    await this.#setShardOutcome(executionId, shardKey, attemptNumber, {
      state: "cancelled",
      outcome: "cancelled",
      classification: "product_failure",
      error_code: null,
      message: `Cancelled by caller: ${execution.cancellation_reason ?? "cancelled"}`,
      retryable: false,
      artifacts,
      missing_evidence: missing,
    });
  }

  async #log(
    executionId: string,
    shardKey: string,
    attempt: number,
    stream: LogChunk["stream"],
    text: string,
    truncated = false,
  ): Promise<void> {
    if (this.#storeClosed) return;
    const bytes = Buffer.from(text, "utf8");
    const overCap = bytes.byteLength > 65536;
    await this.store.appendLog({
      execution_id: executionId,
      shard_key: shardKey,
      attempt,
      stream,
      text: overCap ? bytes.subarray(0, 65536).toString("utf8") : text,
      truncated: truncated || overCap,
      timestamp: new Date().toISOString(),
    });
  }

  #refreshExecutionSummary(draft: ExecutionRecord): void {
    const shards = draft.shards;
    const anyActive = shards.some((s) => ACTIVE_STATES.has(s.state));
    const anyUnknown = shards.some((s) => s.state === "unknown" || s.outcome === "unknown");
    if (anyActive) {
      draft.state = shards.some((s) => s.state === "reconciling") ? "reconciling" : "running";
      draft.outcome = null;
      return;
    }
    if (anyUnknown) {
      draft.state = "reconciling";
      draft.outcome = "unknown";
      draft.complete = false;
      return;
    }
    draft.state = "terminal";
    const outcomes = shards.map((s) => s.outcome);
    const missing: string[] = [];
    for (const shard of shards) {
      const attempt = latestAttempt(shard);
      for (const item of attempt?.missing_evidence ?? []) {
        missing.push(`${shard.ordinal}/${shard.total}:${item}`);
      }
      if (!attempt || attempt.outcome === null || attempt.outcome === "unknown") {
        missing.push(`${shard.ordinal}/${shard.total}:terminal_result`);
      }
    }
    draft.missing_required = [...new Set(missing)];
    draft.complete = missing.length === 0;
    draft.outcome = aggregateOutcomes(outcomes, draft.complete);
  }

  async #setShardOutcome(
    executionId: string,
    shardKey: string,
    attemptNumber: number,
    patch: Partial<ShardAttemptRecord> & { state: ShardAttemptRecord["state"] },
    options?: { onlyIfNonTerminal?: boolean; requireUnbound?: boolean; requireCurrentAttempt?: boolean },
  ): Promise<boolean> {
    if (this.#storeClosed) return false;
    let applied = false;
    await this.store.updateExecution(executionId, (draft) => {
      const shard = draft.shards.find((s) => s.shard_key === shardKey);
      if (!shard) return;
      const attempt = shard.attempts.find((a) => a.attempt === attemptNumber);
      if (!attempt) return;
      if (isTerminalState(attempt.state) || isTerminalOutcome(attempt.outcome)) return;
      if (options?.requireUnbound && attempt.sandbox_id) return;
      if (options?.requireCurrentAttempt && attempt.attempt !== shard.current_attempt) return;
      Object.assign(attempt, patch);
      if (attempt.attempt === shard.current_attempt) {
        shard.state = patch.state;
        shard.outcome = patch.outcome ?? null;
      }
      if (isTerminalState(patch.state)) {
        attempt.ended_at = new Date().toISOString();
        if (patch.provision_intent === undefined && attempt.provision_intent) {
          attempt.provision_intent = { ...attempt.provision_intent, state: "destroyed" };
        }
      }
      this.#refreshExecutionSummary(draft);
      applied = true;
    });
    return applied;
  }

  async #markSandboxDestroyedById(sandboxId: string): Promise<void> {
    if (this.#storeClosed) return;
    for (const execution of await this.store.listExecutions()) {
      let found = false;
      for (const shard of execution.shards) {
        for (const attempt of shard.attempts) {
          if (attempt.sandbox_id === sandboxId || attempt.provenance?.sandbox_id === sandboxId) {
            found = true;
          }
        }
      }
      if (found) {
        await this.store.updateExecution(execution.execution_id, (draft) => {
          for (const shard of draft.shards) {
            for (const attempt of shard.attempts) {
              if (attempt.sandbox_id === sandboxId || attempt.provenance?.sandbox_id === sandboxId) {
                if (attempt.provenance) attempt.provenance.destroyed = true;
                if (attempt.provision_intent) attempt.provision_intent.state = "destroyed";
              }
            }
          }
          this.#refreshExecutionSummary(draft);
        });
      }
    }
  }

  async #destroySandbox(
    executionId: string,
    shardKey: string,
    attemptNumber: number,
    sandbox: SandboxHandleLike,
  ): Promise<void> {
    try {
      await sandbox.destroy();
      if (this.#storeClosed) return;
      this.metrics.sandboxes_destroyed_total += 1;
      await this.#markSandboxDestroyedById(sandbox.id);
      await this.#log(executionId, shardKey, attemptNumber, "broker", `sandbox ${sandbox.id} destroyed`);
    } catch (error) {
      if (error instanceof SandboxNotFoundError) {
        if (this.#storeClosed) return;
        this.metrics.sandboxes_destroyed_total += 1;
        await this.#markSandboxDestroyedById(sandbox.id);
        await this.#log(
          executionId,
          shardKey,
          attemptNumber,
          "broker",
          `sandbox ${sandbox.id} already absent; confirmed destroyed`,
        );
        return;
      }
      this.#logger({
        level: "error",
        event: "sandbox_destroy_failed",
        execution_id: executionId,
        sandbox_id: sandbox.id,
        error: safeErrorMessage(error),
      });
      await this.#log(
        executionId,
        shardKey,
        attemptNumber,
        "broker",
        `sandbox ${sandbox.id} destroy failed; queued for orphan reconciliation: ${safeErrorMessage(error)}`,
      );
    }
  }

  async #fileExists(sandbox: SandboxHandleLike, path: string): Promise<boolean> {
    try {
      await sandbox.statFile(path);
      return true;
    } catch {
      return false;
    }
  }

  #assertRegularEvidence(stat: SandboxFileEntry): void {
    const typeBits = stat.mode & 0o170000;
    if (
      stat.isDir ||
      typeBits === 0o120000 ||
      (typeBits !== 0 && typeBits !== 0o100000)
    ) {
      throw new BrokerError("POLICY_REJECTED", "Evidence entry must be a regular non-symlink file");
    }
  }

  async #resolveEvidencePath(sandbox: SandboxHandleLike, relativePath: string): Promise<string> {
    const rel = validateEvidenceRelativePath(relativePath);
    try {
      const staged = await sandbox.statFile(`${EVIDENCE_DIR}/${rel}`);
      this.#assertRegularEvidence(staged);
      return `${EVIDENCE_DIR}/${rel}`;
    } catch (error) {
      if (error instanceof BrokerError) throw error;
    }
    if (sandbox.stagedEvidenceOnly === true) {
      throw new BrokerError("POLICY_REJECTED", `Root-staged evidence is required on real sandbox handles: ${rel}`);
    }
    const fallback = `${OUT_DIR}/${rel}`;
    this.#assertRegularEvidence(await sandbox.statFile(fallback));
    return fallback;
  }

  async #evidenceExists(sandbox: SandboxHandleLike, relativePath: string): Promise<boolean> {
    try {
      await this.#resolveEvidencePath(sandbox, relativePath);
      return true;
    } catch {
      return false;
    }
  }

  async #readEvidenceText(
    sandbox: SandboxHandleLike,
    relativePath: string,
    maxBytes: number,
  ): Promise<string> {
    const resolved = await this.#resolveEvidencePath(sandbox, relativePath);
    const before = await sandbox.statFile(resolved);
    this.#assertRegularEvidence(before);
    const raw = await sandbox.readFileText(resolved, { length: maxBytes + 1 });
    if (Buffer.byteLength(raw, "utf8") > maxBytes) {
      throw new BrokerError("POLICY_REJECTED", `Evidence ${relativePath} exceeds ${maxBytes} bytes`);
    }
    const after = await sandbox.statFile(resolved);
    this.#assertRegularEvidence(after);
    if (before.size !== after.size || before.modTime !== after.modTime) {
      throw new BrokerError("POLICY_REJECTED", `Evidence ${relativePath} changed between stat and read`);
    }
    return raw;
  }

  async #readStagedEvidenceBytes(
    sandbox: SandboxHandleLike,
    relativePath: string,
    maxBytes: number,
    options?: { prefixAllowed?: boolean },
  ): Promise<Uint8Array> {
    const rel = validateEvidenceRelativePath(toEvidenceRel(relativePath));
    const resolved = `${EVIDENCE_DIR}/${rel}`;
    const before = await sandbox.statFile(resolved);
    this.#assertRegularEvidence(before);
    const prefixAllowed = options?.prefixAllowed === true;
    const stream = await sandbox.readFileStream(resolved, { maxBytes });
    const reader = stream.getReader();
    const chunks: Uint8Array[] = [];
    let kept = 0;
    let exceeded = false;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        const takeLimit = maxBytes + 1 - kept;
        if (takeLimit <= 0) {
          exceeded = true;
          await reader.cancel().catch(() => undefined);
          break;
        }
        const slice = value.byteLength > takeLimit ? value.subarray(0, takeLimit) : value;
        chunks.push(slice);
        kept += slice.byteLength;
        if (kept > maxBytes) {
          exceeded = true;
          await reader.cancel().catch(() => undefined);
          break;
        }
      }
    } finally {
      reader.releaseLock();
    }
    if (exceeded && !prefixAllowed) {
      throw new BrokerError("POLICY_REJECTED", `Evidence ${relativePath} exceeds ${maxBytes} bytes`);
    }
    const keepBytes = prefixAllowed ? Math.min(kept, maxBytes) : kept;
    const out = new Uint8Array(keepBytes);
    let offset = 0;
    for (const chunk of chunks) {
      if (offset >= keepBytes) break;
      const n = Math.min(chunk.byteLength, keepBytes - offset);
      out.set(chunk.subarray(0, n), offset);
      offset += n;
    }
    const after = await sandbox.statFile(resolved);
    this.#assertRegularEvidence(after);
    if (before.size !== after.size || before.modTime !== after.modTime) {
      throw new BrokerError("POLICY_REJECTED", `Staged evidence ${relativePath} changed between stat and read`);
    }
    if (prefixAllowed ? out.byteLength > after.size : out.byteLength !== after.size) {
      throw new BrokerError("POLICY_REJECTED", `Staged evidence ${relativePath} byte length mismatch`);
    }
    return out;
  }

  async #readEgressDenials(sandbox: SandboxHandleLike): Promise<number> {
    // Raw sandbox.exec runs as uid 0 (PR #46 live verification); never route through the uid-10001 launcher.
    // Runner-writable egress-denials.json is never read here (root staging copies untrusted content).
    let probe: ExecResult;
    try {
      probe = await sandbox.exec(buildEgressDenialProbeCommand(), {
        cwd: "/",
        timeoutSec: 10,
        maxOutputBytes: 4096,
        captureOutput: true,
        ephemeral: true,
      });
    } catch (error) {
      throw new BrokerError(
        "INFRASTRUCTURE_FAILURE",
        "Authoritative egress-denial probe did not complete",
        { retryable: true, cause: error },
      );
    }
    if (probe.exitCode !== 0 || probe.timedOut || probe.truncated) {
      throw new BrokerError(
        "INFRASTRUCTURE_FAILURE",
        "Authoritative egress-denial probe failed or timed out",
        { retryable: true },
      );
    }
    const trimmed = probe.stdout.trim();
    if (!/^[0-9]+$/.test(trimmed)) {
      throw new BrokerError(
        "INFRASTRUCTURE_FAILURE",
        "Authoritative egress-denial probe did not return a single integer line",
        { retryable: true },
      );
    }
    const count = Number(trimmed);
    if (!Number.isSafeInteger(count) || count < 0) {
      throw new BrokerError(
        "INFRASTRUCTURE_FAILURE",
        "Authoritative egress-denial count is outside the safe integer range",
        { retryable: true },
      );
    }
    return count;
  }

  async #finalizeFromSandbox(
    executionId: string,
    shardKey: string,
    attemptNumber: number,
    sandbox: SandboxHandleLike,
    result: ExecResult,
  ): Promise<void> {
    const execution = await this.getExecution(executionId);
    const shard = execution.shards.find((s) => s.shard_key === shardKey);
    const profile = this.policyContext.profiles.get(execution.profile_id)?.profile;
    if (!shard || !profile) return;
    const attempt = shard.attempts.find((a) => a.attempt === attemptNumber);
    if (!attempt || isTerminalState(attempt.state) || isTerminalOutcome(attempt.outcome)) return;
    if (execution.cancellation_requested) {
      await this.#finalizeCancelled(executionId, shardKey, attemptNumber, sandbox);
      return;
    }

    const artifacts: ArtifactManifestEntry[] = [];
    const missingEvidence: string[] = [];
    const reportData: Record<string, unknown> = {};
    let resultJson: { exit_code?: unknown; uid?: unknown; gid?: unknown } | null = null;

    try {
      const rawResult = await this.#readEvidenceText(sandbox, "result.json", MAX_SMALL_JSON_BYTES);
      const parsed = JSON.parse(rawResult) as Record<string, unknown>;
      if (
        Number.isInteger(parsed["exit_code"]) &&
        Number.isInteger(parsed["uid"]) &&
        Number.isInteger(parsed["gid"])
      ) {
        resultJson = {
          exit_code: parsed["exit_code"],
          uid: parsed["uid"],
          gid: parsed["gid"],
        };
      }
    } catch {
      resultJson = null;
    }

    if (!resultJson) {
      missingEvidence.push("result_json");
    }
    let egressDenials = 0;
    let egressTelemetryError: string | null = null;
    try {
      egressDenials = await this.#readEgressDenials(sandbox);
    } catch (error) {
      egressTelemetryError = safeErrorMessage(error);
    }
    let stagingError: string | null = null;
    try {
      await this.#collectArtifacts(executionId, sandbox, shard.parameters, profile.required_evidence, artifacts, missingEvidence);
    } catch (error) {
      stagingError = safeErrorMessage(error);
      missingEvidence.push("artifact_staging");
    }
    for (const [kind, relPath] of [
      ["playwright_json", "playwright-results.json"],
      ["k6_summary", toEvidenceRel(String(shard.parameters["summary_path"] ?? "/qaas/out/k6-summary.json"))],
      ["junit_xml", toEvidenceRel(String(shard.parameters["junit_path"] ?? "/qaas/out/junit.xml"))],
    ] as const) {
      const artifact = artifacts.find((a) => a.evidence_kind === kind && !a.truncated);
      if (!artifact) continue;
      try {
        if (kind === "junit_xml") {
          const bytes = await this.#readStagedEvidenceBytes(sandbox, relPath, MAX_REPORT_XML_SUMMARY_BYTES, {
            prefixAllowed: true,
          });
          const xmlPrefix = new TextDecoder().decode(bytes);
          reportData[kind] = {
            present: true,
            size_bytes: artifact.size_bytes,
            sha256: artifact.sha256,
            ...summarizeJunitCounts(xmlPrefix),
          };
        } else {
          const bytes = await this.#readStagedEvidenceBytes(sandbox, relPath, MAX_REPORT_JSON_BYTES);
          const parsed = JSON.parse(new TextDecoder().decode(bytes)) as unknown;
          if (
            parsed &&
            typeof parsed === "object" &&
            !Array.isArray(parsed) &&
            Buffer.byteLength(JSON.stringify(parsed)) <= MAX_REPORT_JSON_BYTES
          ) {
            reportData[kind] = parsed;
          }
        }
      } catch {
        // artifact digest was already captured; oversized, changed, or unparseable report is omitted from state
      }
    }
    let extractedFromBlob = false;
    if (!reportData["playwright_json"]) {
      const blobArtifact = artifacts.find((a) => a.evidence_kind === "playwright_blob" && !a.truncated);
      if (blobArtifact) {
        try {
          const rel = validateEvidenceRelativePath(toEvidenceRel(blobArtifact.path));
          const bytes = await this.#readStagedEvidenceBytes(sandbox, rel, this.config.artifactMaxBytes);
          const parsedBlob = parsePlaywrightBlobZip(bytes);
          const statsRaw = parsedBlob["stats"];
          const expectedCount =
            statsRaw && typeof statsRaw === "object" && !Array.isArray(statsRaw)
              ? Number((statsRaw as Record<string, unknown>)["expected"] ?? 0)
              : 0;
          const serialized = JSON.stringify(parsedBlob);
          if (Number.isFinite(expectedCount) && expectedCount > 0 && Buffer.byteLength(serialized) <= MAX_REPORT_JSON_BYTES) {
            reportData["playwright_json"] = parsedBlob;
            const missingIdx = missingEvidence.indexOf("playwright_json");
            if (missingIdx !== -1) missingEvidence.splice(missingIdx, 1);
            extractedFromBlob = true;
          }
        } catch {
          // malformed, missing, oversized, or zero-test blob leaves playwright_json missing
        }
      }
    }

    let playwrightReportHasFailures = false;
    if (profile.workload === "playwright") {
      const pwReport = reportData["playwright_json"];
      if (!pwReport || typeof pwReport !== "object" || Array.isArray(pwReport)) {
        if (!missingEvidence.includes("playwright_json")) missingEvidence.push("playwright_json");
      } else {
        const normalized = normalizePlaywrightReport(pwReport as Record<string, unknown>, 1, 1);
        const expected = normalized.stats["expected"] ?? 0;
        const unexpected = normalized.stats["unexpected"] ?? 0;
        const flaky = normalized.stats["flaky"] ?? 0;
        if (!(expected > 0)) {
          if (!missingEvidence.includes("playwright_json")) missingEvidence.push("playwright_json");
        } else if (unexpected > 0 || flaky > 0 || normalized.errors.length > 0) {
          playwrightReportHasFailures = true;
        }
      }
    }

    let toStore = reportData;
    if (Buffer.byteLength(JSON.stringify(toStore)) > MAX_REPORT_JSON_BYTES) {
      toStore = reportData["junit_xml"] ? { junit_xml: reportData["junit_xml"] } : {};
    }
    if (!this.#storeClosed && (Object.keys(toStore).length > 0 || extractedFromBlob)) {
      await this.store.updateExecution(executionId, (draft) => {
        const a = draft.shards.find((s) => s.shard_key === shardKey)?.attempts.find((x) => x.attempt === attemptNumber);
        if (!a || isTerminalState(a.state) || isTerminalOutcome(a.outcome)) return;
        if (Object.keys(toStore).length > 0) a.report_data = structuredClone(toStore);
        if (extractedFromBlob && a.provenance && !a.provenance.variations.includes("playwright_json extracted from playwright_blob")) {
          a.provenance.variations.push("playwright_json extracted from playwright_blob");
        }
      });
    }

    const runnerUid = typeof resultJson?.uid === "number" ? resultJson.uid : (attempt.provenance?.runner_uid ?? -1);
    const runnerGid = typeof resultJson?.gid === "number" ? resultJson.gid : (attempt.provenance?.runner_gid ?? -1);
    if (!this.#storeClosed) {
      await this.store.updateExecution(executionId, (draft) => {
        const a = draft.shards.find((s) => s.shard_key === shardKey)?.attempts.find((x) => x.attempt === attemptNumber);
        if (a && !isTerminalState(a.state) && a.provenance) {
          a.provenance.runner_uid = runnerUid;
          a.provenance.runner_gid = runnerGid;
        }
      });
    }

    const commonPatch = {
      exit_code: resultJson ? (resultJson.exit_code as number) : result.exitCode,
      timed_out: result.timedOut,
      truncated: result.truncated,
      artifacts,
      missing_evidence: [...new Set(missingEvidence)],
      egress_denials: egressDenials,
    };

    if (resultJson && (resultJson.uid !== RUNNER_UID || resultJson.gid !== RUNNER_GID)) {
      await this.#setShardOutcome(executionId, shardKey, attemptNumber, {
        ...commonPatch,
        state: "quarantined",
        outcome: "quarantined",
        classification: "security_signal",
        error_code: "POLICY_REJECTED",
        message: `Non-root execution proof violated (uid=${String(resultJson.uid)}, gid=${String(resultJson.gid)})`,
        retryable: false,
      });
      return;
    }

    if (egressTelemetryError !== null) {
      await this.#setShardOutcome(executionId, shardKey, attemptNumber, {
        ...commonPatch,
        state: "infrastructure_failed",
        outcome: "infrastructure_failed",
        classification: "infrastructure_failure",
        error_code: "INFRASTRUCTURE_FAILURE",
        message: `Egress denial telemetry failed closed; refusing pass classification: ${egressTelemetryError}`.slice(0, 480),
        retryable: true,
      });
      return;
    }

    if (stagingError !== null) {
      await this.#setShardOutcome(executionId, shardKey, attemptNumber, {
        ...commonPatch,
        state: "infrastructure_failed",
        outcome: "infrastructure_failed",
        classification: "infrastructure_failure",
        error_code: "INFRASTRUCTURE_FAILURE",
        message: `Artifact staging failed closed: ${stagingError}`.slice(0, 480),
        retryable: true,
      });
      return;
    }

    if (result.timedOut) {
      await this.#setShardOutcome(executionId, shardKey, attemptNumber, {
        ...commonPatch,
        state: "infrastructure_failed",
        outcome: "infrastructure_failed",
        classification: "infrastructure_failure",
        error_code: "INFRASTRUCTURE_FAILURE",
        message: "Command deadline exceeded (TERM then KILL)",
        retryable: true,
      });
      return;
    }

    if (missingEvidence.length > 0) {
      await this.#setShardOutcome(executionId, shardKey, attemptNumber, {
        ...commonPatch,
        state: "incomplete",
        outcome: "incomplete",
        classification: result.exitCode === 0 ? "unknown" : "infrastructure_failure",
        error_code: "INFRASTRUCTURE_FAILURE",
        message: `Missing required evidence: ${[...new Set(missingEvidence)].join(", ")}`,
        retryable: true,
      });
      return;
    }

    if (playwrightReportHasFailures) {
      await this.#setShardOutcome(executionId, shardKey, attemptNumber, {
        ...commonPatch,
        state: "failed",
        outcome: "failed",
        classification: "test_failure",
        error_code: null,
        message: "Playwright report indicates failing or flaky tests or errors",
        retryable: false,
      });
      return;
    }

    const authoritativeExitCode = resultJson ? (resultJson.exit_code as number) : result.exitCode;
    if (authoritativeExitCode === 0) {
      await this.#setShardOutcome(executionId, shardKey, attemptNumber, {
        ...commonPatch,
        state: "passed",
        outcome: "passed",
        classification: null,
        error_code: null,
        message: null,
        retryable: false,
        exit_code: 0,
      });
      return;
    }
    if (authoritativeExitCode !== null) {
      await this.#setShardOutcome(executionId, shardKey, attemptNumber, {
        ...commonPatch,
        state: "failed",
        outcome: "failed",
        classification: "test_failure",
        error_code: null,
        message: `Test command exited with code ${String(authoritativeExitCode)}`,
        retryable: false,
      });
      return;
    }
    await this.#setShardOutcome(executionId, shardKey, attemptNumber, {
      ...commonPatch,
      state: "incomplete",
      outcome: "incomplete",
      classification: "infrastructure_failure",
      error_code: "INFRASTRUCTURE_FAILURE",
      message: "No authoritative exit code recovered from session or result.json",
      retryable: true,
    });
  }

  async #collectArtifacts(
    executionId: string,
    sandbox: SandboxHandleLike,
    parameters: Record<string, string | number | boolean>,
    requiredEvidence: string[],
    artifacts: ArtifactManifestEntry[],
    missing: string[],
  ): Promise<void> {
    const evidencePaths: Record<string, string> = {
      result_json: "result.json",
      junit_xml: toEvidenceRel(String(parameters["junit_path"] ?? "/qaas/out/junit.xml")),
      k6_summary: toEvidenceRel(String(parameters["summary_path"] ?? "/qaas/out/k6-summary.json")),
      stdout_log: "stdout.log",
      stderr_log: "stderr.log",
      environment_provenance: "/etc/qaas/egress-proof.json",
      playwright_json: "playwright-results.json",
    };
    const seen = new Set<string>();
    const recordFile = async (kind: string, relOrAbs: string): Promise<boolean> => {
      if (seen.has(`${kind}:${relOrAbs}`)) return true;
      seen.add(`${kind}:${relOrAbs}`);
      let resolved: string;
      let stat: SandboxFileEntry;
      try {
        if (relOrAbs === "/etc/qaas/egress-proof.json") {
          resolved = relOrAbs;
          stat = await sandbox.statFile(resolved);
          this.#assertRegularEvidence(stat);
        } else {
          const rel = validateEvidenceRelativePath(toEvidenceRel(relOrAbs));
          resolved = await this.#resolveEvidencePath(sandbox, rel);
          stat = await sandbox.statFile(resolved);
          this.#assertRegularEvidence(stat);
        }
      } catch {
        return false;
      }

      const plannedBytes =
        Number.isSafeInteger(stat.size) && stat.size >= 0
          ? Math.min(stat.size, this.config.artifactMaxBytes)
          : this.config.artifactMaxBytes;
      let reservation: StagedSpaceReservation | null = null;
      let temp: StagedTempFile | null = null;
      let committed = false;
      try {
        reservation = await this.#staged.acquireReservation(plannedBytes);
        const activeReservation = reservation;
        temp = await this.#staged.createTempFile();
        const activeTemp = temp;
        const stream = await sandbox.readFileStream(resolved, { maxBytes: this.config.artifactMaxBytes });
        const reader = stream.getReader();
        const hash = createHash("sha256");
        let size = 0;
        let truncated = false;
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value || value.byteLength === 0) continue;
            if (size + value.byteLength > this.config.artifactMaxBytes) {
              const remaining = this.config.artifactMaxBytes - size;
              if (remaining > 0) {
                const slice = value.subarray(0, remaining);
                await activeTemp.write(slice);
                hash.update(slice);
                size += remaining;
              }
              truncated = true;
              await reader.cancel().catch(() => undefined);
              break;
            }
            await activeTemp.write(value);
            hash.update(value);
            size += value.byteLength;
          }
        } catch (error) {
          await reader.cancel().catch(() => undefined);
          throw error;
        } finally {
          reader.releaseLock();
        }
        await temp.finish();
        const afterStat = await sandbox.statFile(resolved);
        this.#assertRegularEvidence(afterStat);
        if (afterStat.size !== stat.size || afterStat.modTime !== stat.modTime) {
          throw new BrokerError("POLICY_REJECTED", "Evidence changed between stat and stream read");
        }
        if (!truncated && size !== afterStat.size) {
          throw new BrokerError("POLICY_REJECTED", "Staged artifact byte length mismatch");
        }
        const stagedHex = hash.digest("hex");
        const stagedSha256 = `sha256:${stagedHex}`;
        const { downloadPath } = await this.#staged.commitTempFile({
          tmpPath: temp.path,
          executionId,
          bareHex: stagedHex,
          stagedSha256,
          stagedSizeBytes: size,
          reservationId: activeReservation.id,
        });
        committed = true;
        artifacts.push({
          name: resolved.split("/").pop() ?? resolved,
          evidence_kind: kind,
          path: resolved,
          media_type: mediaTypeFor(resolved),
          size_bytes: truncated ? stat.size : size,
          sha256: stagedSha256,
          truncated,
          download_path: downloadPath,
          staged_sha256: stagedSha256,
          staged_size_bytes: size,
        });
        return true;
      } catch (error) {
        if (temp && !committed) {
          await temp.discard().catch(() => undefined);
        }
        if (
          error instanceof BrokerError &&
          (error.code === "STATE_UNAVAILABLE" || error.code === "INFRASTRUCTURE_FAILURE")
        ) {
          throw error;
        }
        return false;
      } finally {
        if (reservation) {
          await reservation.release().catch(() => undefined);
        }
      }
    };

    for (const kind of requiredEvidence) {
      if (kind === "playwright_blob") {
        try {
          let entries: SandboxFileEntry[] = [];
          try {
            entries = await sandbox.listFiles(`${EVIDENCE_DIR}/blob-report`);
          } catch {
            entries = await sandbox.listFiles(`${OUT_DIR}/blob-report`);
          }
          const zips = entries.filter(
            (e) => !e.isDir && /^[A-Za-z0-9][A-Za-z0-9_.-]*\.zip$/.test(e.name),
          );
          if (zips.length === 0) {
            missing.push("playwright_blob");
            continue;
          }
          for (const zip of zips) {
            if (!(await recordFile(kind, `blob-report/${zip.name}`))) {
              missing.push(`playwright_blob:${zip.name}`);
            }
          }
        } catch {
          missing.push("playwright_blob");
        }
        continue;
      }
      const relPath = evidencePaths[kind];
      if (!relPath) {
        missing.push(kind);
        continue;
      }
      if (!(await recordFile(kind, relPath))) {
        missing.push(kind);
      }
    }
    await recordFile("stderr_log", "stderr.log");
    await recordFile("playwright_json", "playwright-results.json");
  }

  toOperationResult(record: ExecutionRecord): OperationResult {
    let state: OperationResult["state"];
    let error: OperationResult["error"] = null;
    if (record.outcome === "unknown" || record.state === "reconciling") {
      state = "unknown";
      error = {
        error_class: "unknown",
        code: "UNKNOWN_OUTCOME",
        message: "Execution outcome is unknown pending reconciliation",
        retryable: false,
        outcome_unknown: true,
      };
    } else if (record.state === "queued") {
      state = "accepted";
    } else if (record.state === "running") {
      state = "running";
    } else if (record.outcome === "passed") {
      state = "succeeded";
    } else if (record.outcome === "cancelled") {
      state = "cancelled";
    } else {
      state = "failed";
      const failedAttempt = record.shards
        .map((s) => latestAttempt(s))
        .find((a) => a && a.outcome !== "passed" && a.outcome !== "cancelled");
      error = {
        error_class: failedAttempt?.classification ?? "infrastructure_failure",
        code: failedAttempt?.error_code ?? `OUTCOME_${String(record.outcome ?? "incomplete").toUpperCase()}`,
        message: failedAttempt?.message ?? `Execution finished with outcome ${String(record.outcome)}`,
        retryable: failedAttempt?.retryable ?? false,
        outcome_unknown: false,
      };
    }
    return {
      contract_version: CONTRACT_VERSION,
      identity: {
        instance_id: record.instance_id,
        run_id: record.run_id,
        attempt: record.attempt,
        idempotency_key: record.idempotency_key,
        request_sha256: record.run_spec_sha256,
      },
      state,
      provider_handle: record.execution_id,
      accepted_at: record.created_at,
      updated_at: record.updated_at,
      error,
    };
  }

  health(): HealthResult {
    return {
      contract_version: CONTRACT_VERSION,
      healthy: true,
      checked_at: new Date().toISOString(),
      capabilities: [
        "start",
        "status",
        "shard_status",
        "bounded_logs",
        "cancel",
        "reconcile",
        "orphan_recovery",
        "health",
      ],
      error: null,
    };
  }
}

export function latestAttempt(shard: ShardRecord): ShardAttemptRecord | undefined {
  return shard.attempts[shard.attempts.length - 1];
}

export function isTerminalState(state: ShardAttemptRecord["state"]): boolean {
  return (
    state === "passed" ||
    state === "failed" ||
    state === "infrastructure_failed" ||
    state === "cancelled" ||
    state === "quarantined" ||
    state === "incomplete"
  );
}

function isTerminalOutcome(outcome: ShardAttemptRecord["outcome"]): boolean {
  return outcome !== null && outcome !== "unknown";
}

export function isRetryableInfrastructureExecution(record: ExecutionRecord): boolean {
  if (record.state !== "terminal") return false;
  if (record.outcome !== "infrastructure_failed" && record.outcome !== "incomplete") return false;
  const retryableAttempts = record.shards
    .map((s) => latestAttempt(s))
    .filter((a): a is ShardAttemptRecord => Boolean(a && (a.outcome === "infrastructure_failed" || a.outcome === "incomplete")));
  if (retryableAttempts.length === 0) return false;
  return retryableAttempts.every(
    (a) =>
      a.retryable &&
      (a.classification === "infrastructure_failure" || a.classification === "provider_throttle"),
  );
}

export function aggregateOutcomes(
  outcomes: Array<TerminalOutcome | "unknown" | null>,
  complete: boolean,
): TerminalOutcome {
  if (outcomes.includes("quarantined")) return "quarantined";
  if (outcomes.includes("infrastructure_failed")) return "infrastructure_failed";
  if (outcomes.includes("cancelled")) return "cancelled";
  if (!complete || outcomes.length === 0 || outcomes.some((o) => o === "incomplete" || o === null || o === "unknown")) {
    return "incomplete";
  }
  if (outcomes.includes("failed")) return "failed";
  return "passed";
}

function shardSelectionFingerprint(
  shards: Array<{ shard_key: string; ordinal: number; total: number; parameters: Record<string, unknown> }>,
): string {
  const sorted = [...shards].sort((a, b) => a.ordinal - b.ordinal);
  return canonicalSha256(
    sorted.map((s) => ({
      ordinal: s.ordinal,
      total: s.total,
      shard_key: s.shard_key,
      parameters: s.parameters,
    })),
  );
}

function summarizeJunitCounts(xml: string): Record<string, number> {
  const readAttr = (tag: string, attr: string): number => {
    const m = new RegExp(`\\b${attr}=["']([0-9]+)["']`).exec(tag);
    if (!m?.[1]) return 0;
    const n = Number(m[1]);
    return Number.isSafeInteger(n) && n >= 0 ? n : 0;
  };
  const totals: Record<string, number> = { tests: 0, failures: 0, errors: 0, skipped: 0 };
  const suiteTagRe = /<testsuite\s[^>]*>/g;
  let matched = 0;
  for (const match of xml.matchAll(suiteTagRe)) {
    matched += 1;
    for (const key of Object.keys(totals)) {
      totals[key] = Math.min(Number.MAX_SAFE_INTEGER, (totals[key] ?? 0) + readAttr(match[0], key));
    }
  }
  if (matched === 0) {
    const rootMatch = /<testsuites\s[^>]*>/.exec(xml);
    if (rootMatch) {
      for (const key of Object.keys(totals)) totals[key] = readAttr(rootMatch[0], key);
    }
  }
  return totals;
}

function toEvidenceRel(filePath: string): string {
  if (filePath.startsWith(`${EVIDENCE_DIR}/`)) return filePath.slice(EVIDENCE_DIR.length + 1);
  if (filePath.startsWith(`${OUT_DIR}/`)) return filePath.slice(OUT_DIR.length + 1);
  return filePath;
}

function mediaTypeFor(filePath: string): string {
  if (filePath.endsWith(".json")) return "application/json";
  if (filePath.endsWith(".xml")) return "application/xml";
  if (filePath.endsWith(".zip")) return "application/zip";
  return "text/plain";
}
