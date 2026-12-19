import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { chmod, link, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { crc32, deflateRawSync } from "node:zlib";
import type {
  ExecutionRecord,
  ProvisionIntent,
  ResourceSize,
  SandboxProvenance,
  ShardRecord,
} from "../src/contracts.js";
import { buildBootstrapScript, buildRunnerExecCommand } from "../src/bootstrap.js";
import { buildEgressPlan, renderNftablesRuleset } from "../src/egress.js";
import { BrokerError } from "../src/errors.js";
import { FakeRailwayClient, buildStoredZip, type FakeSandboxRecord } from "../src/railway/fake-client.js";
import { RealRailwayClient } from "../src/railway/real-client.js";
import {
  ExecInterruptedError,
  RailwayConnectionError,
  SandboxNotFoundError,
  type CreateSandboxRequest,
  type ExecHandleLike,
  type ExecOptions,
  type ExecResult,
  type ExecSignal,
  type SandboxClient,
  type SandboxFileEntry,
  type SandboxHandleLike,
  type SandboxInfo,
} from "../src/railway/types.js";
import { parsePlaywrightBlobZip } from "../src/reports.js";
import { createBrokerServer } from "../src/server.js";
import { BrokerService } from "../src/service.js";
import { FileStateStore, StateStore } from "../src/store.js";
import {
  INSTANCE_ID,
  SERVICE_TOKEN,
  buildStartRequest,
  createHarness,
  loadGoldenRunSpec,
  loadTestProfiles,
  makeTestConfig,
  waitForTerminal,
} from "./helpers.js";

const IMAGE = "python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1";
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

function deferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function withTimeout<T>(promise: Promise<T>, ms: number): Promise<{ settled: boolean; value?: T; error?: unknown }> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise.then(
        (value) => ({ settled: true, value }),
        (error: unknown) => ({ settled: true, error }),
      ),
      new Promise<{ settled: false }>((resolve) => {
        timer = setTimeout(() => resolve({ settled: false }), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function safeClose(svc: BrokerService): Promise<void> {
  await withTimeout(svc.close().catch(() => undefined), 300);
}

function completedExec(result: Partial<ExecResult> & { exitCode: number | null }): ExecHandleLike {
  const full: ExecResult = {
    stdout: "",
    stderr: "",
    truncated: false,
    timedOut: false,
    ...result,
  };
  const p = Promise.resolve(full) as unknown as ExecHandleLike;
  return Object.assign(p, {
    sessionName: Promise.resolve("sess_completed"),
    kill: async () => true,
    detach: async () => "sess_completed",
  });
}

class TestExecHandle implements ExecHandleLike {
  readonly sessionName: Promise<string>;
  readonly #promise: Promise<ExecResult>;
  readonly #kill: (signal?: ExecSignal) => Promise<boolean>;
  readonly #detach: () => Promise<string>;

  constructor(parts: {
    promise: Promise<ExecResult>;
    sessionName?: Promise<string>;
    kill?: (signal?: ExecSignal) => Promise<boolean>;
    detach?: () => Promise<string>;
  }) {
    this.#promise = parts.promise;
    this.sessionName = parts.sessionName ?? Promise.resolve("sess_test_exec");
    this.#kill = parts.kill ?? (async () => false);
    this.#detach = parts.detach ?? (async () => this.sessionName);
    this.sessionName.catch(() => undefined);
    this.#promise.catch(() => undefined);
  }

  get [Symbol.toStringTag](): string {
    return "TestExecHandle";
  }
  then<TResult1 = ExecResult, TResult2 = never>(
    onfulfilled?: ((value: ExecResult) => TResult1 | PromiseLike<TResult1>) | null,
    onrejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null,
  ): Promise<TResult1 | TResult2> {
    return this.#promise.then(onfulfilled, onrejected);
  }
  catch<TResult = never>(
    onrejected?: ((reason: unknown) => TResult | PromiseLike<TResult>) | null,
  ): Promise<ExecResult | TResult> {
    return this.#promise.catch(onrejected);
  }
  finally(onfinally?: (() => void) | null): Promise<ExecResult> {
    return this.#promise.finally(onfinally);
  }
  kill(signal?: ExecSignal): Promise<boolean> {
    return this.#kill(signal);
  }
  detach(): Promise<string> {
    return this.#detach();
  }
}

function mkProvenance(sandboxId: string, image: string, destroyed = false): SandboxProvenance {
  return {
    sandbox_id: sandboxId,
    provision_intent_id: `intent_${sandboxId}`,
    image,
    region: "us-west1",
    resource_size: "small",
    network_isolation: "ISOLATED",
    runner_uid: -1,
    runner_gid: -1,
    egress_policy_sha256: `sha256:${"a".repeat(64)}`,
    egress_ruleset_sha256: null,
    toolchain: {
      runtime: "python",
      runtime_version: "3.11",
      browser_version: null,
      driver_version: null,
      dependency_lock_digest: null,
      locale: "C.UTF-8",
      timezone: "UTC",
      seed: 42,
      synthetic_data_snapshot: null,
    },
    dependencies: [],
    source_revision: "rev",
    suite_digest: "sha256:" + "b".repeat(64),
    destroyed,
    variations: [],
  };
}

function mkIntent(opts: {
  intentId: string;
  executionId: string;
  shardKey: string;
  attempt: number;
  idempotencyKey: string;
  sessionName: string;
  image: string;
  createdAtMs: number;
  state?: ProvisionIntent["state"];
  profileDigest?: string;
  region?: string | null;
}): ProvisionIntent {
  return {
    intent_id: opts.intentId,
    idempotency_key: opts.idempotencyKey,
    execution_id: opts.executionId,
    shard_key: opts.shardKey,
    attempt: opts.attempt,
    profile_digest: opts.profileDigest ?? `sha256:${"c".repeat(64)}`,
    image: opts.image,
    region: opts.region === undefined ? "us-west1" : opts.region,
    network_isolation: "ISOLATED",
    resource_size: "small",
    egress_policy_sha256: `sha256:${"a".repeat(64)}`,
    session_name: opts.sessionName,
    state: opts.state ?? "creating",
    created_at: new Date(opts.createdAtMs).toISOString(),
  };
}

interface SeedHandle {
  store: StateStore;
  rec: ExecutionRecord;
  config: ReturnType<typeof makeTestConfig>;
  profiles: Awaited<ReturnType<typeof loadTestProfiles>>;
  image: string;
}

async function makeSeed(shardCount = 1): Promise<SeedHandle> {
  const store = new StateStore();
  const config = makeTestConfig();
  const profiles = await loadTestProfiles(config);
  const compiler = new BrokerService({ config, profiles, store, client: {} as SandboxClient });
  const golden = await loadGoldenRunSpec();
  golden.resources.max_concurrent_shards = Math.max(1, shardCount);
  const shards = Array.from({ length: shardCount }, (_, i) => ({
    ordinal: i + 1,
    total: shardCount,
    parameters: { suite_path: "tests/unit" },
  }));
  const comp = compiler.compile(buildStartRequest(golden, { shards }));
  const loaded = profiles.get(comp.profile_id)!;
  const now = new Date().toISOString();
  const rec: ExecutionRecord = {
    execution_id: `exec_seed_${Math.random().toString(36).slice(2, 10)}`,
    instance_id: config.instanceId,
    run_id: golden.run_id,
    intent_id: golden.intent_id,
    idempotency_key: golden.idempotency_key,
    run_spec_sha256: comp.run_spec_sha256,
    attempt: 1,
    previous_execution_id: null,
    source_key: "src_seed",
    source_revision: golden.source.revision,
    dependencies: [],
    workload: loaded.profile.workload,
    profile_id: comp.profile_id,
    profile_version: comp.profile_version,
    profile_digest: comp.profile_digest,
    state: "running",
    outcome: null,
    complete: false,
    missing_required: [],
    cancellation_requested: false,
    cancellation_reason: null,
    deadline_at: null,
    created_at: now,
    updated_at: now,
    shards: comp.shards.map((s) => ({
      shard_key: s.shard_key,
      ordinal: s.ordinal,
      total: s.total,
      suite_digest: comp.suite_digest,
      current_attempt: 1,
      state: "queued",
      outcome: null,
      parameters: { suite_path: "tests/unit" },
      attempts: [
        {
          attempt: 1,
          shard_key: s.shard_key,
          idempotency_key: s.idempotency_key,
          state: "queued",
          outcome: null,
          classification: null,
          error_code: null,
          message: null,
          retryable: false,
          retry_of_execution_id: null,
          provision_intent: null,
          sandbox_id: null,
          session_name: s.session_name,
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
  return { store, rec, config, profiles, image: loaded.profile.image };
}

function remoteInfo(id: string, createdAtMs: number, image: string, labels?: Record<string, string>): SandboxInfo {
  return {
    id,
    status: "RUNNING",
    networkIsolation: "ISOLATED",
    environmentId: "env-1",
    region: "us-west1",
    idleTimeoutMinutes: 15,
    createdAt: new Date(createdAtMs).toISOString(),
    image,
    failureReason: null,
    ...(labels ? { labels } : {}),
  };
}

function stubHandle(id: string, overrides: Partial<SandboxHandleLike> = {}): SandboxHandleLike {
  const base: SandboxHandleLike = {
    id,
    status: "RUNNING",
    image: IMAGE,
    region: "us-west1",
    networkIsolation: "ISOLATED",
    failureReason: null,
    async refresh() {
      return base;
    },
    async heartbeat() {
      return base;
    },
    async destroy() {},
    async sessions() {
      return [];
    },
    exec() {
      return completedExec({ exitCode: 0, stdout: "0\n" });
    },
    reattach() {
      return completedExec({ exitCode: 0 });
    },
    async readFileText() {
      throw new Error(`File not found on ${id}`);
    },
    async readFileStream() {
      throw new Error(`File not found on ${id}`);
    },
    async writeFile() {},
    async listFiles() {
      return [];
    },
    async statFile() {
      throw new Error(`File not found on ${id}`);
    },
    ...overrides,
  };
  return base;
}

test("L-B1 S1: label-less heuristic never adopts or destroys another shard's bound live VM", async () => {
  const { store, rec, config, profiles, image } = await makeSeed(2);
  const shA = rec.shards[0]!;
  const shB = rec.shards[1]!;
  const t0 = Date.now() - 5_000;
  shA.state = "unknown";
  shA.outcome = "unknown";
  const a1 = shA.attempts[0]!;
  a1.state = "unknown";
  a1.outcome = "unknown";
  a1.sandbox_id = null;
  a1.provision_intent = mkIntent({
    intentId: "intent_A_1",
    executionId: rec.execution_id,
    shardKey: shA.shard_key,
    attempt: 1,
    idempotencyKey: a1.idempotency_key,
    sessionName: a1.session_name!,
    image,
    createdAtMs: t0,
  });
  const b1 = shB.attempts[0]!;
  shB.state = "running";
  shB.outcome = null;
  b1.state = "running";
  b1.sandbox_id = "sbx_B_live";
  b1.provenance = mkProvenance("sbx_B_live", image, false);
  await store.insertExecution(rec);

  const destroyedIds: string[] = [];
  const client: SandboxClient = {
    async create() {
      throw new Error("create not expected");
    },
    async list() {
      return { items: [remoteInfo("sbx_B_live", t0 + 5_000, image)], nextCursor: null };
    },
    async connect(id) {
      return stubHandle(id, {
        async destroy() {
          destroyedIds.push(id);
        },
      });
    },
  };
  const svc = new BrokerService({ config, profiles, store, client });
  try {
    await svc.reconcile({ instance_id: config.instanceId, include_orphans: true });
    const after = await svc.getExecution(rec.execution_id);
    const afterA = after.shards[0]!;
    const afterB = after.shards[1]!;
    assert.notEqual(afterA.attempts[0]?.sandbox_id, "sbx_B_live", "shard A must not adopt shard B's bound live VM");
    assert.notEqual(afterA.attempts[0]?.provenance?.sandbox_id, "sbx_B_live");
    assert.equal(destroyedIds.includes("sbx_B_live"), false, "shard B's live VM must never be destroyed by shard A reconcile");
    assert.equal(afterB.attempts[0]?.provenance?.destroyed, false, "shard B provenance.destroyed must remain false");
    assert.equal(afterB.state, "running", "shard B must remain running");
  } finally {
    await safeClose(svc);
  }
});

test("L-B1 S2: heuristic excludes bound B VM and adopts + reconciles A's own real VM before destroy", async () => {
  const { store, rec, config, profiles, image } = await makeSeed(2);
  const shA = rec.shards[0]!;
  const shB = rec.shards[1]!;
  const t0 = Date.now() - 4_000;
  shA.state = "unknown";
  shA.outcome = "unknown";
  const a1 = shA.attempts[0]!;
  a1.state = "unknown";
  a1.outcome = "unknown";
  a1.sandbox_id = null;
  a1.provision_intent = mkIntent({
    intentId: "intent_A_1",
    executionId: rec.execution_id,
    shardKey: shA.shard_key,
    attempt: 1,
    idempotencyKey: a1.idempotency_key,
    sessionName: a1.session_name!,
    image,
    createdAtMs: t0,
  });
  const b1 = shB.attempts[0]!;
  shB.state = "running";
  shB.outcome = null;
  b1.state = "running";
  b1.sandbox_id = "sbx_B_live";
  b1.provenance = mkProvenance("sbx_B_live", image, false);
  await store.insertExecution(rec);

  const events: string[] = [];
  const filesById: Record<string, Record<string, string>> = {
    sbx_A_real: {
      "/qaas/evidence/result.json": JSON.stringify({ schema_version: "1.0.0", exit_code: 0, uid: 10001, gid: 10001 }),
      "/qaas/evidence/junit.xml": '<testsuites tests="1" failures="0"/>',
      "/qaas/evidence/stdout.log": "1 passed",
      "/qaas/evidence/egress-denials.json": JSON.stringify({ count: 0 }),
      "/etc/qaas/egress-proof.json": JSON.stringify({ policy_sha256: "sha256:" + "a".repeat(64), default_policy: "drop", nft_active: 1 }),
    },
  };
  const client: SandboxClient = {
    async create() {
      throw new Error("create not expected");
    },
    async list() {
      return {
        items: [
          remoteInfo("sbx_A_real", t0 + 1_000, image),
          remoteInfo("sbx_B_live", t0 + 5_000, image),
        ],
        nextCursor: null,
      };
    },
    async connect(id) {
      events.push(`connect:${id}`);
      const files = filesById[id] ?? {};
      return stubHandle(id, {
        async sessions() {
          return [];
        },
        async statFile(p) {
          events.push(`stat:${id}:${p}`);
          if (p in files) {
            const size = Buffer.byteLength(files[p]!);
            return { name: path.posix.basename(p), size, mode: 0o100600, isDir: false, modTime: "2026-12-18T00:00:00Z" };
          }
          throw new Error(`not found ${p}`);
        },
        async readFileText(p) {
          if (p in files) return files[p]!;
          throw new Error(`not found ${p}`);
        },
        async readFileStream(p, opts) {
          if (!(p in files)) throw new Error(`not found ${p}`);
          const max = opts?.maxBytes ?? 65536;
          const data = Buffer.from(files[p]!, "utf8").subarray(0, max + 1);
          return new ReadableStream({
            start(c) {
              if (data.byteLength > 0) c.enqueue(new Uint8Array(data));
              c.close();
            },
          });
        },
        async destroy() {
          events.push(`destroy:${id}`);
        },
      });
    },
  };
  const svc = new BrokerService({ config, profiles, store, client });
  try {
    const result = await svc.reconcile({ instance_id: config.instanceId, include_orphans: true });
    const after = await svc.getExecution(rec.execution_id);
    const afterA = after.shards[0]!.attempts[0]!;
    const afterB = after.shards[1]!;
    assert.equal(afterA.sandbox_id, "sbx_A_real", "shard A must adopt its own real unbound VM sbx_A_real");
    assert.ok(result.adopted_sandboxes.some((x) => x.sandbox_id === "sbx_A_real"), "adopted_sandboxes must include sbx_A_real");
    assert.equal(afterA.outcome, "passed", `sbx_A_real must be reconciled from its result.json before destroy: ${afterA.message}`);
    assert.equal(destroyedIds(events, "destroy:").includes("sbx_B_live"), false, "sbx_B_live must never be destroyed");
    assert.equal(events.includes("connect:sbx_A_real"), true, "sbx_A_real must be connected/reconciled, not blind-swept");
    const firstRead = events.findIndex((e) => e.startsWith("stat:sbx_A_real:"));
    const destroyA = events.indexOf("destroy:sbx_A_real");
    assert.ok(firstRead !== -1 && destroyA > firstRead, "sbx_A_real evidence must be read before VM destroy");
    assert.equal(afterB.attempts[0]?.provenance?.destroyed, false);
    assert.equal(afterB.state, "running");
  } finally {
    await safeClose(svc);
  }
});

function destroyedIds(events: string[], prefix: string): string[] {
  return events.filter((e) => e.startsWith(prefix)).map((e) => e.slice(prefix.length));
}

test("L-B1 S3: terminal historical attempt 1 stale intent never adopts or regresses running attempt 2", async () => {
  const { store, rec, config, profiles, image } = await makeSeed(1);
  const shA = rec.shards[0]!;
  const t0 = Date.now() - 120_000;
  const a1 = shA.attempts[0]!;
  a1.state = "infrastructure_failed";
  a1.outcome = "infrastructure_failed";
  a1.retryable = true;
  a1.ended_at = new Date(t0 + 2_000).toISOString();
  a1.sandbox_id = null;
  a1.provenance = null;
  a1.provision_intent = mkIntent({
    intentId: "intent_A_1_stale",
    executionId: rec.execution_id,
    shardKey: shA.shard_key,
    attempt: 1,
    idempotencyKey: a1.idempotency_key,
    sessionName: a1.session_name!,
    image,
    createdAtMs: t0,
  });
  const a2: typeof a1 = {
    ...structuredClone(a1),
    attempt: 2,
    state: "running",
    outcome: null,
    retryable: false,
    ended_at: null,
    sandbox_id: "sbx_A2_live",
    provision_intent: mkIntent({
      intentId: "intent_A_2",
      executionId: rec.execution_id,
      shardKey: shA.shard_key,
      attempt: 2,
      idempotencyKey: a1.idempotency_key,
      sessionName: a1.session_name!,
      image,
      createdAtMs: t0 + 30_000,
      state: "bound",
    }),
    provenance: mkProvenance("sbx_A2_live", image, false),
  };
  shA.attempts.push(a2);
  shA.current_attempt = 2;
  shA.state = "running";
  shA.outcome = null;
  await store.insertExecution(rec);

  const client: SandboxClient = {
    async create() {
      throw new Error("create not expected");
    },
    async list() {
      return { items: [remoteInfo("sbx_new_unrelated", t0 + 45_000, image)], nextCursor: null };
    },
    async connect(id) {
      return stubHandle(id);
    },
  };
  const svc = new BrokerService({ config, profiles, store, client });
  try {
    await svc.reconcile({ instance_id: config.instanceId, include_orphans: true });
    const after = await svc.getExecution(rec.execution_id);
    const afterSh = after.shards[0]!;
    const afterA1 = afterSh.attempts.find((x) => x.attempt === 1)!;
    const afterA2 = afterSh.attempts.find((x) => x.attempt === 2)!;
    assert.notEqual(afterA1.sandbox_id, "sbx_new_unrelated", "terminal attempt 1 must not adopt unrelated VM");
    assert.notEqual(afterA1.provenance?.sandbox_id, "sbx_new_unrelated");
    assert.equal(afterSh.state, "running", "shard state on current attempt 2 must remain running");
    assert.equal(afterSh.outcome, null);
    assert.equal(afterSh.current_attempt, 2);
    assert.equal(afterA2.state, "running");
    assert.equal(afterA2.sandbox_id, "sbx_A2_live");
  } finally {
    await safeClose(svc);
  }
});

test("#setShardOutcome closes provision_intent on terminal attempts with provenance null", async () => {
  const { store, rec, config, profiles, image } = await makeSeed(1);
  const shA = rec.shards[0]!;
  const a1 = shA.attempts[0]!;
  shA.state = "unknown";
  shA.outcome = "unknown";
  a1.state = "unknown";
  a1.outcome = "unknown";
  a1.sandbox_id = "sbx_missing_1";
  a1.provenance = null;
  a1.provision_intent = mkIntent({
    intentId: "intent_bound_missing",
    executionId: rec.execution_id,
    shardKey: shA.shard_key,
    attempt: 1,
    idempotencyKey: a1.idempotency_key,
    sessionName: a1.session_name!,
    image,
    createdAtMs: Date.now() - 1_000,
  });
  await store.insertExecution(rec);
  const client: SandboxClient = {
    async create() {
      throw new Error("create not expected");
    },
    async list() {
      return { items: [], nextCursor: null };
    },
    async connect(id) {
      throw new SandboxNotFoundError(id);
    },
  };
  const svc = new BrokerService({ config, profiles, store, client });
  try {
    await svc.reconcileShard(rec.execution_id, shA.shard_key);
    const after = await svc.getExecution(rec.execution_id);
    const attempt = after.shards[0]!.attempts[0]!;
    assert.equal(attempt.state, "infrastructure_failed");
    assert.equal(attempt.retryable, true);
    assert.equal(attempt.provision_intent?.state, "destroyed", "terminal transition must close open/bound provision_intent even with provenance null");
  } finally {
    await safeClose(svc);
  }
});

test("R2-2: two open unlabeled intents never adopt the same single remote VM", async () => {
  const s1 = await makeSeed(1);
  const s2 = await makeSeed(1);
  const recB = structuredClone(s2.rec);
  const recA = s1.rec;
  recB.execution_id = "exec_second_double_adopt";
  recB.run_id = "66666666-6666-4666-8666-666666666666";
  recB.idempotency_key = "double-adopt-b-0001";
  recB.shards[0]!.attempts[0]!.idempotency_key = "idem-double-adopt-b-0001";
  const store = s1.store;
  for (const rec of [recA, recB]) {
    const sh = rec.shards[0]!;
    sh.state = "unknown";
    sh.outcome = "unknown";
    const a = sh.attempts[0]!;
    a.state = "unknown";
    a.outcome = "unknown";
    a.sandbox_id = null;
    a.provision_intent = mkIntent({
      intentId: `intent_${rec.execution_id}`,
      executionId: rec.execution_id,
      shardKey: sh.shard_key,
      attempt: 1,
      idempotencyKey: a.idempotency_key,
      sessionName: a.session_name!,
      image: s1.image,
      createdAtMs: Date.now() - 1_000,
    });
    await store.insertExecution(rec);
  }
  let vmDestroyed = false;
  const client: SandboxClient = {
    async create() {
      throw new Error("create not expected");
    },
    async list() {
      const item = remoteInfo("sbx_single_unlabeled", Date.now(), s1.image);
      item.status = vmDestroyed ? "DESTROYED" : "RUNNING";
      return { items: [item], nextCursor: null };
    },
    async connect(id) {
      if (vmDestroyed) throw new SandboxNotFoundError(id);
      return stubHandle(id, {
        async destroy() {
          vmDestroyed = true;
        },
      });
    },
  };
  const svc = new BrokerService({ config: s1.config, profiles: s1.profiles, store, client });
  try {
    const result = await svc.reconcile({ instance_id: s1.config.instanceId, include_orphans: true });
    const afterA = await svc.getExecution(recA.execution_id);
    const afterB = await svc.getExecution(recB.execution_id);
    const aSid = afterA.shards[0]!.attempts[0]!.sandbox_id;
    const bSid = afterB.shards[0]!.attempts[0]!.sandbox_id;
    assert.equal([aSid, bSid].filter((id) => id === "sbx_single_unlabeled").length, 1, "at most one attempt may bind the single visible VM");
    assert.equal(result.adopted_sandboxes.filter((x) => x.sandbox_id === "sbx_single_unlabeled").length, 1);
  } finally {
    await safeClose(svc);
  }
});

test("R2-1: scoped REST /v1/reconcile and SPI /execution/reconcile never destroy other run's live VM", async () => {
  const client = new FakeRailwayClient({ defaultDelayMs: 1_500 });
  const harness = await createHarness({ client, configOverrides: { killGraceMs: 30 } });
  const server = createBrokerServer({ service: harness.service });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const headers = { authorization: `Bearer ${SERVICE_TOKEN}`, "content-type": "application/json" };
  try {
    const golden = await loadGoldenRunSpec();
    const specA = structuredClone(golden);
    const specB = structuredClone(golden);
    specA.idempotency_key = "r2-1-run-a-0001";
    specB.idempotency_key = "r2-1-run-b-0001";
    specB.run_id = "77777777-7777-4777-8777-777777777777";
    const reqA = buildStartRequest(specA, { profileId: "unit-python" });
    const reqB = buildStartRequest(specB, { profileId: "unit-python" });
    const a = await harness.service.startExecution(reqA);
    const b = await harness.service.startExecution(reqB);
    const deadline = Date.now() + 5_000;
    while (Date.now() < deadline) {
      const ea = await harness.service.getExecution(a.execution.execution_id);
      const eb = await harness.service.getExecution(b.execution.execution_id);
      if (ea.shards[0]?.state === "running" && eb.shards[0]?.state === "running" && ea.shards[0]?.attempts[0]?.sandbox_id && eb.shards[0]?.attempts[0]?.sandbox_id) break;
      await sleep(10);
    }
    const beforeB = await harness.service.getExecution(b.execution.execution_id);
    const bVmId = beforeB.shards[0]!.attempts[0]!.sandbox_id!;
    assert.ok(bVmId, "run B must have bound sandbox_id");

    const restRes = await fetch(`${base}/v1/reconcile`, {
      method: "POST",
      headers,
      body: JSON.stringify({ instance_id: INSTANCE_ID, execution_id: a.execution.execution_id }),
    });
    assert.equal(restRes.status, 200);
    const restBody = (await restRes.json()) as { destroyed_orphans: string[] };
    const bAfterRest = await harness.service.getExecution(b.execution.execution_id);
    assert.equal(bAfterRest.shards[0]!.attempts[0]!.provenance?.destroyed, false, "REST scoped reconcile of A must not mark B's VM destroyed");
    assert.equal(restBody.destroyed_orphans.includes(bVmId), false, "B's VM must not be listed in destroyed_orphans");

    const spiRes = await fetch(`${base}/execution/reconcile`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        contract_version: "1.1.0",
        identity: {
          instance_id: INSTANCE_ID,
          run_id: specA.run_id,
          attempt: 1,
          idempotency_key: specA.idempotency_key,
          request_sha256: harness.service.compile(reqA).run_spec_sha256,
        },
        provider_handle: a.execution.execution_id,
        reason: "operator reconcile A only",
      }),
    });
    assert.equal(spiRes.status, 200);
    await spiRes.text();
    const bAfterSpi = await harness.service.getExecution(b.execution.execution_id);
    assert.equal(bAfterSpi.shards[0]!.attempts[0]!.provenance?.destroyed, false, "SPI reconcile of A must not mark B's VM destroyed");
    const vmBRecord = harness.client.sandboxes.get(bVmId);
    assert.ok(vmBRecord && !vmBRecord.destroyed, "run B's live VM must still be alive after scoped reconciles of A");
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
    for (const id of (await harness.store.listExecutions()).map((e) => e.execution_id)) {
      await harness.service.cancelExecution(id, "test cleanup", 5).catch(() => undefined);
    }
    await harness.service.waitForIdle().catch(() => undefined);
    await harness.cleanup();
  }
});

test("RB-3: create RailwayConnectionError keeps unknown within grace, blocks attempt 2, cleans VM1 after reveal", async () => {
  const fake = new FakeRailwayClient({ defaultDelayMs: 10 });
  const config = makeTestConfig({ killGraceMs: 30 });
  const profiles = await loadTestProfiles(config);
  let createCalls = 0;
  let hideVm1 = true;
  let vm1Id: string | null = null;
  const wrapper: SandboxClient = {
    async create(opts) {
      createCalls += 1;
      if (createCalls === 1) {
        const h = await fake.create(opts);
        vm1Id = h.id;
        throw new RailwayConnectionError("simulated lost create response after sandboxCreate reached Railway");
      }
      return fake.create(opts);
    },
    async connect(id) {
      return fake.connect(id);
    },
    async list(opts) {
      if (hideVm1) return { items: [], nextCursor: null };
      const page = await fake.list(opts);
      return {
        items: page.items.map((item) => {
          const copy = { ...item };
          delete copy.labels;
          return copy;
        }),
        nextCursor: page.nextCursor,
      };
    },
  };
  const store = new StateStore();
  const svc = new BrokerService({ config, profiles, store, client: wrapper });
  try {
    await svc.init();
    const golden = await loadGoldenRunSpec();
    const started = await svc.startExecution(buildStartRequest(golden));
    await svc.waitForIdle();
    const after1 = await svc.getExecution(started.execution.execution_id);
    const a1 = after1.shards[0]!.attempts[0]!;
    assert.equal(a1.state, "unknown", `create connection error must remain unknown within grace, got ${a1.state}`);
    assert.equal(a1.outcome, "unknown");
    assert.equal(a1.retryable, false);
    assert.equal(a1.provision_intent?.state, "creating", "open creating intent must remain open within grace");
    assert.notEqual(after1.state, "terminal", "unknown attempt 1 must not be marked terminal");

    await assert.rejects(
      () => svc.startExecution(buildStartRequest(golden, { attempt: 2, previousExecutionId: started.execution.execution_id })),
      (err: unknown) => err instanceof BrokerError && err.code === "RETRY_NOT_PERMITTED",
    );
    assert.equal(vm1Id !== null, true);
    assert.equal(fake.stats.peakActiveSandboxes, 1, "attempt 2 must never run concurrently with unconfirmed attempt 1 VM");

    hideVm1 = false;
    await svc.reconcile({ instance_id: config.instanceId, include_orphans: true });
    await svc.waitForIdle();
    const final1 = await svc.getExecution(started.execution.execution_id);
    const fa1 = final1.shards[0]!.attempts[0]!;
    assert.notEqual(fa1.outcome, "unknown", "once VM1 visible, reconcile must resolve unknown attempt");
    assert.notEqual(fa1.outcome, "passed", "unstarted VM1 without result must never pass");
    const vm1Rec = fake.sandboxes.get(vm1Id!);
    assert.ok(vm1Rec && vm1Rec.destroyed, "adopted VM1 must be destroyed after reconcile cleanup");
    assert.equal(fake.stats.activeSandboxes, 0, "no VM may remain leaked after reconcile");
  } finally {
    hideVm1 = false;
    await safeClose(svc);
  }
});

test("RB-3: open creating intent respects grace then closes intent on past-grace no-match", async () => {
  const { store, rec, config, profiles, image } = await makeSeed(1);
  const sh = rec.shards[0]!;
  const a = sh.attempts[0]!;
  sh.state = "unknown";
  sh.outcome = "unknown";
  a.state = "unknown";
  a.outcome = "unknown";
  a.sandbox_id = null;
  a.provision_intent = mkIntent({
    intentId: "intent_grace_1",
    executionId: rec.execution_id,
    shardKey: sh.shard_key,
    attempt: 1,
    idempotencyKey: a.idempotency_key,
    sessionName: a.session_name!,
    image,
    createdAtMs: Date.now() - 100,
  });
  await store.insertExecution(rec);
  const client: SandboxClient = {
    async create() {
      throw new Error("create not expected");
    },
    async list() {
      return { items: [], nextCursor: null };
    },
    async connect(id) {
      throw new SandboxNotFoundError(id);
    },
  };
  const svc = new BrokerService({ config, profiles, store, client });
  try {
    await svc.reconcileShard(rec.execution_id, sh.shard_key);
    const within = await svc.getExecution(rec.execution_id);
    assert.equal(within.shards[0]!.attempts[0]!.state, "unknown", "creating intent within grace must stay unknown, never immediate infrastructure_failed");
    assert.equal(within.shards[0]!.attempts[0]!.provision_intent?.state, "creating");

    await store.updateExecution(rec.execution_id, (draft) => {
      const pi = draft.shards[0]!.attempts[0]!.provision_intent!;
      pi.created_at = new Date(Date.now() - 40_000).toISOString();
    });
    await svc.reconcileShard(rec.execution_id, sh.shard_key);
    const past = await svc.getExecution(rec.execution_id);
    const pastA = past.shards[0]!.attempts[0]!;
    assert.equal(pastA.state, "infrastructure_failed", `past-grace authoritative no-match must fail retryably, got ${pastA.state}`);
    assert.equal(pastA.outcome, "infrastructure_failed");
    assert.equal(pastA.retryable, true);
    assert.equal(pastA.provision_intent?.state, "destroyed", "past-grace terminal no-match must close provision_intent");
  } finally {
    await safeClose(svc);
  }
});

test("RB-3 / B2: pre-create intended intents and never-provisioned queued intents recover retryable immediately with closed intent", async () => {
  for (const viaInit of [true, false]) {
    const { store, rec, config, profiles, image } = await makeSeed(2);
    for (const [idx, mode] of (["null-intent", "intended"] as const).entries()) {
      const sh = rec.shards[idx]!;
      const a = sh.attempts[0]!;
      sh.state = "queued";
      sh.outcome = null;
      a.state = "queued";
      a.outcome = null;
      a.sandbox_id = null;
      a.provision_intent =
        mode === "null-intent"
          ? null
          : mkIntent({
              intentId: `intent_intended_${idx}`,
              executionId: rec.execution_id,
              shardKey: sh.shard_key,
              attempt: 1,
              idempotencyKey: a.idempotency_key,
              sessionName: a.session_name!,
              image,
              createdAtMs: Date.now() - 50,
              state: "intended",
            });
    }
    await store.insertExecution(rec);
    const client: SandboxClient = {
      async create() {
        throw new Error("never-provisioned intent must not call create");
      },
      async list() {
        return { items: [], nextCursor: null };
      },
      async connect(id) {
        throw new SandboxNotFoundError(id);
      },
    };
    const svc = new BrokerService({ config, profiles, store, client });
    try {
      if (viaInit) {
        await svc.init();
      } else {
        for (const shard of rec.shards) {
          await svc.reconcileShard(rec.execution_id, shard.shard_key);
        }
      }
      const after = await svc.getExecution(rec.execution_id);
      for (let i = 0; i < 2; i += 1) {
        const att = after.shards[i]!.attempts[0]!;
        assert.equal(att.outcome, "infrastructure_failed", `viaInit=${viaInit} shard ${i} pre-create must be retryable infrastructure_failed`);
        assert.equal(att.retryable, true);
      }
      assert.equal(
        after.shards[1]!.attempts[0]!.provision_intent?.state,
        "destroyed",
        `viaInit=${viaInit} terminal intended attempt must close provision_intent`,
      );
    } finally {
      await safeClose(svc);
    }
  }
});

test("RB-4: concurrent reconcileShard + reconcile + HTTP SPI reconcile coalesce single-flight and preserve passed", async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-r4-race-"));
  const statePath = path.join(tmp, "state.json");
  const harness = await createHarness({ durable: true, statePath });
  const server = createBrokerServer({ service: harness.service });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  try {
    const { rec, image } = await makeSeed(1);
    const sh = rec.shards[0]!;
    const a = sh.attempts[0]!;
    rec.state = "reconciling";
    rec.outcome = "unknown";
    sh.state = "unknown";
    sh.outcome = "unknown";
    a.state = "unknown";
    a.outcome = "unknown";
    a.sandbox_id = "sbx_race_vm";
    a.session_name = "sess_race";
    a.provision_intent = mkIntent({
      intentId: "intent_race_vm",
      executionId: rec.execution_id,
      shardKey: sh.shard_key,
      attempt: 1,
      idempotencyKey: a.idempotency_key,
      sessionName: "sess_race",
      image,
      createdAtMs: Date.now() - 1_000,
      state: "bound",
    });
    a.provenance = mkProvenance("sbx_race_vm", image, false);
    await harness.store.insertExecution(rec);

    let connectCalls = 0;
    let destroyCalls = 0;
    let vmDestroyed = false;
    const files: Record<string, string> = {
      "/qaas/evidence/result.json": JSON.stringify({ schema_version: "1.0.0", exit_code: 0, uid: 10001, gid: 10001 }),
      "/qaas/evidence/junit.xml": '<testsuites tests="1" failures="0"/>',
      "/qaas/evidence/stdout.log": "ok",
      "/qaas/evidence/egress-denials.json": JSON.stringify({ count: 0 }),
      "/etc/qaas/egress-proof.json": JSON.stringify({ policy_sha256: "sha256:" + "a".repeat(64), default_policy: "drop", nft_active: 1 }),
    };
    const origConnect = harness.client.connect.bind(harness.client);
    harness.client.connect = async (id: string): Promise<SandboxHandleLike> => {
      if (id !== "sbx_race_vm") return origConnect(id);
      const callNo = ++connectCalls;
      await sleep(callNo === 1 ? 2 : 60);
      if (vmDestroyed) throw new SandboxNotFoundError(id);
      return stubHandle(id, {
        async statFile(p) {
          if (p in files) {
            return { name: path.posix.basename(p), size: Buffer.byteLength(files[p]!), mode: 0o100600, isDir: false, modTime: "2026-12-18T00:00:00Z" };
          }
          throw new Error(`not found ${p}`);
        },
        async readFileText(p) {
          if (p in files) return files[p]!;
          throw new Error(`not found ${p}`);
        },
        async readFileStream(p, opts) {
          if (!(p in files)) throw new Error(`not found ${p}`);
          const max = opts?.maxBytes ?? 65536;
          const bytes = Buffer.from(files[p]!, "utf8").subarray(0, max + 1);
          return new ReadableStream({
            start(c) {
              if (bytes.byteLength > 0) c.enqueue(new Uint8Array(bytes));
              c.close();
            },
          });
        },
        async destroy() {
          destroyCalls += 1;
          vmDestroyed = true;
        },
      });
    };

    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const httpP = fetch(`${base}/execution/reconcile`, {
      method: "POST",
      headers: { authorization: `Bearer ${SERVICE_TOKEN}`, "content-type": "application/json" },
      body: JSON.stringify({
        contract_version: "1.1.0",
        identity: {
          instance_id: INSTANCE_ID,
          run_id: rec.run_id,
          attempt: 1,
          idempotency_key: rec.idempotency_key,
          request_sha256: rec.run_spec_sha256,
        },
        provider_handle: rec.execution_id,
        reason: "race reconcile",
      }),
    }).then((r) => r.text());

    await Promise.all([
      ...Array.from({ length: 12 }, () => harness.service.reconcileShard(rec.execution_id, sh.shard_key)),
      harness.service.reconcile({ instance_id: INSTANCE_ID, execution_id: rec.execution_id, include_orphans: false }),
      httpP,
    ]);
    const after = await harness.service.getExecution(rec.execution_id);
    assert.equal(after.shards[0]!.attempts[0]!.outcome, "passed", `recovered passed must not be clobbered, got ${after.shards[0]!.attempts[0]!.outcome} (${after.shards[0]!.attempts[0]!.message})`);
    assert.equal(after.shards[0]!.attempts[0]!.state, "passed");
    assert.equal(connectCalls, 1, `concurrent reconcileShard callers must coalesce to 1 connect, got ${connectCalls}`);
    assert.equal(destroyCalls, 1, "VM must be destroyed at most once after shared reconcile");

    await harness.service.reconcileShard(rec.execution_id, sh.shard_key);
    const again = await harness.service.getExecution(rec.execution_id);
    assert.equal(again.shards[0]!.attempts[0]!.outcome, "passed", "subsequent reconcileShard after terminal must not clobber passed");
    assert.equal(connectCalls, 1, "terminal reconcileShard must early-return before connect");
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
    await harness.cleanup();
    await rm(tmp, { recursive: true, force: true });
  }
});

test("RB-4: reconcileShard early-returns on terminal attempt even when connect would fail (unknown branch)", async () => {
  const { store, rec, config, profiles, image } = await makeSeed(1);
  const sh = rec.shards[0]!;
  const a = sh.attempts[0]!;
  sh.state = "passed";
  sh.outcome = "passed";
  a.state = "passed";
  a.outcome = "passed";
  a.exit_code = 0;
  a.sandbox_id = "sbx_term_passed";
  a.provenance = mkProvenance("sbx_term_passed", image, true);
  await store.insertExecution(rec);
  let connectCalls = 0;
  const client: SandboxClient = {
    async create() {
      throw new Error("create not expected");
    },
    async list() {
      return { items: [], nextCursor: null };
    },
    async connect() {
      connectCalls += 1;
      throw new RailwayConnectionError("simulated transport error on lagging reconciler");
    },
  };
  const svc = new BrokerService({ config, profiles, store, client });
  try {
    await svc.reconcileShard(rec.execution_id, sh.shard_key);
    const after = await svc.getExecution(rec.execution_id);
    assert.equal(after.shards[0]!.state, "passed");
    assert.equal(after.shards[0]!.attempts[0]!.state, "passed");
    assert.equal(after.shards[0]!.attempts[0]!.outcome, "passed");
    assert.equal(connectCalls, 0);
  } finally {
    await safeClose(svc);
  }
});

test("RB-2: cancelExecution aborts in-memory controller before revokeForExecution so runner never starts after durable cancel", async () => {
  const harness = await createHarness({ configOverrides: { killGraceMs: 20 } });
  const revokeParked = deferred();
  const releaseRevoke = deferred();
  let firstRevoke = true;
  let triggered = false;
  let cancelPromise: Promise<unknown> | null = null;
  let runnerExecCalls = 0;
  const origRevoke = harness.service.credentials.revokeForExecution.bind(harness.service.credentials);
  const origUpdate = harness.store.updateExecution.bind(harness.store);
  const origGet = harness.store.getExecution.bind(harness.store);
  const origExec = harness.client._exec.bind(harness.client);

  harness.service.credentials.revokeForExecution = async (id: string) => {
    if (firstRevoke) {
      firstRevoke = false;
      revokeParked.resolve();
      await releaseRevoke.promise;
      return 0;
    }
    return origRevoke(id);
  };
  harness.store.updateExecution = async (id, mutator) => {
    const rec = await origUpdate(id, mutator);
    if (!triggered && rec.shards.some((s) => s.state === "running")) {
      triggered = true;
      cancelPromise = harness.service.cancelExecution(id, "cancel racing before runner exec", 10);
      await revokeParked.promise;
    }
    return rec;
  };
  harness.client._exec = ((record: FakeSandboxRecord, command: string, options: ExecOptions) => {
    if (command.includes("# qaas-runner-exec-v1")) runnerExecCalls += 1;
    return origExec(record, command, options);
  }) as unknown as FakeRailwayClient["_exec"];

  try {
    const golden = await loadGoldenRunSpec();
    harness.client.enqueueScenario({ kind: "pass", finishAfterMs: 200 });
    const started = await harness.service.startExecution(buildStartRequest(golden));
    for (let i = 0; i < 100 && !triggered; i += 1) await sleep(5);
    assert.ok(triggered, "shard must have reached running transition");
    await sleep(30);
    const durable = (await origGet(started.execution.execution_id))?.cancellation_requested === true;
    assert.equal(durable, true, "durable cancellation_requested must be committed while revoke parked");
    assert.equal(runnerExecCalls, 0, "runner exec must never start after durable cancellation while cancelExecution parked before returning");
    releaseRevoke.resolve();
    await withTimeout(cancelPromise ?? Promise.resolve(), 2000);
    const final = await waitForTerminal(harness.service, started.execution.execution_id);
    assert.equal(final.outcome, "cancelled");
    const vm = [...harness.client.sandboxes.values()][0];
    assert.ok(vm?.destroyed, "VM must be destroyed after cancellation");
    await harness.service.waitForIdle();
    assert.equal(harness.service.capacity.activeCount, 0);
  } finally {
    releaseRevoke.resolve();
    await harness.cleanup();
  }
});

test("R2-3: runner handle resolving exit 0 after cancel finalizes cancelled (not passed)", async () => {
  const harness = await createHarness({ configOverrides: { killGraceMs: 15 } });
  const origExec = harness.client._exec.bind(harness.client);
  harness.client._exec = ((record: FakeSandboxRecord, command: string, options: ExecOptions): ExecHandleLike => {
    if (command.includes("# qaas-runner-exec-v1")) {
      const inner = origExec(record, command, options);
      const p = sleep(25).then(async () => {
        harness.client._writeFile(record, "/qaas/out/result.json", JSON.stringify({ schema_version: "1.0.0", exit_code: 0, uid: 10001, gid: 10001 }));
        harness.client._stageEvidence(record);
        return { exitCode: 0, stdout: "ok", stderr: "", truncated: false, timedOut: false } satisfies ExecResult;
      });
      void inner.catch(() => undefined);
      return new TestExecHandle({
        promise: p,
        sessionName: inner.sessionName,
        kill: (sig) => inner.kill(sig),
        detach: () => inner.detach(),
      });
    }
    return origExec(record, command, options);
  }) as unknown as FakeRailwayClient["_exec"];
  try {
    const golden = await loadGoldenRunSpec();
    const started = await harness.service.startExecution(buildStartRequest(golden));
    for (let i = 0; i < 100; i += 1) {
      const snap = await harness.service.getExecution(started.execution.execution_id);
      if (snap.shards[0]?.state === "running" && harness.client.stats.execCommands.some((c) => c.includes("# qaas-runner-exec-v1"))) break;
      await sleep(5);
    }
    await harness.service.cancelExecution(started.execution.execution_id, "cancel with trap exit 0", 5);
    const final = await waitForTerminal(harness.service, started.execution.execution_id);
    await harness.service.waitForIdle();
    assert.equal(final.cancellation_requested, true);
    assert.equal(final.outcome, "cancelled", `acknowledged cancellation with exit 0 must be cancelled, got ${final.outcome}`);
  } finally {
    await harness.cleanup();
  }
});

test("RB-1 / R2-3: real-client runner exit 143 and exit 0 on TERM finalize cancelled via BrokerService", async () => {
  for (const exitCode of [143, 0]) {
    const harness = await createHarness({ configOverrides: { killGraceMs: 30 } });
    const runnerStarted = deferred();
    class RunnerWS {
      static readonly OPEN = 1;
      readyState = 0;
      binaryType = "arraybuffer";
      onopen: (() => void) | null = null;
      onmessage: ((ev: { data: unknown }) => void) | null = null;
      onclose: ((ev: { code: number; reason: string }) => void) | null = null;
      onerror: (() => void) | null = null;
      constructor() {
        queueMicrotask(() => {
          this.readyState = 1;
          this.onopen?.();
        });
      }
      send(raw: string) {
        const frame = JSON.parse(raw) as { type: string };
        if (frame.type === "exec_hello") {
          queueMicrotask(() => this.onmessage?.({ data: JSON.stringify({ type: "exec_capabilities" }) }));
        } else if (frame.type === "init_exec") {
          queueMicrotask(() => {
            this.onmessage?.({ data: JSON.stringify({ type: "exec_started" }) });
            runnerStarted.resolve();
          });
        } else if (frame.type === "signal") {
          const rec = [...harness.client.sandboxes.values()][0];
          if (rec) {
            harness.client._writeFile(rec, "/qaas/out/result.json", JSON.stringify({ schema_version: "1.0.0", exit_code: exitCode, uid: 10001, gid: 10001 }));
            harness.client._writeFile(rec, "/qaas/out/stdout.log", "runner output\n");
            harness.client._writeFile(rec, "/qaas/out/junit.xml", '<testsuites tests="1" failures="0"/>');
            harness.client._stageEvidence(rec);
          }
          queueMicrotask(() => this.onmessage?.({ data: JSON.stringify({ type: "exit", data: { exit_code: exitCode } }) }));
        }
      }
      close() {
        if (this.readyState === 3) return;
        this.readyState = 3;
        queueMicrotask(() => this.onclose?.({ code: 1000, reason: "" }));
      }
    }
    const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body ?? "{}")) as { query: string };
      if (body.query.includes("RailwayGenerateShellToken")) return Response.json({ data: { generateShellToken: "jwt" } });
      if (body.query.includes("RailwaySandbox(")) {
        return Response.json({ data: { sandbox: { id: "sbx_real_exec", status: "RUNNING", networkIsolation: "ISOLATED", environmentId: "env-1", region: "us-west1", createdAt: new Date().toISOString(), image: IMAGE } } });
      }
      throw new Error("unexpected query");
    }) as typeof fetch;
    const realClient = new RealRailwayClient({
      token: "rw_valid_project_token_123456",
      environmentId: "env-1",
      fetchImpl,
      webSocketImpl: RunnerWS as unknown as typeof WebSocket,
      killGraceMs: 30,
      execSettleTimeoutMs: 50,
    });
    try {
      const realHandle = await realClient.connect("sbx_real_exec");
      const origCreate = harness.client.create.bind(harness.client);
      harness.client.create = async (opts) => {
        const inner = await origCreate(opts);
        return new Proxy(inner, {
          get(target, prop, receiver) {
            if (prop === "exec") {
              return (cmd: string, o?: ExecOptions) =>
                String(cmd).includes("# qaas-runner-exec-v1") ? realHandle.exec(cmd, o) : target.exec(cmd, o);
            }
            const v = Reflect.get(target, prop, target) as unknown;
            return typeof v === "function" ? (v as (...args: unknown[]) => unknown).bind(target) : v;
          },
        });
      };
      const golden = await loadGoldenRunSpec();
      const started = await harness.service.startExecution(buildStartRequest(golden));
      await withTimeout(runnerStarted.promise, 3000);
      await harness.service.cancelExecution(started.execution.execution_id, "operator cancel during real runner", 10);
      const final = await waitForTerminal(harness.service, started.execution.execution_id);
      await harness.service.waitForIdle();
      assert.equal(final.cancellation_requested, true);
      assert.equal(final.outcome, "cancelled", `real-client exit ${exitCode} after cancel must classify cancelled, got ${final.outcome}`);
    } finally {
      await harness.cleanup();
    }
  }
});

test("R2-4: real-client cancel during runner _mint sends no init_exec after cancel returns", async () => {
  const harness = await createHarness({ configOverrides: { killGraceMs: 20 } });
  const mintEntered = deferred();
  const releaseMint = deferred();
  let runnerInitSent = false;
  class MintRunnerWS {
    static readonly OPEN = 1;
    readyState = 0;
    binaryType = "arraybuffer";
    onopen: (() => void) | null = null;
    onmessage: ((ev: { data: unknown }) => void) | null = null;
    onclose: ((ev: { code: number; reason: string }) => void) | null = null;
    onerror: (() => void) | null = null;
    constructor() {
      queueMicrotask(() => {
        this.readyState = 1;
        this.onopen?.();
      });
    }
    send(raw: string) {
      const frame = JSON.parse(raw) as { type: string };
      if (frame.type === "exec_hello") {
        queueMicrotask(() => this.onmessage?.({ data: JSON.stringify({ type: "exec_capabilities" }) }));
      } else if (frame.type === "init_exec") {
        runnerInitSent = true;
        queueMicrotask(() => {
          this.onmessage?.({ data: JSON.stringify({ type: "exec_started" }) });
          this.onmessage?.({ data: JSON.stringify({ type: "exit", data: { exit_code: 0 } }) });
        });
      }
    }
    close() {
      if (this.readyState === 3) return;
      this.readyState = 3;
      queueMicrotask(() => this.onclose?.({ code: 1000, reason: "" }));
    }
  }
  const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as { query: string };
    if (body.query.includes("RailwayGenerateShellToken")) {
      mintEntered.resolve();
      await releaseMint.promise;
      return Response.json({ data: { generateShellToken: "jwt" } });
    }
    if (body.query.includes("RailwaySandbox(")) {
      return Response.json({ data: { sandbox: { id: "sbx_mint_e2e", status: "RUNNING", networkIsolation: "ISOLATED", environmentId: "env-1", region: "us-west1", createdAt: new Date().toISOString(), image: IMAGE } } });
    }
    throw new Error("unexpected query");
  }) as typeof fetch;
  const realClient = new RealRailwayClient({
    token: "rw_valid_project_token_123456",
    environmentId: "env-1",
    fetchImpl,
    webSocketImpl: MintRunnerWS as unknown as typeof WebSocket,
    killGraceMs: 20,
    execSettleTimeoutMs: 30,
  });
  try {
    const realHandle = await realClient.connect("sbx_mint_e2e");
    const origCreate = harness.client.create.bind(harness.client);
    harness.client.create = async (opts) => {
      const inner = await origCreate(opts);
      return new Proxy(inner, {
        get(target, prop, receiver) {
          if (prop === "exec") {
            return (cmd: string, o?: ExecOptions) =>
              String(cmd).includes("# qaas-runner-exec-v1") ? realHandle.exec(cmd, o) : target.exec(cmd, o);
          }
          const v = Reflect.get(target, prop, target) as unknown;
          return typeof v === "function" ? (v as (...args: unknown[]) => unknown).bind(target) : v;
        },
      });
    };
    const golden = await loadGoldenRunSpec();
    const started = await harness.service.startExecution(buildStartRequest(golden));
    await withTimeout(mintEntered.promise, 3000);
    const cancelled = await harness.service.cancelExecution(started.execution.execution_id, "cancel during runner mint", 10);
    assert.equal(cancelled.cancellation_requested, true);
    releaseMint.resolve();
    const final = await waitForTerminal(harness.service, started.execution.execution_id);
    await harness.service.waitForIdle();
    assert.equal(runnerInitSent, false, "runner init_exec must never be sent after cancelExecution returned");
    assert.equal(final.outcome, "cancelled");
    const vm = [...harness.client.sandboxes.values()][0];
    assert.ok(vm?.destroyed, "VM must be destroyed after cancel during mint");
  } finally {
    releaseMint.resolve();
    await harness.cleanup();
  }
});

test("R2-4: create abort before response and after response never start runner and never leak created VM", async () => {
  const config = makeTestConfig({ killGraceMs: 20 });
  const profiles = await loadTestProfiles(config);

  // Scenario A: pre-response abort during sandboxCreate fetch.
  let sawFetchSignal: unknown = null;
  let createFetchStarted = false;
  let releaseFetchA!: () => void;
  const gateA = new Promise<void>((r) => { releaseFetchA = r; });
  const serverVmsA = new Set<string>();
  const fetchA = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as { query: string };
    if (body.query.includes("RailwaySandboxCreate")) {
      createFetchStarted = true;
      sawFetchSignal = init?.signal ?? null;
      serverVmsA.add("sbx_pre_A");
      return new Promise<Response>((resolve) => {
        init?.signal?.addEventListener("abort", () => {
          // Server already created VM but response never reaches broker.
          void gateA;
        });
        void gateA.then(() => resolve(Response.json({ data: { sandboxCreate: { ...rawSandboxA("sbx_pre_A") } } })));
      });
    }
    if (body.query.includes("RailwaySandboxDestroy")) return Response.json({ data: { sandboxDestroy: true } });
    if (body.query.includes("RailwaySandbox(")) return Response.json({ data: { sandbox: { ...rawSandboxA("sbx_pre_A") } } });
    throw new Error("unexpected query");
  }) as typeof fetch;
  const realA = new RealRailwayClient({
    token: "rw_valid_project_token_123456",
    environmentId: "env-1",
    fetchImpl: fetchA,
    webSocketImpl: class {} as unknown as typeof WebSocket,
    readinessTimeoutMs: 1000,
  });
  const fakeA = new FakeRailwayClient();
  const clientA: SandboxClient = {
    create: (opts) => realA.create(opts),
    connect: (id) => fakeA.connect(id),
    list: async (opts) => fakeA.list(opts),
  };
  const svcA = new BrokerService({ config, profiles, store: new StateStore(), client: clientA });
  const gateTimerA = setTimeout(() => releaseFetchA(), 200);
  try {
    await svcA.init();
    const golden = await loadGoldenRunSpec();
    const started = await svcA.startExecution(buildStartRequest(golden));
    for (let i = 0; i < 100 && !createFetchStarted; i += 1) await sleep(5);
    assert.ok(createFetchStarted, "sandboxCreate fetch must start");
    await svcA.cancelExecution(started.execution.execution_id, "abort before create response", 10);
    const finalA = await withTimeout(waitForTerminal(svcA, started.execution.execution_id, 1500), 2000);
    assert.equal(sawFetchSignal instanceof AbortSignal, true, "sandboxCreate fetch must receive AbortSignal");
    assert.equal(finalA.settled, true, "attempt must finalize after abort before create response");
    assert.equal((finalA.value as ExecutionRecord)?.outcome, "cancelled");
  } finally {
    clearTimeout(gateTimerA);
    releaseFetchA();
    await safeClose(svcA);
    void serverVmsA;
  }

  // Scenario B: abort after sandboxCreate returned PENDING; VM must be returned by create and destroyed.
  let destroyedB = false;
  const bootstrapCallsB: string[] = [];
  const fetchB = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as { query: string };
    if (body.query.includes("RailwaySandboxCreate")) {
      return Response.json({ data: { sandboxCreate: { ...rawSandboxA("sbx_post_B"), status: "PENDING" } } });
    }
    if (body.query.includes("RailwaySandboxDestroy")) {
      destroyedB = true;
      return Response.json({ data: { sandboxDestroy: true } });
    }
    if (body.query.includes("RailwaySandbox(")) {
      return Response.json({ data: { sandbox: { ...rawSandboxA("sbx_post_B"), status: destroyedB ? "DESTROYED" : "PENDING" } } });
    }
    throw new Error("unexpected query");
  }) as typeof fetch;
  const realB = new RealRailwayClient({
    token: "rw_valid_project_token_123456",
    environmentId: "env-1",
    fetchImpl: fetchB,
    webSocketImpl: class {} as unknown as typeof WebSocket,
    destroyPollMs: 5,
    destroyTimeoutMs: 500,
    readinessTimeoutMs: 10_000,
  });
  const fakeB = new FakeRailwayClient();
  const clientB: SandboxClient = {
    async create(opts) {
      const handle = await realB.create(opts);
      return new Proxy(handle, {
        get(target, prop, receiver) {
          if (prop === "exec") {
            return (cmd: string, o?: ExecOptions) => {
              bootstrapCallsB.push(String(cmd).slice(0, 40));
              return target.exec(cmd, o);
            };
          }
          const v = Reflect.get(target, prop, target) as unknown;
          return typeof v === "function" ? (v as (...args: unknown[]) => unknown).bind(target) : v;
        },
      });
    },
    connect: (id) => fakeB.connect(id),
    list: async (opts) => fakeB.list(opts),
  };
  const svcB = new BrokerService({ config, profiles, store: new StateStore(), client: clientB });
  try {
    await svcB.init();
    const golden = await loadGoldenRunSpec();
    const started = await svcB.startExecution(buildStartRequest(golden));
    await sleep(40);
    await svcB.cancelExecution(started.execution.execution_id, "abort after create response", 10);
    const finalB = await waitForTerminal(svcB, started.execution.execution_id, 3000);
    assert.equal(finalB.outcome, "cancelled");
    assert.equal(destroyedB, true, "VM created before abort must be destroyed even when readiness not complete");
    assert.equal(bootstrapCallsB.length, 0, "bootstrap must never start on cancelled create");
  } finally {
    await safeClose(svcB);
  }
});

function rawSandboxA(id: string) {
  return {
    id,
    status: "RUNNING",
    networkIsolation: "ISOLATED",
    environmentId: "env-1",
    region: "us-west1",
    idleTimeoutMinutes: 15,
    createdAt: new Date().toISOString(),
    image: IMAGE,
    failureReason: null,
  };
}

test("RB-2: cancelExecution aborts unlinked reattach controllers so reconcileShard settles promptly as cancelled", async () => {
  const { store, rec, config, profiles, image } = await makeSeed(1);
  const sh = rec.shards[0]!;
  const a = sh.attempts[0]!;
  sh.state = "running";
  sh.outcome = null;
  a.state = "running";
  a.outcome = null;
  a.sandbox_id = "sbx_reattach_1";
  a.session_name = "sess_reattach_r4";
  a.provision_intent = mkIntent({
    intentId: "intent_reattach_1",
    executionId: rec.execution_id,
    shardKey: sh.shard_key,
    attempt: 1,
    idempotencyKey: a.idempotency_key,
    sessionName: "sess_reattach_r4",
    image,
    createdAtMs: Date.now() - 1_000,
    state: "bound",
  });
  a.provenance = mkProvenance("sbx_reattach_1", image, false);
  await store.insertExecution(rec);

  let reattachCalled = false;
  let vmDestroyed = false;
  const client: SandboxClient = {
    async create() {
      throw new Error("create not expected");
    },
    async list() {
      return { items: [], nextCursor: null };
    },
    async connect(id) {
      return stubHandle(id, {
        async sessions() {
          return [{
            name: "sess_reattach_r4",
            kind: "EXEC",
            running: true,
            exitCode: null,
            exitedAt: null,
            attached: true,
            command: "# qaas-runner-exec-v1\npython -m pytest",
            createdAt: new Date().toISOString(),
          }];
        },
        reattach(_name: string, opts?: ExecOptions): ExecHandleLike {
          reattachCalled = true;
          const p = new Promise<ExecResult>((_resolve, reject) => {
            opts?.signal?.addEventListener("abort", () => reject(opts.signal?.reason), { once: true });
          });
          return new TestExecHandle({
            promise: p,
            kill: async () => true,
          });
        },
        async destroy() {
          vmDestroyed = true;
        },
      });
    },
  };
  const svc = new BrokerService({ config, profiles, store, client });
  try {
    const recP = svc.reconcileShard(rec.execution_id, sh.shard_key);
    recP.catch(() => undefined);
    for (let i = 0; i < 50 && !reattachCalled; i += 1) await sleep(5);
    assert.ok(reattachCalled, "reconcileShard must have entered reattach");
    await svc.cancelExecution(rec.execution_id, "operator cancel during reattach", 10);
    const settled = await withTimeout(recP, 600);
    assert.equal(settled.settled, true, "reconcileShard must settle promptly after cancelExecution aborts reattach controller");
    const after = await svc.getExecution(rec.execution_id);
    assert.equal(after.shards[0]!.attempts[0]!.outcome, "cancelled", `reattached cancelled shard must finalize cancelled, got ${after.shards[0]!.attempts[0]!.outcome}`);
    assert.equal(vmDestroyed, true, "reconciled sandbox must be destroyed after cancel");
  } finally {
    await safeClose(svc);
  }
});

test("R2-8: BrokerService.close() with wedged in-flight create or exec settles within bound and releases leases", async () => {
  // A: wedged create that ignores abort forever.
  {
    const tmp = await mkdtemp(path.join(tmpdir(), "qaas-r4-close-a-"));
    const statePath = path.join(tmp, "state.json");
    const config = makeTestConfig({ statePath, killGraceMs: 50 });
    const profiles = await loadTestProfiles(config);
    const store = new FileStateStore(statePath, { requireDedicatedMount: false });
    const hangClient: SandboxClient = {
      create: () => new Promise<SandboxHandleLike>(() => {}),
      connect: (id) => Promise.reject(new SandboxNotFoundError(id)),
      list: async () => ({ items: [], nextCursor: null }),
    };
    const svc = new BrokerService({ config, profiles, store, client: hangClient });
    await svc.init();
    const golden = await loadGoldenRunSpec();
    await svc.startExecution(buildStartRequest(golden));
    for (let i = 0; i < 100 && store && (await svc.getExecution((await store.listExecutions())[0]!.execution_id)).shards[0]!.state !== "provisioning"; i += 1) await sleep(5);
    const before = await svc.getExecution((await store.listExecutions())[0]!.execution_id);
    assert.equal(before.shards[0]!.state, "provisioning");
    const closeOut = await withTimeout(svc.close(), 1500);
    assert.equal(closeOut.settled, true, "close() must settle bounded even when create() never resolves");
    assert.equal(svc.capacity.activeCount, 0, "active capacity leases must be released after close()");
    assert.equal(svc.capacity.queuedCount, 0);
    await store.close().catch(() => undefined);
    await rm(tmp, { recursive: true, force: true });
  }

  // B: wedged pre-capabilities exec handle on bootstrap that ignores abort.
  {
    const tmp = await mkdtemp(path.join(tmpdir(), "qaas-r4-close-b-"));
    const statePath = path.join(tmp, "state.json");
    const config = makeTestConfig({ statePath, killGraceMs: 50 });
    const profiles = await loadTestProfiles(config);
    const store = new FileStateStore(statePath, { requireDedicatedMount: false });
    const baseFake = new FakeRailwayClient();
    const baseCreate = baseFake.create.bind(baseFake);
    const origExec = baseFake._exec.bind(baseFake);
    baseFake._exec = ((record: FakeSandboxRecord, command: string, options: ExecOptions): ExecHandleLike => {
      if (command.includes("# qaas-bootstrap-v1")) {
        return new TestExecHandle({
          promise: new Promise<ExecResult>(() => {}),
          kill: async () => true,
        });
      }
      return origExec(record, command, options);
    }) as unknown as FakeRailwayClient["_exec"];
    const svc = new BrokerService({ config, profiles, store, client: baseFake });
    await svc.init();
    const golden = await loadGoldenRunSpec();
    await svc.startExecution(buildStartRequest(golden));
    for (let i = 0; i < 100; i += 1) {
      const execs = (await store.listExecutions())[0];
      if (execs && (await svc.getExecution(execs.execution_id)).shards[0]!.state === "bootstrapping") break;
      await sleep(5);
    }
    const closeOut = await withTimeout(svc.close(), 1500);
    assert.equal(closeOut.settled, true, "close() must settle bounded with wedged bootstrap exec");
    assert.equal(svc.capacity.activeCount, 0, "active leases released after close() on wedged exec");
    assert.equal(svc.capacity.queuedCount, 0);
    void baseCreate;
    await store.close().catch(() => undefined);
    await rm(tmp, { recursive: true, force: true });
  }
});

test("Timeout classification: ExecInterruptedError with timedOut=true classifies infrastructure_failed (retryable) and destroys VM", async () => {
  const harness = await createHarness({ configOverrides: { killGraceMs: 20 } });
  const origExec = harness.client._exec.bind(harness.client);
  harness.client._exec = ((record: FakeSandboxRecord, command: string, options: ExecOptions): ExecHandleLike => {
    if (command.includes("# qaas-runner-exec-v1")) {
      const rejected = Promise.reject(new ExecInterruptedError("Exec did not settle after TERM/KILL (timeout)", { timedOut: true })) as unknown as ExecHandleLike;
      rejected.catch(() => undefined);
      return Object.assign(rejected, {
        sessionName: Promise.resolve("sess_timeout_exec"),
        kill: async () => true,
        detach: async () => "sess_timeout_exec",
      });
    }
    return origExec(record, command, options);
  }) as unknown as FakeRailwayClient["_exec"];
  try {
    const golden = await loadGoldenRunSpec();
    const started = await harness.service.startExecution(buildStartRequest(golden));
    const final = await waitForTerminal(harness.service, started.execution.execution_id, 5000);
    await harness.service.waitForIdle();
    const attempt = final.shards[0]!.attempts[0]!;
    assert.equal(attempt.outcome, "infrastructure_failed", `timed-out interrupted exec must be infrastructure_failed, got ${attempt.outcome}`);
    assert.equal(attempt.retryable, true);
    assert.equal(attempt.timed_out, true);
    const vm = [...harness.client.sandboxes.values()][0];
    assert.ok(vm?.destroyed, "timed-out VM must be destroyed, not leaked");
  } finally {
    await harness.cleanup();
  }
});

test("RNB-4: idempotency duplicate rejects shard parameter overrides and shard_keys mismatch with 409", async () => {
  const harness = await createHarness({ configOverrides: { maxConcurrency: 4, maxInstanceConcurrency: 4, maxSourceConcurrency: 4 } });
  const server = createBrokerServer({ service: harness.service });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const headers = { authorization: `Bearer ${SERVICE_TOKEN}`, "content-type": "application/json" };
  try {
    const golden = await loadGoldenRunSpec();
    golden.resources.max_concurrent_shards = 2;
    const req1 = buildStartRequest(golden, {
      shards: [
        { ordinal: 1, total: 2, parameters: { suite_path: "tests/unit_a" } },
        { ordinal: 2, total: 2, parameters: { suite_path: "tests/unit_a" } },
      ],
    });
    const r1 = await harness.service.startExecution(req1);
    assert.equal(r1.duplicate, false);
    const rSame = await harness.service.startExecution(structuredClone(req1));
    assert.equal(rSame.duplicate, true);
    assert.equal(rSame.execution.execution_id, r1.execution.execution_id);

    const req2 = buildStartRequest(golden, {
      shards: [
        { ordinal: 1, total: 2, parameters: { suite_path: "tests/unit_b" } },
        { ordinal: 2, total: 2, parameters: { suite_path: "tests/unit_b" } },
      ],
    });
    await assert.rejects(
      () => harness.service.startExecution(req2),
      (err: unknown) => err instanceof BrokerError && err.code === "IDEMPOTENCY_CONFLICT" && err.status === 409,
    );
    const httpRes = await fetch(`${base}/v1/executions`, { method: "POST", headers, body: JSON.stringify(req2) });
    assert.equal(httpRes.status, 409, `REST override replay must return 409, got ${httpRes.status}`);
    const httpErr = (await httpRes.json()) as { error?: { code?: string } };
    assert.equal(httpErr.error?.code, "IDEMPOTENCY_CONFLICT");

    const goldenSpi = structuredClone(golden);
    goldenSpi.idempotency_key = "r4-spi-idem-0001";
    goldenSpi.run_id = "99999999-9999-4999-8999-999999999999";
    const spi1 = { run_spec: goldenSpi, attempt: 1, shard_keys: ["1/2", "2/2"] };
    const spi1Started = await harness.service.startExecution(spi1);
    assert.ok(spi1Started.execution.execution_id);
    await assert.rejects(
      () => harness.service.startExecution({ run_spec: goldenSpi, attempt: 1, shard_keys: ["1/1"] }),
      (err: unknown) => err instanceof BrokerError && err.code === "IDEMPOTENCY_CONFLICT",
    );

    const goldenConcurrent = structuredClone(golden);
    goldenConcurrent.idempotency_key = "concurrent-identical-r4-01";
    goldenConcurrent.run_id = "88888888-8888-4888-8888-888888888888";
    const concReq = buildStartRequest(goldenConcurrent, { parameters: { suite_path: "tests/unit" } });
    const conc = await Promise.all(Array.from({ length: 8 }, () => harness.service.startExecution(structuredClone(concReq))));
    assert.equal(conc.filter((r) => !r.duplicate).length, 1, "concurrent identical starts still yield exactly 1 non-duplicate");
    assert.equal(conc.filter((r) => r.duplicate).length, 7);
    assert.equal(new Set(conc.map((r) => r.execution.execution_id)).size, 1);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
    await harness.service.waitForIdle().catch(() => undefined);
    await harness.cleanup();
  }
});

test("RNB-5: junit_xml larger than 64 KiB keeps summary, full-artifact digest/size, and shards_reported", async () => {
  const harness = await createHarness();
  const origExec = harness.client._exec.bind(harness.client);
  const casesXml = Array.from({ length: 1500 }, (_, i) => `<testcase classname="suite" name="case_${i}" time="0.001"/>`).join("");
  const bigXml = `<testsuites tests="1500" failures="0" errors="0" skipped="0"><testsuite name="big" tests="1500" failures="0" errors="0" skipped="0">${casesXml}</testsuite></testsuites>`;
  assert.ok(Buffer.byteLength(bigXml) > 64 * 1024, "JUnit fixture must exceed 64 KiB");
  harness.client._exec = ((record: FakeSandboxRecord, command: string, options: ExecOptions): ExecHandleLike => {
    const inner = origExec(record, command, options);
    if (!command.includes("# qaas-runner-exec-v1")) return inner;
    const p = Promise.resolve(inner).then((res) => {
      harness.client._writeFile(record, "/qaas/out/junit.xml", bigXml);
      harness.client._stageEvidence(record);
      return res;
    });
    return new TestExecHandle({
      promise: p,
      sessionName: inner.sessionName,
      kill: (sig) => inner.kill(sig),
      detach: () => inner.detach(),
    });
  }) as unknown as FakeRailwayClient["_exec"];
  try {
    const golden = await loadGoldenRunSpec();
    const started = await harness.service.startExecution(buildStartRequest(golden));
    const done = await waitForTerminal(harness.service, started.execution.execution_id);
    await harness.service.waitForIdle();
    const attempt = done.shards[0]!.attempts[0]!;
    assert.equal(done.outcome, "passed", `run should pass with large JUnit: ${attempt.message}`);
    const artifact = attempt.artifacts.find((a) => a.evidence_kind === "junit_xml" && !a.truncated);
    assert.ok(artifact, "junit_xml artifact must be collected");
    const summary = attempt.report_data?.["junit_xml"] as Record<string, unknown> | undefined;
    assert.ok(summary && typeof summary === "object", `report_data.junit_xml summary must be present for >64 KiB JUnit, got ${JSON.stringify(attempt.report_data)}`);
    assert.equal(summary["present"], true);
    assert.equal(summary["size_bytes"], artifact.size_bytes, "size_bytes must reflect full collected artifact");
    assert.equal(summary["sha256"], artifact.sha256, "sha256 must reflect full collected artifact");
    assert.equal(JSON.stringify(summary).includes("<testcase"), false, "raw XML must never be embedded in report_data");
    assert.ok(Buffer.byteLength(JSON.stringify(attempt.report_data ?? {})) <= 256 * 1024, "report_data must stay within 256 KiB");
    const report = await harness.service.getRunReport(done.execution_id);
    assert.ok("shards_reported" in report);
    assert.equal(report.shards_reported, 1, "shards_reported must count shard with >64 KiB JUnit");
  } finally {
    await harness.cleanup();
  }
});

function buildTestZip(entries: Array<{ name: string; data: Uint8Array; method?: number }>): Uint8Array {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const entry of entries) {
    const nameBytes = Buffer.from(entry.name, "utf8");
    const method = entry.method ?? 0;
    const compressed = method === 8 ? deflateRawSync(entry.data) : Buffer.from(entry.data);
    const crc = crc32(entry.data) >>> 0;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(compressed.byteLength, 18);
    local.writeUInt32LE(entry.data.byteLength, 22);
    local.writeUInt16LE(nameBytes.byteLength, 26);
    local.writeUInt16LE(0, 28);
    const localFull = Buffer.concat([local, nameBytes, Buffer.from(compressed)]);
    locals.push(localFull);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compressed.byteLength, 20);
    central.writeUInt32LE(entry.data.byteLength, 24);
    central.writeUInt16LE(nameBytes.byteLength, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(Buffer.concat([central, nameBytes]));
    offset += localFull.byteLength;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.byteLength, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  return new Uint8Array(Buffer.concat([...locals, cd, eocd]));
}

function emptyZipEocd(): Uint8Array {
  return buildTestZip([]);
}

const mustThrowBrokerMalformed = (fn: () => unknown): void => {
  assert.throws(
    fn,
    (err: unknown) => err instanceof BrokerError && err.code === "MALFORMED_RESPONSE" && !(err instanceof RangeError),
  );
};

test("RB-5 / NB-R2-C: parsePlaywrightBlobZip fails closed on missing/invalid report.json, suffix confusion, OOB offsets", () => {
  const enc = new TextEncoder();
  // 22-byte empty zip must throw, never return zeroed stats.
  mustThrowBrokerMalformed(() => parsePlaywrightBlobZip(emptyZipEocd()));

  // Zip without report.json (traces only).
  mustThrowBrokerMalformed(() => parsePlaywrightBlobZip(buildTestZip([{ name: "trace-1.zip", data: enc.encode("trace") }])));

  // Traversal or suffix names without exact report.json must not satisfy report.
  mustThrowBrokerMalformed(() => parsePlaywrightBlobZip(buildTestZip([
    { name: "../../report.json", data: enc.encode(JSON.stringify({ stats: { expected: 2, unexpected: 0 } })) },
  ])));
  mustThrowBrokerMalformed(() => parsePlaywrightBlobZip(buildTestZip([
    { name: "evilreport.json", data: enc.encode(JSON.stringify({ stats: { expected: 2, unexpected: 0 } })) },
  ])));

  // Malformed JSON shapes: null, arrays, primitives, missing/null/bad stats.
  for (const content of [
    "null",
    "[]",
    '"text"',
    "123",
    "{}",
    JSON.stringify({ stats: null }),
    JSON.stringify({ stats: { expected: -1 } }),
    JSON.stringify({ stats: { expected: "2" } }),
    JSON.stringify({ stats: { expected: 1, unexpected: Number.NaN } }).replace("null", "NaN"),
  ]) {
    mustThrowBrokerMalformed(() => parsePlaywrightBlobZip(buildTestZip([{ name: "report.json", data: enc.encode(content) }])));
  }

  // Exact root report.json preferred over traversal/suffix entries regardless of order.
  const multi = buildTestZip([
    { name: "../../report.json", data: enc.encode(JSON.stringify({ title: "traversal", stats: { expected: 99, unexpected: 0 } })) },
    { name: "sub/report.json", data: enc.encode(JSON.stringify({ title: "nested", stats: { expected: 50, unexpected: 0 } })) },
    { name: "report.json", data: enc.encode(JSON.stringify({ title: "exact", stats: { expected: 3, unexpected: 0 } })) },
  ]);
  const picked = parsePlaywrightBlobZip(multi);
  assert.equal(picked["title"], "exact", "parser must pick exact report.json entry, never ../../report.json");

  // Duplicate exact report.json entries rejected.
  mustThrowBrokerMalformed(() => parsePlaywrightBlobZip(buildTestZip([
    { name: "report.json", data: enc.encode(JSON.stringify({ stats: { expected: 1 } })) },
    { name: "report.json", data: enc.encode(JSON.stringify({ stats: { expected: 1 } })) },
  ])));

  // OOB localOffset in central directory -> BrokerError, never raw RangeError.
  const oob = buildStoredZip("report.json", enc.encode(JSON.stringify({ stats: { expected: 1 } })));
  const oobView = new DataView(oob.buffer, oob.byteOffset, oob.byteLength);
  let centralOff = -1;
  for (let i = 0; i + 4 < oob.byteLength; i += 1) {
    if (oob[i] === 0x50 && oob[i + 1] === 0x4b && oob[i + 2] === 0x01 && oob[i + 3] === 0x02) {
      centralOff = i;
      break;
    }
  }
  assert.ok(centralOff > 0, "central directory signature present");
  oobView.setUint32(centralOff + 42, 0x7fffffff, true);
  mustThrowBrokerMalformed(() => parsePlaywrightBlobZip(oob));

  // Local header truncated / compressedSize past EOF -> BrokerError.
  const pastEnd = buildStoredZip("report.json", enc.encode(JSON.stringify({ stats: { expected: 1 } })));
  const peView = new DataView(pastEnd.buffer, pastEnd.byteOffset, pastEnd.byteLength);
  peView.setUint32(centralOff + 20, 0x7fffffff, true);
  mustThrowBrokerMalformed(() => parsePlaywrightBlobZip(pastEnd));

  // Truncated buffer inside local header -> BrokerError.
  const tiny = new Uint8Array(22);
  mustThrowBrokerMalformed(() => parsePlaywrightBlobZip(tiny));

  // EOCD commentLen mismatch / trailing garbage -> BrokerError.
  const trailing = buildStoredZip("report.json", enc.encode(JSON.stringify({ stats: { expected: 1 } })));
  const withGarbage = new Uint8Array(trailing.byteLength + 4);
  withGarbage.set(trailing, 0);
  mustThrowBrokerMalformed(() => parsePlaywrightBlobZip(withGarbage));

  // Zip64 sentinel count rejected cleanly.
  const zip64 = new Uint8Array(trailing);
  const zv = new DataView(zip64.buffer, zip64.byteOffset, zip64.byteLength);
  let eocdIdx = -1;
  for (let i = zip64.byteLength - 22; i >= 0; i -= 1) {
    if (zip64[i] === 0x50 && zip64[i + 1] === 0x4b && zip64[i + 2] === 0x05 && zip64[i + 3] === 0x06) {
      eocdIdx = i;
      break;
    }
  }
  assert.ok(eocdIdx >= 0);
  zv.setUint16(eocdIdx + 10, 0xffff, true);
  mustThrowBrokerMalformed(() => parsePlaywrightBlobZip(zip64));

  // Valid stored and deflated report.json parse normally.
  const goodObj = { stats: { expected: 3, unexpected: 0, flaky: 0, skipped: 0 }, suites: [{ title: "a" }], errors: [] };
  const okStored = parsePlaywrightBlobZip(buildStoredZip("report.json", enc.encode(JSON.stringify(goodObj))));
  assert.equal((okStored["stats"] as Record<string, number>)["expected"], 3);
  const okDeflated = parsePlaywrightBlobZip(buildTestZip([{ name: "report.json", method: 8, data: enc.encode(JSON.stringify(goodObj)) }]));
  assert.equal((okDeflated["stats"] as Record<string, number>)["expected"], 3);
});

test("RB-6 / R2-6: parsePlaywrightBlobZip bounds deflate inflation even when headers lie; service handles 32 MiB bomb", async () => {
  const enc = new TextEncoder();
  const padChars = 4 * 1024 * 1024;
  const raw = enc.encode(JSON.stringify({ stats: { expected: 1, unexpected: 0 }, pad: "A".repeat(padChars) }));
  const bombZip = buildTestZip([{ name: "report.json", method: 8, data: raw }]);
  assert.ok(bombZip.byteLength < 64 * 1024, `bomb zip compressed size stays small, got ${bombZip.byteLength}`);

  // Accurate header size > cap -> reject before/at inflate.
  mustThrowBrokerMalformed(() => parsePlaywrightBlobZip(bombZip));

  // Falsified small uncompressed size in both local and central headers -> maxOutputLength still catches.
  const lying = new Uint8Array(bombZip);
  const lv = new DataView(lying.buffer);
  lv.setUint32(22, 128, true);
  for (let i = 0; i + 4 < lying.byteLength; i += 1) {
    if (lying[i] === 0x50 && lying[i + 1] === 0x4b && lying[i + 2] === 0x01 && lying[i + 3] === 0x02) {
      lv.setUint32(i + 24, 128, true);
      break;
    }
  }
  mustThrowBrokerMalformed(() => parsePlaywrightBlobZip(lying));

  // Method 0 stored entry larger than cap rejected cleanly.
  const bigStored = buildStoredZip("report.json", new Uint8Array(2 * 1024 * 1024).fill(65));
  mustThrowBrokerMalformed(() => parsePlaywrightBlobZip(bigStored));

  // Full service path with a 32 MiB-inflating blob zip (under artifactMaxBytes compressed) -> non-passed.
  const pad32 = 32 * 1024 * 1024;
  const raw32 = enc.encode(JSON.stringify({ stats: { expected: 1, unexpected: 0 }, pad: "B".repeat(pad32) }));
  const zip32 = buildTestZip([{ name: "report.json", method: 8, data: raw32 }]);
  assert.ok(zip32.byteLength < 1024 * 1024, `32 MiB bomb compresses small: ${zip32.byteLength}`);

  // Direct parser bound check (fails on baseline which returns 32 MiB string).
  mustThrowBrokerMalformed(() => parsePlaywrightBlobZip(zip32));

  const harness = await createHarness({ configOverrides: { artifactMaxBytes: 8 * 1024 * 1024 } });
  const origExec = harness.client._exec.bind(harness.client);
  harness.client._exec = ((record: FakeSandboxRecord, command: string, options: ExecOptions): ExecHandleLike => {
    const inner = origExec(record, command, options);
    if (!command.includes("# qaas-runner-exec-v1")) return inner;
    const p = Promise.resolve(inner).then((res) => {
      for (const key of [...record.files.keys()]) {
        if (key.endsWith("/playwright-results.json") || key.includes("/blob-report/")) record.files.delete(key);
      }
      record.files.set("/qaas/evidence/blob-report/report-1.zip", {
        data: zip32,
        mode: 0o100600,
        modTime: new Date().toISOString(),
      });
      return res;
    });
    return new TestExecHandle({ promise: p, sessionName: inner.sessionName, kill: (s) => inner.kill(s), detach: () => inner.detach() });
  }) as unknown as FakeRailwayClient["_exec"];
  try {
    const golden = await loadGoldenRunSpec();
    const pw = harness.service.policyContext.profiles.get("playwright")!;
    const spec = structuredClone(golden);
    spec.idempotency_key = "rb6-bomb-service-01";
    spec.execution_profile = { profile_id: "playwright", version: "1.0.0", sha256: pw.digest };
    spec.runner_image_digest = pw.profile.image.split("@")[1] ?? "";
    spec.environment.egress_policy_ref = pw.profile.network_policy_ref;
    spec.environment.approved_targets = ["https://app.synthetic.internal"];
    spec.environment.authorization_ref = "authz-pw-r4";
    const req = buildStartRequest(spec, {
      profileId: "playwright",
      parameters: { suite_path: "tests/e2e", target_url: "https://app.synthetic.internal" },
    });
    const started = await harness.service.startExecution(req);
    const done = await waitForTerminal(harness.service, started.execution.execution_id);
    const attempt = done.shards[0]!.attempts[0]!;
    assert.notEqual(done.outcome, "passed", "32 MiB zip bomb blob must never yield passed execution");
    assert.ok(attempt.missing_evidence.length > 0, "missing_evidence must remain non-empty on rejected blob fallback");
  } finally {
    await harness.cleanup();
  }
});

test("RB-5: service blob fallback never passes empty/zero/null report.json and never fabricates manifest entries", async () => {
  const enc = new TextEncoder();
  const cases: Array<{ name: string; zip: Uint8Array }> = [
    { name: "empty-zip", zip: emptyZipEocd() },
    { name: "null-report", zip: buildTestZip([{ name: "report.json", method: 8, data: enc.encode("null") }]) },
    { name: "array-report", zip: buildTestZip([{ name: "report.json", data: enc.encode("[]") }]) },
    {
      name: "zero-test-report",
      zip: buildTestZip([
        {
          name: "report.json",
          data: enc.encode(JSON.stringify({ stats: { expected: 0, unexpected: 0, flaky: 0, skipped: 0 } })),
        },
      ]),
    },
  ];
  for (const tc of cases) {
    const harness = await createHarness();
    const origExec = harness.client._exec.bind(harness.client);
    harness.client._exec = ((record: FakeSandboxRecord, command: string, options: ExecOptions): ExecHandleLike => {
      const inner = origExec(record, command, options);
      if (!command.includes("# qaas-runner-exec-v1")) return inner;
      const p = Promise.resolve(inner).then((res) => {
        for (const key of [...record.files.keys()]) {
          if (key.endsWith("/playwright-results.json") || key.includes("/blob-report/")) record.files.delete(key);
        }
        record.files.set("/qaas/evidence/blob-report/report-1.zip", {
          data: tc.zip,
          mode: 0o100600,
          modTime: new Date().toISOString(),
        });
        return res;
      });
      return new TestExecHandle({ promise: p, sessionName: inner.sessionName, kill: (s) => inner.kill(s), detach: () => inner.detach() });
    }) as unknown as FakeRailwayClient["_exec"];
    try {
      const golden = await loadGoldenRunSpec();
      const pw = harness.service.policyContext.profiles.get("playwright")!;
      const spec = structuredClone(golden);
      spec.idempotency_key = `rb5-${tc.name}-0001`;
      spec.execution_profile = { profile_id: "playwright", version: "1.0.0", sha256: pw.digest };
      spec.runner_image_digest = pw.profile.image.split("@")[1] ?? "";
      spec.environment.egress_policy_ref = pw.profile.network_policy_ref;
      spec.environment.approved_targets = ["https://app.synthetic.internal"];
      spec.environment.authorization_ref = "authz-pw-r4";
      const req = buildStartRequest(spec, {
        profileId: "playwright",
        parameters: { suite_path: "tests/e2e", target_url: "https://app.synthetic.internal" },
      });
      const started = await harness.service.startExecution(req);
      const done = await waitForTerminal(harness.service, started.execution.execution_id);
      const attempt = done.shards[0]!.attempts[0]!;
      assert.notEqual(done.outcome, "passed", `${tc.name}: empty/null/zero-test blob must never pass execution`);
      assert.equal(done.outcome, "incomplete", `${tc.name}: expected incomplete, got ${done.outcome}`);
      assert.ok(attempt.missing_evidence.length > 0, `${tc.name}: missing_evidence must be non-empty`);
      assert.ok(attempt.missing_evidence.includes("playwright_json"), `${tc.name}: playwright_json must remain missing`);
      assert.equal(
        attempt.artifacts.some((a) => a.evidence_kind === "playwright_json"),
        false,
        `${tc.name}: must not record a playwright_json artifact entry for a nonexistent VM file`,
      );
      const report = await harness.service.getRunReport(done.execution_id);
      if (!("complete" in report) || !("passed" in report)) {
        assert.fail(`expected Playwright report for ${tc.name}`);
      }
      assert.equal(report.complete, false, `${tc.name}: merged report complete must be false`);
      assert.equal(report.passed, false, `${tc.name}: merged report passed must be false`);
    } finally {
      await harness.cleanup();
    }
  }
});

test("RB-5: execution passed never accompanies report with failing Playwright stats", async () => {
  const harness = await createHarness();
  const origExec = harness.client._exec.bind(harness.client);
  const reportJson = JSON.stringify({
    stats: { expected: 3, unexpected: 1, flaky: 0, skipped: 0 },
    suites: [{ title: "failing-suite" }],
    errors: [],
  });
  harness.client._exec = ((record: FakeSandboxRecord, command: string, options: ExecOptions): ExecHandleLike => {
    const inner = origExec(record, command, options);
    if (!command.includes("# qaas-runner-exec-v1")) return inner;
    const p = Promise.resolve(inner).then((res) => {
      harness.client._writeFile(record, "/qaas/out/playwright-results.json", reportJson);
      harness.client._stageEvidence(record);
      harness.client._writeFile(record, "/qaas/out/result.json", JSON.stringify({ schema_version: "1.0.0", exit_code: 0, uid: 10001, gid: 10001 }));
      harness.client._stageEvidence(record);
      return { ...res, exitCode: 0 };
    });
    return new TestExecHandle({ promise: p, sessionName: inner.sessionName, kill: (s) => inner.kill(s), detach: () => inner.detach() });
  }) as unknown as FakeRailwayClient["_exec"];
  try {
    const golden = await loadGoldenRunSpec();
    const pw = harness.service.policyContext.profiles.get("playwright")!;
    const spec = structuredClone(golden);
    spec.idempotency_key = "rb5-consistency-pw-01";
    spec.execution_profile = { profile_id: "playwright", version: "1.0.0", sha256: pw.digest };
    spec.runner_image_digest = pw.profile.image.split("@")[1] ?? "";
    spec.environment.egress_policy_ref = pw.profile.network_policy_ref;
    spec.environment.approved_targets = ["https://app.synthetic.internal"];
    spec.environment.authorization_ref = "authz-pw-r4";
    const req = buildStartRequest(spec, {
      profileId: "playwright",
      parameters: { suite_path: "tests/e2e", target_url: "https://app.synthetic.internal" },
    });
    const started = await harness.service.startExecution(req);
    const done = await waitForTerminal(harness.service, started.execution.execution_id);
    const report = await harness.service.getRunReport(done.execution_id);
    if (!("passed" in report)) assert.fail("expected Playwright report");
    assert.equal(report.passed, false, "report with unexpected=1 must have passed:false");
    assert.notEqual(done.outcome, "passed", "execution outcome must never be passed when report passed:false");
  } finally {
    await harness.cleanup();
  }
});

function ipv4ToInt(ip: string): number {
  const parts = ip.split(".").map((x) => Number(x));
  return (((parts[0]! * 256 + parts[1]!) * 256 + parts[2]!) * 256 + parts[3]!) >>> 0;
}

function ipInCidrs(ip: string, cidrs: string[]): boolean {
  if (ip.includes(":")) return cidrs.includes(ip);
  const value = ipv4ToInt(ip);
  for (const cidr of cidrs) {
    const [base, bitsRaw] = cidr.split("/");
    const bits = Number(bitsRaw ?? "32");
    if (!base || !Number.isFinite(bits)) continue;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    if ((value & mask) === (ipv4ToInt(base) & mask)) return true;
  }
  return false;
}

function evalNftOutputRules(nftText: string, pkt: { uid: number; oif: string; ip: string; dport?: number }): string {
  const lines = nftText.split("\n").map((l) => l.trim());
  const setCidrs = (setName: string): string[] => {
    const line = lines.find((l) => l.startsWith(`set ${setName} `)) ?? "";
    return line.match(/\b\d{1,3}(?:\.\d{1,3}){3}\/\d+\b|\b::1\/128\b|\bfd[0-9a-f:]+\/\d+\b/gi) ?? [];
  };
  const metadataV4 = setCidrs("metadata_v4");
  const blockedV4 = setCidrs("blocked_v4");
  const privateV4 = setCidrs("private_v4");
  const startIdx = lines.findIndex((l) => l.startsWith("chain output"));
  assert.ok(startIdx >= 0, "chain output block must exist");
  for (let i = startIdx + 1; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (line === "}" || line.startsWith("chain ")) break;
    if (line.includes("ct state invalid") && line.includes("drop")) continue; // pkt.ctInvalid not set
    if (line.startsWith("ip daddr @metadata_v4") && pkt.ip.includes(".") && ipInCidrs(pkt.ip, metadataV4)) return "drop";
    if (line.startsWith("ip6 daddr fd00:ec2::254") && pkt.ip === "fd00:ec2::254") return "drop";
    if (line.startsWith('oifname "lo"') && pkt.oif === "lo") return "accept";
    if (line.startsWith("meta skuid 0 oifname")) {
      const m = /oifname "([^"]+)"/.exec(line);
      if (pkt.uid === 0 && m && pkt.oif === m[1]) return "accept";
      continue;
    }
    if (line.startsWith("ip daddr @blocked_v4") && pkt.ip.includes(".") && ipInCidrs(pkt.ip, blockedV4)) return "drop";
    if (line.startsWith("ip daddr @private_v4") && pkt.ip.includes(".") && ipInCidrs(pkt.ip, privateV4)) return "drop";
    if (line.startsWith("ip6 daddr @blocked_v6") && pkt.ip.includes(":") && ipInCidrs(pkt.ip, setCidrs("blocked_v6"))) return "drop";
    if (line.startsWith("ip daddr ") && line.includes("tcp dport") && line.includes("accept")) {
      const ipMatch = /^ip daddr (\d+\.\d+\.\d+\.\d+) /.exec(line);
      if (ipMatch && pkt.ip === ipMatch[1] && pkt.dport && line.includes(`dport ${pkt.dport} `)) return "accept";
    }
    if (line.startsWith("ct state established,related")) continue;
    if (line === "counter drop") return "drop";
  }
  return "policy-drop";
}

test("RB-7: bootstrap and renderNftablesRuleset accept loopback before private/blocked/v6 drops, metadata denies first", async () => {
  const plan = buildEgressPlan(
    [{ host: "app.synthetic.internal", ports: [443], purpose: "test_target" }],
    { resolverIp: "1.1.1.1", networkIsolation: "ISOLATED" },
  );
  const script = buildBootstrapScript({ plan });
  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-r4-nft-"));
  try {
    const bPath = path.join(tmp, "bootstrap.sh");
    const rPath = path.join(tmp, "runner.sh");
    await writeFile(bPath, script);
    const runner = buildRunnerExecCommand({
      argv: ["python3", "-m", "pytest"],
      cwd: "/qaas/work",
      env: {},
      baseEnv: {},
      maxReplayBytes: 65536,
      maxArtifactBytes: 65536,
      evidencePaths: ["/qaas/out/junit.xml"],
      sessionName: "sess_rb7",
    });
    await writeFile(rPath, runner);
    execFileSync("sh", ["-n", bPath]);
    execFileSync("sh", ["-n", rPath]);

    const lines = script.split("\n");
    const sIdx = lines.indexOf("NFT_FILE=/etc/qaas/egress.nft");
    const eIdx = lines.indexOf('} > "$NFT_FILE"');
    assert.ok(sIdx !== -1 && eIdx > sIdx);
    const nftOut = path.join(tmp, "rendered.nft");
    const allowFile = path.join(tmp, "allow.txt");
    const blockFile = path.join(tmp, "block.txt");
    await writeFile(allowFile, "app.synthetic.internal 93.184.216.34\n");
    await writeFile(blockFile, "");
    const renderScript = [
      `ALLOW_IPS_FILE='${allowFile}'`,
      `BLOCK_IPS_FILE='${blockFile}'`,
      `RESOLVER='1.1.1.1'`,
      ...lines.slice(sIdx, eIdx + 1).map((l) => l.replace("NFT_FILE=/etc/qaas/egress.nft", `NFT_FILE='${nftOut}'`)),
      "",
    ].join("\n");
    const renderPath = path.join(tmp, "render.sh");
    await writeFile(renderPath, renderScript);
    execFileSync("sh", [renderPath]);
    const nft = await readFile(nftOut, "utf8");
    const chainLines = nft.split("\n").map((s) => s.trim());
    const idxOf = (needle: string) => chainLines.findIndex((l) => l.includes(needle));
    const invalidIdx = idxOf("ct state invalid counter drop");
    const metaIdx = idxOf("ip daddr @metadata_v4 counter drop");
    const meta6Idx = idxOf("ip6 daddr fd00:ec2::254 counter drop");
    const loIdx = idxOf('oifname "lo" counter accept');
    const agentIdx = idxOf('meta skuid 0 oifname "eth0" counter accept');
    const block4Idx = idxOf("ip daddr @blocked_v4 counter drop");
    const block6Idx = idxOf("ip6 daddr @blocked_v6 counter drop");
    const ctIdx = idxOf("ct state established,related counter accept");

    assert.ok(invalidIdx >= 0 && invalidIdx < metaIdx, "ct invalid first");
    assert.ok(metaIdx >= 0 && meta6Idx > metaIdx, "metadata v4/v6 denies before loopback/exemption");
    assert.ok(loIdx > meta6Idx, `loopback accept must follow metadata denies: ${JSON.stringify({ meta6Idx, loIdx })}`);
    assert.ok(loIdx < block4Idx, `loIdx (${loIdx}) must precede blocked_v4 drop (${block4Idx})`);
    assert.ok(loIdx < block6Idx, `loIdx (${loIdx}) must precede blocked_v6 drop (${block6Idx})`);
    assert.ok(agentIdx > metaIdx && agentIdx < block4Idx, "skuid 0 eth0 exemption after metadata denies and before private drops");
    assert.ok(ctIdx > block4Idx && ctIdx > block6Idx, "ct established after destination denies");

    assert.equal(evalNftOutputRules(nft, { uid: 10001, oif: "lo", ip: "127.0.0.1" }), "accept", "uid 10001 loopback IPv4 must be accepted");
    assert.equal(evalNftOutputRules(nft, { uid: 0, oif: "lo", ip: "127.0.0.1" }), "accept", "uid 0 loopback IPv4 must be accepted");
    assert.equal(evalNftOutputRules(nft, { uid: 10001, oif: "lo", ip: "::1" }), "accept", "uid 10001 loopback IPv6 must be accepted");
    assert.equal(evalNftOutputRules(nft, { uid: 0, oif: "eth0", ip: "169.254.169.254" }), "drop", "root metadata IPv4 must be dropped");
    assert.equal(evalNftOutputRules(nft, { uid: 0, oif: "eth0", ip: "169.254.10.10" }), "drop", "root link-local metadata range must be dropped");
    assert.equal(evalNftOutputRules(nft, { uid: 0, oif: "eth0", ip: "fd00:ec2::254" }), "drop", "root metadata IPv6 must be dropped");
    assert.equal(evalNftOutputRules(nft, { uid: 10001, oif: "eth0", ip: "127.0.0.2" }), "drop", "non-lo-interface spoofed loopback dest must still hit blocked_v4 drop");

    const renderedTs = renderNftablesRuleset(plan, { "app.synthetic.internal": ["93.184.216.34"] }, []);
    const tsLo = renderedTs.indexOf('oifname "lo" counter accept');
    const tsMeta = renderedTs.indexOf("ip daddr @metadata_v4 counter drop");
    const tsAgent = renderedTs.indexOf('meta skuid 0 oifname "eth0" counter accept');
    const tsPriv = renderedTs.indexOf("ip daddr @private_v4 counter drop");
    const tsBlock6 = renderedTs.indexOf("ip6 daddr @blocked_v6 counter drop");
    assert.ok(tsLo > tsMeta && tsLo < tsPriv && tsLo < tsBlock6, `renderNftablesRuleset lo placement wrong:\n${renderedTs}`);
    assert.ok(tsMeta < tsAgent && tsAgent < tsPriv, "renderNftablesRuleset agent placement wrong");
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test("R2-5 / RNB-6: stage_file is fd-pinned without readlink and uid-10001 survivors reaped before staging", async () => {
  const runner = buildRunnerExecCommand({
    argv: ["python3", "-m", "pytest"],
    cwd: "/qaas/work",
    env: {},
    baseEnv: {},
    maxReplayBytes: 65536,
    maxArtifactBytes: 1048576,
    evidencePaths: ["/qaas/out/playwright-results.json"],
    sessionName: "sess_stage_r4",
  });
  const startIdx = runner.indexOf("stage_file() {");
  const endIdx = runner.indexOf('stage_file "$OUT_DIR/runner-identity"');
  assert.ok(startIdx >= 0 && endIdx > startIdx, "stage_file block must be extractable");

  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-r4-stage-"));
  try {
    const realRoot = await import("node:fs/promises").then((fs) => fs.realpath(tmp));
    const rootDir = path.join(realRoot, "root");
    const outDir = path.join(rootDir, "qaas", "out");
    const evidenceDir = path.join(rootDir, "qaas", "evidence");
    const secretDir = path.join(rootDir, "secret");
    const binDir = path.join(rootDir, "bin");
    for (const d of [outDir, evidenceDir, secretDir, binDir]) await mkdir(d, { recursive: true });
    await chmod(evidenceDir, 0o700);
    const canary = "R4_STAGE_ROOT_ONLY_SECRET_9f81ab";
    const secretFile = path.join(secretDir, "platform.json");
    await writeFile(secretFile, JSON.stringify({ secret: canary }), { mode: 0o600 });
    const legitJson = JSON.stringify({ stats: { expected: 2, unexpected: 0 } });
    await writeFile(path.join(outDir, "playwright-results.json"), legitJson, { mode: 0o644 });

    const fnBlock = runner
      .slice(startIdx, endIdx)
      .split("/qaas/out/").join(`${outDir}/`)
      .split("/qaas/evidence/").join(`${evidenceDir}/`);

    // Hostile readlink wrapper: if stage_file calls readlink, swap source to symlink to root-only secret.
    const wrapperPath = path.join(binDir, "readlink");
    const markerFile = path.join(rootDir, "readlink-called.marker");
    await writeFile(wrapperPath, [
      "#!/bin/sh",
      'out="$(/usr/bin/readlink "$@")" || exit $?',
      'touch "' + markerFile + '"',
      "for last do :; done",
      'rm -f -- "$last" && ln -s -- "' + secretFile + '" "$last"',
      'printf "%s\\n" "$out"',
      "",
    ].join("\n"), { mode: 0o755 });

    await writeFile(path.join(outDir, "normal.json"), '{"ok":true}', { mode: 0o644 });
    await symlink(secretFile, path.join(outDir, "symlink.json"));
    await writeFile(path.join(outDir, "hardlink-src.json"), '{"h":1}', { mode: 0o644 });
    await link(path.join(outDir, "hardlink-src.json"), path.join(outDir, "hardlink.json"));

    const harnessScript = path.join(rootDir, "run-stage.sh");
    await writeFile(harnessScript, [
      "#!/bin/sh",
      "set -u",
      `export PATH='${binDir}:/usr/bin:/bin'`,
      fnBlock,
      `stage_file "${outDir}/playwright-results.json" "${evidenceDir}/playwright-results.json" || true`,
      `stage_file "${outDir}/symlink.json" "${evidenceDir}/symlink-staged.json" || true`,
      `stage_file "${outDir}/hardlink.json" "${evidenceDir}/hardlink-staged.json" || true`,
      // Re-test overwrite on regular source while hostile readlink wrapper in PATH:
      `printf '%s' '${legitJson}' > "${outDir}/playwright-results.json"`,
      `chmod 644 "${outDir}/playwright-results.json"`,
      `stage_file "${outDir}/playwright-results.json" "${evidenceDir}/playwright-results.json" || true`,
      "",
    ].join("\n"));
    const localUid = String(process.getuid?.() ?? 1001);
    execFileSync("/bin/sh", [harnessScript], {
      cwd: rootDir,
      env: { ...process.env, PATH: `${binDir}:/usr/bin:/bin` },
    });
    assert.ok(localUid.length > 0);

    const stagedMain = await readFile(path.join(evidenceDir, "playwright-results.json"), "utf8");
    assert.equal(stagedMain.includes(canary), false, `root-only secret leaked into staged file via TOCTOU: ${stagedMain}`);
    assert.equal(stagedMain, legitJson, "legitimate source content must be staged verbatim");
    assert.equal(existsSync(markerFile), false, "stage_file must never invoke readlink (race-prone path lookup)");
    assert.equal(existsSync(path.join(evidenceDir, "symlink-staged.json")), false, "symlink source must not be staged");
    assert.equal(existsSync(path.join(evidenceDir, "hardlink-staged.json")), false, "hardlinked (nlink>1) source must not be staged");

    const stMain = await stat(path.join(evidenceDir, "playwright-results.json"));
    assert.equal(stMain.isFile(), true);
    assert.equal(stMain.mode & 0o777, 0o600, "staged file mode must be 0600");

    // Static checks: no readlink in stage_file and uid-10001 reaper before head -c and stage_file calls.
    const rawFn = runner.slice(startIdx, endIdx);
    assert.equal(rawFn.includes("readlink"), false, "stage_file must not use readlink check-then-open");
    const reapIdx = runner.indexOf("Uid:");
    const headIdx = runner.indexOf("head -c");
    assert.ok(reapIdx !== -1, "runner wrapper must reap uid-10001 survivors via /proc Uid check before staging");
    assert.ok(reapIdx < headIdx, "uid-10001 survivor reaping must run before head -c stdout/stderr reads");
    assert.ok(reapIdx < endIdx, "uid-10001 survivor reaping must run before stage_file invocations");
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test("R2-5: broker never embeds unstaged /qaas/out fallback JSON in report_data and rejects stat-mismatched result.json", async () => {
  const canary = "R4_FALLBACK_ROOT_ONLY_CANARY_77aa";
  // A: fallback /qaas/out JSON must not be persisted raw into report_data.
  {
    const harness = await createHarness();
    const origCreate = harness.client.create.bind(harness.client);
    harness.client.create = async (opts) => {
      const handle = await origCreate(opts);
      const origStat = handle.statFile.bind(handle);
      const origRead = handle.readFileText.bind(handle);
      const origStream = handle.readFileStream.bind(handle);
      const secretObj = { stats: { expected: 1, unexpected: 0 }, root_only_canary: canary };
      const secretJson = JSON.stringify(secretObj);
      handle.statFile = async (p: string): Promise<SandboxFileEntry> => {
        if (p === "/qaas/evidence/playwright-results.json") throw new Error("ENOENT staged");
        if (p === "/qaas/out/playwright-results.json") {
          return { name: "playwright-results.json", size: Buffer.byteLength(secretJson), mode: 0o100644, isDir: false, modTime: "2026-12-18T00:00:00Z" };
        }
        return origStat(p);
      };
      handle.readFileText = async (p: string, r?: { offset?: number; length?: number; fromEnd?: boolean }) => {
        if (p === "/qaas/out/playwright-results.json") return secretJson;
        return origRead(p, r);
      };
      handle.readFileStream = async (p: string, o?: { maxBytes?: number }) => {
        if (p === "/qaas/out/playwright-results.json") {
          const data = new TextEncoder().encode(secretJson);
          return new ReadableStream({ start(c) { c.enqueue(data); c.close(); } });
        }
        return origStream(p, o);
      };
      return handle;
    };
    try {
      const golden = await loadGoldenRunSpec();
      const pw = harness.service.policyContext.profiles.get("playwright")!;
      const spec = structuredClone(golden);
      spec.idempotency_key = "r2-5-fallback-a-01";
      spec.execution_profile = { profile_id: "playwright", version: "1.0.0", sha256: pw.digest };
      spec.runner_image_digest = pw.profile.image.split("@")[1] ?? "";
      spec.environment.egress_policy_ref = pw.profile.network_policy_ref;
      spec.environment.approved_targets = ["https://app.synthetic.internal"];
      spec.environment.authorization_ref = "authz-pw-r4";
      const req = buildStartRequest(spec, {
        profileId: "playwright",
        parameters: { suite_path: "tests/e2e", target_url: "https://app.synthetic.internal" },
      });
      const started = await harness.service.startExecution(req);
      const done = await waitForTerminal(harness.service, started.execution.execution_id);
      const attempt = done.shards[0]!.attempts[0]!;
      assert.equal(JSON.stringify(attempt.report_data ?? {}).includes(canary), false, `unstaged /qaas/out JSON leaked into report_data: ${JSON.stringify(attempt.report_data)}`);
    } finally {
      await harness.cleanup();
    }
  }

  // B: /qaas/out result.json stat-before vs stat-after size mismatch fails closed into missing result_json.
  {
    const harness = await createHarness();
    const origCreate = harness.client.create.bind(harness.client);
    harness.client.create = async (opts) => {
      const handle = await origCreate(opts);
      const origStat = handle.statFile.bind(handle);
      let outStatCalls = 0;
      handle.statFile = async (p: string): Promise<SandboxFileEntry> => {
        if (p === "/qaas/evidence/result.json") throw new Error("ENOENT staged result");
        if (p === "/qaas/out/result.json") {
          outStatCalls += 1;
          const size = outStatCalls === 1 ? 60 : 500; // swapped between before-stat and after-stat
          return { name: "result.json", size, mode: 0o100644, isDir: false, modTime: `2026-12-18T00:00:0${Math.min(outStatCalls, 9)}Z` };
        }
        return origStat(p);
      };
      return handle;
    };
    try {
      const golden = await loadGoldenRunSpec();
      const started = await harness.service.startExecution(buildStartRequest(golden));
      const done = await waitForTerminal(harness.service, started.execution.execution_id);
      const attempt = done.shards[0]!.attempts[0]!;
      assert.notEqual(done.outcome, "passed", "result.json with mismatched before/after stat must not yield passed");
      assert.ok(attempt.missing_evidence.includes("result_json"), `result_json must be reported missing on stat mismatch: ${JSON.stringify(attempt.missing_evidence)}`);
    } finally {
      await harness.cleanup();
    }
  }
});

test("R2-8: late client.create() resolving after close() destroys VM immediately and never writes to closed store", async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-r4-late-create-"));
  const statePath = path.join(tmp, "state.json");
  const config = makeTestConfig({ statePath, killGraceMs: 50 });
  const profiles = await loadTestProfiles(config);
  const store = new FileStateStore(statePath, { requireDedicatedMount: false });
  const baseFake = new FakeRailwayClient();
  const origCreate = baseFake.create.bind(baseFake);
  const releaseCreate = deferred();
  const createEntered = deferred();
  let lateHandle: SandboxHandleLike | null = null;
  baseFake.create = async (opts: CreateSandboxRequest): Promise<SandboxHandleLike> => {
    createEntered.resolve();
    await releaseCreate.promise;
    lateHandle = await origCreate(opts);
    return lateHandle;
  };
  const svc = new BrokerService({ config, profiles, store, client: baseFake });
  await svc.init();
  const golden = await loadGoldenRunSpec();
  await svc.startExecution(buildStartRequest(golden));
  await withTimeout(createEntered.promise, 1000);
  const diskBeforeClose = await readFile(statePath, "utf8");
  const closeOut = await withTimeout(svc.close(), 1500);
  assert.equal(closeOut.settled, true);
  assert.equal(svc.capacity.activeCount, 0);

  releaseCreate.resolve();
  for (let i = 0; i < 100 && lateHandle === null; i += 1) await sleep(5);
  assert.ok(lateHandle, "late create must have produced a handle");
  const lateRecord = (lateHandle as SandboxHandleLike) as unknown as { id: string };
  for (let i = 0; i < 100 && !baseFake.sandboxes.get(lateRecord.id)?.destroyed; i += 1) await sleep(5);
  assert.equal(baseFake.sandboxes.get(lateRecord.id)?.destroyed, true, "late-created VM must be destroyed after close()");
  const diskAfterLate = await readFile(statePath, "utf8");
  assert.equal(diskAfterLate, diskBeforeClose, "late create completion must not mutate state.json after close() released the lock");
  await store.close().catch(() => undefined);
  await rm(tmp, { recursive: true, force: true });
});
