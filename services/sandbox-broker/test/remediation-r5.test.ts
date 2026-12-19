import assert from "node:assert/strict";
import test from "node:test";
import type { ExecutionRecord } from "../src/contracts.js";
import { RealRailwayClient } from "../src/railway/real-client.js";
import {
  ExecInterruptedError,
  type ExecHandleLike,
  type ExecOptions,
  type ExecResult,
  type ExecSignal,
  type SandboxClient,
  type SandboxHandleLike,
} from "../src/railway/types.js";
import { BrokerService } from "../src/service.js";
import {
  buildStartRequest,
  createHarness,
  loadGoldenRunSpec,
} from "./helpers.js";

const IMAGE = "python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1";

class R5ExecHandle implements ExecHandleLike {
  readonly sessionName: Promise<string>;
  readonly #promise: Promise<ExecResult>;
  readonly #kill: (signal?: ExecSignal) => Promise<boolean>;

  constructor(promise: Promise<ExecResult>, sessionName = "sess_r5", kill?: (signal?: ExecSignal) => Promise<boolean>) {
    this.#promise = promise;
    this.sessionName = Promise.resolve(sessionName);
    this.#kill = kill ?? (async () => true);
    this.#promise.catch(() => undefined);
  }

  get [Symbol.toStringTag](): string {
    return "R5ExecHandle";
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
  async detach(): Promise<string> {
    return this.sessionName;
  }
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
    exec(command: string) {
      if (command.includes("# qaas-egress-denial-probe-v1")) {
        return new R5ExecHandle(
          Promise.resolve({ exitCode: 0, stdout: "0\n", stderr: "", truncated: false, timedOut: false }),
        );
      }
      return new R5ExecHandle(Promise.reject(new Error("exec not expected")));
    },
    reattach() {
      return new R5ExecHandle(Promise.resolve({ exitCode: 0, stdout: "", stderr: "", truncated: false, timedOut: false }));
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

async function seedUnknownBoundAttempt(options: {
  store: import("../src/store.js").StateStore;
  instanceId: string;
  executionId: string;
  sandboxId: string;
  sessionName: string;
  timeoutSec: number;
  startedAt: string;
  golden: Awaited<ReturnType<typeof loadGoldenRunSpec>>;
  compiled: ReturnType<BrokerService["compile"]>;
  toolchain: import("../src/contracts.js").ToolchainProvenance;
}): Promise<string> {
  const { store, instanceId, executionId, sandboxId, sessionName, timeoutSec, startedAt, golden, compiled, toolchain } = options;
  void timeoutSec;
  const s = compiled.shards[0]!;
  await store.insertExecution({
    execution_id: executionId,
    instance_id: instanceId,
    run_id: golden.run_id,
    intent_id: golden.intent_id,
    idempotency_key: golden.idempotency_key,
    run_spec_sha256: compiled.run_spec_sha256,
    attempt: 1,
    previous_execution_id: null,
    source_key: "src",
    source_revision: golden.source.revision,
    dependencies: [],
    workload: "unit",
    profile_id: "unit-python",
    profile_version: "1.0.0",
    profile_digest: compiled.profile_digest,
    state: "reconciling",
    outcome: "unknown",
    complete: false,
    missing_required: [],
    cancellation_requested: false,
    cancellation_reason: null,
    deadline_at: null,
    created_at: startedAt,
    updated_at: new Date().toISOString(),
    shards: [
      {
        shard_key: s.shard_key,
        ordinal: 1,
        total: 1,
        suite_digest: compiled.suite_digest,
        current_attempt: 1,
        state: "unknown",
        outcome: "unknown",
        parameters: { suite_path: "tests/unit" },
        attempts: [
          {
            attempt: 1,
            shard_key: s.shard_key,
            idempotency_key: s.idempotency_key,
            state: "unknown",
            outcome: "unknown",
            classification: "unknown",
            error_code: "UNKNOWN_OUTCOME",
            message: null,
            retryable: false,
            retry_of_execution_id: null,
            provision_intent: null,
            sandbox_id: sandboxId,
            session_name: sessionName,
            exit_code: null,
            timed_out: false,
            truncated: false,
            started_at: startedAt,
            ended_at: null,
            artifacts: [],
            missing_evidence: [],
            egress_denials: 0,
            provenance: {
              sandbox_id: sandboxId,
              provision_intent_id: `intent_${executionId}`,
              image: IMAGE,
              region: "us-west1",
              resource_size: "small",
              network_isolation: "ISOLATED",
              runner_uid: 10001,
              runner_gid: 10001,
              egress_policy_sha256: s.egress_policy_sha256,
              egress_ruleset_sha256: null,
              toolchain,
              dependencies: [],
              source_revision: golden.source.revision,
              suite_digest: compiled.suite_digest,
              destroyed: false,
              variations: [],
            },
          },
        ],
      },
    ] satisfies ExecutionRecord["shards"],
  });
  return s.shard_key;
}

test("R4-B1: real-client reattach timeout on still-running session destroys VM and classifies retryable infrastructure_failed (attempt 2 permitted)", async () => {
  const harness = await createHarness();
  try {
    const golden = await loadGoldenRunSpec();
    const shortProfiles = new Map(harness.service.policyContext.profiles);
    const unit = shortProfiles.get("unit-python")!;
    shortProfiles.set("unit-python", {
      ...unit,
      profile: { ...unit.profile, timeout_sec: 5 },
    });
    const sentFrames: string[] = [];
    let destroyed = 0;
    class QuietRunningWS {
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
      addEventListener(): void {}
      removeEventListener(): void {}
      send(raw: string): void {
        const f = JSON.parse(raw) as { type: string; data?: { signal?: string } };
        sentFrames.push(f.type === "signal" ? `signal:${f.data?.signal}` : f.type);
        if (f.type === "exec_hello") {
          queueMicrotask(() =>
            this.onmessage?.({ data: JSON.stringify({ type: "exec_capabilities", data: {} }) }),
          );
        }
      }
      close(): void {
        this.readyState = 3;
      }
    }
    const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as { query: string };
      if (body.query.includes("RailwayGenerateShellToken")) {
        return Response.json({ data: { generateShellToken: "jwt" } });
      }
      if (body.query.includes("RailwaySandboxDestroy")) {
        destroyed += 1;
        return Response.json({ data: { sandboxDestroy: true } });
      }
      if (body.query.includes("RailwaySandbox(")) {
        return Response.json({
          data: {
            sandbox: {
              id: "sbx_quiet",
              status: destroyed ? "DESTROYED" : "RUNNING",
              networkIsolation: "ISOLATED",
              environmentId: "env-1",
              region: "us-west1",
              idleTimeoutMinutes: 15,
              createdAt: new Date().toISOString(),
              image: IMAGE,
              failureReason: null,
            },
          },
        });
      }
      throw new Error(`unexpected ${body.query}`);
    }) as typeof fetch;
    const real = new RealRailwayClient({
      token: "rw_valid_project_token_123456",
      environmentId: "env-1",
      fetchImpl,
      webSocketImpl: QuietRunningWS as unknown as typeof WebSocket,
      killGraceMs: 30,
      execSettleTimeoutMs: 60,
    });
    const realHandle = await real.connect("sbx_quiet");
    const startedAt = new Date(Date.now() - 10_000).toISOString();
    realHandle.sessions = async () => [
      {
        name: "sess_quiet",
        kind: "EXEC",
        running: true,
        exitCode: null,
        exitedAt: null,
        attached: false,
        command: "# qaas-runner-exec-v1",
        createdAt: startedAt,
      },
    ];
    const compiler = new BrokerService({ config: harness.config, profiles: shortProfiles, store: harness.store, client: harness.client });
    const compiled = compiler.compile(buildStartRequest(golden));
    const shardKey = await seedUnknownBoundAttempt({
      store: harness.store,
      instanceId: harness.config.instanceId,
      executionId: "exec_r5_quiet",
      sandboxId: "sbx_quiet",
      sessionName: "sess_quiet",
      timeoutSec: 5,
      startedAt,
      golden,
      compiled,
      toolchain: unit.profile.toolchain,
    });
    const svc = new BrokerService({
      config: harness.config,
      profiles: shortProfiles,
      store: harness.store,
      client: {
        async list() {
          return { items: [], nextCursor: null };
        },
        async create() {
          throw new Error("create not expected during reconcile");
        },
        async connect() {
          return realHandle;
        },
      } satisfies SandboxClient,
    });
    await svc.reconcileShard("exec_r5_quiet", shardKey);
    const after = await svc.getExecution("exec_r5_quiet");
    const attempt = after.shards[0]!.attempts[0]!;
    assert.ok(sentFrames.includes("signal:TERM"), `reattach timeout must send TERM: ${sentFrames}`);
    assert.equal(destroyed, 1, "broker must destroy the timed-out reattached VM");
    assert.equal(attempt.provenance?.destroyed, true);
    assert.equal(after.outcome, "infrastructure_failed", `broker-destroyed reattach timeout must not strand run in unknown: ${attempt.message}`);
    assert.equal(attempt.outcome, "infrastructure_failed");
    assert.equal(attempt.classification, "infrastructure_failure");
    assert.equal(attempt.retryable, true);
    assert.equal(attempt.timed_out, true);

    const retry = await svc.startExecution(
      buildStartRequest(golden, { attempt: 2, previousExecutionId: "exec_r5_quiet" }),
    );
    assert.notEqual(retry.execution.execution_id, "exec_r5_quiet");
  } finally {
    await harness.cleanup();
  }
});

test("R4-B1: reattach timeoutSec and idleTimeoutMs derive from remaining runner budget (no flat 180s/120s cut-off)", async () => {
  const harness = await createHarness();
  try {
    const golden = await loadGoldenRunSpec();
    const pwProfiles = new Map(harness.service.policyContext.profiles);
    const unit = pwProfiles.get("unit-python")!;
    pwProfiles.set("unit-python", {
      ...unit,
      profile: { ...unit.profile, timeout_sec: 1200 },
    });
    const compiler = new BrokerService({ config: harness.config, profiles: pwProfiles, store: harness.store, client: harness.client });
    const compiled = compiler.compile(buildStartRequest(golden));
    const startedAt = new Date(Date.now() - 30_000).toISOString();
    let captured: ExecOptions | undefined;
    const stub = stubHandle("sbx_long", {
      async sessions() {
        return [
          {
            name: "sess_long",
            kind: "EXEC",
            running: true,
            exitCode: null,
            exitedAt: null,
            attached: false,
            command: "# qaas-runner-exec-v1",
            createdAt: startedAt,
          },
        ];
      },
      reattach(_name: string, opts?: ExecOptions) {
        captured = opts;
        return new R5ExecHandle(Promise.reject(new ExecInterruptedError("captured-options")));
      },
    });
    const shardKey = await seedUnknownBoundAttempt({
      store: harness.store,
      instanceId: harness.config.instanceId,
      executionId: "exec_r5_long",
      sandboxId: "sbx_long",
      sessionName: "sess_long",
      timeoutSec: 1200,
      startedAt,
      golden,
      compiled,
      toolchain: unit.profile.toolchain,
    });
    const svc = new BrokerService({
      config: harness.config,
      profiles: pwProfiles,
      store: harness.store,
      client: {
        async list() {
          return { items: [], nextCursor: null };
        },
        async create() {
          throw new Error("no create");
        },
        async connect() {
          return stub;
        },
      },
    });
    await svc.reconcileShard("exec_r5_long", shardKey);
    assert.ok(captured, "reattach must be called for running session");
    assert.ok(
      (captured.timeoutSec ?? 0) >= 1100,
      `reattach timeoutSec must reflect remaining ~1170s runner budget, got ${captured.timeoutSec}`,
    );
    assert.ok(
      captured.idleTimeoutMs === undefined || captured.idleTimeoutMs >= (captured.timeoutSec ?? 0) * 1000,
      `quiet in-budget reattach must not be killed by a shorter idleTimeoutMs (${captured.idleTimeoutMs} < ${(captured.timeoutSec ?? 0) * 1000})`,
    );
  } finally {
    await harness.cleanup();
  }
});

test("R4-B1: healthy reattached run within derived budget is not prematurely killed and passes", async () => {
  const harness = await createHarness();
  try {
    const golden = await loadGoldenRunSpec();
    const profiles = harness.service.policyContext.profiles;
    const unit = profiles.get("unit-python")!;
    const compiled = harness.service.compile(buildStartRequest(golden));
    const startedAt = new Date().toISOString();
    const sandboxId = "sbx_healthy";
    const sessionName = "sess_healthy";
    let signals = 0;
    const files = new Map<string, string>();
    const stub = stubHandle(sandboxId, {
      async sessions() {
        return [
          {
            name: sessionName,
            kind: "EXEC",
            running: true,
            exitCode: null,
            exitedAt: null,
            attached: false,
            command: "# qaas-runner-exec-v1",
            createdAt: startedAt,
          },
        ];
      },
      reattach(_name: string, opts?: ExecOptions) {
        const promise = new Promise<ExecResult>((resolve, reject) => {
          const timer = setTimeout(() => {
            files.set("/qaas/evidence/result.json", JSON.stringify({ schema_version: "1.0.0", exit_code: 0, uid: 10001, gid: 10001 }));
            files.set("/qaas/evidence/junit.xml", '<testsuites tests="1" failures="0"/>');
            files.set("/qaas/evidence/stdout.log", "1 passed\n");
            files.set("/etc/qaas/egress-proof.json", JSON.stringify({ policy_sha256: compiled.shards[0]!.egress_policy_sha256, default_policy: "drop", nft_active: 1 }));
            resolve({ exitCode: 0, stdout: "1 passed\n", stderr: "", truncated: false, timedOut: false });
          }, 30);
          opts?.signal?.addEventListener("abort", () => {
            clearTimeout(timer);
            reject(opts.signal?.reason);
          });
        });
        return new R5ExecHandle(promise, sessionName, async () => {
          signals += 1;
          return true;
        });
      },
      async listFiles(p: string) {
        const prefix = `${p}/`;
        return [...files.keys()]
          .filter((k) => k.startsWith(prefix) && !k.slice(prefix.length).includes("/"))
          .map((k) => ({ name: k.slice(prefix.length), size: Buffer.byteLength(files.get(k)!), mode: 0o100600, isDir: false, modTime: startedAt }));
      },
      async statFile(p: string) {
        const content = files.get(p);
        if (content === undefined) throw new Error(`not found: ${p}`);
        return { name: p.split("/").pop()!, size: Buffer.byteLength(content), mode: 0o100600, isDir: false, modTime: startedAt };
      },
      async readFileText(p: string) {
        const content = files.get(p);
        if (content === undefined) throw new Error(`not found: ${p}`);
        return content;
      },
      async readFileStream(p: string) {
        const content = files.get(p);
        if (content === undefined) throw new Error(`not found: ${p}`);
        const bytes = new TextEncoder().encode(content);
        return new ReadableStream({ start(c) { c.enqueue(bytes); c.close(); } });
      },
    });
    const shardKey = await seedUnknownBoundAttempt({
      store: harness.store,
      instanceId: harness.config.instanceId,
      executionId: "exec_r5_healthy",
      sandboxId,
      sessionName,
      timeoutSec: unit.profile.timeout_sec,
      startedAt,
      golden,
      compiled,
      toolchain: unit.profile.toolchain,
    });
    const svc = new BrokerService({
      config: harness.config,
      profiles,
      store: harness.store,
      client: {
        async list() {
          return { items: [], nextCursor: null };
        },
        async create() {
          throw new Error("no create");
        },
        async connect() {
          return stub;
        },
      },
    });
    await svc.reconcileShard("exec_r5_healthy", shardKey);
    const after = await svc.getExecution("exec_r5_healthy");
    assert.equal(after.outcome, "passed", `healthy in-budget reattach must pass: ${after.shards[0]!.attempts[0]!.message}`);
    assert.equal(signals, 0, "no TERM/KILL may be sent to a healthy reattached run that finishes within budget");
  } finally {
    await harness.cleanup();
  }
});

test("R4-B1: non-timeout reattach interruption followed by broker VM destruction never strands run in non-retryable unknown", async () => {
  const harness = await createHarness();
  try {
    const golden = await loadGoldenRunSpec();
    const compiled = harness.service.compile(buildStartRequest(golden));
    const unit = harness.service.policyContext.profiles.get("unit-python")!.profile;
    const now = new Date().toISOString();
    let destroyed = false;
    const stub = stubHandle("sbx_drop", {
      async destroy() {
        destroyed = true;
      },
      async sessions() {
        return [
          {
            name: "sess_drop",
            kind: "EXEC",
            running: true,
            exitCode: null,
            exitedAt: null,
            attached: false,
            command: "# qaas-runner-exec-v1",
            createdAt: now,
          },
        ];
      },
      reattach() {
        return new R5ExecHandle(Promise.reject(new ExecInterruptedError("socket dropped mid-reattach")));
      },
    });
    const shardKey = await seedUnknownBoundAttempt({
      store: harness.store,
      instanceId: harness.config.instanceId,
      executionId: "exec_r5_drop",
      sandboxId: "sbx_drop",
      sessionName: "sess_drop",
      timeoutSec: 600,
      startedAt: now,
      golden,
      compiled,
      toolchain: unit.toolchain,
    });
    const svc = new BrokerService({
      config: harness.config,
      profiles: harness.service.policyContext.profiles,
      store: harness.store,
      client: {
        async list() {
          return { items: [], nextCursor: null };
        },
        async create() {
          throw new Error("no create");
        },
        async connect() {
          return stub;
        },
      },
    });
    await svc.reconcileShard("exec_r5_drop", shardKey);
    assert.equal(destroyed, true);
    const after = await svc.getExecution("exec_r5_drop");
    assert.equal(after.outcome, "infrastructure_failed", "broker-destroyed VM must never remain non-retryable unknown");
    assert.equal(after.shards[0]!.attempts[0]!.retryable, true);
    const retry = await svc.startExecution(
      buildStartRequest(golden, { attempt: 2, previousExecutionId: "exec_r5_drop" }),
    );
    assert.ok(retry.execution.execution_id);
  } finally {
    await harness.cleanup();
  }
});

test("R2-8 / CI Node 22: pending exec and files RPCs keep event loop alive with mock WS (no unsettled exit 13 / cancelledByParent)", async () => {
  const { execFileSync } = await import("node:child_process");
  const script = `
    import { RealRailwayClient } from ${JSON.stringify(new URL("../src/railway/real-client.js", import.meta.url).href)};
    class MockWS {
      static OPEN = 1;
      readyState = 0;
      constructor() { queueMicrotask(() => { this.readyState = 1; this.onopen?.(); }); }
      send(raw) {
        const f = JSON.parse(raw);
        if (f.type === "exec_hello") queueMicrotask(() => this.onmessage?.({ data: JSON.stringify({ type: "exec_capabilities" }) }));
      }
      close() { this.readyState = 3; }
      addEventListener() {}
      removeEventListener() {}
    }
    const fetchImpl = async (_u, init) => {
      const b = JSON.parse(String(init.body));
      if (b.query.includes("RailwayGenerateShellToken")) return Response.json({ data: { generateShellToken: "jwt" } });
      return Response.json({ data: { sandbox: { id: "sbx_1", status: "RUNNING", networkIsolation: "ISOLATED", environmentId: "env-1", region: "us-west1", createdAt: new Date().toISOString() } } });
    };
    const c = new RealRailwayClient({ token: "rw_valid_token_123456", environmentId: "env-1", fetchImpl, webSocketImpl: MockWS, killGraceMs: 20, execSettleTimeoutMs: 20, filesTimeoutMs: 60 });
    const h = await c.connect("sbx_1");
    try { await h.exec("true", { timeoutSec: 0.05 }); } catch (e) { console.log("EXEC_SETTLED", e.name, e.timedOut); }
    try { await h.statFile("/qaas/out/missing"); } catch (e) { console.log("STAT_SETTLED", e.name); }
  `;
  const out = execFileSync(process.execPath, ["--input-type=module", "-e", script], {
    encoding: "utf8",
    timeout: 10_000,
  });
  assert.match(out, /EXEC_SETTLED ExecInterruptedError true/);
  assert.match(out, /STAT_SETTLED RailwayConnectionError/);
});
