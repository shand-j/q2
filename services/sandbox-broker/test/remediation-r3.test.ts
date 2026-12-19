import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { buildBootstrapScript, buildRunnerExecCommand } from "../src/bootstrap.js";
import { buildEgressPlan, renderNftablesRuleset } from "../src/egress.js";
import { BrokerError } from "../src/errors.js";
import { createBrokerServer } from "../src/server.js";
import {
  FakeRailwayClient,
  type FakeSandboxRecord,
} from "../src/railway/fake-client.js";
import {
  ExecNotStartedError,
  SandboxNotFoundError,
  type CreateSandboxRequest,
  type ExecHandleLike,
  type ExecOptions,
  type ExecResult,
  type SandboxFileEntry,
  type SandboxHandleLike,
} from "../src/railway/types.js";
import { BrokerService } from "../src/service.js";
import { FileStateStore } from "../src/store.js";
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

function shardSpecs(total: number, parameters: Record<string, unknown> = {}) {
  return Array.from({ length: total }, (_, i) => ({
    ordinal: i + 1,
    total,
    parameters: { suite_path: "tests/unit", ...parameters },
  }));
}

function deferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

class GatedExecHandle implements ExecHandleLike {
  readonly sessionName: Promise<string>;
  readonly #promise: Promise<ExecResult>;
  readonly #kill: (signal?: "TERM" | "KILL" | "INT") => Promise<boolean>;
  readonly #detach: () => Promise<string>;

  constructor(parts: {
    promise: Promise<ExecResult>;
    sessionName?: Promise<string>;
    kill?: (signal?: "TERM" | "KILL" | "INT") => Promise<boolean>;
    detach?: () => Promise<string>;
  }) {
    this.#promise = parts.promise;
    this.sessionName = parts.sessionName ?? Promise.resolve("gated-session");
    this.#kill = parts.kill ?? (async () => false);
    this.#detach = parts.detach ?? (async () => this.sessionName);
    this.sessionName.catch(() => undefined);
    this.#promise.catch(() => undefined);
  }

  get [Symbol.toStringTag](): string {
    return "GatedExecHandle";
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
  kill(signal?: "TERM" | "KILL" | "INT"): Promise<boolean> {
    return this.#kill(signal);
  }
  detach(): Promise<string> {
    return this.#detach();
  }
}

function pendingExecHandle(gate: Promise<unknown>, inner: () => ExecHandleLike): ExecHandleLike {
  let started: ExecHandleLike | undefined;
  const getInner = (): ExecHandleLike => (started ??= inner());
  return new GatedExecHandle({
    promise: gate.then(() => getInner()),
    kill: async (signal) => (started ? started.kill(signal) : false),
    detach: async () => getInner().detach(),
  });
}

test("Peer B1 / QA-2: cancel during in-flight client.create() (provisioning) never runs bootstrap or runner and destroys VM", async () => {
  const harness = await createHarness({ configOverrides: { killGraceMs: 20 } });
  const createEntered = deferred();
  const releaseCreate = deferred();
  const baseCreate = harness.client.create.bind(harness.client);
  harness.client.create = async (options: CreateSandboxRequest): Promise<SandboxHandleLike> => {
    createEntered.resolve();
    await releaseCreate.promise;
    return baseCreate(options);
  };
  try {
    const golden = await loadGoldenRunSpec();
    const started = await harness.service.startExecution(buildStartRequest(golden));
    await createEntered.promise;
    const cancelled = await harness.service.cancelExecution(
      started.execution.execution_id,
      "cancel during provisioning",
      10,
    );
    assert.equal(cancelled.cancellation_requested, true);
    releaseCreate.resolve();
    const final = await waitForTerminal(harness.service, started.execution.execution_id);
    await harness.service.waitForIdle();
    const vm = [...harness.client.sandboxes.values()][0];
    assert.ok(vm);
    assert.equal(final.outcome, "cancelled");
    assert.equal(vm.bootstrapCommand, null, "bootstrap must not run after cancel during create");
    assert.equal(vm.runnerCommand, null, "runner must never start after cancel during create");
    assert.equal(vm.destroyed, true);
    assert.equal(harness.client.stats.activeSandboxes, 0);
  } finally {
    releaseCreate.resolve();
    await harness.cleanup();
  }
});

test("Peer B1 / QA-2: cancel during gated root bootstrap aborts and never starts runner (peer repro)", async () => {
  const harness = await createHarness({ configOverrides: { killGraceMs: 20 } });
  const bootstrapEntered = deferred();
  const releaseBootstrap = deferred();
  const origExec = harness.client._exec.bind(harness.client);
  harness.client._exec = ((record: FakeSandboxRecord, command: string, options: ExecOptions): ExecHandleLike => {
    if (command.includes("# qaas-bootstrap-v1")) {
      bootstrapEntered.resolve();
      return pendingExecHandle(releaseBootstrap.promise, () => origExec(record, command, options));
    }
    return origExec(record, command, options);
  }) as unknown as FakeRailwayClient["_exec"];
  try {
    const golden = await loadGoldenRunSpec();
    const started = await harness.service.startExecution(buildStartRequest(golden));
    await bootstrapEntered.promise;
    await harness.service.cancelExecution(started.execution.execution_id, "cancel during bootstrap", 10);
    releaseBootstrap.resolve();
    const final = await waitForTerminal(harness.service, started.execution.execution_id);
    await harness.service.waitForIdle();
    const vm = [...harness.client.sandboxes.values()][0];
    assert.ok(vm);
    assert.equal(final.outcome, "cancelled");
    assert.equal(vm.runnerCommand, null, "runner started after cancel completed");
    assert.equal(vm.destroyed, true);
  } finally {
    releaseBootstrap.resolve();
    await harness.cleanup();
  }
});

test("Peer B2: restart with never-provisioned queued shard classifies retryable infrastructure_failed and permits attempt 2", async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-r3-queued-"));
  const statePath = path.join(tmp, "state.json");
  const config = makeTestConfig({
    statePath,
    maxConcurrency: 1,
    maxInstanceConcurrency: 1,
    maxSourceConcurrency: 1,
  });
  const profiles = await loadTestProfiles(config);
  const runnerEntered = deferred();
  const releaseRunner = deferred();
  const client1 = new FakeRailwayClient();
  const origExec1 = client1._exec.bind(client1);
  client1._exec = ((record: FakeSandboxRecord, command: string, options: ExecOptions): ExecHandleLike => {
    if (command.includes("# qaas-runner-exec-v1")) {
      runnerEntered.resolve();
      return pendingExecHandle(releaseRunner.promise, () => origExec1(record, command, options));
    }
    return origExec1(record, command, options);
  }) as unknown as FakeRailwayClient["_exec"];
  const store1 = new FileStateStore(statePath, { requireDedicatedMount: false });
  const service1 = new BrokerService({ config, profiles, store: store1, client: client1 });
  let service2: BrokerService | undefined;
  try {
    await service1.init();
    const golden = await loadGoldenRunSpec();
    golden.resources.max_concurrent_shards = 2;
    const started = await service1.startExecution(buildStartRequest(golden, { shards: shardSpecs(2) }));
    await runnerEntered.promise;
    const before = await service1.getExecution(started.execution.execution_id);
    assert.equal(before.shards[0]?.state, "running");
    assert.equal(before.shards[1]?.state, "queued");
    assert.equal(before.shards[1]?.attempts[0]?.provision_intent, null);

    // Abrupt crash: release lock without draining in-memory queue or destroying VMs.
    releaseRunner.resolve();
    await store1.close();

    const client2 = new FakeRailwayClient();
    const store2 = new FileStateStore(statePath, { requireDedicatedMount: false });
    service2 = new BrokerService({ config, profiles, store: store2, client: client2 });
    await service2.init();
    const after = await service2.getExecution(started.execution.execution_id);
    const queuedAfter = after.shards[1]?.attempts[0];
    assert.equal(queuedAfter?.outcome, "infrastructure_failed");
    assert.equal(queuedAfter?.retryable, true);
    assert.equal(after.state, "terminal");

    const retry = await service2.startExecution(
      buildStartRequest(golden, {
        attempt: 2,
        previousExecutionId: started.execution.execution_id,
        shards: shardSpecs(2),
      }),
    );
    const retried = await waitForTerminal(service2, retry.execution.execution_id);
    await service2.waitForIdle();
    assert.equal(retried.outcome, "passed");
    assert.equal(client2.stats.activeSandboxes, 0);
  } finally {
    releaseRunner.resolve();
    await service2?.close();
    await service1.close();
    await rm(tmp, { recursive: true, force: true });
  }
});

test("QA-1: startup orphan sweep does not destroy bound completed or in-flight VMs before reconcileShard (strict connect)", async () => {
  for (const mode of ["completed_result", "in_flight_reattach"] as const) {
    const tmp = await mkdtemp(path.join(tmpdir(), `qaas-r3-qa1-${mode}-`));
    const statePath = path.join(tmp, "state.json");
    const config = makeTestConfig({ statePath });
    const profiles = await loadTestProfiles(config);
    const client = new FakeRailwayClient({ defaultDelayMs: 200 });
    const origConnect = client.connect.bind(client);
    client.connect = async (id: string) => {
      const rec = client.sandboxes.get(id);
      if (!rec || rec.destroyed) throw new SandboxNotFoundError(id);
      return origConnect(id);
    };
    const runnerStarted = deferred();
    const finishRunner = deferred();
    const origExec = client._exec.bind(client);
    if (mode === "completed_result") {
      client._exec = ((record: FakeSandboxRecord, command: string, options: ExecOptions): ExecHandleLike => {
        if (command.includes("# qaas-runner-exec-v1")) {
          record.runnerCommand = command;
          const sessionName = options.sessionName ?? "sess_qa1";
          client._writeFile(
            record,
            "/qaas/out/result.json",
            JSON.stringify({ schema_version: "1.0.0", exit_code: 0, uid: 10001, gid: 10001 }),
          );
          client._writeFile(record, "/qaas/out/junit.xml", '<testsuites tests="1" failures="0"/>');
          client._writeFile(record, "/qaas/out/stdout.log", "1 passed");
          runnerStarted.resolve();
          return new GatedExecHandle({
            promise: finishRunner.promise.then(
              () =>
                ({
                  exitCode: 0,
                  stdout: "1 passed",
                  stderr: "",
                  truncated: false,
                  timedOut: false,
                }) satisfies ExecResult,
            ),
            sessionName: Promise.resolve(sessionName),
            kill: async () => true,
            detach: async () => sessionName,
          });
        }
        return origExec(record, command, options);
      }) as unknown as FakeRailwayClient["_exec"];
    }
    const store1 = new FileStateStore(statePath, { requireDedicatedMount: false });
    const service1 = new BrokerService({ config, profiles, store: store1, client });
    let service2: BrokerService | undefined;
    try {
      await service1.init();
      const golden = await loadGoldenRunSpec();
      const started = await service1.startExecution(buildStartRequest(golden));
      if (mode === "completed_result") {
        await runnerStarted.promise;
      }
      for (let i = 0; i < 200; i += 1) {
        const snap = await service1.getExecution(started.execution.execution_id);
        if (
          snap.shards[0]?.state === "running" &&
          snap.shards[0]?.attempts[0]?.sandbox_id &&
          client.stats.execCommands.some((c) => c.includes("# qaas-runner-exec-v1"))
        ) {
          break;
        }
        await new Promise((r) => setTimeout(r, 5));
      }
      const vmId = (await service1.getExecution(started.execution.execution_id)).shards[0]?.attempts[0]?.sandbox_id;
      assert.ok(vmId);
      await store1.close();
      const store2 = new FileStateStore(statePath, { requireDedicatedMount: false });
      service2 = new BrokerService({ config, profiles, store: store2, client });
      await service2.init();
      const after = await service2.getExecution(started.execution.execution_id);
      const vm = client.sandboxes.get(vmId);
      assert.equal(after.outcome, "passed", `${mode}: VM must survive orphan sweep and recover exit-0 result`);
      assert.equal(after.shards[0]?.attempts[0]?.exit_code, 0);
      assert.equal(vm?.destroyed, true, "VM is destroyed only after result recovery");
      assert.equal(client.stats.activeSandboxes, 0);
    } finally {
      finishRunner.resolve();
      await service2?.close();
      await service1.close();
      await rm(tmp, { recursive: true, force: true });
    }
  }
});

test("QA-3: runner symlink junit.xml -> /etc/shadow and blob zip path traversal never leak root files", async () => {
  const harness = await createHarness({ durable: true });
  try {
    const golden = await loadGoldenRunSpec();
    const canary = "root:$6$r3_shadow_canary_hash:20000:0:99999:7:::";
    const wrapSymlink = (handle: SandboxHandleLike): SandboxHandleLike => {
      const rec = harness.client.sandboxes.get(handle.id);
      assert.ok(rec);
      harness.client._writeFile(rec, "/etc/shadow", canary, 0o100600);
      handle.statFile = async (p: string): Promise<SandboxFileEntry> => {
        if (p.endsWith("/junit.xml")) {
          return { name: "junit.xml", size: canary.length, mode: 0o120777, isDir: false, modTime: new Date().toISOString() };
        }
        return {
          name: path.posix.basename(p),
          size: 16,
          mode: 0o100644,
          isDir: false,
          modTime: new Date().toISOString(),
        };
      };
      handle.readFileText = async (p: string): Promise<string> => {
        if (p === "/etc/shadow" || p.endsWith("/junit.xml")) return canary;
        if (p.endsWith("/result.json")) {
          return JSON.stringify({ schema_version: "1.0.0", exit_code: 0, uid: 10001, gid: 10001 });
        }
        if (p.endsWith("/egress-proof.json")) {
          const actual = rec.files.get("/etc/qaas/egress-proof.json");
          return actual ? new TextDecoder().decode(actual.data) : "{}";
        }
        return "1 passed";
      };
      handle.readFileStream = async (p: string) => {
        const text = await handle.readFileText(p);
        const bytes = new TextEncoder().encode(text);
        return new ReadableStream({ start(c) { c.enqueue(bytes); c.close(); } });
      };
      return handle;
    };
    const origCreate = harness.client.create.bind(harness.client);
    harness.client.create = async (opts) => wrapSymlink(await origCreate(opts));
    const spec = structuredClone(golden);
    spec.idempotency_key = "qa3-symlink-0001";
    const started = await harness.service.startExecution(buildStartRequest(spec));
    await harness.service.waitForIdle();
    const done = await harness.service.getExecution(started.execution.execution_id);
    const attempt = done.shards[0]?.attempts[0];
    assert.ok(attempt);
    assert.equal(attempt.artifacts.some((a) => a.evidence_kind === "junit_xml"), false, "symlink must not be recorded as evidence");
    assert.equal(JSON.stringify(attempt.report_data ?? {}).includes("r3_shadow_canary_hash"), false);
    const onDisk = await readFile(harness.config.statePath as string, "utf8");
    assert.equal(onDisk.includes("r3_shadow_canary_hash"), false, "root-only target leaked into state.json");
  } finally {
    await harness.cleanup();
  }

  const pwHarness = await createHarness();
  try {
    const golden = await loadGoldenRunSpec();
    const pw = pwHarness.service.policyContext.profiles.get("playwright");
    assert.ok(pw);
    const spec = structuredClone(golden);
    spec.idempotency_key = "qa3-zipslip-0001";
    spec.execution_profile = { profile_id: "playwright", version: "1.0.0", sha256: pw.digest };
    spec.runner_image_digest = pw.profile.image.split("@")[1] ?? "";
    spec.environment.egress_policy_ref = "netpol-playwright-v1";
    spec.environment.approved_targets = ["https://app.synthetic.internal"];
    spec.environment.authorization_ref = "authz-qa3";
    const origCreate = pwHarness.client.create.bind(pwHarness.client);
    pwHarness.client.create = async (opts) => {
      const h = await origCreate(opts);
      const rec = pwHarness.client.sandboxes.get(h.id);
      assert.ok(rec);
      pwHarness.client._writeFile(rec, "/etc/cron.d/evil.zip", "ROOT_ONLY_ZIP");
      h.listFiles = async (p: string) => {
        if (p.endsWith("/blob-report")) {
          return [{ name: "../../etc/cron.d/evil.zip", size: 14, mode: 0o100644, isDir: false, modTime: new Date().toISOString() }];
        }
        return [];
      };
      return h;
    };
    const started = await pwHarness.service.startExecution(
      buildStartRequest(spec, {
        profileId: "playwright",
        parameters: { suite_path: "tests/e2e", target_url: "https://app.synthetic.internal" },
      }),
    );
    await pwHarness.service.waitForIdle();
    const done = await pwHarness.service.getExecution(started.execution.execution_id);
    const artifacts = done.shards[0]?.attempts[0]?.artifacts ?? [];
    assert.equal(
      artifacts.some(
        (a) =>
          a.path.includes("..") ||
          (!a.path.startsWith("/qaas/evidence/") && a.path !== "/etc/qaas/egress-proof.json"),
      ),
      false,
    );
  } finally {
    await pwHarness.cleanup();
  }
});

test("Peer B4: Playwright command template emits JSON + blob on real runner, and blob-only runs recover via parsePlaywrightBlobZip", async () => {
  const harness = await createHarness();
  try {
    const golden = await loadGoldenRunSpec();
    const pw = harness.service.policyContext.profiles.get("playwright");
    assert.ok(pw);
    const spec = structuredClone(golden);
    spec.idempotency_key = "pw-real-contract-0001";
    spec.execution_profile = { profile_id: "playwright", version: "1.0.0", sha256: pw.digest };
    spec.runner_image_digest = pw.profile.image.split("@")[1] ?? "";
    spec.environment.egress_policy_ref = "netpol-playwright-v1";
    spec.environment.approved_targets = ["https://app.synthetic.internal"];
    spec.environment.authorization_ref = "authz-pw-real";
    const req = buildStartRequest(spec, {
      profileId: "playwright",
      parameters: { suite_path: "tests/e2e", target_url: "https://app.synthetic.internal" },
    });
    const compiled = harness.service.compile(req);
    const argv = compiled.shards[0]?.argv ?? [];
    assert.ok(argv.some((a) => a.includes("json")), `Playwright argv must enable json reporter: ${argv.join(" ")}`);
    const tpl = pw.profile.command_templates[pw.profile.command_template_id];
    assert.equal(tpl?.env["PLAYWRIGHT_JSON_OUTPUT_NAME"], "/qaas/out/playwright-results.json");
    assert.equal(tpl?.env["PLAYWRIGHT_BLOB_OUTPUT_DIR"], "/qaas/out/blob-report");

    // Simulate a real blob-only Playwright run where no playwright-results.json exists.
    const origExec = harness.client._exec.bind(harness.client);
    harness.client._exec = ((record: FakeSandboxRecord, command: string, options: ExecOptions): ExecHandleLike => {
      if (command.includes("# qaas-runner-exec-v1")) {
        const inner = origExec(record, command, options);
        return new GatedExecHandle({
          promise: Promise.resolve(inner).then((res) => {
            record.files.delete("/qaas/out/playwright-results.json");
            record.files.delete("/qaas/evidence/playwright-results.json");
            return res;
          }),
          sessionName: inner.sessionName,
          kill: (signal) => inner.kill(signal),
          detach: () => inner.detach(),
        });
      }
      return origExec(record, command, options);
    }) as unknown as FakeRailwayClient["_exec"];
    const started = await harness.service.startExecution(req);
    const done = await waitForTerminal(harness.service, started.execution.execution_id);
    await harness.service.waitForIdle();
    assert.equal(done.outcome, "passed", `blob-only Playwright must pass: ${done.shards[0]?.attempts[0]?.message}`);
    const report = await harness.service.getRunReport(done.execution_id);
    if (!("complete" in report) || report.workload !== "playwright") {
      assert.fail(`expected complete Playwright report, got ${JSON.stringify(report)}`);
    }
    assert.equal(report.complete, true);
    assert.equal(report.passed, true);
    assert.equal(report.stats["expected"], 3);
  } finally {
    await harness.cleanup();
  }
});

test("Peer B3: oversized JSON report is bounded before persistence into report_data / state.json", async () => {
  const harness = await createHarness({
    durable: true,
    configOverrides: { artifactMaxBytes: 4 * 1024 * 1024 },
  });
  try {
    const golden = await loadGoldenRunSpec();
    const pw = harness.service.policyContext.profiles.get("playwright");
    assert.ok(pw);
    const spec = structuredClone(golden);
    spec.idempotency_key = "b3-report-bound-0001";
    spec.execution_profile = { profile_id: "playwright", version: "1.0.0", sha256: pw.digest };
    spec.runner_image_digest = pw.profile.image.split("@")[1] ?? "";
    spec.environment.egress_policy_ref = "netpol-playwright-v1";
    spec.environment.approved_targets = ["https://app.synthetic.internal"];
    spec.environment.authorization_ref = "authz-b3";
    const hugeReport = JSON.stringify({
      stats: { expected: 3, unexpected: 0, flaky: 0, skipped: 0 },
      suites: [],
      errors: [],
      pad: "A".repeat(2 * 1024 * 1024),
    });
    harness.client.enqueueScenario({
      kind: "pass",
      artifactFiles: { "playwright-results.json": hugeReport },
    });
    const started = await harness.service.startExecution(
      buildStartRequest(spec, {
        profileId: "playwright",
        parameters: { suite_path: "tests/e2e", target_url: "https://app.synthetic.internal" },
      }),
    );
    await harness.service.waitForIdle();
    const done = await harness.service.getExecution(started.execution.execution_id);
    const reportData = done.shards[0]?.attempts[0]?.report_data ?? {};
    assert.ok(
      Buffer.byteLength(JSON.stringify(reportData)) <= 512 * 1024,
      `report_data must be bounded, got ${Buffer.byteLength(JSON.stringify(reportData))} bytes`,
    );
  } finally {
    await harness.cleanup();
  }
});

test("QA-5: concurrent in-process startExecution calls all resolve idempotently with one VM", async () => {
  const harness = await createHarness();
  try {
    const golden = await loadGoldenRunSpec();
    const req = buildStartRequest(golden);
    const settled = await Promise.allSettled(
      Array.from({ length: 6 }, () => harness.service.startExecution(req)),
    );
    await harness.service.waitForIdle();
    const fulfilled = settled.filter((s) => s.status === "fulfilled");
    const rejected = settled.filter((s) => s.status === "rejected");
    assert.equal(rejected.length, 0, `unexpected rejections: ${rejected.map((r) => String(r.reason)).join(", ")}`);
    assert.equal(fulfilled.length, 6);
    assert.equal(fulfilled.filter((s) => !s.value.duplicate).length, 1);
    assert.equal(fulfilled.filter((s) => s.value.duplicate).length, 5);
    assert.equal(new Set(fulfilled.map((s) => s.value.execution.execution_id)).size, 1);
    assert.equal(harness.client.stats.createCalls, 1);
  } finally {
    await harness.cleanup();
  }
});

test("Peer NB-1: SPI sha256 shard_keys validate against resolved signed profile when execution_profile.sha256 is omitted", async () => {
  const harness = await createHarness();
  try {
    const golden = await loadGoldenRunSpec();
    delete golden.execution_profile.sha256;
    const compiled = harness.service.compile(buildStartRequest(golden));
    const key = compiled.shards[0]?.shard_key as string;
    const viaSpi = harness.service.compile({
      contract_version: "1.1.0",
      identity: {
        instance_id: golden.instance_id,
        run_id: golden.run_id,
        attempt: 1,
        idempotency_key: golden.idempotency_key,
      },
      deadline: { timeout_seconds: 60 },
      payload: { run_spec: golden, shard_keys: [key] },
    });
    assert.equal(viaSpi.shards[0]?.shard_key, key);
  } finally {
    await harness.cleanup();
  }
});

test("Peer NB-2: SPI lookups by provider_handle reject mismatched identity", async () => {
  const harness = await createHarness();
  const server = createBrokerServer({ service: harness.service });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  try {
    const golden = await loadGoldenRunSpec();
    const a = await harness.service.startExecution(buildStartRequest(golden));
    const specB = structuredClone(golden);
    specB.run_id = "55555555-5555-4555-8555-5555555555b2";
    specB.idempotency_key = "run-b-0001";
    const b = await harness.service.startExecution(buildStartRequest(specB));
    await harness.service.waitForIdle();
    const identityB = {
      instance_id: specB.instance_id,
      run_id: specB.run_id,
      attempt: 1,
      idempotency_key: specB.idempotency_key,
    };
    for (const op of ["status", "shards", "logs", "reconcile"]) {
      const resp = await fetch(`http://127.0.0.1:${port}/execution/${op}`, {
        method: "POST",
        headers: { authorization: `Bearer ${SERVICE_TOKEN}`, "content-type": "application/json" },
        body: JSON.stringify({
          contract_version: "1.1.0",
          identity: identityB,
          provider_handle: a.execution.execution_id,
          ...(op === "reconcile" ? { reason: "mismatch" } : {}),
        }),
      });
      assert.notEqual(resp.status, 200, `${op} must not return run A for run B identity`);
      assert.ok([403, 409].includes(resp.status), `${op} returned ${resp.status}`);
    }
    assert.notEqual(a.execution.execution_id, b.execution.execution_id);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await harness.cleanup();
  }
});

test("OBS-3 / OBS-4: SPI start.deadline and REST identity attempt/idempotency_key are enforced", async () => {
  const harness = await createHarness();
  try {
    const golden = await loadGoldenRunSpec();
    const compiled = harness.service.compile(buildStartRequest(golden));
    const key = compiled.shards[0]?.shard_key as string;
    assert.throws(
      () =>
        harness.service.compile({
          contract_version: "1.1.0",
          identity: {
            instance_id: golden.instance_id,
            run_id: golden.run_id,
            attempt: 1,
            idempotency_key: golden.idempotency_key,
          },
          deadline: { timeout_seconds: 1, deadline_at: "2020-01-01T00:00:00Z" },
          payload: { run_spec: golden, shard_keys: [key] },
        }),
      (err: unknown) => err instanceof BrokerError && err.code === "POLICY_REJECTED",
    );

    const badAttempt = {
      ...buildStartRequest(golden),
      identity: {
        instance_id: INSTANCE_ID,
        run_id: golden.run_id,
        attempt: 99,
        idempotency_key: golden.idempotency_key,
      },
    };
    assert.throws(
      () => harness.service.compile(badAttempt),
      (err: unknown) => err instanceof BrokerError && err.code === "VALIDATION_FAILED",
    );

    const badKey = {
      ...buildStartRequest(golden),
      identity: {
        instance_id: INSTANCE_ID,
        run_id: golden.run_id,
        attempt: 1,
        idempotency_key: "unrelated-idempotency-key-0001",
      },
    };
    assert.throws(
      () => harness.service.compile(badKey),
      (err: unknown) => err instanceof BrokerError && (err.code === "IDEMPOTENCY_CONFLICT" || err.code === "VALIDATION_FAILED"),
    );
    assert.equal(harness.client.stats.createCalls, 0);
  } finally {
    await harness.cleanup();
  }
});

test("OBS-3: SPI start.deadline.timeout_seconds caps runner exec timeoutSec", async () => {
  const harness = await createHarness();
  const seenTimeouts: number[] = [];
  const origExec = harness.client._exec.bind(harness.client);
  harness.client._exec = ((record: FakeSandboxRecord, command: string, options: ExecOptions): ExecHandleLike => {
    if (command.includes("# qaas-runner-exec-v1") && options.timeoutSec !== undefined) {
      seenTimeouts.push(options.timeoutSec);
    }
    return origExec(record, command, options);
  }) as unknown as FakeRailwayClient["_exec"];
  try {
    const golden = await loadGoldenRunSpec();
    const compiled = harness.service.compile(buildStartRequest(golden));
    const started = await harness.service.startExecution({
      contract_version: "1.1.0",
      identity: {
        instance_id: golden.instance_id,
        run_id: golden.run_id,
        attempt: 1,
        idempotency_key: golden.idempotency_key,
      },
      deadline: { timeout_seconds: 2 },
      payload: { run_spec: golden, shard_keys: [compiled.shards[0]?.shard_key as string] },
    });
    await waitForTerminal(harness.service, started.execution.execution_id);
    await harness.service.waitForIdle();
    assert.ok(seenTimeouts.length === 1 && (seenTimeouts[0] ?? 999) <= 2, `expected capped timeout <= 2s, got ${seenTimeouts}`);
  } finally {
    await harness.cleanup();
  }
});

test("MicroVM carry-over + Peer NB-3 + OBS-5: bootstrap & runner scripts enforce live Railway invariants", async () => {
  const golden = await loadGoldenRunSpec();
  const plan = buildEgressPlan(
    [{ host: "app.synthetic.internal", ports: [443], purpose: "test_target" }],
    { resolverIp: "1.1.1.1", networkIsolation: "ISOLATED" },
  );
  const script = buildBootstrapScript({ plan });
  assert.equal(/apt-get|apk add|dnf install/.test(script), false, "no pre-firewall OS package install");
  assert.equal(/NFT_ACTIVE=0|iptables -P OUTPUT/.test(script), false, "unreachable iptables fallback removed");
  assert.ok(script.includes("nft -n list table inet qaas_egress"), "numeric nft readback required");

  const metaIdx = script.indexOf("@metadata_v4");
  const agentIdx = script.indexOf("meta skuid 0 oifname");
  const privIdx = script.indexOf("ip daddr @blocked_v4");
  const v6Idx = script.indexOf("ip6 daddr @blocked_v6");
  const ctIdx = script.indexOf("ct state established,related");
  assert.ok(metaIdx !== -1 && agentIdx > metaIdx, "platform agent exemption must follow cloud-metadata denies");
  assert.ok(privIdx > agentIdx && v6Idx > agentIdx, "platform agent exemption must precede private/IPv6 denies");
  assert.ok(ctIdx > privIdx && ctIdx > v6Idx, "ct established,related must follow all destination denies");

  assert.equal(/mount[^\n]*\/qaas\/out/.test(script), false, "/qaas/out must stay on root ext4 for SFTP visibility");
  assert.ok(script.includes("/qaas/scratch"), "size-capped scratch tmpfs expected");
  assert.ok(script.includes("/qaas/evidence"), "root-owned evidence staging directory expected");

  const runner = buildRunnerExecCommand({
    argv: ["python3", "-m", "pytest"],
    cwd: "/qaas/work",
    env: {},
    baseEnv: {},
    maxReplayBytes: 65536,
    maxArtifactBytes: 65536,
    evidencePaths: ["/qaas/out/junit.xml"],
    sessionName: "sess_test",
  } as Parameters<typeof buildRunnerExecCommand>[0]);
  assert.ok(/prlimit --fsize=|ulimit -f/.test(runner), "payload file-size cap required");
  assert.ok(runner.includes("[ ! -L"), "root wrapper must reject symlinks when staging evidence");
  assert.ok(runner.includes("/qaas/evidence"));

  const rendered = renderNftablesRuleset(plan, { "app.synthetic.internal": ["93.184.216.34"] }, []);
  const rMeta = rendered.indexOf("@metadata_v4");
  const rAgent = rendered.indexOf('meta skuid 0 oifname "eth0" counter accept');
  const rPriv = rendered.indexOf("@private_v4");
  const rCt = rendered.indexOf("ct state established,related");
  assert.ok(rMeta !== -1 && rAgent > rMeta && rPriv > rAgent && rCt > rPriv, `egress.ts rule order mismatch:\n${rendered}`);
  void golden;
});

test("Peer NB-4a: FileStateStore removes lockDir when lock acquisition fails after mkdir", async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-r3-lock-"));
  const statePath = path.join(tmp, "state.json");
  const lockDir = `${statePath}.lock.d`;
  try {
    const failing = new FileStateStore(statePath, {
      requireDedicatedMount: false,
      readBootId: () => Promise.reject(new Error("injected boot_id read failure")),
    });
    await assert.rejects(() => failing.init(), /boot_id read failure|Cannot acquire state store lock/);
    await failing.close();
    await assert.rejects(() => readFile(path.join(lockDir, "owner.json"), "utf8"), /ENOENT/);
    const { access } = await import("node:fs/promises");
    await assert.rejects(() => access(lockDir), /ENOENT/, "ownerless lockDir must be removed");

    const healthy = new FileStateStore(statePath, { requireDedicatedMount: false });
    await healthy.init();
    await healthy.close();
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test("Fake client rejects connect() to destroyed VMs matching RealRailwayClient semantics", async () => {
  const client = new FakeRailwayClient();
  const handle = await client.create({
    image: "python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1",
    resources: { cpu: 1, memoryGB: 1 },
    idleTimeoutMinutes: 15,
    networkIsolation: "ISOLATED",
    env: {},
    intentId: "intent_fake_destroy",
    idempotencyKey: "idem_fake_destroy",
  });
  await handle.destroy();
  await assert.rejects(() => client.connect(handle.id), SandboxNotFoundError);
  void (0 as unknown as ExecNotStartedError);
});
