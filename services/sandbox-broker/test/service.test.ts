import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { BrokerError } from "../src/errors.js";
import { mergeK6Summaries, mergePlaywrightReports, normalizePlaywrightReport, parsePlaywrightBlobZip } from "../src/reports.js";
import { FakeRailwayClient } from "../src/railway/fake-client.js";
import type { CreateSandboxRequest, SandboxHandleLike } from "../src/railway/types.js";
import { BrokerService } from "../src/service.js";
import { FileStateStore } from "../src/store.js";
import {
  buildStartRequest,
  createHarness,
  loadGoldenRunSpec,
  loadTestProfiles,
  makeTestConfig,
  waitForTerminal,
} from "./helpers.js";

async function waitForIdle(
  client: FakeRailwayClient,
  expectedCreates?: number,
  service?: BrokerService,
): Promise<void> {
  for (let i = 0; i < 200; i += 1) {
    await new Promise((resolve) => setImmediate(resolve));
    if (expectedCreates === undefined || client.stats.createCalls >= expectedCreates) {
      break;
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  if (service) {
    await service.waitForIdle();
  }
  assert.equal(client.stats.activeSandboxes, 0);
}

function shardSpecs(total: number, parameters: Record<string, unknown> = {}): Array<{ ordinal: number; total: number; parameters: Record<string, unknown> }> {
  return Array.from({ length: total }, (_, i) => ({
    ordinal: i + 1,
    total,
    parameters: { suite_path: "tests/unit", ...parameters },
  }));
}

test("AT-004-02 / NFR-004-01: repeated unit executions on fresh VMs produce deterministic shard keys, provenance, and classifications", async () => {
  const harness = await createHarness({ durable: true });
  try {
    const spec = await loadGoldenRunSpec();
    const req = buildStartRequest(spec, { shards: shardSpecs(4) });
    const first = await harness.service.startExecution(req);
    const duplicate = await harness.service.startExecution(req);
    assert.equal(duplicate.duplicate, true);
    assert.equal(duplicate.execution.execution_id, first.execution.execution_id);

    await waitForTerminal(harness.service, first.execution.execution_id);
    await waitForIdle(harness.client, 4, harness.service);
    const done1 = await harness.service.getExecution(first.execution.execution_id);
    assert.equal(harness.client.stats.createCalls, 4);
    assert.equal(done1.outcome, "passed");
    assert.equal(done1.complete, true);
    assert.equal(done1.shards.length, 4);
    const keys1 = done1.shards.map((s) => s.shard_key);
    assert.equal(new Set(keys1).size, 4);

    for (const shard of done1.shards) {
      const attempt = shard.attempts[0];
      assert.ok(attempt);
      assert.equal(attempt.state, "passed");
      assert.equal(attempt.provenance?.runner_uid, 10001);
      assert.equal(attempt.provenance?.runner_gid, 10001);
      assert.equal(attempt.provenance?.destroyed, true);
      assert.equal(attempt.provenance?.source_revision, spec.source.revision);
      assert.equal(attempt.provenance?.toolchain.locale, "C.UTF-8");
      assert.equal(attempt.provenance?.toolchain.timezone, "UTC");
      assert.equal(attempt.provenance?.toolchain.seed, 42);
      assert.equal(attempt.provenance?.dependencies[0]?.name, "postgres");
      assert.equal(attempt.provision_intent?.state, "destroyed");
    }

    const client2 = new FakeRailwayClient();
    const harness2 = await createHarness({ durable: true, client: client2 });
    try {
      const second = await harness2.service.startExecution(req);
      const done2 = await waitForTerminal(harness2.service, second.execution.execution_id);
      await waitForIdle(harness2.client, 4, harness2.service);
      assert.equal(done2.outcome, "passed");
      assert.equal(done2.run_spec_sha256, done1.run_spec_sha256);
      assert.deepEqual(done2.shards.map((s) => s.shard_key), keys1);
      assert.equal(harness2.client.stats.activeSandboxes, 0);
    } finally {
      await harness2.cleanup();
    }
  } finally {
    await harness.cleanup();
  }
});

test("AT-004-03 / NFR-004-02: adversarial probes are denied at VM boundary, root escape quarantined, missing firewall fails closed", async () => {
  const harness = await createHarness();
  try {
    const spec = await loadGoldenRunSpec();

    harness.client.enqueueScenario({ kind: "blocked_egress_probe" });
    const probe = await harness.service.startExecution(buildStartRequest(spec, { parameters: { suite_path: "tests/adversarial" } }));
    const probeDone = await waitForTerminal(harness.service, probe.execution.execution_id);
    await waitForIdle(harness.client);
    assert.equal(probeDone.outcome, "passed");
    assert.equal(probeDone.shards[0]?.attempts[0]?.egress_denials, 8);
    assert.equal(probeDone.shards[0]?.attempts[0]?.provenance?.destroyed, true);
    assert.equal(harness.service.health().healthy, true);

    const spec2 = structuredClone(spec);
    spec2.idempotency_key = `${spec.idempotency_key}:root-escape`;
    harness.client.enqueueScenario({ kind: "root_escape" });
    const rootRun = await harness.service.startExecution(buildStartRequest(spec2));
    const rootDone = await waitForTerminal(harness.service, rootRun.execution.execution_id);
    await waitForIdle(harness.client);
    assert.equal(rootDone.outcome, "quarantined");
    assert.equal(rootDone.shards[0]?.attempts[0]?.classification, "security_signal");
    assert.equal(rootDone.shards[0]?.attempts[0]?.provenance?.destroyed, true);

    const spec3 = structuredClone(spec);
    spec3.idempotency_key = `${spec.idempotency_key}:no-firewall`;
    harness.client.enqueueScenario({ kind: "bootstrap_failure" });
    const noFw = await harness.service.startExecution(buildStartRequest(spec3));
    const noFwDone = await waitForTerminal(harness.service, noFw.execution.execution_id);
    await waitForIdle(harness.client);
    assert.equal(noFwDone.outcome, "infrastructure_failed");
    assert.equal(noFwDone.shards[0]?.attempts[0]?.retryable, true);
    assert.ok(!harness.client.stats.execCommands.some((cmd) => cmd.includes("# qaas-runner-exec-v1") && harness.client.sandboxes.get("sbx_fake_0003")?.runnerCommand === cmd));
    assert.equal(harness.client.stats.activeSandboxes, 0);
  } finally {
    await harness.cleanup();
  }
});

test("AT-004-04: Playwright native sharding + blob merging and k6 distributed segmentation + summary merging", async () => {
  const harness = await createHarness({ configOverrides: { maxInstanceConcurrency: 4, maxSourceConcurrency: 4 } });
  try {
    const golden = await loadGoldenRunSpec();
    const pwProfile = harness.service.policyContext.profiles.get("playwright");
    const k6Profile = harness.service.policyContext.profiles.get("k6");
    assert.ok(pwProfile && k6Profile);

    const pwSpec = structuredClone(golden);
    pwSpec.run_id = "55555555-5555-4555-8555-555555555501";
    pwSpec.idempotency_key = "pw-run-001";
    pwSpec.execution_profile = { profile_id: "playwright", version: "1.0.0", sha256: pwProfile.digest };
    pwSpec.runner_image_digest = pwProfile.profile.image.split("@")[1] ?? "";
    pwSpec.environment.egress_policy_ref = "netpol-playwright-v1";
    pwSpec.environment.resource_size = "medium";
    pwSpec.environment.approved_targets = ["https://app.synthetic.internal"];
    pwSpec.environment.authorization_ref = "authz-pw-synthetic-001";

    const pwRun = await harness.service.startExecution(
      buildStartRequest(pwSpec, {
        profileId: "playwright",
        shards: shardSpecs(3, { suite_path: "tests/e2e", target_url: "https://app.synthetic.internal", workers: 2 }),
      }),
    );
    const pwDone = await waitForTerminal(harness.service, pwRun.execution.execution_id);
    await waitForIdle(harness.client);
    assert.equal(pwDone.outcome, "passed");

    const pwReports = [];
    for (const shard of pwDone.shards) {
      const attempt = shard.attempts[0];
      assert.ok(attempt);
      const blob = attempt.artifacts.find((a) => a.evidence_kind === "playwright_blob");
      const json = attempt.artifacts.find((a) => a.evidence_kind === "playwright_json");
      assert.ok(blob && json, "Playwright shard must retain blob and JSON reports");
      const record = [...harness.client.sandboxes.values()].find((s) => s.id === attempt.sandbox_id);
      assert.ok(record);
      assert.ok(record.runnerCommand?.includes(`--shard=${shard.ordinal}/3`));
      const zipBytes = record.files.get(blob.path)?.data;
      assert.ok(zipBytes);
      const parsedBlob = parsePlaywrightBlobZip(zipBytes);
      pwReports.push(normalizePlaywrightReport(parsedBlob, shard.ordinal, 3));
    }
    const mergedPw = mergePlaywrightReports(pwReports, 3);
    assert.equal(mergedPw.complete, true);
    assert.equal(mergedPw.passed, true);
    assert.equal(mergedPw.stats["expected"], 9);

    const partialPw = mergePlaywrightReports(pwReports.filter((_, i) => i !== 1), 3);
    assert.equal(partialPw.complete, false);
    assert.equal(partialPw.passed, false);
    assert.deepEqual(partialPw.missing_shards, [2]);

    const k6Spec = structuredClone(pwSpec);
    k6Spec.run_id = "55555555-5555-4555-8555-555555555502";
    k6Spec.idempotency_key = "k6-run-001";
    k6Spec.execution_profile = { profile_id: "k6", version: "1.0.0", sha256: k6Profile.digest };
    k6Spec.runner_image_digest = k6Profile.profile.image.split("@")[1] ?? "";
    k6Spec.environment.egress_policy_ref = "netpol-k6-v1";
    k6Spec.environment.external_target_approved = true;
    k6Spec.environment.authorization_ref = "authz-load-synthetic-001";

    const k6Run = await harness.service.startExecution(
      buildStartRequest(k6Spec, {
        profileId: "k6",
        shards: [
          { ordinal: 1, total: 2, parameters: { script_path: "tests/performance/checkout.js", target_url: "https://app.synthetic.internal", vus: 20 } },
          { ordinal: 2, total: 2, parameters: { script_path: "tests/performance/checkout.js", target_url: "https://app.synthetic.internal", vus: 20 } },
        ],
      }),
    );
    const k6Done = await waitForTerminal(harness.service, k6Run.execution.execution_id);
    await waitForIdle(harness.client);
    assert.equal(k6Done.outcome, "passed");

    const summaries = k6Done.shards.map((shard) => {
      const attempt = shard.attempts[0];
      assert.ok(attempt);
      const record = [...harness.client.sandboxes.values()].find((s) => s.id === attempt.sandbox_id);
      assert.ok(record);
      assert.ok(record.runnerCommand?.includes(`'--segment' '${shard.ordinal - 1}/2:${shard.ordinal}/2'`));
      const summaryArtifact = attempt.artifacts.find((a) => a.evidence_kind === "k6_summary");
      assert.ok(summaryArtifact);
      const raw = record.files.get(summaryArtifact.path)?.data;
      assert.ok(raw);
      return JSON.parse(new TextDecoder().decode(raw)) as Record<string, unknown>;
    });
    const mergedK6 = mergeK6Summaries(summaries, {
      expectedInstances: 2,
      maxVus: 100,
      maxRps: 1000,
      thresholds: { http_req_duration: "p(95)<500" },
    });
    assert.equal(mergedK6.complete, true);
    assert.equal(mergedK6.passed, true);
    assert.equal(mergedK6.metrics["http_reqs"]?.["count"], 200);
    assert.equal(mergedK6.metrics["http_reqs"]?.["rate"], 100);
    assert.equal(mergedK6.metrics["http_req_duration"]?.["p(95)"], 120);

    const partialK6 = mergeK6Summaries(summaries.slice(0, 1), { expectedInstances: 2 });
    assert.equal(partialK6.complete, false);
    assert.equal(partialK6.passed, false);
  } finally {
    await harness.cleanup();
  }
});

test("AT-004-04: per-instance and per-source concurrency ceilings stay below Railway workspace cap", async () => {
  const harness = await createHarness({
    configOverrides: {
      maxConcurrency: 8,
      railwaySandboxCap: 5,
      capHeadroom: 2,
      maxInstanceConcurrency: 3,
      maxSourceConcurrency: 1,
    },
  });
  try {
    const golden = await loadGoldenRunSpec();
    const req = buildStartRequest(golden, { shards: shardSpecs(4) });
    const { execution } = await harness.service.startExecution(req);
    await waitForTerminal(harness.service, execution.execution_id);
    await waitForIdle(harness.client);
    assert.equal(harness.client.stats.peakActiveSandboxes, 1, "per-source ceiling of 1 must serialize shards from one repo");
    assert.ok(harness.client.stats.peakActiveSandboxes < 5);
  } finally {
    await harness.cleanup();
  }

  const multi = await createHarness({
    configOverrides: {
      maxConcurrency: 2,
      railwaySandboxCap: 3,
      capHeadroom: 1,
      maxInstanceConcurrency: 2,
      maxSourceConcurrency: 2,
    },
  });
  try {
    const golden = await loadGoldenRunSpec();
    golden.resources.max_concurrent_shards = 5;
    const { execution } = await multi.service.startExecution(buildStartRequest(golden, { shards: shardSpecs(5) }));
    await waitForTerminal(multi.service, execution.execution_id);
    await waitForIdle(multi.client);
    assert.equal(multi.client.stats.peakActiveSandboxes, 2);
  } finally {
    await multi.cleanup();
  }
});

test("AT-004-05: terminal classification covers passed, failed, infrastructure_failed, cancelled, quarantined, and incomplete; missing results never pass", async () => {
  const harness = await createHarness({ configOverrides: { killGraceMs: 20 } });
  try {
    const golden = await loadGoldenRunSpec();
    const startWith = async (suffix: string, scenario: Parameters<FakeRailwayClient["enqueueScenario"]>[0]) => {
      const spec = structuredClone(golden);
      spec.run_id = `55555555-5555-4555-8555-5555555555${suffix}`;
      spec.idempotency_key = `synthetic-run-${suffix}`;
      harness.client.enqueueScenario(scenario);
      const { execution } = await harness.service.startExecution(buildStartRequest(spec));
      const done = await waitForTerminal(harness.service, execution.execution_id);
      await waitForIdle(harness.client);
      return done;
    };

    const passed = await startWith("10", { kind: "pass" });
    assert.equal(passed.outcome, "passed");

    const failedSpec = structuredClone(golden);
    failedSpec.run_id = "55555555-5555-4555-8555-555555555511";
    failedSpec.idempotency_key = "synthetic-run-11";
    harness.client.enqueueScenario({ kind: "fail", exitCode: 1 });
    const failedStart = await harness.service.startExecution(buildStartRequest(failedSpec));
    const failed = await waitForTerminal(harness.service, failedStart.execution.execution_id);
    await waitForIdle(harness.client);
    assert.equal(failed.outcome, "failed");
    assert.equal(failed.shards[0]?.attempts[0]?.classification, "test_failure");
    await assert.rejects(
      () =>
        harness.service.startExecution(
          buildStartRequest(failedSpec, {
            attempt: 2,
            previousExecutionId: failed.execution_id,
          }),
        ),
      (err: unknown) => err instanceof BrokerError && err.code === "RETRY_NOT_PERMITTED",
    );

    const missing = await startWith("12", { kind: "missing_result" });
    assert.equal(missing.outcome, "incomplete");
    assert.equal(missing.complete, false);
    assert.ok(missing.missing_required.some((m) => m.includes("result_json")));

    const missingShard = await startWith("13", { kind: "missing_shard_result" });
    assert.equal(missingShard.outcome, "incomplete");

    const infra = await startWith("14", { kind: "bootstrap_failure" });
    assert.equal(infra.outcome, "infrastructure_failed");
    assert.equal(infra.shards[0]?.attempts[0]?.retryable, true);

    const specCancel = structuredClone(golden);
    specCancel.run_id = "55555555-5555-4555-8555-555555555515";
    specCancel.idempotency_key = "run-cancel-15";
    harness.client.enqueueScenario({ kind: "timeout" });
    const running = await harness.service.startExecution(buildStartRequest(specCancel));
    for (let i = 0; i < 100; i += 1) {
      const snap = await harness.service.getExecution(running.execution.execution_id);
      if (snap.shards[0]?.state === "running") break;
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    const cancelled = await harness.service.cancelExecution(running.execution.execution_id, "operator stop", 10);
    await waitForTerminal(harness.service, running.execution.execution_id);
    await waitForIdle(harness.client);
    assert.equal(cancelled.cancellation_requested, true);
    const finalCancel = await harness.service.getExecution(running.execution.execution_id);
    assert.equal(finalCancel.outcome, "cancelled");
    assert.ok(harness.client.stats.killSignals.includes("TERM"));
    assert.equal(harness.service.credentials.activeCount(), 0);

    const bounded = await harness.service.getLogs(passed.execution_id, { limit: 2, afterSequence: 0 });
    assert.ok(bounded.length <= 2);
    for (const chunk of bounded) {
      assert.equal(chunk.execution_id, passed.execution_id);
    }
  } finally {
    await harness.cleanup();
  }
});

test("AT-004-05: unknown outcome reconnects by durable session name; linked infra retry preserves prior attempt history", async () => {
  const harness = await createHarness({ durable: true });
  try {
    const golden = await loadGoldenRunSpec();
    harness.client.enqueueScenario({ kind: "disconnect_then_pass", disconnectAfterMs: 5, finishAfterMs: 20 });
    const { execution } = await harness.service.startExecution(buildStartRequest(golden));
    const done = await waitForTerminal(harness.service, execution.execution_id);
    await waitForIdle(harness.client);
    assert.equal(done.outcome, "passed");
    assert.equal(done.shards[0]?.attempts[0]?.state, "passed");
    assert.ok(harness.client.stats.destroyedIds.includes("sbx_fake_0001"));

    const spec2 = structuredClone(golden);
    spec2.run_id = "55555555-5555-4555-8555-555555555520";
    spec2.idempotency_key = "retry-lineage-20";
    harness.client.failNextCreate("sbx_fake_0002");
    const failedStart = await harness.service.startExecution(buildStartRequest(spec2));
    const failed = await waitForTerminal(harness.service, failedStart.execution.execution_id);
    await waitForIdle(harness.client);
    assert.equal(failed.outcome, "infrastructure_failed");
    const priorAttemptSnapshot = structuredClone(failed.shards[0]?.attempts[0]);
    const priorLogs = await harness.service.getLogs(failed.execution_id);

    const retrySpec = structuredClone(spec2);
    const retryStart = await harness.service.startExecution(
      buildStartRequest(retrySpec, {
        attempt: 2,
        previousExecutionId: failed.execution_id,
      }),
    );
    assert.notEqual(retryStart.execution.execution_id, failed.execution_id);
    const retried = await waitForTerminal(harness.service, retryStart.execution.execution_id);
    await waitForIdle(harness.client);
    assert.equal(retried.outcome, "passed");
    assert.equal(retried.run_spec_sha256, failed.run_spec_sha256);
    assert.equal(retried.shards[0]?.shard_key, failed.shards[0]?.shard_key);
    assert.equal(retried.shards[0]?.attempts[0]?.retry_of_execution_id, failed.execution_id);
    assert.notEqual(retried.shards[0]?.attempts[0]?.sandbox_id, priorAttemptSnapshot?.sandbox_id);

    const preserved = await harness.service.getExecution(failed.execution_id);
    assert.deepEqual(preserved.shards[0]?.attempts[0], priorAttemptSnapshot, "prior attempt must never be overwritten by retry");
    assert.deepEqual(await harness.service.getLogs(failed.execution_id), priorLogs, "prior attempt logs must remain intact");

    await harness.service.close();
    const reloadedStore = new FileStateStore(harness.config.statePath as string, { requireDedicatedMount: false });
    await reloadedStore.init();
    const reloaded = await reloadedStore.getExecution(failed.execution_id);
    assert.equal(reloaded?.outcome, "infrastructure_failed");
    assert.equal(reloaded?.shards[0]?.attempts[0]?.sandbox_id, priorAttemptSnapshot?.sandbox_id);
    await reloadedStore.close();
  } finally {
    await harness.cleanup();
  }
});

test("audit (c): crash after sandboxCreate before saving sandbox_id reconciles via paginated client.list()", async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-orphan-"));
  const statePath = path.join(tmp, "state.json");
  const client = new FakeRailwayClient({ pageSize: 1 });
  const config = makeTestConfig({ statePath, maxInstanceConcurrency: 1 });
  const profiles = await loadTestProfiles(config);
  let hangCreate = false;
  let createdHandle: SandboxHandleLike | null = null;
  let releaseHang: (() => void) | undefined;

  const baseClient = client;
  const hangingClient = {
    list: baseClient.list.bind(baseClient),
    connect: baseClient.connect.bind(baseClient),
    async create(options: CreateSandboxRequest): Promise<SandboxHandleLike> {
      const handle = await baseClient.create(options);
      if (hangCreate) {
        createdHandle = handle;
        await new Promise<void>((resolve) => {
          releaseHang = resolve;
        });
      }
      return handle;
    },
  };

  try {
    const store1 = new FileStateStore(statePath, { requireDedicatedMount: false });
    const service1 = new BrokerService({ config, profiles, store: store1, client: hangingClient });
    await service1.init();
    hangCreate = true;
    const golden = await loadGoldenRunSpec();
    await service1.startExecution(buildStartRequest(golden));
    for (let i = 0; i < 100 && !createdHandle; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    assert.ok(createdHandle, "sandbox was created remotely");
    const orphanId = (createdHandle as SandboxHandleLike).id;
    const midFlight = (await store1.listExecutions())[0];
    const midAttempt = midFlight?.shards[0]?.attempts[0];
    assert.equal(midAttempt?.sandbox_id, null, "crash window: sandbox_id not yet persisted");
    assert.equal(midAttempt?.provision_intent?.state, "creating");
    assert.equal(client.stats.activeSandboxes, 1);

    releaseHang?.();
    await service1.close();

    const store2 = new FileStateStore(statePath, { requireDedicatedMount: false });
    const service2 = new BrokerService({ config, profiles, store: store2, client });
    await service2.init();
    for (let i = 0; i < 100 && client.stats.activeSandboxes > 0; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    assert.equal(client.stats.activeSandboxes, 0, "startup recovery must destroy the orphan VM");
    assert.ok(client.stats.listPageCalls >= 1);
    assert.ok(client.stats.destroyedIds.includes(orphanId));
    await service2.close();

    const store3 = new FileStateStore(statePath, { requireDedicatedMount: false });
    const adoptClient = new FakeRailwayClient({ pageSize: 1 });
    const service3 = new BrokerService({ config, profiles, store: store3, client: adoptClient });
    await service3.init();
    const spec2 = structuredClone(golden);
    spec2.idempotency_key = `${spec2.idempotency_key}:adopt`;
    const templateExec = (await store3.listExecutions())[0];
    assert.ok(templateExec);
    const adoptedExec = structuredClone(templateExec);
    adoptedExec.execution_id = "exec_adopt_crash_window";
    adoptedExec.idempotency_key = spec2.idempotency_key;
    adoptedExec.outcome = "unknown";
    adoptedExec.state = "reconciling";
    const adoptShard = adoptedExec.shards[0];
    const adoptAttempt = adoptShard?.attempts[0];
    assert.ok(adoptShard && adoptAttempt);
    adoptAttempt.sandbox_id = null;
    adoptAttempt.outcome = "unknown";
    adoptAttempt.state = "unknown";
    adoptShard.state = "unknown";
    adoptShard.outcome = "unknown";
    const intentId = "intent_adopt_crash_window";
    adoptAttempt.provision_intent = {
      intent_id: intentId,
      idempotency_key: adoptAttempt.idempotency_key,
      execution_id: adoptedExec.execution_id,
      shard_key: adoptShard.shard_key,
      attempt: 1,
      profile_digest: adoptedExec.profile_digest,
      image: "python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1",
      region: "us-west1",
      network_isolation: "ISOLATED",
      resource_size: "small",
      egress_policy_sha256: `sha256:${"a".repeat(64)}`,
      session_name: "sess_adopt_window",
      state: "creating",
      created_at: new Date(Date.now() - 1000).toISOString(),
    };
    await adoptClient.create({
      image: adoptAttempt.provision_intent.image,
      resources: { cpu: 2, memoryGB: 4 },
      region: "us-west1",
      idleTimeoutMinutes: 15,
      networkIsolation: "ISOLATED",
      env: {
        QAAS_INSTANCE_ID: config.instanceId,
        QAAS_RUN_ID: adoptedExec.run_id,
        QAAS_EXECUTION_ID: adoptedExec.execution_id,
        QAAS_SHARD_KEY: adoptShard.shard_key,
        QAAS_PROVISION_INTENT_ID: intentId,
      },
      intentId,
      idempotencyKey: adoptAttempt.idempotency_key,
    });
    const orphanRecord = [...adoptClient.sandboxes.values()][0];
    assert.ok(orphanRecord);
    adoptClient._writeFile(
      orphanRecord,
      "/qaas/out/result.json",
      JSON.stringify({ schema_version: "1.0.0", exit_code: 0, uid: 10001, gid: 10001 }),
    );
    adoptClient._writeFile(orphanRecord, "/qaas/out/junit.xml", '<testsuites tests="1" failures="0"/>');
    adoptClient._writeFile(orphanRecord, "/qaas/out/stdout.log", "1 passed");
    adoptClient._writeFile(
      orphanRecord,
      "/etc/qaas/egress-proof.json",
      JSON.stringify({ policy_sha256: adoptAttempt.provision_intent.egress_policy_sha256, default_policy: "drop", nft_active: 1 }),
    );
    await store3.insertExecution(adoptedExec);

    const recovered = await service3.reconcile({ instance_id: config.instanceId, include_orphans: true });
    assert.equal(recovered.adopted_sandboxes.length, 1);
    assert.equal(recovered.adopted_sandboxes[0]?.sandbox_id, orphanRecord.id);
    const afterAdopt = await service3.getExecution(adoptedExec.execution_id);
    assert.equal(afterAdopt.outcome, "passed");
    assert.equal(afterAdopt.shards[0]?.attempts[0]?.provenance?.destroyed, true);
    assert.equal(adoptClient.stats.activeSandboxes, 0);
    await service3.close();
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test("audit (c): missing session_name after crash does not misclassify an exit-0 result.json as failed", async () => {
  const harness = await createHarness({ durable: true });
  try {
    const golden = await loadGoldenRunSpec();
    harness.client.enqueueScenario({ kind: "disconnect_then_pass", disconnectAfterMs: 5, finishAfterMs: 200 });
    const { execution } = await harness.service.startExecution(buildStartRequest(golden));
    for (let i = 0; i < 100 && harness.client.stats.execCommands.length < 2; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    await new Promise((resolve) => setTimeout(resolve, 30));
    await harness.store.updateExecution(execution.execution_id, (draft) => {
      const shard = draft.shards[0];
      const attempt = shard?.attempts[0];
      if (shard && attempt) {
        attempt.session_name = null;
        attempt.state = "unknown";
        attempt.outcome = "unknown";
        shard.state = "unknown";
        shard.outcome = "unknown";
        draft.state = "reconciling";
        draft.outcome = "unknown";
      }
    });
    await harness.service.reconcileShard(execution.execution_id, (await harness.service.getExecution(execution.execution_id)).shards[0]?.shard_key ?? "");
    const recovered = await harness.service.getExecution(execution.execution_id);
    assert.equal(recovered.outcome, "passed", "result.json exit_code=0 with uid=10001 must pass even when session_name was lost");
    assert.equal(recovered.shards[0]?.attempts[0]?.exit_code, 0);
  } finally {
    await harness.cleanup();
  }
});

test("audit (c): streaming log persistence failures are never swallowed and fail the shard closed", async () => {
  const harness = await createHarness();
  try {
    const golden = await loadGoldenRunSpec();
    const originalAppend = harness.store.appendLog.bind(harness.store);
    harness.store.appendLog = (chunk) => {
      if (chunk.stream === "stdout") {
        return Promise.reject(new BrokerError("STATE_UNAVAILABLE", "Injected disk full on log append"));
      }
      return originalAppend(chunk);
    };
    const { execution } = await harness.service.startExecution(buildStartRequest(golden));
    const done = await waitForTerminal(harness.service, execution.execution_id);
    await waitForIdle(harness.client);
    assert.equal(done.outcome, "infrastructure_failed");
    assert.equal(done.shards[0]?.attempts[0]?.error_code, "STATE_UNAVAILABLE");
  } finally {
    await harness.cleanup();
  }
});
