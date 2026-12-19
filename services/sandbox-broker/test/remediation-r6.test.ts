import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { FakeRailwayClient } from "../src/railway/fake-client.js";
import { RailwayConnectionError } from "../src/railway/types.js";
import { createBrokerServer } from "../src/server.js";
import { SERVICE_TOKEN, buildStartRequest, createHarness, loadGoldenRunSpec, waitForTerminal } from "./helpers.js";

function failDestroyFor(client: FakeRailwayClient, shouldFail: (sandboxId: string) => boolean) {
  let attempts = 0;
  const origDestroy = client._destroy.bind(client);
  client._destroy = (record: Parameters<FakeRailwayClient["_destroy"]>[0]) => {
    if (shouldFail(record.id)) {
      attempts += 1;
      return Promise.reject(new RailwayConnectionError(`injected destroy transport failure for ${record.id}`));
    }
    return origDestroy(record);
  };
  return () => attempts;
}

test("R3-B1: reconcileShard retries failed destroy on terminal passed attempt without altering outcome or audit fields", async () => {
  const harness = await createHarness();
  let failDestroy = true;
  const destroyCalls = failDestroyFor(harness.client, () => failDestroy);
  try {
    const golden = await loadGoldenRunSpec();
    const started = await harness.service.startExecution(buildStartRequest(golden));
    const done = await waitForTerminal(harness.service, started.execution.execution_id);
    await harness.service.waitForIdle();
    const shard = done.shards[0]!;
    const attempt = shard.attempts[0]!;
    assert.equal(done.outcome, "passed");
    assert.equal(attempt.provenance?.destroyed, false);
    assert.equal(harness.client.stats.activeSandboxes, 1, "failed destroy leaves VM running");
    const destroyCallsBefore = destroyCalls();
    assert.equal(destroyCallsBefore, 1);

    failDestroy = false;
    await harness.service.reconcileShard(done.execution_id, shard.shard_key);

    const after = await harness.service.getExecution(done.execution_id);
    const afterAttempt = after.shards[0]!.attempts[0]!;
    assert.equal(destroyCalls(), 2, "reconcileShard on terminal-undestroyed attempt must retry destroy");
    assert.equal(afterAttempt.provenance?.destroyed, true);
    assert.equal(afterAttempt.provision_intent?.state, "destroyed");
    assert.equal(harness.client.stats.activeSandboxes, 0);
    assert.equal(after.outcome, "passed");
    assert.equal(afterAttempt.outcome, "passed");
    assert.equal(afterAttempt.state, "passed");
    assert.equal(afterAttempt.classification, attempt.classification);
    assert.equal(afterAttempt.ended_at, attempt.ended_at, "terminal ended_at must not change on destroy retry");
    assert.deepEqual(afterAttempt.artifacts, attempt.artifacts);
    assert.equal(afterAttempt.sandbox_id, attempt.sandbox_id);

    await harness.service.reconcileShard(done.execution_id, shard.shard_key);
    assert.equal(destroyCalls(), 2, "already-destroyed terminal attempt must not call destroy again");
  } finally {
    await harness.cleanup();
  }
});

test("R3-B1 / PR #45: SPI /execution/reconcile and REST /v1/reconcile retry terminal-undestroyed teardown scoped to target run only", async () => {
  const harness = await createHarness();
  let failDestroy = true;
  failDestroyFor(harness.client, () => failDestroy);
  const server = createBrokerServer({ service: harness.service });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  const headers = { authorization: `Bearer ${SERVICE_TOKEN}`, "content-type": "application/json" };
  try {
    const golden = await loadGoldenRunSpec();
    golden.resources.max_concurrent_shards = 2;
    const runA = await harness.service.startExecution(
      buildStartRequest(golden, {
        shards: [
          { ordinal: 1, total: 2, parameters: { suite_path: "tests/unit" } },
          { ordinal: 2, total: 2, parameters: { suite_path: "tests/unit" } },
        ],
      }),
    );
    const specB = structuredClone(golden);
    specB.run_id = "55555555-5555-4555-8555-5555555556b1";
    specB.idempotency_key = "r6-sibling-b-0001";
    const runB = await harness.service.startExecution(buildStartRequest(specB));
    await waitForTerminal(harness.service, runA.execution.execution_id);
    await waitForTerminal(harness.service, runB.execution.execution_id);
    await harness.service.waitForIdle();
    assert.equal(harness.client.stats.activeSandboxes, 3, "all 3 VMs leaked while destroy fails");

    failDestroy = false;
    const spiResp = await fetch(`http://127.0.0.1:${port}/execution/reconcile`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        contract_version: "1.1.0",
        identity: {
          instance_id: golden.instance_id,
          run_id: golden.run_id,
          attempt: 1,
          idempotency_key: golden.idempotency_key,
        },
        provider_handle: runA.execution.execution_id,
        reason: "destroy",
      }),
    });
    assert.equal(spiResp.status, 200);
    const spiBody = (await spiResp.json()) as { state: string; provider_handle: string };
    assert.equal(spiBody.state, "succeeded");
    assert.equal(spiBody.provider_handle, runA.execution.execution_id);

    const afterA = await harness.service.getExecution(runA.execution.execution_id);
    assert.equal(afterA.outcome, "passed");
    assert.ok(afterA.shards.every((s) => s.attempts[0]?.provenance?.destroyed === true));
    assert.equal(harness.client.stats.activeSandboxes, 1, "sibling run B's VM must NOT be destroyed by run A reconcile");

    const restResp = await fetch(`http://127.0.0.1:${port}/v1/reconcile`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        instance_id: golden.instance_id,
        execution_id: runB.execution.execution_id,
        include_orphans: false,
      }),
    });
    assert.equal(restResp.status, 200);
    const restBody = (await restResp.json()) as { destroyed_orphans: string[] };
    assert.deepEqual(restBody.destroyed_orphans, [], "bound teardown retry is not an orphan sweep");
    const afterB = await harness.service.getExecution(runB.execution.execution_id);
    assert.equal(afterB.outcome, "passed");
    assert.equal(afterB.shards[0]?.attempts[0]?.provenance?.destroyed, true);
    assert.equal(harness.client.stats.activeSandboxes, 0);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await harness.cleanup();
  }
});

test("R3-B1: terminal cancelExecution retries own undestroyed VM without setting cancellation_requested or changing passed outcome", async () => {
  const harness = await createHarness();
  let failDestroy = true;
  failDestroyFor(harness.client, () => failDestroy);
  try {
    const golden = await loadGoldenRunSpec();
    const started = await harness.service.startExecution(buildStartRequest(golden));
    await waitForTerminal(harness.service, started.execution.execution_id);
    await harness.service.waitForIdle();
    const before = await harness.service.getExecution(started.execution.execution_id);
    assert.equal(before.outcome, "passed");
    assert.equal(before.cancellation_requested, false);
    assert.equal(before.shards[0]?.attempts[0]?.provenance?.destroyed, false);

    failDestroy = false;
    const after = await harness.service.cancelExecution(before.execution_id, "bridge destroy_sandbox nudge", 0);
    assert.equal(after.outcome, "passed");
    assert.equal(after.cancellation_requested, false, "terminal cancel nudge must not rewrite cancellation_requested");
    assert.equal(after.shards[0]?.attempts[0]?.provenance?.destroyed, true);
    assert.equal(harness.client.stats.activeSandboxes, 0);
  } finally {
    await harness.cleanup();
  }
});

test("R3-B1: concurrent reconcileShard + SPI reconcile + cancelExecution coalesce to one destroy and preserve cancelled outcome", async () => {
  const harness = await createHarness({ configOverrides: { killGraceMs: 20 } });
  let failDestroy = true;
  const destroyCalls = failDestroyFor(harness.client, () => failDestroy);
  const server = createBrokerServer({ service: harness.service });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  const headers = { authorization: `Bearer ${SERVICE_TOKEN}`, "content-type": "application/json" };
  try {
    const golden = await loadGoldenRunSpec();
    harness.client.enqueueScenario({ kind: "timeout" });
    const started = await harness.service.startExecution(buildStartRequest(golden));
    for (let i = 0; i < 200; i += 1) {
      const snap = await harness.service.getExecution(started.execution.execution_id);
      if (snap.shards[0]?.state === "running") break;
      await new Promise((r) => setTimeout(r, 5));
    }
    await harness.service.cancelExecution(started.execution.execution_id, "operator stop", 10);
    await waitForTerminal(harness.service, started.execution.execution_id);
    await harness.service.waitForIdle();
    const before = await harness.service.getExecution(started.execution.execution_id);
    assert.equal(before.outcome, "cancelled");
    assert.equal(before.shards[0]?.attempts[0]?.provenance?.destroyed, false);
    const callsBefore = destroyCalls();

    failDestroy = false;
    const shardKey = before.shards[0]!.shard_key;
    const spiCall = () =>
      fetch(`http://127.0.0.1:${port}/execution/reconcile`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          contract_version: "1.1.0",
          identity: {
            instance_id: golden.instance_id,
            run_id: golden.run_id,
            attempt: 1,
            idempotency_key: golden.idempotency_key,
          },
          provider_handle: before.execution_id,
          reason: "destroy",
        }),
      }).then((r) => r.json() as Promise<{ state: string }>);

    const results = await Promise.all([
      harness.service.reconcileShard(before.execution_id, shardKey),
      harness.service.reconcileShard(before.execution_id, shardKey),
      spiCall(),
      spiCall(),
      spiCall(),
      harness.service.cancelExecution(before.execution_id, "nudge-1", 0),
      harness.service.cancelExecution(before.execution_id, "nudge-2", 0),
    ]);
    for (const r of results.slice(2, 5)) {
      assert.equal((r as { state: string }).state, "cancelled");
    }
    assert.equal(destroyCalls() - callsBefore, 1, "concurrent terminal teardown retries must coalesce to a single destroy call");
    const after = await harness.service.getExecution(before.execution_id);
    assert.equal(after.outcome, "cancelled");
    assert.equal(after.shards[0]?.attempts[0]?.provenance?.destroyed, true);
    assert.equal(harness.client.stats.activeSandboxes, 0);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await harness.cleanup();
  }
});

test("R3-B1: persistent destroy failure keeps terminal outcome intact and later reconcile converges once destroy recovers", async () => {
  const harness = await createHarness();
  let failDestroy = true;
  failDestroyFor(harness.client, () => failDestroy);
  try {
    const golden = await loadGoldenRunSpec();
    const started = await harness.service.startExecution(buildStartRequest(golden));
    await waitForTerminal(harness.service, started.execution.execution_id);
    await harness.service.waitForIdle();
    const shardKey = (await harness.service.getExecution(started.execution.execution_id)).shards[0]!.shard_key;

    await harness.service.reconcileShard(started.execution.execution_id, shardKey);
    const stillFailed = await harness.service.getExecution(started.execution.execution_id);
    assert.equal(stillFailed.outcome, "passed");
    assert.equal(stillFailed.shards[0]?.attempts[0]?.provenance?.destroyed, false);
    assert.equal(harness.client.stats.activeSandboxes, 1);

    failDestroy = false;
    await harness.service.reconcileShard(started.execution.execution_id, shardKey);
    const recovered = await harness.service.getExecution(started.execution.execution_id);
    assert.equal(recovered.outcome, "passed");
    assert.equal(recovered.shards[0]?.attempts[0]?.provenance?.destroyed, true);
    assert.equal(harness.client.stats.activeSandboxes, 0);
  } finally {
    await harness.cleanup();
  }
});
