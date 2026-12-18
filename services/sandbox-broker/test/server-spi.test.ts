import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { getSchemaBundle, type OperationResult } from "../src/contracts.js";
import { createBrokerServer } from "../src/server.js";
import {
  INSTANCE_ID,
  RUN_ID,
  SERVICE_TOKEN,
  createHarness,
  loadGoldenRunSpec,
} from "./helpers.js";

test("HTTP server and canonical Adapter SPI v1 endpoints enforce auth, schema, and idempotent lifecycle", async () => {
  const harness = await createHarness();
  const server = createBrokerServer({ service: harness.service });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  const base = `http://127.0.0.1:${port}`;
  const headers = {
    authorization: `Bearer ${SERVICE_TOKEN}`,
    "content-type": "application/json",
    connection: "close",
  };

  try {
    const unauth = await fetch(`${base}/v1/profiles`);
    assert.equal(unauth.status, 401);
    const badAuth = await fetch(`${base}/v1/profiles`, { headers: { authorization: "Bearer wrong" } });
    assert.equal(badAuth.status, 401);

    const healthz = await fetch(`${base}/healthz`);
    assert.equal(healthz.status, 200);
    const healthBody = (await healthz.json()) as { status: string };
    assert.equal(healthBody.status, "ok");

    const badMajor = await fetch(`${base}/health?contract_version=2.0.0`, { headers });
    assert.equal(badMajor.status, 422);

    const health = await fetch(`${base}/health?contract_version=1.1.0`, { headers });
    assert.equal(health.status, 200);
    const healthResult = (await health.json()) as { healthy: boolean; capabilities: string[] };
    assert.equal(healthResult.healthy, true);
    assert.ok(healthResult.capabilities.includes("bounded_logs"));

    const spec = await loadGoldenRunSpec();
    const compiled = harness.service.compile({
      run_spec: spec,
      shards: [{ ordinal: 1, total: 1, parameters: { suite_path: "deterministic-unit" } }],
    });
    const shardKey = compiled.shards[0]?.shard_key as string;

    const spiStart = {
      contract_version: "1.1.0",
      identity: {
        instance_id: INSTANCE_ID,
        run_id: RUN_ID,
        attempt: 1,
        idempotency_key: spec.idempotency_key,
        request_sha256: compiled.run_spec_sha256,
      },
      deadline: { timeout_seconds: 60 },
      payload: {
        run_spec: spec,
        shard_keys: [shardKey],
      },
    };

    const startResp = await fetch(`${base}/execution/start`, {
      method: "POST",
      headers,
      body: JSON.stringify(spiStart),
    });
    assert.equal(startResp.status, 200);
    const started = (await startResp.json()) as OperationResult;
    assert.ok(["accepted", "running", "succeeded"].includes(started.state));
    const handle = started.provider_handle as string;
    assert.ok(handle.startsWith("exec_"));

    const dupResp = await fetch(`${base}/execution/start`, {
      method: "POST",
      headers,
      body: JSON.stringify(spiStart),
    });
    const dup = (await dupResp.json()) as OperationResult;
    assert.equal(dup.provider_handle, handle);
    assert.equal(harness.service.metrics.executions_started_total, 1);

    const conflictResp = await fetch(`${base}/execution/start`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        ...spiStart,
        identity: { ...spiStart.identity, request_sha256: `sha256:${"0".repeat(64)}` },
      }),
    });
    assert.equal(conflictResp.status, 409);

    const unauthStart = await fetch(`${base}/execution/start`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(spiStart),
    });
    assert.equal(unauthStart.status, 401);

    const forgedPolicySpec = structuredClone(spec);
    (forgedPolicySpec.policy as unknown as Record<string, unknown>)["signature"] = "hmac-sha256:forged";
    const forgedPolicyResp = await fetch(`${base}/execution/start`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        ...spiStart,
        identity: { ...spiStart.identity, idempotency_key: "forged-policy-sig-01" },
        payload: { ...spiStart.payload, run_spec: forgedPolicySpec },
      }),
    });
    assert.equal(forgedPolicyResp.status, 422);

    const payloadPolicyResp = await fetch(`${base}/execution/start`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        ...spiStart,
        identity: { ...spiStart.identity, idempotency_key: "payload-policy-override-01" },
        payload: { ...spiStart.payload, policy: { decision: "allow", policy_version: "1.1.0", checked_by: "caller" } },
      }),
    });
    assert.equal(payloadPolicyResp.status, 422);

    await harness.service.waitForIdle();
    const statusResp = await fetch(`${base}/execution/status`, {
      method: "POST",
      headers,
      body: JSON.stringify({ contract_version: "1.1.0", identity: spiStart.identity, provider_handle: handle }),
    });
    const status = (await statusResp.json()) as OperationResult;
    assert.equal(status.state, "succeeded");
    assert.equal(status.error, null);

    const shardsResp = await fetch(`${base}/execution/shards`, {
      method: "POST",
      headers,
      body: JSON.stringify({ contract_version: "1.1.0", identity: spiStart.identity }),
    });
    const shardsBody = (await shardsResp.json()) as { shards: Array<{ shard_key: string; state: string }> };
    assert.equal(shardsBody.shards.length, 1);
    assert.equal(shardsBody.shards[0]?.shard_key, shardKey);
    assert.equal(shardsBody.shards[0]?.state, "passed");

    const logsResp = await fetch(`${base}/execution/logs?limit=3`, {
      method: "POST",
      headers,
      body: JSON.stringify({ contract_version: "1.1.0", identity: spiStart.identity }),
    });
    const logsBody = (await logsResp.json()) as { logs: Array<{ sequence: number; text: string }> };
    assert.ok(logsBody.logs.length >= 1 && logsBody.logs.length <= 3);

    const sseResp = await fetch(`${base}/v1/executions/${handle}/logs?limit=2`, {
      headers: { authorization: `Bearer ${SERVICE_TOKEN}`, accept: "text/event-stream" },
    });
    assert.equal(sseResp.headers.get("content-type"), "text/event-stream");
    const sseText = await sseResp.text();
    assert.ok(sseText.includes("event: log"));

    const reconcileResp = await fetch(`${base}/execution/reconcile`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        contract_version: "1.1.0",
        identity: spiStart.identity,
        provider_handle: handle,
        reason: "verify_terminal",
      }),
    });
    const reconciled = (await reconcileResp.json()) as OperationResult;
    assert.equal(reconciled.state, "succeeded");

    const sandboxStartResp = await fetch(`${base}/sandbox/start`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        contract_version: "1.1.0",
        identity: spiStart.identity,
        deadline: { timeout_seconds: 60 },
        payload: {
          runner_profile_ref: { profile_id: "unit-python", version: "1.0.0" },
          runner_image_digest: `docker.io/library/python@${spec.runner_image_digest}`,
          region: "us-west1",
          resource_size: "small",
          network_isolation: "ISOLATED",
          egress_policy_ref: "netpol-unit-python-v1",
        },
      }),
    });
    assert.equal(sandboxStartResp.status, 200);

    const spec2 = structuredClone(spec);
    spec2.run_id = "55555555-5555-4555-8555-555555555599";
    spec2.idempotency_key = "synthetic-cancel-spi-99";
    harness.client.enqueueScenario({ kind: "timeout" });
    const cancelStart = await fetch(`${base}/v1/executions`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        run_spec: spec2,
        shards: [{ ordinal: 1, total: 1, parameters: { suite_path: "tests/unit" } }],
      }),
    });
    const cancelStarted = (await cancelStart.json()) as { execution: { execution_id: string } };
    for (let i = 0; i < 100; i += 1) {
      const snap = await harness.service.getExecution(cancelStarted.execution.execution_id);
      if (snap.shards[0]?.state === "running") break;
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    const cancelResp = await fetch(`${base}/execution/cancel`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        contract_version: "1.1.0",
        identity: {
          instance_id: INSTANCE_ID,
          run_id: spec2.run_id,
          attempt: 1,
          idempotency_key: spec2.idempotency_key,
        },
        reason: "spi cancel",
        term_grace_seconds: 0,
      }),
    });
    assert.equal(cancelResp.status, 200);
    await harness.service.waitForIdle();
    const afterCancel = await harness.service.getExecution(cancelStarted.execution.execution_id);
    assert.equal(afterCancel.outcome, "cancelled");

    const metrics = await fetch(`${base}/v1/metrics`, { headers });
    const metricsBody = (await metrics.json()) as { executions_started_total: number };
    assert.equal(metricsBody.executions_started_total, 2);

    const profiles = await fetch(`${base}/v1/profiles`, { headers });
    const profilesBody = (await profiles.json()) as { profiles: Array<{ profile_id: string }> };
    assert.ok(profilesBody.profiles.some((p) => p.profile_id === "unit-python"));

    const bundle = getSchemaBundle();
    assert.ok(bundle.validateStatusRequest({ contract_version: "1.1.0", identity: spiStart.identity }));
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await harness.cleanup();
  }
});
