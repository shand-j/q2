import assert from "node:assert/strict";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { getSchemaBundle, type ExecutionRecord, type OperationResult, type ShardRecord } from "../src/contracts.js";
import { FakeRailwayClient } from "../src/railway/fake-client.js";
import { RealRailwayClient } from "../src/railway/real-client.js";
import { SandboxNotFoundError } from "../src/railway/types.js";
import { createBrokerServer } from "../src/server.js";
import { BrokerService } from "../src/service.js";
import { StateStore } from "../src/store.js";
import {
  INSTANCE_ID,
  RUN_ID,
  SERVICE_TOKEN,
  buildStartRequest,
  createHarness,
  loadGoldenRunSpec,
  loadTestProfiles,
  makeTestConfig,
  waitForTerminal,
} from "./helpers.js";

const PROJECT_TOKEN = "pt_r3_null_destroy_project_token_0123456789abcdef";
const IMAGE = "python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34";

function containsKeyDeep(value: unknown, key: string): boolean {
  if (Array.isArray(value)) return value.some((item) => containsKeyDeep(item, key));
  if (value && typeof value === "object") {
    return Object.entries(value).some(([k, v]) => k === key || containsKeyDeep(v, key));
  }
  return false;
}

test("B1: RealRailwayClient._destroy throws SandboxNotFoundError on null mutation data while handle.destroy() resolves idempotently", async () => {
  let mutationCalls = 0;
  const fetchImpl = (async (_url: unknown, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body)) as { query: string; variables: Record<string, unknown> };
    if (body.query.includes("RailwaySandboxDestroy")) {
      mutationCalls += 1;
      assert.deepEqual(body.variables, { id: "sb-already-gone", environmentId: "env-1" });
      return Response.json({ data: { sandboxDestroy: null } });
    }
    if (body.query.includes("RailwaySandbox(")) {
      return Response.json({
        data: {
          sandbox: {
            id: "sb-already-gone",
            status: "RUNNING",
            networkIsolation: "ISOLATED",
            environmentId: "env-1",
            region: "us-west1",
            idleTimeoutMinutes: 15,
            createdAt: "2026-12-19T00:00:00Z",
            image: IMAGE,
            failureReason: null,
          },
        },
      });
    }
    throw new Error(`unexpected GraphQL operation: ${body.query}`);
  }) as typeof fetch;

  const client = new RealRailwayClient({
    token: PROJECT_TOKEN,
    authType: "project-token",
    environmentId: "env-1",
    fetchImpl,
    destroyPollMs: 5,
    destroyTimeoutMs: 500,
  });

  await assert.rejects(client._destroy("sb-already-gone"), (error: unknown) => {
    assert.ok(error instanceof SandboxNotFoundError);
    assert.equal(error.id, "sb-already-gone");
    return true;
  });

  const handle = await client.connect("sb-already-gone");
  assert.equal(handle.status, "RUNNING");
  await handle.destroy();
  assert.equal(handle.status, "DESTROYED");
  assert.equal(mutationCalls, 2);
});

test("B1: BrokerService primary teardown treats SandboxNotFoundError as destroyed without logging sandbox_destroy_failed", async () => {
  const client = new FakeRailwayClient();
  const origDestroy = client._destroy.bind(client);
  client._destroy = async (record: Parameters<FakeRailwayClient["_destroy"]>[0]) => {
    await origDestroy(record);
    throw new SandboxNotFoundError(record.id);
  };
  const events: Array<Record<string, unknown>> = [];

  const config = makeTestConfig();
  const profiles = await loadTestProfiles(config);
  const service = new BrokerService({
    config,
    profiles,
    store: new StateStore(),
    client,
    logger: (event) => events.push(event),
  });
  await service.init();
  try {
    const spec = await loadGoldenRunSpec();
    const started = await service.startExecution(buildStartRequest(spec));
    const done = await waitForTerminal(service, started.execution.execution_id);
    await service.waitForIdle();

    const attempt = done.shards[0]?.attempts[0];
    assert.equal(done.outcome, "passed");
    assert.equal(attempt?.provenance?.destroyed, true);
    assert.equal(attempt?.provision_intent?.state, "destroyed");
    assert.equal(service.metrics.sandboxes_destroyed_total, 1);
    assert.equal(service.capacity.activeCount, 0);
    assert.equal(events.filter((e) => e["event"] === "sandbox_destroy_failed").length, 0);
  } finally {
    await service.close();
  }
});

test("AT-004 / §4: exit 0 + valid JUnit + egress_denials=8 stays broker passed / SPI succeeded and exposes exact egress_denials on all 3 REST surfaces", async () => {
  const client = new FakeRailwayClient({ scenarios: [{ kind: "blocked_egress_probe" }, { kind: "pass" }] });
  const harness = await createHarness({ client, durable: true });
  const server: Server = createBrokerServer({ service: harness.service });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const headers = {
    authorization: `Bearer ${SERVICE_TOKEN}`,
    "content-type": "application/json",
  };
  const validateOperationResult = getSchemaBundle().ajv.getSchema(
    "https://factory.internal/schemas/qaas/adapter-spi/v1/common.json#/$defs/operationResult",
  );
  assert.ok(validateOperationResult, "SPI operationResult schema must compile");

  const runAndReadSurfaces = async (idempotencyKey: string | null, expectedDenials: number) => {
    const spec = await loadGoldenRunSpec();
    if (idempotencyKey) spec.idempotency_key = idempotencyKey;
    const compiled = harness.service.compile({
      run_spec: spec,
      shards: [{ ordinal: 1, total: 1, parameters: { suite_path: "tests/adversarial" } }],
    });
    const shardKey = compiled.shards[0]?.shard_key;
    assert.ok(shardKey);
    const identity = {
      instance_id: INSTANCE_ID,
      run_id: RUN_ID,
      attempt: 1,
      idempotency_key: spec.idempotency_key,
      request_sha256: compiled.run_spec_sha256,
    };

    const startResp = await fetch(`${base}/execution/start`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        contract_version: "1.1.0",
        identity,
        deadline: { timeout_seconds: 60 },
        payload: { run_spec: spec, shard_keys: [shardKey] },
      }),
    });
    assert.equal(startResp.status, 200);
    const started = (await startResp.json()) as OperationResult;
    assert.ok(validateOperationResult(started), JSON.stringify(validateOperationResult.errors));
    const executionId = started.provider_handle;
    assert.ok(executionId);

    let status: OperationResult | undefined;
    for (let i = 0; i < 200; i += 1) {
      const statusResp = await fetch(`${base}/execution/status`, {
        method: "POST",
        headers,
        body: JSON.stringify({ contract_version: "1.1.0", identity, provider_handle: executionId }),
      });
      assert.equal(statusResp.status, 200);
      const candidate = (await statusResp.json()) as OperationResult;
      assert.ok(validateOperationResult(candidate), JSON.stringify(validateOperationResult.errors));
      if (!["accepted", "running", "waiting"].includes(candidate.state)) {
        status = candidate;
        break;
      }
      await new Promise((r) => setTimeout(r, 20));
    }
    await harness.service.waitForIdle();
    assert.ok(status, "execution must reach terminal SPI state");
    assert.equal(status.state, "succeeded");
    assert.equal(status.error, null);
    assert.equal(
      containsKeyDeep(status, "egress_denials"),
      false,
      "SPI OperationResult (additionalProperties:false) intentionally has no egress_denials field",
    );

    const restExecResp = await fetch(`${base}/v1/executions/${executionId}`, { headers });
    assert.equal(restExecResp.status, 200);
    const restExec = ((await restExecResp.json()) as { execution: ExecutionRecord }).execution;
    assert.equal(restExec.outcome, "passed");
    assert.equal(restExec.shards[0]?.attempts[0]?.egress_denials, expectedDenials);
    assert.equal(restExec.shards[0]?.attempts[0]?.exit_code, 0);
    assert.equal(restExec.shards[0]?.attempts[0]?.outcome, "passed");
    assert.equal(restExec.shards[0]?.attempts[0]?.provenance?.destroyed, true);
    assert.deepEqual(restExec.shards[0]?.attempts[0]?.missing_evidence, []);
    assert.ok(
      restExec.shards[0]?.attempts[0]?.artifacts.some((a) => a.evidence_kind === "junit_xml" && !a.truncated),
      "valid JUnit XML must be staged",
    );

    const restShardsResp = await fetch(`${base}/v1/executions/${executionId}/shards`, { headers });
    assert.equal(restShardsResp.status, 200);
    const restShards = ((await restShardsResp.json()) as { shards: ShardRecord[] }).shards;
    assert.equal(restShards[0]?.attempts[0]?.egress_denials, expectedDenials);

    for (const body of [
      { contract_version: "1.1.0", identity, provider_handle: executionId },
      { contract_version: "1.1.0", identity },
    ]) {
      const spiShardsResp = await fetch(`${base}/execution/shards`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
      });
      assert.equal(spiShardsResp.status, 200);
      const spiShards = ((await spiShardsResp.json()) as { execution_id: string; shards: ShardRecord[] }).shards;
      assert.equal(spiShards[0]?.attempts[0]?.egress_denials, expectedDenials);
    }
  };

  try {
    await runAndReadSurfaces(null, 8);
    await runAndReadSurfaces("r3-clean-egress-0002", 0);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await harness.cleanup();
  }
});
