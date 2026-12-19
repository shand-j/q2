import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { pipeline } from "node:stream/promises";
import { verifyBearerAuthorization } from "./auth.js";
import {
  assertSchema,
  getSchemaBundle,
  type ExecutionRecord,
  type IdempotencyIdentity,
  type OperationResult,
} from "./contracts.js";
import { BrokerError, safeErrorMessage } from "./errors.js";
import type { BrokerService } from "./service.js";

const MAX_BODY_BYTES = 256 * 1024;

export interface BrokerServerOptions {
  service: BrokerService;
  logger?: (event: Record<string, unknown>) => void;
}

export function createBrokerServer(options: BrokerServerOptions): Server {
  const { service } = options;
  const log = options.logger ?? (() => undefined);

  return createServer((req, res) => {
    void handleRequest(service, log, req, res).catch((error: unknown) => {
      if (!res.headersSent) {
        sendError(res, error);
      } else {
        res.end();
      }
    });
  });
}

async function handleRequest(
  service: BrokerService,
  log: (event: Record<string, unknown>) => void,
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  const startedAt = Date.now();
  const url = new URL(req.url ?? "/", "http://broker.internal");
  const method = req.method ?? "GET";
  const path = url.pathname.replace(/\/+$/, "") || "/";

  if (method === "GET" && path === "/healthz") {
    sendJson(res, 200, {
      status: "ok",
      instance_id: service.config.instanceId,
      active_sandboxes: service.capacity.activeCount,
      queued_shards: service.capacity.queuedCount,
      max_concurrency: Math.min(
        service.config.maxConcurrency,
        service.config.railwaySandboxCap - service.config.capHeadroom,
        service.config.maxInstanceConcurrency,
      ),
      sandboxes_created_total: service.metrics.sandboxes_created_total,
    });
    return;
  }

  if (!verifyBearerAuthorization(req.headers.authorization, service.config.serviceToken)) {
    log({ level: "warn", event: "auth_rejected", method, path });
    sendError(res, new BrokerError("UNAUTHENTICATED", "Missing or invalid bearer token"));
    return;
  }

  if (method === "GET" && path === "/health") {
    const version = url.searchParams.get("contract_version") ?? "1.1.0";
    assertSupportedMajor(version);
    sendJson(res, 200, service.health());
    return;
  }

  if (method === "POST" && path === "/v1/executions") {
    const result = await service.startExecution(await readJsonBody(req));
    log({
      level: "info",
      event: "execution_started",
      execution_id: result.execution.execution_id,
      duplicate: result.duplicate,
      duration_ms: Date.now() - startedAt,
    });
    sendJson(res, result.duplicate ? 200 : 202, result);
    return;
  }

  if (method === "POST" && path === "/v1/compile") {
    sendJson(res, 200, service.compile(await readJsonBody(req)));
    return;
  }

  if (method === "GET" && path === "/v1/profiles") {
    const profiles = [...service.policyContext.profiles.values()].map((p) => ({
      profile_id: p.profile.profile_id,
      version: p.profile.version,
      workload: p.profile.workload,
      image: p.profile.image,
      digest: p.digest,
      network_isolation: p.profile.network_isolation,
      egress_policy_ref: p.profile.network_policy_ref,
      toolchain: p.profile.toolchain,
      required_evidence: [...p.profile.required_evidence],
    }));
    sendJson(res, 200, { profiles });
    return;
  }

  if (method === "GET" && path === "/v1/metrics") {
    sendJson(res, 200, {
      ...service.metrics,
      active_sandboxes: service.capacity.activeCount,
      queued_shards: service.capacity.queuedCount,
    });
    return;
  }

  if (method === "GET" && path === "/v1/debug/sandboxes") {
    sendJson(res, 200, service.fakeDebugSandboxes());
    return;
  }

  const stagedArtifactMatch = /^\/v1\/executions\/([^/]+)\/artifacts\/([^/]+)$/.exec(path);
  if (stagedArtifactMatch) {
    if (method !== "GET") {
      throw new BrokerError("EXECUTION_NOT_FOUND", "Route not found");
    }
    let executionId: string;
    let bareHex: string;
    try {
      executionId = decodeURIComponent(stagedArtifactMatch[1] ?? "");
      bareHex = decodeURIComponent(stagedArtifactMatch[2] ?? "");
    } catch {
      throw new BrokerError("EXECUTION_NOT_FOUND", "Staged artifact not found");
    }
    if (!executionId || !/^[0-9a-f]{64}$/.test(bareHex)) {
      throw new BrokerError("VALIDATION_FAILED", "Artifact hash segment must be 64 lowercase hex characters");
    }
    const opened = await service.openStagedArtifactForDownload(executionId, bareHex);
    try {
      res.writeHead(200, {
        "content-type": "application/octet-stream",
        "content-length": String(opened.size),
        "x-content-type-options": "nosniff",
        "cache-control": "no-store",
      });
      if (opened.size > 0) {
        const body = opened.fd.createReadStream({
          start: 0,
          end: opened.size - 1,
          autoClose: false,
        });
        await pipeline(body, res);
      } else {
        res.end();
      }
    } finally {
      await opened.fd.close().catch(() => undefined);
      opened.release();
    }
    return;
  }

  const executionMatch = /^\/v1\/executions\/([^/]+)(?:\/(shards|cancel|logs|report))?$/.exec(path);
  if (executionMatch) {
    const id = decodeURIComponent(executionMatch[1] ?? "");
    const sub = executionMatch[2] ?? "";
    if (method === "GET" && sub === "") {
      sendJson(res, 200, { execution: await service.getExecution(id) });
      return;
    }
    if (method === "GET" && sub === "report") {
      sendJson(res, 200, await service.getRunReport(id));
      return;
    }
    if (method === "GET" && sub === "shards") {
      sendJson(res, 200, { execution_id: id, shards: await service.listShards(id) });
      return;
    }
    if (method === "POST" && sub === "cancel") {
      const body = await readJsonBody(req);
      if (typeof body !== "object" || body === null || Array.isArray(body)) {
        throw new BrokerError("VALIDATION_FAILED", "Cancel body must be an object");
      }
      const record = body as Record<string, unknown>;
      if (record["instance_id"] !== service.config.instanceId) {
        throw new BrokerError("CROSS_ENGAGEMENT", "Cancel instance_id mismatch");
      }
      const reason = typeof record["reason"] === "string" && record["reason"].length > 0 ? record["reason"] : "cancelled by caller";
      const graceSeconds = record["term_grace_seconds"];
      if (graceSeconds !== undefined && (typeof graceSeconds !== "number" || !Number.isInteger(graceSeconds) || graceSeconds < 0 || graceSeconds > 300)) {
        throw new BrokerError("VALIDATION_FAILED", "term_grace_seconds must be an integer in [0, 300]");
      }
      const execution = await service.cancelExecution(
        id,
        reason,
        graceSeconds !== undefined ? graceSeconds * 1000 : undefined,
      );
      sendJson(res, 200, { execution });
      return;
    }
    if (method === "GET" && sub === "logs") {
      const shardKey = url.searchParams.get("shard_key") ?? undefined;
      const afterRaw = url.searchParams.get("after_sequence");
      const limitRaw = url.searchParams.get("limit");
      const afterSequence = parseOptionalInt(afterRaw, "after_sequence");
      const limit = parseOptionalInt(limitRaw, "limit");
      const chunks = await service.getLogs(id, {
        ...(shardKey !== undefined ? { shardKey } : {}),
        ...(afterSequence !== undefined ? { afterSequence } : {}),
        ...(limit !== undefined ? { limit } : {}),
      });
      if (req.headers.accept?.includes("text/event-stream")) {
        res.writeHead(200, {
          "content-type": "text/event-stream",
          "cache-control": "no-cache",
          connection: "keep-alive",
        });
        for (const chunk of chunks) {
          res.write(`id: ${chunk.sequence}\nevent: log\ndata: ${JSON.stringify(chunk)}\n\n`);
        }
        res.end();
        return;
      }
      sendJson(res, 200, { execution_id: id, logs: chunks });
      return;
    }
  }

  if (method === "POST" && path === "/v1/reconcile") {
    const result = await service.reconcile(await readJsonBody(req));
    sendJson(res, 200, result);
    return;
  }

  const spiMatch = /^\/(execution|sandbox)\/(start|status|cancel|reconcile|shards|logs)$/.exec(path);
  if (method === "POST" && spiMatch) {
    const kind = spiMatch[1] as "execution" | "sandbox";
    const op = spiMatch[2] as "start" | "status" | "cancel" | "reconcile" | "shards" | "logs";
    const body = await readJsonBody(req);
    await handleSpiRequest(service, kind, op, body, url.searchParams, res);
    return;
  }

  throw new BrokerError("EXECUTION_NOT_FOUND", "Route not found");
}

async function handleSpiRequest(
  service: BrokerService,
  kind: "execution" | "sandbox",
  op: "start" | "status" | "cancel" | "reconcile" | "shards" | "logs",
  body: unknown,
  searchParams: URLSearchParams,
  res: ServerResponse,
): Promise<void> {
  const bundle = getSchemaBundle();
  if (op === "start") {
    if (kind === "execution") {
      assertSchema(bundle.validateExecutionStart, body, "ExecutionAdapter start request");
      const result = await service.startExecution(body);
      sendJson(res, 200, service.toOperationResult(result.execution));
      return;
    }
    assertSchema(bundle.validateSandboxStart, body, "SandboxAdapter start request");
    const req = body as { identity: IdempotencyIdentity; payload: Record<string, unknown> };
    const record = await service.findExecutionByIdentity(req.identity);
    const profile = service.policyContext.profiles.get(record.profile_id)?.profile;
    const requestedDigest = String(req.payload["runner_image_digest"] ?? "").split("@")[1];
    if (
      !profile ||
      requestedDigest !== profile.image.split("@")[1] ||
      req.payload["egress_policy_ref"] !== profile.network_policy_ref ||
      req.payload["network_isolation"] !== profile.network_isolation
    ) {
      throw new BrokerError("POLICY_REJECTED", "Sandbox start does not match the policy-checked execution profile");
    }
    sendJson(res, 200, service.toOperationResult(record));
    return;
  }

  if (op === "status" || op === "shards" || op === "logs") {
    assertSchema(bundle.validateStatusRequest, body, `${op} request`);
    const req = body as { identity: IdempotencyIdentity; provider_handle?: string | null; query?: Record<string, unknown> };
    const record = await resolveSpiExecution(service, req.identity, req.provider_handle);
    if (op === "status") {
      sendJson(res, 200, service.toOperationResult(record));
      return;
    }
    if (op === "shards") {
      sendJson(res, 200, { execution_id: record.execution_id, shards: await service.listShards(record.execution_id) });
      return;
    }
    const shardKey = req.identity.shard_id ?? searchParams.get("shard_key") ?? undefined;
    const afterSequence = parseOptionalInt(searchParams.get("after_sequence"), "after_sequence");
    const limit = parseOptionalInt(searchParams.get("limit"), "limit");
    sendJson(res, 200, {
      execution_id: record.execution_id,
      logs: await service.getLogs(record.execution_id, {
        ...(shardKey !== undefined ? { shardKey } : {}),
        ...(afterSequence !== undefined ? { afterSequence } : {}),
        ...(limit !== undefined ? { limit } : {}),
      }),
    });
    return;
  }

  if (op === "cancel") {
    assertSchema(bundle.validateCancelRequest, body, "Cancel request");
    const req = body as { identity: IdempotencyIdentity; reason: string; term_grace_seconds: number };
    const record = await resolveSpiExecution(service, req.identity, null);
    const cancelled = await service.cancelExecution(
      record.execution_id,
      req.reason,
      req.term_grace_seconds * 1000,
    );
    sendJson(res, 200, service.toOperationResult(cancelled));
    return;
  }

  assertSchema(bundle.validateReconcileRequest, body, "Reconcile request");
  const req = body as { identity: IdempotencyIdentity; provider_handle?: string | null };
  const record = await resolveSpiExecution(service, req.identity, req.provider_handle);
  await service.reconcile({
    instance_id: service.config.instanceId,
    execution_id: record.execution_id,
    include_orphans: false,
    reason: "spi_reconcile",
  });
  sendJson(res, 200, service.toOperationResult(await service.getExecution(record.execution_id)));
}

async function resolveSpiExecution(
  service: BrokerService,
  identity: IdempotencyIdentity,
  providerHandle?: string | null,
): Promise<ExecutionRecord> {
  if (!providerHandle) {
    return service.findExecutionByIdentity(identity);
  }
  const record = await service.getExecution(providerHandle);
  if (record.instance_id !== identity.instance_id) {
    throw new BrokerError("CROSS_ENGAGEMENT", "provider_handle belongs to another engagement");
  }
  if (
    record.run_id !== identity.run_id ||
    record.idempotency_key !== identity.idempotency_key ||
    record.attempt !== identity.attempt
  ) {
    throw new BrokerError(
      "IDEMPOTENCY_CONFLICT",
      "provider_handle does not match the supplied identity",
    );
  }
  return record;
}

function assertSupportedMajor(version: string): void {
  if (!/^1\.[0-9]+\.[0-9]+$/.test(version)) {
    throw new BrokerError("VALIDATION_FAILED", `unsupported_schema_major: ${version}`);
  }
}

function parseOptionalInt(raw: string | null, name: string): number | undefined {
  if (raw === null) return undefined;
  if (!/^-?[0-9]+$/.test(raw)) {
    throw new BrokerError("VALIDATION_FAILED", `${name} must be an integer`);
  }
  return Number(raw);
}

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > MAX_BODY_BYTES) {
      throw new BrokerError("VALIDATION_FAILED", "Request body exceeds 256 KiB limit");
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  if (text.trim().length === 0) {
    return {};
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new BrokerError("VALIDATION_FAILED", "Request body must be valid JSON");
  }
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
  });
  res.end(body);
}

function sendError(res: ServerResponse, error: unknown): void {
  if (error instanceof BrokerError) {
    sendJson(res, error.status, error.toJSON());
    return;
  }
  sendJson(
    res,
    500,
    new BrokerError("INFRASTRUCTURE_FAILURE", `Internal broker error: ${safeErrorMessage(error)}`).toJSON(),
  );
}

export type { OperationResult };
