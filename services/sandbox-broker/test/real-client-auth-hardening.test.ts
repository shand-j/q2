import assert from "node:assert/strict";
import { inspect } from "node:util";
import test from "node:test";
import { safeErrorMessage } from "../src/errors.js";
import {
  RailwayAuthError,
  RailwayConnectionError,
  RailwayGraphQLError,
} from "../src/railway/types.js";
import { RealRailwayClient } from "../src/railway/real-client.js";

const IMAGE = "python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34";
const PROJECT_TOKEN = "pt_live_scoped_9f8e7d6c5b4a3210fedcba9876543210";
const BEARER_TOKEN = "bt_workspace_1a2b3c4d5e6f708192a3b4c5d6e7f8";

interface RecordedFetch {
  url: string;
  headers: Headers;
  body: { query: string; variables: Record<string, unknown> };
}

function rawSandbox(status: string) {
  return {
    id: "sbx_auth_1",
    status,
    networkIsolation: "ISOLATED",
    environmentId: "env-1",
    region: "us-west1",
    createdAt: "2026-12-19T00:00:00Z",
    image: IMAGE,
    failureReason: null,
  };
}

class AuthMockWebSocket {
  static readonly OPEN = 1;
  static instances: AuthMockWebSocket[] = [];
  readonly url: string;
  readonly protocols: string[];
  binaryType = "arraybuffer";
  readyState = 0;
  onopen: (() => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: ((event: { code: number; reason: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  #listeners = new Map<string, Set<(event: { data: unknown }) => void>>();

  constructor(url: string, protocols: string[]) {
    this.url = url;
    this.protocols = protocols;
    AuthMockWebSocket.instances.push(this);
    queueMicrotask(() => {
      if (this.readyState !== 0) return;
      this.readyState = AuthMockWebSocket.OPEN;
      this.onopen?.();
    });
  }

  addEventListener(type: string, listener: (event: { data: unknown }) => void): void {
    const set = this.#listeners.get(type) ?? new Set();
    set.add(listener);
    this.#listeners.set(type, set);
  }

  removeEventListener(type: string, listener: (event: { data: unknown }) => void): void {
    this.#listeners.get(type)?.delete(listener);
  }

  send(raw: string | Uint8Array): void {
    if (typeof raw !== "string") return;
    const frame = JSON.parse(raw) as { type: string; id?: string; data?: Record<string, unknown> };
    if (this.url.endsWith("/ws/exec")) {
      if (frame.type === "exec_hello") {
        this.#emitText({ type: "exec_capabilities", data: {} });
      } else if (frame.type === "init_exec") {
        this.#emitText({ type: "exec_started", data: {} });
        this.#emitText({ type: "exit", data: { exit_code: 0 } });
      }
      return;
    }
    if (frame.type === "stat") {
      this.#emitText({
        type: "ok",
        id: frame.id,
        data: { name: "result.json", size: 2, mode: 0o100600, isDir: false, modTime: "2026-12-19T00:00:00Z" },
      });
    } else if (frame.type === "read") {
      const header = new Uint8Array(12 + 2);
      const view = new DataView(header.buffer);
      view.setUint16(0, 1);
      view.setUint16(2, 0x02);
      view.setUint32(8, 2);
      header.set(new TextEncoder().encode("{}"), 12);
      const event = { data: header.buffer.slice(0) };
      this.onmessage?.(event);
      for (const listener of this.#listeners.get("message") ?? []) listener(event);
    } else if (frame.type === "write_start") {
      this.#emitText({ type: "write_ready", id: frame.id });
    } else if (frame.type === "write_start_ack") {
      this.#emitText({ type: "ok", id: frame.id });
    } else {
      this.#emitText({ type: "ok", id: frame.id, data: {} });
    }
  }

  close(code = 1000, reason = ""): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    queueMicrotask(() => this.onclose?.({ code, reason }));
  }

  #emitText(value: unknown): void {
    const event = { data: JSON.stringify(value) };
    this.onmessage?.(event);
    for (const listener of this.#listeners.get("message") ?? []) listener(event);
  }
}

function makeFetchMock(
  calls: RecordedFetch[],
  options?: { environmentId?: string; failWith?: (body: { query: string }) => Response | Error | undefined },
): typeof fetch {
  let destroyed = false;
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const body = JSON.parse(String(init?.body)) as { query: string; variables: Record<string, unknown> };
    const headers = new Headers(init?.headers);
    calls.push({ url, headers, body });
    const custom = options?.failWith?.(body);
    if (custom instanceof Error) throw custom;
    if (custom instanceof Response) return custom;
    if (body.query.includes("RailwayProjectToken")) {
      return Response.json({ data: { projectToken: { environmentId: options?.environmentId ?? "env-1" } } });
    }
    if (body.query.includes("RailwayGenerateShellToken")) {
      return Response.json({ data: { generateShellToken: "minted.shell.jwt" } });
    }
    if (body.query.includes("RailwaySandboxes")) {
      return Response.json({
        data: {
          sandboxes: {
            edges: [{ node: rawSandbox("RUNNING") }],
            pageInfo: { hasNextPage: false, endCursor: null },
          },
        },
      });
    }
    if (body.query.includes("RailwaySandboxCreate")) {
      return Response.json({ data: { sandboxCreate: rawSandbox("RUNNING") } });
    }
    if (body.query.includes("RailwaySandboxDestroy")) {
      destroyed = true;
      return Response.json({ data: { sandboxDestroy: true } });
    }
    if (body.query.includes("RailwaySandboxHeartbeat")) {
      return Response.json({ data: { sandboxHeartbeat: rawSandbox(destroyed ? "DESTROYED" : "RUNNING") } });
    }
    if (body.query.includes("RailwaySandboxSessions")) {
      return Response.json({
        data: {
          sandboxSessions: {
            edges: [],
            pageInfo: { hasNextPage: false, endCursor: null },
          },
        },
      });
    }
    if (body.query.includes("RailwaySandbox(")) {
      return Response.json({ data: { sandbox: rawSandbox(destroyed ? "DESTROYED" : "RUNNING") } });
    }
    throw new Error(`unexpected query: ${body.query}`);
  }) as typeof fetch;
}

function assertProjectHeaders(call: RecordedFetch, token: string): void {
  assert.equal(call.headers.get("project-access-token"), token, `missing project-access-token on ${call.body.query}`);
  assert.equal(call.headers.get("authorization"), null, `unexpected authorization header on ${call.body.query}`);
  assert.equal(call.headers.get("content-type"), "application/json");
  assert.ok(call.headers.get("user-agent")?.startsWith("qaas-sandbox-broker/"));
}

async function exerciseAllPaths(client: RealRailwayClient): Promise<void> {
  await client.list({ first: 5 });
  const created = await client.create({
    image: IMAGE,
    resources: { cpu: 1, memoryGB: 1 },
    idleTimeoutMinutes: 5,
    networkIsolation: "ISOLATED",
    env: { QAAS_RUN_ID: "r" },
    intentId: "intent-1",
    idempotencyKey: "idem-1",
  });
  const execResult = await created.exec("true", { ephemeral: true, timeoutSec: 5 });
  assert.equal(execResult.exitCode, 0);
  await created.statFile("/qaas/out/result.json");
  await created.sessions();
  await created.heartbeat();
  await created.destroy();
}

test("project-token auth sends project-access-token on every GraphQL/shell-mint call and never Bearer or raw token on WS", async () => {
  AuthMockWebSocket.instances = [];
  const calls: RecordedFetch[] = [];
  const client = new RealRailwayClient({
    token: PROJECT_TOKEN,
    authType: "project-token",
    environmentId: "env-1",
    fetchImpl: makeFetchMock(calls, { environmentId: "env-1" }),
    webSocketImpl: AuthMockWebSocket as unknown as typeof WebSocket,
    destroyPollMs: 5,
  });
  await exerciseAllPaths(client);

  const mintCalls = calls.filter((c) => c.body.query.includes("RailwayGenerateShellToken"));
  assert.ok(mintCalls.length >= 2, "exec and files paths mint shell tokens over GraphQL");
  assert.ok(calls.length > 5);
  for (const call of calls) assertProjectHeaders(call, PROJECT_TOKEN);

  assert.ok(AuthMockWebSocket.instances.length >= 2, "exec and files WebSockets exercised");
  for (const ws of AuthMockWebSocket.instances) {
    assert.ok(!ws.url.includes(PROJECT_TOKEN));
    for (const protocol of ws.protocols) {
      assert.ok(!protocol.includes(PROJECT_TOKEN), "raw project token must never appear in WS subprotocols");
    }
    assert.ok(ws.protocols.includes("minted.shell.jwt"), "WS uses short-lived minted shell JWT");
  }
});

test("project-token without explicit environmentId resolves environment via projectToken query using project-access-token", async () => {
  const calls: RecordedFetch[] = [];
  const client = new RealRailwayClient({
    token: PROJECT_TOKEN,
    authType: "project-token",
    fetchImpl: makeFetchMock(calls, { environmentId: "env-scoped-9" }),
  });
  await client.list();
  const projectTokenCall = calls.find((c) => c.body.query.includes("RailwayProjectToken"));
  assert.ok(projectTokenCall);
  assertProjectHeaders(projectTokenCall, PROJECT_TOKEN);
  const listCall = calls.find((c) => c.body.query.includes("RailwaySandboxes"));
  assert.ok(listCall);
  assertProjectHeaders(listCall, PROJECT_TOKEN);
  assert.equal(listCall.body.variables["environmentId"], "env-scoped-9");
});

test("bearer auth sends authorization Bearer on every GraphQL call and never project-access-token", async () => {
  const calls: RecordedFetch[] = [];
  const client = new RealRailwayClient({
    token: BEARER_TOKEN,
    authType: "bearer",
    environmentId: "env-bearer",
    fetchImpl: makeFetchMock(calls),
  });
  await client.list({ first: 2 });
  await client.connect("sbx_auth_1");
  assert.ok(calls.length >= 2);
  for (const call of calls) {
    assert.equal(call.headers.get("authorization"), `Bearer ${BEARER_TOKEN}`);
    assert.equal(call.headers.get("project-access-token"), null);
    assert.equal(call.headers.get("content-type"), "application/json");
    assert.ok(call.headers.get("user-agent")?.startsWith("qaas-sandbox-broker/"));
  }
});

test("GraphQL, transport, and auth errors never leak token material in message, cause graph, or safeErrorMessage", async () => {
  for (const authType of ["project-token", "bearer"] as const) {
    const token = authType === "project-token" ? PROJECT_TOKEN : BEARER_TOKEN;
    const secretInError = `backend echoed credential ${token} Bearer ${token}`;
    const gqlFail = new RealRailwayClient({
      token,
      authType,
      environmentId: "env-1",
      fetchImpl: makeFetchMock([], {
        failWith: () => Response.json({ errors: [{ message: secretInError }] }),
      }),
    });
    await assert.rejects(gqlFail.list(), (error: unknown) => {
      assert.ok(error instanceof RailwayGraphQLError);
      const rendered = `${error.message}\n${safeErrorMessage(error)}\n${inspect(error, { depth: 6 })}`;
      assert.ok(!rendered.includes(token), rendered);
      assert.ok(!rendered.includes("Bearer"), "embedded Bearer credential must be redacted");
      return true;
    });

    const transportFail = new RealRailwayClient({
      token,
      authType,
      environmentId: "env-1",
      fetchImpl: makeFetchMock([], {
        failWith: () => new Error(`fetch failed while sending ${token} in project-access-token`),
      }),
    });
    await assert.rejects(transportFail.list(), (error: unknown) => {
      assert.ok(error instanceof RailwayConnectionError);
      const causeMsg = error.cause instanceof Error ? error.cause.message : "";
      const rendered = `${error.message}\n${causeMsg}\n${safeErrorMessage(error)}\n${inspect(error, { depth: 8, showHidden: true })}`;
      assert.ok(!rendered.includes(token), rendered);
      return true;
    });

    const unauthorized = new RealRailwayClient({
      token,
      authType,
      environmentId: "env-1",
      fetchImpl: makeFetchMock([], {
        failWith: () => new Response("unauthorized", { status: 401 }),
      }),
    });
    await assert.rejects(unauthorized.list(), (error: unknown) => {
      assert.ok(error instanceof RailwayAuthError);
      assert.ok(!inspect(error, { depth: 8 }).includes(token));
      assert.ok(!error.message.includes(token));
      return true;
    });
  }
});
