import assert from "node:assert/strict";
import test from "node:test";
import { RailwayAuthError } from "../src/railway/types.js";
import { RealRailwayClient } from "../src/railway/real-client.js";

const IMAGE = "python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1";

test("RealRailwayClient fails closed without scoped credentials or secure endpoint", () => {
  assert.throws(() => new RealRailwayClient({}), RailwayAuthError);
  assert.throws(() => new RealRailwayClient({ token: "   " }), RailwayAuthError);
  assert.throws(() => new RealRailwayClient({ token: "synthetic-project-token" }), RailwayAuthError);
  assert.throws(() => new RealRailwayClient({ token: "changeme" }), RailwayAuthError);
  assert.throws(
    () => new RealRailwayClient({ token: "rw_valid_token_1234567890", authType: "bearer" }),
    /RAILWAY_ENVIRONMENT_ID/,
  );
  assert.throws(
    () =>
      new RealRailwayClient({
        token: "rw_valid_token_1234567890",
        endpoint: "http://backboard.railway.com/graphql/v2",
      }),
    /HTTPS/,
  );
});

class MockWebSocket {
  static readonly OPEN = 1;
  static instances: MockWebSocket[] = [];
  readonly url: string;
  readonly protocols: string[];
  binaryType = "arraybuffer";
  readyState = 0;
  sent: Array<string | Uint8Array> = [];
  onopen: (() => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: ((event: { code: number; reason: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  onSend: ((ws: MockWebSocket, frame: string | Uint8Array) => void) | null = null;
  #listeners = new Map<string, Set<(event: { data: unknown }) => void>>();

  addEventListener(type: string, listener: (event: { data: unknown }) => void): void {
    const set = this.#listeners.get(type) ?? new Set();
    set.add(listener);
    this.#listeners.set(type, set);
  }

  removeEventListener(type: string, listener: (event: { data: unknown }) => void): void {
    this.#listeners.get(type)?.delete(listener);
  }

  constructor(url: string, protocols: string[]) {
    this.url = url;
    this.protocols = protocols;
    MockWebSocket.instances.push(this);
    queueMicrotask(() => {
      this.readyState = MockWebSocket.OPEN;
      this.onopen?.();
    });
  }

  send(data: string | Uint8Array): void {
    this.sent.push(data);
    this.onSend?.(this, data);
  }

  close(code = 1000, reason = ""): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    queueMicrotask(() => this.onclose?.({ code, reason }));
  }

  emitText(frame: unknown): void {
    const event = { data: JSON.stringify(frame) };
    this.onmessage?.(event);
    for (const listener of this.#listeners.get("message") ?? []) listener(event);
  }

  emitBinary(bytes: Uint8Array): void {
    const event = { data: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) };
    this.onmessage?.(event);
    for (const listener of this.#listeners.get("message") ?? []) listener(event);
  }
}

test("RealRailwayClient speaks Railway GraphQL pagination and /ws/exec + /ws/files protocols offline", async () => {
  const graphqlCalls: Array<{ query: string; variables: Record<string, unknown>; auth: string | null; projectToken: string | null }> = [];
  MockWebSocket.instances = [];
  let sandboxStatus = "PENDING";

  const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body)) as { query: string; variables: Record<string, unknown> };
    const auth = new Headers(init?.headers).get("authorization");
    const projectToken = new Headers(init?.headers).get("project-access-token");
    graphqlCalls.push({ query: body.query, variables: body.variables, auth, projectToken });
    if (body.query.includes("RailwayGenerateShellToken")) {
      return Response.json({ data: { generateShellToken: "shell.jwt.token" } });
    }
    if (body.query.includes("RailwaySandboxes")) {
      return Response.json({
        data: {
          sandboxes: {
            edges: [
              {
                node: {
                  id: "sbx_2",
                  status: "RUNNING",
                  networkIsolation: "ISOLATED",
                  environmentId: "env-1",
                  region: "us-west1",
                  createdAt: "2026-12-16T00:00:00Z",
                  image: IMAGE,
                },
              },
            ],
            pageInfo: { hasNextPage: true, endCursor: "sbx_2" },
          },
        },
      });
    }
    if (body.query.includes("RailwaySandboxCreate")) {
      sandboxStatus = "PENDING";
      return Response.json({
        data: {
          sandboxCreate: {
            id: "sbx_new",
            status: "PENDING",
            networkIsolation: "ISOLATED",
            environmentId: "env-1",
            region: "us-west1",
            createdAt: "2026-12-16T00:00:00Z",
            image: IMAGE,
          },
        },
      });
    }
    if (body.query.includes("RailwaySandbox(")) {
      if (sandboxStatus !== "DESTROYING") sandboxStatus = "RUNNING";
      return Response.json({
        data: {
          sandbox: {
            id: "sbx_new",
            status: sandboxStatus === "DESTROYING" ? "DESTROYED" : sandboxStatus,
            networkIsolation: "ISOLATED",
            environmentId: "env-1",
            region: "us-west1",
            createdAt: "2026-12-16T00:00:00Z",
            image: IMAGE,
          },
        },
      });
    }
    if (body.query.includes("RailwaySandboxDestroy")) {
      sandboxStatus = "DESTROYING";
      return Response.json({ data: { sandboxDestroy: true } });
    }
    throw new Error(`Unexpected GraphQL query: ${body.query}`);
  }) as typeof fetch;

  MockWebSocket.prototype.onSend = null;
  const OriginalMock = MockWebSocket;
  class ScriptedWebSocket extends OriginalMock {
    constructor(url: string, protocols: string[]) {
      super(url, protocols);
      this.onSend = (ws, raw) => {
        if (typeof raw !== "string") return;
        const frame = JSON.parse(raw) as { type: string; id?: string; data?: Record<string, unknown> };
        if (url.endsWith("/ws/exec")) {
          if (frame.type === "exec_hello") {
            ws.emitText({ type: "exec_capabilities", data: { version: 2, stdin_chunk_bytes: 16384, stdin_chunks: 16 } });
          } else if (frame.type === "init_exec") {
            assert.equal(frame.data?.["durable_session_name"], "sess_deterministic");
            ws.emitText({ type: "exec_started" });
            ws.emitText({ type: "durable_session", data: { durable_session_name: "sess_deterministic" } });
            ws.emitBinary(new Uint8Array([0x01, ...new TextEncoder().encode("hello ")]));
            ws.emitBinary(new Uint8Array([0x03, ...new TextEncoder().encode("warn")]));
            ws.emitText({ type: "exit", data: { exit_code: 0 } });
          }
        } else if (url.endsWith("/ws/files")) {
          if (frame.type === "stat") {
            ws.emitText({ type: "ok", id: frame.id, data: { name: "result.json", size: 5, mode: 0o644, isDir: false, modTime: "2026-12-16T00:00:00Z" } });
          } else if (frame.type === "ls") {
            ws.emitText({ type: "ok", id: frame.id, data: { entries: [{ name: "result.json", size: 5, mode: 0o644, isDir: false, modTime: "2026-12-16T00:00:00Z" }] } });
          } else if (frame.type === "read") {
            const header = new Uint8Array(12 + 5);
            const view = new DataView(header.buffer);
            view.setUint16(0, Number(frame.id));
            view.setUint16(2, 0x02);
            view.setUint32(8, 5);
            header.set(new TextEncoder().encode("hello"), 12);
            ws.emitBinary(header);
          } else if (frame.type === "write_start") {
            ws.emitText({ type: "write_ready", id: frame.id });
          }
        }
      };
    }
  }

  const client = new RealRailwayClient({
    token: "rw_project_scoped_token_123456",
    authType: "project-token",
    environmentId: "env-1",
    fetchImpl,
    webSocketImpl: ScriptedWebSocket as unknown as typeof WebSocket,
  });

  const page1 = await client.list({ first: 1 });
  assert.equal(page1.items.length, 1);
  assert.equal(page1.nextCursor, "sbx_2");
  const page2 = await client.list({ first: 1, after: page1.nextCursor as string });
  assert.equal(page2.items[0]?.id, "sbx_2");
  const listCalls = graphqlCalls.filter((c) => c.query.includes("RailwaySandboxes"));
  assert.equal(listCalls.length, 2);
  assert.equal(listCalls[0]?.auth, null);
  assert.equal(listCalls[0]?.projectToken, "rw_project_scoped_token_123456");
  assert.equal(listCalls[1]?.variables["after"], "sbx_2");

  const handle = await client.create({
    image: IMAGE,
    resources: { cpu: 2, memoryGB: 4 },
    region: "us-west1",
    idleTimeoutMinutes: 15,
    networkIsolation: "ISOLATED",
    env: { QAAS_RUN_ID: "run-1" },
    intentId: "intent-1",
    idempotencyKey: "idem-1",
  });
  assert.equal(handle.status, "RUNNING");
  const createCall = graphqlCalls.find((c) => c.query.includes("RailwaySandboxCreate"));
  const input = createCall?.variables["input"] as Record<string, unknown>;
  assert.equal(input["image"], IMAGE);
  assert.equal("publicDomains" in input, false);

  const chunks: string[] = [];
  const stderrChunks: string[] = [];
  const execHandle = handle.exec("# qaas-runner-exec-v1\ntrue", {
    sessionName: "sess_deterministic",
    timeoutSec: 30,
    onStdout: (c) => chunks.push(c),
    onStderr: (c) => stderrChunks.push(c),
  });
  assert.equal(await execHandle.sessionName, "sess_deterministic");
  const result = await execHandle;
  assert.equal(result.exitCode, 0);
  assert.equal(result.stdout, "hello ");
  assert.equal(result.stderr, "warn");
  assert.deepEqual(chunks, ["hello "]);
  assert.deepEqual(stderrChunks, ["warn"]);

  const stat = await handle.statFile("/qaas/out/result.json");
  assert.equal(stat.name, "result.json");
  const listed = await handle.listFiles("/qaas/out");
  assert.equal(listed.length, 1);
  const text = await handle.readFileText("/qaas/out/result.json");
  assert.equal(text, "hello");

  const execWs = MockWebSocket.instances.find((w) => w.url.endsWith("/ws/exec"));
  assert.equal(execWs?.protocols[0], "railway-shell");
  assert.equal(execWs?.protocols[2], "shell.jwt.token");
  assert.equal(client["_wsEndpoint"]("exec"), "wss://ssh.railway.com:2226/ws/exec");
  await handle.destroy();
});
