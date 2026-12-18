import assert from "node:assert/strict";
import test from "node:test";
import {
  ExecInterruptedError,
  RailwayConnectionError,
  SandboxNotFoundError,
} from "../src/railway/types.js";
import { RealRailwayClient } from "../src/railway/real-client.js";

const IMAGE = "python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1";

type WsListener = (event: { data: unknown }) => void;

class ScriptedWS {
  static readonly OPEN = 1;
  static instances: ScriptedWS[] = [];
  static onSend: ((ws: ScriptedWS, frame: string) => void) | null = null;
  readonly url: string;
  readonly protocols: string[];
  binaryType = "arraybuffer";
  readyState = 0;
  sent: Array<string | Uint8Array> = [];
  closed = false;
  onopen: (() => void) | null = null;
  onmessage: WsListener | null = null;
  onclose: ((event: { code: number; reason: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  #listeners = new Map<string, Set<WsListener>>();

  constructor(url: string, protocols: string[]) {
    this.url = url;
    this.protocols = protocols;
    ScriptedWS.instances.push(this);
    queueMicrotask(() => {
      this.readyState = ScriptedWS.OPEN;
      this.onopen?.();
    });
  }

  addEventListener(type: string, fn: WsListener): void {
    const set = this.#listeners.get(type) ?? new Set();
    set.add(fn);
    this.#listeners.set(type, set);
  }

  removeEventListener(type: string, fn: WsListener): void {
    this.#listeners.get(type)?.delete(fn);
  }

  send(data: string | Uint8Array): void {
    this.sent.push(data);
    if (typeof data === "string") ScriptedWS.onSend?.(this, data);
  }

  close(code = 1000, reason = ""): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.closed = true;
    queueMicrotask(() => this.onclose?.({ code, reason }));
  }

  emit(frame: unknown): void {
    const event = { data: typeof frame === "string" ? frame : JSON.stringify(frame) };
    this.onmessage?.(event);
    for (const fn of this.#listeners.get("message") ?? []) fn(event);
  }

  emitBinary(bytes: Uint8Array): void {
    const buf = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
    const event = { data: buf };
    this.onmessage?.(event);
    for (const fn of this.#listeners.get("message") ?? []) fn(event);
  }
}

function binaryFrame(id: number, type: number, payload: Uint8Array): Uint8Array {
  const frame = new Uint8Array(12 + payload.byteLength);
  const view = new DataView(frame.buffer);
  view.setUint16(0, id);
  view.setUint16(2, type);
  view.setUint32(8, payload.byteLength);
  frame.set(payload, 12);
  return frame;
}

function makeClient(overrides: Record<string, unknown> = {}): RealRailwayClient {
  const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body)) as { query: string; variables: Record<string, unknown> };
    if (body.query.includes("RailwayGenerateShellToken")) {
      return Response.json({ data: { generateShellToken: "shell.jwt" } });
    }
    if (body.query.includes("RailwaySandbox(")) {
      return Response.json({
        data: {
          sandbox: {
            id: "sbx_1",
            status: "RUNNING",
            networkIsolation: "ISOLATED",
            environmentId: "env-1",
            region: "us-west1",
            createdAt: "2026-12-18T00:00:00Z",
            image: IMAGE,
          },
        },
      });
    }
    if (body.query.includes("RailwaySandboxDestroy")) {
      return Response.json({ data: { sandboxDestroy: true } });
    }
    throw new Error(`Unexpected query: ${body.query}`);
  }) as typeof fetch;
  return new RealRailwayClient({
    token: "rw_project_scoped_token_123456",
    environmentId: "env-1",
    fetchImpl,
    webSocketImpl: ScriptedWS as unknown as typeof WebSocket,
    ...overrides,
  } as ConstructorParameters<typeof RealRailwayClient>[0]);
}

test("Peer B3 / OBS-1: readFileStream bounds wire read length and stops reading on consumer cancel", async () => {
  ScriptedWS.instances = [];
  const readRequests: Array<Record<string, unknown>> = [];
  let bytesPushed = 0;
  ScriptedWS.onSend = (ws, raw) => {
    const frame = JSON.parse(raw) as { type: string; id?: string; data?: Record<string, unknown> };
    if (frame.type === "stat") {
      ws.emit({
        type: "ok",
        id: frame.id,
        data: { name: "stdout.log", size: 8 * 1024 * 1024, mode: 0o100644, isDir: false, modTime: "2026-12-18T00:00:00Z" },
      });
    } else if (frame.type === "read") {
      readRequests.push(frame.data ?? {});
      queueMicrotask(() => {
        for (let i = 0; i < 128 && !ws.closed; i += 1) {
          const chunk = new Uint8Array(65536).fill(65);
          bytesPushed += chunk.byteLength;
          ws.emitBinary(binaryFrame(1, i === 127 ? 0x02 : 0x01, chunk));
        }
      });
    }
  };
  try {
    const client = makeClient();
    const handle = await client.connect("sbx_1");
    const stream = await (handle.readFileStream as (p: string, o?: { maxBytes?: number }) => Promise<ReadableStream<Uint8Array>>)(
      "/qaas/out/stdout.log",
      { maxBytes: 65536 },
    );
    const reader = stream.getReader();
    const first = await reader.read();
    assert.ok(first.value);
    assert.ok(first.value.byteLength <= 65537);
    await reader.cancel();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(readRequests.length, 1);
    const length = readRequests[0]?.["length"];
    assert.equal(typeof length, "number", `wire read must carry bounded length: ${JSON.stringify(readRequests[0])}`);
    assert.ok((length as number) <= 65537);
    assert.ok(bytesPushed <= 65537 + 65536, `must stop streaming once cap/cancel reached, pushed ${bytesPushed}`);
    assert.ok(ScriptedWS.instances.find((w) => w.url.endsWith("/ws/files"))?.closed);
  } finally {
    ScriptedWS.onSend = null;
  }
});

test("Peer B3: readFileText(path, { length }) bounds wire request and guards malformed frames", async () => {
  ScriptedWS.instances = [];
  const reads: Array<Record<string, unknown>> = [];
  ScriptedWS.onSend = (ws, raw) => {
    const frame = JSON.parse(raw) as { type: string; id?: string; data?: Record<string, unknown> };
    if (frame.type === "read") {
      reads.push(frame.data ?? {});
      ws.emit("this-is-not-json{");
    }
  };
  try {
    const client = makeClient();
    const handle = await client.connect("sbx_1");
    await assert.rejects(
      () => handle.readFileText("/qaas/out/junit.xml", { length: 1025 }),
      (err: unknown) => err instanceof RailwayConnectionError,
    );
    assert.equal(reads[0]?.["length"], 1025);
  } finally {
    ScriptedWS.onSend = null;
  }
});

test("QA-4: exec rejects with ExecInterruptedError after TERM -> KILL when no exit frame or close arrives", async () => {
  ScriptedWS.instances = [];
  ScriptedWS.onSend = (ws, raw) => {
    const frame = JSON.parse(raw) as { type: string };
    if (frame.type === "exec_hello") ws.emit({ type: "exec_capabilities" });
    if (frame.type === "init_exec") ws.emit({ type: "exec_started" });
    // Never emit exit or close: wedged remote agent.
  };
  try {
    const client = makeClient({ killGraceMs: 20, execSettleTimeoutMs: 40 });
    const handle = await client.connect("sbx_1");
    const exec = handle.exec("# qaas-runner-exec-v1\ntrue", {
      timeoutSec: 0.03,
      sessionName: "sess_stuck",
    });
    const outcome = await Promise.race([
      exec.then(
        (r) => ({ kind: "resolved" as const, timedOut: r.timedOut }),
        (err: unknown) => ({ kind: "rejected" as const, err }),
      ),
      new Promise<{ kind: "pending" }>((resolve) => setTimeout(() => resolve({ kind: "pending" }), 400)),
    ]);
    assert.notEqual(outcome.kind, "pending", "exec promise hung after TERM -> KILL without exit frame");
    assert.equal(outcome.kind, "rejected");
    if (outcome.kind === "rejected") {
      assert.ok(outcome.err instanceof ExecInterruptedError);
    }
    const ws = ScriptedWS.instances.find((w) => w.url.endsWith("/ws/exec"));
    const signals = (ws?.sent ?? [])
      .filter((s): s is string => typeof s === "string")
      .map((s) => JSON.parse(s) as { type: string; data?: { signal?: string } })
      .filter((f) => f.type === "signal")
      .map((f) => f.data?.signal);
    assert.deepEqual(signals, ["TERM", "KILL"]);
  } finally {
    ScriptedWS.onSend = null;
  }
});

test("OBS-2: onStdout/onStderr stop at maxOutputBytes and count UTF-8 bytes rather than UTF-16 units", async () => {
  ScriptedWS.instances = [];
  ScriptedWS.onSend = (ws, raw) => {
    const frame = JSON.parse(raw) as { type: string };
    if (frame.type === "exec_hello") ws.emit({ type: "exec_capabilities" });
    if (frame.type === "init_exec") {
      ws.emit({ type: "exec_started" });
      for (let i = 0; i < 20; i += 1) {
        const payload = new TextEncoder().encode("€".repeat(5461)); // ~16 KiB per frame
        ws.emitBinary(new Uint8Array([0x01, ...payload]));
      }
      ws.emit({ type: "exit", data: { exit_code: 0 } });
    }
  };
  try {
    const client = makeClient();
    const handle = await client.connect("sbx_1");
    let callbackBytes = 0;
    const result = await handle.exec("# qaas-runner-exec-v1\ntrue", {
      maxOutputBytes: 65536,
      onStdout: (chunk) => {
        callbackBytes += Buffer.byteLength(chunk);
      },
    });
    assert.equal(result.truncated, true);
    assert.ok(Buffer.byteLength(result.stdout) <= 65536);
    assert.ok(callbackBytes <= 65536, `onStdout delivered ${callbackBytes} bytes past 65536 cap`);
  } finally {
    ScriptedWS.onSend = null;
  }
});

test("MicroVM carry-over: destroy() polls DESTROYING -> DESTROYED, times out on stuck RUNNING, and connect rejects DESTROYED", async () => {
  const statuses = ["DESTROYING", "DESTROYING", "DESTROYED"];
  const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body)) as { query: string };
    if (body.query.includes("RailwayGenerateShellToken")) {
      return Response.json({ data: { generateShellToken: "jwt" } });
    }
    if (body.query.includes("RailwaySandboxDestroy")) {
      return Response.json({ data: { sandboxDestroy: true } });
    }
    if (body.query.includes("RailwaySandbox(")) {
      const status = statuses.length > 1 ? statuses.shift() : statuses[0];
      return Response.json({
        data: {
          sandbox: {
            id: "sbx_1",
            status,
            networkIsolation: "ISOLATED",
            environmentId: "env-1",
            region: "us-west1",
            createdAt: "2026-12-18T00:00:00Z",
            image: IMAGE,
          },
        },
      });
    }
    throw new Error("unexpected query");
  }) as typeof fetch;
  const client = new RealRailwayClient({
    token: "rw_project_scoped_token_123456",
    environmentId: "env-1",
    fetchImpl,
    destroyPollMs: 5,
    destroyTimeoutMs: 100,
  } as ConstructorParameters<typeof RealRailwayClient>[0]);
  const handle = await client.connect("sbx_1");
  await handle.destroy();
  assert.equal(handle.status, "DESTROYED");
  await assert.rejects(() => client.connect("sbx_1"), SandboxNotFoundError);

  const stuckFetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body)) as { query: string };
    if (body.query.includes("RailwaySandboxDestroy")) return Response.json({ data: { sandboxDestroy: true } });
    return Response.json({
      data: {
        sandbox: {
          id: "sbx_1",
          status: "RUNNING",
          networkIsolation: "ISOLATED",
          environmentId: "env-1",
          region: "us-west1",
          createdAt: "2026-12-18T00:00:00Z",
          image: IMAGE,
        },
      },
    });
  }) as typeof fetch;
  const stuckClient = new RealRailwayClient({
    token: "rw_project_scoped_token_123456",
    environmentId: "env-1",
    fetchImpl: stuckFetch,
    destroyPollMs: 5,
    destroyTimeoutMs: 30,
  } as ConstructorParameters<typeof RealRailwayClient>[0]);
  const stuck = await stuckClient.connect("sbx_1");
  await assert.rejects(() => stuck.destroy(), RailwayConnectionError);
});
