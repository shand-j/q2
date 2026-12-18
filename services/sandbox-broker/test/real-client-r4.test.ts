import assert from "node:assert/strict";
import test from "node:test";
import { RealRailwayClient } from "../src/railway/real-client.js";
import {
  ExecInterruptedError,
  ExecNotStartedError,
  RailwayConnectionError,
  type CreateSandboxRequest,
} from "../src/railway/types.js";

const IMAGE = "python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1";
const delay = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

type EventFn = (ev: unknown) => void;

class R4WS {
  static readonly OPEN = 1;
  static instances: R4WS[] = [];
  static onSend: ((ws: R4WS, raw: string | Uint8Array) => void) | null = null;
  readonly url: string;
  readonly protocols: string[];
  binaryType = "arraybuffer";
  readyState = 0;
  sent: Array<string | Uint8Array> = [];
  onopen: EventFn | null = null;
  onmessage: EventFn | null = null;
  onclose: EventFn | null = null;
  onerror: EventFn | null = null;
  #listeners = new Map<string, Set<EventFn>>();

  constructor(url: string, protocols: string[]) {
    this.url = url;
    this.protocols = protocols;
    R4WS.instances.push(this);
    queueMicrotask(() => {
      if (this.readyState === 0) {
        this.readyState = 1;
        this.emitEvent("open", { type: "open" });
      }
    });
  }

  addEventListener(type: string, fn: EventFn): void {
    const set = this.#listeners.get(type) ?? new Set<EventFn>();
    set.add(fn);
    this.#listeners.set(type, set);
  }

  removeEventListener(type: string, fn: EventFn): void {
    this.#listeners.get(type)?.delete(fn);
  }

  send(raw: string | Uint8Array): void {
    this.sent.push(raw);
    if (typeof raw === "string") R4WS.onSend?.(this, raw);
  }

  close(code = 1000, reason = ""): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    queueMicrotask(() => this.emitEvent("close", { code, reason }));
  }

  emitEvent(type: string, ev: unknown): void {
    const prop = (this as unknown as Record<string, unknown>)[`on${type}`];
    if (typeof prop === "function") (prop as EventFn).call(this, ev);
    for (const fn of [...(this.#listeners.get(type) ?? [])]) fn(ev);
  }

  emitRaw(data: unknown): void {
    this.emitEvent("message", { data });
  }

  emitJson(obj: unknown): void {
    this.emitRaw(JSON.stringify(obj));
  }

  emitBinary(bytes: Uint8Array): void {
    const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
    this.emitRaw(ab);
  }

  sentTypes(): string[] {
    return this.sent
      .filter((s): s is string => typeof s === "string")
      .map((s) => (JSON.parse(s) as { type: string }).type);
  }
}

interface FetchHooks {
  mint?: (init?: RequestInit) => Promise<Response>;
  sandboxCreate?: (init?: RequestInit) => Promise<Response>;
  getSandbox?: () => Promise<Response>;
  onMintCall?: () => void;
}

function rawSandbox(id = "sbx_1", status = "RUNNING") {
  return {
    id,
    status,
    networkIsolation: "ISOLATED",
    environmentId: "env-1",
    region: "us-west1",
    idleTimeoutMinutes: 15,
    createdAt: new Date().toISOString(),
    image: IMAGE,
    failureReason: null,
  };
}

function makeClient(hooks: FetchHooks = {}, opts: Record<string, unknown> = {}): RealRailwayClient {
  const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as { query: string };
    if (body.query.includes("RailwayGenerateShellToken")) {
      hooks.onMintCall?.();
      if (hooks.mint) return hooks.mint(init);
      return Response.json({ data: { generateShellToken: "jwt.token" } });
    }
    if (body.query.includes("RailwaySandboxCreate")) {
      if (hooks.sandboxCreate) return hooks.sandboxCreate(init);
      return Response.json({ data: { sandboxCreate: rawSandbox("sbx_created", "RUNNING") } });
    }
    if (body.query.includes("RailwaySandboxDestroy")) {
      return Response.json({ data: { sandboxDestroy: true } });
    }
    if (body.query.includes("RailwaySandbox(")) {
      if (hooks.getSandbox) return hooks.getSandbox();
      return Response.json({ data: { sandbox: rawSandbox("sbx_1", "RUNNING") } });
    }
    throw new Error(`Unexpected query: ${body.query}`);
  }) as typeof fetch;
  return new RealRailwayClient({
    token: "rw_project_scoped_token_123456",
    environmentId: "env-1",
    fetchImpl,
    webSocketImpl: R4WS as unknown as typeof WebSocket,
    ...opts,
  } as ConstructorParameters<typeof RealRailwayClient>[0]);
}

function createOpts(signal?: AbortSignal): CreateSandboxRequest {
  return {
    image: IMAGE,
    resources: { cpu: 2, memoryGB: 4 },
    idleTimeoutMinutes: 15,
    networkIsolation: "ISOLATED",
    env: {},
    intentId: "intent_r4",
    idempotencyKey: "idem_r4",
    ...(signal ? { signal } : {}),
  };
}

async function raceOutcome(promise: Promise<unknown>, ms: number): Promise<{
  settled: boolean;
  rejected: boolean;
  value?: unknown;
  error?: unknown;
}> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      Promise.resolve(promise).then(
        (value) => ({ settled: true, rejected: false, value }),
        (error: unknown) => ({ settled: true, rejected: true, error }),
      ),
      new Promise<{ settled: false; rejected: false }>((resolve) => {
        timer = setTimeout(() => resolve({ settled: false, rejected: false }), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function binaryFrame(type: number, payload: Uint8Array, declaredLen?: number): Uint8Array {
  const frame = new Uint8Array(12 + payload.byteLength);
  const view = new DataView(frame.buffer);
  view.setUint16(0, 1, true);
  view.setUint16(2, type, true);
  view.setUint32(8, declaredLen ?? payload.byteLength, true);
  frame.set(payload, 12);
  return frame;
}

function resetWs(onSend: ((ws: R4WS, raw: string) => void) | null = null): void {
  R4WS.instances = [];
  R4WS.onSend = onSend ? (ws, raw) => { if (typeof raw === "string") onSend(ws, raw); } : null;
}

test("R2-4: create passes AbortSignal to sandboxCreate fetch and settles on pre-response abort and post-response abort", async () => {
  // Scenario A: abort while sandboxCreate HTTP fetch is pending.
  let createFetchCalled = false;
  let sawSignal: unknown = null;
  let releaseFetch: (() => void) | undefined;
  const fetchGate = new Promise<void>((r) => { releaseFetch = r; });
  const clientA = makeClient({
    sandboxCreate: (init) => {
      createFetchCalled = true;
      sawSignal = init?.signal ?? null;
      return new Promise<Response>((resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(init.signal?.reason ?? new DOMException("Aborted", "AbortError"));
        }, { once: true });
        void fetchGate.then(() => resolve(Response.json({ data: { sandboxCreate: rawSandbox("sbx_late", "RUNNING") } })));
      });
    },
  });
  const acA = new AbortController();
  const pA = clientA.create(createOpts(acA.signal));
  pA.catch(() => undefined);
  for (let i = 0; i < 50 && !createFetchCalled; i += 1) await delay(2);
  assert.ok(createFetchCalled, "sandboxCreate fetch must be called");
  acA.abort(new Error("operator cancel before create response"));
  const outA = await raceOutcome(pA, 150);
  try {
    assert.ok(sawSignal instanceof AbortSignal, `create must pass signal to GraphQL fetch, got ${String(sawSignal)}`);
    assert.equal(outA.settled, true, "create must settle promptly after pre-response abort");
    assert.equal(outA.rejected, true, "pre-response abort before sandboxCreate body returns must reject");
  } finally {
    releaseFetch?.();
    await raceOutcome(pA, 50);
  }

  // Scenario B: abort after sandboxCreate responded PENDING while waiting for RUNNING.
  const destroyedIds: string[] = [];
  let statusPolls = 0;
  const realB = new RealRailwayClient({
    token: "rw_project_scoped_token_123456",
    environmentId: "env-1",
    destroyPollMs: 5,
    destroyTimeoutMs: 500,
    fetchImpl: (async (_url: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body ?? "{}")) as { query: string };
      if (body.query.includes("RailwaySandboxCreate")) {
        return Response.json({ data: { sandboxCreate: rawSandbox("sbx_pending_b", "PENDING") } });
      }
      if (body.query.includes("RailwaySandboxDestroy")) {
        destroyedIds.push("sbx_pending_b");
        statusPolls = 2;
        return Response.json({ data: { sandboxDestroy: true } });
      }
      if (body.query.includes("RailwaySandbox(")) {
        return Response.json({ data: { sandbox: rawSandbox("sbx_pending_b", statusPolls > 1 ? "DESTROYED" : "PENDING") } });
      }
      throw new Error("unexpected query");
    }) as typeof fetch,
  });
  const acB = new AbortController();
  const pB = realB.create(createOpts(acB.signal));
  await delay(30);
  acB.abort(new Error("operator cancel during readiness wait"));
  const outB = await raceOutcome(pB, 500);
  assert.equal(outB.settled, true, "create must settle after post-response readiness abort");
  assert.equal(outB.rejected, false, "orphan-safe create returns handle to already-created VM on abort during readiness");
  const handleB = outB.value as { id: string; destroy(): Promise<void> };
  assert.equal(handleB.id, "sbx_pending_b");
  await handleB.destroy();
  assert.deepEqual(destroyedIds, ["sbx_pending_b"], "already-created VM handle must destroy VM on abort");
});

test("RB-1 / R2-4: already-aborted exec signal never mints, opens WS, or sends init_exec", async () => {
  resetWs();
  let mintCalls = 0;
  const client = makeClient({ onMintCall: () => { mintCalls += 1; } });
  const handle = await client.connect("sbx_1");
  const ac = new AbortController();
  const reason = new Error("already cancelled before exec");
  ac.abort(reason);
  const exec = handle.exec("# qaas-runner-exec-v1\necho hi", { signal: ac.signal, sessionName: "sess_pre_aborted", timeoutSec: 5 });
  const outcome = await raceOutcome(exec, 300);
  await delay(20);
  assert.equal(mintCalls, 0, "already-aborted exec must not mint shell token");
  assert.equal(R4WS.instances.length, 0, "already-aborted exec must not open exec WebSocket");
  assert.equal(outcome.settled && outcome.rejected, true, "already-aborted exec must reject with reason");
  assert.equal(outcome.error, reason);
});

test("RB-1 / R2-4: abort during _mint never sends init_exec even when token resolves later", async () => {
  resetWs();
  let releaseMint!: () => void;
  const mintGate = new Promise<void>((r) => { releaseMint = r; });
  const client = makeClient({
    mint: async () => {
      await mintGate;
      return Response.json({ data: { generateShellToken: "jwt.late" } });
    },
  });
  const handle = await client.connect("sbx_1");
  const ac = new AbortController();
  const exec = handle.exec("# qaas-runner-exec-v1\necho hi", { signal: ac.signal, sessionName: "sess_mint_abort", timeoutSec: 5 });
  await delay(10);
  ac.abort(new Error("cancel during mint"));
  const outcome = await raceOutcome(exec, 100);
  releaseMint();
  await delay(40);
  const initSent = R4WS.instances.flatMap((w) => w.sentTypes()).filter((t) => t === "init_exec").length;
  assert.equal(initSent, 0, "init_exec must never be sent after abort during _mint");
  assert.equal(outcome.settled && outcome.rejected, true, "exec must reject promptly on abort during mint");
});

test("RB-1 / R2-4: abort before exec_capabilities prevents later init_exec on exec_capabilities", async () => {
  resetWs();
  let capabilitiesTimer: NodeJS.Timeout | undefined;
  resetWs((ws, raw) => {
    const f = JSON.parse(raw) as { type: string };
    if (f.type === "exec_hello") {
      capabilitiesTimer = setTimeout(() => ws.emitJson({ type: "exec_capabilities" }), 35);
    }
    if (f.type === "init_exec") {
      ws.emitJson({ type: "exec_started" });
      ws.emitJson({ type: "exit", data: { exit_code: 0 } });
    }
  });
  try {
    const client = makeClient({}, { killGraceMs: 20, execSettleTimeoutMs: 30 });
    const handle = await client.connect("sbx_1");
    const ac = new AbortController();
    const exec = handle.exec("# qaas-runner-exec-v1\necho hi", { signal: ac.signal, sessionName: "sess_caps_race", timeoutSec: 5 });
    await delay(15);
    ac.abort(new Error("abort before capabilities"));
    const outcome = await raceOutcome(exec, 250);
    await delay(50);
    const initSent = R4WS.instances.flatMap((w) => w.sentTypes()).filter((t) => t === "init_exec").length;
    assert.equal(initSent, 0, "init_exec must not be sent when exec_capabilities arrives after abort");
    assert.equal(outcome.settled && outcome.rejected, true, "aborted exec must reject");
  } finally {
    if (capabilitiesTimer) clearTimeout(capabilitiesTimer);
  }
});

test("RB-1 / R2-3: real-client exit 143 and exit 0 after abort reject instead of resolving", async () => {
  for (const [exitCode, reasonName] of [[143, "CancelledError"], [0, "Error"]] as const) {
    resetWs((ws, raw) => {
      const f = JSON.parse(raw) as { type: string };
      if (f.type === "exec_hello") ws.emitJson({ type: "exec_capabilities" });
      if (f.type === "init_exec") ws.emitJson({ type: "exec_started" });
      if (f.type === "signal") ws.emitJson({ type: "exit", data: { exit_code: exitCode } });
    });
    const client = makeClient({}, { killGraceMs: 20, execSettleTimeoutMs: 40 });
    const handle = await client.connect("sbx_1");
    const ac = new AbortController();
    const exec = handle.exec("# qaas-runner-exec-v1\ntrap 'exit 0' TERM", { signal: ac.signal, sessionName: `sess_exit_${exitCode}`, timeoutSec: 5 });
    for (let i = 0; i < 50 && !R4WS.instances.some((w) => w.sentTypes().includes("init_exec")); i += 1) await delay(2);
    const reason = new Error(`cancelled for exit ${exitCode}`);
    reason.name = reasonName;
    ac.abort(reason);
    const outcome = await raceOutcome(exec, 300);
    assert.equal(outcome.settled, true, `exec must settle after abort + exit ${exitCode}`);
    assert.equal(outcome.rejected, true, `exit ${exitCode} after abort must reject, never resolve passed/failed result`);
  }
});

test("R2-8: exec start deadline bounds _mint hang and pre-capabilities wedge with TERM/KILL semantics", async () => {
  // A: _mint hangs forever without signal support.
  resetWs();
  const clientA = makeClient({ mint: () => new Promise<Response>(() => {}) }, {
    killGraceMs: 20,
    execSettleTimeoutMs: 30,
  });
  const handleA = await clientA.connect("sbx_1");
  const execA = handleA.exec("# qaas-runner-exec-v1\ntrue", { timeoutSec: 0.05, sessionName: "sess_mint_wedge" });
  const outA = await raceOutcome(execA, 300);
  assert.equal(outA.settled, true, "exec wedged in _mint must settle within bounded start deadline");
  assert.equal(outA.rejected, true);
  assert.ok(outA.error instanceof ExecInterruptedError, `expected ExecInterruptedError, got ${String(outA.error)}`);
  assert.equal((outA.error as ExecInterruptedError).timedOut, true);

  // B: WS opens and answers exec_hello, then never sends exec_capabilities.
  resetWs((ws, raw) => {
    const f = JSON.parse(raw) as { type: string };
    void f;
    // Never send exec_capabilities.
  });
  const clientB = makeClient({}, { killGraceMs: 20, execSettleTimeoutMs: 30 });
  const handleB = await clientB.connect("sbx_1");
  const execB = handleB.exec("# qaas-bootstrap-v1\ntrue", { timeoutSec: 0.05, sessionName: "sess_no_caps_r4" });
  const outB = await raceOutcome(execB, 250);
  const ws = R4WS.instances.find((w) => w.url.endsWith("/ws/exec"));
  assert.ok(ws, "exec WS created");
  assert.equal(outB.settled, true, "pre-capabilities wedge must settle within timeoutSec bound");
  assert.equal(outB.rejected, true);
  assert.ok(outB.error instanceof ExecInterruptedError, "pre-capabilities timeout rejects with ExecInterruptedError");
  assert.equal((outB.error as ExecInterruptedError).timedOut, true);
  await delay(60);
  assert.equal(ws.readyState, 3, "pre-capabilities wedge must close exec WS after settling");
});

test("NB-R2-B: exec socket error after exec_started rejects with ExecInterruptedError not ExecNotStartedError", async () => {
  resetWs((ws, raw) => {
    const f = JSON.parse(raw) as { type: string };
    if (f.type === "exec_hello") ws.emitJson({ type: "exec_capabilities" });
    if (f.type === "init_exec") {
      ws.emitJson({ type: "exec_started" });
      setTimeout(() => ws.emitEvent("error", { type: "error" }), 5);
    }
  });
  const client = makeClient({}, { killGraceMs: 20, execSettleTimeoutMs: 30 });
  const handle = await client.connect("sbx_1");
  const outcome = await raceOutcome(handle.exec("# qaas-runner-exec-v1\ntrue", { sessionName: "sess_onerr_r4", timeoutSec: 5 }), 300);
  assert.equal(outcome.settled && outcome.rejected, true);
  assert.equal(outcome.error instanceof ExecInterruptedError, true, `expected ExecInterruptedError, got ${String(outcome.error)}`);
  assert.equal(outcome.error instanceof ExecNotStartedError, false);
});

test("R2-7: exec handler handles '{}' then 'null' without throwing and rejects cleanly (0 uncaughtException)", async () => {
  let uncaught = 0;
  const onUncaught = (): void => { uncaught += 1; };
  process.on("uncaughtException", onUncaught);
  resetWs((ws, raw) => {
    const f = JSON.parse(raw) as { type: string };
    if (f.type === "exec_hello") ws.emitJson({ type: "exec_capabilities" });
    if (f.type === "init_exec") ws.emitJson({ type: "exec_started" });
  });
  try {
    const client = makeClient({}, { killGraceMs: 20, execSettleTimeoutMs: 30 });
    const handle = await client.connect("sbx_1");
    const exec = handle.exec("# qaas-runner-exec-v1\ntrue", { sessionName: "sess_null_r4", timeoutSec: 5 });
    exec.catch(() => undefined);
    for (let i = 0; i < 50 && !R4WS.instances.some((w) => w.sentTypes().includes("init_exec")); i += 1) await delay(2);
    const ws = R4WS.instances.find((w) => w.url.endsWith("/ws/exec"));
    assert.ok(ws);
    let thrown: unknown = null;
    try {
      ws.emitRaw("{}");
    } catch (e) {
      thrown = e;
    }
    const afterEmptyObj = await raceOutcome(exec, 15);
    assert.equal(afterEmptyObj.settled, false, "empty object frame {} is ignored harmlessly");
    try {
      ws.emitRaw("null");
    } catch (e) {
      thrown = e;
    }
    const afterNull = await raceOutcome(exec, 40);
    assert.equal(thrown, null, `no exception may escape exec onmessage, got ${String(thrown)}`);
    assert.equal(uncaught, 0, "zero uncaughtException events");
    assert.equal(afterNull.settled && afterNull.rejected, true, "null frame must reject exec promptly");
    await delay(10);
    assert.equal(ws.readyState, 3, "exec WS closed after protocol violation");
  } finally {
    process.off("uncaughtException", onUncaught);
  }
});

test("R2-7: readFileText handles 'null' frame without TypeError, rejects and cleans up", async () => {
  let uncaught = 0;
  const onUncaught = (): void => { uncaught += 1; };
  process.on("uncaughtException", onUncaught);
  resetWs((ws, raw) => {
    const f = JSON.parse(raw) as { type: string };
    void f;
  });
  try {
    const client = makeClient({}, { filesTimeoutMs: 500 });
    const handle = await client.connect("sbx_1");
    const p = handle.readFileText("/qaas/out/x", { length: 128 });
    p.catch(() => undefined);
    for (let i = 0; i < 50 && !R4WS.instances.some((w) => w.sentTypes().includes("read")); i += 1) await delay(2);
    const ws = R4WS.instances.find((w) => w.sentTypes().includes("read"));
    assert.ok(ws);
    let thrown: unknown = null;
    try {
      ws.emitRaw("null");
    } catch (e) {
      thrown = e;
    }
    const outcome = await raceOutcome(p, 40);
    assert.equal(thrown, null, `readFileText onmessage must not throw, got ${String(thrown)}`);
    assert.equal(uncaught, 0);
    assert.equal(outcome.settled && outcome.rejected, true, "null frame must reject readFileText");
    await delay(10);
    assert.equal(ws.readyState, 3, "files WS closed on protocol violation");
  } finally {
    process.off("uncaughtException", onUncaught);
  }
});

test("R2-7: readFileStream handles 'null' frame without TypeError and errors stream cleanly", async () => {
  let uncaught = 0;
  const onUncaught = (): void => { uncaught += 1; };
  process.on("uncaughtException", onUncaught);
  resetWs((ws, raw) => {
    const f = JSON.parse(raw) as { type: string };
    if (f.type === "stat") ws.emitJson({ type: "ok", id: "1", data: { name: "x", size: 100, mode: 0o100644, isDir: false, modTime: "2026-12-18T00:00:00Z" } });
  });
  try {
    const client = makeClient({}, { filesTimeoutMs: 500 });
    const handle = await client.connect("sbx_1");
    const stream = await handle.readFileStream("/qaas/out/x", { maxBytes: 128 });
    const reader = stream.getReader();
    const readP = reader.read();
    for (let i = 0; i < 50 && !R4WS.instances.some((w) => w.sentTypes().includes("read")); i += 1) await delay(2);
    const ws = R4WS.instances.find((w) => w.sentTypes().includes("read"));
    assert.ok(ws);
    let thrown: unknown = null;
    try {
      ws.emitRaw("null");
    } catch (e) {
      thrown = e;
    }
    const outcome = await raceOutcome(readP, 40);
    assert.equal(thrown, null, `readFileStream onmessage must not throw, got ${String(thrown)}`);
    assert.equal(uncaught, 0);
    assert.equal(outcome.settled, true, "stream read must settle (error) on null frame");
    assert.equal(outcome.rejected, true, "stream read must reject on null frame");
    await reader.cancel().catch(() => undefined);
    await delay(10);
    assert.equal(ws.readyState, 3, "stream WS closed on protocol violation");
  } finally {
    process.off("uncaughtException", onUncaught);
  }
});

test("R2-7: writeFile handles 'null' frame without TypeError and rejects cleanly", async () => {
  let uncaught = 0;
  const onUncaught = (): void => { uncaught += 1; };
  process.on("uncaughtException", onUncaught);
  resetWs();
  try {
    const client = makeClient({}, { filesTimeoutMs: 500 });
    const handle = await client.connect("sbx_1");
    const p = handle.writeFile("/qaas/out/x", "abc");
    p.catch(() => undefined);
    for (let i = 0; i < 50 && !R4WS.instances.some((w) => w.sentTypes().includes("write_start")); i += 1) await delay(2);
    const ws = R4WS.instances.find((w) => w.sentTypes().includes("write_start"));
    assert.ok(ws);
    let thrown: unknown = null;
    try {
      ws.emitRaw("null");
    } catch (e) {
      thrown = e;
    }
    const outcome = await raceOutcome(p, 40);
    assert.equal(thrown, null, `writeFile onmessage must not throw, got ${String(thrown)}`);
    assert.equal(uncaught, 0);
    assert.equal(outcome.settled && outcome.rejected, true, "null frame must reject writeFile");
    await delay(10);
    assert.equal(ws.readyState, 3, "write WS closed on protocol violation");
  } finally {
    process.off("uncaughtException", onUncaught);
  }
});

test("RNB-1: readFileText rejects <12-byte and length-mismatch binary frames instead of clamping", async () => {
  resetWs((ws, raw) => {
    const f = JSON.parse(raw) as { type: string };
    if (f.type === "read") {
      ws.emitBinary(new Uint8Array([1, 0, 2]));
      ws.emitBinary(binaryFrame(0x02, new TextEncoder().encode("test"), 1000));
    }
  });
  const client = makeClient({}, { filesTimeoutMs: 300 });
  const handle = await client.connect("sbx_1");
  const outcome = await raceOutcome(handle.readFileText("/qaas/out/x", { length: 1024 }), 100);
  assert.equal(outcome.settled && outcome.rejected, true, "truncated binary frame must reject, never resolve partial string");
  assert.ok(outcome.error instanceof RailwayConnectionError, `expected RailwayConnectionError, got ${String(outcome.error)}`);
});

test("RNB-1: readFileStream errors stream on <12-byte and length-mismatch binary frames", async () => {
  resetWs((ws, raw) => {
    const f = JSON.parse(raw) as { type: string };
    if (f.type === "stat") {
      ws.emitJson({ type: "ok", id: "1", data: { name: "x", size: 1000, mode: 0o100644, isDir: false, modTime: "2026-12-18T00:00:00Z" } });
    } else if (f.type === "read") {
      ws.emitBinary(new Uint8Array([1, 0, 2]));
      ws.emitBinary(binaryFrame(0x01, new TextEncoder().encode("test"), 1000));
    }
  });
  const client = makeClient({}, { filesTimeoutMs: 300 });
  const handle = await client.connect("sbx_1");
  const stream = await handle.readFileStream("/qaas/out/x", { maxBytes: 500 });
  const reader = stream.getReader();
  const outcome = await raceOutcome((async () => {
    while (true) {
      const { done } = await reader.read();
      if (done) return "clean-eof";
    }
  })(), 100);
  assert.equal(outcome.settled && outcome.rejected, true, "stream must error on malformed binary frame instead of clean EOF");
  assert.ok(outcome.error instanceof RailwayConnectionError, `expected RailwayConnectionError, got ${String(outcome.error)}`);
});

test("RNB-2 / NB-R2-A: writeFile bounds write_ready timeout and rejects on WS close before ok", async () => {
  // A: never answers write_start despite filesTimeoutMs=50.
  resetWs();
  const clientA = makeClient({}, { filesTimeoutMs: 50 });
  const handleA = await clientA.connect("sbx_1");
  const outA = await raceOutcome(handleA.writeFile("/qaas/out/x", "abc"), 200);
  const wsA = R4WS.instances.find((w) => w.sentTypes().includes("write_start"));
  assert.equal(outA.settled && outA.rejected, true, "writeFile must reject when write_ready never arrives");
  assert.ok(wsA && wsA.readyState === 3, "writeFile WS must close after RPC timeout");

  // B: write_ready received, then server closes WS before ok.
  resetWs((ws, raw) => {
    const f = JSON.parse(raw) as { type: string };
    if (f.type === "write_start") {
      ws.emitJson({ id: "1", type: "write_ready" });
      setTimeout(() => ws.close(1006, "lost"), 5);
    }
  });
  const clientB = makeClient({}, { filesTimeoutMs: 500 });
  const handleB = await clientB.connect("sbx_1");
  const outB = await raceOutcome(handleB.writeFile("/qaas/out/x", "abc"), 150);
  assert.equal(outB.settled && outB.rejected, true, "writeFile must reject promptly when WS closes before ok");
});

test("RNB-3: readFileStream defaults maxBytes to bounded cap when omitted", async () => {
  let wireLength: number | null = null;
  resetWs((ws, raw) => {
    const f = JSON.parse(raw) as { type: string; data?: Record<string, unknown> };
    if (f.type === "stat") {
      ws.emitJson({ type: "ok", id: f.data ? "1" : "1", data: { name: "big.bin", size: 64 * 1024 * 1024, mode: 0o100644, isDir: false, modTime: "2026-12-18T00:00:00Z" } });
    } else if (f.type === "read") {
      wireLength = Number(f.data?.["length"]);
      // Do not push full body; consumer cancels after seeing wire length.
    }
  });
  const client = makeClient({}, { filesTimeoutMs: 500 });
  const handle = await client.connect("sbx_1");
  const stream = await handle.readFileStream("/qaas/out/big.bin");
  const reader = stream.getReader();
  for (let i = 0; i < 50 && wireLength === null; i += 1) await delay(2);
  await reader.cancel();
  assert.ok(wireLength !== null && wireLength > 0, "wire read length must be sent");
  assert.ok(wireLength <= 16 * 1024 * 1024 + 1, `default readFileStream wire length must be bounded by 16 MiB cap, got ${String(wireLength)}`);
});

test("R2-7: writeFile null frame during ok phase also settles without throwing", async () => {
  resetWs((ws, raw) => {
    const f = JSON.parse(raw) as { type: string };
    if (f.type === "write_start") {
      ws.emitJson({ id: "1", type: "write_ready" });
    }
  });
  const client = makeClient({}, { filesTimeoutMs: 500 });
  const handle = await client.connect("sbx_1");
  const p = handle.writeFile("/qaas/out/x", "abc");
  p.catch(() => undefined);
  for (let i = 0; i < 50 && !R4WS.instances.some((w) => w.sentTypes().includes("write_start")); i += 1) await delay(2);
  const ws = R4WS.instances.find((w) => w.sentTypes().includes("write_start"));
  assert.ok(ws);
  for (let i = 0; i < 50 && ws.sent.length < 2; i += 1) await delay(2);
  await delay(10);
  let thrown: unknown = null;
  try {
    ws.emitRaw("null");
  } catch (e) {
    thrown = e;
  }
  const outcome = await raceOutcome(p, 50);
  assert.equal(thrown, null, `writeFile ok-phase onMessage must not throw, got ${String(thrown)}`);
  assert.equal(outcome.settled, true, "null frame during ok wait must settle write promise");
  assert.equal(outcome.rejected, true);
});

test("R2-8: execStartTimeoutMs caps pre-init_exec wait even when timeoutSec is large without cutting off healthy execs", async () => {
  resetWs((ws, raw) => {
    const f = JSON.parse(raw) as { type: string };
    if (f.type === "exec_hello") {
      // Wedged agent: never emits exec_capabilities.
    }
  });
  const wedgedClient = makeClient({}, { execStartTimeoutMs: 40, killGraceMs: 20, execSettleTimeoutMs: 20 });
  const wedgedHandle = await wedgedClient.connect("sbx_1");
  const wedged = wedgedHandle.exec("# qaas-runner-exec-v1\ntrue", { timeoutSec: 60, sessionName: "sess_cap_start" });
  const wedgedOut = await raceOutcome(wedged, 250);
  assert.equal(wedgedOut.settled, true, "pre-init_exec wait must be capped by execStartTimeoutMs even when timeoutSec=60s");
  assert.equal(wedgedOut.rejected, true);
  assert.ok(wedgedOut.error instanceof ExecInterruptedError);
  assert.equal((wedgedOut.error as ExecInterruptedError).timedOut, true);
  await delay(30);
  assert.equal(R4WS.instances[0]?.readyState, 3, "wedged pre-init_exec socket must close");

  resetWs((ws, raw) => {
    const f = JSON.parse(raw) as { type: string };
    if (f.type === "exec_hello") queueMicrotask(() => ws.emitJson({ type: "exec_capabilities" }));
    if (f.type === "init_exec") {
      queueMicrotask(() => {
        ws.emitJson({ type: "exec_started" });
        setTimeout(() => ws.emitJson({ type: "exit", data: { exit_code: 0 } }), 80);
      });
    }
  });
  const healthyClient = makeClient({}, { execStartTimeoutMs: 40, killGraceMs: 20, execSettleTimeoutMs: 20 });
  const healthyHandle = await healthyClient.connect("sbx_1");
  const healthy = await healthyHandle.exec("# qaas-runner-exec-v1\ntrue", { timeoutSec: 60, sessionName: "sess_healthy_long" });
  assert.equal(healthy.exitCode, 0, "startup timer must be cleared once init_exec is sent so long commands are not cut off");
});

test("R2-5: RealSandboxHandle exposes stagedEvidenceOnly so broker never falls back to /qaas/out on real handles", async () => {
  const client = makeClient();
  const handle = await client.connect("sbx_1");
  assert.equal(
    (handle as unknown as { stagedEvidenceOnly?: boolean }).stagedEvidenceOnly,
    true,
    "RealSandboxHandle must require root-staged /qaas/evidence reads",
  );
});
