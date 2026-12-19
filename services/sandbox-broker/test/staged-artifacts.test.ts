import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstat, mkdir, mkdtemp, readFile, readdir, rm, symlink, unlink, writeFile } from "node:fs/promises";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import type { AddressInfo } from "node:net";
import { loadConfig } from "../src/config.js";
import type { BrokerConfig } from "../src/config.js";
import { BrokerError } from "../src/errors.js";
import { createBrokerServer } from "../src/server.js";
import { FakeRailwayClient } from "../src/railway/fake-client.js";
import { BrokerService } from "../src/service.js";
import {
  StagedArtifactCeilingError,
  StagedArtifactManager,
  type StagedStatFsFn,
} from "../src/staged-artifacts.js";
import { FileStateStore, StateStore, type StagedArtifactRecord } from "../src/store.js";
import {
  APPROVED_TARGETS,
  INSTANCE_ID,
  SERVICE_TOKEN,
  buildStartRequest,
  loadGoldenRunSpec,
  loadTestProfiles,
  makeTestConfig,
  waitForTerminal,
} from "./helpers.js";

function sha256HexOf(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

async function startHttp(service: BrokerService): Promise<{ server: Server; baseUrl: string }> {
  const server = createBrokerServer({ service });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve();
    });
  });
  const port = (server.address() as AddressInfo).port;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function stopHttp(server: Server): Promise<void> {
  server.closeAllConnections();
  await new Promise<void>((resolve) => {
    server.close(() => resolve());
  });
}

async function fetchBytes(url: string, token?: string): Promise<{ status: number; headers: Headers; body: Buffer; text: string }> {
  const headers: Record<string, string> = {};
  if (token !== undefined) headers["authorization"] = `Bearer ${token}`;
  const res = await fetch(url, { headers });
  const buf = Buffer.from(await res.arrayBuffer());
  return { status: res.status, headers: res.headers, body: buf, text: buf.toString("utf8") };
}

interface DurableBroker {
  dir: string;
  statePath: string;
  config: BrokerConfig;
  client: FakeRailwayClient;
  service: BrokerService;
  store: FileStateStore;
  server: Server;
  baseUrl: string;
}

async function launchDurableBroker(options: {
  dir?: string;
  configOverrides?: Partial<BrokerConfig>;
  client?: FakeRailwayClient;
  scenarios?: ConstructorParameters<typeof FakeRailwayClient>[0] extends infer O ? O extends { scenarios?: infer S } ? S : never : never;
} = {}): Promise<DurableBroker> {
  const dir = options.dir ?? (await mkdtemp(path.join(tmpdir(), "qaas-staged-http-")));
  const statePath = path.join(dir, "state.json");
  const config = makeTestConfig({ statePath, ...options.configOverrides });
  const profiles = await loadTestProfiles(config);
  const store = new FileStateStore(statePath, { requireDedicatedMount: false });
  const client = options.client ?? new FakeRailwayClient(options.scenarios ? { scenarios: options.scenarios } : undefined);
  const service = new BrokerService({ config, profiles, store, client });
  await service.init();
  const { server, baseUrl } = await startHttp(service);
  return { dir, statePath, config, client, service, store, server, baseUrl };
}

async function teardownDurableBroker(b: DurableBroker, removeDir = true): Promise<void> {
  await stopHttp(b.server);
  await b.service.close();
  if (removeDir) await rm(b.dir, { recursive: true, force: true });
}

test("staged config env defaults (256 MiB ceiling, 64 MiB min free) and bounds parse safely", () => {
  const baseEnv = {
    BROKER_INSTANCE_ID: INSTANCE_ID,
    BROKER_SERVICE_TOKEN: SERVICE_TOKEN,
    BROKER_RAILWAY_MODE: "fake",
    BROKER_APPROVED_TARGETS_JSON: JSON.stringify(APPROVED_TARGETS),
  };
  const def = loadConfig(baseEnv);
  assert.equal(def.stagedMaxTotalBytes, 268435456);
  assert.equal(def.stagedMaxTotalBytes, 256 * 1024 * 1024);
  assert.equal(def.stagedMinFreeBytes, 67108864);
  assert.equal(def.stagedMinFreeBytes, 64 * 1024 * 1024);
  assert.equal(def.stagedRetentionSec, 86400);
  const custom = loadConfig({
    ...baseEnv,
    BROKER_STAGED_MAX_TOTAL_BYTES: "536870912",
    BROKER_STAGED_MIN_FREE_BYTES: "1048576",
    BROKER_STAGED_RETENTION_SEC: "120",
  });
  assert.equal(custom.stagedMaxTotalBytes, 536870912);
  assert.equal(custom.stagedMinFreeBytes, 1048576);
  assert.equal(custom.stagedRetentionSec, 120);
  const maxMinFree = loadConfig({ ...baseEnv, BROKER_STAGED_MIN_FREE_BYTES: "1099511627776" });
  assert.equal(maxMinFree.stagedMinFreeBytes, 1099511627776);
  for (const bad of ["0", "-1", "1.5", "abc", "1099511627777", "99999999999999999999"]) {
    assert.throws(() => loadConfig({ ...baseEnv, BROKER_STAGED_MAX_TOTAL_BYTES: bad }));
    assert.throws(() => loadConfig({ ...baseEnv, BROKER_STAGED_RETENTION_SEC: bad }));
  }
  for (const badMinFree of ["0", "1024", "1048575", "-1048576", "1.5", "abc", "1099511627777", "99999999999999999999"]) {
    assert.throws(
      () => loadConfig({ ...baseEnv, BROKER_STAGED_MIN_FREE_BYTES: badMinFree }),
      (error: unknown) => error instanceof BrokerError && error.code === "VALIDATION_FAILED",
    );
  }
});

test("artifact bytes stage durably (0700 dirs, 0600 files), download after VM destroy, and survive broker restart", async () => {
  const first = await launchDurableBroker();
  let stateDir = first.dir;
  let firstClosed = false;
  try {
    const junit = '<?xml version="1.0"?><testsuites tests="2" failures="0" errors="0"><testsuite name="custom-suite" tests="2" failures="0"/></testsuites>\n';
    first.client.enqueueScenario({ kind: "pass", artifactFiles: { "junit.xml": junit } });
    const spec = await loadGoldenRunSpec();
    const started = await first.service.startExecution(buildStartRequest(spec));
    const execId = started.execution.execution_id;
    await waitForTerminal(first.service, execId);
    await first.service.waitForIdle();

    const done = await first.service.getExecution(execId);
    assert.equal(done.outcome, "passed");
    assert.equal(done.shards[0]?.attempts[0]?.provenance?.destroyed, true);
    const shards = await first.service.listShards(execId);
    const junitEntry = shards[0]?.attempts[0]?.artifacts.find((a) => a.evidence_kind === "junit_xml");
    assert.ok(junitEntry);
    const bareHex = junitEntry.sha256.slice("sha256:".length);
    assert.match(bareHex, /^[0-9a-f]{64}$/);
    assert.equal(junitEntry.download_path, `/v1/executions/${encodeURIComponent(execId)}/artifacts/${bareHex}`);
    assert.equal(junitEntry.staged_sha256, junitEntry.sha256);
    assert.equal(junitEntry.staged_size_bytes, junitEntry.size_bytes);
    assert.equal(junitEntry.staged_size_bytes, Buffer.byteLength(junit));
    assert.equal(done.shards[0]?.attempts[0]?.artifacts.every((a) => typeof a.download_path === "string"), true);

    const stagedRoot = path.join(stateDir, "staged-artifacts");
    const rootStat = await lstat(stagedRoot);
    assert.ok(rootStat.isDirectory() && !rootStat.isSymbolicLink());
    assert.equal(rootStat.mode & 0o777, 0o700);

    const stagedRec = await first.store.getStagedArtifact(execId, bareHex);
    assert.ok(stagedRec);
    const stagedAbs = path.join(stagedRoot, stagedRec.relative_path);
    const fileStat = await lstat(stagedAbs);
    assert.ok(fileStat.isFile() && !fileStat.isSymbolicLink());
    assert.equal(fileStat.mode & 0o777, 0o600);

    const onDiskState = JSON.parse(await readFile(first.statePath, "utf8")) as {
      staged_artifacts?: Record<string, Record<string, unknown>>;
    };
    assert.ok(onDiskState.staged_artifacts?.[execId]?.[bareHex]);

    // Global bearer auth required.
    const noAuth = await fetchBytes(`${first.baseUrl}${junitEntry.download_path}`);
    assert.equal(noAuth.status, 401);
    const wrongAuth = await fetchBytes(`${first.baseUrl}${junitEntry.download_path}`, "wrong-token");
    assert.equal(wrongAuth.status, 401);
    const badBody = JSON.parse(wrongAuth.text) as { error?: { code?: string } };
    assert.equal(badBody.error?.code, "UNAUTHENTICATED");

    const beforeRestart = await fetchBytes(`${first.baseUrl}${junitEntry.download_path}`, SERVICE_TOKEN);
    assert.equal(beforeRestart.status, 200);
    assert.equal(beforeRestart.headers.get("content-type"), "application/octet-stream");
    assert.equal(beforeRestart.headers.get("content-length"), String(Buffer.byteLength(junit)));
    assert.equal(beforeRestart.headers.get("x-content-type-options"), "nosniff");
    assert.equal(beforeRestart.headers.get("cache-control"), "no-store");
    assert.equal(beforeRestart.body.toString("utf8"), junit);

    const emptyEntry = done.shards[0]?.attempts[0]?.artifacts.find(
      (a) => a.evidence_kind === "stderr_log" && a.staged_size_bytes === 0,
    );
    if (emptyEntry?.download_path) {
      const emptyRes = await fetchBytes(`${first.baseUrl}${emptyEntry.download_path}`, SERVICE_TOKEN);
      assert.equal(emptyRes.status, 200);
      assert.equal(emptyRes.headers.get("content-length"), "0");
      assert.equal(emptyRes.body.byteLength, 0);
      assert.equal(emptyRes.headers.get("x-content-type-options"), "nosniff");
    }

    // Restart broker over the same state directory with a brand-new fake client (no VM exists at all).
    await teardownDurableBroker(first, false);
    firstClosed = true;

    const second = await launchDurableBroker({ dir: stateDir, client: new FakeRailwayClient() });
    try {
      const reloaded = await second.service.getExecution(execId);
      assert.equal(reloaded.outcome, "passed");
      assert.equal(reloaded.shards[0]?.attempts[0]?.provenance?.destroyed, true);
      const relEntry = reloaded.shards[0]?.attempts[0]?.artifacts.find((a) => a.evidence_kind === "junit_xml");
      assert.equal(relEntry?.download_path, junitEntry.download_path);
      const afterRestart = await fetchBytes(`${second.baseUrl}${junitEntry.download_path}`, SERVICE_TOKEN);
      assert.equal(afterRestart.status, 200);
      assert.equal(afterRestart.body.toString("utf8"), junit);
      assert.equal(sha256HexOf(afterRestart.body), stagedRec.staged_sha256.slice(7));
      assert.equal(afterRestart.headers.get("content-length"), String(stagedRec.staged_size_bytes));
    } finally {
      await teardownDurableBroker(second);
    }
  } finally {
    if (!firstClosed) await teardownDurableBroker(first);
  }
});

test("cross-execution hash fetch returns 404 and generic execution routes are not swallowed", async () => {
  const b = await launchDurableBroker();
  try {
    const specA = await loadGoldenRunSpec();
    const specB = structuredClone(specA);
    specB.run_id = "66666666-6666-4666-8666-666666666666";
    specB.idempotency_key = `${specB.idempotency_key}-b`;
    b.client.enqueueScenario({ kind: "pass", stdout: "execution A output unique\n" });
    b.client.enqueueScenario({ kind: "pass", stdout: "execution B output completely different bytes\n" });
    const a = await b.service.startExecution(buildStartRequest(specA));
    const bb = await b.service.startExecution(buildStartRequest(specB));
    await waitForTerminal(b.service, a.execution.execution_id);
    await waitForTerminal(b.service, bb.execution.execution_id);
    await b.service.waitForIdle();

    const doneA = await b.service.getExecution(a.execution.execution_id);
    const doneB = await b.service.getExecution(bb.execution.execution_id);
    const entryA = doneA.shards[0]?.attempts[0]?.artifacts.find((x) => x.evidence_kind === "stdout_log");
    const entryB = doneB.shards[0]?.attempts[0]?.artifacts.find((x) => x.evidence_kind === "stdout_log");
    assert.ok(entryA && entryB);
    assert.notEqual(entryA.sha256, entryB.sha256);
    const bareA = entryA.sha256.slice(7);

    const cross = await fetchBytes(
      `${b.baseUrl}/v1/executions/${encodeURIComponent(doneB.execution_id)}/artifacts/${bareA}`,
      SERVICE_TOKEN,
    );
    assert.equal(cross.status, 404);
    assert.equal((JSON.parse(cross.text) as { error: { code: string } }).error.code, "EXECUTION_NOT_FOUND");

    const unknownExec = await fetchBytes(`${b.baseUrl}/v1/executions/exec_unknown_999/artifacts/${bareA}`, SERVICE_TOKEN);
    assert.equal(unknownExec.status, 404);

    const directA = await fetchBytes(`${b.baseUrl}${entryA.download_path}`, SERVICE_TOKEN);
    assert.equal(directA.status, 200);
    assert.equal(directA.body.toString("utf8"), "execution A output unique\n");

    const getExec = await fetch(`${b.baseUrl}/v1/executions/${doneA.execution_id}`, {
      headers: { authorization: `Bearer ${SERVICE_TOKEN}` },
    });
    assert.equal(getExec.status, 200);
  } finally {
    await teardownDurableBroker(b);
  }
});

test("bareHex traversal, uppercase, wrong length, and garbage segments are rejected with 4xx", async () => {
  const b = await launchDurableBroker();
  try {
    const spec = await loadGoldenRunSpec();
    const started = await b.service.startExecution(buildStartRequest(spec));
    const id = started.execution.execution_id;
    await waitForTerminal(b.service, id);
    await b.service.waitForIdle();

    const badSegments = [
      "not-hex",
      "a".repeat(63),
      "a".repeat(65),
      "A".repeat(64),
      "..%2f..%2f..%2fetc%2fpasswd",
      "%2e%2e%2f%2e%2e%2fkeyring.json",
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa%00",
      "0".repeat(63) + "g",
    ];
    for (const seg of badSegments) {
      const res = await fetch(`${b.baseUrl}/v1/executions/${encodeURIComponent(id)}/artifacts/${seg}`, {
        headers: { authorization: `Bearer ${SERVICE_TOKEN}` },
      });
      await res.arrayBuffer();
      assert.ok(res.status >= 400 && res.status < 500, `segment ${seg} got status ${res.status}`);
    }

    const post = await fetch(`${b.baseUrl}/v1/executions/${id}/artifacts/${"0".repeat(64)}`, {
      method: "POST",
      headers: { authorization: `Bearer ${SERVICE_TOKEN}` },
    });
    await post.arrayBuffer();
    assert.equal(post.status, 404);
  } finally {
    await teardownDurableBroker(b);
  }
});

test("tampered staged bytes, size mismatch, and symlink replacement are rejected before any body byte is sent", async () => {
  const b = await launchDurableBroker();
  try {
    const spec = await loadGoldenRunSpec();
    b.client.enqueueScenario({ kind: "pass", stdout: "integrity canary payload 1234567890\n" });
    const started = await b.service.startExecution(buildStartRequest(spec));
    const id = started.execution.execution_id;
    await waitForTerminal(b.service, id);
    await b.service.waitForIdle();

    const done = await b.service.getExecution(id);
    const entry = done.shards[0]?.attempts[0]?.artifacts.find((a) => a.evidence_kind === "stdout_log");
    assert.ok(entry?.download_path);
    const bare = entry.sha256.slice(7);
    const rec = await b.store.getStagedArtifact(id, bare);
    assert.ok(rec);
    const stagedRoot = path.join(b.dir, "staged-artifacts");
    const abs = path.join(stagedRoot, rec.relative_path);

    // Same-size byte tamper must fail hash check.
    const original = await readFile(abs);
    const flipped = Buffer.from(original);
    flipped[0] = flipped[0] === 0x61 ? 0x62 : 0x61;
    await writeFile(abs, flipped, { mode: 0o600 });
    const hashTamper = await fetchBytes(`${b.baseUrl}${entry.download_path}`, SERVICE_TOKEN);
    assert.notEqual(hashTamper.status, 200);
    assert.ok(hashTamper.status >= 400 && hashTamper.status < 600);
    const errBody = JSON.parse(hashTamper.text) as { error?: { code?: string; message?: string } };
    assert.ok(errBody.error?.code);
    assert.ok(!hashTamper.text.includes(abs) && !hashTamper.text.includes(stagedRoot));
    assert.ok(!hashTamper.text.includes("integrity canary"));

    // Size change must fail fstat size check.
    await writeFile(abs, Buffer.concat([original, Buffer.from("extra")]), { mode: 0o600 });
    const sizeTamper = await fetchBytes(`${b.baseUrl}${entry.download_path}`, SERVICE_TOKEN);
    assert.notEqual(sizeTamper.status, 200);

    // Symlink replacement must never be followed (O_NOFOLLOW).
    await unlink(abs);
    await symlink("/etc/passwd", abs);
    const symlinkFetch = await fetchBytes(`${b.baseUrl}${entry.download_path}`, SERVICE_TOKEN);
    assert.notEqual(symlinkFetch.status, 200);
    assert.ok(!symlinkFetch.text.includes("root:"));
    assert.ok(!symlinkFetch.text.includes("/etc/passwd"));
  } finally {
    await teardownDurableBroker(b);
  }
});

test("truncated artifact serves exact staged_size_bytes and staged_sha256 while preserving size_bytes and sha256", async () => {
  const b = await launchDurableBroker({ configOverrides: { artifactMaxBytes: 1024 } });
  try {
    const full = "ABCDEFGHIJ".repeat(500); // 5000 bytes > 1024 cap
    b.client.enqueueScenario({ kind: "pass", stdout: full });
    const spec = await loadGoldenRunSpec();
    const started = await b.service.startExecution(buildStartRequest(spec));
    const id = started.execution.execution_id;
    await waitForTerminal(b.service, id);
    await b.service.waitForIdle();

    const done = await b.service.getExecution(id);
    const entry = done.shards[0]?.attempts[0]?.artifacts.find((a) => a.evidence_kind === "stdout_log");
    assert.ok(entry);
    assert.equal(entry.truncated, true);
    assert.equal(entry.size_bytes, Buffer.byteLength(full));
    assert.equal(entry.staged_size_bytes, 1024);
    const expectedPrefixHash = `sha256:${sha256HexOf(Buffer.from(full, "utf8").subarray(0, 1024))}`;
    assert.equal(entry.staged_sha256, expectedPrefixHash);
    assert.equal(entry.sha256, expectedPrefixHash);
    assert.equal(entry.download_path, `/v1/executions/${id}/artifacts/${expectedPrefixHash.slice(7)}`);

    const res = await fetchBytes(`${b.baseUrl}${entry.download_path}`, SERVICE_TOKEN);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("content-length"), "1024");
    assert.equal(res.headers.get("content-type"), "application/octet-stream");
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.equal(res.body.byteLength, 1024);
    assert.equal(res.body.toString("utf8"), full.slice(0, 1024));
    assert.equal(`sha256:${sha256HexOf(res.body)}`, entry.staged_sha256);

    const afterEntry = (await b.service.getExecution(id)).shards[0]?.attempts[0]?.artifacts.find(
      (a) => a.evidence_kind === "stdout_log",
    );
    assert.equal(afterEntry?.size_bytes, 5000);
    assert.equal(afterEntry?.truncated, true);
  } finally {
    await teardownDurableBroker(b);
  }
});

test("total staged ceiling exhaustion fails closed to non-pass, cleans temp files, and destroys VM", async () => {
  const b = await launchDurableBroker({
    configOverrides: { stagedMaxTotalBytes: 1000, artifactMaxBytes: 4096 },
  });
  try {
    b.client.enqueueScenario({ kind: "pass", stdout: "X".repeat(2000) });
    const spec = await loadGoldenRunSpec();
    const started = await b.service.startExecution(buildStartRequest(spec));
    const id = started.execution.execution_id;
    await waitForTerminal(b.service, id);
    await b.service.waitForIdle();

    const done = await b.service.getExecution(id);
    assert.equal(done.state, "terminal");
    assert.notEqual(done.outcome, "passed");
    assert.equal(done.outcome, "infrastructure_failed");
    assert.equal(done.complete, false);
    assert.equal(done.shards[0]?.attempts[0]?.state, "infrastructure_failed");
    assert.ok(done.shards[0]?.attempts[0]?.missing_evidence.includes("artifact_staging"));
    assert.equal(done.shards[0]?.attempts[0]?.provenance?.destroyed, true);

    const stagedRoot = path.join(b.dir, "staged-artifacts");
    const names = await readdir(stagedRoot);
    assert.equal(names.filter((n) => n.includes(".tmp-")).length, 0, "no temp files left behind after ceiling failure");
  } finally {
    await teardownDurableBroker(b);
  }
});

test("post-read stat mismatch never leaves partial staged file or temp file", async () => {
  const baseClient = new FakeRailwayClient();
  const storeDir = await mkdtemp(path.join(tmpdir(), "qaas-stat-mismatch-"));
  try {
    const statePath = path.join(storeDir, "state.json");
    const config = makeTestConfig({ statePath });
    const profiles = await loadTestProfiles(config);
    const store = new FileStateStore(statePath, { requireDedicatedMount: false });
    const statCounts = new Map<string, number>();
    const wrappedClient = {
      create: async (opts: Parameters<FakeRailwayClient["create"]>[0]) => wrapStat(baseClient, await baseClient.create(opts)),
      connect: async (cid: string) => wrapStat(baseClient, await baseClient.connect(cid)),
      list: baseClient.list.bind(baseClient),
    };
    function wrapStat(_base: FakeRailwayClient, handle: import("../src/railway/types.js").SandboxHandleLike) {
      return new Proxy(handle, {
        get(target, prop, _receiver) {
          if (prop === "statFile") {
            return async (p: string) => {
              const st = await target.statFile(p);
              const n = (statCounts.get(p) ?? 0) + 1;
              statCounts.set(p, n);
              if (p.endsWith("/junit.xml") && n >= 3) {
                return { ...st, modTime: `${st.modTime}#changed` };
              }
              return st;
            };
          }
          const v = Reflect.get(target, prop, target) as unknown;
          return typeof v === "function" ? (v as (...a: unknown[]) => unknown).bind(target) : v;
        },
      });
    }
    const service = new BrokerService({ config, profiles, store, client: wrappedClient });
    await service.init();
    try {
      const spec = await loadGoldenRunSpec();
      const started = await service.startExecution(buildStartRequest(spec));
      await waitForTerminal(service, started.execution.execution_id);
      await service.waitForIdle();
      const done = await service.getExecution(started.execution.execution_id);
      const attempt = done.shards[0]?.attempts[0];
      assert.ok(attempt?.missing_evidence.includes("junit_xml"));
      assert.ok(!attempt?.artifacts.some((a) => a.evidence_kind === "junit_xml"));
      assert.notEqual(done.outcome, "passed");
      const names = await readdir(path.join(storeDir, "staged-artifacts"));
      assert.equal(names.some((n) => n.startsWith(".tmp-")), false);
    } finally {
      await service.close();
    }
  } finally {
    await rm(storeDir, { recursive: true, force: true });
  }
});

test("startup cleanup removes expired records, orphaned .bin files, and stale temp files, and preserves fresh files", async () => {
  const first = await launchDurableBroker({ configOverrides: { stagedRetentionSec: 60 } });
  let closedFirst = false;
  try {
    const spec = await loadGoldenRunSpec();
    const started = await first.service.startExecution(buildStartRequest(spec));
    const firstExecId = started.execution.execution_id;
    await waitForTerminal(first.service, firstExecId);
    await first.service.waitForIdle();
    const specs = await first.store.listStagedArtifacts();
    const forExec = specs.filter((r) => r.execution_id === firstExecId);
    assert.ok(forExec.length >= 2);
    const expiredTarget = forExec[0]!;
    const freshTarget = forExec[1]!;
    await first.store.putStagedArtifact({
      ...expiredTarget,
      created_at: new Date(Date.now() - 120_000).toISOString(),
    });

    const stagedRoot = path.join(first.dir, "staged-artifacts");
    const orphanName = `${"e".repeat(64)}.bin`;
    const tempName = `.tmp-00000000-1111-2222-3333-444444444444.bin`;
    await writeFile(path.join(stagedRoot, orphanName), "orphan-bytes", { mode: 0o600 });
    await writeFile(path.join(stagedRoot, tempName), "partial-temp-bytes", { mode: 0o600 });

    await teardownDurableBroker(first, false);
    closedFirst = true;

    const second = await launchDurableBroker({
      dir: first.dir,
      configOverrides: { stagedRetentionSec: 60 },
      client: new FakeRailwayClient(),
    });
    try {
      const remaining = await second.store.listStagedArtifacts();
      const paths = new Set(remaining.map((r) => r.relative_path));
      assert.ok(!paths.has(expiredTarget.relative_path), "expired record pruned from store");
      assert.ok(paths.has(freshTarget.relative_path), "fresh record retained");
      await assert.rejects(lstat(path.join(stagedRoot, expiredTarget.relative_path)), /ENOENT/);
      await assert.rejects(lstat(path.join(stagedRoot, orphanName)), /ENOENT/);
      await assert.rejects(lstat(path.join(stagedRoot, tempName)), /ENOENT/);
      assert.ok((await lstat(path.join(stagedRoot, freshTarget.relative_path))).isFile());

      const freshFetch = await fetchBytes(
        `${second.baseUrl}/v1/executions/${firstExecId}/artifacts/${freshTarget.bare_sha256}`,
        SERVICE_TOKEN,
      );
      assert.equal(freshFetch.status, 200);
      assert.equal(freshFetch.body.byteLength, freshTarget.staged_size_bytes);

      const expiredFetch = await fetchBytes(
        `${second.baseUrl}/v1/executions/${firstExecId}/artifacts/${expiredTarget.bare_sha256}`,
        SERVICE_TOKEN,
      );
      assert.equal(expiredFetch.status, 404);
    } finally {
      await teardownDurableBroker(second);
    }
  } finally {
    if (!closedFirst) await teardownDurableBroker(first);
  }
});

test("manager TTL sweep never unlinks a file held by an active reader, then prunes after release; symlink root rejected", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-staged-mgr-"));
  try {
    const store = new StateStore();
    await store.init();
    const mgr = new StagedArtifactManager({
      store,
      config: {
        statePath: path.join(dir, "state.json"),
        stagedMaxTotalBytes: 10_000,
        stagedMinFreeBytes: 1024,
        stagedRetentionSec: 60,
      },
    });
    await mgr.init();
    const root = path.join(dir, "staged-artifacts");

    const payload = Buffer.from("active reader payload bytes");
    const temp = await mgr.createTempFile();
    await temp.write(payload);
    await temp.finish();
    const hashHex = sha256HexOf(payload);
    const committed = await mgr.commitTempFile({
      tmpPath: temp.path,
      executionId: "exec_reader_1",
      bareHex: hashHex,
      stagedSha256: `sha256:${hashHex}`,
      stagedSizeBytes: payload.byteLength,
    });
    assert.equal(committed.downloadPath, `/v1/executions/exec_reader_1/artifacts/${hashHex}`);
    const stagedPath = path.join(root, committed.relativePath);

    const opened = await mgr.openVerified("exec_reader_1", hashHex);
    await store.putStagedArtifact({
      ...(await store.getStagedArtifact("exec_reader_1", hashHex))!,
      created_at: new Date(Date.now() - 3_600_000).toISOString(),
    });
    await mgr.sweepExpired();
    assert.ok((await lstat(stagedPath)).isFile(), "active reader file not unlinked during sweep");
    const buf = Buffer.alloc(payload.byteLength);
    const { bytesRead } = await opened.fd.read(buf, 0, payload.byteLength, 0);
    assert.equal(bytesRead, payload.byteLength);
    assert.equal(buf.toString("utf8"), payload.toString("utf8"));

    opened.release();
    opened.release(); // idempotent release
    await mgr.sweepExpired();
    await assert.rejects(lstat(stagedPath), /ENOENT/);
    assert.equal(await store.getStagedArtifact("exec_reader_1", hashHex), undefined);
    await opened.fd.close();

    // Temp file discard after finish cleans file; commit dedupes same (executionId, bareHex).
    const tmp2 = await mgr.createTempFile();
    await tmp2.write(Buffer.from("unused"));
    await tmp2.finish();
    await tmp2.discard();
    await assert.rejects(lstat(tmp2.path), /ENOENT/);

    // Symlinked state parent component is refused.
    const realParent = path.join(dir, "real-parent");
    await mkdir(realParent, { mode: 0o700 });
    const linkParent = path.join(dir, "link-parent");
    await symlink(realParent, linkParent);
    const symlinkMgr = new StagedArtifactManager({
      store: new StateStore(),
      config: {
        statePath: path.join(linkParent, "state.json"),
        stagedMaxTotalBytes: 10_000,
        stagedMinFreeBytes: 1024,
        stagedRetentionSec: 60,
      },
    });
    await assert.rejects(symlinkMgr.init());
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("corrupt staged_artifacts mapping in durable state fails closed at store startup", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-staged-corrupt-"));
  try {
    const statePath = path.join(dir, "state.json");
    const store1 = new FileStateStore(statePath, { requireDedicatedMount: false });
    await store1.init();
    await store1.putStagedArtifact({
      execution_id: "exec_x",
      bare_sha256: "a".repeat(64),
      relative_path: `${"b".repeat(64)}.bin`,
      staged_sha256: `sha256:${"a".repeat(64)}`,
      staged_size_bytes: 10,
      created_at: new Date().toISOString(),
    } satisfies StagedArtifactRecord);
    await store1.close();

    const raw = JSON.parse(await readFile(statePath, "utf8")) as Record<string, unknown>;
    (raw["staged_artifacts"] as Record<string, Record<string, Record<string, unknown>>>)["exec_x"]![("a".repeat(64))]![
      "relative_path"
    ] = "../../etc/passwd";
    await writeFile(statePath, JSON.stringify(raw), { mode: 0o600 });

    const store2 = new FileStateStore(statePath, { requireDedicatedMount: false });
    await assert.rejects(store2.init());
    await store2.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

async function stageAndCommit(
  mgr: StagedArtifactManager,
  executionId: string,
  payload: Buffer,
  reservationId?: string,
): Promise<{ relativePath: string; downloadPath: string }> {
  const temp = await mgr.createTempFile();
  try {
    await temp.write(payload);
    await temp.finish();
    const hex = sha256HexOf(payload);
    return await mgr.commitTempFile({
      tmpPath: temp.path,
      executionId,
      bareHex: hex,
      stagedSha256: `sha256:${hex}`,
      stagedSizeBytes: payload.byteLength,
      ...(reservationId ? { reservationId } : {}),
    });
  } catch (error) {
    await temp.discard().catch(() => undefined);
    throw error;
  }
}

async function readOpenedBytes(mgr: StagedArtifactManager, executionId: string, hex: string): Promise<Buffer> {
  const opened = await mgr.openVerified(executionId, hex);
  try {
    const buf = Buffer.alloc(opened.size);
    const { bytesRead } = await opened.fd.read(buf, 0, opened.size, 0);
    assert.equal(bytesRead, opened.size);
    return buf;
  } finally {
    await opened.fd.close().catch(() => undefined);
    opened.release();
  }
}

test("statfs min-free reserve rejects low free space BEFORE temp write, preserves committed files, and rejects invalid statfs", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-staged-statfs-low-"));
  try {
    const store = new StateStore();
    await store.init();
    const MIN_FREE = 10 * 1024 * 1024; // 2560 pages at 4096
    const INCOMING = 2 * 1024 * 1024; // 512 pages at 4096
    let statImpl: StagedStatFsFn = async () => ({ bavail: 8192, bsize: 4096 });
    const mgr = new StagedArtifactManager({
      store,
      config: {
        statePath: path.join(dir, "state.json"),
        stagedMaxTotalBytes: 100 * 1024 * 1024,
        stagedMinFreeBytes: MIN_FREE,
        stagedRetentionSec: 3600,
      },
      statfs: (p) => statImpl(p),
    });
    await mgr.init();
    const stagedRoot = path.join(dir, "staged-artifacts");

    const existingPayload = Buffer.from("already committed bytes that must survive");
    const res0 = await mgr.acquireReservation(existingPayload.byteLength);
    await stageAndCommit(mgr, "exec_existing", existingPayload, res0.id);
    await res0.release();
    const beforeNames = (await readdir(stagedRoot)).sort();
    assert.equal(beforeNames.length, 1);

    // Free space is above MIN_FREE for tiny files, but below MIN_FREE + INCOMING.
    statImpl = async () => ({ bavail: (MIN_FREE + INCOMING - 4096) / 4096, bsize: 4096 });
    await assert.rejects(mgr.acquireReservation(INCOMING), (error: unknown) => {
      assert.ok(error instanceof BrokerError);
      assert.equal(error.code, "STATE_UNAVAILABLE");
      assert.ok(/free space/i.test(error.message));
      return true;
    });
    assert.deepEqual((await readdir(stagedRoot)).sort(), beforeNames, "no temp or final file written on low free space");
    assert.equal((await store.listStagedArtifacts()).length, 1);
    assert.deepEqual(await readOpenedBytes(mgr, "exec_existing", sha256HexOf(existingPayload)), existingPayload);

    // Reservation acquired while space is plentiful, then statfs drops below floor before commit -> commit fails.
    statImpl = async () => ({ bavail: 8192, bsize: 4096 });
    const res2 = await mgr.acquireReservation(8192);
    const temp2 = await mgr.createTempFile();
    await temp2.write(Buffer.alloc(8192, 7));
    await temp2.finish();
    statImpl = async () => ({ bavail: MIN_FREE / 4096 - 1, bsize: 4096 });
    await assert.rejects(
      mgr.commitTempFile({
        tmpPath: temp2.path,
        executionId: "exec_drop",
        bareHex: sha256HexOf(Buffer.alloc(8192, 7)),
        stagedSha256: `sha256:${sha256HexOf(Buffer.alloc(8192, 7))}`,
        stagedSizeBytes: 8192,
        reservationId: res2.id,
      }),
      (error: unknown) => error instanceof BrokerError && error.code === "STATE_UNAVAILABLE",
    );
    await temp2.discard();
    await res2.release();
    await res2.release();
    assert.deepEqual((await readdir(stagedRoot)).sort(), beforeNames);
    assert.equal((await store.listStagedArtifacts()).length, 1);

    // Reservation was released cleanly by failed commit (not leaked): normal free space reserves fine now.
    statImpl = async () => ({ bavail: 8192, bsize: 4096 });
    const res3 = await mgr.acquireReservation(4096);
    await res3.release();

    for (const badStat of [
      { bavail: -1, bsize: 4096 },
      { bavail: Number.NaN, bsize: 4096 },
      { bavail: 100, bsize: 0 },
      { bavail: Number.POSITIVE_INFINITY, bsize: 4096 },
      { bavail: 12.5, bsize: 4096 },
    ]) {
      statImpl = async () => badStat;
      await assert.rejects(mgr.acquireReservation(0), (error: unknown) => {
        assert.ok(error instanceof BrokerError && error.code === "STATE_UNAVAILABLE");
        return true;
      });
    }
    assert.deepEqual((await readdir(stagedRoot)).sort(), beforeNames);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("concurrent reservations serialize under mutex so free floor and total ceiling are never jointly breached", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-staged-statfs-race-"));
  try {
    const store = new StateStore();
    await store.init();
    const MIN_FREE = 1024 * 1024; // 256 pages
    const CHUNK = 512 * 1024; // 128 pages -> space above floor fits EXACTLY ONE chunk
    const mgr = new StagedArtifactManager({
      store,
      config: {
        statePath: path.join(dir, "state.json"),
        stagedMaxTotalBytes: 10 * 1024 * 1024,
        stagedMinFreeBytes: MIN_FREE,
        stagedRetentionSec: 3600,
      },
      statfs: async () => ({ bavail: (MIN_FREE + CHUNK) / 4096, bsize: 4096 }),
    });
    await mgr.init();

    const results = await Promise.all(
      Array.from({ length: 8 }, () =>
        mgr.acquireReservation(CHUNK).then(
          (r) => ({ ok: true as const, r }),
          () => ({ ok: false as const }),
        ),
      ),
    );
    const winners = results.filter((x) => x.ok);
    assert.equal(winners.length, 1, "free space fits only one reservation above floor");
    const grantedBytes = results.reduce((acc, x) => acc + (x.ok ? x.r.bytes : 0), 0);
    assert.ok(grantedBytes <= MIN_FREE + CHUNK - MIN_FREE, "free floor never breached by granted reservations");

    for (const x of results) {
      if (x.ok) await x.r.release();
    }
    const afterRelease = await mgr.acquireReservation(CHUNK);
    await afterRelease.release();

    // Ceiling budget is also reserved atomically across concurrent callers.
    const store2 = new StateStore();
    await store2.init();
    const mgr2 = new StagedArtifactManager({
      store: store2,
      config: {
        statePath: path.join(dir, "c2", "state.json"),
        stagedMaxTotalBytes: 1000,
        stagedMinFreeBytes: 1024,
        stagedRetentionSec: 3600,
      },
      statfs: async () => ({ bavail: 10_000_000, bsize: 4096 }),
    });
    await mgr2.init();
    const ceilRace = await Promise.all(
      Array.from({ length: 4 }, () =>
        mgr2.acquireReservation(600).then(
          (r) => ({ ok: true as const, r }),
          () => ({ ok: false as const }),
        ),
      ),
    );
    const ceilWinners = ceilRace.filter((x) => x.ok);
    assert.equal(ceilWinners.length, 1, "at most one 600-byte reservation fits in 1000-byte ceiling");
    const winnerRes = (ceilWinners[0] as { ok: true; r: { id: string; bytes: number; release: () => Promise<void> } }).r;
    await stageAndCommit(mgr2, "exec_ceil", Buffer.alloc(600, 1), winnerRes.id);
    await winnerRes.release();
    await assert.rejects(mgr2.acquireReservation(401), StagedArtifactCeilingError);
    const exactFit = await mgr2.acquireReservation(400); // 600 committed + 400 == 1000 ceiling
    await exactFit.release();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("default 268435456 (256 MiB) ceiling rejects cumulative overflow and existing staged HTTP downloads still serve", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-staged-256mib-"));
  try {
    const store = new StateStore();
    await store.init();
    const DEFAULT_CEILING = 268435456;
    const mgr = new StagedArtifactManager({
      store,
      config: {
        statePath: path.join(dir, "m-state.json"),
        stagedMaxTotalBytes: DEFAULT_CEILING,
        stagedMinFreeBytes: 1024,
        stagedRetentionSec: 3600,
      },
      statfs: async () => ({ bavail: 1_000_000_000, bsize: 4096 }),
    });
    await mgr.init();

    const payloadA = Buffer.from("existing artifact A bytes survive ceiling failure");
    const payloadB = Buffer.from("artifact B");
    const aCommitted = await stageAndCommit(mgr, "exec_a", payloadA);
    await stageAndCommit(mgr, "exec_b", payloadB);
    const recB = (await store.listStagedArtifacts()).find((r) => r.execution_id === "exec_b")!;
    // Simulate cumulative committed accounting right at the 256 MiB ceiling without writing 256 MiB.
    await store.putStagedArtifact({
      ...recB,
      staged_size_bytes: DEFAULT_CEILING - payloadA.byteLength,
    });
    const exactZero = await mgr.acquireReservation(0); // equality with ceiling allowed
    await exactZero.release();
    await assert.rejects(mgr.acquireReservation(1), StagedArtifactCeilingError);

    const oneByte = await mgr.createTempFile();
    await oneByte.write(Buffer.from("x"));
    await oneByte.finish();
    await assert.rejects(
      mgr.commitTempFile({
        tmpPath: oneByte.path,
        executionId: "exec_overflow",
        bareHex: sha256HexOf(Buffer.from("x")),
        stagedSha256: `sha256:${sha256HexOf(Buffer.from("x"))}`,
        stagedSizeBytes: 1,
      }),
      StagedArtifactCeilingError,
    );
    await oneByte.discard();
    assert.deepEqual(await readOpenedBytes(mgr, "exec_a", sha256HexOf(payloadA)), payloadA);
    assert.ok(aCommitted.downloadPath.includes(sha256HexOf(payloadA)));
    assert.equal((await readdir(path.join(dir, "staged-artifacts"))).some((n) => n.startsWith(".tmp-")), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }

  // End-to-end HTTP check: later ceiling failure never breaks download of earlier committed artifacts.
  const first = await launchDurableBroker();
  let closedFirst = false;
  try {
    assert.equal(first.config.stagedMaxTotalBytes, 268435456);
    const spec = await loadGoldenRunSpec();
    first.client.enqueueScenario({ kind: "pass", stdout: "first execution output bytes for download\n" });
    const s1 = await first.service.startExecution(buildStartRequest(spec));
    await waitForTerminal(first.service, s1.execution.execution_id);
    await first.service.waitForIdle();
    const doneA = await first.service.getExecution(s1.execution.execution_id);
    const entryA = doneA.shards[0]?.attempts[0]?.artifacts.find((a) => a.evidence_kind === "stdout_log");
    assert.ok(entryA?.download_path);
    const allRecs = await first.store.listStagedArtifacts();
    const totalA = allRecs
      .filter((r) => r.execution_id === s1.execution.execution_id)
      .reduce((acc, r) => acc + r.staged_size_bytes, 0);
    assert.ok(totalA > 0);
    const controlFetch = await fetchBytes(`${first.baseUrl}${entryA.download_path}`, SERVICE_TOKEN);
    assert.equal(controlFetch.status, 200);

    await teardownDurableBroker(first, false);
    closedFirst = true;

    const second = await launchDurableBroker({
      dir: first.dir,
      configOverrides: { stagedMaxTotalBytes: totalA },
      client: new FakeRailwayClient(),
    });
    try {
      const spec2 = structuredClone(spec);
      spec2.run_id = "77777777-7777-4777-8777-777777777777";
      spec2.idempotency_key = `${spec2.idempotency_key}-ceil-second`;
      const s2 = await second.service.startExecution(buildStartRequest(spec2));
      await waitForTerminal(second.service, s2.execution.execution_id);
      await second.service.waitForIdle();
      const doneB = await second.service.getExecution(s2.execution.execution_id);
      assert.equal(doneB.outcome, "infrastructure_failed");
      assert.equal(doneB.shards[0]?.attempts[0]?.provenance?.destroyed, true);

      const afterOverflow = await fetchBytes(`${second.baseUrl}${entryA.download_path}`, SERVICE_TOKEN);
      assert.equal(afterOverflow.status, 200);
      assert.equal(afterOverflow.body.toString("utf8"), "first execution output bytes for download\n");
      assert.equal(`sha256:${sha256HexOf(afterOverflow.body)}`, entryA.staged_sha256);
    } finally {
      await teardownDurableBroker(second);
    }
  } finally {
    if (!closedFirst) await teardownDurableBroker(first);
  }
});

test("BrokerService with low statfs free space fails closed infrastructure_failed, destroys VM, writes no temp files, and keeps store healthy", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-svc-low-statfs-"));
  try {
    const statePath = path.join(dir, "state.json");
    const config = makeTestConfig({ statePath });
    assert.equal(config.stagedMinFreeBytes, 67108864);
    const profiles = await loadTestProfiles(config);
    const store = new FileStateStore(statePath, { requireDedicatedMount: false });
    const client = new FakeRailwayClient();
    const service = new BrokerService({
      config,
      profiles,
      store,
      client,
      stagedStatFs: async () => ({ bavail: 1, bsize: 4096 }), // 4 KiB free << 64 MiB reserve
    });
    await service.init();
    try {
      const spec = await loadGoldenRunSpec();
      const started = await service.startExecution(buildStartRequest(spec));
      await waitForTerminal(service, started.execution.execution_id);
      await service.waitForIdle();
      const done = await service.getExecution(started.execution.execution_id);
      assert.equal(done.state, "terminal");
      assert.equal(done.outcome, "infrastructure_failed");
      assert.notEqual(done.outcome, "passed");
      assert.equal(done.complete, false);
      const attempt = done.shards[0]?.attempts[0];
      assert.ok(attempt?.missing_evidence.includes("artifact_staging"));
      assert.equal(attempt?.provenance?.destroyed, true);
      assert.equal(client.stats.activeSandboxes, 0);

      const stagedNames = await readdir(path.join(dir, "staged-artifacts"));
      assert.deepEqual(stagedNames, [], "reservation rejects before creating any temp file");

      // Durable FileStateStore is still healthy and writable (no ENOSPC corruption/lockout).
      await service.store.updateExecution(done.execution_id, (draft) => {
        draft.cancellation_reason = draft.cancellation_reason;
      });
      await service.reconcile({
        instance_id: config.instanceId,
        execution_id: done.execution_id,
        include_orphans: false,
      });
      assert.equal((await service.getExecution(done.execution_id)).outcome, "infrastructure_failed");
    } finally {
      await service.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("staged download route opens swapped FIFO with O_NONBLOCK and rejects non-regular file fast without writer", async () => {
  const b = await launchDurableBroker();
  try {
    const spec = await loadGoldenRunSpec();
    b.client.enqueueScenario({ kind: "pass", stdout: "fifo canary payload must never be served\n" });
    const started = await b.service.startExecution(buildStartRequest(spec));
    const id = started.execution.execution_id;
    await waitForTerminal(b.service, id);
    await b.service.waitForIdle();

    const done = await b.service.getExecution(id);
    const entry = done.shards[0]?.attempts[0]?.artifacts.find((a) => a.evidence_kind === "stdout_log");
    assert.ok(entry?.download_path);
    const bare = entry.sha256.slice(7);
    const rec = await b.store.getStagedArtifact(id, bare);
    assert.ok(rec);
    const stagedAbs = path.join(b.dir, "staged-artifacts", rec.relative_path);
    await unlink(stagedAbs);
    const mk = spawnSync("mkfifo", [stagedAbs], { encoding: "utf8" });
    assert.equal(mk.status, 0, mk.stderr);
    assert.ok((await lstat(stagedAbs)).isFIFO());

    // Never pair a writer: without O_NONBLOCK open() on O_RDONLY FIFO would hang a libuv worker indefinitely.
    const startedAt = Date.now();
    const res = await fetch(`${b.baseUrl}${entry.download_path}`, {
      headers: { authorization: `Bearer ${SERVICE_TOKEN}` },
      signal: AbortSignal.timeout(2_000),
    });
    const bodyText = await res.text();
    const elapsedMs = Date.now() - startedAt;
    assert.ok(elapsedMs < 1_800, `FIFO rejection took ${elapsedMs}ms (must fail fast without writer)`);
    assert.equal(res.status, 502, `expected 502 MALFORMED_RESPONSE for non-regular fstat, got ${res.status}: ${bodyText}`);
    const errBody = JSON.parse(bodyText) as { error?: { code?: string; message?: string } };
    assert.equal(errBody.error?.code, "MALFORMED_RESPONSE");
    assert.ok(!bodyText.includes(stagedAbs) && !bodyText.includes(b.dir));
    assert.ok(!bodyText.includes("fifo canary"));

    // Broker remains healthy and other staged artifacts still download immediately.
    const junitEntry = done.shards[0]?.attempts[0]?.artifacts.find((a) => a.evidence_kind === "junit_xml");
    assert.ok(junitEntry?.download_path);
    const okAfter = await fetchBytes(`${b.baseUrl}${junitEntry.download_path}`, SERVICE_TOKEN);
    assert.equal(okAfter.status, 200);
  } finally {
    await teardownDurableBroker(b);
  }
});
