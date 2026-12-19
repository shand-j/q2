import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmod, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { buildEgressDenialProbeCommand } from "../src/bootstrap.js";
import type { BrokerConfig } from "../src/config.js";
import type { ExecutionRecord } from "../src/contracts.js";
import { FakeRailwayClient } from "../src/railway/fake-client.js";
import { BrokerService } from "../src/service.js";
import { FileStateStore, StateStore } from "../src/store.js";
import {
  ExecInterruptedError,
  RailwayConnectionError,
  type CreateSandboxRequest,
  type ExecHandleLike,
  type ExecOptions,
  type ExecResult,
  type SandboxClient,
  type SandboxHandleLike,
} from "../src/railway/types.js";
import {
  buildStartRequest,
  createHarness,
  loadGoldenRunSpec,
  loadTestProfiles,
  makeTestConfig,
  waitForTerminal,
} from "./helpers.js";

async function createClientHarness(options: {
  client: SandboxClient;
  durable?: boolean;
  configOverrides?: Partial<BrokerConfig>;
}): Promise<{ service: BrokerService; config: BrokerConfig; store: StateStore; cleanup: () => Promise<void> }> {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-egress-svc-test-"));
  const config = makeTestConfig({
    statePath: options.durable ? path.join(dir, "state.json") : undefined,
    ...options.configOverrides,
  });
  const profiles = await loadTestProfiles(config);
  const store: StateStore = config.statePath
    ? new FileStateStore(config.statePath, { requireDedicatedMount: false })
    : new StateStore();
  const service = new BrokerService({ config, profiles, store, client: options.client });
  await service.init();
  return {
    service,
    config,
    store,
    cleanup: async () => {
      await service.close();
      await rm(dir, { recursive: true, force: true });
    },
  };
}

function execHandleFrom(promise: Promise<ExecResult>): ExecHandleLike {
  const withMeta = promise as ExecHandleLike & {
    sessionName: Promise<string>;
    kill: (signal?: "TERM" | "KILL" | "INT") => Promise<boolean>;
    detach: () => Promise<string>;
  };
  withMeta.sessionName = promise.then(() => "sess_probe", () => "sess_probe");
  withMeta.kill = async () => true;
  withMeta.detach = async () => "sess_probe";
  return withMeta;
}

function okProbe(stdout: string, overrides: Partial<ExecResult> = {}): ExecResult {
  return { exitCode: 0, stdout, stderr: "", truncated: false, timedOut: false, ...overrides };
}

function isProbeCommand(command: string): boolean {
  return command.includes("# qaas-egress-denial-probe-v1");
}

function wrapClientForProbe(
  base: FakeRailwayClient,
  onProbe: (command: string, options?: ExecOptions) => Promise<ExecResult>,
  counters?: { probeExecs: number; denialsFileReads: number; probeOptions: ExecOptions[] },
): SandboxClient {
  const wrapHandle = (handle: SandboxHandleLike): SandboxHandleLike =>
    new Proxy(handle, {
      get(target, prop, receiver) {
        if (prop === "exec") {
          return (command: string, options?: ExecOptions): ExecHandleLike => {
            if (isProbeCommand(command)) {
              if (counters) {
                counters.probeExecs += 1;
                counters.probeOptions.push(options ?? {});
              }
              return execHandleFrom(onProbe(command, options));
            }
            return target.exec(command, options);
          };
        }
        if (prop === "readFileText" || prop === "readFileStream" || prop === "statFile") {
          const original = target[prop].bind(target) as (...args: unknown[]) => unknown;
          return (...args: unknown[]) => {
            if (typeof args[0] === "string" && args[0].endsWith("/egress-denials.json")) {
              if (counters) counters.denialsFileReads += 1;
            }
            return original(...args);
          };
        }
        const value = Reflect.get(target, prop, target) as unknown;
        return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
      },
    });

  return {
    async create(options: CreateSandboxRequest) {
      return wrapHandle(await base.create(options));
    },
    async connect(id: string) {
      return wrapHandle(await base.connect(id));
    },
    list: base.list.bind(base),
  };
}

async function runProbeShell(options: {
  nftFixture?: string;
  nftExit?: number;
  uid?: string;
  omitNft?: boolean;
}): Promise<{ status: number | null; stdout: string; stderr: string }> {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-nft-probe-test-"));
  try {
    const bin = path.join(dir, "bin");
    await mkdir(bin, { recursive: true });
    const fixturePath = path.join(dir, "nft-output.txt");
    await writeFile(fixturePath, options.nftFixture ?? "", "utf8");
    await writeFile(
      path.join(bin, "id"),
      `#!/bin/sh\nif [ "$1" = "-u" ]; then printf '%s\\n' "${options.uid ?? "0"}"; else /usr/bin/id "$@"; fi\n`,
      { mode: 0o755 },
    );
    if (!options.omitNft) {
      const nftExit = options.nftExit ?? 0;
      await writeFile(
        path.join(bin, "nft"),
        [
          "#!/bin/sh",
          'if [ $# -ne 6 ] || [ "$1" != "-n" ] || [ "$2" != "list" ] || [ "$3" != "chain" ] || [ "$4" != "inet" ] || [ "$5" != "qaas_egress" ] || [ "$6" != "output" ]; then exit 9; fi',
          ...(nftExit !== 0 ? [`exit ${nftExit}`] : [`exec /bin/cat "${fixturePath}"`]),
          "",
        ].join("\n"),
        { mode: 0o755 },
      );
    }
    const env: NodeJS.ProcessEnv = {
      PATH: `${bin}:/usr/bin:/bin`,
      HOME: dir,
    };
    const res = spawnSync("/bin/sh", ["-c", buildEgressDenialProbeCommand()], {
      env,
      encoding: "utf8",
      timeout: 5_000,
      maxBuffer: 64 * 1024,
    });
    return { status: res.status, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

function chainNft(lines: string[]): string {
  return [
    "table inet qaas_egress {",
    "\tchain output {",
    "\t\ttype filter hook output priority filter; policy drop;",
    ...lines.map((l) => `\t\t${l}`),
    "\t}",
    "}",
    "",
  ].join("\n");
}

const CLEAN_BROKER_CHAIN = chainNft([
  'comment "chain has counter accept and drop rules but zero denied packets" accept',
  "ct state invalid counter drop",
  "ip daddr @metadata_v4 counter packets 0 bytes 0 drop",
  'oifname "lo" counter packets 12 bytes 900 accept',
  'meta skuid 0 oifname "eth0" counter packets 44 bytes 5000 accept comment "rlwy-init control drop-exempt"',
  "ip daddr @blocked_v4 counter drop",
  "ip daddr 1.1.1.1 udp dport 53 counter packets 6 bytes 400 accept",
  'log prefix "QAAS_EGRESS_DENY: " limit rate 12/minute burst 24 packets',
  "counter drop",
]);

test("probe command is root nft-only, never dmesg / runner launcher / grep counter rule count", () => {
  const cmd = buildEgressDenialProbeCommand();
  assert.ok(cmd.startsWith("# qaas-egress-denial-probe-v1\n"));
  assert.ok(cmd.includes("nft -n list chain inet qaas_egress output"));
  assert.ok(cmd.includes('id -u'));
  assert.ok(cmd.includes("counter"));
  assert.ok(cmd.includes("awk"));
  for (const forbidden of ["dmesg", "egress-denials.json", "setpriv", "qaas-launcher", "grep -c"]) {
    assert.ok(!cmd.includes(forbidden), `probe must not contain ${forbidden}`);
  }
});

test("clean pass chain with many accept counters and zero drop packets emits single integer 0 (no rule-count false positive)", async () => {
  const res = await runProbeShell({ nftFixture: CLEAN_BROKER_CHAIN });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(res.stdout, "0\n");
  assert.match(res.stdout.trim(), /^[0-9]+$/);
});

test("awk sums drop-verdict packet counters only across counter drop / counter packets N bytes M drop and multiple counters", async () => {
  const fixture = chainNft([
    'meta skuid 0 oifname "eth0" counter packets 9999 bytes 999999 accept comment "rlwy-init do not drop"',
    "ct state invalid counter packets 2 bytes 120 drop",
    "ip daddr @metadata_v4 counter drop",
    'oifname "lo" counter packets 500 bytes 10000 accept comment "accept counter"',
    'log prefix "QAAS_EGRESS_DENY: counter drop" limit rate 12/minute burst 24 packets',
    "counter packets 5 bytes 300 drop",
    "counter packets 3 bytes 100 counter packets 4 bytes 150 drop",
    "ip daddr 10.0.0.5 counter packets 77 bytes 700 reject with icmp host-unreachable",
    "ip daddr 127.0.0.11 counter packets 88 bytes 880 dnat to 127.0.0.1:5353",
    "ip daddr @blocked_v4 counter packets 123456789 bytes 999999999 drop",
  ]);
  const res = await runProbeShell({ nftFixture: fixture });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(res.stdout.trim(), String(2 + 0 + 5 + 3 + 4 + 123456789));
  assert.match(res.stdout, /^[0-9]+\n$/);
});

test("probe fails non-zero with no stdout on missing nft, nft failure, bad header, no drop-counter, non-root, or malformed counter", async () => {
  const cases: Array<{ name: string; opts: Parameters<typeof runProbeShell>[0]; expectCode: number }> = [
    { name: "nft binary missing", opts: { omitNft: true }, expectCode: 2 },
    { name: "nft exits non-zero", opts: { nftFixture: CLEAN_BROKER_CHAIN, nftExit: 1 }, expectCode: 5 },
    { name: "wrong table or chain header", opts: { nftFixture: "table inet other { chain output { policy drop; counter drop } }\n" }, expectCode: 3 },
    { name: "policy accept instead of drop", opts: { nftFixture: CLEAN_BROKER_CHAIN.replace("policy drop", "policy accept") }, expectCode: 3 },
    {
      name: "no drop counter rules (accept counters + bare drop only)",
      opts: {
        nftFixture: chainNft([
          "oifname \"lo\" counter packets 10 bytes 100 accept",
          "ip daddr 10.0.0.1 drop",
        ]),
      },
      expectCode: 3,
    },
    { name: "non-root caller", opts: { nftFixture: CLEAN_BROKER_CHAIN, uid: "10001" }, expectCode: 4 },
    { name: "malformed counter packets value", opts: { nftFixture: chainNft(["ip daddr @x counter packets nope bytes 3 drop"]) }, expectCode: 3 },
    { name: "empty nft output despite exit 0", opts: { nftFixture: "" }, expectCode: 3 },
  ];
  for (const c of cases) {
    const res = await runProbeShell(c.opts);
    assert.equal(res.status, c.expectCode, `${c.name}: stderr=${res.stderr}`);
    assert.equal(res.stdout, "", `${c.name}: must emit zero stdout on failure`);
  }
});

test("default fake probe returns clean pass with egress_denials == 0 and passes", async () => {
  const harness = await createHarness();
  try {
    const spec = await loadGoldenRunSpec();
    const started = await harness.service.startExecution(buildStartRequest(spec));
    await waitForTerminal(harness.service, started.execution.execution_id);
    await harness.service.waitForIdle();
    const done = await harness.service.getExecution(started.execution.execution_id);
    const attempt = done.shards[0]?.attempts[0];
    assert.equal(done.outcome, "passed");
    assert.equal(done.complete, true);
    assert.deepEqual(done.missing_required, []);
    assert.equal(attempt?.egress_denials, 0);
    assert.equal(attempt?.provenance?.destroyed, true);
  } finally {
    await harness.cleanup();
  }
});

test("passing probe with real denied packet count reports exact count without trusting counter rule lines", async () => {
  const baseClient = new FakeRailwayClient();
  const counters = { probeExecs: 0, denialsFileReads: 0, probeOptions: [] as ExecOptions[] };
  const client = wrapClientForProbe(
    baseClient,
    async () => okProbe("37\n"),
    counters,
  );
  const harness = await createClientHarness({ client });
  try {
    const spec = await loadGoldenRunSpec();
    const started = await harness.service.startExecution(buildStartRequest(spec));
    const done = await waitForTerminal(harness.service, started.execution.execution_id);
    await harness.service.waitForIdle();
    assert.equal(done.outcome, "passed");
    assert.equal(done.shards[0]?.attempts[0]?.egress_denials, 37);
    assert.equal(counters.probeExecs, 1);
    assert.equal(counters.probeOptions[0]?.cwd, "/");
    assert.equal(counters.probeOptions[0]?.ephemeral, true);
  } finally {
    await harness.cleanup();
  }
});

test("runner-staged egress-denials.json is never read to override root probe (real railway mode and spoof-to-zero attempts)", async () => {
  const baseClient = new FakeRailwayClient();
  const counters = { probeExecs: 0, denialsFileReads: 0, probeOptions: [] as ExecOptions[] };
  const client = wrapClientForProbe(baseClient, async () => okProbe("11\n"), counters);
  const harness = await createClientHarness({
    durable: true,
    client,
    configOverrides: { railwayMode: "railway" },
  });
  try {
    baseClient.enqueueScenario({
      kind: "pass",
      artifactFiles: { "egress-denials.json": JSON.stringify({ count: 0 }) },
    });
    const spec = await loadGoldenRunSpec();
    const started = await harness.service.startExecution(buildStartRequest(spec));
    await waitForTerminal(harness.service, started.execution.execution_id);
    await harness.service.waitForIdle();
    const done = await harness.service.getExecution(started.execution.execution_id);
    assert.equal(done.shards[0]?.attempts[0]?.egress_denials, 11);
    assert.equal(done.outcome, "passed");
    assert.equal(counters.denialsFileReads, 0, "broker must never read runner-planted egress-denials.json");
  } finally {
    await harness.cleanup();
  }

  const spoofBase = new FakeRailwayClient();
  const spoofCounters = { probeExecs: 0, denialsFileReads: 0, probeOptions: [] as ExecOptions[] };
  const spoofClient = wrapClientForProbe(
    spoofBase,
    async () => okProbe("0\n", { exitCode: 3 }),
    spoofCounters,
  );
  const harness2 = await createClientHarness({
    durable: true,
    client: spoofClient,
    configOverrides: { railwayMode: "railway" },
  });
  try {
    spoofBase.enqueueScenario({
      kind: "pass",
      artifactFiles: { "egress-denials.json": JSON.stringify({ count: 0 }) },
    });
    const spec = await loadGoldenRunSpec();
    const started = await harness2.service.startExecution(buildStartRequest(spec));
    await waitForTerminal(harness2.service, started.execution.execution_id);
    await harness2.service.waitForIdle();
    const done = await harness2.service.getExecution(started.execution.execution_id);
    assert.notEqual(done.outcome, "passed");
    assert.equal(done.outcome, "infrastructure_failed");
    assert.equal(done.shards[0]?.attempts[0]?.provenance?.destroyed, true);
    assert.equal(spoofCounters.denialsFileReads, 0);
  } finally {
    await harness2.cleanup();
  }
});

const PROBE_FAILURE_CASES: Array<{ name: string; result?: ExecResult; error?: Error }> = [
  { name: "nonzero exit code 3 despite numeric stdout", result: okProbe("0\n", { exitCode: 3 }) },
  { name: "nft missing exit code 2", result: okProbe("", { exitCode: 2 }) },
  { name: "garbage stdout", result: okProbe("not-a-number\n") },
  { name: "multiline stdout", result: okProbe("0\n8\n") },
  { name: "two lines no trailing newline", result: okProbe("0\n1") },
  { name: "negative integer", result: okProbe("-1\n") },
  { name: "float value", result: okProbe("1.5\n") },
  { name: "scientific notation", result: okProbe("1e3\n") },
  { name: "unsafe integer above MAX_SAFE_INTEGER", result: okProbe("9007199254740993\n") },
  { name: "truncated probe output", result: okProbe("8\n", { truncated: true }) },
  { name: "timedOut result flag", result: okProbe("0\n", { timedOut: true }) },
  { name: "thrown timeout ExecInterruptedError", error: new ExecInterruptedError("probe timed out", { timedOut: true }) },
  { name: "thrown transport RailwayConnectionError", error: new RailwayConnectionError("probe websocket closed") },
];

for (const failure of PROBE_FAILURE_CASES) {
  test(`egress probe failure fails closed to infrastructure_failed and destroys VM: ${failure.name}`, async () => {
    const baseClient = new FakeRailwayClient();
    baseClient.enqueueScenario({
      kind: "pass",
      artifactFiles: { "egress-denials.json": JSON.stringify({ count: 0 }) },
    });
    const client = wrapClientForProbe(baseClient, async () => {
      if (failure.error) throw failure.error;
      return failure.result!;
    });
    const harness = await createClientHarness({ client });
    try {
      const spec = await loadGoldenRunSpec();
      const started = await harness.service.startExecution(buildStartRequest(spec));
      await waitForTerminal(harness.service, started.execution.execution_id);
      await harness.service.waitForIdle();
      const done = await harness.service.getExecution(started.execution.execution_id);
      const attempt = done.shards[0]?.attempts[0];
      assert.equal(done.state, "terminal");
      assert.equal(done.outcome, "infrastructure_failed");
      assert.equal(attempt?.state, "infrastructure_failed");
      assert.equal(attempt?.outcome, "infrastructure_failed");
      assert.equal(attempt?.classification, "infrastructure_failure");
      assert.notEqual(attempt?.outcome, "passed");
      assert.equal(attempt?.provenance?.destroyed, true);
      assert.equal(baseClient.stats.activeSandboxes, 0);

      await harness.service.reconcile({
        instance_id: harness.config.instanceId,
        execution_id: done.execution_id,
        include_orphans: false,
      });
      const after = await harness.service.getExecution(done.execution_id);
      assert.equal(after.outcome, "infrastructure_failed");
      assert.equal(after.shards[0]?.attempts[0]?.state, "infrastructure_failed");
    } finally {
      await harness.cleanup();
    }
  });
}

test("reconcile path with failing egress probe converges to terminal infrastructure_failed and destroys VM (never stuck unknown)", async () => {
  const baseClient = new FakeRailwayClient();
  let destroyCalls = 0;
  const files: Record<string, string> = {
    "/qaas/evidence/result.json": JSON.stringify({ schema_version: "1.0.0", exit_code: 0, uid: 10001, gid: 10001 }),
    "/qaas/evidence/junit.xml": '<testsuites tests="1" failures="0" errors="0"><testsuite name="s" tests="1"/></testsuites>',
    "/qaas/evidence/stdout.log": "1 passed",
    "/etc/qaas/egress-proof.json": JSON.stringify({ policy_sha256: "sha256:" + "0".repeat(64), default_policy: "drop", nft_active: 1 }),
  };
  const stub: SandboxHandleLike = {
    id: "sbx_probe_fail_reconcile",
    status: "RUNNING",
    image: "python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34",
    region: "us-west1",
    networkIsolation: "ISOLATED",
    failureReason: null,
    async refresh() {
      return stub;
    },
    async heartbeat() {
      return stub;
    },
    async destroy() {
      destroyCalls += 1;
    },
    async sessions() {
      return [
        {
          name: "sess_probe_fail_rec",
          kind: "EXEC",
          running: false,
          exitCode: 0,
          exitedAt: new Date().toISOString(),
          attached: false,
          command: "# qaas-runner-exec-v1",
          createdAt: new Date(Date.now() - 10_000).toISOString(),
        },
      ];
    },
    exec() {
      return execHandleFrom(Promise.resolve(okProbe("0\n", { exitCode: 3 })));
    },
    reattach() {
      return execHandleFrom(Promise.resolve(okProbe("")));
    },
    async readFileText(p: string) {
      if (p in files) return files[p]!;
      throw new Error(`not found ${p}`);
    },
    async readFileStream(p: string) {
      if (!(p in files)) throw new Error(`not found ${p}`);
      const bytes = Buffer.from(files[p]!, "utf8");
      return new ReadableStream({ start(c) { if (bytes.length) c.enqueue(bytes); c.close(); } });
    },
    async writeFile() {},
    async listFiles() {
      return [];
    },
    async statFile(p: string) {
      if (!(p in files)) throw new Error(`not found ${p}`);
      return { name: path.posix.basename(p), size: Buffer.byteLength(files[p]!), mode: 0o100600, isDir: false, modTime: "2026-12-19T00:00:00Z" };
    },
  };

  const customClient: SandboxClient = {
    async create() {
      throw new Error("create not expected in reconcile test");
    },
    async connect(id: string) {
      assert.equal(id, "sbx_probe_fail_reconcile");
      return stub;
    },
    list: baseClient.list.bind(baseClient),
  };

  const harness = await createClientHarness({ durable: true, client: customClient });
  try {
    const golden = await loadGoldenRunSpec();
    const compiled = harness.service.compile(buildStartRequest(golden));
    const summaryShard = compiled.shards[0]!;
    const loadedProfile = harness.service.policyContext.profiles.get(compiled.profile_id)!;
    const now = new Date().toISOString();
    const rec: ExecutionRecord = {
      execution_id: "exec_probe_fail_rec",
      instance_id: harness.config.instanceId,
      run_id: golden.run_id,
      intent_id: golden.intent_id,
      idempotency_key: golden.idempotency_key,
      run_spec_sha256: compiled.run_spec_sha256,
      attempt: 1,
      previous_execution_id: null,
      source_key: "sha256:source-key-probe-test",
      source_revision: golden.source.revision,
      dependencies: [],
      workload: loadedProfile.profile.workload,
      profile_id: compiled.profile_id,
      profile_version: compiled.profile_version,
      profile_digest: compiled.profile_digest,
      state: "reconciling",
      outcome: "unknown",
      complete: false,
      missing_required: [],
      cancellation_requested: false,
      cancellation_reason: null,
      created_at: now,
      updated_at: now,
      shards: [
        {
          shard_key: summaryShard.shard_key,
          ordinal: 1,
          total: 1,
          suite_digest: `sha256:${"1".repeat(64)}`,
          current_attempt: 1,
          state: "unknown",
          outcome: "unknown",
          parameters: { suite_path: "tests/unit" },
          attempts: [
            {
              attempt: 1,
              shard_key: summaryShard.shard_key,
              idempotency_key: "idem-probe-test",
              state: "unknown",
              outcome: "unknown",
              classification: "unknown",
              error_code: "UNKNOWN_OUTCOME",
              message: "seeded unknown",
              retryable: false,
              retry_of_execution_id: null,
              provision_intent: null,
              sandbox_id: "sbx_probe_fail_reconcile",
              session_name: "sess_probe_fail_rec",
              exit_code: null,
              timed_out: false,
              truncated: false,
              started_at: now,
              ended_at: null,
              artifacts: [],
              missing_evidence: [],
              egress_denials: 0,
              provenance: {
                sandbox_id: "sbx_probe_fail_reconcile",
                provision_intent_id: "intent_probe_fail",
                image: stub.image!,
                region: "us-west1",
                resource_size: "small",
                network_isolation: "ISOLATED",
                runner_uid: 10001,
                runner_gid: 10001,
                egress_policy_sha256: summaryShard.egress_policy_sha256,
                egress_ruleset_sha256: null,
                toolchain: structuredClone(loadedProfile.profile.toolchain),
                dependencies: [],
                source_revision: golden.source.revision,
                suite_digest: `sha256:${"1".repeat(64)}`,
                destroyed: false,
                variations: [],
              },
            },
          ],
        },
      ],
    };
    await harness.store.insertExecution(rec);
    await harness.service.reconcileShard(rec.execution_id, summaryShard.shard_key);
    const after = await harness.service.getExecution(rec.execution_id);
    const attempt = after.shards[0]!.attempts[0]!;
    assert.equal(after.state, "terminal");
    assert.equal(after.outcome, "infrastructure_failed");
    assert.equal(attempt.state, "infrastructure_failed");
    assert.equal(attempt.outcome, "infrastructure_failed");
    assert.equal(attempt.provenance?.destroyed, true);
    assert.equal(destroyCalls, 1);
  } finally {
    await harness.cleanup();
  }
});
