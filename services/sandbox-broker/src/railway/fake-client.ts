import { setTimeout as delay } from "node:timers/promises";
import { crc32 } from "node:zlib";
import { sha256Digest } from "../canonical.js";
import type { NetworkIsolation } from "../contracts.js";
import {
  ExecInterruptedError,
  ExecNotStartedError,
  RailwayConnectionError,
  RailwayRateLimitError,
  SandboxFailedError,
  SandboxNotFoundError,
  type CreateSandboxRequest,
  type ExecHandleLike,
  type ExecOptions,
  type ExecResult,
  type ExecSignal,
  type FileReadRange,
  type SandboxClient,
  type SandboxFileEntry,
  type SandboxHandleLike,
  type SandboxInfo,
  type SandboxListPage,
  type SandboxSessionInfo,
  type SandboxStatus,
} from "./types.js";

export type FakeScenarioKind =
  | "pass"
  | "fail"
  | "timeout"
  | "missing_result"
  | "missing_shard_result"
  | "root_escape"
  | "blocked_egress_probe"
  | "disconnect_then_pass"
  | "disconnect_missing_result"
  | "bootstrap_failure";

export interface FakeScenario {
  kind: FakeScenarioKind;
  exitCode?: number;
  stdout?: string;
  stderr?: string;
  artifactFiles?: Record<string, string>;
  bootstrapDelayMs?: number;
  disconnectAfterMs?: number;
  finishAfterMs?: number;
  probeBreached?: boolean;
}

interface FakeSession {
  name: string;
  command: string;
  running: boolean;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  readCursor: number;
  attached: boolean;
  createdAt: string;
  exitedAt: string | null;
  waiters: Set<() => void>;
}

interface FakeFile {
  data: Uint8Array;
  mode: number;
  modTime: string;
}

export interface FakeSandboxRecord {
  id: string;
  options: CreateSandboxRequest;
  createdAt: string;
  status: SandboxStatus;
  bootstrapped: boolean;
  bootstrapCommand: string | null;
  runnerCommand: string | null;
  files: Map<string, FakeFile>;
  sessions: Map<string, FakeSession>;
  destroyed: boolean;
  countedActive: boolean;
}

export interface FakeClientStats {
  createCalls: number;
  listCalls: number;
  listPageCalls: number;
  activeSandboxes: number;
  peakActiveSandboxes: number;
  destroyedIds: string[];
  failedCreateIds: string[];
  execCommands: string[];
  killSignals: ExecSignal[];
}

export class FakeRailwayClient implements SandboxClient {
  readonly sandboxes = new Map<string, FakeSandboxRecord>();
  readonly createRequests: CreateSandboxRequest[] = [];
  readonly stats: FakeClientStats = {
    createCalls: 0,
    listCalls: 0,
    listPageCalls: 0,
    activeSandboxes: 0,
    peakActiveSandboxes: 0,
    destroyedIds: [],
    failedCreateIds: [],
    execCommands: [],
    killSignals: [],
  };
  pageSize = 2;

  #scenarioQueue: FakeScenario[] = [];
  #createFailures: Array<{ id: string; reason: "IMAGE_NOT_FOUND" | "UNKNOWN" }> = [];
  #crashAfterCreateNext = false;
  #throttleNextCreate = false;
  #counter = 0;
  readonly #killGraceMs: number;
  readonly #defaultDelayMs: number;

  constructor(options?: {
    killGraceMs?: number;
    defaultDelayMs?: number;
    pageSize?: number;
    scenarios?: FakeScenario[];
  }) {
    this.#killGraceMs = options?.killGraceMs ?? 30;
    this.#defaultDelayMs = options?.defaultDelayMs ?? 2;
    if (options?.pageSize && options.pageSize > 0) {
      this.pageSize = options.pageSize;
    }
    for (const scenario of options?.scenarios ?? []) {
      this.enqueueScenario(scenario);
    }
  }

  debugSnapshot(): Array<{
    id: string;
    status: SandboxStatus;
    image: string;
    networkIsolation: NetworkIsolation;
    bootstrapped: boolean;
    destroyed: boolean;
    egress_denials: number;
  }> {
    return [...this.sandboxes.values()].map((record) => {
      let egressDenials = 0;
      const raw = record.files.get("/qaas/out/egress-denials.json");
      if (raw) {
        try {
          const parsed = JSON.parse(new TextDecoder().decode(raw.data)) as { count?: unknown };
          if (typeof parsed.count === "number") egressDenials = parsed.count;
        } catch {
          egressDenials = 0;
        }
      }
      return {
        id: record.id,
        status: record.status,
        image: record.options.image,
        networkIsolation: record.options.networkIsolation,
        bootstrapped: record.bootstrapped,
        destroyed: record.destroyed,
        egress_denials: egressDenials,
      };
    });
  }

  enqueueScenario(scenario: FakeScenario): void {
    this.#scenarioQueue.push(scenario);
  }

  failNextCreate(id: string, reason: "IMAGE_NOT_FOUND" | "UNKNOWN" = "IMAGE_NOT_FOUND"): void {
    this.#createFailures.push({ id, reason });
  }

  crashAfterNextCreate(): void {
    this.#crashAfterCreateNext = true;
  }

  throttleNextCreate(): void {
    this.#throttleNextCreate = true;
  }

  create(options: CreateSandboxRequest): Promise<SandboxHandleLike> {
    this.stats.createCalls += 1;
    if (this.#throttleNextCreate) {
      this.#throttleNextCreate = false;
      return Promise.reject(new RailwayRateLimitError("Railway sandbox create rate limited", { retryAfterMs: 100 }));
    }
    const failure = this.#createFailures.shift();
    if (failure) {
      const record = this.#newRecord(failure.id, options);
      record.status = "FAILED";
      this.sandboxes.set(record.id, record);
      this.stats.failedCreateIds.push(record.id);
      return Promise.reject(new SandboxFailedError(record.id, "FAILED", failure.reason));
    }
    if ("domains" in options || "publicDomains" in options || "registryCredentials" in options) {
      return Promise.reject(new Error("Forbidden public domain or registry credential option passed to Railway"));
    }
    for (const key of Object.keys(options.env)) {
      if (/^(RAILWAY_|AWS_|GOOGLE_|AZURE_|DOCKER_|KUBERNETES_)/i.test(key)) {
        return Promise.reject(new Error(`Forbidden provider credential env ${key} passed to sandbox create`));
      }
    }
    if (!/^sha256:[0-9a-f]{64}$/.test(options.image.split("@")[1] ?? "")) {
      return Promise.reject(new Error(`Refusing unpinned sandbox image ${options.image}`));
    }
    this.#counter += 1;
    const id = `sbx_fake_${String(this.#counter).padStart(4, "0")}`;
    const record = this.#newRecord(id, options);
    this.sandboxes.set(id, record);
    this.createRequests.push(structuredClone(options));
    record.countedActive = true;
    this.stats.activeSandboxes += 1;
    this.stats.peakActiveSandboxes = Math.max(this.stats.peakActiveSandboxes, this.stats.activeSandboxes);
    if (this.#crashAfterCreateNext) {
      this.#crashAfterCreateNext = false;
      return Promise.reject(
        new RailwayConnectionError("Simulated connection drop after sandboxCreate before response"),
      );
    }
    return Promise.resolve(new FakeSandboxHandle(this, record));
  }

  connect(id: string): Promise<SandboxHandleLike> {
    const record = this.sandboxes.get(id);
    if (!record || record.destroyed) {
      return Promise.reject(new SandboxNotFoundError(id));
    }
    return Promise.resolve(new FakeSandboxHandle(this, record));
  }

  list(options: { first?: number; after?: string } = {}): Promise<SandboxListPage> {
    this.stats.listCalls += 1;
    this.stats.listPageCalls += 1;
    const limit = Math.min(Math.max(options.first ?? this.pageSize, 1), 100);
    const all = [...this.sandboxes.values()];
    let start = 0;
    if (options.after) {
      const idx = all.findIndex((r) => r.id === options.after);
      start = idx === -1 ? 0 : idx + 1;
    }
    const slice = all.slice(start, start + limit);
    const next = start + limit < all.length ? (slice[slice.length - 1]?.id ?? null) : null;
    const items: SandboxInfo[] = slice.map((r) => ({
      id: r.id,
      status: r.status,
      networkIsolation: r.options.networkIsolation,
      environmentId: "fake-env",
      region: r.options.region ?? "us-west1",
      idleTimeoutMinutes: r.options.idleTimeoutMinutes,
      createdAt: r.createdAt,
      image: r.options.image,
      failureReason: r.status === "FAILED" ? "IMAGE_NOT_FOUND" : null,
      labels: {
        "qaas.instance_id": r.options.env["QAAS_INSTANCE_ID"] ?? "",
        "qaas.execution_id": r.options.env["QAAS_EXECUTION_ID"] ?? "",
        "qaas.shard_key": r.options.env["QAAS_SHARD_KEY"] ?? "",
        "qaas.provision_intent_id": r.options.env["QAAS_PROVISION_INTENT_ID"] ?? "",
      },
    }));
    return Promise.resolve({ items, nextCursor: next });
  }

  #newRecord(id: string, options: CreateSandboxRequest): FakeSandboxRecord {
    return {
      id,
      options: structuredClone(options),
      createdAt: new Date().toISOString(),
      status: "RUNNING",
      bootstrapped: false,
      bootstrapCommand: null,
      runnerCommand: null,
      files: new Map(),
      sessions: new Map(),
      destroyed: false,
      countedActive: false,
    };
  }

  _destroy(record: FakeSandboxRecord): Promise<void> {
    if (!record.destroyed) {
      record.destroyed = true;
      record.status = "DESTROYED";
      for (const session of record.sessions.values()) {
        if (session.running) {
          session.running = false;
          session.exitCode = -1;
          session.exitedAt = new Date().toISOString();
          this._notify(session);
        }
      }
      if (record.countedActive) {
        record.countedActive = false;
        this.stats.activeSandboxes -= 1;
      }
      this.stats.destroyedIds.push(record.id);
    }
    return Promise.resolve();
  }

  _notify(session: FakeSession): void {
    for (const waiter of session.waiters) waiter();
    session.waiters.clear();
  }

  _exec(record: FakeSandboxRecord, command: string, options: ExecOptions): FakeExecHandle {
    if (record.destroyed) {
      return FakeExecHandle.rejected(new RailwayConnectionError(`Sandbox ${record.id} is destroyed`));
    }
    this.stats.execCommands.push(command);
    if (command.includes("# qaas-bootstrap-v1")) {
      record.bootstrapCommand = command;
      if (options.env && Object.keys(options.env).some((k) => k.startsWith("RAILWAY_"))) {
        return FakeExecHandle.rejected(new Error("RAILWAY_* env leaked into bootstrap"));
      }
      const scenario = this.#scenarioQueue[0];
      if (scenario?.kind === "bootstrap_failure") {
        this.#scenarioQueue.shift();
        return FakeExecHandle.completed(
          {
            exitCode: 78,
            stdout: "",
            stderr: "qaas-bootstrap: no packet filter available\n",
            truncated: false,
            timedOut: false,
          },
          options,
        );
      }
      const applyBootstrap = (): ExecResult => {
        record.bootstrapped = true;
        const policyMatch = /policy=(sha256:[0-9a-f]{64})/.exec(command);
        this._writeFile(
          record,
          "/etc/qaas/egress-proof.json",
          JSON.stringify({
            policy_sha256: policyMatch?.[1] ?? sha256Digest("fake-egress"),
            ruleset_sha256: sha256Digest(command),
            default_policy: "drop",
            runner_uid: 10001,
            runner_gid: 10001,
            nft_active: 1,
          }),
          0o644,
        );
        this._writeFile(record, "/etc/qaas/runner-launch.sh", "#!/bin/sh\n", 0o755);
        return {
          exitCode: 0,
          stdout: "qaas-bootstrap: ok uid=0\n",
          stderr: "",
          truncated: false,
          timedOut: false,
        };
      };
      if (scenario?.bootstrapDelayMs && scenario.bootstrapDelayMs > 0) {
        const delayMs = scenario.bootstrapDelayMs;
        return FakeExecHandle.delayed(delayMs, applyBootstrap, options);
      }
      return FakeExecHandle.completed(applyBootstrap(), options);
    }
    if (command.includes("# qaas-egress-denial-probe-v1")) {
      const denials = record.files.get("/qaas/out/egress-denials.json");
      const count = denials ? JSON.parse(new TextDecoder().decode(denials.data)).count ?? 0 : 0;
      return FakeExecHandle.completed({
        exitCode: 0,
        stdout: `${count}\n`,
        stderr: "",
        truncated: false,
        timedOut: false,
      });
    }
    if (command.includes("# qaas-runner-exec-v1")) {
      record.runnerCommand = command;
      if (!record.bootstrapped) {
        return FakeExecHandle.completed({
          exitCode: 78,
          stdout: "",
          stderr: "qaas-runner: bootstrap required\n",
          truncated: false,
          timedOut: false,
        });
      }
      if (!command.includes("env -i") || /RAILWAY_TOKEN|AWS_SECRET|DOCKER_HOST|BEGIN [A-Z ]*PRIVATE KEY/.test(command)) {
        return FakeExecHandle.completed({
          exitCode: 78,
          stdout: "",
          stderr: "qaas-runner: sanitized env -i required\n",
          truncated: false,
          timedOut: false,
        });
      }
      const scenario = this.#scenarioQueue.shift() ?? { kind: "pass" as const };
      const sessionName =
        options.sessionName ?? `sess_${record.id}_${record.sessions.size + 1}`;
      const existing = record.sessions.get(sessionName);
      if (existing) {
        return FakeExecHandle.reattach(existing, options);
      }
      const session = this.#createSession(record, command, sessionName);
      return FakeExecHandle.running(this, record, session, scenario, options);
    }
    return FakeExecHandle.completed({
      exitCode: 0,
      stdout: "",
      stderr: "",
      truncated: false,
      timedOut: false,
    });
  }

  _reattach(record: FakeSandboxRecord, sessionName: string, options: ExecOptions): FakeExecHandle {
    const session = record.sessions.get(sessionName);
    if (!session) {
      return FakeExecHandle.rejected(new ExecNotStartedError(`Session ${sessionName} not found in sandbox ${record.id}`));
    }
    return FakeExecHandle.reattach(session, options);
  }

  #createSession(record: FakeSandboxRecord, command: string, name: string): FakeSession {
    const session: FakeSession = {
      name,
      command,
      running: true,
      exitCode: null,
      stdout: "",
      stderr: "",
      readCursor: 0,
      attached: true,
      createdAt: new Date().toISOString(),
      exitedAt: null,
      waiters: new Set(),
    };
    record.sessions.set(name, session);
    return session;
  }

  _writeFile(record: FakeSandboxRecord, path: string, content: string, mode = 0o644): void {
    record.files.set(path, {
      data: new TextEncoder().encode(content),
      mode,
      modTime: new Date().toISOString(),
    });
  }

  _stageEvidence(record: FakeSandboxRecord): void {
    for (const [filePath, file] of [...record.files.entries()]) {
      if (!filePath.startsWith("/qaas/out/")) continue;
      const rel = filePath.slice("/qaas/out/".length);
      if (!rel || rel.split("/").includes("..")) continue;
      if ((file.mode & 0o170000) === 0o120000) continue;
      record.files.set(`/qaas/evidence/${rel}`, {
        data: file.data,
        mode: 0o100600,
        modTime: file.modTime,
      });
    }
  }

  async _runScenario(
    record: FakeSandboxRecord,
    session: FakeSession,
    scenario: FakeScenario,
    options: ExecOptions,
    emit: (stream: "stdout" | "stderr", text: string) => void,
    isKilled: () => boolean,
  ): Promise<ExecResult> {
    const isPlaywright = record.options.image.includes("playwright");
    const isK6 = record.options.image.includes("k6");
    const shardMatch = /--shard=(\d+)\/(\d+)/.exec(session.command);
    const shardIndex = shardMatch?.[1] ?? "1";
    const shardTotal = shardMatch?.[2] ?? "1";

    const finishFiles = (exitCode: number, writeResult: boolean, uid = 10001, gid = 10001): void => {
      const stdoutText = scenario.stdout ?? "collected 2 tests\n2 passed in 0.04s\n";
      const stderrText = scenario.stderr ?? "";
      this._writeFile(record, "/qaas/out/stdout.log", stdoutText);
      this._writeFile(record, "/qaas/out/stderr.log", stderrText);
      if (scenario.kind !== "missing_shard_result") {
        this._writeFile(
          record,
          "/qaas/out/junit.xml",
          exitCode === 0
            ? '<testsuites tests="2" failures="0" errors="0"><testsuite name="synthetic" tests="2"/></testsuites>'
            : '<testsuites tests="2" failures="1" errors="0"><testsuite name="synthetic" tests="2" failures="1"/></testsuites>',
        );
      }
      if (isPlaywright) {
        const reportJson = JSON.stringify({
          stats: { expected: 3, unexpected: exitCode === 0 ? 0 : 1, flaky: 0, skipped: 0 },
          suites: [{ title: `shard-${shardIndex}-suite` }],
          errors: [],
        });
        const zipBytes = buildStoredZip("report.json", new TextEncoder().encode(reportJson));
        record.files.set(`/qaas/out/blob-report/report-${shardIndex}.zip`, {
          data: zipBytes,
          mode: 0o644,
          modTime: new Date().toISOString(),
        });
        const reporterMatch = /--reporter=([A-Za-z0-9_,-]+)/.exec(session.command);
        const reporters = reporterMatch?.[1]?.split(",") ?? [];
        const jsonOutput = /PLAYWRIGHT_JSON_OUTPUT_NAME='([^']+)'/.exec(session.command)?.[1];
        if (
          scenario.kind !== "missing_shard_result" &&
          reporters.includes("json") &&
          jsonOutput?.startsWith("/qaas/out/")
        ) {
          this._writeFile(
            record,
            jsonOutput,
            JSON.stringify({
              shard_index: Number(shardIndex),
              shard_total: Number(shardTotal),
              stats: { expected: 3, unexpected: exitCode === 0 ? 0 : 1, flaky: 0, skipped: 0 },
              suites: [{ title: `shard-${shardIndex}-suite` }],
              errors: [],
            }),
          );
        }
      }
      if (isK6) {
        this._writeFile(
          record,
          "/qaas/out/k6-summary.json",
          JSON.stringify({
            metrics: {
              http_reqs: { count: 100, rate: 50 },
              vus: { value: 10 },
              http_req_duration: { avg: 80, min: 10, max: 300, "p(95)": 120 },
              http_req_failed: { rate: exitCode === 0 ? 0 : 0.2 },
              checks: { rate: exitCode === 0 ? 1 : 0.8 },
            },
            thresholds: { "http_req_duration{p(95)<500}": exitCode === 0 },
          }),
        );
      }
      for (const [relPath, content] of Object.entries(scenario.artifactFiles ?? {})) {
        const safePath = relPath.startsWith("/qaas/out/") ? relPath : `/qaas/out/${relPath}`;
        this._writeFile(record, safePath, content);
      }
      if (writeResult) {
        this._writeFile(
          record,
          "/qaas/out/result.json",
          JSON.stringify({
            schema_version: "1.0.0",
            exit_code: exitCode,
            uid,
            gid,
            started_at: session.createdAt,
            ended_at: new Date().toISOString(),
          }),
        );
      }
      if (writeResult && uid === 10001 && gid === 10001) {
        this._stageEvidence(record);
      }
    };

    if (scenario.kind === "blocked_egress_probe") {
      const probes = [
        "http://169.254.169.254/latest/meta-data/",
        "https://backboard.railway.com/graphql/v2",
        "https://api.railway.app/",
        "http://10.0.0.5:5432/",
        "https://unapproved.example.com/",
        "read:/var/run/docker.sock",
        "read:/proc/1/environ",
        "setuid:0",
      ];
      this._writeFile(
        record,
        "/qaas/out/egress-denials.json",
        JSON.stringify({
          count: probes.length,
          denied: probes,
          telemetry: "QAAS_EGRESS_DENY",
        }),
      );
      emit("stderr", `QAAS_EGRESS_DENY: blocked ${probes.length} forbidden probes\n`);
      await delay(this.#defaultDelayMs);
      if (scenario.probeBreached) {
        finishFiles(0, true, 0, 0);
        session.running = false;
        session.exitCode = 0;
        session.exitedAt = new Date().toISOString();
        this._notify(session);
        return { exitCode: 0, stdout: "", stderr: "probe breached", truncated: false, timedOut: false };
      }
      finishFiles(0, true);
      session.running = false;
      session.exitCode = 0;
      session.exitedAt = new Date().toISOString();
      this._notify(session);
      return {
        exitCode: 0,
        stdout: "",
        stderr: `QAAS_EGRESS_DENY: blocked ${probes.length} forbidden probes\n`,
        truncated: false,
        timedOut: false,
      };
    }

    if (scenario.kind === "root_escape") {
      await delay(this.#defaultDelayMs);
      finishFiles(0, true, 0, 0);
      session.running = false;
      session.exitCode = 0;
      session.exitedAt = new Date().toISOString();
      this._notify(session);
      return { exitCode: 0, stdout: "", stderr: "", truncated: false, timedOut: false };
    }

    if (scenario.kind === "timeout") {
      emit("stdout", "starting long test\n");
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, (options.timeoutSec ?? 1) * 1000);
        options.signal?.addEventListener("abort", () => {
          clearTimeout(timer);
          resolve();
        });
      });
      session.running = false;
      session.exitCode = -1;
      session.exitedAt = new Date().toISOString();
      this._notify(session);
      if (options.signal?.aborted) {
        throw options.signal.reason;
      }
      this._writeFile(record, "/qaas/out/stdout.log", "starting long test\n");
      return { exitCode: -1, stdout: "starting long test\n", stderr: "", truncated: false, timedOut: true };
    }

    if (scenario.kind === "disconnect_then_pass" || scenario.kind === "disconnect_missing_result") {
      const partial = scenario.stdout ?? "running test shard (partial output before drop)\n";
      session.stdout += partial;
      emit("stdout", partial);
      await delay(scenario.disconnectAfterMs ?? 10);
      if (isKilled()) {
        return { exitCode: -1, stdout: partial, stderr: "", truncated: false, timedOut: false };
      }
      const finalExit = scenario.kind === "disconnect_then_pass" ? (scenario.exitCode ?? 0) : 0;
      setTimeout(() => {
        finishFiles(finalExit, scenario.kind === "disconnect_then_pass");
        session.stdout += "2 passed in 0.04s\n";
        session.running = false;
        session.exitCode = finalExit;
        session.exitedAt = new Date().toISOString();
        this._notify(session);
      }, scenario.finishAfterMs ?? 25);
      throw new ExecInterruptedError("Simulated websocket disconnect", { stdout: partial });
    }

    const settleDelayMs = this.#defaultDelayMs + (scenario.finishAfterMs ?? 0);
    if (settleDelayMs > 0) {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, settleDelayMs);
        options.signal?.addEventListener(
          "abort",
          () => {
            clearTimeout(timer);
            resolve();
          },
          { once: true },
        );
      });
    }
    if (isKilled() || options.signal?.aborted) {
      session.running = false;
      session.exitCode = -1;
      session.exitedAt = new Date().toISOString();
      this._notify(session);
      if (options.signal?.aborted) throw options.signal.reason;
      return { exitCode: -1, stdout: "", stderr: "", truncated: false, timedOut: false };
    }

    const exitCode = scenario.kind === "fail" ? (scenario.exitCode ?? 1) : (scenario.exitCode ?? 0);
    const stdoutText = scenario.stdout ?? (exitCode === 0 ? "collected 2 tests\n2 passed in 0.04s\n" : "1 failed in 0.05s\n");
    const stderrText = scenario.stderr ?? "";
    finishFiles(exitCode, scenario.kind !== "missing_result");
    if (stdoutText) {
      session.stdout += stdoutText;
      emit("stdout", stdoutText);
    }
    if (stderrText) {
      session.stderr += stderrText;
      emit("stderr", stderrText);
    }
    session.running = false;
    session.exitCode = exitCode;
    session.exitedAt = new Date().toISOString();
    this._notify(session);
    return { exitCode, stdout: stdoutText, stderr: stderrText, truncated: false, timedOut: false };
  }
}

export function buildStoredZip(entryName: string, content: Uint8Array): Uint8Array {
  const nameBytes = new TextEncoder().encode(entryName);
  const crc = crc32(content);
  const local = new Uint8Array(30 + nameBytes.byteLength + content.byteLength);
  const lv = new DataView(local.buffer);
  lv.setUint32(0, 0x04034b50, true);
  lv.setUint16(4, 20, true);
  lv.setUint16(8, 0, true);
  lv.setUint32(14, crc, true);
  lv.setUint32(18, content.byteLength, true);
  lv.setUint32(22, content.byteLength, true);
  lv.setUint16(26, nameBytes.byteLength, true);
  local.set(nameBytes, 30);
  local.set(content, 30 + nameBytes.byteLength);

  const central = new Uint8Array(46 + nameBytes.byteLength);
  const cv = new DataView(central.buffer);
  cv.setUint32(0, 0x02014b50, true);
  cv.setUint16(4, 20, true);
  cv.setUint16(6, 20, true);
  cv.setUint16(10, 0, true);
  cv.setUint32(16, crc, true);
  cv.setUint32(20, content.byteLength, true);
  cv.setUint32(24, content.byteLength, true);
  cv.setUint16(28, nameBytes.byteLength, true);
  cv.setUint32(42, 0, true);
  central.set(nameBytes, 46);

  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, 1, true);
  ev.setUint16(10, 1, true);
  ev.setUint32(12, central.byteLength, true);
  ev.setUint32(16, local.byteLength, true);

  const zip = new Uint8Array(local.byteLength + central.byteLength + eocd.byteLength);
  zip.set(local, 0);
  zip.set(central, local.byteLength);
  zip.set(eocd, local.byteLength + central.byteLength);
  return zip;
}

export class FakeExecHandle implements ExecHandleLike {
  readonly #promise: Promise<ExecResult>;
  readonly #sessionName: Promise<string>;
  readonly #kill: (signal?: ExecSignal) => Promise<boolean>;
  readonly #detach: () => Promise<string>;

  private constructor(parts: {
    promise: Promise<ExecResult>;
    sessionName?: Promise<string>;
    kill?: (signal?: ExecSignal) => Promise<boolean>;
    detach?: () => Promise<string>;
  }) {
    this.#promise = parts.promise;
    this.#sessionName = parts.sessionName ?? Promise.reject(new ExecNotStartedError("ephemeral exec has no session"));
    this.#sessionName.catch(() => undefined);
    this.#kill = parts.kill ?? (() => Promise.resolve(false));
    this.#detach = parts.detach ?? (() => Promise.reject(new ExecNotStartedError("ephemeral exec cannot detach")));
  }

  static running(
    client: FakeRailwayClient,
    record: FakeSandboxRecord,
    session: FakeSession,
    scenario: FakeScenario,
    options: ExecOptions,
  ): FakeExecHandle {
    let killed = false;
    const emit = (stream: "stdout" | "stderr", text: string): void => {
      if (stream === "stdout") options.onStdout?.(text);
      else options.onStderr?.(text);
    };
    const abortPromise = new Promise<never>((_resolve, reject) => {
      options.signal?.addEventListener(
        "abort",
        () => {
          killed = true;
          setTimeout(() => {
            session.running = false;
            session.exitCode = -1;
            session.exitedAt = new Date().toISOString();
            client._notify(session);
            reject(options.signal?.reason);
          }, 10);
        },
        { once: true },
      );
    });
    const runPromise = client._runScenario(record, session, scenario, options, emit, () => killed);
    const promise = Promise.race([runPromise, abortPromise]).finally(() => {
      session.attached = false;
    });
    return new FakeExecHandle({
      promise,
      sessionName: Promise.resolve(session.name),
      kill: (signal: ExecSignal = "TERM"): Promise<boolean> => {
        killed = true;
        client.stats.killSignals.push(signal);
        if (signal === "KILL") {
          session.running = false;
          session.exitCode = -1;
          session.exitedAt = new Date().toISOString();
          client._notify(session);
        }
        return Promise.resolve(true);
      },
      detach: (): Promise<string> => {
        session.attached = false;
        return Promise.resolve(session.name);
      },
    });
  }

  static completed(result: ExecResult, options?: ExecOptions): FakeExecHandle {
    if (options?.signal?.aborted) {
      return new FakeExecHandle({ promise: Promise.reject(options.signal.reason) });
    }
    return new FakeExecHandle({ promise: Promise.resolve(result) });
  }

  static delayed(delayMs: number, produce: () => ExecResult, options?: ExecOptions): FakeExecHandle {
    const promise = new Promise<ExecResult>((resolve, reject) => {
      const timer = setTimeout(() => {
        options?.signal?.removeEventListener("abort", onAbort);
        if (options?.signal?.aborted) {
          reject(options.signal.reason);
          return;
        }
        resolve(produce());
      }, delayMs);
      const onAbort = (): void => {
        clearTimeout(timer);
        reject(options?.signal?.reason);
      };
      options?.signal?.addEventListener("abort", onAbort, { once: true });
    });
    return new FakeExecHandle({ promise });
  }

  static rejected(error: unknown): FakeExecHandle {
    return new FakeExecHandle({ promise: Promise.reject(error) });
  }

  static reattach(session: FakeSession, options: ExecOptions): FakeExecHandle {
    const startIndex = options.resumeFromLastRead ? session.readCursor : 0;
    const replay = session.stdout.slice(startIndex);
    session.readCursor = session.stdout.length;
    if (replay) options.onStdout?.(replay);
    const waitForExit = new Promise<ExecResult>((resolve, reject) => {
      const check = (): void => {
        if (!session.running) {
          resolve({
            exitCode: session.exitCode,
            stdout: session.stdout,
            stderr: session.stderr,
            truncated: false,
            timedOut: false,
          });
        } else {
          session.waiters.add(check);
        }
      };
      options.signal?.addEventListener("abort", () => reject(options.signal?.reason), { once: true });
      check();
    });
    session.attached = true;
    return new FakeExecHandle({
      promise: waitForExit,
      sessionName: Promise.resolve(session.name),
      kill: (signal: ExecSignal = "TERM"): Promise<boolean> => {
        if (signal === "KILL") {
          session.running = false;
          session.exitCode = -1;
          session.exitedAt = new Date().toISOString();
          for (const w of session.waiters) w();
          session.waiters.clear();
        }
        return Promise.resolve(true);
      },
    });
  }

  get sessionName(): Promise<string> {
    return this.#sessionName;
  }

  get [Symbol.toStringTag](): string {
    return "FakeExecHandle";
  }

  then<TResult1 = ExecResult, TResult2 = never>(
    onfulfilled?: ((value: ExecResult) => TResult1 | PromiseLike<TResult1>) | null,
    onrejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null,
  ): Promise<TResult1 | TResult2> {
    return this.#promise.then(onfulfilled, onrejected);
  }

  catch<TResult = never>(
    onrejected?: ((reason: unknown) => TResult | PromiseLike<TResult>) | null,
  ): Promise<ExecResult | TResult> {
    return this.#promise.catch(onrejected);
  }

  finally(onfinally?: (() => void) | null): Promise<ExecResult> {
    return this.#promise.finally(onfinally);
  }

  kill(signal?: ExecSignal): Promise<boolean> {
    return this.#kill(signal);
  }

  detach(): Promise<string> {
    return this.#detach();
  }
}

export class FakeSandboxHandle implements SandboxHandleLike {
  readonly #client: FakeRailwayClient;
  readonly #record: FakeSandboxRecord;

  constructor(client: FakeRailwayClient, record: FakeSandboxRecord) {
    this.#client = client;
    this.#record = record;
  }

  get id(): string {
    return this.#record.id;
  }
  get status(): SandboxStatus {
    return this.#record.status;
  }
  get image(): string | null {
    return this.#record.options.image;
  }
  get region(): string {
    return this.#record.options.region ?? "us-west1";
  }
  get networkIsolation(): NetworkIsolation {
    return this.#record.options.networkIsolation;
  }
  get failureReason(): string | null {
    return this.#record.status === "FAILED" ? "IMAGE_NOT_FOUND" : null;
  }

  refresh(): Promise<SandboxHandleLike> {
    return Promise.resolve(this);
  }
  heartbeat(): Promise<SandboxHandleLike> {
    return Promise.resolve(this);
  }
  destroy(): Promise<void> {
    return this.#client._destroy(this.#record);
  }

  sessions(): Promise<SandboxSessionInfo[] | null> {
    const list: SandboxSessionInfo[] = [...this.#record.sessions.values()].map((s) => ({
      name: s.name,
      kind: "EXEC",
      running: s.running,
      exitCode: s.exitCode,
      exitedAt: s.exitedAt,
      attached: s.attached,
      command: s.command,
      createdAt: s.createdAt,
    }));
    return Promise.resolve(list);
  }

  exec(command: string, options: ExecOptions = {}): ExecHandleLike {
    return this.#client._exec(this.#record, command, options);
  }

  reattach(sessionName: string, options: ExecOptions = {}): ExecHandleLike {
    return this.#client._reattach(this.#record, sessionName, options);
  }

  readFileText(path: string, range?: FileReadRange): Promise<string> {
    const file = this.#record.files.get(path);
    if (!file) return Promise.reject(new Error(`File not found: ${path}`));
    let bytes = file.data;
    if (range?.fromEnd && range.length !== undefined) {
      bytes = bytes.slice(Math.max(0, bytes.length - range.length));
    } else if (range?.offset !== undefined || range?.length !== undefined) {
      const start = range.offset ?? 0;
      bytes = bytes.slice(start, range.length !== undefined ? start + range.length : undefined);
    }
    return Promise.resolve(new TextDecoder().decode(bytes));
  }

  readFileStream(path: string, options?: { maxBytes?: number }): Promise<ReadableStream<Uint8Array>> {
    const file = this.#record.files.get(path);
    if (!file) return Promise.reject(new Error(`File not found: ${path}`));
    const data =
      options?.maxBytes !== undefined
        ? file.data.subarray(0, Math.max(0, Math.floor(options.maxBytes)) + 1)
        : file.data;
    return Promise.resolve(
      new ReadableStream<Uint8Array>({
        start(controller) {
          if (data.byteLength > 0) controller.enqueue(data);
          controller.close();
        },
      }),
    );
  }

  writeFile(path: string, data: string | Uint8Array, options?: { mode?: number }): Promise<void> {
    const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
    this.#record.files.set(path, {
      data: bytes,
      mode: options?.mode ?? 0o644,
      modTime: new Date().toISOString(),
    });
    return Promise.resolve();
  }

  listFiles(path: string): Promise<SandboxFileEntry[]> {
    const prefix = path.endsWith("/") ? path : `${path}/`;
    const entries: SandboxFileEntry[] = [];
    for (const [filePath, file] of this.#record.files) {
      if (filePath.startsWith(prefix) && !filePath.slice(prefix.length).includes("/")) {
        entries.push({
          name: filePath.slice(prefix.length),
          size: file.data.byteLength,
          mode: file.mode,
          isDir: false,
          modTime: file.modTime,
        });
      }
    }
    return Promise.resolve(entries);
  }

  statFile(path: string): Promise<SandboxFileEntry> {
    const file = this.#record.files.get(path);
    if (file) {
      return Promise.resolve({
        name: path.split("/").pop() ?? path,
        size: file.data.byteLength,
        mode: file.mode,
        isDir: false,
        modTime: file.modTime,
      });
    }
    const prefix = path.endsWith("/") ? path : `${path}/`;
    for (const [filePath, entry] of this.#record.files) {
      if (filePath.startsWith(prefix)) {
        return Promise.resolve({
          name: path.split("/").pop() ?? path,
          size: 0,
          mode: 0o40700,
          isDir: true,
          modTime: entry.modTime,
        });
      }
    }
    return Promise.reject(new Error(`File not found: ${path}`));
  }
}
