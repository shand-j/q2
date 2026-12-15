import fs from "node:fs";
import { Sandbox } from "railway";
import type { CreateOptions, ExecOptions, ExecResult, SandboxNetworkIsolation, SandboxResources } from "railway";
import { renderEgressRuleset, runnerAssetPaths } from "./egress.js";
import type { EgressPolicy, RenderedEgress } from "./egress.js";
import { listAllSandboxesPaginated } from "./railway-api.js";
import type { ProbeContext, SpikeId } from "./types.js";

export interface HardenedSandbox {
  sandbox: Sandbox;
  createMs: number;
  rendered: RenderedEgress;
}

export interface HardenedExecResult {
  exitCode: number | null;
  timedOut: boolean;
  truncated: boolean;
  durationMs: number;
  stdout: string;
  stderr: string;
  fullStdoutBytes: number;
  fullStderrBytes: number;
  result: Record<string, unknown>;
  isolation: Record<string, unknown>;
  raw: ExecResult;
}

export function sdkAuth(ctx: ProbeContext): { token: string; authType: "project-token" | "bearer"; endpoint: string; environmentId: string } {
  return {
    token: ctx.client.token,
    authType: ctx.client.authType,
    endpoint: ctx.client.endpoint,
    environmentId: ctx.config.environmentId,
  };
}

export function defaultEgressPolicy(extraAllowedV4: string[] = []): EgressPolicy {
  return {
    allowedTcp: [
      { host: "registry-1.docker.io", port: 443 },
      { host: "auth.docker.io", port: 443 },
      { host: "pypi.org", port: 443 },
      { host: "files.pythonhosted.org", port: 443 },
      { host: "registry.npmjs.org", port: 443 },
    ],
    deniedControlHosts: [
      "backboard.railway.com",
      "railway.com",
      "www.railway.com",
      "api.railway.app",
      "ssh.railway.com",
    ],
    pinHosts: true,
    extraAllowedV4,
  };
}

export async function createHardenedSandbox(
  ctx: ProbeContext,
  checkId: SpikeId,
  opts: {
    image: string;
    networkIsolation?: SandboxNetworkIsolation;
    resources?: SandboxResources;
    idleTimeoutMinutes?: number;
    env?: Record<string, string>;
    egress?: EgressPolicy;
    region?: string;
  },
): Promise<HardenedSandbox> {
  const assets = runnerAssetPaths();
  const rendered = await renderEgressRuleset(assets.template, opts.egress ?? defaultEgressPolicy());
  const auth = sdkAuth(ctx);
  const createOpts: CreateOptions = {
    ...auth,
    image: opts.image,
    networkIsolation: opts.networkIsolation ?? "ISOLATED",
    idleTimeoutMinutes: opts.idleTimeoutMinutes ?? ctx.config.idleTimeoutMinutes,
    ...(opts.resources ? { resources: opts.resources } : {}),
    ...(opts.env ? { env: opts.env } : {}),
    ...(opts.region ?? ctx.config.region ? { region: opts.region ?? ctx.config.region! } : {}),
  };

  const start = performance.now();
  const sandbox = await Sandbox.create(createOpts);
  const createMs = Math.round(performance.now() - start);
  ctx.createdSandboxIds.add(sandbox.id);
  ctx.metrics.push({
    checkId,
    operation: "sandbox.create",
    sandboxId: sandbox.id,
    durationMs: createMs,
    networkMode: sandbox.networkIsolation,
    image: opts.image,
    ...(opts.resources?.cpu !== undefined ? { cpu: opts.resources.cpu } : {}),
    ...(opts.resources?.memoryGB !== undefined ? { memoryGB: opts.resources.memoryGB } : {}),
  });

  await sandbox.files.write("/run/qaas/bootstrap-runner.sh", fs.readFileSync(assets.bootstrap, "utf8"), { mode: 0o755 });
  await sandbox.files.write("/run/qaas/run-bounded.sh", fs.readFileSync(assets.bounded, "utf8"), { mode: 0o755 });
  await sandbox.files.write("/run/qaas/egress.nft", rendered.ruleset, { mode: 0o600 });
  await sandbox.files.write("/run/qaas/hosts.pin", rendered.hostsFile, { mode: 0o644 });

  return { sandbox, createMs, rendered };
}

export async function execHardened(
  sandbox: Sandbox,
  argv: string[],
  opts: {
    timeoutSec?: number;
    killAfterSec?: number;
    maxOutputBytes?: number;
    env?: Record<string, string>;
    exec?: ExecOptions;
  } = {},
): Promise<HardenedExecResult> {
  const qaasEnv: Record<string, string> = {
    QAAS_TIMEOUT_SEC: String(opts.timeoutSec ?? 60),
    QAAS_KILL_AFTER_SEC: String(opts.killAfterSec ?? 5),
    QAAS_MAX_OUTPUT_BYTES: String(opts.maxOutputBytes ?? 65_536),
    QAAS_HOSTS_PIN_FILE: "/run/qaas/hosts.pin",
    ...(opts.env ?? {}),
  };
  const quoted = argv.map(shellQuote).join(" ");
  const command = `sh /run/qaas/bootstrap-runner.sh sh /run/qaas/run-bounded.sh ${quoted}`;
  const start = performance.now();
  const raw = await sandbox.exec(command, {
    timeoutSec: (opts.timeoutSec ?? 60) + (opts.killAfterSec ?? 5) + 15,
    maxOutputBytes: opts.maxOutputBytes ?? 65_536,
    env: qaasEnv,
    ...(opts.exec ?? {}),
  });
  const durationMs = Math.round(performance.now() - start);

  const resultText = await sandbox.files.read("/run/qaas/out/result.json");
  const result = JSON.parse(resultText) as Record<string, unknown>;
  const isolation = JSON.parse(await sandbox.files.read("/run/qaas/isolation.json")) as Record<string, unknown>;
  const stdout = await sandbox.files.read("/run/qaas/out/stdout.captured");
  const stderr = await sandbox.files.read("/run/qaas/out/stderr.captured");
  const stdoutStat = await sandbox.files.stat("/run/qaas/out/stdout.full");
  const stderrStat = await sandbox.files.stat("/run/qaas/out/stderr.full");

  return {
    exitCode: typeof result.exitCode === "number" ? result.exitCode : raw.exitCode,
    timedOut: result.timedOut === true,
    truncated: result.truncated === true,
    durationMs,
    stdout,
    stderr,
    fullStdoutBytes: stdoutStat.size,
    fullStderrBytes: stderrStat.size,
    result,
    isolation,
    raw,
  };
}

export async function destroyTracked(
  ctx: ProbeContext,
  checkId: SpikeId,
  sandbox: Sandbox,
  operation = "sandbox.destroy",
): Promise<number> {
  const start = performance.now();
  await sandbox.destroy();
  const durationMs = Math.round(performance.now() - start);
  ctx.metrics.push({
    checkId,
    operation,
    sandboxId: sandbox.id,
    durationMs,
    networkMode: sandbox.networkIsolation,
  });
  return durationMs;
}

export async function reconcileOrphans(
  ctx: ProbeContext,
  baselineIds: ReadonlySet<string>,
): Promise<{ sdkListedIds: string[]; paginatedIds: string[]; orphansDestroyed: string[]; remainingOrphans: string[] }> {
  const auth = sdkAuth(ctx);
  const sdkListed = await Sandbox.list({ ...auth, first: 100 });
  const paginated = await listAllSandboxesPaginated(ctx.client, ctx.config.environmentId);
  const activeStates = new Set(["CREATING", "RUNNING", "DESTROYING", "FAILED"]);
  const current = paginated.filter((s) => typeof s.id === "string" && !baselineIds.has(s.id) && activeStates.has(String(s.status)));
  const orphansDestroyed: string[] = [];
  for (const info of current) {
    const id = String(info.id);
    if (!ctx.createdSandboxIds.has(id)) continue;
    try {
      const sb = await Sandbox.connect(id, auth);
      await sb.destroy();
      orphansDestroyed.push(id);
    } catch {
      // Already destroying/destroyed.
    }
  }
  const after = await listAllSandboxesPaginated(ctx.client, ctx.config.environmentId);
  const remainingOrphans = after
    .filter((s) => typeof s.id === "string" && !baselineIds.has(s.id) && (s.status === "RUNNING" || s.status === "CREATING"))
    .map((s) => String(s.id));

  return {
    sdkListedIds: sdkListed.map((s) => s.id),
    paginatedIds: paginated.map((s) => String(s.id)),
    orphansDestroyed,
    remainingOrphans,
  };
}

export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}
