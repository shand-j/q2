#!/usr/bin/env node
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { PREFLIGHT_AND_POLICY_DEFS, runSpike01, runSpike02 } from "./probes/preflight-and-policy.js";
import { ISOLATION_AND_EGRESS_DEFS, runSpike03, runSpike04, runSpike05, runSpike06, runSpike07 } from "./probes/isolation-and-egress.js";
import { LIFECYCLE_AND_OUTPUT_DEFS, runSpike08, runSpike09, runSpike10 } from "./probes/lifecycle-and-output.js";
import { REPRODUCIBILITY_AND_CLEANUP_DEFS, runSpike11, runSpike12 } from "./probes/reproducibility-and-cleanup.js";
import { redactSecrets } from "./railway-api.js";
import { runPreflight } from "./preflight.js";
import { reconcileOrphans } from "./sandbox-helpers.js";
import { diffProtectedWebsite, inspectProtectedWebsite } from "./railway-api.js";
import { computeSuiteStatus } from "./suite-status.js";
import { EXIT_CODES, SPIKE_IDS } from "./types.js";
import type { AcceptanceId, CheckDefinition, CheckResult, ProbeContext, SpikeId, SuiteReport, SuiteStatus } from "./types.js";

const ALL_DEFS: CheckDefinition[] = [
  ...PREFLIGHT_AND_POLICY_DEFS,
  ...ISOLATION_AND_EGRESS_DEFS,
  ...LIFECYCLE_AND_OUTPUT_DEFS,
  ...REPRODUCIBILITY_AND_CLEANUP_DEFS,
];

const RUNNERS: Record<SpikeId, (ctx: ProbeContext) => Promise<CheckResult>> = {
  "SPIKE-01": runSpike01,
  "SPIKE-02": runSpike02,
  "SPIKE-03": runSpike03,
  "SPIKE-04": runSpike04,
  "SPIKE-05": runSpike05,
  "SPIKE-06": runSpike06,
  "SPIKE-07": runSpike07,
  "SPIKE-08": runSpike08,
  "SPIKE-09": runSpike09,
  "SPIKE-10": runSpike10,
  "SPIKE-11": runSpike11,
  "SPIKE-12": runSpike12,
};

const AT_IDS: AcceptanceId[] = ["AT-002-01", "AT-004-01", "AT-004-02", "AT-004-03", "AT-004-04", "AT-004-05"];

function buildAcceptanceMapping(checks: Record<SpikeId, CheckResult>): SuiteReport["acceptanceMapping"] {
  const mapping = {} as SuiteReport["acceptanceMapping"];
  for (const at of AT_IDS) {
    const related = ALL_DEFS.filter((d) => d.acceptanceTests.includes(at));
    const statuses = related.map((d) => checks[d.id].status);
    const status = statuses.includes("failed")
      ? "failed"
      : statuses.includes("blocked") || statuses.includes("not_run")
        ? "blocked"
        : "passed";
    mapping[at] = { status, spikeIds: related.map((d) => d.id) };
  }
  return mapping;
}

function blockedChecks(status: SuiteStatus, reasonCode: string, reason: string, checkStatus: "blocked" | "not_run" = "blocked"): Record<SpikeId, CheckResult> {
  const now = new Date().toISOString();
  const out = {} as Record<SpikeId, CheckResult>;
  for (const def of ALL_DEFS) {
    out[def.id] = {
      ...def,
      status: checkStatus,
      reasonCode,
      summary: `Live Railway check not executed: ${reason}`,
      startedAt: now,
      durationMs: 0,
      assertions: [],
    };
  }
  void status;
  return out;
}

interface CliArgs {
  command: string;
  jsonPath?: string;
  only?: Set<SpikeId>;
}

function parseArgs(argv: string[]): CliArgs {
  const command = argv[0] ?? "preflight";
  let jsonPath: string | undefined;
  let only: Set<SpikeId> | undefined;
  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--json" && argv[i + 1]) {
      jsonPath = argv[++i];
    } else if (arg === "--only" && argv[i + 1]) {
      const ids = argv[++i]!.split(",").map((s) => s.trim()) as SpikeId[];
      for (const id of ids) {
        if (!SPIKE_IDS.includes(id)) throw new Error(`Unknown spike id: ${id}`);
      }
      only = new Set(ids);
    } else if (arg === "--help" || arg === "-h") {
      commandHelp();
      process.exit(0);
    }
  }
  const parsed: CliArgs = { command };
  if (jsonPath !== undefined) parsed.jsonPath = jsonPath;
  if (only !== undefined) parsed.only = only;
  return parsed;
}

function commandHelp(): void {
  process.stderr.write(`Usage:
  node dist/cli.js preflight [--json <path>]
  node dist/cli.js probe [--only SPIKE-01,SPIKE-02,...] [--json <path>]
  node dist/cli.js list-checks

Exit codes:
  0   PASSED / ready (all 12 checks passed, zero orphans, protected site unchanged)
  1   FAILED (one or more checks failed, orphans remain, or protected site drifted)
  3   PARTIAL (--only subset passed, or one or more checks blocked/not_run)
  20  BLOCKED_MISSING_RAILWAY_CREDENTIALS
  21  BLOCKED_PROTECTED_ENVIRONMENT
  22  BLOCKED_PREFLIGHT
`);
}

function emit(report: SuiteReport, jsonPath?: string): void {
  const serialized = JSON.stringify(report, null, 2);
  if (jsonPath) {
    fs.mkdirSync(path.dirname(path.resolve(jsonPath)), { recursive: true });
    fs.writeFileSync(jsonPath, serialized + "\n", { mode: 0o600 });
  }
  process.stdout.write(serialized + "\n");
}

async function main(): Promise<number> {
  const args = parseArgs(process.argv.slice(2));
  if (args.command === "list-checks") {
    process.stdout.write(JSON.stringify(ALL_DEFS, null, 2) + "\n");
    return 0;
  }
  if (args.command !== "preflight" && args.command !== "probe") {
    commandHelp();
    return 1;
  }

  const startedAt = new Date().toISOString();
  const runId = randomUUID();
  const preflight = await runPreflight(process.env);

  if (!preflight.ok) {
    const report: SuiteReport = {
      schemaVersion: "1.0.0",
      trackingId: "RAILWAY-SPIKE",
      issue: "shand-j/q2#16",
      runId,
      startedAt,
      finishedAt: new Date().toISOString(),
      status: preflight.status,
      sdkVersion: "3.22.1",
      nodeVersion: process.version,
      target: {
        projectId: "802fca7b-64fb-4582-8f76-b8fb15181cfb",
        productionEnvironmentId: "a5695c0b-a63c-4b7b-bbae-b5c5e979e70f",
        ...(process.env.SPIKE_ENVIRONMENT_ID ? { environmentId: process.env.SPIKE_ENVIRONMENT_ID } : {}),
      },
      preflight: { ok: false, status: preflight.status, exitCode: preflight.exitCode, reason: preflight.reason, checks: preflight.checks },
      acceptanceMapping: buildAcceptanceMapping(blockedChecks(preflight.status, preflight.status, preflight.reason)),
      checks: blockedChecks(preflight.status, preflight.status, preflight.reason),
    };
    emit(report, args.jsonPath);
    return preflight.exitCode;
  }

  if (args.command === "preflight") {
    const report: SuiteReport = {
      schemaVersion: "1.0.0",
      trackingId: "RAILWAY-SPIKE",
      issue: "shand-j/q2#16",
      runId,
      startedAt,
      finishedAt: new Date().toISOString(),
      status: "PASSED",
      sdkVersion: "3.22.1",
      nodeVersion: process.version,
      target: {
        projectId: "802fca7b-64fb-4582-8f76-b8fb15181cfb",
        environmentId: preflight.config.environmentId,
        productionEnvironmentId: "a5695c0b-a63c-4b7b-bbae-b5c5e979e70f",
      },
      preflight: { ok: true, status: "READY", checks: preflight.checks },
      acceptanceMapping: buildAcceptanceMapping(blockedChecks("BLOCKED_PREFLIGHT", "PREFLIGHT_ONLY", "preflight-only invocation; live probes not requested")),
      checks: blockedChecks("BLOCKED_PREFLIGHT", "PREFLIGHT_ONLY", "preflight-only invocation; live probes not requested"),
    };
    report.checks["SPIKE-01"] = await runSpike01({
      client: preflight.connection,
      config: preflight.config,
      baseline: preflight.snapshot,
      runId,
      createdSandboxIds: new Set(),
      metrics: [],
    });
    report.acceptanceMapping = buildAcceptanceMapping(report.checks);
    emit(report, args.jsonPath);
    return report.checks["SPIKE-01"].status === "passed" ? 0 : 1;
  }

  const ctx: ProbeContext = {
    client: preflight.connection,
    config: preflight.config,
    baseline: preflight.snapshot,
    runId,
    createdSandboxIds: new Set(),
    metrics: [],
  };
  const baselineIds = new Set(preflight.snapshot.sandboxes.map((s) => String(s.id)));
  const checks = blockedChecks("BLOCKED_PREFLIGHT", "NOT_RUN", "not selected via --only", "not_run");
  const selected = ALL_DEFS.filter((d) => !args.only || args.only.has(d.id));
  const secrets = [preflight.connection.token, process.env.RAILWAY_API_TOKEN];

  try {
    for (const def of selected) {
      process.stderr.write(`[railway-spike] running ${def.id}: ${def.title}\n`);
      try {
        checks[def.id] = await RUNNERS[def.id](ctx);
      } catch (error) {
        checks[def.id] = {
          ...def,
          status: "failed",
          summary: redactSecrets(error instanceof Error ? error.message : String(error), secrets),
          startedAt: new Date().toISOString(),
          durationMs: 0,
          assertions: [],
          error: {
            name: error instanceof Error ? error.name : "Error",
            message: redactSecrets(error instanceof Error ? error.message : String(error), secrets),
          },
        };
      }
      process.stderr.write(`[railway-spike] ${def.id}: ${checks[def.id].status}\n`);
    }
  } finally {
    const orphanReport = await reconcileOrphans(ctx, baselineIds).catch((e: unknown) => ({
      sdkListedIds: [],
      paginatedIds: [],
      orphansDestroyed: [],
      remainingOrphans: [`reconcile-error: ${redactSecrets(e instanceof Error ? e.message : String(e), secrets)}`],
    }));
    const afterWebsite = await inspectProtectedWebsite(preflight.connection);
    const websiteDiff = diffProtectedWebsite(preflight.snapshot.protectedWebsite, afterWebsite);
    const anyFailed = selected.some((d) => checks[d.id].status === "failed");
    const suiteStatus = computeSuiteStatus(checks, {
      anySelectedFailed: anyFailed,
      remainingOrphans: orphanReport.remainingOrphans.length,
      websiteUnchanged: websiteDiff.unchanged,
    });

    const report: SuiteReport = {
      schemaVersion: "1.0.0",
      trackingId: "RAILWAY-SPIKE",
      issue: "shand-j/q2#16",
      runId,
      startedAt,
      finishedAt: new Date().toISOString(),
      status: suiteStatus,
      sdkVersion: "3.22.1",
      nodeVersion: process.version,
      target: {
        projectId: preflight.config.projectId,
        environmentId: preflight.config.environmentId,
        productionEnvironmentId: "a5695c0b-a63c-4b7b-bbae-b5c5e979e70f",
      },
      preflight: { ok: true, status: "READY", checks: preflight.checks },
      acceptanceMapping: buildAcceptanceMapping(checks),
      checks,
      postflight: {
        metrics: ctx.metrics,
        orphanReport,
        protectedWebsite: afterWebsite,
        protectedWebsiteDiff: websiteDiff,
      },
    };
    emit(report, args.jsonPath);
    if (suiteStatus === "PASSED") return EXIT_CODES.PASSED;
    if (suiteStatus === "PARTIAL") return EXIT_CODES.PARTIAL;
    return EXIT_CODES.FAILED;
  }
  return 1;
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    process.stderr.write(`fatal: ${error instanceof Error ? error.stack ?? error.message : String(error)}\n`);
    process.exitCode = 1;
  },
);
