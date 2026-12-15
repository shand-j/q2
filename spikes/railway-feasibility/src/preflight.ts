import { COGLABS } from "./constants.js";
import { captureEnvironmentSnapshot, connectionFromEnv, redactSecrets, resolveTargetScope } from "./railway-api.js";
import { EXIT_CODES } from "./types.js";
import type { EnvironmentSnapshot, RailwayConnection, ResolvedConfig, SuiteStatus } from "./types.js";

export interface PreflightSuccess {
  ok: true;
  status: "READY";
  exitCode: 0;
  connection: RailwayConnection;
  config: ResolvedConfig;
  snapshot: EnvironmentSnapshot;
  checks: Record<string, unknown>;
}

export interface PreflightBlocked {
  ok: false;
  status: Exclude<SuiteStatus, "PASSED" | "FAILED">;
  exitCode: number;
  reason: string;
  checks: Record<string, unknown>;
}

export type PreflightResult = PreflightSuccess | PreflightBlocked;

function positiveInt(value: string | undefined, fallback: number): number {
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : fallback;
}

export async function runPreflight(env: NodeJS.ProcessEnv = process.env): Promise<PreflightResult> {
  const connection = connectionFromEnv(env);
  const credentialChecks = {
    RAILWAY_TOKEN_present: Boolean(env.RAILWAY_TOKEN?.trim()),
    RAILWAY_API_TOKEN_present: Boolean(env.RAILWAY_API_TOKEN?.trim()),
    RAILWAY_ENVIRONMENT_ID_present: Boolean(env.RAILWAY_ENVIRONMENT_ID?.trim() || env.SPIKE_ENVIRONMENT_ID?.trim()),
    RAILWAY_PROJECT_ID_present: Boolean(env.RAILWAY_PROJECT_ID?.trim() || env.SPIKE_PROJECT_ID?.trim()),
  };

  if (!connection) {
    return {
      ok: false,
      status: "BLOCKED_MISSING_RAILWAY_CREDENTIALS",
      exitCode: EXIT_CODES.BLOCKED_MISSING_RAILWAY_CREDENTIALS,
      reason:
        "Neither RAILWAY_TOKEN (project/environment-scoped) nor RAILWAY_API_TOKEN is set. " +
        "Live Railway SPIKE-01..SPIKE-12 and AT-004-01..05 / AT-002-01 execution requires a project token with " +
        "sandbox create/exec/list/destroy scope on a dedicated synthetic validation environment in coglabs " +
        "(e.g. coglabs/q-agent-validation). Production environment a5695c0b-a63c-4b7b-bbae-b5c5e979e70f is refused.",
      checks: { credentials: credentialChecks },
    };
  }

  let scope: Awaited<ReturnType<typeof resolveTargetScope>>;
  try {
    scope = await resolveTargetScope(connection, env);
  } catch (error) {
    return {
      ok: false,
      status: "BLOCKED_PREFLIGHT",
      exitCode: EXIT_CODES.BLOCKED_PREFLIGHT,
      reason: redactSecrets(error instanceof Error ? error.message : String(error), [connection.token]),
      checks: { credentials: credentialChecks, authType: connection.authType, endpoint: connection.endpoint },
    };
  }

  if (scope.environmentId === COGLABS.productionEnvironmentId) {
    return {
      ok: false,
      status: "BLOCKED_PROTECTED_ENVIRONMENT",
      exitCode: EXIT_CODES.BLOCKED_PROTECTED_ENVIRONMENT,
      reason: `Refusing to run sandbox probes against protected production environment ${COGLABS.productionEnvironmentId}. Create/select a dedicated synthetic validation environment (e.g. ${COGLABS.recommendedValidationEnvironmentName}).`,
      checks: { credentials: credentialChecks, scope },
    };
  }

  let snapshot: EnvironmentSnapshot;
  try {
    snapshot = await captureEnvironmentSnapshot(connection, scope.projectId, scope.environmentId);
  } catch (error) {
    return {
      ok: false,
      status: "BLOCKED_PREFLIGHT",
      exitCode: EXIT_CODES.BLOCKED_PREFLIGHT,
      reason: redactSecrets(error instanceof Error ? error.message : String(error), [connection.token]),
      checks: { credentials: credentialChecks, scope },
    };
  }

  const tokenScopedToTarget =
    connection.authType === "project-token" && scope.tokenScopedEnvironmentId === scope.environmentId;
  const projectMatchesCoglabs = scope.projectId === COGLABS.projectId;
  if (!projectMatchesCoglabs && env.SPIKE_ALLOW_NON_COGLABS_PROJECT !== "1") {
    return {
      ok: false,
      status: "BLOCKED_PREFLIGHT",
      exitCode: EXIT_CODES.BLOCKED_PREFLIGHT,
      reason: `Resolved project ${scope.projectId} is not authorized coglabs project ${COGLABS.projectId}.`,
      checks: { credentials: credentialChecks, scope },
    };
  }

  const websiteBaselineVerified =
    snapshot.protectedWebsite.ok ||
    (tokenScopedToTarget && snapshot.protectedWebsite.error !== undefined);
  if (!websiteBaselineVerified) {
    return {
      ok: false,
      status: "BLOCKED_PREFLIGHT",
      exitCode: EXIT_CODES.BLOCKED_PREFLIGHT,
      reason:
        "Cannot verify protected website baseline deployment 51b00279-b6f8-407f-9d59-3282afbda4e7: " +
        (snapshot.protectedWebsite.error ?? "baseline deployment mismatch"),
      checks: { credentials: credentialChecks, scope, protectedWebsite: snapshot.protectedWebsite },
    };
  }

  const concurrencyCap = positiveInt(env.SPIKE_WORKSPACE_SANDBOX_CAP, 5);
  const queueConcurrency = Math.max(1, Math.min(positiveInt(env.SPIKE_QUEUE_CONCURRENCY, 2), concurrencyCap - 1));

  const config: ResolvedConfig = {
    projectId: scope.projectId,
    environmentId: scope.environmentId,
    ...(scope.environmentName !== undefined ? { environmentName: scope.environmentName } : {}),
    ...(env.SPIKE_REGION?.trim() ? { region: env.SPIKE_REGION.trim() } : {}),
    workspaceConcurrencyCap: concurrencyCap,
    queueConcurrency,
    idleTimeoutMinutes: positiveInt(env.SPIKE_IDLE_TIMEOUT_MINUTES, 10),
    allowPrivateNetworkProbe: env.SPIKE_ALLOW_PRIVATE_PROBE === "1",
  };

  return {
    ok: true,
    status: "READY",
    exitCode: EXIT_CODES.PASSED,
    connection,
    config,
    snapshot,
    checks: {
      credentials: credentialChecks,
      authType: connection.authType,
      endpoint: connection.endpoint,
      scope: {
        projectId: scope.projectId,
        environmentId: scope.environmentId,
        environmentName: scope.environmentName ?? null,
        tokenScopedToTarget,
        productionEnvironmentRefused: scope.environmentId !== COGLABS.productionEnvironmentId,
      },
      inventory: {
        existingSandboxCount: snapshot.sandboxes.length,
        existingCheckpointCount: snapshot.checkpoints.length,
        serviceCount: snapshot.services.length,
        warnings: snapshot.warnings,
      },
      protectedWebsite: snapshot.protectedWebsite,
      concurrency: { workspaceCap: concurrencyCap, queueConcurrency },
    },
  };
}
