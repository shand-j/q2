import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { isBlockedIpv4OrMetadata, isForbiddenControlOrMetadataHost } from "./egress.js";
import { BrokerError } from "./errors.js";
import { isIP } from "node:net";
import type { FakeScenario } from "./railway/fake-client.js";

export const IDENTIFIER_PATTERN =
  /^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-7][0-9A-HJKMNP-TV-Z]{25})$/;

export interface ApprovedTarget {
  host: string;
  ports: number[];
  allow_load: boolean;
  allow_security: boolean;
  allow_private_network: boolean;
}

export interface BrokerConfig {
  instanceId: string;
  serviceToken: string;
  host: string;
  port: number;
  productionMode: boolean;
  railwayMode: "railway" | "fake";
  railwayToken: string | undefined;
  railwayAuthType: "project-token" | "bearer";
  railwayEnvironmentId: string | undefined;
  railwayEndpoint: string;
  profileDir: string;
  signingKeysPath: string;
  allowSyntheticTestKeys: boolean;
  maxConcurrency: number;
  railwaySandboxCap: number;
  capHeadroom: number;
  maxInstanceConcurrency: number;
  maxSourceConcurrency: number;
  maxBrowsers: number;
  maxLoadGenerators: number;
  maxFuzzers: number;
  maxTargetConcurrency: number;
  idleTimeoutMinutes: number;
  dnsResolver: string;
  statePath: string | undefined;
  stateRequireDedicatedMount: boolean;
  stateLockStaleMs: number;
  stateHeartbeatMs: number;
  approvedTargets: ApprovedTarget[];
  allowPrivateNetwork: boolean;
  defaultRegion: string | undefined;
  killGraceMs: number;
  execSettleTimeoutMs?: number;
  readinessTimeoutMs?: number;
  openIntentGraceMs?: number;
  destroyTimeoutMs: number;
  filesTimeoutMs: number;
  artifactMaxBytes: number;
  stagedMaxTotalBytes: number;
  stagedMinFreeBytes: number;
  stagedRetentionSec: number;
  logMaxChunks: number;
  fakeScenarios?: FakeScenario[];
}

function parseIntEnv(
  env: Record<string, string | undefined>,
  name: string,
  defaultValue: number,
  min: number,
  max: number,
): number {
  const raw = env[name];
  if (raw === undefined || raw.trim() === "") {
    return defaultValue;
  }
  if (!/^[0-9]+$/.test(raw.trim())) {
    throw new BrokerError("VALIDATION_FAILED", `${name} must be an integer in [${min}, ${max}]`);
  }
  const value = Number(raw.trim());
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new BrokerError("VALIDATION_FAILED", `${name} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function parseBoolEnv(
  env: Record<string, string | undefined>,
  name: string,
): boolean | undefined {
  const raw = env[name]?.trim().toLowerCase();
  if (raw === undefined || raw === "") {
    return undefined;
  }
  if (raw === "true" || raw === "1" || raw === "yes") return true;
  if (raw === "false" || raw === "0" || raw === "no") return false;
  throw new BrokerError("VALIDATION_FAILED", `${name} must be true or false`);
}

function optionalNonEmpty(env: Record<string, string | undefined>, name: string): string | undefined {
  const raw = env[name];
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function brokerPackageRoot(): string {
  let dir = path.dirname(fileURLToPath(import.meta.url));
  for (let depth = 0; depth < 6; depth += 1) {
    if (existsSync(path.join(dir, "package.json")) && existsSync(path.join(dir, "tsconfig.json"))) {
      return dir;
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return path.resolve(process.cwd(), "services/sandbox-broker");
}

export function resolveDefaultProfileDir(isFakeMode: boolean): string {
  const root = brokerPackageRoot();
  const prodDir = path.join(root, "profiles", "runners", "v1");
  if (!isFakeMode) {
    return prodDir;
  }
  return path.join(root, "test", "fixtures", "profiles");
}

export function resolveDefaultSyntheticKeyringPath(): string {
  return path.join(brokerPackageRoot(), "test", "fixtures", "signing-keys.synthetic.json");
}

export function parseApprovedTargets(raw: string | undefined): ApprovedTarget[] {
  if (!raw || raw.trim() === "") {
    return [];
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new BrokerError("VALIDATION_FAILED", "BROKER_APPROVED_TARGETS_JSON must be valid JSON", {
      cause: error,
    });
  }
  if (!Array.isArray(parsed) || parsed.length > 64) {
    throw new BrokerError("VALIDATION_FAILED", "BROKER_APPROVED_TARGETS_JSON must be an array of at most 64 targets");
  }
  return parsed.map((entry, index) => {
    const obj: Record<string, unknown> =
      typeof entry === "string" ? { host: entry } : (entry as Record<string, unknown>);
    if (typeof obj !== "object" || obj === null || Array.isArray(obj)) {
      throw new BrokerError("VALIDATION_FAILED", `Approved target ${index} must be a string or object`);
    }
    const allowed = new Set(["host", "ports", "allow_load", "allow_security", "allow_private_network"]);
    for (const key of Object.keys(obj)) {
      if (!allowed.has(key)) {
        throw new BrokerError("VALIDATION_FAILED", `Approved target ${index} has unknown field '${key}'`);
      }
    }
    if (typeof obj["host"] !== "string") {
      throw new BrokerError("VALIDATION_FAILED", `Approved target ${index} requires a host string`);
    }
    const host = obj["host"].trim().toLowerCase().replace(/\.$/, "");
    if (
      !/^[a-z0-9][a-z0-9.-]*$/.test(host) ||
      isIP(host) !== 0 ||
      isForbiddenControlOrMetadataHost(host)
    ) {
      throw new BrokerError(
        "UNAPPROVED_TARGET",
        `Approved target host '${host}' must be a non-metadata, non-control DNS hostname`,
      );
    }
    const rawPorts = obj["ports"] ?? [443];
    if (!Array.isArray(rawPorts) || rawPorts.length === 0 || rawPorts.length > 16) {
      throw new BrokerError("VALIDATION_FAILED", `Approved target ${host} ports must be a non-empty array`);
    }
    const ports = rawPorts.map((p) => {
      if (typeof p !== "number" || !Number.isInteger(p) || p < 1 || p > 65535) {
        throw new BrokerError("VALIDATION_FAILED", `Approved target ${host} has invalid port`);
      }
      return p;
    });
    for (const flag of ["allow_load", "allow_security", "allow_private_network"] as const) {
      if (obj[flag] !== undefined && typeof obj[flag] !== "boolean") {
        throw new BrokerError("VALIDATION_FAILED", `Approved target ${host} ${flag} must be a boolean`);
      }
    }
    return {
      host,
      ports: [...new Set(ports)].sort((a, b) => a - b),
      allow_load: obj["allow_load"] === true,
      allow_security: obj["allow_security"] === true,
      allow_private_network: obj["allow_private_network"] === true,
    };
  });
}

export function loadConfig(env: Record<string, string | undefined> = process.env): BrokerConfig {
  const productionMode = env["NODE_ENV"]?.trim().toLowerCase() === "production";
  const instanceId = optionalNonEmpty(env, "BROKER_INSTANCE_ID");
  if (!instanceId || !IDENTIFIER_PATTERN.test(instanceId)) {
    throw new BrokerError("VALIDATION_FAILED", "BROKER_INSTANCE_ID must be a valid UUID or ULID");
  }
  const serviceToken = env["BROKER_SERVICE_TOKEN"];
  if (!serviceToken || serviceToken.trim().length < 24 || serviceToken.length > 512) {
    throw new BrokerError("VALIDATION_FAILED", "BROKER_SERVICE_TOKEN must be 24..512 characters");
  }
  if (parseBoolEnv(env, "BROKER_AGENT_AUTHORING") === true) {
    throw new BrokerError("POLICY_REJECTED", "agent_authoring is disabled in M0/M1");
  }

  const rawMode = env["BROKER_RAILWAY_MODE"]?.trim() || "railway";
  if (rawMode !== "railway" && rawMode !== "fake") {
    throw new BrokerError("VALIDATION_FAILED", "BROKER_RAILWAY_MODE must be 'railway' or 'fake'");
  }
  if (productionMode && rawMode === "fake") {
    throw new BrokerError(
      "VALIDATION_FAILED",
      "BROKER_RAILWAY_MODE=fake is forbidden when NODE_ENV=production",
    );
  }
  const isFakeMode = rawMode === "fake";
  const strictMode = !isFakeMode || productionMode;

  const allowSyntheticOverride = parseBoolEnv(env, "BROKER_ALLOW_SYNTHETIC_TEST_KEYS");
  if (strictMode && allowSyntheticOverride === true) {
    throw new BrokerError(
      "PROFILE_SIGNATURE_INVALID",
      "BROKER_ALLOW_SYNTHETIC_TEST_KEYS=true is forbidden in railway/production mode",
    );
  }
  const allowSyntheticTestKeys = isFakeMode && !productionMode && allowSyntheticOverride !== false;

  const railwayToken = optionalNonEmpty(env, "RAILWAY_TOKEN") ?? optionalNonEmpty(env, "RAILWAY_API_TOKEN");
  const explicitAuth = env["RAILWAY_AUTH_TYPE"]?.trim();
  if (explicitAuth !== undefined && explicitAuth !== "" && explicitAuth !== "project-token" && explicitAuth !== "bearer") {
    throw new BrokerError("VALIDATION_FAILED", "RAILWAY_AUTH_TYPE must be 'project-token' or 'bearer'");
  }
  const railwayAuthType =
    explicitAuth === "project-token" || explicitAuth === "bearer"
      ? explicitAuth
      : optionalNonEmpty(env, "RAILWAY_TOKEN")
        ? "project-token"
        : "bearer";
  const railwayEnvironmentId = optionalNonEmpty(env, "RAILWAY_ENVIRONMENT_ID");
  if (!isFakeMode) {
    if (!railwayToken) {
      throw new BrokerError(
        "VALIDATION_FAILED",
        "RAILWAY_TOKEN (project token) or RAILWAY_API_TOKEN is required when BROKER_RAILWAY_MODE=railway",
      );
    }
    if (railwayAuthType === "bearer" && !railwayEnvironmentId) {
      throw new BrokerError(
        "VALIDATION_FAILED",
        "RAILWAY_ENVIRONMENT_ID is required when using a bearer Railway API token",
      );
    }
  }

  const rawSigningKeysPath = env["BROKER_SIGNING_KEYS_PATH"];
  let signingKeysPath: string;
  if (strictMode) {
    if (!rawSigningKeysPath || rawSigningKeysPath.trim() === "") {
      throw new BrokerError(
        "VALIDATION_FAILED",
        "BROKER_SIGNING_KEYS_PATH is required in railway/production mode; synthetic default keyrings are forbidden",
      );
    }
    signingKeysPath = path.resolve(rawSigningKeysPath.trim());
    if (/synthetic|test[-_]?only/i.test(path.basename(signingKeysPath))) {
      throw new BrokerError(
        "PROFILE_SIGNATURE_INVALID",
        "Synthetic or test-only signing keyring paths are forbidden in railway/production mode",
      );
    }
  } else {
    signingKeysPath = rawSigningKeysPath?.trim()
      ? path.resolve(rawSigningKeysPath.trim())
      : resolveDefaultSyntheticKeyringPath();
  }

  const rawStatePath = env["BROKER_STATE_PATH"];
  if (strictMode && (!rawStatePath || rawStatePath.trim() === "")) {
    throw new BrokerError(
      "VALIDATION_FAILED",
      "BROKER_STATE_PATH is required in railway/production mode for durable execution and idempotency state",
    );
  }
  const statePath = rawStatePath?.trim() ? path.resolve(rawStatePath.trim()) : undefined;

  const requireMountOverride = parseBoolEnv(env, "BROKER_STATE_REQUIRE_MOUNT");
  if (strictMode && requireMountOverride === false) {
    throw new BrokerError(
      "VALIDATION_FAILED",
      "BROKER_STATE_REQUIRE_MOUNT=false is forbidden in railway/production mode",
    );
  }
  const stateRequireDedicatedMount = strictMode ? true : requireMountOverride === true;

  const rawApprovedTargets = env["BROKER_APPROVED_TARGETS_JSON"];
  if (strictMode && (!rawApprovedTargets || rawApprovedTargets.trim() === "")) {
    throw new BrokerError(
      "VALIDATION_FAILED",
      "BROKER_APPROVED_TARGETS_JSON is required in railway/production mode; synthetic or empty defaults are forbidden",
    );
  }
  const approvedTargets = parseApprovedTargets(rawApprovedTargets);
  if (strictMode && approvedTargets.length === 0) {
    throw new BrokerError(
      "VALIDATION_FAILED",
      "BROKER_APPROVED_TARGETS_JSON must contain at least 1 target in railway/production mode (1..64 entries)",
    );
  }

  const railwaySandboxCap = parseIntEnv(env, "RAILWAY_SANDBOX_CAP", 50, 1, 1000);
  const capHeadroom = parseIntEnv(env, "BROKER_CAP_HEADROOM", 2, 0, 100);
  if (strictMode && capHeadroom < 1) {
    throw new BrokerError(
      "VALIDATION_FAILED",
      "BROKER_CAP_HEADROOM must be >= 1 in railway/production mode to stay below Railway workspace caps",
    );
  }

  const dnsResolver = env["BROKER_DNS_RESOLVER"]?.trim() || "1.1.1.1";
  if (isIP(dnsResolver) !== 4 || isBlockedIpv4OrMetadata(dnsResolver)) {
    throw new BrokerError("VALIDATION_FAILED", "BROKER_DNS_RESOLVER must be a public IPv4 resolver");
  }

  const railwayEndpoint =
    optionalNonEmpty(env, "RAILWAY_GRAPHQL_ENDPOINT") ?? "https://backboard.railway.com/graphql/v2";
  const endpointUrl = new URL(railwayEndpoint);
  if (endpointUrl.protocol !== "https:" && !(isFakeMode && endpointUrl.protocol === "http:")) {
    throw new BrokerError("VALIDATION_FAILED", "RAILWAY_GRAPHQL_ENDPOINT must use https://");
  }

  return {
    instanceId,
    serviceToken,
    host: env["BROKER_HOST"]?.trim() || "0.0.0.0",
    port: parseIntEnv(env, "BROKER_PORT", 8080, 0, 65535),
    productionMode,
    railwayMode: rawMode,
    railwayToken,
    railwayAuthType,
    railwayEnvironmentId,
    railwayEndpoint,
    profileDir: path.resolve(env["BROKER_PROFILE_DIR"]?.trim() || resolveDefaultProfileDir(isFakeMode)),
    signingKeysPath,
    allowSyntheticTestKeys,
    maxConcurrency: parseIntEnv(env, "BROKER_MAX_CONCURRENCY", 8, 1, 128),
    railwaySandboxCap,
    capHeadroom,
    maxInstanceConcurrency: parseIntEnv(env, "BROKER_MAX_INSTANCE_CONCURRENCY", 8, 1, 128),
    maxSourceConcurrency: parseIntEnv(env, "BROKER_MAX_SOURCE_CONCURRENCY", 4, 1, 128),
    maxBrowsers: parseIntEnv(env, "BROKER_MAX_BROWSERS", 8, 1, 256),
    maxLoadGenerators: parseIntEnv(env, "BROKER_MAX_LOAD_GENERATORS", 4, 1, 128),
    maxFuzzers: parseIntEnv(env, "BROKER_MAX_FUZZERS", 2, 1, 64),
    maxTargetConcurrency: parseIntEnv(env, "BROKER_MAX_TARGET_CONCURRENCY", 16, 1, 64),
    idleTimeoutMinutes: parseIntEnv(env, "BROKER_IDLE_TIMEOUT_MINUTES", 15, 1, 1440),
    dnsResolver,
    statePath,
    stateRequireDedicatedMount,
    stateLockStaleMs: parseIntEnv(env, "BROKER_STATE_LOCK_STALE_MS", 30000, 1000, 600000),
    stateHeartbeatMs: parseIntEnv(env, "BROKER_STATE_HEARTBEAT_MS", 5000, 250, 60000),
    approvedTargets,
    allowPrivateNetwork: parseBoolEnv(env, "BROKER_ALLOW_PRIVATE_NETWORK") === true,
    defaultRegion: optionalNonEmpty(env, "BROKER_DEFAULT_REGION"),
    killGraceMs: parseIntEnv(env, "BROKER_KILL_GRACE_MS", 5000, 50, 60000),
    ...(env["BROKER_EXEC_SETTLE_TIMEOUT_MS"]?.trim()
      ? { execSettleTimeoutMs: parseIntEnv(env, "BROKER_EXEC_SETTLE_TIMEOUT_MS", 5000, 50, 120000) }
      : {}),
    readinessTimeoutMs: parseIntEnv(env, "BROKER_READINESS_TIMEOUT_MS", 300_000, 1000, 900_000),
    openIntentGraceMs: parseIntEnv(env, "BROKER_OPEN_INTENT_GRACE_MS", 30_000, 0, 600_000),
    destroyTimeoutMs: parseIntEnv(env, "BROKER_DESTROY_TIMEOUT_MS", 15000, 500, 120000),
    filesTimeoutMs: parseIntEnv(env, "BROKER_FILES_TIMEOUT_MS", 30000, 500, 300000),
    artifactMaxBytes: parseIntEnv(env, "BROKER_ARTIFACT_MAX_BYTES", 64 * 1024 * 1024, 1024, 1024 * 1024 * 1024),
    stagedMaxTotalBytes: parseIntEnv(env, "BROKER_STAGED_MAX_TOTAL_BYTES", 268435456, 1, 1024 * 1024 * 1024 * 1024),
    stagedMinFreeBytes: parseIntEnv(env, "BROKER_STAGED_MIN_FREE_BYTES", 67108864, 1048576, 1024 * 1024 * 1024 * 1024),
    stagedRetentionSec: parseIntEnv(env, "BROKER_STAGED_RETENTION_SEC", 86400, 1, 30 * 24 * 3600),
    logMaxChunks: parseIntEnv(env, "BROKER_LOG_MAX_CHUNKS", 4000, 16, 100000),
    ...(isFakeMode && !productionMode && env["BROKER_FAKE_SCENARIOS_JSON"]
      ? { fakeScenarios: parseFakeScenarios(env["BROKER_FAKE_SCENARIOS_JSON"]) }
      : {}),
  };
}

function parseFakeScenarios(raw: string): FakeScenario[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new BrokerError("VALIDATION_FAILED", "BROKER_FAKE_SCENARIOS_JSON must be valid JSON", { cause: error });
  }
  if (!Array.isArray(parsed) || parsed.length > 256) {
    throw new BrokerError("VALIDATION_FAILED", "BROKER_FAKE_SCENARIOS_JSON must be an array of at most 256 scenarios");
  }
  const kinds = new Set([
    "pass",
    "fail",
    "timeout",
    "missing_result",
    "missing_shard_result",
    "root_escape",
    "blocked_egress_probe",
    "disconnect_then_pass",
    "disconnect_missing_result",
    "bootstrap_failure",
  ]);
  return parsed.map((entry, idx) => {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new BrokerError("VALIDATION_FAILED", `fake scenario ${idx} must be an object`);
    }
    const rec = entry as Record<string, unknown>;
    if (typeof rec["kind"] !== "string" || !kinds.has(rec["kind"])) {
      throw new BrokerError("VALIDATION_FAILED", `fake scenario ${idx} has unsupported kind`);
    }
    return structuredClone(rec) as unknown as FakeScenario;
  });
}

export function effectiveConcurrencyLimit(config: BrokerConfig): number {
  const providerBudget = config.railwaySandboxCap - config.capHeadroom;
  const limit = Math.min(config.maxConcurrency, providerBudget, config.maxInstanceConcurrency);
  if (limit < 1 || limit >= config.railwaySandboxCap) {
    throw new BrokerError(
      "VALIDATION_FAILED",
      "Effective broker concurrency must be >= 1 and strictly below RAILWAY_SANDBOX_CAP",
    );
  }
  return limit;
}
