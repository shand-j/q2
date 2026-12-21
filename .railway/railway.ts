import {
  bucket,
  defineRailway,
  github,
  group,
  image,
  postgres,
  preserve,
  project,
  ref,
  service,
  volume,
} from "railway/iac";
import type {
  BucketNode,
  BucketRegion,
  ProjectDefinition,
  RailwayContext,
  SourceConfig,
  VariableValue,
} from "railway/iac";

export const BLUEPRINT_VERSION = "1.0.0";
export const MANAGED_BY = "qaas-blueprint";
export const OWNERSHIP_LABEL = "x-qaas-instance-id";
export const LOGICAL_DATABASES = [
  "qaas_app",
  "qaas_evidence",
  "temporal",
  "temporal_visibility",
] as const;

export type LogicalDatabase = (typeof LOGICAL_DATABASES)[number];

export const M0_M1_DISABLED_FLAGS = {
  AGENT_AUTHORING: "false",
  EVENT_ACTIVATION: "false",
  INGESTION: "false",
} as const;

export const DEFAULT_PLATFORM_IMAGES = {
  controlApiImage:
    "ghcr.io/shand-j/q2/control-api@sha256:14d8f7c0cde020cca9cf252635c1dbfb9fdf69eebb961be6b8055efc6db15c00",
  workflowWorkerImage:
    "ghcr.io/shand-j/q2/workflow-worker@sha256:0ac4634a23a28d9d44d222ae30b6eae7d6e548f6f0c6b116d8dbbbad18148ceb",
  sandboxBrokerImage:
    "ghcr.io/shand-j/q2/sandbox-broker@sha256:644076a77efbe2c651cafca6f31a55bb60143883b120a2ae05e0b6823fa23617",
  temporalServerImage:
    "docker.io/temporalio/auto-setup@sha256:0f8ea095b1e5c4da8aa2c37de6769f42844510d6a50b501d420f04e4033a839a",
  temporalUiImage:
    "docker.io/temporalio/ui@sha256:8ec1c7f5d87baddd62c7bac2f3571ec8475878c04da64e1f5336d23fde54f701",
  otelCollectorImage:
    "docker.io/otel/opentelemetry-collector-contrib@sha256:6aa2160cebb064e5b6d27d5f132eeba5da52a74a1c0717c69b5a9bc9680a666e",
} as const;

export const DEFAULT_IMAGE_SIGNATURES = {
  controlApiImage: "sigstore://shand-j/q2/control-api/v1",
  workflowWorkerImage: "sigstore://shand-j/q2/workflow-worker/v1",
  sandboxBrokerImage: "sigstore://shand-j/q2/sandbox-broker/v1",
  temporalServerImage: "sigstore://temporalio/auto-setup/v1",
  temporalUiImage: "sigstore://temporalio/ui/v1",
  otelCollectorImage: "sigstore://open-telemetry/opentelemetry-collector-contrib/v1",
} as const;

const PINNED_IMAGE_RE =
  /^[a-z0-9][a-z0-9._/-]*(?::[0-9]+)?(?:\/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}$/;
const SHARED_NAME_RE = /^[A-Z][A-Z0-9_]*$/;
const SECRET_REF_RE = /^(secret|vault|env-ref):\/\/[a-zA-Z0-9._/-]+$/;
const COMMIT_SHA_RE = /^[0-9a-f]{40}$/i;
const BUCKET_REGIONS = new Set<BucketRegion>(["sjc", "iad", "ams", "sin"]);
const STAGES = new Set(["validation", "development", "staging", "production"]);

const SOURCE_BUILDABLE_SERVICES: Record<
  string,
  { imageKey: keyof BlueprintConfig; dockerfilePath: string }
> = {
  "control-api": {
    imageKey: "controlApiImage",
    dockerfilePath: "docker/control-api.Dockerfile",
  },
  "workflow-worker": {
    imageKey: "workflowWorkerImage",
    dockerfilePath: "docker/workflow-worker.Dockerfile",
  },
  "sandbox-broker": {
    imageKey: "sandboxBrokerImage",
    dockerfilePath: "services/sandbox-broker/Dockerfile",
  },
};

export interface BlueprintConfig {
  instanceId: string;
  workspace: string;
  workspaceOwner: "consultancy" | "client";
  projectName: string;
  environment: string;
  stage: "validation" | "development" | "staging" | "production";
  region: string;
  bucketRegion: BucketRegion;
  enablePublicControlDomain: boolean;
  publicControlDomain: string | null;
  publicControlApproved: boolean;
  postgresVolumeSizeMb: number;
  brokerVolumeSizeMb: number;
  controlApiImage: string;
  workflowWorkerImage: string;
  sandboxBrokerImage: string;
  temporalServerImage: string;
  temporalUiImage: string;
  otelCollectorImage: string;
  imageSignatures: Record<string, string>;
  inferenceEnabled: boolean;
  inferenceChatEndpoint: string | null;
  inferenceEmbeddingEndpoint: string | null;
  inferenceFallbackPolicy: "fail_closed";
  agentAuthoring: false;
  deterministicExecution: boolean;
  brokerTokenSharedName: string;
  brokerServiceTokenSharedName: string;
  controlApiTokenSharedName: string;
  inventoryHmacKeySharedName: string;
  brokerSigningKeysSharedName: string;
  secretRefs: Record<string, string>;
  instanceConfig: Record<string, unknown>;
  brokerApprovedTargetsJson: string;
  sourceBuildMode: "image" | "github";
  sourceBuildCommitSha: string | null;
  exportVolumeSizeMb: number;
  sandboxCap: number;
  sandboxCapHeadroom: number;
  maxInstanceConcurrency: number;
  maxSourceConcurrency: number;
  replicas: number;
}

export type ResourceKind =
  | "service"
  | "database"
  | "bucket"
  | "volume"
  | "variable"
  | "domain"
  | "token"
  | "schedule"
  | "identity";

export interface OwnedResourceSpec {
  address: string;
  kind: ResourceKind;
  name: string;
  stateful: boolean;
  privileged: boolean;
  parent?: string;
  public: boolean;
}

const SERVICE_NAMES = [
  "control-api",
  "temporal-server",
  "temporal-ui",
  "workflow-worker",
  "sandbox-broker",
  "otel-collector",
] as const;

const PRIVILEGED_SERVICES = new Set<string>([
  "control-api",
  "workflow-worker",
  "sandbox-broker",
]);

const PRIVATE_DOMAIN_SERVICES: ReadonlyArray<readonly [string, number]> = [
  ["control-api", 8080],
  ["temporal-server", 7233],
  ["temporal-ui", 8080],
  ["workflow-worker", 8080],
  ["sandbox-broker", 8080],
  ["otel-collector", 4317],
];

export type BucketVariable =
  | "BUCKET"
  | "ENDPOINT"
  | "REGION"
  | "ACCESS_KEY_ID"
  | "SECRET_ACCESS_KEY";

const BROKER_TARGET_ALLOWED_KEYS = new Set([
  "host",
  "ports",
  "allow_load",
  "allow_security",
  "allow_private_network",
]);
const BROKER_TARGET_HOST_RE = /^[a-z0-9][a-z0-9.-]*$/;
const BROKER_TARGET_FORBIDDEN_HOSTS = new Set([
  "169.254.169.254",
  "169.254.170.2",
  "100.100.100.200",
  "168.63.129.16",
  "fd00:ec2::254",
  "metadata.google.internal",
  "metadata.google",
  "instance-data",
  "instance-data.ec2.internal",
  "metadata",
  "api.railway.app",
  "backboard.railway.app",
  "backboard.railway.com",
  "railway.app",
  "railway.com",
  "ssh.railway.app",
  "ssh.railway.com",
  "kubernetes.default",
  "kubernetes.default.svc",
  "kubernetes.default.svc.cluster.local",
  "host.docker.internal",
  "gateway.docker.internal",
  "localhost",
  "railway.internal",
]);
const BROKER_TARGET_FORBIDDEN_SUFFIXES = [
  ".railway.app",
  ".railway.com",
  ".rlwy.net",
  ".railway-registry.com",
  ".railway.internal",
  ".localhost",
  ".local",
];

const SECRET_VARIABLES: ReadonlyArray<{
  service: string;
  variable: string;
  privileged: boolean;
}> = [
  { service: "control-api", variable: "PGPASSWORD", privileged: true },
  { service: "control-api", variable: "AWS_SECRET_ACCESS_KEY", privileged: true },
  {
    service: "control-api",
    variable: "RAILWAY_BUCKET_SECRET_ACCESS_KEY",
    privileged: true,
  },
  { service: "control-api", variable: "QAAS_INVENTORY_HMAC_KEY", privileged: true },
  { service: "control-api", variable: "CONTROL_API_TOKEN", privileged: true },
  { service: "control-api", variable: "BROKER_SERVICE_TOKEN", privileged: true },
  { service: "temporal-server", variable: "SQL_PASSWORD", privileged: true },
  { service: "workflow-worker", variable: "PGPASSWORD", privileged: true },
  { service: "workflow-worker", variable: "AWS_SECRET_ACCESS_KEY", privileged: true },
  {
    service: "workflow-worker",
    variable: "RAILWAY_BUCKET_SECRET_ACCESS_KEY",
    privileged: true,
  },
  { service: "workflow-worker", variable: "BROKER_SERVICE_TOKEN", privileged: true },
  { service: "sandbox-broker", variable: "RAILWAY_TOKEN", privileged: true },
  { service: "sandbox-broker", variable: "BROKER_SERVICE_TOKEN", privileged: true },
];

function buildManifest(): OwnedResourceSpec[] {
  const specs: OwnedResourceSpec[] = [];
  for (const name of SERVICE_NAMES) {
    specs.push({
      address: `service.${name}`,
      kind: "service",
      name,
      stateful: false,
      privileged: PRIVILEGED_SERVICES.has(name),
      public: false,
    });
  }
  specs.push({
    address: "database.postgres",
    kind: "database",
    name: "postgres",
    stateful: true,
    privileged: true,
    public: false,
  });
  for (const db of LOGICAL_DATABASES) {
    specs.push({
      address: `database.postgres/${db}`,
      kind: "database",
      name: db,
      stateful: true,
      privileged: true,
      parent: "database.postgres",
      public: false,
    });
  }
  specs.push({
    address: "bucket.artifacts",
    kind: "bucket",
    name: "artifacts",
    stateful: true,
    privileged: true,
    public: false,
  });
  specs.push({
    address: "volume.postgres",
    kind: "volume",
    name: "postgres-volume",
    stateful: true,
    privileged: true,
    parent: "database.postgres",
    public: false,
  });
  specs.push({
    address: "volume.broker-state",
    kind: "volume",
    name: "broker-state",
    stateful: true,
    privileged: false,
    parent: "service.sandbox-broker",
    public: false,
  });
  specs.push({
    address: "volume.control-evidence-export",
    kind: "volume",
    name: "control-evidence-export",
    stateful: true,
    privileged: false,
    parent: "service.control-api",
    public: false,
  });
  for (const [serviceName, port] of PRIVATE_DOMAIN_SERVICES) {
    specs.push({
      address: `domain.${serviceName}/private`,
      kind: "domain",
      name: `${serviceName}.railway.internal:${port}`,
      stateful: false,
      privileged: false,
      parent: `service.${serviceName}`,
      public: false,
    });
  }
  for (const secret of SECRET_VARIABLES) {
    specs.push({
      address: `variable.${secret.service}/${secret.variable}`,
      kind: "variable",
      name: `${secret.service}:${secret.variable}`,
      stateful: false,
      privileged: secret.privileged,
      parent: `service.${secret.service}`,
      public: false,
    });
  }
  specs.push(
    {
      address: "token.sandbox-broker/broker-env-scoped",
      kind: "token",
      name: "broker-env-scoped",
      stateful: false,
      privileged: true,
      parent: "service.sandbox-broker",
      public: false,
    },
    {
      address: "token.sandbox-broker/broker-service-token",
      kind: "token",
      name: "broker-service-token",
      stateful: false,
      privileged: true,
      parent: "service.sandbox-broker",
      public: false,
    },
    {
      address: "token.control-api/instance-deploy",
      kind: "token",
      name: "control-api-instance-deploy",
      stateful: false,
      privileged: true,
      parent: "service.control-api",
      public: false,
    },
    {
      address: "schedule.postgres/backup-daily",
      kind: "schedule",
      name: "postgres-backup-daily",
      stateful: false,
      privileged: true,
      parent: "database.postgres",
      public: false,
    },
    {
      address: "identity.sandbox-broker/worker-invoker",
      kind: "identity",
      name: "worker-invoker",
      stateful: false,
      privileged: true,
      parent: "service.workflow-worker",
      public: false,
    },
    {
      address: "identity.control-api/instance-admin",
      kind: "identity",
      name: "control-api-instance-admin",
      stateful: false,
      privileged: true,
      parent: "service.control-api",
      public: false,
    },
  );
  return specs;
}

export const blueprintManifest = {
  schemaVersion: "1.1.0",
  blueprintVersion: BLUEPRINT_VERSION,
  managedBy: MANAGED_BY,
  ownershipLabel: OWNERSHIP_LABEL,
  logicalDatabases: LOGICAL_DATABASES,
  resources: buildManifest(),
} as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireString(obj: Record<string, unknown>, key: string): string {
  const value = obj[key];
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`blueprint config ${key} must be a non-empty string`);
  }
  return value;
}

function requireInt(
  obj: Record<string, unknown>,
  key: string,
  min: number,
  max: number,
): number {
  const value = obj[key];
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < min ||
    value > max
  ) {
    throw new Error(`blueprint config ${key} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function requireBool(obj: Record<string, unknown>, key: string): boolean {
  const value = obj[key];
  if (typeof value !== "boolean") {
    throw new Error(`blueprint config ${key} must be a boolean`);
  }
  return value;
}

function optionalString(obj: Record<string, unknown>, key: string): string | null {
  const value = obj[key];
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string") {
    throw new Error(`blueprint config ${key} must be a string or null`);
  }
  return value;
}

function requirePinnedImage(obj: Record<string, unknown>, key: string): string {
  const value = requireString(obj, key);
  if (!PINNED_IMAGE_RE.test(value)) {
    throw new Error(`blueprint config ${key} must be digest-pinned (@sha256:<64 hex>)`);
  }
  return value;
}

function requireSourceBuildCommitSha(obj: Record<string, unknown>): string | null {
  const mode = requireString(obj, "sourceBuildMode");
  if (mode !== "image" && mode !== "github") {
    throw new Error("blueprint config sourceBuildMode must be image or github");
  }
  if (mode === "github") {
    const sha = requireString(obj, "sourceBuildCommitSha");
    if (!COMMIT_SHA_RE.test(sha)) {
      throw new Error(
        "blueprint config sourceBuildCommitSha must be a 40-character lowercase hex commit SHA",
      );
    }
    return sha.toLowerCase();
  }
  const sha = optionalString(obj, "sourceBuildCommitSha");
  if (sha !== null && !COMMIT_SHA_RE.test(sha)) {
    throw new Error(
      "blueprint config sourceBuildCommitSha must be a 40-character lowercase hex commit SHA when set",
    );
  }
  return sha?.toLowerCase() ?? null;
}

export function serviceSource(cfg: BlueprintConfig, name: string): SourceConfig {
  const sourceBuildable = SOURCE_BUILDABLE_SERVICES[name];
  if (sourceBuildable && cfg.sourceBuildMode === "github") {
    if (!cfg.sourceBuildCommitSha) {
      throw new Error(
        `sourceBuildMode=github requires sourceBuildCommitSha for ${name}`,
      );
    }
    return github("shand-j/q2", {
      commitSha: cfg.sourceBuildCommitSha,
      rootDirectory: ".",
    });
  }
  if (!sourceBuildable) {
    const imageKey = `${name.replace(/-/g, "_")}Image` as keyof BlueprintConfig;
    const imageValue = cfg[imageKey];
    if (typeof imageValue !== "string") {
      throw new Error(`blueprint config missing image for ${name}`);
    }
    return image(imageValue);
  }
  const imageValue = cfg[sourceBuildable.imageKey];
  if (typeof imageValue !== "string") {
    throw new Error(`blueprint config missing image for ${name}`);
  }
  return image(imageValue);
}

export function serviceBuild(
  cfg: BlueprintConfig,
  name: string,
): { builder: "DOCKERFILE"; dockerfilePath: string } | undefined {
  if (cfg.sourceBuildMode === "github" && SOURCE_BUILDABLE_SERVICES[name]) {
    return {
      builder: "DOCKERFILE",
      dockerfilePath: SOURCE_BUILDABLE_SERVICES[name].dockerfilePath,
    };
  }
  return undefined;
}

function requireSharedName(obj: Record<string, unknown>, key: string): string {
  const value = requireString(obj, key);
  if (!SHARED_NAME_RE.test(value)) {
    throw new Error(`blueprint config ${key} must be an UPPER_SNAKE variable name`);
  }
  return value;
}

function requireInstanceConfig(
  obj: Record<string, unknown>,
  expectedInstanceId: string,
): Record<string, unknown> {
  if (!isRecord(obj.instanceConfig)) {
    throw new Error("blueprint config instanceConfig must be a JSON object");
  }
  const instanceConfig = obj.instanceConfig;
  if (
    typeof instanceConfig.instance_id !== "string" ||
    instanceConfig.instance_id !== expectedInstanceId
  ) {
    throw new Error(
      "blueprint config instanceConfig.instance_id must match instanceId",
    );
  }
  if (!isRecord(instanceConfig.feature_flags)) {
    throw new Error("blueprint config instanceConfig.feature_flags is required");
  }
  if (instanceConfig.feature_flags.agent_authoring !== false) {
    throw new Error("instanceConfig feature_flags.agent_authoring must be false");
  }
  if (!isRecord(instanceConfig.inference_profile)) {
    throw new Error("blueprint config instanceConfig.inference_profile is required");
  }
  if (instanceConfig.inference_profile.fallback_policy !== "fail_closed") {
    throw new Error("instanceConfig inference fallback_policy must be fail_closed");
  }
  return instanceConfig;
}

function isIpv4Literal(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  return parts.every(
    (part) =>
      /^[0-9]+$/.test(part) &&
      (part.length === 1 || !part.startsWith("0")) &&
      Number(part) <= 255,
  );
}

function isBlueprintBrokerHostAllowed(normalizedHost: string): boolean {
  if (!BROKER_TARGET_HOST_RE.test(normalizedHost) || isIpv4Literal(normalizedHost)) {
    return false;
  }
  if (BROKER_TARGET_FORBIDDEN_HOSTS.has(normalizedHost)) {
    return false;
  }
  if (
    normalizedHost.startsWith("metadata.") &&
    normalizedHost.endsWith(".google.internal")
  ) {
    return false;
  }
  return !BROKER_TARGET_FORBIDDEN_SUFFIXES.some((suffix) =>
    normalizedHost.endsWith(suffix),
  );
}

function requireBrokerApprovedTargets(
  obj: Record<string, unknown>,
  key: string,
): string {
  const value = requireString(obj, key);
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error(`blueprint config ${key} must be valid JSON`);
  }
  if (!Array.isArray(parsed) || parsed.length < 1 || parsed.length > 64) {
    throw new Error(`blueprint config ${key} must encode 1..64 targets`);
  }
  for (const entry of parsed) {
    let target: Record<string, unknown>;
    if (typeof entry === "string") {
      target = { host: entry };
    } else if (isRecord(entry)) {
      target = entry;
    } else {
      throw new Error(
        `blueprint config ${key} entries must be strings or objects`,
      );
    }
    for (const field of Object.keys(target)) {
      if (!BROKER_TARGET_ALLOWED_KEYS.has(field)) {
        throw new Error(`blueprint config ${key} has an unknown target field`);
      }
    }
    const rawHost = target.host;
    if (typeof rawHost !== "string") {
      throw new Error(`blueprint config ${key} requires a host string`);
    }
    const host = rawHost.trim().toLowerCase().replace(/\.$/, "");
    if (!isBlueprintBrokerHostAllowed(host)) {
      throw new Error(
        `blueprint config ${key} hosts must be non-private non-internal DNS names`,
      );
    }
    const ports = target.ports ?? [443];
    if (
      !Array.isArray(ports) ||
      ports.length < 1 ||
      ports.length > 16 ||
      !ports.every(
        (p) =>
          typeof p === "number" &&
          Number.isInteger(p) &&
          p >= 1 &&
          p <= 65535,
      )
    ) {
      throw new Error(
        `blueprint config ${key} ports must be 1..16 integers in 1..65535`,
      );
    }
    for (const flag of [
      "allow_load",
      "allow_security",
      "allow_private_network",
    ]) {
      if (target[flag] !== undefined && typeof target[flag] !== "boolean") {
        throw new Error(`blueprint config ${key} ${flag} must be a boolean`);
      }
    }
    if (target.allow_private_network === true) {
      throw new Error(
        `blueprint config ${key} must not enable allow_private_network targets`,
      );
    }
  }
  return value;
}

export function parseBlueprintConfig(raw: unknown): BlueprintConfig {
  if (!isRecord(raw)) {
    throw new Error("blueprint config must be a JSON object");
  }
  const stage = requireString(raw, "stage");
  if (!STAGES.has(stage)) {
    throw new Error(`blueprint config stage must be one of ${[...STAGES].join(", ")}`);
  }
  const workspaceOwner = requireString(raw, "workspaceOwner");
  if (workspaceOwner !== "consultancy" && workspaceOwner !== "client") {
    throw new Error("blueprint config workspaceOwner must be consultancy or client");
  }
  const bucketRegion = requireString(raw, "bucketRegion") as BucketRegion;
  if (!BUCKET_REGIONS.has(bucketRegion)) {
    throw new Error("blueprint config bucketRegion must be sjc, iad, ams, or sin");
  }
  if (raw.agentAuthoring !== false) {
    throw new Error("blueprint config agentAuthoring must be false in M0/M1");
  }
  if (raw.inferenceFallbackPolicy !== "fail_closed") {
    throw new Error("blueprint config inferenceFallbackPolicy must be fail_closed");
  }

  const enablePublicControlDomain = requireBool(raw, "enablePublicControlDomain");
  const publicControlDomain = optionalString(raw, "publicControlDomain");
  const publicControlApproved = requireBool(raw, "publicControlApproved");
  if (enablePublicControlDomain && (!publicControlDomain || !publicControlApproved)) {
    throw new Error(
      "public control domain requires both publicControlDomain and publicControlApproved",
    );
  }

  const sandboxCap = requireInt(raw, "sandboxCap", 1, 1000);
  const sandboxCapHeadroom = requireInt(raw, "sandboxCapHeadroom", 1, 100);
  const maxInstanceConcurrency = requireInt(raw, "maxInstanceConcurrency", 1, 128);
  if (maxInstanceConcurrency > sandboxCap - sandboxCapHeadroom) {
    throw new Error(
      "maxInstanceConcurrency must not exceed sandboxCap - sandboxCapHeadroom",
    );
  }

  if (!isRecord(raw.imageSignatures)) {
    throw new Error("blueprint config imageSignatures must be an object");
  }
  const imageSignatures: Record<string, string> = {};
  for (const [key, value] of Object.entries(raw.imageSignatures)) {
    if (typeof value !== "string" || !/^(sigstore|cosign|hmac):\/\/.+/.test(value)) {
      throw new Error(`imageSignatures.${key} must be a sigstore://, cosign://, or hmac:// ref`);
    }
    imageSignatures[key] = value;
  }

  const secretRefs: Record<string, string> = {};
  if (raw.secretRefs !== undefined) {
    if (!isRecord(raw.secretRefs)) {
      throw new Error("blueprint config secretRefs must be an object");
    }
    for (const [key, value] of Object.entries(raw.secretRefs)) {
      if (typeof value !== "string" || !SECRET_REF_RE.test(value)) {
        throw new Error(`secretRefs.${key} must use secret://, vault://, or env-ref://`);
      }
      secretRefs[key] = value;
    }
  }

  const instanceId = requireString(raw, "instanceId");
  const cfg: BlueprintConfig = {
    instanceId,
    workspace: requireString(raw, "workspace"),
    workspaceOwner,
    projectName: requireString(raw, "projectName"),
    environment: requireString(raw, "environment"),
    stage: stage as BlueprintConfig["stage"],
    region: requireString(raw, "region"),
    bucketRegion,
    enablePublicControlDomain,
    publicControlDomain,
    publicControlApproved,
    postgresVolumeSizeMb: requireInt(raw, "postgresVolumeSizeMb", 1024, 1048576),
    brokerVolumeSizeMb: requireInt(raw, "brokerVolumeSizeMb", 256, 1048576),
    controlApiImage: requirePinnedImage(raw, "controlApiImage"),
    workflowWorkerImage: requirePinnedImage(raw, "workflowWorkerImage"),
    sandboxBrokerImage: requirePinnedImage(raw, "sandboxBrokerImage"),
    temporalServerImage: requirePinnedImage(raw, "temporalServerImage"),
    temporalUiImage: requirePinnedImage(raw, "temporalUiImage"),
    otelCollectorImage: requirePinnedImage(raw, "otelCollectorImage"),
    imageSignatures,
    inferenceEnabled: requireBool(raw, "inferenceEnabled"),
    inferenceChatEndpoint: optionalString(raw, "inferenceChatEndpoint"),
    inferenceEmbeddingEndpoint: optionalString(raw, "inferenceEmbeddingEndpoint"),
    inferenceFallbackPolicy: "fail_closed",
    agentAuthoring: false,
    deterministicExecution: requireBool(raw, "deterministicExecution"),
    brokerTokenSharedName: requireSharedName(raw, "brokerTokenSharedName"),
    brokerServiceTokenSharedName: requireSharedName(raw, "brokerServiceTokenSharedName"),
    controlApiTokenSharedName: requireSharedName(raw, "controlApiTokenSharedName"),
    inventoryHmacKeySharedName: requireSharedName(raw, "inventoryHmacKeySharedName"),
    brokerSigningKeysSharedName: requireSharedName(raw, "brokerSigningKeysSharedName"),
    secretRefs,
    instanceConfig: requireInstanceConfig(raw, instanceId),
    brokerApprovedTargetsJson: requireBrokerApprovedTargets(
      raw,
      "brokerApprovedTargetsJson",
    ),
    sourceBuildMode: requireString(raw, "sourceBuildMode") as
      | "image"
      | "github",
    sourceBuildCommitSha: requireSourceBuildCommitSha(raw),
    exportVolumeSizeMb: requireInt(raw, "exportVolumeSizeMb", 256, 1048576),
    sandboxCap,
    sandboxCapHeadroom,
    maxInstanceConcurrency,
    maxSourceConcurrency: requireInt(raw, "maxSourceConcurrency", 1, 128),
    replicas: requireInt(raw, "replicas", 1, 8),
  };

  for (const key of Object.keys(DEFAULT_PLATFORM_IMAGES)) {
    if (!cfg.imageSignatures[key]) {
      throw new Error(`missing image signature reference for ${key}`);
    }
  }
  if (cfg.inferenceEnabled && !cfg.inferenceChatEndpoint) {
    throw new Error("inferenceChatEndpoint is required when inferenceEnabled is true");
  }
  return cfg;
}

function envOverrides(env: Record<string, string | undefined>): Record<string, unknown> {
  const rawJson = env.QAAS_BLUEPRINT_CONFIG_JSON?.trim();
  const base: Record<string, unknown> = rawJson ? JSON.parse(rawJson) : {};
  if (env.QAAS_INSTANCE_ID) base.instanceId = env.QAAS_INSTANCE_ID;
  if (env.QAAS_PROJECT_NAME) base.projectName = env.QAAS_PROJECT_NAME;
  if (env.QAAS_REGION) base.region = env.QAAS_REGION;
  if (env.QAAS_BUCKET_REGION) base.bucketRegion = env.QAAS_BUCKET_REGION;
  if (env.QAAS_ENABLE_PUBLIC_CONTROL_DOMAIN !== undefined) {
    base.enablePublicControlDomain = env.QAAS_ENABLE_PUBLIC_CONTROL_DOMAIN === "true";
  }
  if (env.QAAS_PUBLIC_CONTROL_DOMAIN !== undefined) {
    base.publicControlDomain = env.QAAS_PUBLIC_CONTROL_DOMAIN || null;
  }
  if (env.QAAS_SOURCE_BUILD_MODE !== undefined) {
    const mode = env.QAAS_SOURCE_BUILD_MODE;
    if (mode !== "image" && mode !== "github") {
      throw new Error("QAAS_SOURCE_BUILD_MODE must be image or github");
    }
    base.sourceBuildMode = mode;
  }
  if (env.QAAS_SOURCE_BUILD_COMMIT_SHA !== undefined) {
    base.sourceBuildCommitSha = env.QAAS_SOURCE_BUILD_COMMIT_SHA || null;
  }
  for (const flag of Object.keys(M0_M1_DISABLED_FLAGS)) {
    const value = env[flag];
    if (value !== undefined && value !== "false") {
      throw new Error(`${flag} must remain "false" in the Railway M0/M1 blueprint`);
    }
  }
  return base;
}

function sharedRef(ctx: RailwayContext, name: string): VariableValue {
  return ctx.shared[name];
}

function bucketRef(node: BucketNode, variable: BucketVariable): VariableValue {
  return ref(node, variable);
}

export function buildRailwayProject(
  ctx: RailwayContext,
  overrides?: Partial<BlueprintConfig>,
): ProjectDefinition {
  const cfg = parseBlueprintConfig({
    ...DEFAULT_PLATFORM_IMAGES,
    imageSignatures: { ...DEFAULT_IMAGE_SIGNATURES },
    workspace: "default",
    workspaceOwner: "consultancy",
    projectName: "qaas-engagement",
    environment: ctx.environment ?? "validation",
    stage: "validation",
    region: "us-west1",
    bucketRegion: "iad",
    enablePublicControlDomain: false,
    publicControlDomain: null,
    publicControlApproved: false,
    postgresVolumeSizeMb: 10240,
    brokerVolumeSizeMb: 1024,
    exportVolumeSizeMb: 1024,
    inferenceEnabled: false,
    inferenceChatEndpoint: null,
    inferenceEmbeddingEndpoint: null,
    inferenceFallbackPolicy: "fail_closed",
    agentAuthoring: false,
    deterministicExecution: true,
    brokerTokenSharedName: "RAILWAY_BROKER_TOKEN",
    brokerServiceTokenSharedName: "QAAS_BROKER_SERVICE_TOKEN",
    controlApiTokenSharedName: "QAAS_CONTROL_API_TOKEN",
    inventoryHmacKeySharedName: "QAAS_INSTANCE_HMAC_KEY",
    brokerSigningKeysSharedName: "QAAS_BROKER_SIGNING_KEYS",
    sourceBuildMode: "image",
    sourceBuildCommitSha: null,
    secretRefs: {},
    sandboxCap: 50,
    sandboxCapHeadroom: 2,
    maxInstanceConcurrency: 8,
    maxSourceConcurrency: 4,
    replicas: 1,
    ...envOverrides(process.env),
    ...(overrides ?? {}),
  });

  const environment = ctx.environment ?? cfg.environment;
  const region = cfg.region;
  const publicControlEnabled =
    cfg.enablePublicControlDomain &&
    cfg.publicControlDomain !== null &&
    cfg.publicControlApproved;

  const pg = postgres("postgres", {
    region,
    volume: { sizeMB: cfg.postgresVolumeSizeMb, region },
  });
  const artifacts = bucket("artifacts", { region: cfg.bucketRegion });
  const brokerState = volume("broker-state", {
    region,
    sizeMB: cfg.brokerVolumeSizeMb,
  });
  const controlEvidenceExport = volume("control-evidence-export", {
    region,
    sizeMB: cfg.exportVolumeSizeMb,
  });

  const pgEnv = {
    PGHOST: pg.env.PGHOST,
    PGPORT: pg.env.PGPORT,
    PGUSER: pg.env.PGUSER,
    PGPASSWORD: pg.env.PGPASSWORD,
    PGSSLMODE: "prefer",
  };

  const telemetryEnv = {
    OTEL_EXPORTER_OTLP_ENDPOINT: "http://otel-collector.railway.internal:4317",
    OTEL_EXPORTER_OTLP_PROTOCOL: "grpc",
    OTEL_RESOURCE_ATTRIBUTES: `${OWNERSHIP_LABEL}=${cfg.instanceId},deployment.environment=${environment}`,
  };

  const disabledFlags = {
    ...M0_M1_DISABLED_FLAGS,
    INFERENCE_ENABLED: "false",
  };

  const bucketEnv = {
    RAILWAY_BUCKET_NAME: bucketRef(artifacts, "BUCKET"),
    S3_BUCKET: bucketRef(artifacts, "BUCKET"),
    AWS_S3_BUCKET: bucketRef(artifacts, "BUCKET"),
    AWS_S3_BUCKET_NAME: bucketRef(artifacts, "BUCKET"),
    RAILWAY_BUCKET_ENDPOINT: bucketRef(artifacts, "ENDPOINT"),
    S3_ENDPOINT_URL: bucketRef(artifacts, "ENDPOINT"),
    AWS_ENDPOINT_URL: bucketRef(artifacts, "ENDPOINT"),
    RAILWAY_BUCKET_REGION: bucketRef(artifacts, "REGION"),
    AWS_DEFAULT_REGION: bucketRef(artifacts, "REGION"),
    AWS_REGION: bucketRef(artifacts, "REGION"),
    RAILWAY_BUCKET_ACCESS_KEY_ID: bucketRef(artifacts, "ACCESS_KEY_ID"),
    AWS_ACCESS_KEY_ID: bucketRef(artifacts, "ACCESS_KEY_ID"),
    RAILWAY_BUCKET_SECRET_ACCESS_KEY: bucketRef(artifacts, "SECRET_ACCESS_KEY"),
    AWS_SECRET_ACCESS_KEY: bucketRef(artifacts, "SECRET_ACCESS_KEY"),
    S3_PATH_STYLE: "true",
    S3_PREFIX: "evidence",
  };

  const controlApi = service("control-api", {
    source: serviceSource(cfg, "control-api"),
    build: serviceBuild(cfg, "control-api"),
    start: "uvicorn qaas.api.main:app --host 0.0.0.0 --port 8080",
    preDeploy: ["python -m qaas.deployment.migrations"],
    deploy: { preDeployTimeoutSeconds: 600 },
    healthcheck: "/healthz",
    healthcheckTimeout: 300,
    replicas: { [region]: cfg.replicas },
    ...(publicControlEnabled && cfg.publicControlDomain
      ? { domains: [{ domain: cfg.publicControlDomain, port: 8080 }] }
      : {}),
    volumeMounts: { "/evidence-exports": controlEvidenceExport },
    tracing: { enabled: true, autoInstrumentation: true },
    env: {
      QAAS_MANAGED_BY: MANAGED_BY,
      QAAS_BLUEPRINT_VERSION: BLUEPRINT_VERSION,
      ...disabledFlags,
      ...pgEnv,
      ...telemetryEnv,
      QAAS_INSTANCE_ID: cfg.instanceId,
      QAAS_INSTANCE_CONFIG_JSON: JSON.stringify(cfg.instanceConfig),
      QAAS_ENVIRONMENT: environment,
      QAAS_DATABASE_NAME: "qaas_app",
      QAAS_EVIDENCE_DATABASE: "qaas_evidence",
      QAAS_TEMPORAL_DATABASE: "temporal",
      QAAS_TEMPORAL_VISIBILITY_DATABASE: "temporal_visibility",
      QAAS_LOGICAL_DATABASES: LOGICAL_DATABASES.join(","),
      QAAS_ARTIFACT_BUCKET: artifacts.name,
      QAAS_ARTIFACT_BUCKET_REGION: cfg.bucketRegion,
      QAAS_EVIDENCE_MODE: "required",
      QAAS_EXPORT_ROOT: "/evidence-exports",
      ...bucketEnv,
      TEMPORAL_ADDRESS: "temporal-server.railway.internal:7233",
      TEMPORAL_NAMESPACE: "default",
      TEMPORAL_TASK_QUEUE: "qaas-deterministic",
      BROKER_BASE_URL: "http://sandbox-broker.railway.internal:8080",
      SANDBOX_BROKER_URL: "http://sandbox-broker.railway.internal:8080",
      BROKER_SERVICE_TOKEN: sharedRef(ctx, cfg.brokerServiceTokenSharedName),
      QAAS_INVENTORY_HMAC_KEY: sharedRef(ctx, cfg.inventoryHmacKeySharedName),
      CONTROL_API_TOKEN: sharedRef(ctx, cfg.controlApiTokenSharedName),
      QAAS_SECRET_REFS_JSON: JSON.stringify(cfg.secretRefs),
      QAAS_INFERENCE_CHAT_ENDPOINT: cfg.inferenceChatEndpoint ?? "",
      QAAS_INFERENCE_EMBEDDING_ENDPOINT: cfg.inferenceEmbeddingEndpoint ?? "",
      QAAS_INFERENCE_FALLBACK_POLICY: "fail_closed",
      QAAS_DETERMINISTIC_EXECUTION: cfg.deterministicExecution ? "true" : "false",
    },
  });

  const temporalServer = service("temporal-server", {
    source: image(cfg.temporalServerImage),
    healthcheckTimeout: 300,
    replicas: { [region]: 1 },
    env: {
      QAAS_MANAGED_BY: MANAGED_BY,
      QAAS_BLUEPRINT_VERSION: BLUEPRINT_VERSION,
      ...disabledFlags,
      QAAS_INSTANCE_ID: cfg.instanceId,
      DB: "postgres12",
      DB_PORT: "5432",
      POSTGRES_SEEDS: pg.env.PGHOST,
      DBNAME: "temporal",
      VISIBILITY_DBNAME: "temporal_visibility",
      SQL_USER: pg.env.PGUSER,
      SQL_PASSWORD: pg.env.PGPASSWORD,
      SQL_TLS_DISABLED: "true",
      DYNAMIC_CONFIG_FILE_PATH: "/etc/temporal/config/dynamicconfig/development.yaml",
      TEMPORAL_BROADCAST_ADDRESS: "0.0.0.0",
      TEMPORAL_GRPC_PORT: "7233",
      ...telemetryEnv,
    },
  });

  const temporalUi = service("temporal-ui", {
    source: image(cfg.temporalUiImage),
    healthcheck: "/healthz",
    healthcheckTimeout: 120,
    replicas: { [region]: 1 },
    env: {
      QAAS_MANAGED_BY: MANAGED_BY,
      QAAS_BLUEPRINT_VERSION: BLUEPRINT_VERSION,
      ...disabledFlags,
      QAAS_INSTANCE_ID: cfg.instanceId,
      TEMPORAL_ADDRESS: "temporal-server.railway.internal:7233",
      TEMPORAL_UI_PORT: "8080",
      TEMPORAL_CORS_ORIGINS: "",
      TEMPORAL_ENABLE_UI: "true",
    },
  });

  const workflowWorker = service("workflow-worker", {
    source: serviceSource(cfg, "workflow-worker"),
    build: serviceBuild(cfg, "workflow-worker"),
    start: "python -m qaas.workflows.worker",
    healthcheckTimeout: 180,
    replicas: { [region]: cfg.replicas },
    tracing: { enabled: true, autoInstrumentation: true },
    env: {
      QAAS_MANAGED_BY: MANAGED_BY,
      QAAS_BLUEPRINT_VERSION: BLUEPRINT_VERSION,
      ...disabledFlags,
      ...pgEnv,
      ...telemetryEnv,
      QAAS_INSTANCE_ID: cfg.instanceId,
      QAAS_INSTANCE_CONFIG_JSON: JSON.stringify(cfg.instanceConfig),
      QAAS_ENVIRONMENT: environment,
      QAAS_DATABASE_NAME: "qaas_app",
      QAAS_EVIDENCE_MODE: "required",
      ...bucketEnv,
      TEMPORAL_ADDRESS: "temporal-server.railway.internal:7233",
      TEMPORAL_NAMESPACE: "default",
      TEMPORAL_TASK_QUEUE: "qaas-deterministic",
      BROKER_BASE_URL: "http://sandbox-broker.railway.internal:8080",
      SANDBOX_BROKER_URL: "http://sandbox-broker.railway.internal:8080",
      BROKER_SERVICE_TOKEN: sharedRef(ctx, cfg.brokerServiceTokenSharedName),
      QAAS_SECRET_REFS_JSON: JSON.stringify(cfg.secretRefs),
      QAAS_RETRY_OWNER: "temporal",
      QAAS_INFERENCE_FALLBACK_POLICY: "fail_closed",
      QAAS_DETERMINISTIC_EXECUTION: cfg.deterministicExecution ? "true" : "false",
    },
  });

  const sandboxBroker = service("sandbox-broker", {
    source: serviceSource(cfg, "sandbox-broker"),
    build: serviceBuild(cfg, "sandbox-broker"),
    start: "/app/services/sandbox-broker/docker-entrypoint.sh",
    healthcheck: "/healthz",
    healthcheckTimeout: 120,
    replicas: { [region]: 1 },
    volumeMounts: { "/data": brokerState },
    tracing: { enabled: true, autoInstrumentation: true },
    env: {
      QAAS_MANAGED_BY: MANAGED_BY,
      QAAS_BLUEPRINT_VERSION: BLUEPRINT_VERSION,
      ...disabledFlags,
      ...telemetryEnv,
      NODE_ENV: "production",
      QAAS_INSTANCE_ID: cfg.instanceId,
      BROKER_INSTANCE_ID: cfg.instanceId,
      BROKER_HOST: "0.0.0.0",
      BROKER_PORT: "8080",
      BROKER_SERVICE_TOKEN: sharedRef(ctx, cfg.brokerServiceTokenSharedName),
      RAILWAY_TOKEN: sharedRef(ctx, cfg.brokerTokenSharedName),
      RAILWAY_AUTH_TYPE: "project-token",
      RAILWAY_ENVIRONMENT_ID: ctx.environmentId ?? "",
      BROKER_MAX_CONCURRENCY: String(cfg.maxInstanceConcurrency),
      RAILWAY_SANDBOX_CAP: String(cfg.sandboxCap),
      BROKER_CAP_HEADROOM: String(cfg.sandboxCapHeadroom),
      BROKER_MAX_INSTANCE_CONCURRENCY: String(cfg.maxInstanceConcurrency),
      BROKER_MAX_SOURCE_CONCURRENCY: String(cfg.maxSourceConcurrency),
      BROKER_DEFAULT_REGION: region,
      BROKER_STATE_PATH: "/data/broker-state.json",
      BROKER_STATE_REQUIRE_MOUNT: "true",
      BROKER_REQUIRE_MOUNT: "true",
      BROKER_SIGNING_KEYS_PATH: "/data/keyring.json",
      BROKER_PROFILE_DIR: "/data/profiles",
      BROKER_APPROVED_TARGETS_JSON: cfg.brokerApprovedTargetsJson,
      BROKER_ALLOW_PRIVATE_NETWORK: "false",
    },
  });

  const otelCollector = service("otel-collector", {
    source: image(cfg.otelCollectorImage),
    start: "--config=/etc/otelcol-contrib/config.yaml",
    healthcheck: "/healthz",
    healthcheckTimeout: 60,
    replicas: { [region]: 1 },
    env: {
      QAAS_MANAGED_BY: MANAGED_BY,
      QAAS_BLUEPRINT_VERSION: BLUEPRINT_VERSION,
      ...disabledFlags,
      QAAS_INSTANCE_ID: cfg.instanceId,
      OTELCOL_HEALTH_CHECK_PORT: "13133",
      OTEL_EXPORTER_OTLP_ENDPOINT: preserve(),
    },
  });

  return project(cfg.projectName, {
    environments: ["validation", "development", "staging", "production"],
    variables: {
      managed: true,
      ignore: ["RAILWAY_*"],
    },
    resources: [
      ...group("Control", [
        controlApi,
        temporalServer,
        temporalUi,
        otelCollector,
      ]),
      ...group("Workers", [workflowWorker]),
      ...group("Execution", [sandboxBroker]),
      ...group("Data", [pg, artifacts, brokerState, controlEvidenceExport]),
    ],
  });
}

export default defineRailway((ctx) => buildRailwayProject(ctx));
