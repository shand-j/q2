import { isIP } from "node:net";
import { buildBootstrapScript, buildRunnerExecCommand } from "./bootstrap.js";
import {
  canonicalJson,
  canonicalSha256,
  computeShardIdempotencyKey,
  computeShardKey,
  sha256Hex,
} from "./canonical.js";
import type {
  IdempotencyIdentity,
  NetworkIsolation,
  PolicyDecision,
  ResourceSize,
  RunSpec,
  WorkloadKind,
} from "./contracts.js";
import { assertSchema, getSchemaBundle } from "./contracts.js";
import type { BrokerConfig } from "./config.js";
import { BrokerError } from "./errors.js";
import { buildEgressPlan, computeEgressPolicyDigest, isForbiddenControlOrMetadataHost, type EgressPlan } from "./egress.js";
import {
  PINNED_IMAGE_PATTERN,
  renderCommandArgv,
  validateParameters,
  type LoadedRunnerProfile,
  type ParameterValue,
  type RunnerProfile,
} from "./profiles.js";

export interface RunnerProfileSelector {
  profile_id: string;
  version: string;
  sha256?: string;
  digest?: string;
  image?: string;
}

export interface ShardInput {
  ordinal: number;
  total: number;
  parameters?: Record<string, unknown>;
}

export interface SpiDeadline {
  timeout_seconds: number;
  deadline_at?: string;
}

export interface StartExecutionRequest {
  run_spec: RunSpec;
  runner_profile?: RunnerProfileSelector;
  policy?: PolicyDecision;
  attempt: number;
  previous_execution_id?: string;
  shards?: ShardInput[];
  shard_keys?: string[];
  identity?: IdempotencyIdentity;
  deadline?: SpiDeadline;
}

export interface CompiledShard {
  ordinal: number;
  total: number;
  shardKey: string;
  suiteDigest: string;
  idempotencyKey: string;
  sessionName: string;
  parameters: Record<string, ParameterValue>;
  argv: string[];
  cwd: string;
  env: Record<string, string>;
  sandboxEnv: Record<string, string>;
  egressPlan: EgressPlan;
  egressPolicySha256: string;
  bootstrapScript: string;
  runnerCommand: string;
  resourceSize: ResourceSize;
  region: string | null;
  targetHost: string | null;
  targetPort: number | null;
}

export interface CompiledExecution {
  request: StartExecutionRequest;
  runSpec: RunSpec;
  runSpecSha256: string;
  profile: LoadedRunnerProfile;
  attempt: number;
  previousExecutionId: string | null;
  sourceKey: string;
  deadlineAt: string | null;
  maxTimeoutSec: number | null;
  shards: CompiledShard[];
}

export interface PolicyContext {
  config: BrokerConfig;
  profiles: Map<string, LoadedRunnerProfile>;
}

const FORBIDDEN_KEY_CODES: Record<string, ConstructorParameters<typeof BrokerError>[0]> = {
  command: "ARBITRARY_COMMAND",
  shell: "ARBITRARY_COMMAND",
  cmd: "ARBITRARY_COMMAND",
  entrypoint: "ARBITRARY_COMMAND",
  argv: "ARBITRARY_COMMAND",
  bash: "ARBITRARY_COMMAND",
  sh: "ARBITRARY_COMMAND",
  script: "ARBITRARY_COMMAND",
  host_mount: "HOST_MOUNT_FORBIDDEN",
  host_mounts: "HOST_MOUNT_FORBIDDEN",
  volume_mounts: "HOST_MOUNT_FORBIDDEN",
  volumes: "HOST_MOUNT_FORBIDDEN",
  mounts: "HOST_MOUNT_FORBIDDEN",
  hostpath: "HOST_MOUNT_FORBIDDEN",
  host_path: "HOST_MOUNT_FORBIDDEN",
  docker_socket: "HOST_MOUNT_FORBIDDEN",
  docker_host: "HOST_MOUNT_FORBIDDEN",
  privileged: "PRIVILEGED_FORBIDDEN",
  cap_add: "PRIVILEGED_FORBIDDEN",
  capabilities: "PRIVILEGED_FORBIDDEN",
  security_context: "PRIVILEGED_FORBIDDEN",
  allow_privilege_escalation: "PRIVILEGED_FORBIDDEN",
  domains: "PUBLIC_DOMAIN_FORBIDDEN",
  domain: "PUBLIC_DOMAIN_FORBIDDEN",
  public_domain: "PUBLIC_DOMAIN_FORBIDDEN",
  public_domains: "PUBLIC_DOMAIN_FORBIDDEN",
  expose: "PUBLIC_DOMAIN_FORBIDDEN",
  registry_credentials: "PLAINTEXT_CREDENTIAL",
  registry_password: "PLAINTEXT_CREDENTIAL",
};

const SECRET_KEY_PATTERN =
  /(password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|access[_-]?key|client[_-]?secret|authorization$)/i;
const NON_SECRET_REF_KEYS = new Set([
  "authorization_ref",
  "egress_policy_ref",
  "policy_ref",
  "network_policy_ref",
  "signature_ref",
  "details_ref",
  "previous_execution_id",
]);
const SECRET_VALUE_PATTERN =
  /(-----BEGIN [A-Z ]*PRIVATE KEY-----|\bghp_[A-Za-z0-9]{16,}\b|\bsk-[A-Za-z0-9_-]{16,}\b|\bAKIA[0-9A-Z]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\brailway_[A-Za-z0-9]{16,}\b|\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b)/;
const SECRET_REF_PATTERN = /^(secret|vault|env-ref):\/\/[A-Za-z0-9._/-]+$/;

export function scanForbiddenContent(node: unknown, path: string[]): void {
  if (typeof node === "string") {
    if (SECRET_VALUE_PATTERN.test(node)) {
      throw new BrokerError(
        "PLAINTEXT_CREDENTIAL",
        `Plaintext credential material is forbidden at ${path.join(".") || "<root>"}`,
      );
    }
    return;
  }
  if (Array.isArray(node)) {
    node.forEach((item, index) => scanForbiddenContent(item, [...path, String(index)]));
    return;
  }
  if (node && typeof node === "object") {
    for (const [key, value] of Object.entries(node)) {
      const lower = key.toLowerCase();
      const forbiddenCode = FORBIDDEN_KEY_CODES[lower];
      if (forbiddenCode) {
        throw new BrokerError(
          forbiddenCode,
          `Field '${[...path, key].join(".")}' is forbidden by execution policy`,
        );
      }
      if (
        SECRET_KEY_PATTERN.test(key) &&
        !NON_SECRET_REF_KEYS.has(lower) &&
        value !== null &&
        value !== undefined &&
        value !== ""
      ) {
        if (typeof value !== "string" || !SECRET_REF_PATTERN.test(value)) {
          throw new BrokerError(
            "PLAINTEXT_CREDENTIAL",
            `Plaintext credential field '${[...path, key].join(".")}' is forbidden; use secret://, vault://, or env-ref://`,
          );
        }
      }
      scanForbiddenContent(value, [...path, key]);
    }
  }
}

export function normalizeRunSpecWire(spec: RunSpec): RunSpec {
  return {
    ...spec,
    event_id: spec.event_id ?? null,
    context_manifest: spec.context_manifest ?? null,
    authoring_profile: spec.authoring_profile ?? null,
    environment: {
      ...spec.environment,
      dependencies: spec.environment.dependencies ?? [],
      network_isolation: spec.environment.network_isolation ?? "ISOLATED",
      approved_targets: spec.environment.approved_targets ?? [],
      external_target_approved: spec.environment.external_target_approved ?? false,
    },
    write_scope: {
      ...spec.write_scope,
      allowed_paths: spec.write_scope.allowed_paths ?? [],
    },
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function normalizeStartRequest(rawBody: unknown): StartExecutionRequest {
  if (!isRecord(rawBody)) {
    throw new BrokerError("VALIDATION_FAILED", "Start request must be a JSON object");
  }
  if (rawBody["contract_version"] !== undefined) {
    const bundle = getSchemaBundle();
    assertSchema(bundle.validateExecutionStart, rawBody, "ExecutionAdapter start request");
    const identity = rawBody["identity"] as IdempotencyIdentity;
    const payload = rawBody["payload"] as Record<string, unknown>;
    const runSpec = payload["run_spec"] as RunSpec;
    if (
      identity.instance_id !== runSpec.instance_id ||
      identity.run_id !== runSpec.run_id
    ) {
      throw new BrokerError(
        "CROSS_ENGAGEMENT",
        "SPI identity instance_id/run_id does not match RunSpec",
      );
    }
    const spiDeadline = rawBody["deadline"] as SpiDeadline;
    return {
      run_spec: runSpec,
      attempt: identity.attempt,
      shard_keys: payload["shard_keys"] as string[],
      identity,
      deadline: {
        timeout_seconds: spiDeadline.timeout_seconds,
        ...(spiDeadline.deadline_at !== undefined ? { deadline_at: spiDeadline.deadline_at } : {}),
      },
    };
  }

  const allowed = new Set([
    "run_spec",
    "runner_profile",
    "policy",
    "attempt",
    "previous_execution_id",
    "shards",
    "shard_keys",
    "identity",
  ]);
  for (const key of Object.keys(rawBody)) {
    if (!allowed.has(key)) {
      throw new BrokerError("VALIDATION_FAILED", `Unknown start request field '${key}'`);
    }
  }
  const bundle = getSchemaBundle();
  if (rawBody["identity"] !== undefined) {
    assertSchema(bundle.validateIdempotencyIdentity, rawBody["identity"], "StartExecutionRequest.identity");
  }
  const attempt = rawBody["attempt"] ?? 1;
  if (typeof attempt !== "number" || !Number.isInteger(attempt) || attempt < 1 || attempt > 100) {
    throw new BrokerError("VALIDATION_FAILED", "attempt must be an integer in [1, 100]");
  }
  return {
    run_spec: rawBody["run_spec"] as RunSpec,
    ...(rawBody["runner_profile"] !== undefined
      ? { runner_profile: rawBody["runner_profile"] as RunnerProfileSelector }
      : {}),
    ...(rawBody["policy"] !== undefined ? { policy: rawBody["policy"] as PolicyDecision } : {}),
    attempt,
    ...(rawBody["previous_execution_id"] !== undefined
      ? { previous_execution_id: rawBody["previous_execution_id"] as string }
      : {}),
    ...(rawBody["shards"] !== undefined ? { shards: rawBody["shards"] as ShardInput[] } : {}),
    ...(rawBody["shard_keys"] !== undefined ? { shard_keys: rawBody["shard_keys"] as string[] } : {}),
    ...(rawBody["identity"] !== undefined ? { identity: rawBody["identity"] as IdempotencyIdentity } : {}),
  };
}

export function compileExecutionRequest(rawBody: unknown, ctx: PolicyContext): CompiledExecution {
  scanForbiddenContent(rawBody, []);
  const request = normalizeStartRequest(rawBody);
  const bundle = getSchemaBundle();
  assertSchema(bundle.validateRunSpec, request.run_spec, "RunSpec");
  const { config } = ctx;
  const runSpec = normalizeRunSpecWire(request.run_spec);

  if (
    runSpec.instance_id !== config.instanceId ||
    (runSpec.source.instance_id !== undefined && runSpec.source.instance_id !== config.instanceId) ||
    (request.identity !== undefined &&
      (request.identity.instance_id !== config.instanceId || request.identity.run_id !== runSpec.run_id))
  ) {
    throw new BrokerError(
      "CROSS_ENGAGEMENT",
      "RunSpec, source, or identity instance_id does not match the engagement bound to this broker",
    );
  }
  if ((runSpec.environment.class as string) === "production") {
    throw new BrokerError("POLICY_REJECTED", "Production environment class is forbidden for sandboxed execution");
  }
  if (runSpec.authoring_profile) {
    throw new BrokerError("POLICY_REJECTED", "authoring_profile is forbidden while agent_authoring is disabled");
  }
  if (request.policy !== undefined) {
    assertSchema(bundle.validatePolicyDecision, request.policy, "StartExecutionRequest.policy");
  }
  if (
    request.policy !== undefined &&
    runSpec.policy !== undefined &&
    canonicalJson(request.policy) !== canonicalJson(runSpec.policy)
  ) {
    throw new BrokerError(
      "POLICY_REJECTED",
      "StartExecutionRequest.policy must be identical to embedded run_spec.policy when both are present",
    );
  }
  if (request.policy !== undefined && runSpec.policy === undefined && !request.identity?.request_sha256) {
    throw new BrokerError(
      "POLICY_REJECTED",
      "StartExecutionRequest.policy without embedded run_spec.policy requires identity.request_sha256",
    );
  }
  const policyDecision = request.policy ?? runSpec.policy;
  if (!policyDecision || policyDecision.decision !== "allow") {
    throw new BrokerError("POLICY_REJECTED", "RunSpec has not been approved by deterministic policy");
  }
  if (request.identity?.request_sha256) {
    const digest = canonicalSha256(runSpec);
    if (request.identity.request_sha256 !== digest) {
      throw new BrokerError("IDEMPOTENCY_CONFLICT", "identity.request_sha256 does not match canonical RunSpec digest");
    }
  }
  if (runSpec.policy_ref) {
    const match = /@v([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?)$/.exec(runSpec.policy_ref);
    if (!match) {
      throw new BrokerError(
        "POLICY_REJECTED",
        "policy_ref must be an immutable versioned reference ending in @v<semver> matching policy.policy_version",
      );
    }
    if (match[1] !== policyDecision.policy_version) {
      throw new BrokerError("POLICY_REJECTED", "policy_ref version must match policy.policy_version");
    }
  }
  if (request.identity !== undefined) {
    if (request.identity.attempt !== request.attempt) {
      throw new BrokerError(
        "VALIDATION_FAILED",
        "identity.attempt must match the request attempt",
      );
    }
    if (request.identity.idempotency_key !== runSpec.idempotency_key) {
      throw new BrokerError(
        "IDEMPOTENCY_CONFLICT",
        "identity.idempotency_key must match run_spec.idempotency_key",
      );
    }
  }
  if (
    request.deadline?.deadline_at !== undefined &&
    Date.parse(request.deadline.deadline_at) <= Date.now()
  ) {
    throw new BrokerError("POLICY_REJECTED", "SPI start deadline_at has already expired");
  }
  const deadlineCandidates: number[] = [];
  if (runSpec.resources.deadline) {
    deadlineCandidates.push(Date.parse(runSpec.resources.deadline));
  }
  if (request.deadline?.deadline_at !== undefined) {
    deadlineCandidates.push(Date.parse(request.deadline.deadline_at));
  }
  if (runSpec.resources.deadline_seconds !== undefined) {
    deadlineCandidates.push(Date.now() + runSpec.resources.deadline_seconds * 1000);
  }
  if (request.deadline?.timeout_seconds !== undefined) {
    deadlineCandidates.push(Date.now() + request.deadline.timeout_seconds * 1000);
  }
  const deadlineMs = deadlineCandidates.length > 0 ? Math.min(...deadlineCandidates) : null;
  const deadlineAt = deadlineMs !== null ? new Date(deadlineMs).toISOString() : null;
  const timeoutCandidates: number[] = [];
  if (request.deadline?.timeout_seconds !== undefined) {
    timeoutCandidates.push(request.deadline.timeout_seconds);
  }
  if (runSpec.resources.deadline_seconds !== undefined) {
    timeoutCandidates.push(runSpec.resources.deadline_seconds);
  }
  if (deadlineMs !== null) {
    timeoutCandidates.push(Math.max(1, Math.floor((deadlineMs - Date.now()) / 1000)));
  }
  const maxTimeoutSec = timeoutCandidates.length > 0 ? Math.min(...timeoutCandidates) : null;

  const modelBudget = runSpec.resources.model_budget_usd ?? runSpec.resources.model_budget ?? 0;
  if (modelBudget > 0) {
    throw new BrokerError("POLICY_REJECTED", "Model budgets are not permitted for deterministic test execution");
  }
  const repairLimit = runSpec.resources.max_repair_iterations ?? runSpec.resources.repair_limit ?? 0;
  if (repairLimit > 0) {
    throw new BrokerError("POLICY_REJECTED", "Model repair iterations are disabled in M0/M1 deterministic execution");
  }
  if (runSpec.resources.deadline && Date.parse(runSpec.resources.deadline) <= Date.now()) {
    throw new BrokerError("POLICY_REJECTED", "RunSpec absolute deadline has already expired");
  }

  const selector = (request.runner_profile ?? runSpec.execution_profile) as RunnerProfileSelector;
  if (!selector || typeof selector.profile_id !== "string") {
    throw new BrokerError("PROFILE_NOT_FOUND", "A runner profile reference is required");
  }
  const loaded = ctx.profiles.get(selector.profile_id);
  if (!loaded) {
    throw new BrokerError("PROFILE_NOT_FOUND", `Unknown runner profile: ${selector.profile_id}`);
  }
  const { profile, digest: profileDigest } = loaded;
  const requestedDigest = selector.sha256 ?? selector.digest;
  if (selector.version !== profile.version || (requestedDigest !== undefined && requestedDigest !== profileDigest)) {
    throw new BrokerError(
      "PROFILE_SIGNATURE_INVALID",
      "Runner profile reference version or digest does not match the signed profile",
    );
  }
  if (!PINNED_IMAGE_PATTERN.test(profile.image)) {
    throw new BrokerError("MUTABLE_IMAGE", "Runner profile image is not digest-pinned");
  }
  if (selector.image !== undefined && (!PINNED_IMAGE_PATTERN.test(selector.image) || selector.image !== profile.image)) {
    throw new BrokerError("MUTABLE_IMAGE", "Requested image must be digest-pinned and match the signed profile image");
  }
  const imageDigest = profile.image.split("@")[1];
  if (runSpec.runner_image_digest !== imageDigest) {
    throw new BrokerError("MUTABLE_IMAGE", "RunSpec runner_image_digest does not match signed profile image digest");
  }
  for (const dep of runSpec.environment.dependencies ?? []) {
    if (!PINNED_IMAGE_PATTERN.test(dep.image)) {
      throw new BrokerError("MUTABLE_IMAGE", `Dependency '${dep.name}' image must be pinned by sha256 digest`);
    }
  }
  const egressPolicyRef = runSpec.environment.egress_policy_ref ?? runSpec.environment.egress_policy;
  if (egressPolicyRef !== profile.network_policy_ref) {
    throw new BrokerError(
      "POLICY_REJECTED",
      `RunSpec egress policy '${String(egressPolicyRef)}' does not match signed profile policy '${profile.network_policy_ref}'`,
    );
  }

  const networkIsolation = resolveNetworkIsolation(runSpec, profile, config);
  const suiteDigest =
    runSpec.source.suite_digest ??
    canonicalSha256({
      repository: runSpec.source.repository,
      revision: runSpec.source.revision,
      profile_digest: profileDigest,
      execution_profile: runSpec.execution_profile,
      acceptance_profile: runSpec.acceptance_profile,
    });

  const shardLimit = runSpec.resources.max_concurrent_shards ?? runSpec.resources.shard_limit ?? 1;
  const shardInputs = planShardInputs(
    runSpec,
    profile,
    profileDigest,
    shardLimit,
    request.shards,
    request.shard_keys,
  );
  const targetsSeen = new Set<string>();
  const shards: CompiledShard[] = shardInputs.map((input) => {
    const parameters = validateParameters(profile, input.parameters ?? {});
    const target = authorizeTarget(runSpec, profile, parameters, config, targetsSeen);
    enforceWorkloadCeilings(profile, parameters);

    const egressDestinations = [...profile.egress_destinations];
    if (target) {
      egressDestinations.push({ host: target.host, ports: [target.port], purpose: "test_target" });
    }
    const egressPlan = buildEgressPlan(egressDestinations, {
      resolverIp: config.dnsResolver,
      networkIsolation,
    });
    const { argv, cwd, env } = renderCommandArgv(profile, parameters);
    for (const token of [...argv, ...Object.values(env)]) {
      if (token.includes("${")) {
        throw new BrokerError("ARBITRARY_COMMAND", "Unresolved template placeholder in compiled command");
      }
    }
    const shardKey = computeShardKey(runSpec.run_id, profileDigest, suiteDigest, input.ordinal, input.total);
    const idempotencyKey = computeShardIdempotencyKey(config.instanceId, runSpec.run_id, request.attempt, shardKey);
    const sessionName = `sess_${sha256Hex(canonicalJson([config.instanceId, runSpec.run_id, shardKey, request.attempt])).slice(0, 32)}`;
    const resourceSize: ResourceSize =
      runSpec.environment.resource_size ?? profile.resources.resource_size ?? "small";
    const region = runSpec.environment.region ?? config.defaultRegion ?? null;
    const bootstrapScript = buildBootstrapScript({ plan: egressPlan });
    const evidencePaths = [
      ...(profile.required_evidence.includes("junit_xml")
        ? [String(parameters["junit_path"] ?? "/qaas/out/junit.xml")]
        : []),
      ...(profile.required_evidence.includes("k6_summary")
        ? [String(parameters["summary_path"] ?? "/qaas/out/k6-summary.json")]
        : []),
      ...(profile.required_evidence.includes("playwright_json") || profile.workload === "playwright"
        ? ["/qaas/out/playwright-results.json"]
        : []),
      "/qaas/out/egress-denials.json",
    ];
    const runnerCommand = buildRunnerExecCommand({
      argv,
      cwd,
      env,
      baseEnv: {
        LANG: profile.toolchain.locale,
        LC_ALL: profile.toolchain.locale,
        TZ: profile.toolchain.timezone,
        CI: "1",
        QAAS_SHARD_KEY: shardKey,
        QAAS_RUN_ID: runSpec.run_id,
      },
      maxReplayBytes: profile.max_output_bytes,
      maxArtifactBytes: ctx.config.artifactMaxBytes,
      evidencePaths,
      sessionName,
    });
    return {
      ordinal: input.ordinal,
      total: input.total,
      shardKey,
      suiteDigest,
      idempotencyKey,
      sessionName,
      parameters,
      argv,
      cwd,
      env,
      sandboxEnv: {
        QAAS_INSTANCE_ID: config.instanceId,
        QAAS_RUN_ID: runSpec.run_id,
        QAAS_SHARD_KEY: shardKey,
        QAAS_ATTEMPT: String(request.attempt),
        TZ: profile.toolchain.timezone,
        LANG: profile.toolchain.locale,
      },
      egressPlan,
      egressPolicySha256: computeEgressPolicyDigest(egressPlan),
      bootstrapScript,
      runnerCommand,
      resourceSize,
      region,
      targetHost: target?.host ?? null,
      targetPort: target?.port ?? null,
    };
  });

  if (targetsSeen.size > profile.ceilings.targets) {
    throw new BrokerError(
      "WORKLOAD_CEILING_EXCEEDED",
      `Distinct target count ${targetsSeen.size} exceeds profile ceiling ${profile.ceilings.targets}`,
    );
  }

  return {
    request,
    runSpec,
    runSpecSha256: canonicalSha256(runSpec),
    profile: loaded,
    attempt: request.attempt,
    previousExecutionId: request.previous_execution_id ?? null,
    sourceKey: sha256Hex(canonicalJson([config.instanceId, runSpec.source.repository])),
    deadlineAt,
    maxTimeoutSec,
    shards,
  };
}

export function computeSuiteDigest(runSpec: RunSpec, profileDigest: string): string {
  if (runSpec.source.suite_digest) return runSpec.source.suite_digest;
  return canonicalSha256({
    repository: runSpec.source.repository,
    revision: runSpec.source.revision,
    profile_digest: profileDigest,
    execution_profile: runSpec.execution_profile,
    acceptance_profile: runSpec.acceptance_profile,
  });
}

function planShardInputs(
  runSpec: RunSpec,
  profile: RunnerProfile,
  profileDigest: string,
  shardLimit: number,
  explicitShards?: ShardInput[],
  shardKeys?: string[],
): Array<{ ordinal: number; total: number; parameters: Record<string, unknown> }> {
  let total: number;
  let ordinals: number[];
  if (explicitShards) {
    if (explicitShards.length === 0) {
      throw new BrokerError("VALIDATION_FAILED", "shards must not be empty");
    }
    total = explicitShards[0]?.total ?? 1;
    if (explicitShards.some((s) => s.total !== total)) {
      throw new BrokerError("VALIDATION_FAILED", "All shards must declare the same total");
    }
    ordinals = explicitShards.map((s) => s.ordinal);
  } else if (shardKeys) {
    if (shardKeys.length === 0) {
      throw new BrokerError("VALIDATION_FAILED", "shard_keys must not be empty");
    }
    total = shardKeys.length;
    ordinals = shardKeys.map((key, idx) => {
      if (/^sha256:[0-9a-f]{64}$/.test(key)) {
        const resolvedSuite = computeSuiteDigest(runSpec, profileDigest);
        const expected = computeShardKey(runSpec.run_id, profileDigest, resolvedSuite, idx + 1, total);
        if (key !== expected) {
          throw new BrokerError("VALIDATION_FAILED", `shard_keys[${idx}] does not match deterministic shard key`);
        }
        return idx + 1;
      }
      const match = /^([1-9][0-9]*)(?:\/([1-9][0-9]*))?$/.exec(key);
      if (!match) {
        throw new BrokerError("VALIDATION_FAILED", `Invalid shard key '${key}'`);
      }
      if (match[2] && Number(match[2]) !== total) {
        throw new BrokerError("VALIDATION_FAILED", `Shard key '${key}' total disagrees with shard_keys length`);
      }
      return Number(match[1]);
    });
  } else {
    total = 1;
    ordinals = [1];
  }

  if (total > shardLimit) {
    throw new BrokerError("WORKLOAD_CEILING_EXCEEDED", `Shard count ${total} exceeds RunSpec shard limit ${shardLimit}`);
  }
  const sorted = [...ordinals].sort((a, b) => a - b);
  if (sorted.length !== total || sorted.some((ord, idx) => ord !== idx + 1)) {
    throw new BrokerError("VALIDATION_FAILED", "Shard ordinals must be contiguous 1..total with no duplicates");
  }

  const derivedDefaults = deriveDefaultParameters(runSpec, profile);
  const byOrdinal = new Map((explicitShards ?? []).map((s) => [s.ordinal, s.parameters ?? {}]));
  const baseParams = explicitShards ? { ...derivedDefaults, ...(explicitShards[0]?.parameters ?? {}) } : derivedDefaults;
  const native = profile.native_sharding;
  if (profile.workload === "playwright" && total > (native?.kind === "playwright" ? native.max_shards : 1)) {
    throw new BrokerError("WORKLOAD_CEILING_EXCEEDED", `Playwright shard count ${total} exceeds native ceiling`);
  }
  if (profile.workload === "k6" && native?.kind === "k6") {
    if (total > native.max_instances) {
      throw new BrokerError("WORKLOAD_CEILING_EXCEEDED", `k6 instance count ${total} exceeds ceiling ${native.max_instances}`);
    }
    const totalVusRaw = baseParams["vus"] ?? Math.min(10, native.max_vus_per_instance) * total;
    if (typeof totalVusRaw !== "number" || !Number.isInteger(totalVusRaw) || totalVusRaw < total) {
      throw new BrokerError("WORKLOAD_CEILING_EXCEEDED", "k6 total VUs must be an integer >= instance count");
    }
    if (totalVusRaw > profile.ceilings.max_vus) {
      throw new BrokerError("WORKLOAD_CEILING_EXCEEDED", `k6 total VUs ${totalVusRaw} exceeds ceiling ${profile.ceilings.max_vus}`);
    }
    const baseVus = Math.floor(totalVusRaw / total);
    const remainder = totalVusRaw % total;
    return sorted.map((ordinal) => {
      const instanceVus = baseVus + (ordinal <= remainder ? 1 : 0);
      if (instanceVus < 1 || instanceVus > native.max_vus_per_instance) {
        throw new BrokerError("WORKLOAD_CEILING_EXCEEDED", `k6 instance VUs ${instanceVus} exceeds per-instance ceiling`);
      }
      return {
        ordinal,
        total,
        parameters: {
          ...derivedDefaults,
          ...(byOrdinal.get(ordinal) ?? {}),
          segment_start: `${ordinal - 1}/${total}`,
          segment_end: `${ordinal}/${total}`,
          vus: instanceVus,
        },
      };
    });
  }
  if (profile.workload === "playwright") {
    const workersRaw = baseParams["workers"] ?? Math.min(2, profile.ceilings.browsers);
    if (typeof workersRaw !== "number" || !Number.isInteger(workersRaw) || workersRaw < 1 || workersRaw > profile.ceilings.browsers) {
      throw new BrokerError("WORKLOAD_CEILING_EXCEEDED", `Playwright workers ${String(workersRaw)} exceeds ceiling ${profile.ceilings.browsers}`);
    }
    return sorted.map((ordinal) => ({
      ordinal,
      total,
      parameters: {
        ...derivedDefaults,
        ...(byOrdinal.get(ordinal) ?? {}),
        shard_index: ordinal,
        shard_total: total,
        workers: workersRaw,
      },
    }));
  }
  return sorted.map((ordinal) => ({
    ordinal,
    total,
    parameters: { ...derivedDefaults, ...(byOrdinal.get(ordinal) ?? {}) },
  }));
}

function deriveDefaultParameters(runSpec: RunSpec, profile: RunnerProfile): Record<string, unknown> {
  const derived: Record<string, unknown> = {};
  for (const [name, spec] of Object.entries(profile.parameters)) {
    if (spec.default !== undefined) {
      derived[name] = spec.default;
    }
  }
  for (const key of ["suite_path", "script_path"] as const) {
    if (profile.parameters[key]?.required && derived[key] === undefined) {
      derived[key] = runSpec.playbook;
    }
  }
  if (profile.parameters["target_url"]?.required && derived["target_url"] === undefined) {
    const firstTarget = runSpec.environment.approved_targets?.[0];
    if (firstTarget) {
      derived["target_url"] = firstTarget;
    }
  }
  return derived;
}

function resolveNetworkIsolation(
  runSpec: RunSpec,
  profile: RunnerProfile,
  config: BrokerConfig,
): NetworkIsolation {
  const requested = runSpec.environment.network_isolation ?? "ISOLATED";
  if (runSpec.environment.sandbox_profile && runSpec.environment.sandbox_profile !== requested) {
    throw new BrokerError("POLICY_REJECTED", "environment.sandbox_profile must match network_isolation");
  }
  if (requested === "ISOLATED" && profile.network_isolation === "ISOLATED") {
    return "ISOLATED";
  }
  const targets = runSpec.environment.approved_targets ?? [];
  const allPrivateApproved =
    targets.length > 0 &&
    targets.every((candidate) => {
      const host = new URL(candidate).hostname.toLowerCase();
      return config.approvedTargets.find((t) => t.host === host)?.allow_private_network === true;
    });
  if (
    requested === "PRIVATE" &&
    profile.network_isolation === "PRIVATE" &&
    profile.allow_private_network &&
    config.allowPrivateNetwork &&
    Boolean(runSpec.environment.authorization_ref) &&
    allPrivateApproved
  ) {
    return "PRIVATE";
  }
  throw new BrokerError(
    "PRIVATE_NETWORK_UNAPPROVED",
    "PRIVATE network isolation requires signed PRIVATE profile, broker opt-in, authorization_ref, and narrowly approved private targets",
  );
}

function authorizeTarget(
  runSpec: RunSpec,
  profile: RunnerProfile,
  parameters: Record<string, ParameterValue>,
  config: BrokerConfig,
  targetsSeen: Set<string>,
): { host: string; port: number } | null {
  const rawTarget = parameters["target_url"];
  if (rawTarget === undefined) {
    if (profile.ceilings.targets > 0 || runSpec.environment.external_target_approved) {
      throw new BrokerError("UNAPPROVED_TARGET", `Profile ${profile.profile_id} requires an explicitly approved target_url`);
    }
    return null;
  }
  if (typeof rawTarget !== "string") {
    throw new BrokerError("UNAPPROVED_TARGET", "target_url must be a string");
  }
  const url = new URL(rawTarget);
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    isIP(host) !== 0 ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    isForbiddenControlOrMetadataHost(host)
  ) {
    throw new BrokerError(
      "UNAPPROVED_TARGET",
      `Target host '${host}' must be an approved DNS hostname and not a raw IP, localhost, or metadata/control endpoint`,
    );
  }
  const port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80;
  const runSpecTargets = runSpec.environment.approved_targets ?? [];
  if (runSpecTargets.length === 0) {
    throw new BrokerError("UNAPPROVED_TARGET", `Target '${host}' requires RunSpec environment.approved_targets`);
  }
  const inRunSpec = runSpecTargets.some((candidate) => {
    const c = new URL(candidate);
    const cPort = c.port ? Number(c.port) : c.protocol === "https:" ? 443 : 80;
    return c.hostname.toLowerCase() === host && cPort === port;
  });
  if (!inRunSpec) {
    throw new BrokerError("UNAPPROVED_TARGET", `Target '${host}:${port}' is not listed in RunSpec approved_targets`);
  }
  const brokerTarget = config.approvedTargets.find((t) => t.host === host);
  if (config.approvedTargets.length > 0) {
    if (!brokerTarget) {
      throw new BrokerError("UNAPPROVED_TARGET", `Target '${host}' is not in the broker approved target allowlist`);
    }
    if (!brokerTarget.ports.includes(port)) {
      throw new BrokerError("UNAPPROVED_TARGET", `Target '${host}:${port}' uses an unapproved port`);
    }
  }
  if (profile.workload === "k6" || profile.workload === "security") {
    if (!runSpec.environment.external_target_approved || !runSpec.environment.authorization_ref) {
      throw new BrokerError(
        "UNAPPROVED_TARGET",
        `Externally targeted ${profile.workload} runs require external_target_approved=true and authorization_ref`,
      );
    }
    if (brokerTarget) {
      if ((profile.workload === "k6") && !brokerTarget.allow_load) {
        throw new BrokerError("UNAPPROVED_TARGET", `Target '${host}' is not approved for load generation`);
      }
      if (profile.workload === "security" && !brokerTarget.allow_security) {
        throw new BrokerError("UNAPPROVED_TARGET", `Target '${host}' is not approved for security testing`);
      }
    }
  }
  targetsSeen.add(`${host}:${port}`);
  return { host, port };
}

function enforceWorkloadCeilings(
  profile: RunnerProfile,
  parameters: Record<string, ParameterValue>,
): void {
  const vus = parameters["vus"];
  if (typeof vus === "number" && vus > profile.ceilings.max_vus) {
    throw new BrokerError("WORKLOAD_CEILING_EXCEEDED", `Requested ${vus} VUs exceeds ceiling ${profile.ceilings.max_vus}`);
  }
  const workers = parameters["workers"];
  if (typeof workers === "number" && workers > profile.ceilings.browsers) {
    throw new BrokerError("WORKLOAD_CEILING_EXCEEDED", `Requested ${workers} browser workers exceeds ceiling ${profile.ceilings.browsers}`);
  }
  const rateLimit = parameters["rate_limit"];
  if (typeof rateLimit === "number" && rateLimit > profile.ceilings.max_rps) {
    throw new BrokerError("WORKLOAD_CEILING_EXCEEDED", `Requested rate ${rateLimit} exceeds ceiling ${profile.ceilings.max_rps}`);
  }
}
