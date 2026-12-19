import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import Ajv2020Import, {
  type ErrorObject,
  type Options as AjvOptions,
  type ValidateFunction,
} from "ajv/dist/2020.js";
import addFormatsImport from "ajv-formats";
import { BrokerError } from "./errors.js";

interface AjvInstance {
  addSchema(schema: Record<string, unknown>): void;
  getSchema(key: string): ValidateFunction | undefined;
}

const Ajv2020Ctor = (
  typeof Ajv2020Import === "function"
    ? Ajv2020Import
    : (Ajv2020Import as unknown as { default: new (opts?: AjvOptions) => AjvInstance }).default
) as new (opts?: AjvOptions) => AjvInstance;

const addFormats = (
  typeof addFormatsImport === "function"
    ? addFormatsImport
    : (addFormatsImport as unknown as { default: (ajv: AjvInstance) => void }).default
);

export const CONTRACT_VERSION = "1.1.0";
export const TERMINAL_OUTCOMES = [
  "passed",
  "failed",
  "infrastructure_failed",
  "cancelled",
  "quarantined",
  "incomplete",
] as const;

export type TerminalOutcome = (typeof TERMINAL_OUTCOMES)[number];

export const SHARD_STATES = [
  "queued",
  "provisioning",
  "bootstrapping",
  "running",
  "reconciling",
  "unknown",
  ...TERMINAL_OUTCOMES,
] as const;

export type ShardState = (typeof SHARD_STATES)[number];
export type ExecutionState = "queued" | "running" | "reconciling" | "terminal";
export type NetworkIsolation = "ISOLATED" | "PRIVATE";
export type ResourceSize = "small" | "medium" | "large" | "xlarge";
export type WorkloadKind =
  | "unit"
  | "integration"
  | "api_contract"
  | "playwright"
  | "k6"
  | "security"
  | "exploratory";

export interface ProfileRef {
  profile_id: string;
  version: string;
  sha256?: string;
}

export interface PolicyDecision {
  decision: "allow";
  policy_version: string;
  checked_by: string;
  checked_at?: string | null;
}

export interface RunSpec {
  schema_version: string;
  instance_id: string;
  event_id?: string | null;
  intent_id: string;
  run_id: string;
  idempotency_key: string;
  playbook: string;
  source: {
    repository: string;
    revision: string;
    suite_digest?: string;
    project?: string;
    instance_id?: string;
  };
  context_manifest?: string | null;
  authoring_profile?: ProfileRef | null;
  execution_profile: ProfileRef;
  acceptance_profile: ProfileRef;
  environment: {
    class: string;
    data_class: "synthetic" | "internal";
    dependencies?: Array<{ name: string; image: string }>;
    egress_policy_ref?: string;
    egress_policy?: string;
    region?: string;
    network_isolation?: NetworkIsolation;
    resource_size?: ResourceSize;
    sandbox_profile?: NetworkIsolation;
    approved_targets?: string[];
    external_target_approved?: boolean;
    authorization_ref?: string;
  };
  resources: {
    deadline_seconds?: number;
    deadline?: string;
    max_repair_iterations?: number;
    repair_limit?: number;
    model_budget_usd?: number;
    model_budget?: number;
    max_concurrent_shards?: number;
    shard_limit?: number;
  };
  write_scope: {
    type: "none" | "report_only" | "issue_only" | "pull_request_only" | "test_paths" | "branch";
    allowed_paths?: string[];
  };
  runner_image_digest: string;
  policy_ref?: string;
  policy?: PolicyDecision;
}

export interface IdempotencyIdentity {
  instance_id: string;
  run_id: string;
  attempt: number;
  shard_id?: string | null;
  idempotency_key: string;
  request_sha256?: string;
}

export interface AdapterErrorShape {
  error_class: string;
  code: string;
  message: string;
  retryable: boolean;
  outcome_unknown: boolean;
  details_ref?: string | null;
}

export interface OperationResult {
  contract_version: string;
  identity: IdempotencyIdentity;
  state: "accepted" | "running" | "waiting" | "succeeded" | "failed" | "cancelled" | "unknown";
  provider_handle: string | null;
  accepted_at: string;
  updated_at: string;
  error: AdapterErrorShape | null;
}

export interface HealthResult {
  contract_version: string;
  healthy: boolean;
  checked_at: string;
  capabilities: string[];
  error: AdapterErrorShape | null;
}

export interface ProvisionIntent {
  intent_id: string;
  idempotency_key: string;
  execution_id: string;
  shard_key: string;
  attempt: number;
  profile_digest: string;
  image: string;
  region: string | null;
  network_isolation: NetworkIsolation;
  resource_size: ResourceSize;
  egress_policy_sha256: string;
  session_name: string;
  state: "intended" | "creating" | "bound" | "destroyed";
  created_at: string;
}

export interface ToolchainProvenance {
  runtime: string;
  runtime_version: string;
  browser_version: string | null;
  driver_version: string | null;
  dependency_lock_digest: string | null;
  locale: string;
  timezone: string;
  seed: number;
  synthetic_data_snapshot: string | null;
}

export interface ArtifactManifestEntry {
  name: string;
  evidence_kind: string;
  path: string;
  media_type: string;
  size_bytes: number;
  sha256: string;
  truncated: boolean;
  download_path?: string;
  staged_sha256?: string;
  staged_size_bytes?: number;
}

export interface SandboxProvenance {
  sandbox_id: string;
  provision_intent_id: string;
  image: string;
  region: string;
  resource_size: ResourceSize;
  network_isolation: NetworkIsolation;
  runner_uid: number;
  runner_gid: number;
  egress_policy_sha256: string;
  egress_ruleset_sha256: string | null;
  toolchain: ToolchainProvenance;
  dependencies: Array<{ name: string; image: string }>;
  source_revision: string;
  suite_digest: string;
  destroyed: boolean;
  variations: string[];
}

export interface ShardAttemptRecord {
  attempt: number;
  shard_key: string;
  idempotency_key: string;
  state: ShardState;
  outcome: TerminalOutcome | "unknown" | null;
  classification: string | null;
  error_code: string | null;
  message: string | null;
  retryable: boolean;
  retry_of_execution_id: string | null;
  provision_intent: ProvisionIntent | null;
  sandbox_id: string | null;
  session_name: string | null;
  exit_code: number | null;
  timed_out: boolean;
  truncated: boolean;
  started_at: string;
  ended_at: string | null;
  artifacts: ArtifactManifestEntry[];
  missing_evidence: string[];
  egress_denials: number;
  report_data?: Record<string, unknown>;
  provenance: SandboxProvenance | null;
}

export interface ShardRecord {
  shard_key: string;
  ordinal: number;
  total: number;
  suite_digest: string;
  current_attempt: number;
  state: ShardState;
  outcome: TerminalOutcome | "unknown" | null;
  parameters: Record<string, string | number | boolean>;
  attempts: ShardAttemptRecord[];
}

export interface ExecutionRecord {
  execution_id: string;
  instance_id: string;
  run_id: string;
  intent_id: string;
  idempotency_key: string;
  run_spec_sha256: string;
  attempt: number;
  previous_execution_id: string | null;
  source_key: string;
  source_revision: string;
  dependencies: Array<{ name: string; image: string }>;
  workload: WorkloadKind;
  profile_id: string;
  profile_version: string;
  profile_digest: string;
  state: ExecutionState;
  outcome: TerminalOutcome | "unknown" | null;
  complete: boolean;
  missing_required: string[];
  cancellation_requested: boolean;
  cancellation_reason: string | null;
  deadline_at?: string | null;
  created_at: string;
  updated_at: string;
  shards: ShardRecord[];
}

export interface LogChunk {
  sequence: number;
  execution_id: string;
  shard_key: string;
  attempt: number;
  stream: "stdout" | "stderr" | "broker";
  text: string;
  truncated: boolean;
  timestamp: string;
}

export interface CompiledProfileSummary {
  profile_id: string;
  version: string;
  workload: WorkloadKind;
  image: string;
  digest: string;
  network_isolation: NetworkIsolation;
  egress_policy_ref: string;
}

interface SchemaBundle {
  ajv: AjvInstance;
  validateRunSpec: ValidateFunction;
  validatePolicyDecision: ValidateFunction;
  validateIdempotencyIdentity: ValidateFunction;
  validateExecutionStart: ValidateFunction;
  validateSandboxStart: ValidateFunction;
  validateStatusRequest: ValidateFunction;
  validateCancelRequest: ValidateFunction;
  validateReconcileRequest: ValidateFunction;
  validateHealthRequest: ValidateFunction;
}

let cachedBundle: SchemaBundle | undefined;

export function resolveContractsDir(explicit?: string): string {
  const candidate = explicit ?? process.env["QAAS_CONTRACTS_DIR"];
  if (candidate) {
    const resolved = path.resolve(candidate);
    if (!existsSync(path.join(resolved, "v1", "run-spec.json"))) {
      throw new BrokerError("STATE_UNAVAILABLE", `Canonical contracts directory not found at ${resolved}`);
    }
    return resolved;
  }
  let dir = path.dirname(fileURLToPath(import.meta.url));
  for (let depth = 0; depth < 8; depth += 1) {
    if (existsSync(path.join(dir, "contracts", "v1", "run-spec.json"))) {
      return path.join(dir, "contracts");
    }
    const parent = path.dirname(dir);
    if (parent === dir) {
      break;
    }
    dir = parent;
  }
  throw new BrokerError("STATE_UNAVAILABLE", "Unable to locate canonical contracts/v1 directory");
}

function readSchema(contractsDir: string, relativePath: string): Record<string, unknown> {
  return JSON.parse(readFileSync(path.join(contractsDir, relativePath), "utf8")) as Record<
    string,
    unknown
  >;
}

export function getSchemaBundle(contractsDir = resolveContractsDir()): SchemaBundle {
  if (cachedBundle && contractsDir === resolveContractsDir()) {
    return cachedBundle;
  }
  const ajv = new Ajv2020Ctor({ allErrors: true, strict: true, strictRequired: false });
  addFormats(ajv);
  for (const rel of [
    "v1/common.json",
    "v1/run-spec.json",
    "adapter-spi/v1/common.json",
    "adapter-spi/v1/execution-adapter.json",
    "adapter-spi/v1/sandbox-adapter.json",
  ]) {
    ajv.addSchema(readSchema(contractsDir, rel));
  }
  const bundle: SchemaBundle = {
    ajv,
    validateRunSpec: mustGetSchema(ajv, "https://factory.internal/schemas/qaas/v1/run-spec.json"),
    validatePolicyDecision: mustGetSchema(
      ajv,
      "https://factory.internal/schemas/qaas/v1/common.json#/$defs/PolicyDecision",
    ),
    validateIdempotencyIdentity: mustGetSchema(
      ajv,
      "https://factory.internal/schemas/qaas/adapter-spi/v1/common.json#/$defs/idempotencyIdentity",
    ),
    validateExecutionStart: mustGetSchema(
      ajv,
      "https://factory.internal/schemas/qaas/adapter-spi/v1/execution-adapter.json#/properties/start",
    ),
    validateSandboxStart: mustGetSchema(
      ajv,
      "https://factory.internal/schemas/qaas/adapter-spi/v1/sandbox-adapter.json#/properties/start",
    ),
    validateStatusRequest: mustGetSchema(
      ajv,
      "https://factory.internal/schemas/qaas/adapter-spi/v1/common.json#/$defs/statusRequest",
    ),
    validateCancelRequest: mustGetSchema(
      ajv,
      "https://factory.internal/schemas/qaas/adapter-spi/v1/common.json#/$defs/cancelRequest",
    ),
    validateReconcileRequest: mustGetSchema(
      ajv,
      "https://factory.internal/schemas/qaas/adapter-spi/v1/common.json#/$defs/reconcileRequest",
    ),
    validateHealthRequest: mustGetSchema(
      ajv,
      "https://factory.internal/schemas/qaas/adapter-spi/v1/sandbox-adapter.json#/properties/health",
    ),
  };
  if (contractsDir === resolveContractsDir()) {
    cachedBundle = bundle;
  }
  return bundle;
}

function mustGetSchema(ajv: AjvInstance, key: string): ValidateFunction {
  const validator = ajv.getSchema(key);
  if (!validator) {
    throw new BrokerError("STATE_UNAVAILABLE", `Failed to compile canonical schema ${key}`);
  }
  return validator;
}

export function assertSchema(
  validator: ValidateFunction,
  value: unknown,
  label: string,
): void {
  if (!validator(value)) {
    throw new BrokerError("VALIDATION_FAILED", `${label} failed schema validation: ${formatAjvErrors(validator.errors)}`);
  }
}

export function formatAjvErrors(errors: ErrorObject[] | null | undefined): string {
  if (!errors || errors.length === 0) {
    return "unknown schema error";
  }
  return errors
    .slice(0, 8)
    .map((err) => `${err.instancePath || "<root>"} ${err.message ?? err.keyword}`)
    .join("; ");
}
