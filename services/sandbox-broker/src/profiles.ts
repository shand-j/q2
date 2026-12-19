import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { canonicalJson, computeProfileDigest, hmacSha256Hex, timingSafeEqualHex } from "./canonical.js";
import type { NetworkIsolation, ResourceSize, ToolchainProvenance, WorkloadKind } from "./contracts.js";
import { BrokerError } from "./errors.js";
import { isForbiddenControlOrMetadataHost } from "./egress.js";
import type { KeyringOptions, ProfileKeyring, ProfileSigningKey } from "./keyring.js";

export const DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;
export const CANONICAL_PINNED_IMAGE_PATTERN =
  /^[a-z0-9][a-z0-9._\/-]*(?::[0-9]+)?(?:\/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}$/;
export const PINNED_IMAGE_PATTERN =
  /^[a-z0-9][a-z0-9._\/-]*(?::[0-9]+)?(?:\/[a-z0-9._-]+)*(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$/;
export const PROFILE_ID_PATTERN = /^[a-z0-9][a-z0-9-]{1,63}$/;
export const SEMVER_PATTERN = /^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$/;

export type ParameterType = "string" | "path" | "url" | "integer" | "boolean" | "revision" | "digest";
export type ParameterValue = string | number | boolean;

export interface ParameterSpec {
  type: ParameterType;
  required: boolean;
  default?: ParameterValue;
  pattern?: string;
  min?: number;
  max?: number;
  enum?: string[];
}

export interface EgressDestination {
  host: string;
  ports: number[];
  purpose: "package_registry" | "test_target" | "artifact_store" | "dns" | "proxy" | "other";
}

export type NativeSharding =
  | { kind: "playwright"; max_shards: number; report_format: "blob" }
  | {
      kind: "k6";
      max_instances: number;
      max_vus_per_instance: number;
      max_rps_per_instance: number;
    };

export interface CommandTemplate {
  cwd: string;
  argv: string[];
  env: Record<string, string>;
}

export interface ProfileSignature {
  algorithm: "HMAC-SHA256";
  key_id: string;
  digest: string;
  value: string;
}

export interface RunnerProfile {
  schema_version: "1.0.0";
  profile_id: string;
  version: string;
  workload: WorkloadKind;
  image: string;
  command_template_id: string;
  command_templates: Record<string, CommandTemplate>;
  parameters: Record<string, ParameterSpec>;
  resources: { cpu: number; memoryGB: number; resource_size?: ResourceSize };
  timeout_sec: number;
  max_output_bytes: number;
  network_policy_ref: string;
  network_isolation: NetworkIsolation;
  allow_private_network: boolean;
  egress_destinations: EgressDestination[];
  isolation_profile: string;
  required_evidence: string[];
  native_sharding: NativeSharding | null;
  toolchain: ToolchainProvenance;
  ceilings: {
    browsers: number;
    load_generators: number;
    fuzzers: number;
    targets: number;
    max_vus: number;
    max_rps: number;
  };
  signature?: ProfileSignature;
}

export interface LoadedRunnerProfile {
  profile: RunnerProfile;
  digest: string;
}

const WORKLOADS = new Set<WorkloadKind>([
  "unit",
  "integration",
  "api_contract",
  "playwright",
  "k6",
  "security",
  "exploratory",
]);
const PARAMETER_TYPES = new Set<ParameterType>([
  "string",
  "path",
  "url",
  "integer",
  "boolean",
  "revision",
  "digest",
]);
const EGRESS_PURPOSES = new Set([
  "package_registry",
  "test_target",
  "artifact_store",
  "dns",
  "proxy",
  "other",
]);
const RESOURCE_SIZES = new Set<ResourceSize>(["small", "medium", "large", "xlarge"]);
const FORBIDDEN_ENV_PATTERN = /^(RAILWAY_|AWS_|GOOGLE_|AZURE_|DOCKER_|KUBERNETES_|QAAS_SIGNING_)/i;

function fail(reason: string): never {
  throw new BrokerError("PROFILE_SIGNATURE_INVALID", `Invalid runner profile: ${reason}`);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function checkKeys(record: Record<string, unknown>, allowed: readonly string[], label: string): void {
  const permitted = new Set(allowed);
  for (const key of Object.keys(record)) {
    if (!permitted.has(key)) {
      fail(`${label} has unknown field '${key}'`);
    }
  }
}

function reqString(value: unknown, label: string, pattern?: RegExp, max = 512): string {
  if (typeof value !== "string" || value.length === 0 || value.length > max) {
    fail(`${label} must be a non-empty string of at most ${max} chars`);
  }
  if (pattern && !pattern.test(value)) {
    fail(`${label} has invalid format`);
  }
  return value;
}

function reqInt(value: unknown, label: string, min: number, max: number): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    fail(`${label} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function reqBool(value: unknown, label: string): boolean {
  if (typeof value !== "boolean") {
    fail(`${label} must be a boolean`);
  }
  return value;
}

function optDigest(value: unknown, label: string): string | null {
  if (value === null) {
    return null;
  }
  return reqString(value, label, DIGEST_PATTERN, 71);
}

export function parseRunnerProfile(raw: unknown): RunnerProfile {
  if (!isRecord(raw)) {
    fail("profile must be a JSON object");
  }
  checkKeys(
    raw,
    [
      "schema_version",
      "profile_id",
      "version",
      "workload",
      "image",
      "command_template_id",
      "command_templates",
      "parameters",
      "resources",
      "timeout_sec",
      "max_output_bytes",
      "network_policy_ref",
      "egress_policy_ref",
      "network_isolation",
      "allow_private_network",
      "egress_destinations",
      "isolation_profile",
      "required_evidence",
      "native_sharding",
      "toolchain",
      "ceilings",
      "signature",
    ],
    "profile",
  );
  if (raw["schema_version"] !== "1.0.0") {
    fail("schema_version must be 1.0.0");
  }
  const profileId = reqString(raw["profile_id"], "profile_id", PROFILE_ID_PATTERN, 64);
  const version = reqString(raw["version"], "version", SEMVER_PATTERN, 64);
  const workload = raw["workload"] as WorkloadKind;
  if (!WORKLOADS.has(workload)) {
    fail(`unsupported workload ${String(raw["workload"])}`);
  }
  const image = reqString(raw["image"], "image", PINNED_IMAGE_PATTERN, 512);
  const commandTemplateId = reqString(
    raw["command_template_id"],
    "command_template_id",
    PROFILE_ID_PATTERN,
    64,
  );

  if (!isRecord(raw["command_templates"]) || Object.keys(raw["command_templates"]).length === 0) {
    fail("command_templates must be a non-empty object");
  }
  const commandTemplates: Record<string, CommandTemplate> = {};
  for (const [name, tplRaw] of Object.entries(raw["command_templates"])) {
    if (!PROFILE_ID_PATTERN.test(name) || !isRecord(tplRaw)) {
      fail(`invalid command template '${name}'`);
    }
    checkKeys(tplRaw, ["cwd", "argv", "env"], `command_templates.${name}`);
    const cwd = reqString(tplRaw["cwd"], `${name}.cwd`, /^\/[A-Za-z0-9_./-]+$/, 256);
    if (cwd.split("/").includes("..")) {
      fail(`${name}.cwd must not traverse upward`);
    }
    if (!Array.isArray(tplRaw["argv"]) || tplRaw["argv"].length === 0 || tplRaw["argv"].length > 64) {
      fail(`${name}.argv must be a non-empty array of at most 64 tokens`);
    }
    const argv = tplRaw["argv"].map((token, idx) => {
      const text = reqString(token, `${name}.argv[${idx}]`, undefined, 1024);
      if (text.includes("\0")) {
        fail(`${name}.argv[${idx}] contains NUL byte`);
      }
      return text;
    });
    const envRaw = tplRaw["env"];
    if (!isRecord(envRaw)) {
      fail(`${name}.env must be an object`);
    }
    const env: Record<string, string> = {};
    for (const [envKey, envVal] of Object.entries(envRaw)) {
      if (!/^[A-Z][A-Z0-9_]*$/.test(envKey) || FORBIDDEN_ENV_PATTERN.test(envKey)) {
        fail(`${name}.env contains forbidden variable ${envKey}`);
      }
      env[envKey] = reqString(envVal, `${name}.env.${envKey}`, undefined, 1024);
    }
    commandTemplates[name] = { cwd, argv, env };
  }

  if (!isRecord(raw["parameters"])) {
    fail("parameters must be an object");
  }
  const parameters: Record<string, ParameterSpec> = {};
  for (const [name, specRaw] of Object.entries(raw["parameters"])) {
    if (!/^[a-z][a-z0-9_]{0,63}$/.test(name) || !isRecord(specRaw)) {
      fail(`invalid parameter name '${name}'`);
    }
    checkKeys(
      specRaw,
      ["type", "required", "default", "pattern", "min", "max", "enum"],
      `parameters.${name}`,
    );
    const type = specRaw["type"] as ParameterType;
    if (!PARAMETER_TYPES.has(type)) {
      fail(`parameters.${name}.type is unsupported`);
    }
    const required = reqBool(specRaw["required"], `parameters.${name}.required`);
    const spec: ParameterSpec = { type, required };
    if (specRaw["default"] !== undefined) {
      const def = specRaw["default"];
      if (
        typeof def !== "string" &&
        typeof def !== "boolean" &&
        !(typeof def === "number" && Number.isInteger(def))
      ) {
        fail(`parameters.${name}.default must be a scalar string, integer, or boolean`);
      }
      spec.default = def;
    }
    if (specRaw["pattern"] !== undefined) {
      const pattern = reqString(specRaw["pattern"], `parameters.${name}.pattern`, undefined, 300);
      try {
        new RegExp(pattern);
      } catch {
        fail(`parameters.${name}.pattern is not a valid regular expression`);
      }
      spec.pattern = pattern;
    }
    if (specRaw["min"] !== undefined) {
      spec.min = reqInt(specRaw["min"], `parameters.${name}.min`, Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER);
    }
    if (specRaw["max"] !== undefined) {
      spec.max = reqInt(specRaw["max"], `parameters.${name}.max`, Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER);
    }
    if (specRaw["enum"] !== undefined) {
      if (!Array.isArray(specRaw["enum"]) || specRaw["enum"].length === 0) {
        fail(`parameters.${name}.enum must be a non-empty string array`);
      }
      spec.enum = specRaw["enum"].map((v, i) => reqString(v, `parameters.${name}.enum[${i}]`, undefined, 256));
    }
    parameters[name] = spec;
  }

  if (!isRecord(raw["resources"])) {
    fail("resources must be an object");
  }
  checkKeys(raw["resources"], ["cpu", "memoryGB", "resource_size"], "resources");
  const cpu = raw["resources"]["cpu"];
  const memoryGB = raw["resources"]["memoryGB"];
  if (typeof cpu !== "number" || !Number.isFinite(cpu) || cpu <= 0 || cpu > 32) {
    fail("resources.cpu must be in (0, 32]");
  }
  if (typeof memoryGB !== "number" || !Number.isFinite(memoryGB) || memoryGB <= 0 || memoryGB > 128) {
    fail("resources.memoryGB must be in (0, 128]");
  }
  let resourceSize: ResourceSize | undefined;
  if (raw["resources"]["resource_size"] !== undefined) {
    resourceSize = raw["resources"]["resource_size"] as ResourceSize;
    if (!RESOURCE_SIZES.has(resourceSize)) {
      fail("resources.resource_size is invalid");
    }
  }

  const networkPolicyRef = reqString(
    raw["network_policy_ref"] ?? raw["egress_policy_ref"],
    "network_policy_ref",
    PROFILE_ID_PATTERN,
    128,
  );
  if (
    raw["network_policy_ref"] !== undefined &&
    raw["egress_policy_ref"] !== undefined &&
    raw["network_policy_ref"] !== raw["egress_policy_ref"]
  ) {
    fail("egress_policy_ref must match network_policy_ref when both are set");
  }
  const networkIsolation = raw["network_isolation"] as NetworkIsolation;
  if (networkIsolation !== "ISOLATED" && networkIsolation !== "PRIVATE") {
    fail("network_isolation must be ISOLATED or PRIVATE");
  }
  const allowPrivateNetwork = reqBool(raw["allow_private_network"], "allow_private_network");
  if (networkIsolation === "PRIVATE" && !allowPrivateNetwork) {
    fail("PRIVATE network_isolation requires allow_private_network=true");
  }

  if (!Array.isArray(raw["egress_destinations"]) || raw["egress_destinations"].length > 64) {
    fail("egress_destinations must be an array of at most 64 destinations");
  }
  const egressDestinations: EgressDestination[] = raw["egress_destinations"].map((destRaw, idx) => {
    if (!isRecord(destRaw)) {
      fail(`egress_destinations[${idx}] must be an object`);
    }
    checkKeys(destRaw, ["host", "ports", "purpose"], `egress_destinations[${idx}]`);
    const host = reqString(
      destRaw["host"],
      `egress_destinations[${idx}].host`,
      /^[A-Za-z0-9][A-Za-z0-9.-]*$/,
      253,
    ).toLowerCase();
    if (isForbiddenControlOrMetadataHost(host)) {
      fail(`egress_destinations[${idx}].host targets a forbidden metadata or provider control host`);
    }
    if (!Array.isArray(destRaw["ports"]) || destRaw["ports"].length === 0 || destRaw["ports"].length > 16) {
      fail(`egress_destinations[${idx}].ports must be a non-empty array of at most 16 ports`);
    }
    const ports = destRaw["ports"].map((p, pIdx) =>
      reqInt(p, `egress_destinations[${idx}].ports[${pIdx}]`, 1, 65535),
    );
    const purpose = destRaw["purpose"] as EgressDestination["purpose"];
    if (!EGRESS_PURPOSES.has(purpose)) {
      fail(`egress_destinations[${idx}].purpose is invalid`);
    }
    return { host, ports: [...new Set(ports)].sort((a, b) => a - b), purpose };
  });

  if (!Array.isArray(raw["required_evidence"]) || raw["required_evidence"].length === 0) {
    fail("required_evidence must be a non-empty array");
  }
  const requiredEvidence = raw["required_evidence"].map((item, idx) =>
    reqString(item, `required_evidence[${idx}]`, /^[a-z][a-z0-9_]{0,63}$/, 64),
  );

  let nativeSharding: NativeSharding | null = null;
  if (raw["native_sharding"] !== null && raw["native_sharding"] !== undefined) {
    const ns = raw["native_sharding"];
    if (!isRecord(ns)) {
      fail("native_sharding must be an object or null");
    }
    if (ns["kind"] === "playwright") {
      checkKeys(ns, ["kind", "max_shards", "report_format"], "native_sharding");
      if (ns["report_format"] !== "blob") {
        fail("native_sharding.report_format must be blob");
      }
      nativeSharding = {
        kind: "playwright",
        max_shards: reqInt(ns["max_shards"], "native_sharding.max_shards", 1, 64),
        report_format: "blob",
      };
    } else if (ns["kind"] === "k6") {
      checkKeys(
        ns,
        ["kind", "max_instances", "max_vus_per_instance", "max_rps_per_instance"],
        "native_sharding",
      );
      nativeSharding = {
        kind: "k6",
        max_instances: reqInt(ns["max_instances"], "native_sharding.max_instances", 1, 32),
        max_vus_per_instance: reqInt(ns["max_vus_per_instance"], "native_sharding.max_vus_per_instance", 1, 1000),
        max_rps_per_instance: reqInt(ns["max_rps_per_instance"], "native_sharding.max_rps_per_instance", 1, 10000),
      };
    } else {
      fail("native_sharding.kind must be playwright or k6");
    }
  }

  if (!isRecord(raw["toolchain"])) {
    fail("toolchain must be an object");
  }
  checkKeys(
    raw["toolchain"],
    [
      "runtime",
      "runtime_version",
      "browser_version",
      "driver_version",
      "dependency_lock_digest",
      "locale",
      "timezone",
      "seed",
      "synthetic_data_snapshot",
    ],
    "toolchain",
  );
  const tc = raw["toolchain"];
  const browserVersion =
    tc["browser_version"] === null
      ? null
      : reqString(tc["browser_version"], "toolchain.browser_version", undefined, 128);
  const driverVersion =
    tc["driver_version"] === null
      ? null
      : reqString(tc["driver_version"], "toolchain.driver_version", undefined, 128);
  const toolchain: ToolchainProvenance = {
    runtime: reqString(tc["runtime"], "toolchain.runtime", undefined, 64),
    runtime_version: reqString(tc["runtime_version"], "toolchain.runtime_version", undefined, 64),
    browser_version: browserVersion,
    driver_version: driverVersion,
    dependency_lock_digest: optDigest(tc["dependency_lock_digest"], "toolchain.dependency_lock_digest"),
    locale: reqString(tc["locale"], "toolchain.locale", /^[A-Za-z0-9_.@-]{1,64}$/, 64),
    timezone: reqString(tc["timezone"], "toolchain.timezone", /^[A-Za-z0-9_./+-]{1,64}$/, 64),
    seed: reqInt(tc["seed"], "toolchain.seed", 0, 4_294_967_295),
    synthetic_data_snapshot: optDigest(tc["synthetic_data_snapshot"], "toolchain.synthetic_data_snapshot"),
  };

  if (!isRecord(raw["ceilings"])) {
    fail("ceilings must be an object");
  }
  checkKeys(
    raw["ceilings"],
    ["browsers", "load_generators", "fuzzers", "targets", "max_vus", "max_rps"],
    "ceilings",
  );
  const ceilings = {
    browsers: reqInt(raw["ceilings"]["browsers"], "ceilings.browsers", 0, 64),
    load_generators: reqInt(raw["ceilings"]["load_generators"], "ceilings.load_generators", 0, 32),
    fuzzers: reqInt(raw["ceilings"]["fuzzers"], "ceilings.fuzzers", 0, 16),
    targets: reqInt(raw["ceilings"]["targets"], "ceilings.targets", 0, 16),
    max_vus: reqInt(raw["ceilings"]["max_vus"], "ceilings.max_vus", 0, 10000),
    max_rps: reqInt(raw["ceilings"]["max_rps"], "ceilings.max_rps", 0, 100000),
  };

  let signature: ProfileSignature | undefined;
  if (raw["signature"] !== undefined) {
    const sig = raw["signature"];
    if (!isRecord(sig)) {
      fail("signature must be an object");
    }
    checkKeys(sig, ["algorithm", "key_id", "digest", "value"], "signature");
    if (sig["algorithm"] !== "HMAC-SHA256") {
      fail("signature.algorithm must be HMAC-SHA256");
    }
    signature = {
      algorithm: "HMAC-SHA256",
      key_id: reqString(sig["key_id"], "signature.key_id", undefined, 128),
      digest: reqString(sig["digest"], "signature.digest", DIGEST_PATTERN, 71),
      value: reqString(sig["value"], "signature.value", /^[0-9a-f]{64}$/, 64),
    };
  }

  const profile: RunnerProfile = {
    schema_version: "1.0.0",
    profile_id: profileId,
    version,
    workload,
    image,
    command_template_id: commandTemplateId,
    command_templates: commandTemplates,
    parameters,
    resources: {
      cpu,
      memoryGB,
      ...(resourceSize ? { resource_size: resourceSize } : {}),
    },
    timeout_sec: reqInt(raw["timeout_sec"], "timeout_sec", 5, 7200),
    max_output_bytes: reqInt(raw["max_output_bytes"], "max_output_bytes", 4096, 16 * 1024 * 1024),
    network_policy_ref: networkPolicyRef,
    network_isolation: networkIsolation,
    allow_private_network: allowPrivateNetwork,
    egress_destinations: egressDestinations,
    isolation_profile: reqString(raw["isolation_profile"], "isolation_profile", PROFILE_ID_PATTERN, 64),
    required_evidence: [...new Set(requiredEvidence)],
    native_sharding: nativeSharding,
    toolchain,
    ceilings,
    ...(signature ? { signature } : {}),
  };
  validateProfileSemantics(profile);
  return profile;
}

export function signRunnerProfile(raw: unknown, key: ProfileSigningKey): RunnerProfile {
  if (!key || key.testOnly || !/^[0-9a-f]{64}$/.test(key.secretHex)) {
    throw new BrokerError(
      "PROFILE_SIGNATURE_INVALID",
      "Profile signing requires a non-test HMAC-SHA256 key with 256-bit lowercase hex secret",
    );
  }
  const parsed = parseRunnerProfile(raw);
  const unsigned = { ...parsed };
  delete unsigned.signature;
  const digest = computeProfileDigest(unsigned as unknown as Record<string, unknown>);
  const value = hmacSha256Hex(key.secretHex, canonicalJson(unsigned));
  return {
    ...unsigned,
    signature: {
      algorithm: "HMAC-SHA256",
      key_id: key.keyId,
      digest,
      value,
    },
  };
}

export function verifyRunnerProfile(
  raw: unknown,
  keyring: ProfileKeyring,
  options: KeyringOptions = {},
): LoadedRunnerProfile {
  const profile = parseRunnerProfile(raw);
  if (!profile.signature) {
    throw new BrokerError(
      "PROFILE_SIGNATURE_INVALID",
      `Runner profile ${profile.profile_id} is unsigned`,
    );
  }
  const key = keyring.keys.get(profile.signature.key_id);
  if (!key) {
    throw new BrokerError(
      "PROFILE_SIGNATURE_INVALID",
      `Unknown signing key id: ${profile.signature.key_id}`,
    );
  }
  if ((keyring.testOnly || key.testOnly) && options.allowSyntheticTestKeys !== true) {
    throw new BrokerError(
      "PROFILE_SIGNATURE_INVALID",
      `Profile ${profile.profile_id} is signed with test-only key ${key.keyId}, forbidden in production`,
    );
  }
  const unsigned = { ...profile };
  delete unsigned.signature;
  const digest = computeProfileDigest(unsigned as unknown as Record<string, unknown>);
  if (digest !== profile.signature.digest) {
    throw new BrokerError(
      "PROFILE_SIGNATURE_INVALID",
      `Runner profile ${profile.profile_id} digest mismatch`,
    );
  }
  const expectedMac = hmacSha256Hex(key.secretHex, canonicalJson(unsigned));
  if (!timingSafeEqualHex(expectedMac, profile.signature.value)) {
    throw new BrokerError(
      "PROFILE_SIGNATURE_INVALID",
      `Runner profile ${profile.profile_id} HMAC signature verification failed`,
    );
  }
  return { profile, digest };
}

export async function loadRunnerProfiles(
  directory: string,
  keyring: ProfileKeyring,
  options: KeyringOptions = {},
): Promise<Map<string, LoadedRunnerProfile>> {
  let entries: string[];
  try {
    entries = (await readdir(directory)).sort();
  } catch (error) {
    throw new BrokerError("PROFILE_SIGNATURE_INVALID", `Cannot read runner profile directory ${directory}`, {
      cause: error,
    });
  }
  const profiles = new Map<string, LoadedRunnerProfile>();
  for (const name of entries) {
    if (!name.endsWith(".json") || name.startsWith("signing-keys")) {
      continue;
    }
    let raw: unknown;
    try {
      raw = JSON.parse(await readFile(path.join(directory, name), "utf8"));
    } catch (error) {
      throw new BrokerError("PROFILE_SIGNATURE_INVALID", `Cannot read runner profile ${name}`, {
        cause: error,
      });
    }
    const loaded = verifyRunnerProfile(raw, keyring, options);
    if (profiles.has(loaded.profile.profile_id)) {
      throw new BrokerError(
        "PROFILE_SIGNATURE_INVALID",
        `Duplicate runner profile id: ${loaded.profile.profile_id}`,
      );
    }
    profiles.set(loaded.profile.profile_id, loaded);
  }
  return profiles;
}

function validateProfileSemantics(profile: RunnerProfile): void {
  const template = profile.command_templates[profile.command_template_id];
  if (!template) {
    fail(`profile ${profile.profile_id} references missing command template ${profile.command_template_id}`);
  }
  if (!profile.required_evidence.includes("result_json")) {
    fail(`profile ${profile.profile_id} must require result_json evidence`);
  }
  for (const [paramName, spec] of Object.entries(profile.parameters)) {
    if (
      spec.type === "integer" &&
      spec.default !== undefined &&
      (typeof spec.default !== "number" ||
        (spec.min !== undefined && spec.default < spec.min) ||
        (spec.max !== undefined && spec.default > spec.max))
    ) {
      fail(`default out of range for integer parameter ${paramName}`);
    }
    if (spec.min !== undefined && spec.max !== undefined && spec.min > spec.max) {
      fail(`parameter ${paramName} min exceeds max`);
    }
  }
  if (profile.native_sharding?.kind === "playwright" && profile.ceilings.browsers < 1) {
    fail("Playwright profile must declare a positive browser ceiling");
  }
  if (
    profile.native_sharding?.kind === "k6" &&
    (profile.ceilings.load_generators < 1 ||
      profile.ceilings.max_vus < profile.native_sharding.max_vus_per_instance)
  ) {
    fail("k6 profile ceilings are inconsistent with native sharding");
  }
  if (profile.ceilings.targets > 0 && !profile.parameters["target_url"]) {
    fail("profile with positive targets ceiling must declare target_url parameter");
  }
}

export function validateParameters(
  profile: RunnerProfile,
  rawParams: Record<string, unknown>,
): Record<string, ParameterValue> {
  if (!isRecord(rawParams)) {
    throw new BrokerError("VALIDATION_FAILED", "Shard parameters must be an object");
  }
  for (const key of Object.keys(rawParams)) {
    if (!Object.hasOwn(profile.parameters, key)) {
      throw new BrokerError(
        "POLICY_REJECTED",
        `Parameter '${key}' is not declared in profile ${profile.profile_id}`,
      );
    }
  }
  const resolved: Record<string, ParameterValue> = {};
  for (const [name, spec] of Object.entries(profile.parameters)) {
    const candidate = rawParams[name] ?? spec.default;
    if (candidate === undefined) {
      if (spec.required) {
        throw new BrokerError(
          "VALIDATION_FAILED",
          `Missing required parameter '${name}' for profile ${profile.profile_id}`,
        );
      }
      continue;
    }
    resolved[name] = validateParameterValue(name, spec, candidate);
  }
  const shardIndex = resolved["shard_index"];
  const shardTotal = resolved["shard_total"];
  if (typeof shardIndex === "number" && typeof shardTotal === "number") {
    if (shardIndex < 1 || shardIndex > shardTotal) {
      throw new BrokerError("VALIDATION_FAILED", "shard_index must be between 1 and shard_total");
    }
  }
  return resolved;
}

function validateParameterValue(name: string, spec: ParameterSpec, value: unknown): ParameterValue {
  const invalid = (reason: string): never => {
    throw new BrokerError("VALIDATION_FAILED", `Invalid value for parameter '${name}': ${reason}`);
  };
  if (spec.type === "integer") {
    if (typeof value !== "number" || !Number.isInteger(value)) {
      return invalid("expected integer");
    }
    if (spec.min !== undefined && value < spec.min) {
      return invalid(`below minimum ${spec.min}`);
    }
    if (spec.max !== undefined && value > spec.max) {
      return invalid(`above maximum ${spec.max}`);
    }
    return value;
  }
  if (spec.type === "boolean") {
    if (typeof value !== "boolean") {
      return invalid("expected boolean");
    }
    return value;
  }
  if (typeof value !== "string" || value.length === 0 || value.length > 2048) {
    return invalid("expected non-empty string of at most 2048 chars");
  }
  if (/[;&|`$<>\0\r\n]/.test(value)) {
    throw new BrokerError(
      "ARBITRARY_COMMAND",
      `Shell control characters are forbidden in parameter '${name}'`,
    );
  }
  if (spec.enum && !spec.enum.includes(value)) {
    return invalid("value is not in enum");
  }
  if (spec.pattern && !new RegExp(spec.pattern).test(value)) {
    return invalid("value does not match profile pattern");
  }
  if (spec.type === "path") {
    if (value.split("/").includes("..") || value.startsWith("-")) {
      throw new BrokerError(
        "POLICY_REJECTED",
        `Path traversal or option injection is forbidden in parameter '${name}'`,
      );
    }
  }
  if (spec.type === "revision" && !/^[0-9a-f]{40}$/.test(value)) {
    return invalid("revision must be a full 40-character lowercase git commit SHA");
  }
  if (spec.type === "digest" && !DIGEST_PATTERN.test(value)) {
    return invalid("digest must be sha256:<64 lowercase hex>");
  }
  if (spec.type === "url") {
    let parsed: URL;
    try {
      parsed = new URL(value);
    } catch {
      return invalid("invalid URL");
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return invalid("only http and https URLs are permitted");
    }
    if (parsed.username || parsed.password) {
      throw new BrokerError("PLAINTEXT_CREDENTIAL", `Credentials in URL parameter '${name}' are forbidden`);
    }
    if (parsed.hash) {
      return invalid("URL fragments are forbidden");
    }
  }
  return value;
}

export function renderCommandArgv(
  profile: RunnerProfile,
  params: Record<string, ParameterValue>,
): { argv: string[]; cwd: string; env: Record<string, string> } {
  const template = profile.command_templates[profile.command_template_id];
  if (!template) {
    throw new BrokerError("PROFILE_NOT_FOUND", "Command template not found in profile");
  }
  const interpolate = (input: string): string =>
    input.replace(/\$\{([a-z0-9_]+)\}/g, (_match, name: string) => {
      const value = params[name];
      if (value === undefined) {
        throw new BrokerError(
          "VALIDATION_FAILED",
          `Template references unresolved parameter '${name}'`,
        );
      }
      return String(value);
    });
  return {
    argv: template.argv.map(interpolate),
    cwd: template.cwd,
    env: Object.fromEntries(Object.entries(template.env).map(([key, value]) => [key, interpolate(value)])),
  };
}
