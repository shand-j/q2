import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig, type BrokerConfig } from "../src/config.js";
import type { RunSpec } from "../src/contracts.js";
import { loadKeyring } from "../src/keyring.js";
import { loadRunnerProfiles, type LoadedRunnerProfile } from "../src/profiles.js";
import { FakeRailwayClient } from "../src/railway/fake-client.js";
import { BrokerService } from "../src/service.js";
import { FileStateStore, StateStore } from "../src/store.js";

export const BROKER_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
export const REPO_ROOT = path.resolve(BROKER_ROOT, "../..");
export const FIXTURES_DIR = path.join(BROKER_ROOT, "test", "fixtures");
export const INSTANCE_ID = "11111111-1111-4111-8111-111111111111";
export const RUN_ID = "55555555-5555-4555-8555-555555555555";
export const SERVICE_TOKEN = "synthetic-test-service-token-0123456789abcdef";

export const APPROVED_TARGETS = [
  { host: "app.synthetic.internal", ports: [443], allow_load: true, allow_security: false, allow_private_network: false },
  { host: "db.synthetic.internal", ports: [5432], allow_load: false, allow_security: false, allow_private_network: true },
];

export async function loadGoldenRunSpec(): Promise<RunSpec> {
  return JSON.parse(await readFile(path.join(REPO_ROOT, "contracts/v1/examples/run-spec.json"), "utf8")) as RunSpec;
}

export function makeTestConfig(overrides: Partial<BrokerConfig> = {}): BrokerConfig {
  const base = loadConfig({
    BROKER_INSTANCE_ID: INSTANCE_ID,
    BROKER_SERVICE_TOKEN: SERVICE_TOKEN,
    BROKER_RAILWAY_MODE: "fake",
    BROKER_APPROVED_TARGETS_JSON: JSON.stringify(APPROVED_TARGETS),
    BROKER_MAX_SOURCE_CONCURRENCY: "2",
    BROKER_MAX_INSTANCE_CONCURRENCY: "4",
  });
  return { ...base, ...overrides };
}

export async function loadTestProfiles(config: BrokerConfig): Promise<Map<string, LoadedRunnerProfile>> {
  const keyring = await loadKeyring(config.signingKeysPath, {
    allowSyntheticTestKeys: config.allowSyntheticTestKeys,
  });
  return loadRunnerProfiles(config.profileDir, keyring, {
    allowSyntheticTestKeys: config.allowSyntheticTestKeys,
  });
}

export interface TestHarness {
  service: BrokerService;
  client: FakeRailwayClient;
  config: BrokerConfig;
  store: StateStore;
  cleanup: () => Promise<void>;
}

export async function createHarness(options: {
  configOverrides?: Partial<BrokerConfig>;
  durable?: boolean;
  statePath?: string;
  client?: FakeRailwayClient;
  store?: StateStore;
} = {}): Promise<TestHarness> {
  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-broker-test-"));
  const config = makeTestConfig({
    statePath: options.statePath ?? (options.durable ? path.join(tmp, "state.json") : undefined),
    ...options.configOverrides,
  });
  const profiles = await loadTestProfiles(config);
  const client = options.client ?? new FakeRailwayClient();
  const store =
    options.store ??
    (config.statePath
      ? new FileStateStore(config.statePath, { requireDedicatedMount: false })
      : new StateStore());
  const service = new BrokerService({ config, profiles, store, client });
  await service.init();
  return {
    service,
    client,
    config,
    store,
    cleanup: async () => {
      await service.close();
      await rm(tmp, { recursive: true, force: true });
    },
  };
}

export function buildStartRequest(
  runSpec: RunSpec,
  options: {
    profileId?: string;
    profileVersion?: string;
    profileDigest?: string;
    attempt?: number;
    previousExecutionId?: string;
    shards?: Array<{ ordinal: number; total: number; parameters?: Record<string, unknown> }>;
    parameters?: Record<string, unknown>;
  } = {},
): Record<string, unknown> {
  const total = options.shards?.length ?? 1;
  const shards =
    options.shards ??
    Array.from({ length: total }, (_, i) => ({
      ordinal: i + 1,
      total,
      parameters: { suite_path: "tests/unit", ...(options.parameters ?? {}) },
    }));
  return {
    run_spec: runSpec,
    ...(options.profileId
      ? {
          runner_profile: {
            profile_id: options.profileId,
            version: options.profileVersion ?? "1.0.0",
            ...(options.profileDigest ? { digest: options.profileDigest } : {}),
          },
        }
      : {}),
    attempt: options.attempt ?? 1,
    ...(options.previousExecutionId ? { previous_execution_id: options.previousExecutionId } : {}),
    shards,
  };
}

export async function waitForTerminal(
  service: BrokerService,
  executionId: string,
  timeoutMs = 5000,
): Promise<Awaited<ReturnType<BrokerService["getExecution"]>>> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const record = await service.getExecution(executionId);
    if (record.state === "terminal") {
      return record;
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`Execution ${executionId} did not reach terminal state within ${timeoutMs}ms`);
}
