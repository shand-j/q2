export const SPIKE_IDS = [
  "SPIKE-01",
  "SPIKE-02",
  "SPIKE-03",
  "SPIKE-04",
  "SPIKE-05",
  "SPIKE-06",
  "SPIKE-07",
  "SPIKE-08",
  "SPIKE-09",
  "SPIKE-10",
  "SPIKE-11",
  "SPIKE-12",
] as const;

export type SpikeId = (typeof SPIKE_IDS)[number];

export type AcceptanceId =
  | "AT-002-01"
  | "AT-004-01"
  | "AT-004-02"
  | "AT-004-03"
  | "AT-004-04"
  | "AT-004-05";

export type InvariantId = "INV-001" | "INV-002" | "INV-003" | "INV-004" | "INV-005" | "INV-007" | "INV-009" | "INV-010" | "INV-013";

export type CheckStatus = "passed" | "failed" | "blocked" | "not_run";

export type SuiteStatus =
  | "PASSED"
  | "PARTIAL"
  | "FAILED"
  | "BLOCKED_MISSING_RAILWAY_CREDENTIALS"
  | "BLOCKED_PROTECTED_ENVIRONMENT"
  | "BLOCKED_PREFLIGHT";

export const EXIT_CODES = {
  PASSED: 0,
  FAILED: 1,
  PARTIAL: 3,
  BLOCKED_MISSING_RAILWAY_CREDENTIALS: 20,
  BLOCKED_PROTECTED_ENVIRONMENT: 21,
  BLOCKED_PREFLIGHT: 22,
} as const;

export interface AssertionDetail {
  name: string;
  ok: boolean;
  expected: unknown;
  actual: unknown;
}

export interface CheckResult {
  id: SpikeId;
  title: string;
  acceptanceTests: AcceptanceId[];
  invariants: InvariantId[];
  status: CheckStatus;
  reasonCode?: string;
  summary: string;
  startedAt: string;
  durationMs: number;
  assertions: AssertionDetail[];
  measurements?: Record<string, unknown>;
  sandboxIds?: string[];
  error?: { name: string; message: string };
}

export interface CheckDefinition {
  id: SpikeId;
  title: string;
  acceptanceTests: AcceptanceId[];
  invariants: InvariantId[];
}

export interface SandboxUsage {
  checkId: SpikeId;
  createdAtMs: number;
  cpu: number;
  memoryGB: number;
  bytesIn: number;
  bytesOut: number;
  networkMode: "ISOLATED" | "PRIVATE";
  image: string;
}

export interface ProbeContext {
  client: RailwayConnection;
  config: ResolvedConfig;
  baseline: EnvironmentSnapshot;
  runId: string;
  createdSandboxIds: Set<string>;
  metrics: TimingSample[];
  sandboxUsage?: Map<string, SandboxUsage>;
}

export interface TimingSample {
  checkId: SpikeId;
  operation: string;
  sandboxId?: string;
  durationMs: number;
  cpu?: number;
  memoryGB?: number;
  bytesIn?: number;
  bytesOut?: number;
  networkMode?: "ISOLATED" | "PRIVATE";
  image?: string;
}

export interface RailwayConnection {
  token: string;
  authType: "project-token" | "bearer";
  endpoint: string;
  projectId?: string;
  environmentId?: string;
}

export interface ResolvedConfig {
  projectId: string;
  environmentId: string;
  environmentName?: string;
  region?: string;
  workspaceConcurrencyCap: number;
  queueConcurrency: number;
  idleTimeoutMinutes: number;
  allowPrivateNetworkProbe: boolean;
}

export interface WebsiteHealth {
  ok: boolean;
  checkedAt: string;
  serviceId: string;
  environmentId: string;
  latestDeploymentId?: string;
  latestDeploymentStatus?: string;
  baselineDeploymentPresent: boolean;
  httpStatus?: number;
  configDigest?: string;
  error?: string;
}

export interface EnvironmentSnapshot {
  capturedAt: string;
  projectId: string;
  environmentId: string;
  sandboxes: Array<Record<string, unknown>>;
  checkpoints: Array<Record<string, unknown>>;
  services: Array<Record<string, unknown>>;
  protectedWebsite: WebsiteHealth;
  warnings: string[];
}

export interface SuiteReport {
  schemaVersion: "1.0.0";
  trackingId: "RAILWAY-SPIKE";
  issue: "shand-j/q2#16";
  runId: string;
  startedAt: string;
  finishedAt: string;
  status: SuiteStatus;
  sdkVersion: "3.22.1";
  nodeVersion: string;
  target: {
    projectId: string;
    environmentId?: string;
    productionEnvironmentId: string;
  };
  preflight: Record<string, unknown>;
  acceptanceMapping: Record<AcceptanceId, { status: CheckStatus; spikeIds: SpikeId[] }>;
  checks: Record<SpikeId, CheckResult>;
  postflight?: Record<string, unknown>;
}

export interface RunSpecInput {
  image: string;
  command: string[];
  mounts?: Array<{ type: string; source: string; target: string }>;
  env?: Record<string, string>;
  networkIsolation?: "ISOLATED" | "PRIVATE";
  egressAllowlist?: string[];
  resources?: { cpu?: number; memoryGB?: number };
  idleTimeoutMinutes?: number;
}
