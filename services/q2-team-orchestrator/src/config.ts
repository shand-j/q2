/**
 * Runtime configuration for the q2 team orchestrator.
 *
 * Non-secret defaults are supplied by Railway sealed variables. Required sealed
 * values are KIMI_MODEL_API_KEY, GITHUB_APP_ID, GITHUB_APP_INSTALLATION_ID,
 * GITHUB_APP_PRIVATE_KEY, and LARK_APP_SECRET. When any are absent the service
 * stays healthy in a waiting-for-credentials state and does not launch agents.
 */

export type OrchestratorStatus =
  | "initializing"
  | "waiting-for-credentials"
  | "ready"
  | "degraded"
  | "shutting-down";

export interface OrchestratorConfig {
  /** HTTP port for the private health/status endpoint. */
  port: number;
  /** HTTP port for the private Lark event webhook. */
  larkWebhookPort: number;
  /** Absolute path to persistent state (mounted volume). */
  stateDir: string;
  /** GitHub repository this orchestrator drives. */
  repository: string;
  /** Kimi home directory (sessions, config, logs). */
  kimiCodeHome: string;
  /** XDG config home for tooling. */
  xdgConfigHome: string;
  /** Disable Kimi telemetry. */
  kimiDisableTelemetry: boolean;
  /** Max concurrent Kimi agents when swarm is enabled. */
  agentSwarmMaxConcurrency: number;
  /** Lark app id (non-secret). */
  larkAppId: string | null;
  /** Required sealed credential names (not values). */
  requiredSecretNames: {
    kimiModelApiKey: string;
    githubAppId: string;
    githubAppInstallationId: string;
    githubAppPrivateKey: string;
    larkAppSecret: string;
  };
  /** Optional Kimi model endpoint overrides. */
  kimiModelApiBase: string | null;
  kimiModelName: string | null;
}

const DEFAULT_REQUIRED_SECRET_NAMES = {
  kimiModelApiKey: "KIMI_MODEL_API_KEY",
  githubAppId: "GITHUB_APP_ID",
  githubAppInstallationId: "GITHUB_APP_INSTALLATION_ID",
  githubAppPrivateKey: "GITHUB_APP_PRIVATE_KEY",
  larkAppSecret: "LARK_APP_SECRET",
} as const;

function parseIntEnv(value: string | undefined, fallback: number): number {
  if (value === undefined || value === "") return fallback;
  const parsed = Number.parseInt(value, 10);
  if (Number.isNaN(parsed)) return fallback;
  return parsed;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): OrchestratorConfig {
  return {
    port: parseIntEnv(env.PORT, 8080),
    larkWebhookPort: parseIntEnv(env.LARK_WEBHOOK_PORT, 8081),
    stateDir: env.Q2_STATE_DIR ?? "/var/lib/q2",
    repository: env.Q2_REPOSITORY ?? "shand-j/q2",
    kimiCodeHome: env.KIMI_CODE_HOME ?? "/var/lib/q2/kimi",
    xdgConfigHome: env.XDG_CONFIG_HOME ?? "/var/lib/q2/config",
    kimiDisableTelemetry: env.KIMI_DISABLE_TELEMETRY === "1",
    agentSwarmMaxConcurrency: parseIntEnv(
      env.KIMI_CODE_AGENT_SWARM_MAX_CONCURRENCY,
      12,
    ),
    larkAppId: env.LARK_APP_ID ?? null,
    requiredSecretNames: {
      kimiModelApiKey:
        env.Q2_SECRET_NAME_KIMI_MODEL_API_KEY ??
        DEFAULT_REQUIRED_SECRET_NAMES.kimiModelApiKey,
      githubAppId:
        env.Q2_SECRET_NAME_GITHUB_APP_ID ??
        DEFAULT_REQUIRED_SECRET_NAMES.githubAppId,
      githubAppInstallationId:
        env.Q2_SECRET_NAME_GITHUB_APP_INSTALLATION_ID ??
        DEFAULT_REQUIRED_SECRET_NAMES.githubAppInstallationId,
      githubAppPrivateKey:
        env.Q2_SECRET_NAME_GITHUB_APP_PRIVATE_KEY ??
        DEFAULT_REQUIRED_SECRET_NAMES.githubAppPrivateKey,
      larkAppSecret:
        env.Q2_SECRET_NAME_LARK_APP_SECRET ??
        DEFAULT_REQUIRED_SECRET_NAMES.larkAppSecret,
    },
    kimiModelApiBase: env.KIMI_MODEL_API_BASE ?? null,
    kimiModelName: env.KIMI_MODEL_NAME ?? null,
  };
}

/**
 * Returns the names of required credential variables that are missing from the
 * environment. Values are never inspected or returned.
 */
export function missingCredentialNames(
  cfg: OrchestratorConfig,
  env: NodeJS.ProcessEnv = process.env,
): string[] {
  const missing: string[] = [];
  for (const [key, name] of Object.entries(cfg.requiredSecretNames)) {
    if (!env[name] || env[name]?.trim() === "") {
      missing.push(name);
    }
  }
  if (!cfg.larkAppId) {
    missing.push("LARK_APP_ID");
  }
  return missing;
}

/**
 * Redact any value that looks like a secret from a free-form string.
 * Used for logs and diagnostics.
 */
export function redactSecrets(text: string): string {
  return text
    .replace(/-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----/g, "[REDACTED-PRIVATE-KEY]")
    .replace(/ghp_[A-Za-z0-9_]{36}/g, "[REDACTED-GH-PAT]")
    .replace(/ghs_[A-Za-z0-9_]{36}/g, "[REDACTED-GH-INSTALLATION-TOKEN]")
    .replace(/[A-Za-z0-9_]{32,64}/g, (match) => {
      // Heuristic: long base64-ish strings that often appear in keys.
      if (/^[A-Za-z0-9+/=_-]{32,}$/.test(match)) return "[REDACTED]";
      return match;
    });
}
