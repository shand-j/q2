/**
 * Runtime configuration for the q2 team orchestrator.
 *
 * Required sealed values are GITHUB_APP_ID, GITHUB_APP_INSTALLATION_ID,
 * GITHUB_APP_PRIVATE_KEY, and LARK_APP_SECRET. Kimi authentication uses
 * managed subscription OAuth persisted at KIMI_CODE_HOME; no API key or
 * direct Moonshot metered configuration is used. Missing non-Kimi credentials
 * keep the service healthy in waiting-for-credentials. A missing Kimi OAuth
 * session keeps the service in waiting-for-kimi-oauth.
 */

export type OrchestratorStatus =
  | "initializing"
  | "waiting-for-credentials"
  | "waiting-for-kimi-oauth"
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
  /** Kimi home directory (sessions, OAuth credentials, config, logs). */
  kimiCodeHome: string;
  /** XDG config home for tooling. */
  xdgConfigHome: string;
  /** Disable Kimi telemetry. */
  kimiDisableTelemetry: boolean;
  /** Max concurrent Kimi agents when swarm is enabled. */
  agentSwarmMaxConcurrency: number;
  /** Lark app id (runtime-only, optional). */
  larkAppId: string | null;
  /** Allowlisted Lark chat IDs for routing; empty set means no chats routed. */
  larkAllowlistChatIds: Set<string>;
  /** Allowlisted Lark sender IDs (users) for routing. */
  larkAllowlistSenderIds: Set<string>;
  /** Required sealed credential names (not values). */
  requiredSecretNames: {
    githubAppId: string;
    githubAppInstallationId: string;
    githubAppPrivateKey: string;
    larkAppSecret: string;
  };
}

const DEFAULT_REQUIRED_SECRET_NAMES = {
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
    kimiDisableTelemetry: env.KIMI_DISABLE_TELEMETRY !== "0",
    agentSwarmMaxConcurrency: parseIntEnv(
      env.KIMI_CODE_AGENT_SWARM_MAX_CONCURRENCY,
      12,
    ),
    larkAppId: env.LARK_APP_ID ?? null,
    larkAllowlistChatIds: new Set(
      (env.LARK_ALLOWLIST_CHAT_IDS ?? "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
    ),
    larkAllowlistSenderIds: new Set(
      (env.LARK_ALLOWLIST_SENDER_IDS ?? "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
    ),
    requiredSecretNames: {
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
  };
}

/**
 * Returns the names of required credential variables that are missing from the
 * environment. Values are never inspected or returned. Kimi OAuth is managed
 * separately through the persisted KIMI_CODE_HOME directory.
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
  // LARK_APP_ID is runtime-only and optional; if absent the Lark listener is
  // not started and /status reports lark_configured=false.
  return missing;
}

/**
 * Redact any value that looks like a secret from a free-form string.
 * Used for logs and diagnostics.
 */
export function redactSecrets(text: string): string {
  return text
    .replace(/-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----/g, "[REDACTED-PRIVATE-KEY]")
    .replace(/github_pat_[A-Za-z0-9_]{20,}/g, "[REDACTED-GH-PAT]")
    .replace(/ghp_[A-Za-z0-9_]{20,}/g, "[REDACTED-GH-PAT]")
    .replace(/ghs_[A-Za-z0-9_]{20,}/g, "[REDACTED-GH-INSTALLATION-TOKEN]")
    .replace(/[A-Za-z0-9_]{32,64}/g, (match) => {
      // Heuristic: long base64-ish strings that often appear in keys.
      if (/^[A-Za-z0-9+/=_-]{32,}$/.test(match)) return "[REDACTED]";
      return match;
    });
}
