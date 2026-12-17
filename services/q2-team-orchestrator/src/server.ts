/**
 * Private health/status HTTP server.
 *
 * Exposes /healthz and /status only. Both endpoints return JSON and never
 * include secret values or session content. The service remains healthy even
 * when credentials are missing so Railway does not restart a waiting instance.
 */

import http from "node:http";
import type { OrchestratorConfig, OrchestratorStatus } from "./config.js";
import type { OrchestratorState } from "./state.js";

export interface ServerDependencies {
  cfg: OrchestratorConfig;
  status: () => OrchestratorStatus;
  missingCredentials: () => string[];
  state: () => OrchestratorState | null;
}

function safeJson(obj: unknown): string {
  return JSON.stringify(obj, null, 2);
}

export function createServer(deps: ServerDependencies): http.Server {
  return http.createServer((req, res) => {
    const pathname = new URL(req.url ?? "/", "http://localhost").pathname;

    if (req.method !== "GET") {
      res.writeHead(405, { "Content-Type": "application/json" });
      res.end(safeJson({ error: "method not allowed" }));
      return;
    }

    if (pathname === "/healthz") {
      const status = deps.status();
      const healthy =
        status === "ready" ||
        status === "waiting-for-credentials" ||
        status === "waiting-for-kimi-oauth" ||
        status === "degraded";
      res.writeHead(healthy ? 200 : 503, { "Content-Type": "application/json" });
      res.end(
        safeJson({
          status,
          healthy,
          checked_at: new Date().toISOString(),
        }),
      );
      return;
    }

    if (pathname === "/status") {
      const state = deps.state();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        safeJson({
          status: deps.status(),
          missing_credentials: deps.missingCredentials(),
          repository: deps.cfg.repository,
          state_dir: deps.cfg.stateDir,
          session_count: state?.sessions.length ?? 0,
          sessions: (state?.sessions ?? []).map((s) => ({
            role: s.role,
            status: s.status,
            session_id: s.sessionId,
            last_heartbeat_at: s.lastHeartbeatAt,
          })),
          quota_paused: state?.quotaPaused ?? false,
          quota_reset_at: state?.quotaResetAt ?? null,
          lark_configured: state?.larkConfigured ?? false,
          lark_ready: state?.larkConsumerReady ?? false,
          lark_error: state?.larkError ?? null,
          checked_at: new Date().toISOString(),
        }),
      );
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(safeJson({ error: "not found" }));
  });
}
