import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createServer } from "../src/server.js";
import type { OrchestratorConfig } from "../src/config.js";

const cfg: OrchestratorConfig = {
  port: 0,
  larkWebhookPort: 0,
  stateDir: "/tmp",
  repository: "shand-j/q2",
  kimiCodeHome: "/tmp/kimi",
  xdgConfigHome: "/tmp/config",
  kimiDisableTelemetry: true,
  agentSwarmMaxConcurrency: 12,
  larkAppId: "cli_abab0ccd05b8de27",
  larkAllowlistChatIds: new Set(),
  larkAllowlistSenderIds: new Set(),
  requiredSecretNames: {
    githubAppId: "GITHUB_APP_ID",
    githubAppInstallationId: "GITHUB_APP_INSTALLATION_ID",
    githubAppPrivateKey: "GITHUB_APP_PRIVATE_KEY",
    larkAppSecret: "LARK_APP_SECRET",
  },
};

describe("server", () => {
  let server: http.Server;
  let port: number;

  before(async () => {
    server = createServer({
      cfg,
      status: () => "waiting-for-kimi-oauth",
      missingCredentials: () => [],
      state: () => null,
    });
    await new Promise<void>((resolve, reject) => {
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address();
        port = typeof addr === "object" && addr !== null ? addr.port : 0;
        resolve();
      });
      server.once("error", reject);
    });
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  async function get(path: string): Promise<{
    status: number;
    body: unknown;
  }> {
    const res = await fetch(`http://127.0.0.1:${port}${path}`);
    const body = await res.json();
    return { status: res.status, body };
  }

  it("returns healthy while waiting for Kimi OAuth", async () => {
    const res = await get("/healthz");
    assert.equal(res.status, 200);
    assert.equal((res.body as { status: string }).status, "waiting-for-kimi-oauth");
    assert.equal((res.body as { healthy: boolean }).healthy, true);
  });

  it("lists missing credential names without values", async () => {
    const res = await get("/status");
    assert.equal(res.status, 200);
    assert.deepEqual((res.body as { missing_credentials: string[] }).missing_credentials, []);
  });

  it("rejects unknown paths", async () => {
    const res = await get("/secrets");
    assert.equal(res.status, 404);
  });
});

describe("status truthfulness", () => {
  let server: http.Server;
  let port: number;

  const snapshot = {
    version: 1 as const,
    instanceId: "q2-team-orchestrator-local",
    bootedAt: "2026-12-17T00:00:00.000Z",
    sessions: [
      {
        sessionId: "session_lead_1",
        branch: "feat/technical-lead",
        worktreePath: "/var/lib/q2/worktrees/technical-lead",
        startedAt: "2026-12-17T00:00:00.000Z",
        lastHeartbeatAt: "2026-12-17T00:10:00.000Z",
        role: "technical-lead",
        status: "completed" as const,
      },
    ],
    lastQuotaCheckAt: null,
    quotaPaused: false,
    quotaResetAt: null,
    kimiOAuthReady: true,
    lastKimiOAuthCheckAt: "2026-12-17T00:00:00.000Z",
    larkConsumerReady: false,
    larkConfigured: true,
    larkError: "lark consumer exited before ready marker (code=1, signal=null): lark-cli error: config/not_configured (run lark-cli config init --new)",
    larkSeenMessageIds: [],
  };

  before(async () => {
    server = createServer({
      cfg,
      status: () => "degraded",
      missingCredentials: () => [],
      state: () => snapshot,
    });
    await new Promise<void>((resolve, reject) => {
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address();
        port = typeof addr === "object" && addr !== null ? addr.port : 0;
        resolve();
      });
      server.once("error", reject);
    });
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  async function get(path: string): Promise<{
    status: number;
    body: Record<string, unknown>;
  }> {
    const res = await fetch(`http://127.0.0.1:${port}${path}`);
    const body = (await res.json()) as Record<string, unknown>;
    return { status: res.status, body };
  }

  it("reports the redacted Lark error and per-role session truth", async () => {
    const res = await get("/status");
    assert.equal(res.status, 200);
    assert.equal(res.body["lark_ready"], false);
    assert.equal(
      res.body["lark_error"],
      "lark consumer exited before ready marker (code=1, signal=null): lark-cli error: config/not_configured (run lark-cli config init --new)",
    );
    assert.equal(res.body["session_count"], 1);
    const sessions = res.body["sessions"] as Array<Record<string, unknown>>;
    assert.deepEqual(sessions, [
      {
        role: "technical-lead",
        status: "completed",
        session_id: "session_lead_1",
        last_heartbeat_at: "2026-12-17T00:10:00.000Z",
      },
    ]);
  });
});
