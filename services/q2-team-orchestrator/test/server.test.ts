import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createServer } from "../src/server.js";
import type { OrchestratorConfig } from "../src/config.js";

describe("server", () => {
  let server: http.Server;
  let port: number;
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
    requiredSecretNames: {
      kimiModelApiKey: "KIMI_MODEL_API_KEY",
      githubAppId: "GITHUB_APP_ID",
      githubAppInstallationId: "GITHUB_APP_INSTALLATION_ID",
      githubAppPrivateKey: "GITHUB_APP_PRIVATE_KEY",
      larkAppSecret: "LARK_APP_SECRET",
    },
    kimiModelApiBase: null,
    kimiModelName: null,
  };

  before(async () => {
    server = createServer({
      cfg,
      status: () => "waiting-for-credentials",
      missingCredentials: () => ["KIMI_MODEL_API_KEY"],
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

  it("returns healthy while waiting for credentials", async () => {
    const res = await get("/healthz");
    assert.equal(res.status, 200);
    assert.equal((res.body as { status: string }).status, "waiting-for-credentials");
    assert.equal((res.body as { healthy: boolean }).healthy, true);
  });

  it("lists missing credential names without values", async () => {
    const res = await get("/status");
    assert.equal(res.status, 200);
    assert.deepEqual((res.body as { missing_credentials: string[] }).missing_credentials, [
      "KIMI_MODEL_API_KEY",
    ]);
  });

  it("rejects unknown paths", async () => {
    const res = await get("/secrets");
    assert.equal(res.status, 404);
  });
});
