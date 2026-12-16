import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { createSupervisor } from "../src/supervisor.js";
import { createStateManager } from "../src/state.js";
import { createLocker } from "../src/lock.js";
import { createQuotaMonitor } from "../src/quota.js";
import { createKimiOAuthManager } from "../src/kimi-oauth.js";
import type { OrchestratorConfig } from "../src/config.js";

const baseCfg: OrchestratorConfig = {
  port: 0,
  larkWebhookPort: 0,
  stateDir: "/tmp",
  repository: "shand-j/q2",
  kimiCodeHome: "/tmp/kimi",
  xdgConfigHome: "/tmp/config",
  kimiDisableTelemetry: true,
  kimiDisableExtraUsage: true,
  agentSwarmMaxConcurrency: 12,
  larkAppId: null,
  requiredSecretNames: {
    githubAppId: "GITHUB_APP_ID",
    githubAppInstallationId: "GITHUB_APP_INSTALLATION_ID",
    githubAppPrivateKey: "GITHUB_APP_PRIVATE_KEY",
    larkAppSecret: "LARK_APP_SECRET",
  },
  kimiHomeMode: 0o700,
};

describe("supervisor", () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-sup-"));
  });

  afterEach(async () => {
    await rm(tmpDir, { recursive: true, force: true });
  });

  it("starts in waiting-for-credentials when credentials are missing", async () => {
    const cfg = { ...baseCfg, stateDir: tmpDir, port: 0, larkWebhookPort: 0 };
    const stateManager = createStateManager(tmpDir);
    const lock = await createLocker().acquire(tmpDir);
    const quotaMonitor = createQuotaMonitor(async () => true);
    const kimiOAuth = createKimiOAuthManager({
      kimiCodeHome: path.join(tmpDir, "kimi"),
      mode: 0o700,
    });
    const supervisor = createSupervisor({
      cfg,
      stateManager,
      lock,
      quotaMonitor,
      kimiOAuth,
      credentialsPresent: false,
      missingCredentials: ["GITHUB_APP_ID"],
    });

    await supervisor.start();
    assert.equal(supervisor.status, "waiting-for-credentials");
    await supervisor.shutdown("SIGTERM");
  });

  it("waits for Kimi OAuth when non-Kimi credentials are present", async () => {
    const cfg = { ...baseCfg, stateDir: tmpDir, port: 0, larkWebhookPort: 0 };
    const stateManager = createStateManager(tmpDir);
    const lock = await createLocker().acquire(tmpDir);
    const quotaMonitor = createQuotaMonitor(async () => true);
    const kimiOAuth = createKimiOAuthManager({
      kimiCodeHome: path.join(tmpDir, "kimi"),
      mode: 0o700,
    });
    const supervisor = createSupervisor({
      cfg,
      stateManager,
      lock,
      quotaMonitor,
      kimiOAuth,
      credentialsPresent: true,
      missingCredentials: [],
    });

    await supervisor.start();
    assert.equal(supervisor.status, "waiting-for-kimi-oauth");
    await supervisor.shutdown("SIGTERM");
  });

  it("shuts down gracefully and releases the lock", async () => {
    const cfg = { ...baseCfg, stateDir: tmpDir, port: 0, larkWebhookPort: 0 };
    const stateManager = createStateManager(tmpDir);
    const lock = await createLocker().acquire(tmpDir);
    const quotaMonitor = createQuotaMonitor(async () => true);
    const kimiOAuth = createKimiOAuthManager({
      kimiCodeHome: path.join(tmpDir, "kimi"),
      mode: 0o700,
    });
    const supervisor = createSupervisor({
      cfg,
      stateManager,
      lock,
      quotaMonitor,
      kimiOAuth,
      credentialsPresent: false,
      missingCredentials: ["GITHUB_APP_ID"],
    });

    await supervisor.start();
    await supervisor.shutdown("SIGTERM");

    // Lock should be released; we can re-acquire it.
    const secondLock = await createLocker().acquire(tmpDir);
    await secondLock.release();
  });
});
