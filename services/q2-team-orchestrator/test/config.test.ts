import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  loadConfig,
  missingCredentialNames,
  redactSecrets,
} from "../src/config.js";

describe("config", () => {
  it("loads defaults", () => {
    const cfg = loadConfig({});
    assert.equal(cfg.port, 8080);
    assert.equal("larkWebhookPort" in cfg, false);
    assert.equal(cfg.stateDir, "/var/lib/q2");
    assert.equal(cfg.repository, "shand-j/q2");
    assert.equal(cfg.kimiCodeHome, "/var/lib/q2/kimi");
    assert.equal(cfg.kimiDisableTelemetry, true);
  });

  it("does not require any Kimi API key or direct metered config", () => {
    const cfg = loadConfig({});
    assert.equal("kimiModelApiKey" in cfg.requiredSecretNames, false);
    assert.equal("kimiModelApiBase" in cfg, false);
    assert.equal("kimiModelName" in cfg, false);
    assert.equal("kimiDisableExtraUsage" in cfg, false);
    assert.equal("kimiHomeMode" in cfg, false);
  });

  it("reports non-Kimi credential names when absent", () => {
    const env = {};
    const cfg = loadConfig(env);
    const missing = missingCredentialNames(cfg, env);
    assert.deepEqual(missing.sort(), [
      "GITHUB_APP_ID",
      "GITHUB_APP_INSTALLATION_ID",
      "GITHUB_APP_PRIVATE_KEY",
      "LARK_APP_SECRET",
    ]);
  });

  it("treats LARK_APP_ID as runtime-only and optional", () => {
    const env = {
      GITHUB_APP_ID: "123",
      GITHUB_APP_INSTALLATION_ID: "456",
      GITHUB_APP_PRIVATE_KEY: "key",
      LARK_APP_SECRET: "lark-secret",
    };
    const cfg = loadConfig(env);
    assert.equal(cfg.larkAppId, null);
    assert.deepEqual(missingCredentialNames(cfg, env), []);
  });

  it("reports no missing credentials when all are present", () => {
    const env = {
      GITHUB_APP_ID: "123",
      GITHUB_APP_INSTALLATION_ID: "456",
      GITHUB_APP_PRIVATE_KEY:
        "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
      LARK_APP_SECRET: "lark-secret",
      LARK_APP_ID: "cli_abab0ccd05b8de27",
    };
    const cfg = loadConfig(env);
    const missing = missingCredentialNames(cfg, env);
    assert.deepEqual(missing, []);
  });

  it("redacts private keys and long tokens from logs", () => {
    const input =
      "token=ghp_1234567890abcdef1234567890abcdef123456 and key=-----BEGIN RSA PRIVATE KEY-----\nsecret\n-----END RSA PRIVATE KEY-----";
    const out = redactSecrets(input);
    assert.ok(!out.includes("ghp_"));
    assert.ok(!out.includes("secret"));
    assert.ok(out.includes("[REDACTED-GH-PAT]"));
    assert.ok(out.includes("[REDACTED-PRIVATE-KEY]"));
  });

  it("fully redacts variable-length installation tokens without leaving a suffix", () => {
    const token = `ghs_6256177_${"a".repeat(80)}`;
    const out = redactSecrets(`Authorization: token ${token}`);
    assert.equal(out, "Authorization: token [REDACTED-GH-INSTALLATION-TOKEN]");
  });

  it("redacts raw base64 PEM body lines containing + and /", () => {
    const pemLine = "ABCDEFGHIJKLMNOPQRST+UVWXYZabcdefghijklmno/pqrstuvwxyz0123456789+/AB";
    const out = redactSecrets(pemLine);
    assert.equal(out, "[REDACTED]");
    assert.ok(!out.includes("UVWXYZ"));
    assert.ok(!out.includes("pqrstuvwxyz"));
  });

  it("redacts long tokens and JWT signatures greedily without leaving a trailing suffix", () => {
    const longToken = "a".repeat(100);
    assert.equal(redactSecrets(longToken), "[REDACTED]");
    const signature = "c".repeat(200);
    const jwt = `eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.${"b".repeat(120)}.${signature}`;
    const out = redactSecrets(jwt);
    assert.ok(!out.includes("bbbb"), `JWT payload leaked: ${out}`);
    assert.ok(!out.includes("cccc"), `JWT signature suffix leaked: ${out}`);
  });
});
