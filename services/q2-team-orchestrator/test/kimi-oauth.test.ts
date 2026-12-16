import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, mkdir, writeFile, chmod, stat } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { createKimiOAuthManager, kimiOAuthInstructions } from "../src/kimi-oauth.js";

describe("kimi-oauth", () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-kimi-"));
  });

  afterEach(async () => {
    await rm(tmpDir, { recursive: true, force: true });
  });

  it("creates the Kimi home directory with restricted permissions", async () => {
    const kimiCodeHome = path.join(tmpDir, "kimi");
    const manager = createKimiOAuthManager({ kimiCodeHome, mode: 0o700 });
    await manager.ensureDirectory();
    const info = await stat(kimiCodeHome);
    assert.ok(info.isDirectory());
    // Node stat mode includes file type bits; mask them away.
    assert.equal(info.mode & 0o777, 0o700);
  });

  it("reports no valid session when the directory is empty", async () => {
    const kimiCodeHome = path.join(tmpDir, "kimi");
    const manager = createKimiOAuthManager({ kimiCodeHome, mode: 0o700 });
    await manager.ensureDirectory();
    assert.equal(await manager.hasValidSession(), false);
  });

  it("detects a valid session from a credentials file", async () => {
    const kimiCodeHome = path.join(tmpDir, "kimi");
    await mkdir(kimiCodeHome, { recursive: true });
    await writeFile(path.join(kimiCodeHome, "credentials.json"), "{}");
    const manager = createKimiOAuthManager({ kimiCodeHome, mode: 0o700 });
    assert.equal(await manager.hasValidSession(), true);
  });

  it("detects a valid session from a sessions directory", async () => {
    const kimiCodeHome = path.join(tmpDir, "kimi");
    await mkdir(path.join(kimiCodeHome, "sessions"), { recursive: true });
    const manager = createKimiOAuthManager({ kimiCodeHome, mode: 0o700 });
    assert.equal(await manager.hasValidSession(), true);
  });

  it("provides instructions that do not mention an API key", () => {
    const text = kimiOAuthInstructions("/var/lib/q2/kimi");
    assert.ok(!text.includes("KIMI_MODEL_API_KEY"));
    assert.ok(!text.includes("API key"));
    assert.ok(text.includes("OAuth"));
    assert.ok(text.includes("Do not copy OAuth files"));
  });
});
