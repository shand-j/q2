import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { createStateManager } from "../src/state.js";

describe("state", () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-state-"));
  });

  afterEach(async () => {
    await rm(tmpDir, { recursive: true, force: true });
  });

  it("initializes empty state when none exists", async () => {
    const manager = createStateManager(tmpDir);
    const state = await manager.load();
    assert.equal(state.version, 1);
    assert.deepEqual(state.sessions, []);
    assert.equal(state.quotaPaused, false);
  });

  it("persists and reloads state", async () => {
    const manager = createStateManager(tmpDir);
    await manager.ensureDirectories();
    const state = await manager.load();
    state.sessions.push({
      sessionId: "s1",
      branch: "feat/test",
      worktreePath: "/tmp/wt",
      startedAt: new Date().toISOString(),
      lastHeartbeatAt: new Date().toISOString(),
      role: "technical-lead",
      status: "running",
    });
    await manager.save(state);
    const reloaded = await manager.load();
    assert.equal(reloaded.sessions.length, 1);
    assert.equal(reloaded.sessions[0]?.sessionId, "s1");
  });

  it("uses atomic temp+rename and leaves no temp files behind", async () => {
    const manager = createStateManager(tmpDir);
    const state = await manager.load();
    await manager.save(state);
    const files = await readdir(path.join(tmpDir, "orchestrator"));
    assert.ok(files.includes("state.json"));
    assert.ok(!files.some((f) => f.startsWith("state.json.tmp")));
  });
});
