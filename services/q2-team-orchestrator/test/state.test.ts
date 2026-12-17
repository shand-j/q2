import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { createStateManager, type OrchestratorState } from "../src/state.js";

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

  it("handles 30 concurrent save() calls in one process without ENOENT or corruption", async () => {
    const manager = createStateManager(tmpDir);
    const base = await manager.load();
    const settled = await Promise.allSettled(
      Array.from({ length: 30 }, (_, i) =>
        manager.save({ ...base, lastQuotaCheckAt: `check-${i}` }),
      ),
    );
    const rejected = settled.filter((s) => s.status === "rejected");
    assert.equal(rejected.length, 0, `concurrent saves rejected: ${JSON.stringify(rejected)}`);

    const raw = await readFile(path.join(tmpDir, "orchestrator", "state.json"), "utf8");
    const parsed = JSON.parse(raw) as OrchestratorState;
    assert.equal(parsed.version, 1);
    assert.match(parsed.lastQuotaCheckAt ?? "", /^check-\d+$/);
    const files = await readdir(path.join(tmpDir, "orchestrator"));
    assert.ok(!files.some((f) => f.includes(".tmp.")), `leftover temp files: ${files.join(",")}`);
  });

  it("serializes concurrent saveSession() writes for the same session", async () => {
    const manager = createStateManager(tmpDir);
    const now = new Date().toISOString();
    const settled = await Promise.allSettled(
      Array.from({ length: 20 }, (_, i) =>
        manager.saveSession({
          sessionId: "session_shared",
          role: "technical-lead",
          branch: "feat/technical-lead",
          worktreePath: "/tmp/wt",
          startedAt: now,
          lastHeartbeatAt: now,
          status: "running",
          quotaResetAt: `write-${i}`,
        }),
      ),
    );
    assert.equal(settled.filter((s) => s.status === "rejected").length, 0);
    const saved = JSON.parse(
      await readFile(manager.sessionPath("session_shared"), "utf8"),
    ) as { sessionId: string };
    assert.equal(saved.sessionId, "session_shared");
    const files = await readdir(path.join(tmpDir, "orchestrator", "sessions"));
    assert.deepEqual(files, ["session_shared.json"]);
  });

  it("serializes read-modify-write cycles through updateState without lost updates", async () => {
    const manager = createStateManager(tmpDir);
    type UpdatableManager = {
      updateState?: (
        mutator: (state: OrchestratorState) => void | boolean | Promise<void | boolean>,
      ) => Promise<OrchestratorState>;
    };
    const updatable = manager as UpdatableManager;
    assert.equal(typeof updatable.updateState, "function", "StateManager must expose updateState");

    await Promise.all(
      Array.from({ length: 20 }, (_, i) =>
        updatable.updateState!(async (st) => {
          await new Promise((r) => setTimeout(r, 2));
          st.larkSeenMessageIds.push(`om_${i}`);
          if (i % 2 === 0) st.quotaPaused = true;
        }),
      ),
    );

    const final = await manager.load();
    assert.equal(final.larkSeenMessageIds.length, 20);
    assert.equal(new Set(final.larkSeenMessageIds).size, 20);
    assert.equal(final.quotaPaused, true);
  });

  it("skips writing when updateState mutator returns false", async () => {
    const manager = createStateManager(tmpDir);
    const updatable = manager as {
      updateState?: (mutator: (state: OrchestratorState) => boolean) => Promise<OrchestratorState>;
    };
    assert.equal(typeof updatable.updateState, "function");
    const before = await manager.load();
    const returned = await updatable.updateState!((st) => {
      st.larkSeenMessageIds.push("om_should_not_persist");
      return false;
    });
    assert.deepEqual(returned.larkSeenMessageIds, []);
    const after = await manager.load();
    assert.deepEqual(after, before);
  });
});
