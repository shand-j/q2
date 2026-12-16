import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { createLocker } from "../src/lock.js";

describe("lock", () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-lock-"));
  });

  afterEach(async () => {
    await rm(tmpDir, { recursive: true, force: true });
  });

  it("acquires and releases a single-writer lock", async () => {
    const locker = createLocker();
    const handle = await locker.acquire(tmpDir);
    assert.ok(handle);
    await handle.release();
  });

  it("prevents a second writer from acquiring the lock", async () => {
    const locker = createLocker();
    const first = await locker.acquire(tmpDir);
    try {
      await assert.rejects(locker.acquire(tmpDir), /lock/i);
    } finally {
      await first.release();
    }
  });
});
