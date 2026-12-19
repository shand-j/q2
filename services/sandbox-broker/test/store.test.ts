import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, symlink, utimes, writeFile } from "node:fs/promises";
import { hostname, tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { BrokerError } from "../src/errors.js";
import {
  FileStateStore,
  STATE_SCHEMA_VERSION,
  assertDedicatedPersistentPath,
  readLinuxProcessStartTime,
  type PersistedSnapshot,
} from "../src/store.js";
import { buildStartRequest, createHarness, loadGoldenRunSpec, waitForTerminal } from "./helpers.js";

function mountInfoFor(mountPoint: string, fsType: string, options = "rw,relatime", source = "/dev/vda1"): string {
  return [
    `22 1 0:20 / / rw,relatime - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l`,
    `36 22 8:1 ${mountPoint} ${mountPoint} ${options} - ${fsType} ${source} rw`,
    `40 22 0:24 /dev/shm /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw`,
    "",
  ].join("\n");
}

test("audit (c): FileStateStore rejects productionMode with requireDedicatedMount=false", () => {
  assert.throws(
    () => new FileStateStore("/var/lib/qaas/state.json", { productionMode: true, requireDedicatedMount: false }),
    (err: unknown) => err instanceof BrokerError && err.code === "VALIDATION_FAILED",
  );
});

test("audit (c): dedicated mount check rejects overlay root, tmpfs, and symlinked state paths", async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-mount-"));
  try {
    const dedicated = "/var/lib/qaas/synthetic-volume";
    const syntheticProbe = {
      lstat: () => Promise.resolve({ isSymbolicLink: () => false }),
      realpath: (target: string) => Promise.resolve(target),
    };
    await assertDedicatedPersistentPath(
      dedicated,
      () => Promise.resolve(mountInfoFor(dedicated, "ext4")),
      syntheticProbe,
    );
    await assertDedicatedPersistentPath(
      dedicated,
      () => Promise.resolve(mountInfoFor("/var/lib/qaas", "xfs")),
      syntheticProbe,
    );

    await assert.rejects(
      () =>
        assertDedicatedPersistentPath(
          dedicated,
          () => Promise.resolve(mountInfoFor("/", "overlay", "rw", "overlay")),
          syntheticProbe,
        ),
      /container root filesystem/,
    );
    await assert.rejects(
      () => assertDedicatedPersistentPath("/dev/shm/qaas", () => Promise.resolve(mountInfoFor("/dev/shm", "tmpfs", "rw", "tmpfs"))),
      /ephemeral directory/,
    );
    await assert.rejects(
      () =>
        assertDedicatedPersistentPath(
          "/var/lib/qaas/tmpfs-dir",
          () => Promise.resolve(mountInfoFor("/var/lib/qaas", "tmpfs", "rw", "tmpfs")),
          syntheticProbe,
        ),
      /non-persistent or unsupported filesystem/,
    );
    await assert.rejects(
      () =>
        assertDedicatedPersistentPath(
          "/var/lib/qaas/ro-dir",
          () => Promise.resolve(mountInfoFor("/var/lib/qaas", "ext4", "ro,relatime")),
          syntheticProbe,
        ),
      /read-only/,
    );

    const symlinkProbe = {
      lstat: (target: string) => Promise.resolve({ isSymbolicLink: () => target === "/var/lib/qaas/linked" }),
      realpath: (target: string) =>
        Promise.resolve(target === "/var/lib/qaas/linked" ? "/var/lib/qaas/real" : target),
    };
    await assert.rejects(
      () =>
        assertDedicatedPersistentPath(
          "/var/lib/qaas/linked",
          () => Promise.resolve(mountInfoFor("/var/lib/qaas", "ext4")),
          symlinkProbe,
        ),
      /symlink/,
    );

    const stateLink = path.join(tmp, "state-link.json");
    await symlink(path.join(tmp, "target-state.json"), stateLink);
    const store = new FileStateStore(stateLink, {
      requireDedicatedMount: true,
      readMountInfo: () => Promise.resolve(mountInfoFor(tmp, "ext4")),
    });
    await assert.rejects(() => store.init(), /symlink/);
    await store.close();
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test("audit (c): copy-on-write persistence never mutates in-memory state when disk write fails", async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-cow-"));
  const harness = await createHarness({ durable: true, statePath: path.join(tmp, "state.json") });
  try {
    const spec = await loadGoldenRunSpec();
    const { execution } = await harness.service.startExecution(buildStartRequest(spec));
    await waitForTerminal(harness.service, execution.execution_id);
    for (let i = 0; i < 100 && harness.client.stats.activeSandboxes > 0; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    assert.equal(harness.client.stats.activeSandboxes, 0);
    const before = await harness.service.getExecution(execution.execution_id);
    const logsBefore = await harness.service.getLogs(execution.execution_id);

    const failingStore = new FileStateStore(path.join(tmp, "state.json"), { requireDedicatedMount: false });
    await failingStore.close();
    const internals = harness.store as unknown as {
      persist: (draft: PersistedSnapshot) => Promise<void>;
    };
    const originalPersist = internals.persist.bind(harness.store);
    internals.persist = () => Promise.reject(new BrokerError("STATE_UNAVAILABLE", "Injected ENOSPC on fsync"));
    try {
      await assert.rejects(
        () =>
          harness.store.updateExecution(execution.execution_id, (draft) => {
            draft.cancellation_requested = true;
            draft.cancellation_reason = "should-not-stick";
          }),
        /Injected ENOSPC/,
      );
      await assert.rejects(
        () =>
          harness.store.appendLog({
            execution_id: execution.execution_id,
            shard_key: "",
            attempt: 1,
            stream: "broker",
            text: "should-not-stick",
            truncated: false,
            timestamp: new Date().toISOString(),
          }),
        /Injected ENOSPC/,
      );
    } finally {
      internals.persist = originalPersist;
    }

    const after = await harness.service.getExecution(execution.execution_id);
    const logsAfter = await harness.service.getLogs(execution.execution_id);
    assert.deepEqual(after, before, "in-memory snapshot must remain unchanged after persist failure");
    assert.deepEqual(logsAfter, logsBefore, "in-memory logs must remain unchanged after persist failure");

    const onDisk = JSON.parse(await readFile(path.join(tmp, "state.json"), "utf8")) as PersistedSnapshot;
    assert.equal(onDisk.executions[0]?.cancellation_requested, false);
  } finally {
    await harness.cleanup();
    await rm(tmp, { recursive: true, force: true });
  }
});

test("audit (c): atomic mkdir lock + heartbeat blocks live same-host writer and never steals cross-host locks", async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-lock-"));
  const statePath = path.join(tmp, "state.json");
  const lockDir = `${statePath}.lock.d`;
  try {
    const first = new FileStateStore(statePath, {
      requireDedicatedMount: false,
      heartbeatMs: 30,
    });
    await first.init();
    const ownerRaw = JSON.parse(await readFile(path.join(lockDir, "owner.json"), "utf8")) as {
      pid: number;
      hostname: string;
      boot_id: string;
      lock_id: string;
    };
    assert.equal(ownerRaw.pid, process.pid);

    const beat1 = await readFile(path.join(lockDir, "heartbeat.json"), "utf8");
    await new Promise((resolve) => setTimeout(resolve, 90));
    const beat2 = await readFile(path.join(lockDir, "heartbeat.json"), "utf8");
    assert.notEqual(beat1, beat2, "heartbeat must refresh periodically");

    const second = new FileStateStore(statePath, {
      requireDedicatedMount: false,
      staleLockMs: 10,
      isProcessAlive: () => true,
      readProcessStartTime: () => Promise.resolve(ownerRaw.pid === process.pid ? readLinuxProcessStartTime(process.pid) : Promise.resolve(null)),
    });
    await assert.rejects(() => second.init(), (err: unknown) => err instanceof BrokerError && err.code === "STATE_LOCK_HELD");

    await first.close();

    const foreign = new FileStateStore(statePath, {
      requireDedicatedMount: false,
      staleLockMs: 10,
      isProcessAlive: () => false,
    });
    await foreign.init();
    await foreign.close();

    await mkdir(lockDir);
    await writeFile(
      path.join(lockDir, "owner.json"),
      JSON.stringify({
        lock_id: "foreign-lock",
        pid: 424242,
        hostname: "other-railway-replica",
        boot_id: ownerRaw.boot_id,
        process_start_time: "999",
        acquired_at: new Date(Date.now() - 120_000).toISOString(),
      }),
    );
    const old = new Date(Date.now() - 120_000);
    await utimes(lockDir, old, old);

    const local = new FileStateStore(statePath, {
      requireDedicatedMount: false,
      staleLockMs: 10,
      isProcessAlive: () => false,
    });
    await assert.rejects(
      () => local.init(),
      (err: unknown) => err instanceof BrokerError && err.code === "STATE_LOCK_HELD",
      "cross-hostname lock must never be stolen after a fixed timeout",
    );
    const stillThere = JSON.parse(await readFile(path.join(lockDir, "owner.json"), "utf8")) as { lock_id: string };
    assert.equal(stillThere.lock_id, "foreign-lock");

    await rm(lockDir, { recursive: true, force: true });
    await mkdir(lockDir);
    await writeFile(
      path.join(lockDir, "owner.json"),
      JSON.stringify({
        lock_id: "other-boot",
        pid: 999999,
        hostname,
        boot_id: "00000000-0000-0000-0000-000000000000",
        process_start_time: "1",
        acquired_at: new Date().toISOString(),
      }),
    );
    await assert.rejects(() => local.init(), /STATE_LOCK_HELD|locked by another broker writer/);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test("audit (c): same-host lock is reclaimed only on verified PID death or PID reuse", async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-reclaim-"));
  const statePath = path.join(tmp, "state.json");
  const lockDir = `${statePath}.lock.d`;
  const currentBoot = (await readFile("/proc/sys/kernel/random/boot_id", "utf8")).trim();
  const selfStart = await readLinuxProcessStartTime(process.pid);
  try {
    for (const scenario of [
      { name: "dead pid", alive: false, ownerStart: "12345", shouldReclaim: true },
      { name: "recycled pid", alive: true, ownerStart: "1", shouldReclaim: selfStart !== "1" },
      { name: "live pid", alive: true, ownerStart: selfStart ?? "same", shouldReclaim: false },
    ]) {
      await rm(lockDir, { recursive: true, force: true });
      await mkdir(lockDir);
      await writeFile(
        path.join(lockDir, "owner.json"),
        JSON.stringify({
          lock_id: `test-${scenario.name}`,
          pid: process.pid,
          hostname: hostname(),
          boot_id: currentBoot,
          process_start_time: scenario.ownerStart,
          acquired_at: new Date().toISOString(),
        }),
      );
      const store = new FileStateStore(statePath, {
        requireDedicatedMount: false,
        staleLockMs: 10,
        isProcessAlive: () => scenario.alive,
        readProcessStartTime: () => Promise.resolve(selfStart),
        readBootId: () => Promise.resolve(currentBoot),
      });
      if (scenario.shouldReclaim) {
        await store.init();
        await store.close();
      } else {
        await assert.rejects(
          () => store.init(),
          (err: unknown) => err instanceof BrokerError && err.code === "STATE_LOCK_HELD",
          scenario.name,
        );
      }
    }
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test("audit (c): corrupt, empty, or wrong-version durable state fails closed at startup", async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-corrupt-"));
  try {
    for (const [name, content] of [
      ["empty", ""],
      ["bad-json", "{broken"],
      ["wrong-version", JSON.stringify({ schema_version: "0.9.0", executions: [] })],
      ["bad-attempt", JSON.stringify({ schema_version: STATE_SCHEMA_VERSION, executions: [{ execution_id: "e", instance_id: "i", run_id: "r", shards: [{ shard_key: "k", attempts: [{ attempt: 0, outcome: "passed" }] }] }], run_idempotency: {}, logs: {} })],
    ] as const) {
      const file = path.join(tmp, `${name}.json`);
      await writeFile(file, content);
      const store = new FileStateStore(file, { requireDedicatedMount: false });
      await assert.rejects(() => store.init(), (err: unknown) => err instanceof BrokerError && err.code === "STATE_UNAVAILABLE", name);
      await store.close();
    }
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});
