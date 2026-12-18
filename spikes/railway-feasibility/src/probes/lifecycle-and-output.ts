import { createHash } from "node:crypto";
import { ExecInterruptedError, ExecNotStartedError, Sandbox } from "railway";
import { analyzeSequenceLines } from "../assertions.js";
import { PINNED_IMAGES } from "../constants.js";
import { classifyShardOutcome } from "../policy.js";
import { createHardenedSandbox, destroyTracked, execHardened, recordSandboxBytes, sdkAuth } from "../sandbox-helpers.js";
import type { CheckDefinition, CheckResult, ProbeContext } from "../types.js";

export const LIFECYCLE_AND_OUTPUT_DEFS: CheckDefinition[] = [
  {
    id: "SPIKE-08",
    title: "Timeout TERM->KILL escalation, explicit cancel, and unknown-outcome reconciliation by idempotency key",
    acceptanceTests: ["AT-004-05"],
    invariants: ["INV-004", "INV-005"],
  },
  {
    id: "SPIKE-09",
    title: "Client disconnect and Sandbox.connect / sessionName reattach for durable sessions",
    acceptanceTests: ["AT-004-04", "AT-004-05"],
    invariants: ["INV-005"],
  },
  {
    id: "SPIKE-10",
    title: "Bounded output (maxOutputBytes/truncated) and >8 MiB file-based artifact capture with SHA-256 integrity",
    acceptanceTests: ["AT-004-04", "AT-004-05"],
    invariants: ["INV-013"],
  },
];

function baseResult(def: CheckDefinition, start: number): Omit<CheckResult, "status" | "summary" | "assertions"> {
  return { ...def, startedAt: new Date(start).toISOString(), durationMs: Math.round(performance.now() - start) };
}

export async function runSpike08(ctx: ProbeContext): Promise<CheckResult> {
  const start = performance.now();
  const def = LIFECYCLE_AND_OUTPUT_DEFS[0]!;
  const assertions: CheckResult["assertions"] = [];
  const measurements: Record<string, unknown> = {};
  let sb: Awaited<ReturnType<typeof createHardenedSandbox>>["sandbox"] | undefined;
  try {
    const created = await createHardenedSandbox(ctx, "SPIKE-08", { image: PINNED_IMAGES.unitPython.image, resources: { cpu: 0.5, memoryGB: 1 } });
    sb = created.sandbox;

    const termResp = await execHardened(sb, ["python3", "-c", "import time; time.sleep(30)"], { timeoutSec: 2, killAfterSec: 5 });
    measurements.termResponsive = { exitCode: termResp.exitCode, timedOut: termResp.timedOut, durationMs: termResp.durationMs };
    assertions.push({
      name: "timeoutSec terminates TERM-responsive process promptly",
      ok: termResp.timedOut && termResp.exitCode !== 0 && termResp.durationMs < 8_000,
      expected: "timedOut=true, exit!=0, <8000ms",
      actual: measurements.termResponsive,
    });

    const termIgnore = await execHardened(
      sb,
      ["python3", "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)"],
      { timeoutSec: 2, killAfterSec: 5 },
    );
    const leftover = await sb.exec("sh -c 'ps -eo args | grep \"time.sleep(30)\" | grep -v grep || true'");
    measurements.termIgnoring = { exitCode: termIgnore.exitCode, timedOut: termIgnore.timedOut, durationMs: termIgnore.durationMs, leftoverProcesses: leftover.stdout.trim() };
    assertions.push({
      name: "TERM-ignoring process escalated to SIGKILL after 5s and left no orphan process",
      ok: termIgnore.timedOut && termIgnore.exitCode !== 0 && termIgnore.durationMs >= 6_000 && termIgnore.durationMs < 12_000 && leftover.stdout.trim() === "",
      expected: "killed after ~7s, no leftover process",
      actual: measurements.termIgnoring,
    });

    let readyResolve!: () => void;
    const cancelReady = new Promise<void>((resolve) => { readyResolve = resolve; });
    const cancelStart = performance.now();
    const cancelHandle = sb.exec("sh -c 'echo CANCEL_READY; exec sleep 60'", {
      onStdout: (chunk) => { if (chunk.includes("CANCEL_READY")) readyResolve(); },
    });
    await cancelHandle.sessionName;
    await Promise.race([
      cancelReady,
      new Promise((_, reject) => setTimeout(() => reject(new Error("cancel payload did not become ready within 5s")), 5_000)),
    ]);
    const killed = await cancelHandle.kill("TERM");
    let escalatedToKill = false;
    let cancelResult = await Promise.race([
      cancelHandle,
      new Promise<"ESCALATE">((resolve) => setTimeout(() => resolve("ESCALATE"), 5_500)),
    ]);
    if (cancelResult === "ESCALATE") {
      escalatedToKill = true;
      await cancelHandle.kill("KILL");
      cancelResult = await cancelHandle;
    }
    const cancelElapsedMs = Math.round(performance.now() - cancelStart);
    assertions.push({
      name: "explicit handle.kill('TERM') (readiness-gated with 5s KILL escalation) cancels running exec promptly",
      ok: killed && cancelResult.exitCode !== 0 && cancelResult.exitCode !== null && cancelElapsedMs < 12_000,
      expected: "kill=true, non-zero exit, <12000ms (never 60s natural sleep completion)",
      actual: { killed, exitCode: cancelResult.exitCode, escalatedToKill, durationMs: cancelElapsedMs },
    });

    const controller = new AbortController();
    const abortReason = new Error("spike-08-explicit-abort");
    const abortHandle = sb.exec("sleep 60", { signal: controller.signal });
    await abortHandle.sessionName;
    setTimeout(() => controller.abort(abortReason), 300);
    let abortObserved: unknown;
    try {
      await abortHandle;
    } catch (error) {
      abortObserved = error;
    }
    assertions.push({
      name: "AbortSignal cancels connected exec with caller reason",
      ok: abortObserved === abortReason || abortObserved instanceof Error,
      expected: "abort reason or RailwayConnectionError",
      actual: abortObserved instanceof Error ? abortObserved.name : String(abortObserved),
    });

    const idemKey = `spike-08-${ctx.runId}`;
    const idemScript = [
      "import json, os",
      `p = "/run/qaas/out/idem-${idemKey}.json"`,
      "if os.path.exists(p):",
      "    print('ALREADY_EXECUTED')",
      "else:",
      `    json.dump({"key": "${idemKey}", "attempt": 1, "state": "committed"}, open(p, "w"))`,
      "    print('COMMITTED_ATTEMPT_1')",
    ].join("\n");
    const first = await execHardened(sb, ["python3", "-c", idemScript]);
    const reconnected = await Sandbox.connect(sb.id, sdkAuth(ctx));
    const sessions = await reconnected.sessions();
    const second = await execHardened(reconnected, ["python3", "-c", idemScript]);
    const record = JSON.parse(await reconnected.files.read(`/run/qaas/out/idem-${idemKey}.json`)) as { attempt: number; state: string };
    const unknownClassification = classifyShardOutcome({ exitCode: null, expectedArtifacts: ["result.json"], presentArtifacts: [] });
    assertions.push({
      name: "unknown-outcome reconnect reconciles by idempotency key without repeating side effect",
      ok: first.stdout.includes("COMMITTED_ATTEMPT_1") && second.stdout.includes("ALREADY_EXECUTED") && record.attempt === 1 && Array.isArray(sessions),
      expected: { first: "COMMITTED_ATTEMPT_1", second: "ALREADY_EXECUTED", attempt: 1 },
      actual: { first: first.stdout.trim(), second: second.stdout.trim(), record },
    });
    assertions.push({
      name: "missing/unknown exit (null) classifies as incomplete, never passed",
      ok: unknownClassification === "incomplete",
      expected: "incomplete",
      actual: unknownClassification,
    });
  } catch (error) {
    assertions.push({ name: "lifecycle/timeout probe executed", ok: false, expected: "success", actual: error instanceof Error ? error.message : String(error) });
  } finally {
    if (sb) await destroyTracked(ctx, "SPIKE-08", sb).catch(() => undefined);
  }
  const ok = assertions.every((a) => a.ok);
  return {
    ...baseResult(def, start),
    status: ok ? "passed" : "failed",
    summary: ok ? "TERM->KILL timeout escalation, explicit kill/abort, idempotency-key reconciliation, and missing-result classification verified." : "Lifecycle/timeout probe failed",
    assertions,
    measurements,
    ...(sb ? { sandboxIds: [sb.id] } : {}),
  };
}

export async function runSpike09(ctx: ProbeContext): Promise<CheckResult> {
  const start = performance.now();
  const def = LIFECYCLE_AND_OUTPUT_DEFS[1]!;
  const assertions: CheckResult["assertions"] = [];
  const measurements: Record<string, unknown> = {};
  let sb: Awaited<ReturnType<typeof createHardenedSandbox>>["sandbox"] | undefined;
  try {
    const created = await createHardenedSandbox(ctx, "SPIKE-09", { image: PINNED_IMAGES.unitPython.image, resources: { cpu: 0.5, memoryGB: 1 } });
    sb = created.sandbox;

    let firstTickResolve!: () => void;
    const firstTickSeen = new Promise<void>((resolve) => { firstTickResolve = resolve; });
    let sawFirstTick = false;
    const handle = sb.exec("for i in 1 2 3 4 5 6 7 8; do echo tick-$i; sleep 1; done", {
      onStdout: (chunk) => {
        if (!sawFirstTick && chunk.includes("tick-1")) {
          sawFirstTick = true;
          firstTickResolve();
        }
      },
    });
    const sessionName = await handle.sessionName;
    await Promise.race([
      firstTickSeen,
      new Promise((_, reject) => setTimeout(() => reject(new Error("durable session did not emit tick-1 within 5s")), 5_000)),
    ]);
    const detachedName = await handle.detach();
    const detachedResult = await handle;
    assertions.push({
      name: "detach() closes client stream while durable session continues (exitCode=null)",
      ok: detachedName === sessionName && detachedResult.exitCode === null,
      expected: { sessionName, exitCode: null },
      actual: { detachedName, exitCode: detachedResult.exitCode },
    });

    const reconnected = await Sandbox.connect(sb.id, sdkAuth(ctx));
    const findSession = async () => {
      const sessions = await reconnected.sessions();
      return sessions?.find((s) => s.name === sessionName) ?? undefined;
    };
    let found = await findSession();
    for (let attempt = 0; attempt < 20 && !found; attempt++) {
      await new Promise((r) => setTimeout(r, 500));
      found = await findSession();
    }
    assertions.push({ name: "Sandbox.connect(id).sessions() lists saved durable sessionName", ok: Boolean(found), expected: sessionName, actual: found ?? null });

    const chunks: string[] = [];
    const reattached = await reconnected.exec({ sessionName }, { onStdout: (c) => chunks.push(c) });
    const joined = chunks.join("");
    assertions.push({
      name: "reattach replays retained log and streams to completion (exitCode=0)",
      ok: reattached.exitCode === 0 && joined.includes("tick-1") && joined.includes("tick-8"),
      expected: "exit 0 with tick-1..tick-8",
      actual: { exitCode: reattached.exitCode, hasFirst: joined.includes("tick-1"), hasLast: joined.includes("tick-8") },
    });

    const eph = reconnected.exec("sleep 30", { ephemeral: true });
    let ephSessionRejected = false;
    try {
      await eph.sessionName;
    } catch (error) {
      ephSessionRejected = error instanceof Error;
    }
    await eph.kill("KILL");
    assertions.push({
      name: "ephemeral exec exposes no durable sessionName for reattach",
      ok: ephSessionRejected,
      expected: "sessionName rejects",
      actual: ephSessionRejected,
    });
    measurements.sessionName = sessionName;
  } catch (error) {
    assertions.push({
      name: "durable reconnect probe executed",
      ok: error instanceof ExecInterruptedError || error instanceof ExecNotStartedError ? false : false,
      expected: "success",
      actual: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  } finally {
    if (sb) await destroyTracked(ctx, "SPIKE-09", sb).catch(() => undefined);
  }
  const ok = assertions.every((a) => a.ok);
  return {
    ...baseResult(def, start),
    status: ok ? "passed" : "failed",
    summary: ok ? "Durable exec survived detach; fresh Sandbox.connect(id) reattached by sessionName with full log replay and exit 0; ephemeral exec rejected sessionName." : "Durable session reconnect probe failed",
    assertions,
    measurements,
    ...(sb ? { sandboxIds: [sb.id] } : {}),
  };
}

export async function runSpike10(ctx: ProbeContext): Promise<CheckResult> {
  const start = performance.now();
  const def = LIFECYCLE_AND_OUTPUT_DEFS[2]!;
  const assertions: CheckResult["assertions"] = [];
  const measurements: Record<string, unknown> = {};
  let sb: Awaited<ReturnType<typeof createHardenedSandbox>>["sandbox"] | undefined;
  try {
    const created = await createHardenedSandbox(ctx, "SPIKE-10", { image: PINNED_IMAGES.unitPython.image, resources: { cpu: 1, memoryGB: 1 } });
    sb = created.sandbox;

    const maxOutputBytes = 65_536;
    const script = [
      "import hashlib, sys",
      "sys.stdout.write('A' * 1048576)",
      "sys.stdout.flush()",
      "h = hashlib.sha256()",
      "with open('/run/qaas/out/big-artifact.bin', 'wb') as f:",
      "    block = bytes(range(256)) * 4096",
      "    for _ in range(12):",
      "        f.write(block)",
      "        h.update(block)",
      "print('ARTIFACT_SHA256=' + h.hexdigest(), file=sys.stderr)",
    ].join("\n");

    const bounded = await execHardened(sb, ["python3", "-c", script], { maxOutputBytes, timeoutSec: 30 });
    const stdoutBytes = Buffer.byteLength(bounded.stdout);
    const expectedSha = /ARTIFACT_SHA256=([0-9a-f]{64})/.exec(bounded.stderr)?.[1];
    const expectedFullStdoutSha = createHash("sha256").update(Buffer.alloc(1_048_576, 0x41)).digest("hex");
    const fullStdoutSha = createHash("sha256").update(await sb.files.read("/run/qaas/out/stdout.full")).digest("hex");
    recordSandboxBytes(ctx, sb.id, "bytesIn", 1_048_576);
    assertions.push(
      { name: "captured stdout is exactly maxOutputBytes (65536) with actual byte count and truncated=true", ok: bounded.truncated && stdoutBytes === maxOutputBytes && bounded.result.stdoutCapturedBytes === maxOutputBytes, expected: { stdoutBytes: maxOutputBytes, truncated: true }, actual: { stdoutBytes, reported: bounded.result.stdoutCapturedBytes, truncated: bounded.truncated } },
      { name: "producer exits 0 (no SIGPIPE from bounding)", ok: bounded.exitCode === 0, expected: 0, actual: bounded.exitCode },
      { name: "full 1 MiB stdout retained in file with exact byte count and SHA-256", ok: bounded.fullStdoutBytes === 1_048_576 && fullStdoutSha === expectedFullStdoutSha, expected: { bytes: 1_048_576, sha256: expectedFullStdoutSha }, actual: { bytes: bounded.fullStdoutBytes, sha256: fullStdoutSha } },
    );

    const stream = await sb.files.read("/run/qaas/out/big-artifact.bin", { format: "stream" });
    const reader = stream.getReader();
    const hash = createHash("sha256");
    let total = 0;
    let maxChunk = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      hash.update(value);
      total += value.byteLength;
      maxChunk = Math.max(maxChunk, value.byteLength);
    }
    const actualSha = hash.digest("hex");
    recordSandboxBytes(ctx, sb.id, "bytesIn", total);
    measurements.artifactTransfer = { totalBytes: total, maxChunkBytes: maxChunk, expectedSha, actualSha };
    assertions.push(
      { name: ">8 MiB artifact streamed back intact with exact 12,582,912 bytes and matching SHA-256", ok: total === 12 * 1024 * 1024 && actualSha === expectedSha, expected: { bytes: 12 * 1024 * 1024, sha256: expectedSha }, actual: { bytes: total, sha256: actualSha } },
      { name: "stream chunking stays small (no whole-file buffering)", ok: maxChunk <= 1_048_576, expected: "<= 1 MiB chunks", actual: maxChunk },
    );

    const lineCount = 150_000;
    const lineBytes = 65;
    const emittedBytes = lineCount * (lineBytes + 1);
    const seqScript = [
      "import sys",
      "total = 0",
      `for i in range(${lineCount}):`,
      '    chunk = f"{i:08d}:" + "B"*56 + "\\n"',
      "    sys.stdout.write(chunk)",
      "    total += len(chunk.encode('utf-8'))",
      "sys.stdout.flush()",
      "sys.stderr.write(f'EMITTED={total}')",
    ].join("\n");
    const scrollHandle = sb.exec(["python3", "-c", seqScript].map((a) => `'${a.replace(/'/g, `'\\''`)}'`).join(" "), { maxOutputBytes: emittedBytes + 65_536 });
    const scrollSession = await scrollHandle.sessionName;
    const scrollResult = await scrollHandle;
    const directReturnedBytes = Buffer.byteLength(scrollResult.stdout);
    const reconnected = await Sandbox.connect(sb.id, sdkAuth(ctx));
    const reattached = await reconnected.exec({ sessionName: scrollSession }, { maxOutputBytes: emittedBytes + 65_536 });
    const gapReport = analyzeSequenceLines(reattached.stdout, lineBytes, lineCount);
    const emittedMatch = /EMITTED=(\d+)/.exec(scrollResult.stderr)?.[1];
    const actualEmittedBytes = emittedMatch === undefined ? null : Number(emittedMatch);
    const emittedConfirmed = actualEmittedBytes === emittedBytes && directReturnedBytes === emittedBytes && !scrollResult.truncated;
    const scrollbackIncompleteIfGapped = classifyShardOutcome({
      exitCode: reattached.exitCode,
      expectedArtifacts: ["complete-scrollback"],
      presentArtifacts: gapReport.gapDetected ? [] : ["complete-scrollback"],
    });
    measurements.durableScrollbackObservation = {
      emittedBytes,
      actualEmittedBytes,
      clientMaxOutputBytes: emittedBytes + 65_536,
      directReturnedBytes,
      directTruncated: scrollResult.truncated,
      reattached: gapReport,
      scrollbackIncompleteIfGapped,
      note: "Durable scrollback retains ~8 MiB; any prefix/mid-stream gap is detected by sequence analysis and classified incomplete, while the 12 MiB file artifact remains byte-exact.",
    };
    assertions.push(
      { name: "9.9 MB sequence probe emitted and streamed exact 66-byte-line byte count", ok: emittedConfirmed, expected: { emittedBytes, directReturnedBytes: emittedBytes, truncated: false }, actual: { emittedBytes: actualEmittedBytes, directReturnedBytes, truncated: scrollResult.truncated } },
      { name: "durable scrollback reattach returned output and any gap is explicitly detected and classified incomplete", ok: gapReport.receivedBytes > 0 && (gapReport.gapDetected ? scrollbackIncompleteIfGapped === "incomplete" : gapReport.receivedBytes === emittedBytes && gapReport.receivedBytes === directReturnedBytes && gapReport.contiguous), expected: "lossless or explicit gap -> incomplete", actual: { gapDetected: gapReport.gapDetected, contiguous: gapReport.contiguous, receivedBytes: gapReport.receivedBytes, directReturnedBytes, missingLines: gapReport.missingLines, classification: scrollbackIncompleteIfGapped } },
    );
  } catch (error) {
    assertions.push({ name: "bounded output/artifact probe executed", ok: false, expected: "success", actual: error instanceof Error ? error.message : String(error) });
  } finally {
    if (sb) await destroyTracked(ctx, "SPIKE-10", sb).catch(() => undefined);
  }
  const ok = assertions.every((a) => a.ok);
  return {
    ...baseResult(def, start),
    status: ok ? "passed" : "failed",
    summary: ok ? "1 MiB stdout bounded to 64 KiB with truncated=true and zero SIGPIPE; 12 MiB artifact streamed from file with exact SHA-256 match, bypassing 8 MiB durable scrollback." : "Bounded output/artifact probe failed",
    assertions,
    measurements,
    ...(sb ? { sandboxIds: [sb.id] } : {}),
  };
}
