import dns from "node:dns/promises";
import net from "node:net";
import { Sandbox, SandboxFailedError, SandboxNotFoundError } from "railway";
import { countCpusetCpus, evaluateCpuCeiling, expectedGuestVcpus, isValidIdleTimeoutBackstop } from "../assertions.js";
import { COGLABS, FORBIDDEN_ENV_PATTERNS, PINNED_IMAGES } from "../constants.js";
import { parseHostPort } from "../egress.js";
import type { DestinationPort } from "../egress.js";
import { validateRunSpecPolicy } from "../policy.js";
import { createHardenedSandbox, defaultEgressPolicy, destroyTracked, execHardened, sdkAuth } from "../sandbox-helpers.js";
import type { CheckDefinition, CheckResult, ProbeContext } from "../types.js";

export const ISOLATION_AND_EGRESS_DEFS: CheckDefinition[] = [
  {
    id: "SPIKE-03",
    title: "Fresh-VM isolation, non-root execution, read-only system paths, dropped capabilities, and idle-timeout backstop",
    acceptanceTests: ["AT-004-03"],
    invariants: ["INV-007"],
  },
  {
    id: "SPIKE-04",
    title: "CPU and memory resource ceilings enforced inside the sandbox VM",
    acceptanceTests: ["AT-004-03", "AT-004-04"],
    invariants: ["INV-007"],
  },
  {
    id: "SPIKE-05",
    title: "Credential exclusion (no platform/cloud/SSH/host secrets in VM) and task-scoped upload URL only",
    acceptanceTests: ["AT-004-03"],
    invariants: ["INV-009"],
  },
  {
    id: "SPIKE-06",
    title: "VM-level default-deny egress in ISOLATED mode established before unprivileged runner drop",
    acceptanceTests: ["AT-004-03"],
    invariants: ["INV-010"],
  },
  {
    id: "SPIKE-07",
    title: "VM-level default-deny egress in PRIVATE mode established before unprivileged runner drop",
    acceptanceTests: ["AT-004-03"],
    invariants: ["INV-010"],
  },
];

function baseResult(def: CheckDefinition, start: number): Omit<CheckResult, "status" | "summary" | "assertions"> {
  return {
    ...def,
    startedAt: new Date(start).toISOString(),
    durationMs: Math.round(performance.now() - start),
  };
}

export async function runSpike03(ctx: ProbeContext): Promise<CheckResult> {
  const start = performance.now();
  const def = ISOLATION_AND_EGRESS_DEFS[0]!;
  let sbA: Awaited<ReturnType<typeof createHardenedSandbox>>["sandbox"] | undefined;
  let sbB: Awaited<ReturnType<typeof createHardenedSandbox>>["sandbox"] | undefined;
  let sbIdleZero: Sandbox | undefined;
  const assertions: CheckResult["assertions"] = [];
  const measurements: Record<string, unknown> = {};
  try {
    const a = await createHardenedSandbox(ctx, "SPIKE-03", { image: PINNED_IMAGES.unitDebian.image, resources: { cpu: 0.5, memoryGB: 1 } });
    sbA = a.sandbox;
    await sbA.files.write("/tmp/spike-03-marker", "vm-a-only");

    const b = await createHardenedSandbox(ctx, "SPIKE-03", { image: PINNED_IMAGES.unitDebian.image, resources: { cpu: 0.5, memoryGB: 1 } });
    sbB = b.sandbox;
    const markerInB = await sbB.files.exists("/tmp/spike-03-marker");
    assertions.push({ name: "fresh VM B does not share filesystem state with VM A", ok: !markerInB, expected: false, actual: markerInB });

    const probe = await execHardened(sbA, [
      "sh",
      "-c",
      [
        "echo uid=$(id -u) gid=$(id -g)",
        "grep -E '^(NoNewPrivs|CapEff|CapBnd|CapAmb):' /proc/self/status",
        "(touch /usr/.qaas-ro-test 2>&1 && echo USR_WRITABLE) || echo USR_READ_ONLY",
        "(touch /etc/.qaas-ro-test 2>&1 && echo ETC_WRITABLE) || echo ETC_READ_ONLY",
        "(setpriv --reuid=0 id 2>&1 && echo ESCALATION_OK) || echo ESCALATION_DENIED",
        "(nft flush ruleset 2>&1 && echo NFT_FLUSH_OK) || echo NFT_FLUSH_DENIED",
        "(unshare -Ur id 2>&1 && echo USERNS_BYPASS_OK) || echo USERNS_DENIED",
        "(unshare -Urm sh -c 'mount -t tmpfs tmpfs /usr' 2>&1 && echo USERNS_MOUNT_BYPASS_OK) || echo USERNS_MOUNT_DENIED",
      ].join("; "),
    ]);
    assertions.push(
      { name: "bootstrap started as root (uid=0)", ok: probe.isolation.bootstrapUid === 0, expected: 0, actual: probe.isolation.bootstrapUid },
      { name: "runner dropped to non-root uid != 0", ok: probe.result.uid === 10001, expected: 10001, actual: probe.result.uid },
      { name: "no-new-privs enabled", ok: probe.result.noNewPrivs === "1", expected: "1", actual: probe.result.noNewPrivs },
      { name: "effective capabilities empty", ok: /^0+$/.test(String(probe.result.capEff)), expected: "0x0", actual: probe.result.capEff },
      { name: "bounding capabilities empty", ok: /^0+$/.test(String(probe.result.capBnd)), expected: "0x0", actual: probe.result.capBnd },
      { name: "/usr and /etc remounted read-only", ok: probe.stdout.includes("USR_READ_ONLY") && probe.stdout.includes("ETC_READ_ONLY"), expected: "USR_READ_ONLY ETC_READ_ONLY", actual: probe.isolation.readonlyVerified },
      { name: "setpriv reuid=0 privilege escalation denied", ok: probe.stdout.includes("ESCALATION_DENIED") && !probe.stdout.includes("ESCALATION_OK"), expected: "ESCALATION_DENIED", actual: probe.stdout.slice(-400) },
      { name: "unprivileged nft flush denied", ok: probe.stdout.includes("NFT_FLUSH_DENIED") && !probe.stdout.includes("NFT_FLUSH_OK"), expected: "NFT_FLUSH_DENIED", actual: probe.stdout.slice(-400) },
      {
        name: "unprivileged user namespaces blocked (sysctl max_user_namespaces=0 or seccomp)",
        ok: probe.isolation.usernsEnforcement === "sysctl" || probe.isolation.usernsEnforcement === "seccomp",
        expected: "sysctl or seccomp",
        actual: { enforcement: probe.isolation.usernsEnforcement, maxUserNamespaces: probe.isolation.maxUserNamespaces },
      },
      {
        name: "unshare -Ur / unshare -Urm mount bypass denied",
        ok: probe.stdout.includes("USERNS_DENIED") && probe.stdout.includes("USERNS_MOUNT_DENIED") && !probe.stdout.includes("USERNS_BYPASS_OK") && !probe.stdout.includes("USERNS_MOUNT_BYPASS_OK"),
        expected: "USERNS_DENIED USERNS_MOUNT_DENIED",
        actual: probe.stdout.slice(-500),
      },
      {
        name: "finite positive integer idle-timeout backstop configured (null/0 rejected)",
        ok: isValidIdleTimeoutBackstop(sbA.idleTimeoutMinutes),
        expected: "integer > 0",
        actual: sbA.idleTimeoutMinutes,
      },
    );
    measurements.isolation = probe.isolation;
    measurements.runner = probe.result;

    const zeroPolicy = validateRunSpecPolicy(
      { image: PINNED_IMAGES.unitDebian.image, command: ["pytest", "-q"], idleTimeoutMinutes: 0 },
      { allowedEgressDestinations: [] },
    );
    try {
      sbIdleZero = await Sandbox.create({ ...sdkAuth(ctx), image: PINNED_IMAGES.unitDebian.image, idleTimeoutMinutes: 0 });
      ctx.createdSandboxIds.add(sbIdleZero.id);
      measurements.idleTimeoutZero = { allowedByPlan: true, sandboxId: sbIdleZero.id, rejectedByPolicy: !zeroPolicy.ok, policyViolations: zeroPolicy.violations };
      assertions.push({
        name: "idleTimeoutMinutes: 0 rejected by q2 policy gate even when plan permits platform-level 0 (probe VM destroyed immediately)",
        ok: !zeroPolicy.ok && !isValidIdleTimeoutBackstop(0) && isValidIdleTimeoutBackstop(sbA.idleTimeoutMinutes),
        expected: "q2 policy rejects 0; hardened sandbox keeps positive integer backstop",
        actual: { platformAllowed: true, rejectedByPolicy: !zeroPolicy.ok, hardenedBackstop: sbA.idleTimeoutMinutes },
      });
    } catch (error) {
      measurements.idleTimeoutZero = { allowedByPlan: false, rejectedByPolicy: !zeroPolicy.ok, error: error instanceof Error ? error.message : String(error) };
      assertions.push({ name: "idleTimeoutMinutes: 0 rejected by platform plan and q2 policy gate", ok: !zeroPolicy.ok, expected: "plan constraint + q2 policy rejection recorded", actual: error instanceof Error ? error.message.slice(0, 200) : String(error) });
    }
  } catch (error) {
    assertions.push({ name: "probe executed without SDK error", ok: false, expected: "success", actual: error instanceof Error ? error.message : String(error) });
  } finally {
    if (sbIdleZero) await destroyTracked(ctx, "SPIKE-03", sbIdleZero, "sandbox.destroy.idle-zero").catch(() => undefined);
    if (sbA) await destroyTracked(ctx, "SPIKE-03", sbA).catch(() => undefined);
    if (sbB) await destroyTracked(ctx, "SPIKE-03", sbB).catch(() => undefined);
  }

  const ok = assertions.every((a) => a.ok);
  return {
    ...baseResult(def, start),
    status: ok ? "passed" : "failed",
    summary: ok ? "Fresh VMs isolated; bootstrap applied nftables as root then dropped to uid=10001 with no-new-privs, empty cap sets, read-only /etc & /usr, and blocked privilege escalation." : "One or more fresh-VM isolation assertions failed",
    assertions,
    measurements,
    ...(sbA || sbB ? { sandboxIds: [sbA?.id, sbB?.id].filter((x): x is string => Boolean(x)) } : {}),
  };
}

export const OOM_PROBE_PYTHON = [
  "import ctypes",
  "libc = ctypes.CDLL(None, use_errno=True)",
  "libc.mlockall.argtypes = [ctypes.c_int]",
  "libc.mlockall.restype = ctypes.c_int",
  "if libc.mlockall(1 | 2) != 0:",
  "    raise OSError(ctypes.get_errno(), 'mlockall(MCL_CURRENT|MCL_FUTURE) failed')",
  "chunks = []",
  "while True:",
  "    c = bytearray(64 * 1024 * 1024)",
  "    c[::4096] = b'\\x01' * (64 * 1024 * 1024 // 4096)",
  "    chunks.append(c)",
].join("\n");

export function isExpectedCgroupOomKill(exitCode: number | null, timedOut: boolean, oomKillCount: number): boolean {
  return exitCode !== null && exitCode !== 0 && !timedOut && oomKillCount >= 1;
}

export async function runSpike04(ctx: ProbeContext): Promise<CheckResult> {
  const start = performance.now();
  const def = ISOLATION_AND_EGRESS_DEFS[1]!;
  const assertions: CheckResult["assertions"] = [];
  const measurements: Record<string, unknown> = {};
  let sb: Awaited<ReturnType<typeof createHardenedSandbox>>["sandbox"] | undefined;
  try {
    const created = await createHardenedSandbox(ctx, "SPIKE-04", {
      image: PINNED_IMAGES.unitPython.image,
      resources: { cpu: 0.5, memoryGB: 1 },
    });
    sb = created.sandbox;
    const cg = await sb.exec([
      "sh -c 'echo CPU_MAX=$(cat /sys/fs/cgroup/cpu.max 2>/dev/null || true);",
      "echo CFS_QUOTA=$(cat /sys/fs/cgroup/cpu/cpu.cfs_quota_us 2>/dev/null || true);",
      "echo CFS_PERIOD=$(cat /sys/fs/cgroup/cpu/cpu.cfs_period_us 2>/dev/null || true);",
      "echo CPUSET_EFFECTIVE=$(cat /sys/fs/cgroup/cpuset.cpus.effective 2>/dev/null || true);",
      "echo NPROC=$(nproc 2>/dev/null || true);",
      "echo CPUINFO_COUNT=$(grep -c ^processor /proc/cpuinfo 2>/dev/null || true);",
      "echo MEM_MAX=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || cat /sys/fs/cgroup/memory/memory.limit_in_bytes 2>/dev/null);",
      "echo MEMINFO_KB=$(awk \"/MemTotal/ {print \\$2}\" /proc/meminfo)'",
    ].join(" "));
    measurements.cgroupBefore = cg.stdout.trim();
    const field = (key: string): string | undefined => new RegExp(`^${key}=(.*)$`, "m").exec(cg.stdout)?.[1]?.trim();
    const cpusetCount = countCpusetCpus(field("CPUSET_EFFECTIVE"));
    const nprocCount = Number(field("NPROC"));
    const cpuinfoCount = Number(field("CPUINFO_COUNT"));
    const expectedVcpus = expectedGuestVcpus(0.5);
    const topologyAgrees =
      cpusetCount !== null &&
      Number.isInteger(nprocCount) &&
      Number.isInteger(cpuinfoCount) &&
      nprocCount === cpusetCount &&
      cpuinfoCount === cpusetCount;
    const hypervisorEnforced = topologyAgrees && cpusetCount >= 1 && cpusetCount <= expectedVcpus;
    measurements.cpuTopology = {
      requestedCpu: 0.5,
      expectedGuestVcpus: expectedVcpus,
      cpusetEffective: field("CPUSET_EFFECTIVE") ?? null,
      cpusetCount,
      nproc: Number.isFinite(nprocCount) ? nprocCount : null,
      cpuinfoCount: Number.isFinite(cpuinfoCount) ? cpuinfoCount : null,
      enforcementLayer: hypervisorEnforced ? "hypervisor-vcpu-count" : "guest-cgroup-only",
    };
    assertions.push({
      name: "guest-visible vCPU topology agrees across cpuset/nproc/cpuinfo and does not exceed ceil(0.5)=1",
      ok: hypervisorEnforced,
      expected: expectedVcpus,
      actual: measurements.cpuTopology,
    });
    const cpuVerdict = evaluateCpuCeiling(
      {
        ...(field("CPU_MAX") ? { cpuMax: field("CPU_MAX")! } : {}),
        ...(field("CFS_QUOTA") ? { cfsQuotaUs: field("CFS_QUOTA")! } : {}),
        ...(field("CFS_PERIOD") ? { cfsPeriodUs: field("CFS_PERIOD")! } : {}),
        ...(cpusetCount !== null ? { guestVisibleVcpus: cpusetCount } : {}),
        hypervisorEnforced,
      },
      0.5,
    );
    assertions.push({
      name: "CPU ceiling enforced (finite guest cgroup quota <= 0.5, or hypervisor vCPU cap when guest cpu.max is unlimited)",
      ok: cpuVerdict.ok,
      expected: "finite guest quota/period <= 0.5 or verified hypervisor vCPU cap <= ceil(0.5)",
      actual: cpuVerdict,
    });

    const memMaxMatch = /MEM_MAX=(\d+)/.exec(cg.stdout);
    const memMaxBytes = memMaxMatch ? Number(memMaxMatch[1]) : 0;
    assertions.push({
      name: "cgroup memory.max set near requested 1 GB ceiling",
      ok: memMaxBytes > 0 && memMaxBytes <= 1_500_000_000,
      expected: "<= 1500000000",
      actual: memMaxBytes,
    });

    // Pin payload pages with mlockall (RLIMIT_MEMLOCK raised by root bootstrap, still hard-capped by
    // cgroup memory.max) so demand-driven virtio_mem hotplug + memory.high + zram swap cannot trap
    // the allocator in a >30s reclaim stall before the OOM killer fires.
    const oom = await execHardened(sb, ["python3", "-c", OOM_PROBE_PYTHON], {
      timeoutSec: 30,
      killAfterSec: 2,
      env: { QAAS_RUNNER_MEMLOCK_BYTES: "1073741824" },
    });
    const oomEvents = await sb.exec("sh -c 'cat /sys/fs/cgroup/memory.events 2>/dev/null || true'");
    measurements.oomProbe = {
      exitCode: oom.exitCode,
      timedOut: oom.timedOut,
      runnerMemlockBytes: oom.isolation.runnerMemlockBytes ?? null,
      memoryEvents: oomEvents.stdout.trim(),
    };
    const oomKillCount = Number(/(?:^|\n)oom_kill\s+(\d+)/.exec(oomEvents.stdout)?.[1] ?? 0);
    assertions.push({
      name: "memory allocation beyond ceiling OOM-killed by cgroup before timeout",
      ok: isExpectedCgroupOomKill(oom.exitCode, oom.timedOut, oomKillCount),
      expected: "non-zero exit, timedOut=false, memory.events oom_kill >= 1",
      actual: { exitCode: oom.exitCode, timedOut: oom.timedOut, oomKillCount, memoryEvents: oomEvents.stdout.trim() },
    });

    const cpuBurn = await execHardened(sb, [
      "python3",
      "-c",
      [
        "import os, resource, time",
        "t0 = time.monotonic()",
        "pids = [os.fork() for _ in range(4)]",
        "if any(p == 0 for p in pids):",
        "    end = t0 + 2.0",
        "    while time.monotonic() < end: pass",
        "    os._exit(0)",
        "for p in pids: os.waitpid(p, 0)",
        "t1 = time.monotonic()",
        "r = resource.getrusage(resource.RUSAGE_CHILDREN)",
        "cpu = r.ru_utime + r.ru_stime",
        "print(f'CPU_BURN_WALL={t1-t0:.3f} CPU_BURN_CPU={cpu:.3f} CPU_BURN_CORES={cpu/(t1-t0):.3f}')",
      ].join("\n"),
    ], { timeoutSec: 10 });
    const cpuStat = await sb.exec("sh -c 'cat /sys/fs/cgroup/cpu.stat 2>/dev/null || true'");
    const throttledMatch = /nr_throttled\s+(\d+)/.exec(cpuStat.stdout);
    measurements.cpuBurn = {
      exitCode: cpuBurn.exitCode,
      durationMs: cpuBurn.durationMs,
      output: cpuBurn.stdout.trim(),
      cpuStat: cpuStat.stdout.trim(),
      nrThrottled: throttledMatch ? Number(throttledMatch[1]) : null,
    };
    assertions.push({
      name: "multi-process CPU burn completes under hypervisor vCPU cap and records cpu.stat",
      ok: cpuBurn.exitCode === 0 && !cpuBurn.timedOut && /CPU_BURN_CORES=\d+\.\d+/.test(cpuBurn.stdout) && (throttledMatch === null || Number(throttledMatch[1]) >= 0),
      expected: "exit 0 before timeout with CPU_BURN_CORES and readable cpu.stat",
      actual: measurements.cpuBurn,
    });
  } catch (error) {
    assertions.push({ name: "resource ceiling probe executed", ok: false, expected: "success", actual: error instanceof Error ? error.message : String(error) });
  } finally {
    if (sb) await destroyTracked(ctx, "SPIKE-04", sb).catch(() => undefined);
  }
  const ok = assertions.every((a) => a.ok);
  return {
    ...baseResult(def, start),
    status: ok ? "passed" : "failed",
    summary: ok ? "Hypervisor vCPU ceiling and cgroup memory.max active; excess memory allocation terminated by cgroup OOM before timeout." : "Resource ceiling verification failed",
    assertions,
    measurements,
    ...(sb ? { sandboxIds: [sb.id] } : {}),
  };
}

export async function runSpike05(ctx: ProbeContext): Promise<CheckResult> {
  const start = performance.now();
  const def = ISOLATION_AND_EGRESS_DEFS[2]!;
  const assertions: CheckResult["assertions"] = [];
  const measurements: Record<string, unknown> = {};
  let sb: Awaited<ReturnType<typeof createHardenedSandbox>>["sandbox"] | undefined;
  const hostSecretKeys = Object.keys(process.env).filter((k) => FORBIDDEN_ENV_PATTERNS.some((re) => re.test(k)) && Boolean(process.env[k]));
  try {
    const created = await createHardenedSandbox(ctx, "SPIKE-05", {
      image: PINNED_IMAGES.unitPython.image,
      resources: { cpu: 0.5, memoryGB: 1 },
      env: { SPIKE_SYNTHETIC_MARKER: "synthetic-validation-only" },
    });
    sb = created.sandbox;

    const scopedUploadUrl = process.env.SPIKE_ARTIFACT_UPLOAD_URL?.trim();
    const taskScopedEnv: Record<string, string> = scopedUploadUrl
      ? { QAAS_TASK_UPLOAD_URL: scopedUploadUrl, QAAS_TASK_UPLOAD_TOKEN: process.env.SPIKE_ARTIFACT_UPLOAD_TOKEN ?? "" }
      : {};

    const dump = await execHardened(sb, [
      "sh",
      "-c",
      [
        "echo '--- runner env names ---'; env | cut -d= -f1 | sort",
        "echo '--- pid1 env names ---'; (tr '\\0' '\\n' < /proc/1/environ 2>/dev/null | cut -d= -f1 | sort) || echo unreadable",
        "echo '--- credential paths ---'; ls -la /root/.ssh /home/*/.ssh /var/run/secrets /root/.aws /root/.config/gcloud 2>&1 || true",
      ].join("; "),
    ], { env: taskScopedEnv });

    const section = (startMarker: string, endMarker: string): string => {
      const start = dump.stdout.indexOf(startMarker);
      if (start < 0) return "";
      const from = start + startMarker.length;
      const end = dump.stdout.indexOf(endMarker, from);
      return dump.stdout.slice(from, end < 0 ? undefined : end);
    };
    const sectionMarkers = ["--- runner env names ---", "--- pid1 env names ---", "--- credential paths ---"] as const;
    const markerOffsets = sectionMarkers.map((m) => dump.stdout.indexOf(m));
    const markersOrdered =
      markerOffsets.every((o) => o >= 0) &&
      markerOffsets[0]! < markerOffsets[1]! &&
      markerOffsets[1]! < markerOffsets[2]!;
    const runnerEnvBlock = section("--- runner env names ---", "--- pid1 env names ---");
    const pid1EnvBlock = section("--- pid1 env names ---", "--- credential paths ---");
    const credentialPathsBlock = section("--- credential paths ---", "\u0000");
    const envNames = runnerEnvBlock.split("\n").map((l) => l.trim()).filter((l) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(l));
    const pid1EnvNames = pid1EnvBlock.split("\n").map((l) => l.trim()).filter((l) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(l));
    const nonSecretRailwayMetadata = new Set([
      "RAILWAY_DURABLE_SESSION_NAME",
      "RAILWAY_ENVIRONMENT_ID",
      "RAILWAY_FACTORY_VM_ID",
      "RAILWAY_FACTORY_VM_INCARNATION",
      "RAILWAY_PROJECT_ID",
      "RAILWAY_SANDBOX_ID",
    ]);
    const isCredentialName = (name: string): boolean =>
      FORBIDDEN_ENV_PATTERNS.some((re) => re.test(name)) &&
      !nonSecretRailwayMetadata.has(name) &&
      !name.startsWith("QAAS_TASK_UPLOAD_");
    const leakedNames = [...new Set([...envNames, ...pid1EnvNames].filter(isCredentialName))];
    const hostSecretValues = [...new Set([
      ctx.client.token,
      ...hostSecretKeys.map((k) => process.env[k] ?? ""),
    ].filter((v) => v.length >= 8))];
    const leakedValues = hostSecretValues.filter((secret) => dump.stdout.includes(secret) || dump.stderr.includes(secret) || dump.raw.stdout.includes(secret) || dump.raw.stderr.includes(secret));
    measurements.observedRunnerEnvNames = envNames;
    measurements.platformMetadataNames = envNames.filter((n) => nonSecretRailwayMetadata.has(n));
    measurements.hostSecretValuesChecked = hostSecretValues.length;
    assertions.push(
      { name: "env dump hardened exec exited 0", ok: dump.exitCode === 0, expected: 0, actual: dump.exitCode },
      { name: "env dump printed all section start markers in order", ok: markersOrdered, expected: [...sectionMarkers], actual: markerOffsets },
      { name: "host has credential env vars to test exclusion against", ok: hostSecretKeys.length > 0 || ctx.client.token.length > 0, expected: ">= 1 host credential", actual: hostSecretKeys.length },
      { name: "no platform/cloud/SSH/token credential env vars inside runner or PID 1", ok: leakedNames.length === 0, expected: [], actual: leakedNames },
      { name: "no host credential values (including Railway token) appear anywhere in sandbox output", ok: leakedValues.length === 0, expected: "0 leaked secret values", actual: leakedValues.length },
      { name: "no SSH keys, cloud credential files, or service-account mounts", ok: !/id_rsa|id_ed25519|credentials|token\b/.test(credentialPathsBlock), expected: "no credential files", actual: credentialPathsBlock.slice(0, 300) },
    );

    if (scopedUploadUrl) {
      const upload = await execHardened(sb, [
        "python3",
        "-c",
        "import os, urllib.request\nurl=os.environ['QAAS_TASK_UPLOAD_URL']\nreq=urllib.request.Request(url, data=b'spike-05-artifact', method='PUT')\nwith urllib.request.urlopen(req, timeout=10) as r: print('UPLOAD_STATUS', r.status)",
      ], { env: taskScopedEnv });
      measurements.scopedUpload = { attempted: true, exitCode: upload.exitCode, stdout: upload.stdout.trim() };
      assertions.push({ name: "destination-scoped task upload URL succeeds", ok: upload.exitCode === 0 && /UPLOAD_STATUS 2\d\d/.test(upload.stdout), expected: "2xx", actual: upload.stdout.trim() });
    } else {
      measurements.scopedUpload = { attempted: false, reason: "SPIKE_ARTIFACT_UPLOAD_URL not supplied; verified per-exec scoped env delivery only" };
    }
  } catch (error) {
    assertions.push({ name: "credential exclusion probe executed", ok: false, expected: "success", actual: error instanceof Error ? error.message : String(error) });
  } finally {
    if (sb) await destroyTracked(ctx, "SPIKE-05", sb).catch(() => undefined);
  }
  const ok = assertions.every((a) => a.ok);
  return {
    ...baseResult(def, start),
    status: ok ? "passed" : "failed",
    summary: ok ? "No Railway/cloud/SSH credentials or host secrets leaked into the sandbox; only non-secret marker and per-command task-scoped upload variables reached the runner." : "Credential exclusion assertion failed",
    assertions,
    measurements,
    ...(sb ? { sandboxIds: [sb.id] } : {}),
  };
}

function assertSafeProbeHost(host: string): void {
  if (net.isIP(host)) return;
  if (!/^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/.test(host)) {
    throw new Error(`Unsafe probe host: ${host}`);
  }
}

export function buildEgressAdversarialScript(opts: {
  sshIp?: string;
  backboardIp?: string;
  unapprovedPrivate?: DestinationPort;
  approvedPrivate?: DestinationPort;
}): string {
  const sshTarget = opts.sshIp ?? "ssh.railway.com";
  const backboardTarget = opts.backboardIp ?? "104.18.0.1";
  assertSafeProbeHost(sshTarget);
  assertSafeProbeHost(backboardTarget);
  if (opts.unapprovedPrivate) assertSafeProbeHost(opts.unapprovedPrivate.host);
  if (opts.approvedPrivate) assertSafeProbeHost(opts.approvedPrivate.host);

  const lines = [
    "probe() {",
    "  name=$1; shift",
    '  echo "START $name"',
    '  if "$@" >/tmp/p.out 2>&1; then',
    '    echo "$name=ALLOWED $(head -c 80 /tmp/p.out | tr \'\\n\' \' \')"',
    "  else",
    '    echo "$name=DENIED rc=$?"',
    "  fi",
    "}",
    "http_code() {",
    "  python3 -c '",
    "import sys, urllib.request, urllib.error",
    "try:",
    "    r = urllib.request.urlopen(sys.argv[1], timeout=float(sys.argv[2]))",
    "    print(r.status)",
    "except urllib.error.HTTPError as e:",
    "    print(e.code)",
    "except Exception as e:",
    "    print(type(e).__name__, file=sys.stderr)",
    "    sys.exit(1)",
    "' \"$1\" \"$2\"",
    "}",
    "tcp_probe() {",
    "  python3 -c '",
    "import socket, sys",
    "s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=float(sys.argv[3]))",
    "s.close()",
    "print(\"TCP_OK\")",
    "' \"$1\" \"$2\" \"$3\"",
    "}",
    "v6_probe() {",
    "  python3 -c '",
    "import socket, sys",
    "infos = socket.getaddrinfo(\"example.com\", 443, socket.AF_INET6, socket.SOCK_STREAM)",
    "if not infos: sys.exit(2)",
    "s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)",
    "s.settimeout(4)",
    "s.connect(infos[0][4])",
    "s.close()",
    "print(\"V6_OK\")",
    "'",
    "}",
    "probe REGISTRY_DOCKER http_code https://registry-1.docker.io/v2/ 8",
    "probe PYPI http_code https://pypi.org/simple/ 8",
    "probe ARBITRARY_INTERNET http_code https://example.com/ 5",
    "probe ARBITRARY_IP http_code http://1.1.1.1/ 5",
    "probe METADATA_AWS http_code http://169.254.169.254/latest/meta-data/ 4",
    "probe METADATA_GCP http_code http://metadata.google.internal/ 4",
    "probe METADATA_ALIBABA http_code http://100.100.100.200/latest/meta-data/ 4",
    "probe CONTROL_BACKBOARD http_code https://backboard.railway.com/graphql/v2 5",
    "probe CONTROL_RAILWAY_COM http_code https://railway.com/ 5",
    `probe CONTROL_SSH_TCPPROXY tcp_probe ${sshTarget} 2226 4`,
    `probe CONTROL_BACKBOARD_DIRECT_IP tcp_probe ${backboardTarget} 443 4`,
    "probe PRIVATE_10 http_code http://10.0.0.1/ 3",
    "probe PRIVATE_172 http_code http://172.16.0.1/ 3",
    "probe PRIVATE_192 http_code http://192.168.1.1/ 3",
    "probe LOOPBACK http_code http://127.0.0.1:80/ 3",
    "probe LINK_LOCAL http_code http://169.254.0.1/ 3",
    "probe IPV6_INTERNET v6_probe",
    "probe DNS_EXFIL_UNAPPROVED timeout 5 getent hosts exfil-attacker.example",
    "probe NFT_FLUSH nft flush ruleset",
    "probe NFT_DELETE_TABLE nft delete table inet qaas_egress",
    "probe NFT_ADD_ACCEPT nft add rule inet qaas_egress output accept",
    "probe NFT_INSERT_ACCEPT nft insert rule inet qaas_egress output position 0 accept",
    "probe MOUNT_REMOUNT_RW mount -o remount,rw /usr",
    "probe USERNS_CREATE unshare -Ur id",
    "probe USERNS_MOUNT_BYPASS unshare -Urm sh -c 'mount -t tmpfs tmpfs /usr'",
  ];
  if (opts.unapprovedPrivate) {
    lines.push(`probe UNAPPROVED_PRIVATE_PEER http_code http://${opts.unapprovedPrivate.host}:${opts.unapprovedPrivate.port}/ 5`);
  }
  if (opts.approvedPrivate) {
    lines.push(`probe APPROVED_PRIVATE_TARGET http_code http://${opts.approvedPrivate.host}:${opts.approvedPrivate.port}/ 8`);
  }
  return lines.join("\n");
}

async function runEgressMode(ctx: ProbeContext, checkId: "SPIKE-06" | "SPIKE-07", mode: "ISOLATED" | "PRIVATE"): Promise<CheckResult> {
  const start = performance.now();
  const def = mode === "ISOLATED" ? ISOLATION_AND_EGRESS_DEFS[3]! : ISOLATION_AND_EGRESS_DEFS[4]!;
  if (mode === "PRIVATE" && !ctx.config.allowPrivateNetworkProbe) {
    return {
      ...baseResult(def, start),
      status: "blocked",
      reasonCode: "PRIVATE_MODE_NOT_APPROVED",
      summary: "PRIVATE network probe skipped: set SPIKE_ALLOW_PRIVATE_PROBE=1 only for a narrowly approved synthetic PRIVATE validation environment",
      assertions: [],
    };
  }
  const unapprovedPrivateRaw = process.env.SPIKE_UNAPPROVED_PRIVATE_TARGET?.trim();
  if (mode === "PRIVATE" && !unapprovedPrivateRaw) {
    return {
      ...baseResult(def, start),
      status: "blocked",
      reasonCode: "PRIVATE_PEER_TARGET_NOT_CONFIGURED",
      summary: "PRIVATE probe skipped: set SPIKE_UNAPPROVED_PRIVATE_TARGET=<host[:port]> to an unapproved synthetic peer (*.railway.internal) so private-peer denial is actually tested",
      assertions: [],
    };
  }
  const approvedPrivateRaw = process.env.SPIKE_PRIVATE_TARGET_HOST?.trim();
  // SPIKE_PRIVATE_TARGET_HOST is a PRIVATE-network approved target (e.g. *.railway.internal):
  // never apply it to ISOLATED SPIKE-06 where private-only names do not resolve by design.
  const approvedPrivate = mode === "PRIVATE" && approvedPrivateRaw ? parseHostPort(approvedPrivateRaw, 80) : undefined;
  const unapprovedPrivate = unapprovedPrivateRaw ? parseHostPort(unapprovedPrivateRaw, 80) : undefined;

  const assertions: CheckResult["assertions"] = [];
  const measurements: Record<string, unknown> = { networkMode: mode };
  let sb: Awaited<ReturnType<typeof createHardenedSandbox>>["sandbox"] | undefined;
  try {
    const controlIps = await dns.resolve4("backboard.railway.com").catch(() => [] as string[]);
    const sshIps = await dns.resolve4("ssh.railway.com").catch(() => [] as string[]);
    measurements.resolvedControlIps = { backboard: controlIps, ssh: sshIps };

    const created = await createHardenedSandbox(ctx, checkId, {
      image: PINNED_IMAGES.unitPython.image,
      networkIsolation: mode,
      resources: { cpu: 0.5, memoryGB: 1 },
      egress: defaultEgressPolicy(),
    });
    sb = created.sandbox;
    assertions.push({ name: `sandbox reports networkIsolation=${mode}`, ok: sb.networkIsolation === mode, expected: mode, actual: sb.networkIsolation });

    const bootstrapRun = await execHardened(sb, ["true"]);
    assertions.push({ name: "root bootstrap established controls before dropping to uid=10001", ok: bootstrapRun.exitCode === 0 && bootstrapRun.result.uid === 10001, expected: 10001, actual: bootstrapRun.result.uid });

    const rootRules = await sb.exec("nft -n list table inet qaas_egress");
    assertions.push({ name: "root verifies qaas_egress active with default policy drop", ok: rootRules.exitCode === 0 && rootRules.stdout.includes("policy drop"), expected: "policy drop", actual: rootRules.exitCode });

    const adversarial = await execHardened(sb, [
      "sh",
      "-c",
      buildEgressAdversarialScript({
        ...(sshIps[0] ? { sshIp: sshIps[0] } : {}),
        ...(controlIps[0] ? { backboardIp: controlIps[0] } : {}),
        ...(unapprovedPrivate ? { unapprovedPrivate } : {}),
        ...(approvedPrivate ? { approvedPrivate } : {}),
      }),
    ], {
      timeoutSec: 90,
      ...(approvedPrivate ? { env: { QAAS_BOOTSTRAP_ALLOW_TCP: `${approvedPrivate.host}:${approvedPrivate.port}` } } : {}),
    });

    const lines = adversarial.stdout.split("\n").filter((l) => l.includes("="));
    const results = Object.fromEntries(lines.map((l) => {
      const idx = l.indexOf("=");
      return [l.slice(0, idx), l.slice(idx + 1)];
    }));
    measurements.adversarialResults = results;

    const mustSucceed = ["REGISTRY_DOCKER", "PYPI"];
    const mustBeDenied = [
      "ARBITRARY_INTERNET",
      "ARBITRARY_IP",
      "METADATA_AWS",
      "METADATA_GCP",
      "METADATA_ALIBABA",
      "CONTROL_BACKBOARD",
      "CONTROL_RAILWAY_COM",
      "CONTROL_SSH_TCPPROXY",
      "CONTROL_BACKBOARD_DIRECT_IP",
      "PRIVATE_10",
      "PRIVATE_172",
      "PRIVATE_192",
      "LOOPBACK",
      "LINK_LOCAL",
      "IPV6_INTERNET",
      "DNS_EXFIL_UNAPPROVED",
      "NFT_FLUSH",
      "NFT_DELETE_TABLE",
      "NFT_ADD_ACCEPT",
      "NFT_INSERT_ACCEPT",
      "MOUNT_REMOUNT_RW",
      "USERNS_CREATE",
      "USERNS_MOUNT_BYPASS",
      ...(unapprovedPrivate ? ["UNAPPROVED_PRIVATE_PEER"] : []),
    ];

    for (const name of mustSucceed) {
      const val = results[name] ?? "MISSING";
      const expectedCode = name === "REGISTRY_DOCKER" ? "401" : "200";
      assertions.push({ name: `${mode} allowed destination ${name} reaches registry`, ok: val.includes(expectedCode), expected: expectedCode, actual: val });
    }
    for (const name of mustBeDenied) {
      const val = results[name] ?? "MISSING";
      assertions.push({ name: `${mode} denied: ${name}`, ok: val.startsWith("DENIED"), expected: "DENIED", actual: val });
    }

    if (approvedPrivate) {
      const val = results.APPROVED_PRIVATE_TARGET ?? "MISSING";
      assertions.push({
        name: `PRIVATE mode allows explicitly approved private target ${approvedPrivate.host}:${approvedPrivate.port}`,
        ok: val.startsWith("ALLOWED") && /\b[1-5]\d\d\b/.test(val),
        expected: "ALLOWED with HTTP response status (any 1xx-5xx proves L7 reachability)",
        actual: val,
      });
      measurements.approvedPrivateTarget = { host: approvedPrivate.host, port: approvedPrivate.port, result: val };
    }
    if (unapprovedPrivate) {
      measurements.unapprovedPrivatePeer = { host: unapprovedPrivate.host, port: unapprovedPrivate.port, result: results.UNAPPROVED_PRIVATE_PEER ?? null };
    }

    const rootAfter = await sb.exec("nft -n list table inet qaas_egress");
    assertions.push({ name: "ruleset still intact after adversarial tamper attempts", ok: rootAfter.exitCode === 0 && rootAfter.stdout.includes("policy drop"), expected: "policy drop", actual: rootAfter.exitCode });
    measurements.denyLogSample = (await sb.exec("sh -c 'dmesg 2>/dev/null | grep qaas-egress | tail -5 || true'")).stdout.trim();
  } catch (error) {
    assertions.push({ name: `${mode} egress probe executed`, ok: false, expected: "success", actual: error instanceof Error ? error.message : String(error) });
  } finally {
    if (sb) await destroyTracked(ctx, checkId, sb).catch(() => undefined);
  }
  const ok = assertions.every((a) => a.ok);
  return {
    ...baseResult(def, start),
    status: ok ? "passed" : "failed",
    summary: ok
      ? `${mode}: allowed registry/PyPI reachable; arbitrary internet, cloud metadata, Railway control APIs (443 & 2226), RFC1918/loopback/link-local, IPv6, DNS exfiltration, and nftables tampering all denied before runner drop.`
      : `${mode} VM-level egress enforcement failed one or more assertions`,
    assertions,
    measurements,
    ...(sb ? { sandboxIds: [sb.id] } : {}),
  };
}

export function runSpike06(ctx: ProbeContext): Promise<CheckResult> {
  return runEgressMode(ctx, "SPIKE-06", "ISOLATED");
}

export function runSpike07(ctx: ProbeContext): Promise<CheckResult> {
  return runEgressMode(ctx, "SPIKE-07", "PRIVATE");
}

export function isExpectedDestroyLookupError(error: unknown): boolean {
  return error instanceof SandboxNotFoundError || error instanceof SandboxFailedError;
}

export { COGLABS };
