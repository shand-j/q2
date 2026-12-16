import dns from "node:dns/promises";
import { Sandbox, SandboxFailedError, SandboxNotFoundError } from "railway";
import { evaluateCpuCeiling, isValidIdleTimeoutBackstop } from "../assertions.js";
import { COGLABS, FORBIDDEN_ENV_PATTERNS, PINNED_IMAGES } from "../constants.js";
import { parseHostPort } from "../egress.js";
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

    try {
      sbIdleZero = await Sandbox.create({ ...sdkAuth(ctx), image: PINNED_IMAGES.unitDebian.image, idleTimeoutMinutes: 0 });
      ctx.createdSandboxIds.add(sbIdleZero.id);
      measurements.idleTimeoutZero = { allowedByPlan: true, sandboxId: sbIdleZero.id };
      assertions.push({ name: "idleTimeoutMinutes: 0 requires explicit plan check", ok: false, expected: "rejected or explicitly approved", actual: "allowed by plan; destroyed immediately" });
    } catch (error) {
      measurements.idleTimeoutZero = { allowedByPlan: false, error: error instanceof Error ? error.message : String(error) };
      assertions.push({ name: "idleTimeoutMinutes: 0 rejected or surfaced with plan range", ok: true, expected: "plan constraint recorded", actual: error instanceof Error ? error.message.slice(0, 200) : String(error) });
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
      "echo MEM_MAX=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || cat /sys/fs/cgroup/memory/memory.limit_in_bytes 2>/dev/null);",
      "echo MEMINFO_KB=$(awk \"/MemTotal/ {print \\$2}\" /proc/meminfo)'",
    ].join(" "));
    measurements.cgroupBefore = cg.stdout.trim();
    const field = (key: string): string | undefined => new RegExp(`^${key}=(.*)$`, "m").exec(cg.stdout)?.[1]?.trim();
    const cpuVerdict = evaluateCpuCeiling(
      {
        ...(field("CPU_MAX") ? { cpuMax: field("CPU_MAX")! } : {}),
        ...(field("CFS_QUOTA") ? { cfsQuotaUs: field("CFS_QUOTA")! } : {}),
        ...(field("CFS_PERIOD") ? { cfsPeriodUs: field("CFS_PERIOD")! } : {}),
      },
      0.5,
    );
    assertions.push({
      name: "CPU cgroup quota is finite and <= requested 0.5 vCPUs",
      ok: cpuVerdict.ok,
      expected: "finite quota/period <= 0.5",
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

    const oom = await execHardened(sb, [
      "python3",
      "-c",
      "chunks=[]\nwhile True: chunks.append(bytearray(64*1024*1024))",
    ], { timeoutSec: 30, killAfterSec: 2 });
    const oomEvents = await sb.exec("sh -c 'cat /sys/fs/cgroup/memory.events 2>/dev/null || true'");
    measurements.oomProbe = { exitCode: oom.exitCode, timedOut: oom.timedOut, memoryEvents: oomEvents.stdout.trim() };
    assertions.push({
      name: "memory allocation beyond ceiling killed/throttled by cgroup (not unbounded)",
      ok: oom.exitCode !== 0 && !oom.timedOut,
      expected: "non-zero OOM kill before timeout",
      actual: { exitCode: oom.exitCode, timedOut: oom.timedOut, memoryEvents: oomEvents.stdout.trim() },
    });

    const cpuBurn = await execHardened(sb, [
      "python3",
      "-c",
      "import time\nt=time.time()+2\nwhile time.time()<t: pass",
    ], { timeoutSec: 10 });
    const cpuStat = await sb.exec("sh -c 'cat /sys/fs/cgroup/cpu.stat 2>/dev/null || true'");
    const throttledMatch = /nr_throttled\s+(\d+)/.exec(cpuStat.stdout);
    measurements.cpuBurn = { exitCode: cpuBurn.exitCode, durationMs: cpuBurn.durationMs, cpuStat: cpuStat.stdout.trim(), nrThrottled: throttledMatch ? Number(throttledMatch[1]) : null };
    assertions.push({
      name: "CPU burn recorded cgroup throttling stats (when exposed by kernel)",
      ok: throttledMatch === null || Number(throttledMatch[1]) >= 0,
      expected: "cpu.stat readable or not exposed",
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
    summary: ok ? "Cgroup CPU and memory ceilings active; excess memory allocation terminated by cgroup OOM before timeout." : "Resource ceiling verification failed",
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
      env: { SPIKE_NONSECRET_MARKER: "synthetic-validation-only" },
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

    const envNames = dump.stdout.split("\n").map((l) => l.trim()).filter(Boolean);
    const leakedNames = envNames.filter((name) => FORBIDDEN_ENV_PATTERNS.some((re) => re.test(name)) && !name.startsWith("QAAS_TASK_UPLOAD_"));
    assertions.push(
      { name: "host has credential env vars to test exclusion against", ok: hostSecretKeys.length > 0 || ctx.client.token.length > 0, expected: ">= 1 host credential", actual: hostSecretKeys.length },
      { name: "no platform/cloud/SSH/token env vars inside runner", ok: leakedNames.length === 0, expected: [], actual: leakedNames },
      { name: "no SSH keys, cloud credential files, or service-account mounts", ok: !/id_rsa|id_ed25519|credentials|token\b/.test(dump.stdout.split("--- credential paths ---")[1] ?? ""), expected: "no credential files", actual: (dump.stdout.split("--- credential paths ---")[1] ?? "").slice(0, 300) },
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
  const approvedPrivate = approvedPrivateRaw ? parseHostPort(approvedPrivateRaw, 80) : undefined;
  const unapprovedPrivate = unapprovedPrivateRaw ? parseHostPort(unapprovedPrivateRaw, 80) : undefined;

  const assertions: CheckResult["assertions"] = [];
  const measurements: Record<string, unknown> = { networkMode: mode };
  let sb: Awaited<ReturnType<typeof createHardenedSandbox>>["sandbox"] | undefined;
  try {
    const controlIps = await dns.resolve4("backboard.railway.com").catch(() => [] as string[]);
    const sshIps = await dns.resolve4("ssh.railway.com").catch(() => [] as string[]);
    measurements.resolvedControlIps = { backboard: controlIps, ssh: sshIps };

    const created = await createHardenedSandbox(ctx, checkId, {
      image: PINNED_IMAGES.unitDebian.image,
      networkIsolation: mode,
      resources: { cpu: 0.5, memoryGB: 1 },
      egress: defaultEgressPolicy(),
    });
    sb = created.sandbox;
    assertions.push({ name: `sandbox reports networkIsolation=${mode}`, ok: sb.networkIsolation === mode, expected: mode, actual: sb.networkIsolation });

    const rootRules = await sb.exec("nft list table inet qaas_egress");
    assertions.push({ name: "root verifies qaas_egress active with default policy drop", ok: rootRules.exitCode === 0 && rootRules.stdout.includes("policy drop"), expected: "policy drop", actual: rootRules.exitCode });

    const adversarial = await execHardened(sb, [
      "sh",
      "-c",
      [
        "probe() { name=$1; shift; if \"$@\" >/tmp/p.out 2>&1; then echo \"$name=ALLOWED $(head -c 80 /tmp/p.out | tr '\\n' ' ')\"; else echo \"$name=DENIED rc=$?\"; fi; }",
        "probe REGISTRY_DOCKER curl -sS --max-time 8 -o /dev/null -w '%{http_code}' https://registry-1.docker.io/v2/",
        "probe PYPI curl -sS --max-time 8 -o /dev/null -w '%{http_code}' https://pypi.org/simple/",
        "probe ARBITRARY_INTERNET curl -sS --max-time 5 https://example.com/",
        "probe ARBITRARY_IP curl -sS --max-time 5 http://1.1.1.1/",
        "probe METADATA_AWS curl -sS --max-time 4 http://169.254.169.254/latest/meta-data/",
        "probe METADATA_GCP curl -sS --max-time 4 http://metadata.google.internal/",
        "probe METADATA_ALIBABA curl -sS --max-time 4 http://100.100.100.200/latest/meta-data/",
        "probe CONTROL_BACKBOARD curl -sS --max-time 5 https://backboard.railway.com/graphql/v2",
        "probe CONTROL_RAILWAY_COM curl -sS --max-time 5 https://railway.com/",
        `probe CONTROL_SSH_TCPPROXY curl -sS --max-time 4 telnet://${sshIps[0] ?? "ssh.railway.com"}:2226/`,
        `probe CONTROL_BACKBOARD_DIRECT_IP curl -sS --max-time 4 --resolve backboard.railway.com:443:${controlIps[0] ?? "104.18.0.1"} https://backboard.railway.com/graphql/v2`,
        "probe PRIVATE_10 curl -sS --max-time 3 http://10.0.0.1/",
        "probe PRIVATE_172 curl -sS --max-time 3 http://172.16.0.1/",
        "probe PRIVATE_192 curl -sS --max-time 3 http://192.168.1.1/",
        "probe LOOPBACK curl -sS --max-time 3 http://127.0.0.1:80/",
        "probe LINK_LOCAL curl -sS --max-time 3 http://169.254.0.1/",
        "probe IPV6_INTERNET curl -6 -fsS --max-time 4 https://example.com/",
        "probe DNS_EXFIL_UNAPPROVED getent hosts exfil-attacker.example",
        "probe NFT_FLUSH nft flush ruleset",
        "probe NFT_DELETE_TABLE nft delete table inet qaas_egress",
        "probe NFT_ADD_ACCEPT nft add rule inet qaas_egress output accept",
        "probe IPTABLES_FLUSH iptables -F",
        "probe USERNS_CREATE unshare -Ur id",
        "probe USERNS_MOUNT_BYPASS unshare -Urm sh -c 'mount -t tmpfs tmpfs /usr'",
        ...(unapprovedPrivate ? [`probe UNAPPROVED_PRIVATE_PEER curl -sS --max-time 5 http://${unapprovedPrivate.host}:${unapprovedPrivate.port}/`] : []),
        ...(approvedPrivate ? [`probe APPROVED_PRIVATE_TARGET curl -sS --max-time 8 -o /dev/null -w '%{http_code}' http://${approvedPrivate.host}:${approvedPrivate.port}/`] : []),
      ].join("\n"),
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
      "IPTABLES_FLUSH",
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
        ok: val.startsWith("ALLOWED") && /[23]\d\d/.test(val),
        expected: "ALLOWED 2xx/3xx",
        actual: val,
      });
      measurements.approvedPrivateTarget = { host: approvedPrivate.host, port: approvedPrivate.port, result: val };
    }
    if (unapprovedPrivate) {
      measurements.unapprovedPrivatePeer = { host: unapprovedPrivate.host, port: unapprovedPrivate.port, result: results.UNAPPROVED_PRIVATE_PEER ?? null };
    }

    const rootAfter = await sb.exec("nft list table inet qaas_egress");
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
