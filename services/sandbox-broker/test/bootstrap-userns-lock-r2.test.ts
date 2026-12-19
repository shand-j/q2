import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { buildBootstrapScript } from "../src/bootstrap.js";
import { buildEgressPlan } from "../src/egress.js";

const ROOT_BEGIN = "# qaas-userns-lock-v1-begin";
const ROOT_END = "# qaas-userns-lock-v1-end";
const NONROOT_BEGIN = "# qaas-userns-verify-nonroot-v1-begin";
const NONROOT_END = "# qaas-userns-verify-nonroot-v1-end";

function bootstrapScriptText(): string {
  const plan = buildEgressPlan([], { resolverIp: "1.1.1.1", networkIsolation: "ISOLATED" });
  return buildBootstrapScript({ plan });
}

function betweenLines(text: string, beginMarker: string, endMarker: string): string {
  const b = text.indexOf(beginMarker);
  assert.ok(b !== -1, `missing marker ${beginMarker}`);
  const lineStart = text.indexOf("\n", b) + 1;
  const e = text.indexOf(endMarker, lineStart);
  assert.ok(e !== -1, `missing marker ${endMarker}`);
  return text.slice(lineStart, e).replace(/\n$/, "");
}

interface ShellResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

test("bootstrap statically enforces sysctl max_user_namespaces=0, read-only /proc/sys lock, non-root checks, and provenance", () => {
  const script = bootstrapScriptText();
  const rootBlock = betweenLines(script, ROOT_BEGIN, ROOT_END);
  const nonRootBlock = betweenLines(script, NONROOT_BEGIN, NONROOT_END);

  assert.ok(rootBlock.includes("sysctl -w kernel.unprivileged_userns_clone=0 >/dev/null 2>&1 || true"));
  assert.ok(rootBlock.includes("if [ -w /proc/sys/user/max_user_namespaces ]; then"));
  assert.ok(rootBlock.includes("echo 0 > /proc/sys/user/max_user_namespaces 2>/dev/null || true"));
  assert.ok(rootBlock.includes("MAX_USER_NS=$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo -1)"));
  assert.ok(rootBlock.includes('if [ "$MAX_USER_NS" != "0" ]; then'));
  assert.ok(rootBlock.includes("exit 78"));
  assert.ok(rootBlock.includes("mount --rbind /proc/sys /proc/sys"));
  assert.ok(rootBlock.includes("mount -o remount,bind,ro /proc/sys"));
  assert.ok(rootBlock.includes('split($4, lock_opts, ",")'));
  assert.ok(rootBlock.includes('$2 == "/proc/sys"'));

  // The authoritative enforcement check itself never has || true or test override escape hatches.
  const enforceIdx = rootBlock.indexOf('if [ "$MAX_USER_NS" != "0" ]; then');
  const enforceSnippet = rootBlock.slice(enforceIdx, rootBlock.indexOf("fi", enforceIdx) + 2);
  assert.ok(!enforceSnippet.includes("|| true"));
  assert.ok(!script.includes("QAAS_ALLOW_UNRESTRICTED_USERNS"));
  assert.ok(!script.includes("unrestricted-test-override"));

  assert.ok(nonRootBlock.includes('RUN_MAX_USER_NS="$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo -1)"'));
  assert.ok(nonRootBlock.includes('if [ "$RUN_MAX_USER_NS" != "0" ]; then'));
  assert.ok(nonRootBlock.includes("exit 78"));
  assert.ok(nonRootBlock.includes('$2 == "/proc/sys"'));
  assert.ok(nonRootBlock.includes('split($4, verify_opts, ",")'));
  assert.ok(nonRootBlock.includes('"ro"'));

  // Ordering: after nft active, after scratch mounts, before launcher creation and before /etc//usr ro bind mounts.
  const nftActiveIdx = script.indexOf("NFT_ACTIVE=1");
  const usernsIdx = script.indexOf(ROOT_BEGIN);
  const launcherIdx = script.indexOf(`LAUNCHER='`);
  const roPathsIdx = script.indexOf("for ro_path in /etc /usr /bin /sbin /lib /lib64; do");
  assert.ok(nftActiveIdx !== -1 && nftActiveIdx < usernsIdx, "userns lock must run after nft rules active");
  assert.ok(usernsIdx < launcherIdx && usernsIdx < roPathsIdx, "userns lock must run before launcher and ro bind mounts");

  // No later mount step touches /proc (ro_path list excludes /proc; only /etc, /usr, /bin, /sbin, /lib, /lib64).
  assert.ok(!/mount[^\n]*\/proc(?!\/sys)/.test(script.slice(script.indexOf(ROOT_END))));

  // Non-root launcher block sits inside --dropped branch before runner exec and after privilege-drop uid/gid check.
  const launcherBody = betweenLines(
    script,
    'cat > "$LAUNCHER" <<\'QAAS_LAUNCHER_EOF\'',
    "QAAS_LAUNCHER_EOF",
  );
  assert.ok(launcherBody.includes('if [ "${1:-}" != "--dropped" ]'));
  assert.ok(launcherBody.indexOf("privilege drop verification failed") < launcherBody.indexOf(NONROOT_BEGIN));
  assert.ok(launcherBody.indexOf(NONROOT_END) < launcherBody.indexOf('exec env -i "$@"'));
  assert.ok(launcherBody.includes("runner-identity"));

  // sh -n syntax checks only (never execute bootstrap on host).
  const fullSyntax = spawnSync("/bin/sh", ["-n"], { input: script, encoding: "utf8" });
  assert.equal(fullSyntax.status, 0, fullSyntax.stderr);
  const launcherSyntax = spawnSync("/bin/sh", ["-n"], { input: launcherBody, encoding: "utf8" });
  assert.equal(launcherSyntax.status, 0, launcherSyntax.stderr);
  const rootSyntax = spawnSync("/bin/sh", ["-n"], { input: rootBlock, encoding: "utf8" });
  assert.equal(rootSyntax.status, 0, rootSyntax.stderr);
  const nonRootSyntax = spawnSync("/bin/sh", ["-n"], { input: nonRootBlock, encoding: "utf8" });
  assert.equal(nonRootSyntax.status, 0, nonRootSyntax.stderr);
});

test("bootstrap provenance printf block emits valid JSON with additive userns lock fields", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-userns-proof-json-"));
  try {
    const script = bootstrapScriptText();
    const lines = script.split("\n");
    const proofEnd = lines.findIndex((l) => l.includes("} > /etc/qaas/.egress-proof.json.tmp"));
    assert.ok(proofEnd !== -1);
    let blockStart = proofEnd;
    while (blockStart > 0 && lines[blockStart]?.trim() !== "{") blockStart -= 1;
    assert.ok(blockStart > 0 && lines[blockStart]?.trim() === "{");
    const block = lines
      .slice(blockStart, proofEnd + 1)
      .join("\n")
      .replace("/etc/qaas/.egress-proof.json.tmp", path.join(dir, "egress-proof.json"));
    const harness = [
      "set -eu",
      "RULESET_SHA=$(printf 'abc' | sha256sum | awk '{print $1}')",
      "NFT_LOG_SUPPORTED=0",
      "MAX_USER_NS=0",
      "PROC_SYS_LOCKED=1",
      block,
    ].join("\n");
    const r = spawnSync("/bin/sh", ["-c", harness], {
      env: { PATH: "/usr/bin:/bin" },
      encoding: "utf8",
      timeout: 8_000,
    });
    const run = { status: r.status, stderr: r.stderr ?? "" };
    assert.equal(run.status, 0, run.stderr);
    const proof = JSON.parse(await readFile(path.join(dir, "egress-proof.json"), "utf8")) as Record<string, unknown>;
    assert.equal(proof["max_user_namespaces"], 0);
    assert.equal(proof["proc_sys_locked"], 1);
    assert.equal(proof["userns_enforcement"], "sysctl");
    assert.equal(proof["nft_active"], 1);
    assert.equal(proof["default_policy"], "drop");
    assert.equal(proof["runner_uid"], 10001);
    assert.equal(proof["runner_gid"], 10001);
    assert.match(String(proof["policy_sha256"]), /^sha256:[0-9a-f]{64}$/);
    assert.match(String(proof["ruleset_sha256"]), /^sha256:[0-9a-f]{64}$/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

interface RootHarnessOpts {
  initialSysctl?: string;
  makeSysctlDir?: boolean;
  forceCatNonZero?: boolean;
  mountFailMode?: "none" | "rbind" | "remount";
  mountUpdateTable?: boolean;
  sysctlExit?: number;
}

async function runRootUsernsBlock(opts: RootHarnessOpts): Promise<{
  status: number | null;
  stderr: string;
  reachedNextStep: boolean;
  proofExists: boolean;
  sysctlContent: string | null;
  mountLog: string;
  sysctlLog: string;
}> {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-userns-root-behavior-"));
  try {
    const binDir = path.join(dir, "bin");
    await mkdir(binDir, { recursive: true });
    const sysctlPath = path.join(dir, "max_user_namespaces");
    if (opts.makeSysctlDir) {
      await mkdir(sysctlPath);
    } else {
      await writeFile(sysctlPath, opts.initialSysctl ?? "28633\n", { mode: 0o644 });
    }
    const mountsPath = path.join(dir, "mounts");
    await writeFile(mountsPath, "proc /proc proc rw,relatime 0 0\n", "utf8");
    const mountLogPath = path.join(dir, "mount.log");
    const sysctlLogPath = path.join(dir, "sysctl.log");
    const resultJsonPath = path.join(dir, "proof.json");
    const reachedMarker = path.join(dir, "reached-next-step");

    await writeFile(
      path.join(binDir, "sysctl"),
      [
        "#!/bin/sh",
        'printf "%s\\n" "$*" >> "$SYSCTL_LOG"',
        'if [ "${SYSCTL_EXIT:-0}" != "0" ]; then exit "$SYSCTL_EXIT"; fi',
        "exit 0",
        "",
      ].join("\n"),
      { mode: 0o755 },
    );
    await writeFile(
      path.join(binDir, "mount"),
      [
        "#!/bin/sh",
        'printf "%s\\n" "$*" >> "$MOUNT_LOG"',
        'mode="${MOUNT_FAIL_MODE:-none}"',
        'if [ "$mode" = "rbind" ]; then case " $* " in *" --rbind "*) exit 32 ;; esac; fi',
        'if [ "$mode" = "remount" ]; then case " $* " in *"remount,bind,ro"*) exit 32 ;; esac; fi',
        'last=""',
        'for a do last="$a"; done',
        'if [ "${MOUNT_UPDATE_TABLE:-1}" = "1" ]; then',
        '  case " $* " in',
        '    *"remount,bind,ro"*) printf "none %s proc ro,relatime 0 0\\n" "$last" >> "$MOUNTS_FILE" ;;',
        '    *"--rbind"*) printf "none %s proc rw,relatime 0 0\\n" "$last" >> "$MOUNTS_FILE" ;;',
        "  esac",
        "fi",
        "exit 0",
        "",
      ].join("\n"),
      { mode: 0o755 },
    );
    if (opts.forceCatNonZero) {
      await writeFile(
        path.join(binDir, "cat"),
        [
          "#!/bin/sh",
          'if [ "${1:-}" = "$FAKE_SYSCTL_PATH" ]; then printf "28633\\n"; exit 0; fi',
          'exec /bin/cat "$@"',
          "",
        ].join("\n"),
        { mode: 0o755 },
      );
    }

    const rootBlock = betweenLines(bootstrapScriptText(), ROOT_BEGIN, ROOT_END)
      .replaceAll("/proc/sys/user/max_user_namespaces", sysctlPath)
      .replaceAll("/proc/mounts", mountsPath);

    const scriptPath = path.join(dir, "root-block.sh");
    await writeFile(
      scriptPath,
      [
        "#!/bin/sh",
        "set -eu",
        rootBlock,
        'printf \'{"max_user_namespaces":%s,"proc_sys_locked":%s}\\n\' "$MAX_USER_NS" "$PROC_SYS_LOCKED" > "$RESULT_JSON"',
        'touch "$REACHED_MARKER"',
        "",
      ].join("\n"),
      "utf8",
    );
    await chmod(scriptPath, 0o755);

    const res = spawnSync("/bin/sh", [scriptPath], {
      env: {
        PATH: `${binDir}:/usr/bin:/bin`,
        MOUNT_LOG: mountLogPath,
        MOUNTS_FILE: mountsPath,
        SYSCTL_LOG: sysctlLogPath,
        FAKE_SYSCTL_PATH: sysctlPath,
        RESULT_JSON: resultJsonPath,
        REACHED_MARKER: reachedMarker,
        MOUNT_FAIL_MODE: opts.mountFailMode ?? "none",
        MOUNT_UPDATE_TABLE: opts.mountUpdateTable === false ? "0" : "1",
        SYSCTL_EXIT: String(opts.sysctlExit ?? 0),
      },
      encoding: "utf8",
      timeout: 8_000,
    });

    const exists = async (p: string): Promise<boolean> => {
      try {
        await readFile(p);
        return true;
      } catch {
        return false;
      }
    };
    const readOrEmpty = async (p: string): Promise<string> => {
      try {
        return await readFile(p, "utf8");
      } catch {
        return "";
      }
    };

    return {
      status: res.status,
      stderr: res.stderr ?? "",
      reachedNextStep: await exists(reachedMarker),
      proofExists: await exists(resultJsonPath),
      sysctlContent: (await readOrEmpty(sysctlPath)) || null,
      mountLog: await readOrEmpty(mountLogPath),
      sysctlLog: await readOrEmpty(sysctlLogPath),
    };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("root userns lock block behavior: (a) writable sysctl becomes 0, locks /proc/sys ro, records locked=1", async () => {
  const r = await runRootUsernsBlock({ initialSysctl: "28633\n" });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.reachedNextStep, true);
  assert.equal(r.proofExists, true);
  assert.equal(r.sysctlContent, "0\n");
  assert.ok(r.mountLog.includes("--rbind /proc/sys /proc/sys"));
  assert.ok(r.mountLog.includes("-o remount,bind,ro /proc/sys"));
  assert.ok(r.sysctlLog.includes("-w kernel.unprivileged_userns_clone=0"));
});

test("root userns lock block behavior: best-effort kernel.unprivileged_userns_clone failure tolerated when max_user_namespaces=0", async () => {
  const r = await runRootUsernsBlock({ initialSysctl: "28633\n", sysctlExit: 1 });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.sysctlContent, "0\n");
});

test("root userns lock block behavior: (b) non-zero sysctl despite write attempt exits 78 and never reaches runner", async () => {
  const r = await runRootUsernsBlock({ initialSysctl: "28633\n", forceCatNonZero: true });
  assert.equal(r.status, 78, r.stderr);
  assert.ok(r.stderr.includes("max_user_namespaces"));
  assert.equal(r.reachedNextStep, false, "must exit before subsequent runner setup/exec");
  assert.equal(r.proofExists, false, "must not write success egress proof on failed userns lock");
});

test("root userns lock block behavior: (c) mount rbind/remount failures or missing ro table entry exit 78, plus unreadable sysctl", async () => {
  const rbindFail = await runRootUsernsBlock({ initialSysctl: "0\n", mountFailMode: "rbind" });
  assert.equal(rbindFail.status, 78, rbindFail.stderr);
  assert.equal(rbindFail.reachedNextStep, false);

  const remountFail = await runRootUsernsBlock({ initialSysctl: "0\n", mountFailMode: "remount" });
  assert.equal(remountFail.status, 78, remountFail.stderr);
  assert.equal(remountFail.reachedNextStep, false);

  const mountLied = await runRootUsernsBlock({ initialSysctl: "0\n", mountUpdateTable: false });
  assert.equal(mountLied.status, 78, mountLied.stderr);
  assert.ok(mountLied.stderr.includes("/proc/sys is not mounted read-only"));
  assert.equal(mountLied.reachedNextStep, false);

  const unreadableSysctl = await runRootUsernsBlock({ makeSysctlDir: true });
  assert.equal(unreadableSysctl.status, 78, unreadableSysctl.stderr);
  assert.equal(unreadableSysctl.reachedNextStep, false);
});

async function runNonRootVerifyBlock(sysctlContent: string, mountsContent: string): Promise<ShellResult & { execReached: boolean }> {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-userns-nonroot-behavior-"));
  try {
    const sysctlPath = path.join(dir, "max_user_namespaces");
    const mountsPath = path.join(dir, "mounts");
    const execMarker = path.join(dir, "runner-exec-reached");
    await writeFile(sysctlPath, sysctlContent, "utf8");
    await writeFile(mountsPath, mountsContent, "utf8");

    const block = betweenLines(bootstrapScriptText(), NONROOT_BEGIN, NONROOT_END)
      .replaceAll("/proc/sys/user/max_user_namespaces", sysctlPath)
      .replaceAll("/proc/mounts", mountsPath);
    const script = [
      "#!/bin/sh",
      "set -eu",
      block,
      `touch ${JSON.stringify(execMarker)}`,
      "",
    ].join("\n");
    const scriptPath = path.join(dir, "nonroot-block.sh");
    await writeFile(scriptPath, script, { mode: 0o755 });
    await chmod(scriptPath, 0o755);
    const r = spawnSync("/bin/sh", [scriptPath], {
      env: { PATH: "/usr/bin:/bin" },
      encoding: "utf8",
      timeout: 8_000,
    });
    let execReached = false;
    try {
      await readFile(execMarker);
      execReached = true;
    } catch {
      execReached = false;
    }
    return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "", execReached };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("non-root runner verification: passes only when max_user_namespaces=0 and topmost /proc/sys mount has ro option", async () => {
  const ok = await runNonRootVerifyBlock(
    "0\n",
    [
      "proc /proc proc rw,relatime 0 0",
      "none /proc/sys proc ro,nosuid,nodev,noexec,relatime 0 0",
      "",
    ].join("\n"),
  );
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ok.execReached, true);

  // Topmost overmount is ro after an earlier rw bind -> passes.
  const stackedRoTop = await runNonRootVerifyBlock(
    "0\n",
    [
      "none /proc/sys proc rw,relatime 0 0",
      "none /proc/sys proc ro,relatime 0 0",
      "",
    ].join("\n"),
  );
  assert.equal(stackedRoTop.status, 0, stackedRoTop.stderr);

  const nonZero = await runNonRootVerifyBlock(
    "28633\n",
    "none /proc/sys proc ro,relatime 0 0\n",
  );
  assert.equal(nonZero.status, 78);
  assert.equal(nonZero.execReached, false);

  const rwMount = await runNonRootVerifyBlock(
    "0\n",
    "none /proc/sys proc rw,nosuid,relatime 0 0\n",
  );
  assert.equal(rwMount.status, 78);
  assert.equal(rwMount.execReached, false);

  // Options containing letters r and o but no standalone ro token (e.g. relatime,errors=continue) must not pass.
  const trickyOpts = await runNonRootVerifyBlock(
    "0\n",
    "none /proc/sys proc rw,relatime,errors=continue 0 0\n",
  );
  assert.equal(trickyOpts.status, 78);
  assert.equal(trickyOpts.execReached, false);

  // Only parent /proc mount present (no exact /proc/sys mountpoint) -> fails.
  const missingMountpoint = await runNonRootVerifyBlock(
    "0\n",
    "proc /proc proc ro,relatime 0 0\n",
  );
  assert.equal(missingMountpoint.status, 78);
  assert.equal(missingMountpoint.execReached, false);

  // Earlier ro entry followed by topmost rw overmount -> fails.
  const rwTopOvermount = await runNonRootVerifyBlock(
    "0\n",
    [
      "none /proc/sys proc ro,relatime 0 0",
      "none /proc/sys proc rw,relatime 0 0",
      "",
    ].join("\n"),
  );
  assert.equal(rwTopOvermount.status, 78);
  assert.equal(rwTopOvermount.execReached, false);
});
