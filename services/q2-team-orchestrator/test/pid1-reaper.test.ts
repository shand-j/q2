import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { accessSync, constants, existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { createLocker } from "../src/lock.js";

const serviceDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

// Mirrors tini's PID-1 semantics on hosts without a tini binary:
// 1. prctl(PR_SET_CHILD_SUBREAPER, 1) adopts orphaned descendants.
// 2. SIGCHLD drains waitpid(-1, WNOHANG) until no zombies remain.
// 3. SIGTERM/SIGINT forward to the direct child PID only (like tini without -g).
// 4. Exits with the direct child's exit code (or 128 + signal).
const PYTHON_SUBREAPER_INIT = `
import ctypes, os, signal, sys

PR_SET_CHILD_SUBREAPER = 36
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
    sys.stderr.write("prctl(PR_SET_CHILD_SUBREAPER) failed: %s\\n" % os.strerror(ctypes.get_errno()))
    sys.exit(1)

argv = sys.argv[sys.argv.index("--") + 1:]
watched = {signal.SIGCHLD, signal.SIGTERM, signal.SIGINT}
signal.pthread_sigmask(signal.SIG_BLOCK, watched)
child_pid = os.fork()
if child_pid == 0:
    signal.pthread_sigmask(signal.SIG_UNBLOCK, watched)
    os.execvp(argv[0], argv)

child_status = None

def reap():
    global child_status
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            break
        if pid == 0:
            break
        if pid == child_pid:
            child_status = status

def forward(signum, frame):
    try:
        os.kill(child_pid, signum)
    except ProcessLookupError:
        pass

while child_status is None:
    reap()
    if child_status is None:
        info = signal.sigtimedwait(watched, 1.0)
        if info is not None and info.si_signo in (signal.SIGTERM, signal.SIGINT):
            forward(info.si_signo, None)
reap()

if os.WIFEXITED(child_status):
    sys.exit(os.WEXITSTATUS(child_status))
if os.WIFSIGNALED(child_status):
    sys.exit(128 + os.WTERMSIG(child_status))
sys.exit(1)
`;

interface InitRunner {
  kind: "tini" | "python-subreaper";
  command: string;
  prefixArgs: string[];
}

function findOnPath(bin: string): string | null {
  for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, bin);
    try {
      accessSync(candidate, constants.X_OK);
      if (statSync(candidate).isFile()) return candidate;
    } catch {
      // Not executable here.
    }
  }
  return null;
}

function resolveInitRunner(): InitRunner | null {
  const override = process.env.Q2_TEST_TINI_BIN?.trim();
  const tini = override || findOnPath("tini");
  if (tini) {
    // -s registers PR_SET_CHILD_SUBREAPER when tini runs as a non-PID-1 test
    // process; as PID 1 in the container tini reaps natively without flags.
    return { kind: "tini", command: tini, prefixArgs: ["-s", "--"] };
  }
  if (findOnPath("python3")) {
    return { kind: "python-subreaper", command: "python3", prefixArgs: ["-c", PYTHON_SUBREAPER_INIT, "--"] };
  }
  return null;
}

function procStat(pid: number): { state: string; ppid: number } | null {
  try {
    const raw = readFileSync(`/proc/${pid}/stat`, "utf8");
    const close = raw.lastIndexOf(")");
    if (close < 0) return null;
    const fields = raw.slice(close + 2).trim().split(/\s+/);
    const state = fields[0];
    const ppid = Number(fields[1]);
    if (!state || !Number.isInteger(ppid)) return null;
    return { state, ppid };
  } catch {
    return null;
  }
}

function countDirectZombies(parentPid: number): number {
  let count = 0;
  for (const entry of readdirSync("/proc")) {
    if (!/^\d+$/.test(entry)) continue;
    const st = procStat(Number(entry));
    if (st && st.ppid === parentPid && st.state === "Z") count++;
  }
  return count;
}

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

async function waitFor(
  condition: () => boolean | Promise<boolean>,
  label: string,
  timeoutMs = 5000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await condition()) return;
    await sleep(20);
  }
  throw new Error(`timed out waiting for ${label}`);
}

function signalGuarded(pid: number, signal: NodeJS.Signals, token: string): void {
  if (!Number.isInteger(pid) || pid <= 1) {
    throw new Error(`refusing to signal unsafe pid ${pid}`);
  }
  const cmdline = readFileSync(`/proc/${pid}/cmdline`, "utf8");
  if (!cmdline.includes(token)) {
    throw new Error(`refusing to signal pid ${pid}: cmdline does not match test token`);
  }
  process.kill(pid, signal);
}

const runner = resolveInitRunner();
const hasPython = Boolean(findOnPath("python3"));
const canRun = process.platform === "linux" && runner !== null && (runner.kind === "tini" || hasPython);

describe(
  "PID 1 init zombie reaping and signal forwarding",
  {
    skip: canRun
      ? false
      : "requires Linux and either tini or python3 (prctl PR_SET_CHILD_SUBREAPER)",
  },
  () => {
    let tmpDir = "";
    let token = "";
    let activeInit: ChildProcess | null = null;

    beforeEach(async () => {
      tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-pid1-reap-"));
      token = `q2-reap-${path.basename(tmpDir)}`;
    });

    afterEach(async () => {
      const initPid = activeInit?.pid;
      activeInit = null;
      if (initPid && initPid > 1) {
        try {
          process.kill(initPid, "SIGKILL");
        } catch {
          // Already exited.
        }
      }
      try {
        for (const file of readdirSync(tmpDir)) {
          if (!file.endsWith(".pid")) continue;
          const pid = Number(readFileSync(path.join(tmpDir, file), "utf8").trim());
          if (!Number.isInteger(pid) || pid <= 1) continue;
          try {
            const cmdline = readFileSync(`/proc/${pid}/cmdline`, "utf8");
            if (cmdline.includes(token) || cmdline.includes(tmpDir)) {
              process.kill(pid, "SIGKILL");
            }
          } catch {
            // Already reaped or unreadable.
          }
        }
      } catch {
        // tmpDir already removed.
      }
      await rm(tmpDir, { recursive: true, force: true });
    });

    function spawnUnderInit(
      childArgv: string[],
      env: NodeJS.ProcessEnv = {},
    ): { child: ChildProcess; stdout: string[]; stderr: string[]; exit: Promise<{ code: number | null; signal: string | null }> } {
      if (!runner) throw new Error("no init runner available");
      const child = spawn(runner.command, [...runner.prefixArgs, ...childArgv], {
        cwd: serviceDir,
        env: {
          ...process.env,
          TOKIO_WORKER_THREADS: "1",
          ...env,
        },
        stdio: ["ignore", "pipe", "pipe"],
      });
      activeInit = child;
      const stdout: string[] = [];
      const stderr: string[] = [];
      child.stdout?.on("data", (c: Buffer) => {
        for (const line of c.toString("utf8").split("\n")) if (line.trim()) stdout.push(line.trim());
      });
      child.stderr?.on("data", (c: Buffer) => {
        for (const line of c.toString("utf8").split("\n")) if (line.trim()) stderr.push(line.trim());
      });
      const exit = new Promise<{ code: number | null; signal: string | null }>((resolve) => {
        child.once("exit", (code, signal) => resolve({ code, signal }));
      });
      return { child, stdout, stderr, exit };
    }

    it(`reaps adopted grandchildren across repeated SIGKILLed parents [runner=${runner?.kind ?? "none"}]`, async () => {
      const waves = 3;
      const fanoutScript = path.join(tmpDir, "fanout.cjs");
      await writeFile(
        fanoutScript,
        `
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const [dir, waves, token] = process.argv.slice(2);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitForFile(file) {
  while (!fs.existsSync(file)) await sleep(15);
}
(async () => {
  for (let wave = 1; wave <= Number(waves); wave++) {
    const grandFile = path.join(dir, "grand-" + wave + ".pid");
    const interFile = path.join(dir, "inter-" + wave + ".pid");
    const cmd = "exec -a " + token + "-grand-" + wave + " sleep 300 & " +
      "echo $! > " + JSON.stringify(grandFile) + "; " +
      "echo $$ > " + JSON.stringify(interFile) + "; wait";
    spawn("bash", ["-c", cmd], { stdio: "ignore" });
    await waitForFile(grandFile);
    await waitForFile(interFile);
    await waitForFile(path.join(dir, "next-" + wave));
  }
  process.exit(0);
})().catch((err) => { console.error(err); process.exit(1); });
`,
      );

      const init = spawnUnderInit([process.execPath, fanoutScript, tmpDir, String(waves), token]);
      assert.ok(init.child.pid && init.child.pid > 1);
      const initPid = init.child.pid;

      for (let wave = 1; wave <= waves; wave++) {
        const grandFile = path.join(tmpDir, `grand-${wave}.pid`);
        const interFile = path.join(tmpDir, `inter-${wave}.pid`);
        await waitFor(() => existsSync(grandFile) && existsSync(interFile), `wave ${wave} pids`);
        const grandPid = Number(await readFile(grandFile, "utf8"));
        const interPid = Number(await readFile(interFile, "utf8"));

        await waitFor(() => procStat(grandPid)?.ppid === interPid, `wave ${wave} initial parent`);
        signalGuarded(interPid, "SIGKILL", tmpDir);
        await waitFor(
          () => procStat(grandPid)?.ppid === initPid,
          `wave ${wave} grandchild reparented to init (${initPid})`,
        );

        signalGuarded(grandPid, "SIGKILL", token);
        await waitFor(
          () => procStat(grandPid) === null,
          `wave ${wave} orphan grandchild reaped (not left as Z)`,
        );
        assert.equal(procStat(grandPid), null, "reaped grandchild must disappear from /proc");
        assert.equal(countDirectZombies(initPid), 0, "no zombie children may accumulate under init");
        await writeFile(path.join(tmpDir, `next-${wave}`), "go");
      }

      const result = await init.exit;
      assert.deepEqual(result, { code: 0, signal: null }, `init stderr: ${init.stderr.join("\n")}`);
      assert.equal(countDirectZombies(initPid), 0);
    });

    it("forwards SIGTERM to the real orchestrator child and propagates exit code 0", async () => {
      const stateDir = path.join(tmpDir, "state");
      const init = spawnUnderInit([process.execPath, "dist/src/index.js"], {
        HOME: tmpDir,
        Q2_STATE_DIR: stateDir,
        KIMI_CODE_HOME: path.join(tmpDir, "kimi"),
        XDG_CONFIG_HOME: path.join(tmpDir, "config"),
        PORT: "0",
        GITHUB_APP_ID: "",
        GITHUB_APP_INSTALLATION_ID: "",
        GITHUB_APP_PRIVATE_KEY: "",
        LARK_APP_SECRET: "",
        LARK_APP_ID: "",
      });
      assert.ok(init.child.pid && init.child.pid > 1);
      const initPid = init.child.pid;

      await waitFor(
        () => init.stdout.some((l) => l.includes("status=waiting-for-credentials")),
        "orchestrator waiting-for-credentials boot",
      );
      process.kill(initPid, "SIGTERM");

      const result = await Promise.race([
        init.exit,
        sleep(6000).then(() => {
          throw new Error(`orchestrator did not exit after SIGTERM; stderr=${init.stderr.join("\n")}`);
        }),
      ]);
      assert.deepEqual(result, { code: 0, signal: null });
      assert.ok(
        init.stdout.some((l) => l.includes("received SIGTERM, shutting down")),
        "orchestrator must receive forwarded SIGTERM",
      );
      assert.equal(countDirectZombies(initPid), 0);

      const lock = await createLocker().acquire(stateDir);
      await lock.release();
    });

    it("propagates non-zero child exit codes through the init runner", async () => {
      const init = spawnUnderInit([process.execPath, "-e", "process.exit(42)"]);
      const result = await init.exit;
      assert.deepEqual(result, { code: 42, signal: null });
    });
  },
);
