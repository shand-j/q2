# Railway Feasibility Spike (`spikes/railway-feasibility`)

Self-contained Node.js 22+ / TypeScript probe suite pinned to `railway@3.22.1` for
GitHub Issue `shand-j/q2#16` (`RAILWAY-SPIKE`), plus a local Docker network-namespace /
`nftables` / seccomp / privilege-drop proof harness.

## Layout

- `runner/egress.nft.template` — VM-level `inet qaas_egress` default-deny ruleset template using
  concatenated `(ip, proto, port)` sets (`ipv4_addr . inet_service` / `ipv6_addr . inet_service`).
  Atomic `add table` + `delete table` replace; IPv4 cloud metadata denies come first; when
  `preservePlatformAgent` is set (Railway live runs), a single root-only (`meta skuid 0 oifname
  "eth0" counter accept`) exemption follows — placed **after** IPv4 metadata denies
  (`@metadata_exact_v4`, `@metadata_cidr_v4`) and **before** the IPv6 ULA reject (`fc00::/7`, which
  covers `fd12::10` host services and AWS IPv6 metadata `fd00:ec2::254`), Railway control-plane
  denies (`@denied_control_v4/v6`), and `@private_v4`; explicit destination tuples then precede
  RFC1918/loopback denies; IPv6 is default-denied for non-exempt UIDs unless explicitly allowed;
  `ct state established,related` sits after all destination denies. Every rule carries packet/byte
  counters; `log prefix` is optional and auto-detected at boot.
- `runner/seccomp-exec.c` — dependency-free static classic-BPF launcher installed with
  `PR_SET_NO_NEW_PRIVS=1` before `setpriv`. Kills non-x86_64 arch and x32 ABI syscalls
  (`nr >= 0x40000000`); blocks `unshare`, `setns`, `clone(CLONE_NEW*)`, `clone3`
  (`ENOSYS` → safe `clone` fallback), `mount`, `umount2`, `pivot_root`, `chroot`, new mount API,
  `bpf`, `ptrace`, `process_vm_*`, module/kexec/reboot/keyctl/perf/userfaultfd.
- `runner/bootstrap-runner.sh` — trusted root entrypoint: loads `qaas_egress` (when the kernel lacks
  `nfnetlink_log`, renders a counters-only ruleset to a `mktemp` file, normalizes compact `} }`
  braces, validates with `nft -c -f`, then applies with `nft -f`), verifies `hook output` and
  `policy drop` via numeric `nft -n list table` (never stalls on reverse-DNS lookups once external
  DNS is blocked), enforces user-namespace lockdown (`user.max_user_namespaces=0` + `/proc/sys`
  read-only when writable, else mandatory `seccomp-exec`, else fails closed with exit `78`),
  resolves `QAAS_BOOTSTRAP_ALLOW_TCP` private targets as root **before** `nft -f`, and is fully
  idempotent across repeat invocations on the same microVM:
  - **Read-only-safe staged `/etc/hosts` pins:** pins from `QAAS_HOSTS_PIN_FILE` and resolved
    `QAAS_BOOTSTRAP_ALLOW_TCP` `ip host` pairs are merged (exact-line deduplicated via `grep -qxF`)
    into root-owned `0644` `/run/qaas/hosts.staged` on rootfs (`/run/qaas`, outside `/etc`). Missing
    pins are appended to a temp copy and written **in place** to `hosts.staged` (same inode, so an
    existing bind mount updates immediately). `hosts.staged` is bind-mounted over `/etc/hosts` only
    when `stat -L -c '%d:%i'` device:inode differs (never stacks duplicate bind mounts) and then
    `mount -o remount,bind,ro /etc/hosts` is enforced strictly. Bootstrap **never** appends to
    `/etc/hosts` directly and **never** remounts `/etc` or `/etc/hosts` read-write — even after
    untrusted code ran on a prior exec. Every `QAAS_BOOTSTRAP_ALLOW_TCP` host is re-verified with
    `getent ahostsv4` **before** `nft -f` (resolves from staged pins even when DNS is unreachable on
    repeat bootstrap), nft `allowed_tcp_v4` tuples are inserted idempotently after `nft -f` (which
    resets prior per-exec allows to the base policy), and `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`,
    `/lib64` are remounted read-only (`--rbind` + `remount,bind,ro`, including `/etc/hosts`).
    Every failure path in root bootstrap fails closed via `fail_closed` (exit `78` with
    `bootstrap-runner: FAIL_CLOSED: ...` on stderr), never a bare `set -e` exit `2`. Note: retained
    `hosts.staged` pins from an earlier exec only affect name resolution; they grant no network
    access because nft `policy drop` and `@private_v4` still deny any tuple not allowed for the
    current exec.
  - **Scratch tmpfs `mountpoint` guard:** `mount -t tmpfs ... mode=0700,nosuid,nodev` on
    `/run/qaas/scratch` runs only when `mountpoint -q "$SCRATCH_DIR"` is false; repeat bootstrap
    never falls through to `chmod 0777` on an already-mounted `0700` scratch tmpfs and never
    falls back to a world-writable scratch dir on rootfs (tmpfs mount failure fails closed with
    exit `78`; `0700` and `uid:gid` are re-asserted on an existing mount).
  - **Privilege drop & provenance:** keeps `/run/qaas/out` on rootfs (SFTP-visible) with `0700`
    `uid=10001`, records `"execId":"$QAAS_EXEC_ID"` in `/run/qaas/isolation.json` immediately before
    dropping privileges via `setpriv --no-new-privs --inh-caps=-all --ambient-caps=-all
    --bounding-set=-all` to `uid=10001`.
- `runner/run-bounded.sh` — POSIX-sh exec supervisor: process-group `timeout` (TERM, then KILL after
  `QAAS_KILL_AFTER_SEC`) with an explicit deadline sentinel so `timedOut=true` only on actual
  deadline expiry (cgroup OOM SIGKILL `137` is `timedOut=false`), **per-file** payload size cap via
  `prlimit --fsize=$QAAS_MAX_ARTIFACT_BYTES` (soft+hard `RLIMIT_FSIZE` inherited across fork/exec —
  caps each file individually, **not** aggregate bytes written to rootfs), `TERM`/`INT`/`HUP`/`EXIT`
  traps forwarding signals and escalating to KILL, `/proc`-based runner-UID reaper that kills
  `setsid`/daemonized grandchildren on cancel, timeout, and normal exit before waiting on stdio
  FIFOs (no inherited-pipe stall; spares supervisor, ancestors, readers, escalator, watchdog, PID 1,
  and pre-existing same-UID processes), concurrent bounded pipes (no SIGPIPE, no >64 KiB pipe
  deadlock), disk-bounded artifact capture (ENOSPC-safe result file), actual captured byte counts,
  exact exit-code preservation, `"execId":"$QAAS_EXEC_ID"` in the result JSON, startup removal of
  its own `QAAS_RESULT_PATH`, legacy default `result.json`, and shared `stdout.captured` /
  `stderr.captured` in `QAAS_WORK_DIR` (never another exec's `result-<other-id>.json`), and optional
  `QAAS_READY_FILE` notification once traps are armed and the payload is spawned. `QAAS_RESULT_PATH`
  defaults to `$QAAS_WORK_DIR/result.json` (used by direct/local-proof callers); `execHardened`
  always supplies a unique per-exec path. Assumes one active `run-bounded.sh` per `uid=10001` at a
  time; concurrent same-UID execs require per-exec cgroups and per-exec capture paths.
- `src/cli.ts` + `src/suite-status.ts` — `preflight`, `probe`, and `list-checks` commands emitting
  machine-readable JSON keyed by `SPIKE-01`..`SPIKE-12` and mapped to `AT-002-01` / `AT-004-01..05`.
- `local/` — Docker proof harness (`--cap-add=NET_ADMIN --cap-add=SYS_ADMIN` on disposable
  containers, multi-stage build compiling `seccomp-exec`) with committed evidence in `local/evidence/`.

## Usage

```bash
npm ci
npm run typecheck
npm test                 # 24 unit tests (22 pass + 2 conditional skips on shared/non-gcc hosts — see below)

# Fail-closed preflight (exit 20 BLOCKED_MISSING_RAILWAY_CREDENTIALS when no token is set)
npm run preflight

# Local Docker proof (LOCAL-01..LOCAL-09; cleans up all containers, networks, and images on exit)
npm run local:proof

# Live Railway probes (requires a dedicated synthetic validation environment in coglabs)
export RAILWAY_TOKEN="<project-token-scoped-to-validation-env>"
export SPIKE_ENVIRONMENT_ID="<validation-environment-uuid>"
# Required for SPIKE-07 (returns blocked without an unapproved peer target):
# export SPIKE_ALLOW_PRIVATE_PROBE=1
# export SPIKE_UNAPPROVED_PRIVATE_TARGET="unapproved-peer.railway.internal:80"
# Optional approved PRIVATE-mode target (applied only to SPIKE-07, never ISOLATED SPIKE-06):
# export SPIKE_PRIVATE_TARGET_HOST="approved-target.railway.internal:8080"
# Keep SPIKE_UNAPPROVED_PRIVATE_TARGET set to a DIFFERENT unapproved host:port when running SPIKE-07.
# Optional precompiled static seccomp-exec upload:
# export SPIKE_SECCOMP_EXEC_PATH="/path/to/seccomp-exec"
npm run probe -- --json results/live-report.json
```

### Local unit-test host safety

`run-bounded.sh` production behavior is unchanged: its `/proc` UID-wide reaper targets `QAAS_RUNNER_UID`
(defaults to `10001` on Railway after `setpriv`, or supervisor UID when run directly). On a **shared**
development host (where the agent's own UID — e.g. `1001` — has unrelated processes), unit tests MUST
NOT sweep the host UID:
- Every local `run-bounded.sh` subprocess spawned by `src/test/spike.test.ts` goes through
  `boundedChildEnv()` which forces `QAAS_RUNNER_UID="59999"` (an unused synthetic UID, never the
  supervisor UID) — unit-tested and guarded by a static source check.
- The host-wide UID-sweep `setsid`/daemon-reaper unit test (`reaps setsid/daemonized grandchildren`)
  is **skipped by default** unless explicitly opted in with `SPIKE_ALLOW_HOST_UID_SWEEP=1` on a
  dedicated single-tenant container/VM. On shared hosts run it via `npm run local:proof` in Docker
  (which explicitly tests `C1..C5` cancel and `T1/T2` `setsid` reaping in isolated namespaces) and on
  Railway via `SPIKE-08` (live TERM/KILL timeout escalation, `leftoverProcesses === ""` post-KILL
  process check, and explicit cancel assertions). Local tests also use numeric-fd or `ignore` stdio
  so orphaned watchdog-subshell `sleep` children never hold test stdout/stderr pipes open.
- The optional C `seccomp-exec` compile test skips when no host C compiler (`gcc`) is installed.

## Exit codes

| Code | Status |
| --- | --- |
| `0` | `PASSED` / `READY` (all 12 checks passed, zero orphans, protected site unchanged) |
| `1` | `FAILED` (one or more assertions failed, orphans remain, or protected-site drift detected) |
| `3` | `PARTIAL` (`--only` subset passed, or one or more checks `blocked` / `not_run`) |
| `20` | `BLOCKED_MISSING_RAILWAY_CREDENTIALS` |
| `21` | `BLOCKED_PROTECTED_ENVIRONMENT` (targeting `coglabs` production `a5695c0b-a63c-4b7b-bbae-b5c5e979e70f`) |
| `22` | `BLOCKED_PREFLIGHT` (auth/scope/inventory/baseline verification failure) |

## Host / image requirements verified on Railway microVMs (2026-12-18)

- **User-namespace lockdown:** `/proc/sys/user/max_user_namespaces` is writable (`0644`) on Railway
  microVMs even though `ls -ld /proc/sys` shows `dr-xr-xr-x` (the procfs directory mode is always
  `0555`). Bootstrap writes `0` and remounts `/proc/sys` read-only (`usernsEnforcement: "sysctl"`,
  `procSysLocked: 1`). Where `/proc/sys/user/max_user_namespaces` is read-only or locked (as in
  local Docker), the runner image or broker must supply the static `seccomp-exec` binary compiled
  from `runner/seccomp-exec.c`; otherwise bootstrap fails closed (`exit 78`).
- **Railway core-agent health probes (`rlwy-init`):** `rlwy-init` (PID 1, `uid=0`) periodically
  probes outbound connectivity (ICMP echo + TCP/443 fallback to `162.220.234.168` / `1.1.1.1`) and
  uses `fd12::10` for host services. Blocking `uid=0` traffic causes `rlwy-init` to enter
  `Railway recovery console: your sandbox VM has lost outbound network connectivity` mode and stop
  delivering `tcp-proxy` exec/files frames (~60s `output_failed: timeout: no recent network
  activity` or WebSocket `1000: session ended`). `preservePlatformAgent: true` exempts only
  `meta skuid 0` on `eth0` (matching Railway's own `railway_idle` `chain local` "core" rule; guest
  `socket cgroupv2` path lookup fails because cgroup paths are not mounted for `nft`). Untrusted
  payloads run as `uid=10001` with `no_new_privs=1` and `max_user_namespaces=0` and can never match
  `skuid=0`; IPv4 cloud metadata denies (`@metadata_exact_v4`, `@metadata_cidr_v4`) and `ct state
  invalid` still precede the exemption.
  **Exact `skuid=0` scope:** because the single `meta skuid 0 oifname "eth0" counter accept` rule sits
  *before* `ip6 daddr { ..., fc00::/7, ... } reject`, `@denied_control_v4/v6` (Railway control-plane
  443/2226), and `@private_v4` (RFC1918/private), any `uid=0` process on `eth0` — including Railway's
  native raw `sandbox.exec()` — **bypasses those IPv6 ULA (incl. `fd00:ec2::254`), control-plane, and
  private denies** (and is otherwise accepted on `eth0`). Raw `sandbox.exec()` runs as `uid=0` and is
  therefore reserved strictly for trusted broker diagnostics (e.g. `nft -n list table` readback) —
  **untrusted code must always go through `bootstrap-runner.sh` + `setpriv` as `uid=10001`**, never
  raw `sandbox.exec()`.
- **CPU vs memory ceilings (`SPIKE-04`):** Railway provisions `max(1, ceil(cpu))` vCPUs at the
  Firecracker hypervisor layer (`cpu: 0.5` → 1 guest vCPU; `cpu: 2` → 2 guest vCPUs, verified via
  `cpuset.cpus.effective`, `nproc`, and `/proc/cpuinfo`). Guest `/sys/fs/cgroup/cpu.max` is
  `max 100000` (`nr_throttled=0`) because fractional vCPU scheduling is enforced by the host/
  hypervisor, not an inner guest cgroup quota. `memoryGB` is enforced inside the guest via cgroup v2
  `memory.max` (~1 GB for `memoryGB: 1`) and excess allocation is OOM-killed (`oom_kill >= 1`).
- **SFTP (`files.read`) vs guest mounts:** Railway's SFTP server resolves paths under
  `/writeable/merged` on the VM's root block device, outside the guest's per-exec mount view. A tmpfs
  mounted at runtime on `/run/qaas/out` is invisible to `files.read`; `/run/qaas/out` must stay on
  the root filesystem (bounded by `QAAS_MAX_ARTIFACT_BYTES` + `prlimit --fsize`).
- **Probe tooling in slim images:** `debian:bookworm-slim` and `python:3.11-slim` ship neither
  `curl`/`wget` nor `iptables` (Railway injects `/usr/local/bin/nft`). Egress probes use `python3`
  (`urllib`/`socket`) plus `nft`, `unshare`, and `mount` so denials never false-pass on
  `command not found` (`rc=127`).
- **PRIVATE mode DNS & approved private targets:** `PRIVATE` sandboxes resolve `*.railway.internal`
  via `nameserver fd12::10` (IPv6 ULA, on `eth0`), and Railway's private fabric routes to deployed
  services rather than peer sandbox `eth0` IPs. `bootstrap-runner.sh` resolves
  `QAAS_BOOTSTRAP_ALLOW_TCP` as trusted root **before** applying `nft -f`, stages `ip host` pins via
  the root-owned `hosts.staged` bind mount over `/etc/hosts` (works on first and Nth bootstrap without
  touching read-only `/etc`), verifies `getent ahostsv4` before `nft -f`, and then inserts the
  resolved `(ip, port)` tuples idempotently into `allowed_tcp_v4` after `nft -f`. When
  `SPIKE_PRIVATE_TARGET_HOST` is set, `SPIKE_UNAPPROVED_PRIVATE_TARGET` must point to a **different,
  unapproved** `(host, port)` destination (an approved tuple is allowed by definition and would fail
  `UNAPPROVED_PRIVATE_PEER=DENIED` if given as its own unapproved target). With `preservePlatformAgent`,
  the `meta skuid 0` rule precedes the IPv6 ULA reject so `rlwy-init` DNS/control stays healthy.
- **Representative browser image (`SPIKE-11`):** `mcr.microsoft.com/playwright:v1.49.1-noble` ships
  browser binaries (`/ms-playwright/chromium-*/chrome-linux/chrome`) without the `playwright` npm
  package on Node's resolution path. The probe drives the pinned Chromium binary directly
  (`--headless --no-sandbox --disable-dev-shm-usage --virtual-time-budget=1000 --dump-dom`) against a
  synthetic `/tmp/pw-probe.html` page and asserts both `<title>synthetic-ok</title>` and JS-rendered
  `pw-js-42` (Chromium's inner sandbox is disabled because `max_user_namespaces=0` and
  `no_new_privs=1` already confine it inside the disposable microVM).
- **Explicit `ExecHandle.kill()` semantics & deterministic OOM probing (`SPIKE-04`):**
  `railway@3.22.1`'s `handle.kill(signal)` sends a **single** signal with no automatic KILL
  escalation; calling it right after `sessionName` can race process `exec` and let the command run
  to natural completion. Callers must gate on payload readiness and escalate TERM→KILL after a grace
  period (or rely on `run-bounded.sh` / `timeoutSec`).
  Railway's Cloud Hypervisor microVMs boot with ~467 MiB RAM and **demand-driven `virtio_mem`
  hotplug** (~256 MiB per ~500ms under load) plus 256 MiB of **zram swap**, while Railway manages
  cgroup `memory.high` (~93% of plugged RAM, or `7/8 × memory.max` once RAM exceeds `memory.max`).
  An unpinned anonymous allocator (even with 4 KiB page touching) can cross `memory.high` while
  `virtio_mem` is still plugging RAM and get trapped in >30–40s of `memory.high` reclaim + zram
  swap thrashing until `tcp-proxy` drops the session (`raw.exitCode=-1`, no fresh result). Pacing
  allocation does not help (it settles into a `memory.high` swap live-lock). Instead, `SPIKE-04`
  passes trusted `QAAS_RUNNER_MEMLOCK_BYTES=1073741824` (validated `1..1073741824`, applied by root
  `bootstrap-runner.sh` via `prlimit --memlock` before `seccomp-exec`/`setpriv`, still hard-capped
  by cgroup `memory.max`) and calls `mlockall(MCL_CURRENT|MCL_FUTURE)` (failing closed on error).
  Unevictable pages cannot be swapped to zram, so reclaim immediately reports `all_unreclaimable`
  and the OOM killer terminates the payload in <1s (`exitCode=137`, `timedOut=false`,
  `memory.events oom_kill >= 1`). Every `SPIKE-04` assertion predicate is unchanged.
- **Durable-session detach/reattach (`SPIKE-09`):** detaching immediately after `sessionName` can
  race server-side session registration (`sessions()` listing / log replay). The probe waits for
  the first `tick-1` stdout chunk before `detach()` and polls `sessions()` (up to ~10s) for the
  session to be listed before reattaching, then asserts unchanged full replay (`tick-1` and `tick-8`
  present, `exitCode === 0`) and ephemeral `sessionName` rejection.
- **Asynchronous destroy (`SPIKE-12`):** `Sandbox.destroy()` resolves when the GraphQL mutation is
  accepted; `Sandbox.connect(id)` can still report `DESTROYING` immediately afterward.
  `waitForSandboxDestroyed()` polls (bounded 15s, failing closed on any other status or error) until
  `DESTROYED` or `SandboxNotFoundError`.

## Hardened exec & broker security contract

- **Untrusted code always runs as `uid=10001`, never raw `sandbox.exec()`:** raw Railway
  `sandbox.exec()` executes as `uid=0` (root) on the microVM and matches `meta skuid 0 oifname "eth0"`
  when `preservePlatformAgent` is enabled (bypassing IPv6 ULA, control-plane, and private denies).
  Untrusted payloads must only be launched through `execHardened` / `bootstrap-runner.sh` (and
  PRD-004's broker must use `setpriv` `uid=10001` + `no_new_privs` + empty bounding caps). Even with
  pinned `/etc/hosts` entries, only the current exec's `QAAS_BOOTSTRAP_ALLOW_TCP` tuples (plus base
  `allowedTcp` tuples) survive `nft -f`, so an allow pin from an earlier exec cannot be reached from
  a later exec that did not request it.
- **Per-exec result freshness (`execHardened` fails closed on stale artifacts):** each `execHardened`
  call generates a fresh `QAAS_EXEC_ID` (`randomUUID()`) and sets
  `QAAS_RESULT_PATH=/run/qaas/out/result-<QAAS_EXEC_ID>.json` (forced after `opts.env` and
  `opts.exec.env` so callers cannot override them). `bootstrap-runner.sh` writes `"execId"` into
  `/run/qaas/isolation.json` immediately before `exec setpriv` privilege drop; `run-bounded.sh`
  **atomically** publishes `"execId"` into `QAAS_RESULT_PATH` (via `${RESULT_PATH}.tmp.$$` + `mv -f`)
  after the payload finishes so readers never observe partial JSON. After `sandbox.exec` returns,
  `execHardened` requires **both** a readable result JSON at that unique path with `result.execId === execId`
  and numeric `result.exitCode` **and** `isolation.json` with `isolation.execId === execId`. It throws a
  descriptive error (including `raw.exitCode`, `raw.timedOut`, and stderr tail) on missing files,
  invalid JSON, missing/mismatched `execId`, non-numeric `exitCode`, bootstrap exit `78`/`2`, or any
  session loss — explicitly distinguishing **bootstrap failed before privilege drop** (stale/missing
  `isolation.execId`) from **bootstrap completed but session ended before `run-bounded.sh` finalized
  `result.json`** (matching `isolation.execId`, e.g. `tcp-proxy` `raw.exitCode=-1`), or any
  other pre-`run-bounded.sh` failure — it **never** falls back to a stale default `result.json`
  reporting `exitCode: 0`. Payload runs that genuinely reach `run-bounded.sh` and exit non-zero
  (e.g. `exit 42`, timeout `124`/`137`, OOM `137`) have fresh matching `result.json` and return normally
  with that `exitCode`. `stdout.captured`, `stderr.captured`, `stdout.full`, and `stderr.full` keep their
  existing `/run/qaas/out/` paths (read only after freshness verification; `SPIKE-10` continues to read
  `/run/qaas/out/stdout.full` directly). Per-exec `result-<uuid>.json` files are removed after reading
  (best effort via `files.remove`); `run-bounded.sh` startup also removes its own
  `QAAS_RESULT_PATH`, legacy `result.json`, and prior shared `stdout.captured`/`stderr.captured` before
  spawning the payload so an early pre-supervisor failure cannot leave fresh-looking artifacts.
- **Disk caps are per-file, not aggregate:** `prlimit --fsize=$QAAS_MAX_ARTIFACT_BYTES` bounds each
  individual file created by the payload, but `/run/qaas/out` and `/tmp` live on root ext4 — a payload
  can write many `<= MAX_ARTIFACT_BYTES` files until rootfs ENOSPC. PRD-004's broker must enforce
  per-exec output cleanup and/or aggregate disk quotas. FIFOs and head buffers stay on the bounded
  (`QAAS_ARTIFACT_FS_MAX_MB`, default 64 MiB) `nosuid,nodev` scratch tmpfs mounted `0700`.
- **Reserved `QAAS_*` control environment:** `execHardened` `opts.env` is trusted broker control input
  (used for `QAAS_BOOTSTRAP_ALLOW_TCP`, `QAAS_READONLY_PATHS`, etc.) merged over `qaasEnv` — variables
  such as `QAAS_RUNNER_UID`, `QAAS_ALLOW_UNRESTRICTED_USERNS`, `QAAS_SECCOMP_ALLOW_USERNS`,
  `QAAS_ALLOW_ROOT_UID_SWEEP`, `QAAS_READONLY_PATHS`, and `QAAS_RUNNER_MEMLOCK_BYTES` alter security
  or resource-limit behavior (both `opts.env` and `opts.exec.env` are trusted control input). Brokers must never
  pass untrusted RunSpec env straight into `opts.env`: allowlist task keys (e.g. `QAAS_TASK_*`) and
  strip reserved `QAAS_*` control variables first. `QAAS_EXEC_ID` and `QAAS_RESULT_PATH` are always
  forced last by `execHardened`.

## Safety boundary

The suite never deploys services and refuses to target the protected `coglabs` production
environment (`a5695c0b-a63c-4b7b-bbae-b5c5e979e70f`, web service
`85410636-4536-4368-a968-c1c171ca579a`, baseline deployment
`51b00279-b6f8-407f-9d59-3282afbda4e7`). It records read-only production deployment health before
and after live runs, inventories pre-existing sandboxes, and only destroys sandboxes created by
the current run ID. Exhaustive orphan checks combine `Sandbox.list()` with a paginated GraphQL
`sandboxes` query (which fails closed if it exceeds 100 pages) because `railway@3.22.1`'s
`Sandbox.list()` fetches a single page only.
