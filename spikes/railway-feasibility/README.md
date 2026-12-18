# Railway Feasibility Spike (`spikes/railway-feasibility`)

Self-contained Node.js 22+ / TypeScript probe suite pinned to `railway@3.22.1` for
GitHub Issue `shand-j/q2#16` (`RAILWAY-SPIKE`), plus a local Docker network-namespace /
`nftables` / seccomp / privilege-drop proof harness.

## Layout

- `runner/egress.nft.template` — VM-level `inet qaas_egress` default-deny ruleset template using
  concatenated `(ip, proto, port)` sets (`ipv4_addr . inet_service` / `ipv6_addr . inet_service`).
  Atomic `add table` + `delete table` replace; cloud metadata denies come first; when
  `preservePlatformAgent` is set (Railway live runs), a root-only (`meta skuid 0`) exemption for
  Railway's `rlwy-init` health/control probes and `fd12::10` host services follows; Railway
  control-plane denies then precede explicit destination tuples; explicit tuples precede
  RFC1918/loopback denies; IPv6 is default-denied unless explicitly allowed; `ct state
  established,related` sits after all destination denies. Every rule carries packet/byte counters;
  `log prefix` is optional and auto-detected at boot.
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
  optionally resolves `QAAS_BOOTSTRAP_ALLOW_TCP` private targets as root, remounts `/etc`, `/usr`,
  `/bin`, `/sbin`, `/lib`, `/lib64` read-only (`--rbind` so `/etc/hosts` and `/etc/resolv.conf`
  submounts stay visible), keeps `/run/qaas/out` on the root filesystem (visible to Railway's
  host-side SFTP `/writeable/merged`) with a size-capped `/run/qaas/scratch` tmpfs for FIFOs/head
  buffers, and drops to `uid=10001` via `setpriv --no-new-privs --inh-caps=-all --ambient-caps=-all
  --bounding-set=-all`.
- `runner/run-bounded.sh` — POSIX-sh exec supervisor: process-group `timeout` (TERM, then KILL after
  `QAAS_KILL_AFTER_SEC`) with an explicit deadline sentinel so `timedOut=true` only on actual
  deadline expiry (cgroup OOM SIGKILL `137` is `timedOut=false`), per-file payload size cap via
  `prlimit --fsize=$QAAS_MAX_ARTIFACT_BYTES`, `TERM`/`INT`/`HUP`/`EXIT` traps forwarding signals and
  escalating to KILL, `/proc`-based runner-UID reaper that kills `setsid`/daemonized grandchildren on
  cancel, timeout, and normal exit before waiting on stdio FIFOs (no inherited-pipe stall; spares
  supervisor, ancestors, readers, escalator, watchdog, PID 1, and pre-existing same-UID processes),
  concurrent bounded pipes (no SIGPIPE, no >64 KiB pipe deadlock), disk-bounded artifact capture
  (ENOSPC-safe `result.json`), actual captured byte counts, exact exit-code preservation, and
  optional `QAAS_READY_FILE` notification once traps are armed and the payload is spawned (assumes
  one active `run-bounded.sh` per `uid=10001` at a time; concurrent same-UID execs require per-exec
  cgroups).
- `src/cli.ts` + `src/suite-status.ts` — `preflight`, `probe`, and `list-checks` commands emitting
  machine-readable JSON keyed by `SPIKE-01`..`SPIKE-12` and mapped to `AT-002-01` / `AT-004-01..05`.
- `local/` — Docker proof harness (`--cap-add=NET_ADMIN --cap-add=SYS_ADMIN` on disposable
  containers, multi-stage build compiling `seccomp-exec`) with committed evidence in `local/evidence/`.

## Usage

```bash
npm ci
npm run typecheck
npm test                 # 17 unit tests (policy, tuples, counters-only fallback, platform-agent rule, hypervisor CPU cap, egress script, helpers, 9.9 MB scrollback bytes, x32 seccomp, async destroy polling, PARTIAL, pagination, supervisor + scratch/fsize + setsid)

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
# Optional approved private target + precompiled static seccomp-exec upload:
# export SPIKE_PRIVATE_TARGET_HOST="approved-target.railway.internal:8080"
# export SPIKE_SECCOMP_EXEC_PATH="/path/to/seccomp-exec"
npm run probe -- --json results/live-report.json
```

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
  `skuid=0`; cloud metadata denies still precede the exemption.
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
  `QAAS_BOOTSTRAP_ALLOW_TCP` as trusted root **before** applying `policy drop`, then inserts the
  resolved `(ip, port)` tuples idempotently and pins `/etc/hosts`. With `preservePlatformAgent`,
  the `meta skuid 0` rule precedes the IPv6 ULA reject so `rlwy-init` DNS/control stays healthy.
- **Representative browser image (`SPIKE-11`):** `mcr.microsoft.com/playwright:v1.49.1-noble` ships
  browser binaries (`/ms-playwright/chromium-*/chrome-linux/chrome`) without the `playwright` npm
  package on Node's resolution path. The probe drives the pinned Chromium binary directly
  (`--headless --no-sandbox --disable-dev-shm-usage --virtual-time-budget=1000 --dump-dom`) against a
  synthetic `/tmp/pw-probe.html` page and asserts both `<title>synthetic-ok</title>` and JS-rendered
  `pw-js-42` (Chromium's inner sandbox is disabled because `max_user_namespaces=0` and
  `no_new_privs=1` already confine it inside the disposable microVM).
- **Explicit `ExecHandle.kill()` semantics & OOM probing:** `railway@3.22.1`'s `handle.kill(signal)`
  sends a **single** signal with no automatic KILL escalation; calling it right after `sessionName`
  can race process `exec` and let the command run to natural completion. Callers must gate on
  payload readiness and escalate TERM→KILL after a grace period (or rely on `run-bounded.sh` /
  `timeoutSec`). Likewise, lazy `bytearray(64MB)` `mmap` allocations stall in kernel reclaim under
  host CPU throttling; `SPIKE-04` touches every 4 KiB page so cgroup `memory.max` triggers
  `oom_kill >= 1` deterministically in ~4s.
- **Asynchronous destroy (`SPIKE-12`):** `Sandbox.destroy()` resolves when the GraphQL mutation is
  accepted; `Sandbox.connect(id)` can still report `DESTROYING` immediately afterward.
  `waitForSandboxDestroyed()` polls (bounded 15s, failing closed on any other status or error) until
  `DESTROYED` or `SandboxNotFoundError`.

## Safety boundary

The suite never deploys services and refuses to target the protected `coglabs` production
environment (`a5695c0b-a63c-4b7b-bbae-b5c5e979e70f`, web service
`85410636-4536-4368-a968-c1c171ca579a`, baseline deployment
`51b00279-b6f8-407f-9d59-3282afbda4e7`). It records read-only production deployment health before
and after live runs, inventories pre-existing sandboxes, and only destroys sandboxes created by
the current run ID. Exhaustive orphan checks combine `Sandbox.list()` with a paginated GraphQL
`sandboxes` query (which fails closed if it exceeds 100 pages) because `railway@3.22.1`'s
`Sandbox.list()` fetches a single page only.
