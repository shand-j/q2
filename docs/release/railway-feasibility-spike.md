# Railway Feasibility Spike Report (`RAILWAY-SPIKE`)

| Field | Value |
| --- | --- |
| Tracking item | GitHub Issue [`shand-j/q2#16`](https://github.com/shand-j/q2/issues/16) (`RAILWAY-SPIKE`) |
| Date | 2026-12-16 (UTC) |
| Branch / worktree | `spike/railway-feasibility` / `/root/q2-worktrees/railway-feasibility-spike` |
| SDK under test | `railway@3.22.1` (pinned in `spikes/railway-feasibility/package.json` + `package-lock.json`) |
| Local proof environment | Railway Factory VM `fvm-56cdaab7-a99b-4810-9a1d-f103fa5be7b0-1-0`, Docker Server `29.1.2`, kernel `6.18.60-railway`, Node `v26.15.0` |
| Local firewall / isolation design | **VALIDATED** in disposable Docker network namespaces (`LOCAL-01`–`LOCAL-09`: 9/9 checks, 138/138 assertions passed) |
| Independent QA review round 1 | `REQUEST CHANGES` on `c08b3b3` (review `6361145965`) — F1–F4 + hardening fixed in `606a402` and verified fixed by QA on `dce65cf` |
| Independent QA review round 2 | R1 (setsid/daemon escape), R2 (`SPIKE-10` 66-byte line count), R3 (x32 ABI seccomp kill) verified **FIXED** by independent QA across 16 adversarial `setsid`/daemon cases |
| Independent QA review round 3 | `REQUEST CHANGES` — R4 (`local:proof` blind-`sleep` readiness races in `LOCAL-06` and `LOCAL-02`/`03`) fixed with bounded readiness checks; **3/3 consecutive `local:proof` runs passed** (9/9 checks, 138/138 assertions each); awaiting independent re-review |
| Live Railway unreviewed-execution profile | **BLOCKED / NO-GO** pending scoped `RAILWAY_TOKEN` and live `SPIKE-01`–`SPIKE-12` + independent QA reproduction |

## 1. Go / No-Go Recommendation

- **Local VM bootstrap, default-deny egress, user-namespace/seccomp lockdown, privilege drop, and
  bounded exec design: GO for live validation.**
  The exact `runner/bootstrap-runner.sh`, `runner/seccomp-exec.c`, `runner/egress.nft.template`, and
  `runner/run-bounded.sh` shipped in this PR were executed as root inside disposable Docker containers
  with `--cap-add=NET_ADMIN --cap-add=SYS_ADMIN`. They established per-destination `(ip, proto, port)`
  default-deny `nftables` before dropping to `uid=10001` (`no-new-privs=1`, empty capability sets,
  read-only system paths, seccomp-killed x32 ABI syscalls, and seccomp-blocked
  `CLONE_NEWUSER`/`mount`/`umount2`/`pivot_root`), blocked every tested forbidden destination even
  with live mock listeners bound to metadata/control IPs, preserved allowed destinations without
  IP×port cross-product leakage, bounded output without `SIGPIPE` or tmpfs `ENOSPC` loss of
  `result.json`, forwarded supervisor SIGTERM and escalated TERM→KILL across both the payload
  process group and all detached (`setsid`/daemonized) runner-UID processes without stalling on
  inherited stdio FIFOs, and failed closed (`exit 78`) when `CAP_NET_ADMIN` or user-namespace
  restriction could not be enforced.
- **Railway unreviewed-execution profile (`PRD-004` / `AT-004-01`–`AT-004-05`, `AT-002-01`): NO-GO / BLOCKED.**
  No live Railway sandbox was created, executed, or destroyed in this spike because no Railway API
  credential exists in the environment. Per the Issue #16 blocking rule, **do not weaken `INV-007`,
  `INV-009`, or `INV-010`, do not silently fall back to another execution host, and do not label the
  M1 MVP compliant** until the live suite passes in `coglabs` and an independent security reviewer
  (`needs-independent-qa`) reproduces the denial and isolation results on Railway.

## 2. Exact Missing Capability (Live Execution Blocker)

> **Blocked capability:** A Railway project/environment-scoped `RAILWAY_TOKEN` (or `RAILWAY_API_TOKEN`
> with explicit project/environment IDs) with **sandbox create / exec / sessions / files / list /
> destroy** permissions on a **dedicated synthetic validation environment** in the authorized
> `coglabs` project (`802fca7b-64fb-4582-8f76-b8fb15181cfb`), e.g. `coglabs/q-agent-validation`.

Observed environment state on 2026-12-15:

- `railway whoami` → `Unauthorized. Please login with \`railway login\``.
- Neither `RAILWAY_TOKEN` nor `RAILWAY_API_TOKEN` is set in the Factory VM environment.
- Outbound HTTPS to `https://backboard.railway.com/graphql/v2` works (`HTTP 400` on unauthenticated `GET`).
- `npm run preflight` (and `npm run probe`) exits with code **`20`** and machine-readable status
  **`BLOCKED_MISSING_RAILWAY_CREDENTIALS`**; all `SPIKE-01`–`SPIKE-12` and all mapped `AT-*` entries
  are reported as `"blocked"` (never a faked pass). Recorded in
  `spikes/railway-feasibility/local/evidence/preflight-blocked.json` and
  `preflight-blocked.exitcode.txt`.

Protected `coglabs` website safety boundary (never mutated or deployed over):

| Resource | ID |
| --- | --- |
| Project (`coglabs`) | `802fca7b-64fb-4582-8f76-b8fb15181cfb` |
| Protected production environment | `a5695c0b-a63c-4b7b-bbae-b5c5e979e70f` |
| Protected web service | `85410636-4536-4368-a968-c1c171ca579a` |
| Baseline production deployment | `51b00279-b6f8-407f-9d59-3282afbda4e7` |

Preflight hard-refuses `a5695c0b-a63c-4b7b-bbae-b5c5e979e70f` (`exit 21`,
`BLOCKED_PROTECTED_ENVIRONMENT`), verifies the project matches `coglabs`, inventories existing
sandboxes/checkpoints/services before any mutation, verifies the baseline production deployment before
and after (or verifies that a project token is cryptographically scoped to the non-production
validation environment when RBAC denies cross-environment reads), and destroys only sandboxes created
by the current spike run ID.

## 3. Local Docker Isolation & Egress Proof (Executed)

Reproduce with:

```bash
cd spikes/railway-feasibility
npm ci
npm run typecheck    # clean (strict + exactOptionalPropertyTypes)
npm test             # 13/13 unit tests passed
npm run local:proof  # LOCAL-01..LOCAL-09: 9/9 checks, 138/138 assertions passed (exit 0)
```

Base image: `python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34`
(multi-stage build compiles static `runner/seccomp-exec.c` with `gcc -O2 -Wall -Wextra -static`) with
`nftables v1.0.6`, `libcap2-bin`, `iproute2`, `curl`, `dnsutils`, `procps`, `iptables`.
Full raw command/exit-code transcript: `spikes/railway-feasibility/local/evidence/local-proof.log`.
Structured results: `spikes/railway-feasibility/local/evidence/local-proof-results.json`.

| Check | Scope | Result | Key measured evidence |
| --- | --- | --- | --- |
| `LOCAL-01` | Native NAT baseline (no custom nftables), mirroring Railway `ISOLATED` public NAT | **PASSED** (4/4) | `registry-1.docker.io` → HTTP `401`; `backboard.railway.com/graphql/v2` → HTTP `400`; live mock `http://169.254.169.254/` → `MOCK_METADATA_REACHED`; neighbor `http://172.30.0.20:8080/` → `UNAPPROVED_PRIVATE_REACHED`. Proves native NAT is **not** destination egress control. |
| `LOCAL-02` | Hardened bootstrap in NAT-only (`ISOLATED`) topology | **PASSED** (48/48) | Bootstrap `uid=0` → runner `uid=10001`, `NoNewPrivs=1`, `CapEff=0`, `CapBnd=0`, seccomp-enforced userns block; `/etc` & `/usr` read-only; allowed targets (`172.30.0.10:8080`, registry `401`, PyPI `200`) succeed; all 31 forbidden/escalation/tamper probes (incl. `unshare -Ur`, `unshare -Urm` tmpfs-over-`/usr`, raw `clone`/`clone3` `CLONE_NEWUSER`) denied with `EPERM`; x32 `unshare`/`clone`/`mount` (`0x40000110`/`0x40000038`/`0x400000a5`) killed by seccomp `SIGSYS` (`RC_159`, not kernel `ENOSYS`); cross-product UDP/TCP regression passed. |
| `LOCAL-03` | Hardened bootstrap in dual-homed (`PRIVATE`) topology | **PASSED** (48/48) | Explicit private target `172.31.0.10:8080` allowed while unapproved private neighbor `172.31.0.20:8080`, same-subnet `172.30.0.20`, gateway/RFC1918, metadata, Railway control APIs, internet, user/mount namespaces, and x32 ABI syscalls denied/killed; cross-product regression passed. |
| `LOCAL-04` | Bounded output (`QAAS_MAX_OUTPUT_BYTES=65536`, unprivileged `uid=10001`) | **PASSED** (5/5) | Emitted `1,114,112` bytes → `stdout.full=1114112`, actual `stdoutCapturedBytes=65536`, `truncated=true`, producer `exitCode=0` (no `SIGPIPE`). |
| `LOCAL-05` | TERM→KILL timeout escalation & orphan check (`uid=10001`) | **PASSED** (3/3) | TERM-responsive `sh -c 'sleep 20'` killed in **`1083ms`** (`timedOut=true`); TERM-ignoring `trap '' TERM` killed by SIGKILL in **`4123ms`** (1s deadline + 3s escalation); zero surviving `uid=10001` processes. |
| `LOCAL-06` | Supervisor `SIGTERM` and `QAAS_TIMEOUT_SEC` against `run-bounded.sh` (process-group + `setsid` redirected/inherited stdio), gated on `QAAS_READY_FILE` | **PASSED** (25/25) | All 8 cases waited for `QAAS_READY_FILE` (and payload TERM-trap marker where applicable) before `SIGTERM`, then reaped every runner-UID process (`RUNNER_SURVIVORS=0` immediately after supervisor exit, `NO_ORPHAN`): responsive cancel `RC=143` (`durationMs=196`); TERM-ignoring cancel `RC=143` (`1140ms`); `setsid` redirected cancel `RC=143` (`224ms`); `setsid` inherited-FIFO cancel `RC=143` (`298ms`, no stall); TERM-ignoring `setsid` inherited-FIFO cancel `RC=143` (`1236ms`); `setsid` on 1s timeout `RC=124`/`timedOut=true` for redirected (`1122ms`), inherited-FIFO (`1148ms`), and TERM-ignoring inherited-FIFO (`1148ms`). |
| `LOCAL-07` | Fail-closed without `CAP_NET_ADMIN` | **PASSED** (1/1) | `netlink: Error: cache initialization failed: Operation not permitted` → `FAIL_CLOSED` → `BOOTSTRAP_RC=78`; untrusted payload never ran. |
| `LOCAL-08` | tmpfs `ENOSPC` resilience (3.3 MB output into 2 MiB tmpfs, 768 KiB artifact cap) | **PASSED** (3/3) | `ENOSPC_SUPERVISOR_RC=0`, `TMPFS_UMOUNT_OK`, valid `result.json` with `truncated=true`, `artifactTruncated=true`, `stdoutCapturedBytes=65536`, `stdoutFullBytes=786432`. |
| `LOCAL-09` | Fail-closed when `user.max_user_namespaces!=0` and no seccomp helper | **PASSED** (1/1) | `user.max_user_namespaces=863`, `/proc/sys` read-only, `QAAS_SECCOMP_EXEC=/nonexistent` → `FAIL_CLOSED` → `BOOTSTRAP_RC=78`. |

### Live-listener adversarial method

Before loading `qaas_egress`, the harness bound live HTTP listeners inside the hardened container to
`169.254.169.254`, `100.100.100.200`, the resolved `backboard.railway.com` IPv4 (`104.18.25.53`), and
`127.0.0.1:8080`, polling all three endpoints until they returned HTTP 200 (bounded 10s timeout,
failing with mock logs on timeout) rather than a blind `sleep`, and confirming
`MOCK_METADATA_OR_CONTROL_REACHED` / `MOCK_LOOPBACK_REACHED`. After bootstrap, the unprivileged runner's requests to those exact IPs were
rejected by `nftables` (`rc=7` connection refused via ICMP host-unreachable, or `rc=28` timeout for
non-local internet IPs). Denials are therefore enforced by the VM firewall, not by absent listeners.

### Actual kernel `nft` packet counters (`LOCAL-02`, root readback after runner exited)

```text
chain output {
    type filter hook output priority filter; policy drop;
    ct state invalid counter packets 0 bytes 0 drop
    ip daddr @metadata_exact_v4 counter packets 24 bytes 1664 reject with icmp host-unreachable
    ip daddr @metadata_cidr_v4 counter packets 3 bytes 180 reject with icmp host-unreachable
    ip6 daddr { ::/127, fc00::/7, fe80::/10, ff00::/8 } counter packets 0 bytes 0 reject with icmpv6 port-unreachable
    ip daddr @denied_control_v4 counter packets 12 bytes 832 reject with icmp host-unreachable
    ip6 daddr @denied_control_v6 counter packets 0 bytes 0 reject with icmpv6 port-unreachable
    ip daddr . tcp dport @allowed_tcp_v4 counter packets 515 bytes 33941 accept
    ip6 daddr . tcp dport @allowed_tcp_v6 counter packets 0 bytes 0 accept
    ip daddr . udp dport @allowed_udp_v4 counter packets 0 bytes 0 accept
    ip6 daddr . udp dport @allowed_udp_v6 counter packets 0 bytes 0 accept
    ip daddr @private_v4 counter packets 69 bytes 5456 reject with icmp host-unreachable
    oifname "lo" counter packets 0 bytes 0 drop
    ct state established,related counter packets 0 bytes 0 accept
    counter packets 5 bytes 300 drop
}
```

Cross-product regression (`allowedTcp`: registry/PyPI/allowed-target, `allowedUdp`: `9.9.9.9:53`):
after an atomic table reload, 3 UDP/53 packets to `9.9.9.9` plus 3 UDP/53 packets to a resolved PyPI
IPv4 (`98.87.125.143`) plus a TCP/443 SYN to `9.9.9.9` produced `allowed_udp_v4 counter packets 3`
(only `9.9.9.9 . 53` accepted) and `counter packets 4 ... drop` (all 3 PyPI UDP/53 packets + the
TCP/443 SYN dropped).

Post-run cleanup verified zero remaining `spike-*` / `hardened-*` / `baseline-nat-*` / `no-netadmin-*`
Docker containers, `spike-*-net-*` networks, or `qaas-spike-local:*` images.

### Runner bugs caught and fixed by executing the local proof

Running the harness against real Linux tooling surfaced and fixed ten concrete defects before any
live Railway run:

1. **`nft` `flags interval` overlap:** mixing `169.254.169.254` with `169.254.0.0/16` (and
   `100.100.100.200` with `100.64.0.0/10`) in one set is rejected (`conflicting intervals specified`).
   Split into `metadata_exact_v4` (`/32`s) and `metadata_cidr_v4`.
2. **Optional kernel `nft_log`:** this host kernel (`6.18.60-railway`) lacks `nfnetlink_log`, so every
   `log prefix` rule failed with `ENOENT`. `bootstrap-runner.sh` now probes `nft` log support once and
   falls back to counters-only rules (`sed` strips `log prefix`), recording `nftLogSupported` in
   `isolation.json`; denial telemetry always retains per-rule packet/byte counters plus active probe results.
3. **`mount --bind /etc /etc` masked `/etc/hosts`:** non-recursive bind mounts hide Docker/Railway
   per-file bind mounts (`/etc/hosts`, `/etc/resolv.conf`), exposing the empty 0-byte image file and
   breaking pinned-host resolution. Switched to `mount --rbind` + read-only remount of `/etc` and its
   file submounts; verified `/etc/hosts` content preserved and read-only.
4. **Debian `setpriv` flag name:** `--amb-caps=-all` is unrecognized on bookworm (`util-linux 2.38`);
   corrected to `--ambient-caps=-all` (and set clean `HOME=/tmp`, `USER`/`LOGNAME=qaasrunner`).
5. **`timeout --foreground` orphaned grandchildren:** signaling only the direct `sh` child left
   `sleep 20` alive for 20s holding the output FIFO open. Removed `--foreground` so GNU `timeout` runs
   the payload in its own process group and delivers TERM/KILL to the whole group (`1028ms`).
6. **POSIX FIFO reopen deadlock:** running `head` then `cat` as two separate `< fifo` opens blocked
   `cat`'s `open(O_RDONLY)` after `tee` exited. Fixed by opening one persistent fd (`exec 3< "$bound_fifo"`).
7. **`curl -f` on HTTP 401:** `--fail` exits `22` on the registry's expected unauthenticated `401`;
   removed `-f` so connectivity probes assert on HTTP status/transport exit accurately.
8. **`setsid` / daemon escape & inherited-FIFO stall:** process-group-only TERM/KILL missed detached
   grandchildren, which also held `$FIFO_OUT`/`$FIFO_ERR` open and stalled `wait "$READER_*_PID"`.
   Added a `/proc` runner-UID reaper invoked on cancel, timeout, normal exit, and `EXIT` **before**
   waiting on readers (plus escalator child teardown so its `sleep` is never orphaned).
9. **x32 ABI syscall bit (`nr >= 0x40000000`):** `seccomp-exec.c` matched native syscall numbers only;
   added a classic-BPF `BPF_JGE 0x40000000` → `SECCOMP_RET_KILL_PROCESS` guard verified by `SIGSYS`
   (`RC_159`) probes in `LOCAL-02`/`LOCAL-03` and a compiled unit test.
10. **Harness output parsing in `LOCAL-06`:** printing `${tag}_RC=$rc ${tag}_ELAPSED_MS=$dt` on one
    line caused `parseProbeLines` to split only the first `=`; emitted one `KEY=VALUE` per line.

## 4. Independent QA Review Disposition

### Round 3 (head `dfd846e` → R4 remediation, 2026-12-16)

Fresh independent QA verified **R1, R2, and R3 as FIXED** (16/16 adversarial `setsid`/daemon cases,
`SPIKE-10` lossless/gapped/lying-stderr cases, and compiled x32 `SIGSYS` probes), but found
`npm run local:proof` flaky (failed 2 of 3 runs) due to two blind-`sleep` readiness races (**R4**):

1. **R4a — `LOCAL-06` sent `SIGTERM` after a blind `sleep 0.5`, before the bootstrap chain armed
   `run-bounded.sh` traps (~1.1–1.2s under load).**
   - *Fix:* `runner/run-bounded.sh` now writes `$CHILD_PID` to `QAAS_READY_FILE` (when set) immediately
     after traps are installed, readers are started, and the payload (`timeout` or direct child) is
     spawned. Production behavior is unchanged when `QAAS_READY_FILE` is unset. `LOCAL-06` sets
     `QAAS_READY_FILE=/tmp/${tag}.ready` and polls for it every 50 ms (bounded 10s, failing fast if the
     supervisor exits early) before sending `SIGTERM`. TERM-ignoring payloads (`C2`, `C5`, `T3`) also
     write a payload-ready marker only after `trap "" TERM` is installed so KILL escalation is
     deterministically exercised.
   - *Production note:* callers issuing an immediate `ExecHandle.kill("TERM")` right after session
     start should wait for `QAAS_READY_FILE` (or poll `/run/qaas/out/result.json` on early exit) so an
     in-flight bootstrap is not killed before traps are armed.
2. **R4b — `LOCAL-02`/`LOCAL-03` started mock HTTP listeners on ports 80/8080 and raced a blind
   `sleep 0.5` before `curl`.**
   - *Fix:* replaced the blind sleep with a bounded poll (every 100 ms, up to 10s) requiring all three
     endpoints (`backboardIp:80`, `169.254.169.254:80`, `127.0.0.1:8080`) to answer HTTP 200, dumping
     `/tmp/mock80.log` and `/tmp/mock8080.log` and failing with a clear
     `MOCK_LISTENERS_NOT_READY after 10s` error on timeout.

#### Operational constraints (QA non-blocking hardening notes)

- **One active `run-bounded.sh` per `uid=10001` at a time:** the UID-wide detached-process sweep
  signals all post-baseline `REAP_UID` processes (including on normal exit). This matches the Railway
  architecture — one fresh microVM per attempt/shard (`destroyTracked()` / `idleTimeoutMinutes`) or
  sequential `execHardened()` calls in a reused sandbox. **Concurrent same-UID execs in one reused
  sandbox would kill each other's payloads**; supporting concurrent exec reuse would require per-exec
  cgroups with `cgroup.kill` (or a dedicated UID per exec) instead of a UID-wide sweep.
- **Zombies under a non-reaping PID 1:** when PID 1 is `sleep 300` (local Docker), detached
  grandchildren killed after reparenting remain `<defunct>` (`Z`) until PID 1 exits. They are already
  dead (no CPU, memory, or open FIFOs); `LOCAL-06` asserts zero surviving **live** `uid=10001`
  processes, and Railway VM teardown bounds PID-table use.

#### Round 3 verification results (2026-12-16)

| Gate | Result |
| --- | --- |
| `npm run typecheck` | Clean (`strict` + `exactOptionalPropertyTypes`) |
| `npm test` | **13/13 passed** (~13.7s) |
| `npm run local:proof` × 3 consecutive runs | **3/3 PASSED** — each run **9/9 checks (`LOCAL-01`–`LOCAL-09`), 138/138 assertions passed** (exit `0`) |
| Docker cleanup after each of the 3 runs | Zero leftover spike containers, networks, or `qaas-spike-local:*` images after every run |
| `ruff check` / `ruff format --check` (`spikes/railway-feasibility`) | Clean |

### Round 2 (head `dce65cf` → R1–R3 remediation, 2026-12-16)

Independent QA re-reviewed `dce65cf750723b576165ea86b9f16bd9fff04a42` and confirmed F1, F2, F4,
tmpfs `ENOSPC`, and both Round 1 hardening items **FIXED**, with three remaining findings (R1–R3):

1. **R1 (Medium, blocking) — `setsid` / daemonized grandchildren escaped supervisor `SIGTERM` and
   `QAAS_TIMEOUT_SEC`, leaving orphans and stalling on inherited stdio FIFOs.**
   - *Root cause:* both GNU `timeout` and the supervisor's escalator only signalled the direct child's
     process group (`kill -KILL -- "-$child"`). A payload calling `setsid` / `os.setsid()` moved into a
     new session/process group, survived `timeout` exit as an orphan under PID 1, and — when inheriting
     stdout/stderr — kept `$FIFO_OUT`/`$FIFO_ERR` open so `wait "$READER_OUT_PID" "$READER_ERR_PID"`
     blocked until natural exit (indefinitely with `QAAS_TIMEOUT_SEC=0`). Cancelling the escalator with
     `SIGTERM` also orphaned its `sleep "$KILL_AFTER_SEC"` child.
   - *Fix (`runner/run-bounded.sh`, `runner/bootstrap-runner.sh`):*
     - `bootstrap-runner.sh` exports `QAAS_RUNNER_UID` (`10001`) before dropping privileges via
       `seccomp-exec` + `setpriv`.
     - `run-bounded.sh` now runs a `/proc`-based same-UID reaper (`list_runner_pids` +
       `signal_runner_processes`) on explicit `SIGTERM`/`INT`/`HUP`, `QAAS_TIMEOUT_SEC` expiry, normal
       exit, and the `EXIT` trap. It signals every live (non-zombie) process whose real/effective/saved
       UID matches `REAP_UID`, across **all** sessions and process groups.
     - *Self/root/unrelated-process safety:* the reaper excludes PID 1, its own actual PID (read from
       `/proc/self/status` via builtin `read`), `$$`, `$PPID` and all ancestors of `$$`, all reader and
       escalator descendants, transient supervisor subshells, and any same-UID PIDs that existed before
       supervisor start (`BASELINE_PIDS`). UID-wide sweeping is disabled when running as `uid=0` unless
       explicitly opted in; `LOCAL-04`/`LOCAL-05` now run unprivileged as `uid=10001` like production.
     - *Escalation & FIFO ordering:* on cancel, remaining detached processes receive `SIGTERM` and up to
       the remaining `QAAS_KILL_AFTER_SEC` budget (polling every 50 ms so responsive payloads exit
       immediately), then `SIGKILL`. On timeout (`timeout` already exhausted `KILL_AFTER_SEC`) and on
       normal exit, remaining runner-UID processes are `SIGKILL`ed immediately. Reaping runs **before**
       `wait "$READER_OUT_PID" "$READER_ERR_PID"`, closing all FIFO write ends so readers drain buffered
       bytes and hit EOF immediately. Escalator teardown kills its children before killing the
       escalator (`SIGKILL`), and a final sweep runs before `write_result`.
   - *Verification:* `LOCAL-06` now runs 8 real `bootstrap-runner.sh` → `run-bounded.sh` cases (25/25
     assertions): process-group responsive/ignoring cancel, plus `setsid` payloads with **redirected**
     and **inherited** stdio under both explicit supervisor `SIGTERM` and 1s `QAAS_TIMEOUT_SEC` expiry
     (including TERM-ignoring detached grandchildren). Every case asserts exact `RC` (`143` cancel /
     `124` timeout), valid `result.json`, bounded wall-clock and `durationMs`, and **0 surviving
     non-zombie `uid=10001` processes immediately after supervisor exit** (`RUNNER_SURVIVORS=0` in all
     8 cases, `NO_ORPHAN` overall). Unit tests add `QAAS_TIMEOUT_SEC=0` inherited-stdio cancel, default
     5s `KILL_AFTER_SEC` responsive cancel, timeout, and normal-exit daemon reaping.
2. **R2 (Low) — `SPIKE-10` scrollback byte count off-by-one (`65` vs `66` bytes per line).**
   - *Root cause:* each line `f"{i:08d}:" + "B"*56 + "\n"` is `9 + 56 + 1 = 66` bytes, but
     `emittedBytes` was `lineCount * lineBytes` (`9,750,000`), so a lossless 9,900,000-byte reattach
     (`gapDetected === false`) would fail `receivedBytes === emittedBytes`.
   - *Fix (`src/probes/lifecycle-and-output.ts`):* `emittedBytes = lineCount * (lineBytes + 1)`
     (`150,000 × 66 = 9,900,000`). The Python payload now counts actual UTF-8 bytes written
     (`total += len(chunk.encode('utf-8'))`) rather than echoing a JS template constant, and the probe
     asserts `actualEmittedBytes === 9,900,000`, `Buffer.byteLength(scrollResult.stdout) === 9,900,000`,
     `truncated === false`, and (on lossless reattach) `gapReport.receivedBytes === emittedBytes ===
     directReturnedBytes && contiguous`.
   - *Verification:* new unit test generates the full 150,000-line / 9,900,000-byte stream and confirms
     `analyzeSequenceLines` reports `gapDetected === false`, `contiguous === true`, `receivedLines ===
     150,000`, `receivedBytes === 9,900,000`. Live `SPIKE-10` remains `blocked` (exit `20`).
3. **R3 (Low, defense-in-depth) — `seccomp-exec.c` did not explicitly reject the x32 syscall bit.**
   - *Root cause:* the classic-BPF filter checked `AUDIT_ARCH_X86_64` and native `__NR_*` values without
     rejecting `__X32_SYSCALL_BIT` (`0x40000000`), which would bypass number matches on kernels built
     with `CONFIG_X86_X32_ABI=y`.
   - *Fix (`runner/seccomp-exec.c`):* immediately after loading `seccomp_data.nr`, added
     `BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, __X32_SYSCALL_BIT, 0, 1)` →
     `BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)` before any syscall-number comparison.
   - *Verification:* `LOCAL-02`/`LOCAL-03` invoke raw x32 `unshare` (`0x40000110`), `clone`
     (`0x40000038`), and `mount` (`0x400000a5`) as `uid=10001`; all three are killed by seccomp
     `SIGSYS` (`RC_159`, distinguishing the filter kill from this host kernel's `ENOSYS`). A new unit
     test compiles `seccomp-exec.c` with `gcc -O2 -Wall -Wextra -static` and asserts x32 syscalls die
     with `SIGSYS` while native `execve("/bin/true")`, `fork()`/`waitpid()`, and native
     `unshare(CLONE_NEWUSER)` (`EPERM`) behave correctly.

#### Round 2 verification results (2026-12-16)

| Command | Result |
| --- | --- |
| `npm ci` | 6 packages added, **0 vulnerabilities** |
| `npm run typecheck` | Clean (`strict` + `exactOptionalPropertyTypes`) |
| `npm test` | **13/13 passed** (~17.8s) |
| `npm run local:proof` | **9/9 checks (`LOCAL-01`–`LOCAL-09`) passed, 138/138 assertions passed** (exit `0`) |
| Docker cleanup after `local:proof` | Zero leftover `spike-*`/`hardened-*`/`baseline-nat-*`/`no-netadmin-*` containers, `spike-*-net-*` networks, or `qaas-spike-local:*` images |
| `env -u RAILWAY_TOKEN -u RAILWAY_API_TOKEN npm run preflight --silent` | Exit **`20`**, `status: "BLOCKED_MISSING_RAILWAY_CREDENTIALS"` |
| `env -u RAILWAY_TOKEN -u RAILWAY_API_TOKEN npm run probe --silent` | Exit **`20`**, `status: "BLOCKED_MISSING_RAILWAY_CREDENTIALS"`, all 12 `SPIKE-*` `"blocked"` |
| Secret scan | 0 private keys / cloud keys / GitHub tokens / Railway tokens across changed files and evidence |

Regenerated evidence: `spikes/railway-feasibility/local/evidence/local-proof-results.json`,
`local-proof.log`, `preflight-blocked.json`. Live Railway `SPIKE-01`–`SPIKE-12` remain **BLOCKED**
pending a scoped validation-environment `RAILWAY_TOKEN`; Issue #16 remains **OPEN**.

### Round 1 (head `c08b3b3` → Fix Commit `606a402`)

Independent reviewer `agent-6` posted `INDEPENDENT SECURITY/QA VERDICT: REQUEST CHANGES` on head
`c08b3b3` (review `6361145965`). Every finding was reproduced and fixed:

1. **F1 (High) — Unprivileged user namespaces bypassed read-only `/usr`; `ESCALATE_UNSHARE` false negative.**
   - *Root cause:* `kernel.unprivileged_userns_clone` is a Debian/Ubuntu patch absent on mainline
     `6.18.60-railway` (`user.max_user_namespaces=863`). Docker additionally forbids
     `--sysctl user.max_user_namespaces=0` and locks `/proc/sys` read-only (`MNT_LOCKED`), so
     `unshare -Urm sh -c 'mount -t tmpfs tmpfs /usr'` succeeded as `uid=10001`.
   - *Fix:* added `runner/seccomp-exec.c`, a dependency-free static classic-BPF launcher installed with
     `PR_SET_NO_NEW_PRIVS=1` **before** `setpriv`. It returns `EPERM` for `unshare`, `setns`,
     `clone` with any `CLONE_NEW*` flag (including `CLONE_NEWUSER`), `mount`, `umount2`, `pivot_root`,
     `chroot`, `open_tree`, `move_mount`, `fsopen`/`fsconfig`/`fsmount`/`fspick`/`mount_setattr`,
     `bpf`, `ptrace`, `process_vm_readv`/`writev`, `kexec_*`, module load/unload, `reboot`, `swapon`/
     `swapoff`, `acct`, `quotactl`, `add_key`/`keyctl`, `perf_event_open`, and `userfaultfd`; `clone3`
     returns `ENOSYS` so libc thread creation falls back to `clone(2)` where flags are inspected.
     `bootstrap-runner.sh` first writes `user.max_user_namespaces=0` and locks `/proc/sys` read-only
     when writable (Railway microVM root path); if `/proc/sys` is read-only and
     `max_user_namespaces != 0`, it requires an executable `seccomp-exec` (`QAAS_SECCOMP_EXEC`,
     `/run/qaas/seccomp-exec`, `/opt/qaas/seccomp-exec`, or uploaded via `SPIKE_SECCOMP_EXEC_PATH`)
     and **fails closed (`exit 78`, `LOCAL-09`)** if absent.
   - *Verification:* `LOCAL-02`/`LOCAL-03` now assert `unshare -Ur id`, `unshare -Urm sh -c 'mount -t
     tmpfs tmpfs /usr'`, `unshare -Urn true`, raw `clone3`, raw `clone(CLONE_NEWUSER)`, and direct
     `mount -t tmpfs tmpfs /mnt` all exit non-zero (`EPERM`), while Python threads still work.
   - *Host-level requirement for Railway:* the pinned runner template/image must either allow root
     write access to `/proc/sys/user/max_user_namespaces` at bootstrap or ship the compiled static
     `seccomp-exec` binary (built from `runner/seccomp-exec.c`); otherwise bootstrap intentionally
     refuses to run unreviewed code.
2. **F2 (Medium) — Global IP×port cross-product in egress renderer.**
   - *Fix:* replaced separate IP/port sets with concatenated `nft` sets `ipv4_addr . inet_service` and
     `ipv6_addr . inet_service` (`allowed_tcp_v4/v6`, `allowed_udp_v4/v6`), plus build-time rejection
     of overlapping IPv4 CIDRs on the same port. Verified by unit test and live packet-counter
     regression in `LOCAL-02`/`LOCAL-03` (`9.9.9.9:53` UDP accepted; PyPI IP UDP/53 and `9.9.9.9`
     TCP/443 dropped).
3. **F3 (Medium) — Supervisor SIGTERM orphaned payload/readers; tmpfs `ENOSPC` lost `result.json`.**
   - *Fix:* `run-bounded.sh` now runs `timeout` in the background with `wait` (so `dash` traps fire
     immediately), installs `TERM`/`INT`/`HUP`/`EXIT` traps that forward signals to `timeout` and
     escalate to SIGKILL on the payload's process group (discovered via
     `/proc/<pid>/task/<pid>/children`), always writes `result.json` (`cancelled: true`), drains
     bounded artifact and capture pipes **concurrently**, caps on-disk artifact bytes via
     `QAAS_MAX_ARTIFACT_BYTES` (auto-sized below the tmpfs quota by `bootstrap-runner.sh`), and reports
     actual `stdoutCapturedBytes`/`stderrCapturedBytes`. `LOCAL-06` sends SIGTERM directly to the real
     `run-bounded.sh` supervisor PID for both responsive and TERM-ignoring payloads; `LOCAL-08`
     proves valid `result.json` under a 2 MiB tmpfs with 3.3 MB output.
4. **F4 (Medium) — Live probe false-pass risks.**
   - `SPIKE-03`: requires a finite positive integer `idleTimeoutMinutes` (`isValidIdleTimeoutBackstop`;
     `null`/`0`/fractional rejected) and asserts `usernsEnforcement` is `sysctl` or `seccomp` plus
     direct `unshare` denial.
   - `SPIKE-04`: `evaluateCpuCeiling` parses cgroup v2 `cpu.max` and v1 `cfs_quota_us`/`cfs_period_us`,
     rejecting `max`/`-1` (unlimited), missing quotas, and quota/period above requested vCPUs.
   - `SPIKE-07`: requires `SPIKE_UNAPPROVED_PRIVATE_TARGET` (returns explicit `blocked` with
     `PRIVATE_PEER_TARGET_NOT_CONFIGURED` otherwise); probes unapproved private peer denial and, when
     `SPIKE_PRIVATE_TARGET_HOST` is set, allows it via root VM-side DNS resolution
     (`QAAS_BOOTSTRAP_ALLOW_TCP`) and asserts it succeeds while all other private peers stay denied.
   - `SPIKE-10`: asserts exact 65,536 captured bytes, exact 1,048,576-byte full-stdout SHA-256, and
     exact 12,582,912-byte artifact SHA-256; adds a 9.75 MB sequence-numbered durable-scrollback
     reattach (`analyzeSequenceLines`) that explicitly detects prefix/mid-stream gaps and classifies
     any gap as `incomplete` while confirming the file artifact is byte-exact.
   - `SPIKE-11`: records `sandbox.lifetime` (`create`→`destroy` wall-clock) and measured SDK
     `bytesIn`/`bytesOut` per sandbox, asserting positive lifetimes for all runs and non-zero measured
     bytes for cost computation (no hardcoded 12 MiB or `+5s` estimate).
   - `src/cli.ts` + `src/suite-status.ts`: `--only` marks unselected checks `not_run`; top-level status
     is `PARTIAL` (exit `3`) whenever any check is `blocked` or `not_run`, and `PASSED` (exit `0`)
     only when all 12 checks pass with zero orphans and an unchanged protected website.
5. **Hardening notes.**
   - `listAllSandboxesPaginated()` throws explicitly if `hasNextPage` is still true after 100 pages
     (unit-tested with a mocked 100-page GraphQL connection).
   - `ct state established,related` now sits **after** metadata, control-plane, explicit `(ip, port)`
     allows, RFC1918, and loopback rules, preventing future conntrack-helper (`ftp`/`sip`/`tftp`)
     `related` bypasses of destination denies.
   - `egress.nft.template` uses atomic `add table` + `delete table` + recreate in one `nft -f`
     transaction, and `/etc/hosts` pinning is idempotent across bootstrap re-entry.

## 5. Railway TypeScript SDK `v3.22.1` Findings & Constraints

Findings verified against the `railway@3.22.1` README, public declarations (`dist/index.d.ts`), and
implementation (`dist/index.js`):

1. **Durable scrollback is ~8 MiB and lossy under fast writes.**
   Durable sessions retain roughly the last 8 MiB of output for reattachment. A command that writes
   faster than the client reads can lose output from the **middle** of the stream **without any gap
   indicator** in `ExecResult`. `maxOutputBytes` only bounds client-side result retention
   (`truncated: true`); `onStdout`/`onStderr` still receive the full stream.
   *Design response (`SPIKE-10`):* stream with `captureOutput: false` or bounded `maxOutputBytes` for
   live logs, write full logs/artifacts to files on a size-capped tmpfs, and pull artifacts with
   `sandbox.files.read(path, { format: "stream" })` (64 KiB frames, constant memory, SHA-256 verified).
2. **`execHttp` is unsuitable for unreviewed test execution.**
   Single HTTPS request with **no streaming, stdin, or cancellation**; each stream is cut at **16,000
   bytes**; server `timeoutSec` defaults to 120s and caps at **600s (10 min)**; on server timeout it
   reports `exitCode: -1`, `timedOut: true`, and **discards stdout captured so far**. `sandbox.files`
   still requires WebSocket even for HTTP-only callers.
   *Design response:* the broker must use WebSocket `sandbox.exec`.
3. **Native `ISOLATED` still allows public NAT egress; `PRIVATE` joins the environment private network.**
   `ISOLATED` (default) blocks environment private services but allows outbound internet through NAT,
   cloud metadata IPs if routed, and Railway control APIs. `PRIVATE` enables private service access and
   is required for public `domains` (which are immutable after create).
   *Design response (`SPIKE-06`, `SPIKE-07`):* never treat either native mode as destination egress
   control; enforce `qaas_egress` in the VM before dropping to `uid != 0` in both modes.
4. **`idleTimeoutMinutes: 0` is plan-gated.**
   `0` means never idle out, but only some plans allow it; on other plans `create` fails with the
   allowed range. `heartbeat()` resets the idle countdown without changing the configured timeout or
   reviving destroyed sandboxes. Forks do not inherit `idleTimeoutMinutes` or `resources`.
   *Design response (`SPIKE-03`):* keep a positive idle-timeout backstop and probe `0` only with
   immediate `destroy()` on success.
5. **`Sandbox.list()` does not auto-paginate.**
   In `dist/index.js`, `SandboxEngine.list()` issues a single `sandboxes(environmentId, first, after)`
   query, maps `edges`, and **discards `pageInfo`** (unlike `sessions()`, which loops up to
   `MAX_SESSION_PAGES`). Large environments can hide orphans past page 1.
   *Design response (`SPIKE-12`):* `listAllSandboxesPaginated()` in `src/railway-api.ts` pages the
   GraphQL `sandboxes` connection to completion and cross-checks `Sandbox.list()`.
6. **Explicit `token` defaults to `authType: "bearer"`.**
   Even when a project token originates from `RAILWAY_TOKEN`, passing `{ token }` explicitly defaults
   to `Authorization: Bearer` unless `{ authType: "project-token" }` is passed (which sends the
   `project-access-token` header and resolves scope via `projectToken { projectId environmentId }`).
   Bearer tokens (`RAILWAY_API_TOKEN`) additionally require `environmentId` / `RAILWAY_ENVIRONMENT_ID`.
7. **Exec control depends on the October 2026 server rollout.**
   `stdin: true`, `ephemeral: true`, and confirmed cancellation reject with `ExecControlUnsupportedError`
   on older servers. `timeoutSec` sends TERM to the remote process group, escalates to KILL after 5s,
   and resolves `timedOut: true` with `exitCode: -1` (confirmed) or `exitCode: null` if no exit arrives
   within 10s. `AbortSignal` rejects with `signal.reason` or `RailwayConnectionError`; dropped durable
   connections reject with `ExecInterruptedError`. Blocking the Node event loop for tens of seconds
   drops keepalives and loses the exec.
8. **Connection limits and socket pooling.**
   `execSocketPool` is on by default (idle sockets close after 2 minutes except the most recent); every
   open socket counts against the sandbox's connection limit (`ExecConnectionLimitError`). Killing or
   aborting before the server starts the command rejects with `ExecNotStartedError` (nothing ran).
9. **External image constraints.**
   Only external OCI registries are accepted (`*.railway-registry.com` / `*.rlwy.net` refused);
   `image` cannot be combined with template/checkpoint/fork; images must contain `/bin/sh` (distroless
   and `scratch` cannot exec); `registryCredentials` require the Pro plan; pull failures surface as
   `SandboxFailedError.reason` (`IMAGE_NOT_FOUND`, `IMAGE_UNAUTHORIZED`, `IMAGE_UNSUPPORTED`, etc.;
   Docker Hub/GHCR report nonexistent repos as `IMAGE_UNAUTHORIZED`). `grafana/k6` `/bin/sh`
   compatibility is checked explicitly at runtime in `SPIKE-11` rather than assumed.
10. **Resource, region, and file-transfer semantics.**
    `cpu` accepts fractional vCPUs; `memoryGB` is decimal GB (`1e9` bytes) and is a **minimum** (guest
    reports somewhat more); values above the workspace VM max are rejected. Forks/checkpoints/templates
    boot in their source region and reject a conflicting `region`. `files.write` retries strings/bytes/
    factory streams on mid-transfer drop, but bare streams are one-shot and can leave partial files.
11. **Runtime requirement.**
    Node.js 22+ is required (`engines: ">=22"`). Native `await using` requires Node 24+ (or TS 5.2+
    targeting `ES2022` on Node 22); the spike uses explicit `try/finally` `destroy()` so teardown
    behavior is identical across Node 22 and 24+.

## 6. Feasibility Check Matrix (`SPIKE-01`–`SPIKE-12` → Acceptance Tests)

All live checks are implemented in `spikes/railway-feasibility/src/probes/` and currently report
`blocked` (`BLOCKED_MISSING_RAILWAY_CREDENTIALS`, exit `20`) in this environment. Partial `--only`
runs report top-level `PARTIAL` (exit `3`), never `PASSED`.

| Check | What it proves | AT mapping | Invariants | Live status | Local partial evidence |
| --- | --- | --- | --- | --- | --- |
| `SPIKE-01` | Exact `coglabs`/validation env resolution, resource inventory, production target refusal, protected website baseline | `AT-002-01` | `INV-001`, `INV-002` | `blocked` (exit 20) | Missing-credential preflight verified (exit 20) |
| `SPIKE-02` | Signed RunSpec policy gate rejects mutable image, shell injection, host/socket mounts, credential env, unapproved egress, `PRIVATE` w/o approval, `idleTimeoutMinutes: 0` before `Sandbox.create` | `AT-004-01` | `INV-003`, `INV-007`, `INV-009` | `blocked` (exit 20) | Unit tests pass (10 invalid variants rejected) |
| `SPIKE-03` | Fresh-VM filesystem isolation, non-root `uid=10001`, read-only system paths, dropped caps, `no-new-privs`, seccomp/userns + `setpriv` escalation denial, explicit destroy, finite positive integer idle-timeout backstop (`null`/`0` rejected) | `AT-004-03` | `INV-007` | `blocked` (exit 20) | `LOCAL-02` / `LOCAL-03` / `LOCAL-07` / `LOCAL-09` + idle-timeout unit test |
| `SPIKE-04` | Finite cgroup CPU (`cpu.max` / `cfs_quota` <= requested vCPUs, `max` rejected) and memory (`memory.max`) ceilings; excess allocation OOM-killed before timeout | `AT-004-03`, `AT-004-04` | `INV-007` | `blocked` (exit 20) | CPU-quota parser unit-tested; microVM cgroup enforcement requires live run |
| `SPIKE-05` | No `RAILWAY_*`, cloud keys, SSH keys, or PID-1/host secrets inside VM; per-command destination-scoped upload URL only | `AT-004-03` | `INV-009` | `blocked` (exit 20) | Not claimed locally (requires live VM env inspection) |
| `SPIKE-06` | VM-level per-`(ip, proto, port)` default-deny egress in `ISOLATED` before unprivileged drop: registry/PyPI allowed; internet, metadata, Railway control APIs (`443`/`2226`), RFC1918/loopback/link-local, IPv6, DNS exfil, userns, cross-product, nft tamper denied | `AT-004-03` | `INV-010` | `blocked` (exit 20) | `LOCAL-01` + `LOCAL-02` |
| `SPIKE-07` | Same default-deny enforcement in `PRIVATE` mode (requires `SPIKE_ALLOW_PRIVATE_PROBE=1` + `SPIKE_UNAPPROVED_PRIVATE_TARGET`; optional approved `SPIKE_PRIVATE_TARGET_HOST` allowed via VM-side root DNS) | `AT-004-03` | `INV-010` | `blocked` (exit 20) | `LOCAL-03` |
| `SPIKE-08` | `timeoutSec` TERM→KILL escalation, explicit `kill("TERM")`/`AbortSignal` cancel, idempotency-key reconciliation on reconnect, `exitCode: null`/missing artifacts → `incomplete` | `AT-004-05` | `INV-004`, `INV-005` | `blocked` (exit 20) | `LOCAL-05` / `LOCAL-06` + classification unit test |
| `SPIKE-09` | `handle.detach()` + fresh `Sandbox.connect(id)` + `sessions()` + `exec({ sessionName })` replay to exit 0; `ephemeral: true` rejects `sessionName` | `AT-004-04`, `AT-004-05` | `INV-005` | `blocked` (exit 20) | Not claimed locally (requires Railway tcp-proxy) |
| `SPIKE-10` | Exact `maxOutputBytes`/`truncated` without `SIGPIPE`; 12 MiB artifact streamed via `files.read` with exact bytes + SHA-256; 9.9 MB (150,000 × 66-byte lines = 9,900,000 B) sequence-numbered durable-scrollback reattach verified against actual emitted/streamed bytes with explicit gap detection → `incomplete` | `AT-004-04`, `AT-004-05` | `INV-013` | `blocked` (exit 20) | `LOCAL-04` / `LOCAL-08` + full-scale lossless sequence-byte unit test |
| `SPIKE-11` | Repeat fresh-VM `@sha256:` digest equality, semaphore queueing below workspace sandbox cap, Playwright + k6 representative runs, measured `create`→`destroy` lifetime, measured SDK bytes & rate-card cost capture | `AT-004-02`, `AT-004-04` | `INV-005` | `blocked` (exit 20) | Pinned digests resolved from registries; lifetime/byte tracker implemented |
| `SPIKE-12` | Explicit `destroy()` of successful, command-failed, and image-failed (`SandboxFailedError.id`) sandboxes; zero orphans via `Sandbox.list()` + fail-closed paginated GraphQL; protected website post-check unchanged | `AT-002-01`, `AT-004-05` | `INV-001`, `INV-004` | `blocked` (exit 20) | Zero leftover local Docker containers/networks/images; pagination-cap unit test |

## 7. Unblocking Live Acceptance & Independent QA

1. Create a dedicated synthetic environment in `coglabs` (`802fca7b-64fb-4582-8f76-b8fb15181cfb`),
   e.g. `q-agent-validation` (never `production` `a5695c0b-a63c-4b7b-bbae-b5c5e979e70f`).
2. Mint a project/environment-scoped `RAILWAY_TOKEN` limited to that validation environment with
   sandbox create/exec/sessions/files/list/destroy permissions.
3. Run preflight, then the full live suite:

   ```bash
   cd spikes/railway-feasibility
   npm ci && npm run build
   export RAILWAY_TOKEN="<validation-env-project-token>"
   export SPIKE_ENVIRONMENT_ID="<validation-environment-uuid>"
   npm run preflight -- --json results/preflight.json
   npm run probe -- --json results/live-report.json
   ```

4. Required/optional flags for full coverage:
   - `SPIKE_ALLOW_PRIVATE_PROBE=1` plus `SPIKE_UNAPPROVED_PRIVATE_TARGET="<unapproved-peer>.railway.internal[:port]"`
     are required for `SPIKE-07` to run (otherwise it reports `blocked`). Set
     `SPIKE_PRIVATE_TARGET_HOST="<approved-target>.railway.internal[:port]"` to also verify an
     explicitly approved private target succeeds via root VM-side DNS (`QAAS_BOOTSTRAP_ALLOW_TCP`).
   - `SPIKE_SECCOMP_EXEC_PATH="/path/to/static/seccomp-exec"` uploads the compiled static
     `runner/seccomp-exec.c` binary into the sandbox; required if the Railway microVM does not allow
     root to set `/proc/sys/user/max_user_namespaces=0` (bootstrap fails closed otherwise).
   - `SPIKE_ARTIFACT_UPLOAD_URL` (+ `SPIKE_ARTIFACT_UPLOAD_TOKEN`) exercises the real
     destination-scoped upload path in `SPIKE-05`.
   - `SPIKE_WORKSPACE_SANDBOX_CAP` (default `5`) and `SPIKE_QUEUE_CONCURRENCY` (default `2`, always
     clamped `< cap`) configure `SPIKE-11`; `SPIKE_COST_PER_VCPU_SEC`, `SPIKE_COST_PER_GB_SEC`, and
     `SPIKE_COST_PER_EGRESS_GB` set the explicit rate card applied to measured `create`→`destroy`
     lifetimes and measured SDK bytes.
   - `--only SPIKE-01,SPIKE-02` runs a subset and exits `3` with top-level `status: "PARTIAL"`.
5. Hand `results/live-report.json` plus this document to an independent security reviewer
   (`needs-independent-qa`) to reproduce all `SPIKE-*` / `AT-004-*` checks on Railway before removing
   the unreviewed-execution block on Issue #16.
