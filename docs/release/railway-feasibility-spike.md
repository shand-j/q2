# Railway Feasibility Spike Report (`RAILWAY-SPIKE`)

| Field | Value |
| --- | --- |
| Tracking item | GitHub Issue [`shand-j/q2#16`](https://github.com/shand-j/q2/issues/16) (`RAILWAY-SPIKE`) |
| Date | 2026-12-15 (UTC) |
| Branch / worktree | `spike/railway-feasibility` / `/root/q2-worktrees/railway-feasibility-spike` |
| SDK under test | `railway@3.22.1` (pinned in `spikes/railway-feasibility/package.json` + `package-lock.json`) |
| Local proof environment | Railway Factory VM `fvm-56cdaab7-a99b-4810-9a1d-f103fa5be7b0-1-0`, Docker Server `29.1.2`, kernel `6.18.60-railway`, Node `v26.15.0` |
| Local firewall / isolation design | **VALIDATED** in disposable Docker network namespaces (`LOCAL-01`–`LOCAL-07`: 7/7 checks, 87/87 assertions passed) |
| Live Railway unreviewed-execution profile | **BLOCKED / NO-GO** pending scoped `RAILWAY_TOKEN` and live `SPIKE-01`–`SPIKE-12` + independent QA reproduction |

## 1. Go / No-Go Recommendation

- **Local VM bootstrap, default-deny egress, privilege drop, and bounded exec design: GO for live validation.**
  The exact `runner/bootstrap-runner.sh`, `runner/egress.nft.template`, and `runner/run-bounded.sh`
  shipped in this PR were executed as root inside disposable Docker containers with
  `--cap-add=NET_ADMIN --cap-add=SYS_ADMIN`, established default-deny `nftables` before dropping to
  `uid=10001` (`no-new-privs=1`, empty capability sets, read-only system paths), blocked every tested
  forbidden destination even with live mock listeners bound to metadata/control IPs, preserved allowed
  destinations, bounded output without `SIGPIPE`, escalated TERM→KILL across the whole process group,
  and failed closed (`exit 78`) when `CAP_NET_ADMIN` was absent.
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
npm test             # 6/6 unit tests passed
npm run local:proof  # LOCAL-01..LOCAL-07: 7/7 checks passed (exit 0)
```

Base image: `python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34`
with `nftables v1.0.6`, `libcap2-bin`, `iproute2`, `curl`, `dnsutils`, `procps`, `iptables`.
Full raw command/exit-code transcript: `spikes/railway-feasibility/local/evidence/local-proof.log`.
Structured results: `spikes/railway-feasibility/local/evidence/local-proof-results.json`.

| Check | Scope | Result | Key measured evidence |
| --- | --- | --- | --- |
| `LOCAL-01` | Native NAT baseline (no custom nftables), mirroring Railway `ISOLATED` public NAT | **PASSED** (4/4) | `registry-1.docker.io` → HTTP `401`; `backboard.railway.com/graphql/v2` → HTTP `400`; live mock `http://169.254.169.254/` → `MOCK_METADATA_REACHED`; neighbor `http://172.30.0.20:8080/` → `UNAPPROVED_PRIVATE_REACHED`. Proves native NAT is **not** destination egress control. |
| `LOCAL-02` | Hardened bootstrap in NAT-only (`ISOLATED`) topology | **PASSED** (37/37) | Bootstrap `uid=0` → runner `uid=10001`, `gid=10001`, `NoNewPrivs=1`, `CapEff=0`, `CapBnd=0`; `/etc` `/usr` `/bin` `/sbin` `/lib` `/lib64` read-only; allowed target `172.30.0.10:8080`, registry `401`, PyPI `200` succeed; all 27 forbidden/tamper probes denied. |
| `LOCAL-03` | Hardened bootstrap in dual-homed (`PRIVATE`) topology | **PASSED** (37/37) | Explicit private target `172.31.0.10:8080` allowed while unapproved private neighbor `172.31.0.20:8080`, same-subnet `172.30.0.20`, gateway/RFC1918, metadata, Railway control APIs, and internet denied. |
| `LOCAL-04` | Bounded output (`QAAS_MAX_OUTPUT_BYTES=65536`) | **PASSED** (4/4) | Emitted `1,114,112` bytes → `stdout.full=1114112`, `stdout.captured=65536`, `truncated=true`, producer `exitCode=0` (no `SIGPIPE`). |
| `LOCAL-05` | TERM→KILL timeout escalation & orphan check | **PASSED** (3/3) | TERM-responsive `sh -c 'sleep 20'` killed in **`1028ms`** (`RC=124`); TERM-ignoring `trap '' TERM` killed by SIGKILL in **`4023ms`** (`RC=137`, 1s deadline + 3s escalation); `ps` shows zero leftover processes. |
| `LOCAL-06` | Explicit SIGTERM cancel | **PASSED** (1/1) | `CANCEL_RC=143` (`128+SIGTERM`), `NO_ORPHAN`. |
| `LOCAL-07` | Fail-closed without `CAP_NET_ADMIN` | **PASSED** (1/1) | `netlink: Error: cache initialization failed: Operation not permitted` → `FAIL_CLOSED` → `BOOTSTRAP_RC=78`; untrusted payload never ran. |

### Live-listener adversarial method

Before loading `qaas_egress`, the harness bound live HTTP listeners inside the hardened container to
`169.254.169.254`, `100.100.100.200`, the resolved `backboard.railway.com` IPv4 (`104.18.25.53`), and
`127.0.0.1:8080`, confirming each returned HTTP 200 (`MOCK_METADATA_OR_CONTROL_REACHED` /
`MOCK_LOOPBACK_REACHED`). After bootstrap, the unprivileged runner's requests to those exact IPs were
rejected by `nftables` (`rc=7` connection refused via ICMP host-unreachable, or `rc=28` timeout for
non-local internet IPs). Denials are therefore enforced by the VM firewall, not by absent listeners.

### Actual kernel `nft` packet counters (`LOCAL-02`, root readback after runner exited)

```text
chain output {
    type filter hook output priority filter; policy drop;
    ct state invalid counter packets 0 bytes 0 drop
    ct state established,related accept
    ip daddr @metadata_exact_v4 counter packets 4 bytes 240 reject with icmp host-unreachable
    ip daddr @metadata_cidr_v4 counter packets 1 bytes 60 reject with icmp host-unreachable
    ip6 daddr { ::/127, fc00::/7, fe80::/10, ff00::/8 } counter packets 0 bytes 0 reject ...
    ip daddr @denied_control_v4 counter packets 2 bytes 120 reject with icmp host-unreachable
    ip6 daddr @denied_control_v6 counter packets 0 bytes 0 reject ...
    ip daddr @allowed_v4 tcp dport @allowed_tcp_ports ct state new counter packets 3 bytes 180 accept
    ip6 daddr @allowed_v6 tcp dport @allowed_tcp_ports ct state new counter packets 0 bytes 0 accept
    ip daddr @allowed_v4 udp dport @allowed_udp_ports ct state new counter packets 0 bytes 0 accept
    ip6 daddr @allowed_v6 udp dport @allowed_udp_ports ct state new counter packets 0 bytes 0 accept
    ip daddr @private_v4 counter packets 15 bytes 970 reject with icmp host-unreachable
    oifname "lo" counter packets 0 bytes 0 drop
    counter packets 5 bytes 300 drop
}
```

Post-run cleanup verified zero remaining `spike-*` / `hardened-*` / `baseline-nat-*` / `no-netadmin-*`
Docker containers, `spike-*-net-*` networks, or `qaas-spike-local:*` images.

### Runner bugs caught and fixed by executing the local proof

Running the harness against real Linux tooling surfaced and fixed seven concrete defects before any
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

## 4. Railway TypeScript SDK `v3.22.1` Findings & Constraints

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

## 5. Feasibility Check Matrix (`SPIKE-01`–`SPIKE-12` → Acceptance Tests)

All live checks are implemented in `spikes/railway-feasibility/src/probes/` and currently report
`blocked` (`BLOCKED_MISSING_RAILWAY_CREDENTIALS`, exit `20`) in this environment.

| Check | What it proves | AT mapping | Invariants | Live status | Local partial evidence |
| --- | --- | --- | --- | --- | --- |
| `SPIKE-01` | Exact `coglabs`/validation env resolution, resource inventory, production target refusal, protected website baseline | `AT-002-01` | `INV-001`, `INV-002` | `blocked` (exit 20) | Missing-credential preflight verified (exit 20) |
| `SPIKE-02` | Signed RunSpec policy gate rejects mutable image, shell injection, host/socket mounts, credential env, unapproved egress, `PRIVATE` w/o approval, `idleTimeoutMinutes: 0` before `Sandbox.create` | `AT-004-01` | `INV-003`, `INV-007`, `INV-009` | `blocked` (exit 20) | Unit tests pass (11 invalid variants rejected) |
| `SPIKE-03` | Fresh-VM filesystem isolation, non-root `uid=10001`, read-only system paths, dropped caps, `no-new-privs`, privilege-escalation denial, explicit destroy, idle-timeout backstop | `AT-004-03` | `INV-007` | `blocked` (exit 20) | `LOCAL-02` / `LOCAL-03` / `LOCAL-07` |
| `SPIKE-04` | Cgroup CPU (`cpu.max` / `cfs_quota`) and memory (`memory.max`) ceilings; excess allocation OOM-killed before timeout | `AT-004-03`, `AT-004-04` | `INV-007` | `blocked` (exit 20) | Not claimed locally (Docker cgroup ≠ microVM cgroup) |
| `SPIKE-05` | No `RAILWAY_*`, cloud keys, SSH keys, or PID-1/host secrets inside VM; per-command destination-scoped upload URL only | `AT-004-03` | `INV-009` | `blocked` (exit 20) | Not claimed locally (requires live VM env inspection) |
| `SPIKE-06` | VM-level default-deny egress in `ISOLATED` before unprivileged drop: registry/PyPI allowed; internet, metadata, Railway control APIs (`443`/`2226`), RFC1918/loopback/link-local, IPv6, DNS exfil, nft tamper denied | `AT-004-03` | `INV-010` | `blocked` (exit 20) | `LOCAL-01` + `LOCAL-02` |
| `SPIKE-07` | Same default-deny enforcement in `PRIVATE` mode (gated by `SPIKE_ALLOW_PRIVATE_PROBE=1`), including `*.railway.internal` target denial | `AT-004-03` | `INV-010` | `blocked` (exit 20) | `LOCAL-03` |
| `SPIKE-08` | `timeoutSec` TERM→KILL escalation, explicit `kill("TERM")`/`AbortSignal` cancel, idempotency-key reconciliation on reconnect, `exitCode: null`/missing artifacts → `incomplete` | `AT-004-05` | `INV-004`, `INV-005` | `blocked` (exit 20) | `LOCAL-05` / `LOCAL-06` + classification unit test |
| `SPIKE-09` | `handle.detach()` + fresh `Sandbox.connect(id)` + `sessions()` + `exec({ sessionName })` replay to exit 0; `ephemeral: true` rejects `sessionName` | `AT-004-04`, `AT-004-05` | `INV-005` | `blocked` (exit 20) | Not claimed locally (requires Railway tcp-proxy) |
| `SPIKE-10` | `maxOutputBytes`/`truncated` without `SIGPIPE`; >8 MiB artifact streamed via `files.read` with SHA-256 equality; scrollback observation | `AT-004-04`, `AT-004-05` | `INV-013` | `blocked` (exit 20) | `LOCAL-04` |
| `SPIKE-11` | Repeat fresh-VM `@sha256:` digest equality, semaphore queueing below workspace sandbox cap, Playwright + k6 representative runs, startup/exec/cleanup timing & rate-card cost capture | `AT-004-02`, `AT-004-04` | `INV-005` | `blocked` (exit 20) | Pinned digests resolved from registries; cost model implemented |
| `SPIKE-12` | Explicit `destroy()` of successful, command-failed, and image-failed (`SandboxFailedError.id`) sandboxes; zero orphans via `Sandbox.list()` + paginated GraphQL; protected website post-check unchanged | `AT-002-01`, `AT-004-05` | `INV-001`, `INV-004` | `blocked` (exit 20) | Zero leftover local Docker containers/networks/images |

## 6. Unblocking Live Acceptance & Independent QA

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

4. Optional flags for full coverage:
   - `SPIKE_ALLOW_PRIVATE_PROBE=1` and `SPIKE_PRIVATE_TARGET_HOST="<synthetic>.railway.internal"`
     enable `SPIKE-07` against an approved synthetic private target.
   - `SPIKE_ARTIFACT_UPLOAD_URL` (+ `SPIKE_ARTIFACT_UPLOAD_TOKEN`) exercises the real
     destination-scoped upload path in `SPIKE-05`.
   - `SPIKE_WORKSPACE_SANDBOX_CAP` (default `5`) and `SPIKE_QUEUE_CONCURRENCY` (default `2`, always
     clamped `< cap`) configure `SPIKE-11`; `SPIKE_COST_PER_VCPU_SEC`, `SPIKE_COST_PER_GB_SEC`, and
     `SPIKE_COST_PER_EGRESS_GB` set the explicit rate card used for measured cost estimates.
5. Hand `results/live-report.json` plus this document to an independent security reviewer
   (`needs-independent-qa`) to reproduce all `SPIKE-*` / `AT-004-*` checks on Railway before removing
   the unreviewed-execution block on Issue #16.
