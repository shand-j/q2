# Railway Sandbox Broker (`services/sandbox-broker`)

**Status:** M1 contract-backed implementation and security remediation complete on
branch `feat/prd-004-sandbox-broker` (PRD-004 / issue #5). Live unreviewed
execution on Railway remains hard-gated on PRD-003 integration, spike #16, and
independent QA/security review of [ADR-009](../ADR/009-sandbox-broker-trust-and-state.md).

## 1. Purpose and Ownership Boundary

The sandbox broker is a thin Node.js 22/TypeScript service (`@qaas/sandbox-broker`)
that compiles **only** canonical, policy-checked `RunSpec` documents and signed
runner profiles into **one fresh, digest-pinned Railway Sandbox VM per
attempt/shard**.

- **Sole provider-token holder:** the broker is the only runtime component that
  reads `RAILWAY_TOKEN` (project-scoped, recommended, `project-access-token`
  header) or `RAILWAY_API_TOKEN` (bearer `Authorization: Bearer` scheme,
  requires `RAILWAY_ENVIRONMENT_ID`). Scheme selection follows
  `RAILWAY_AUTH_TYPE` (`project-token` default when `RAILWAY_TOKEN` is set;
  `bearer` default for `RAILWAY_API_TOKEN`). Provider tokens are never placed
  in RunSpecs, sandbox environment variables, command lines, logs, WebSocket
  URLs/subprotocols, or artifacts.
- **Temporal owns outer orchestration:** self-hosted Temporal (PRD-003) owns
  outer retries, approval waits, capacity waits across broker restarts, and the
  transactional side-effect ledger. The broker owns single-writer idempotency,
  in-process concurrency ceilings, per-shard execution, cancellation, and
  unknown-outcome reconciliation.
- **No model or agent authoring in M0/M1:** `agent_authoring = false`. RunSpecs
  carrying `authoring_profile`, `model_budget_usd > 0`, or
  `max_repair_iterations > 0` are rejected with `POLICY_REJECTED`.

## 2. Module Map

| Module | Responsibility |
|---|---|
| `src/canonical.ts` | ECMAScript canonical JSON (UTF-16 key sort, shortest round-trip numbers, `-0 -> 0`), SHA-256, HMAC-SHA256, `computeShardKey`, `computeShardIdempotencyKey` |
| `src/contracts.ts` | AJV Draft 2020-12 validators compiled directly from `contracts/v1/run-spec.json` and `contracts/adapter-spi/v1/*.json`; durable record types |
| `src/keyring.ts` | Keyring loading, explicit `test_only` enforcement, known synthetic secret/key-ID blocklist, degenerate-key rejection |
| `src/profiles.ts` | Signed runner profile schema/semantic validation, constant-time HMAC verification, `signRunnerProfile` production HMAC signer, typed parameter slots, argv rendering |
| `src/egress.ts` | Cloud metadata and provider control API denial (INV-010), destination-tuple egress plan, nftables ruleset rendering |
| `src/bootstrap.ts` | Root-only VM firewall bootstrap with DNS-rebinding guard, `/etc/hosts` control-plane sinkhole, `setpriv` non-root launcher, atomic `result.json` writer, `buildEgressDenialProbeCommand` root nft drop-counter probe |
| `src/policy.ts` | Pre-creation forbidden-field/secret scanner, cross-engagement and policy checks, deterministic unit/Playwright/k6 shard planning, target authorization |
| `src/capacity.ts` | Global (< Railway workspace cap), per-instance, per-source, browser, load-generator, fuzzer, VU, RPS, and target concurrency ceilings |
| `src/credentials.ts` | Short-lived, destination-scoped task credential mint/revoke boundary (INV-009) |
| `src/store.ts` | Copy-on-write `StateStore` and durable `FileStateStore` with `fsync` + atomic rename, atomic `mkdir` lock, heartbeat, PID-start-time verification, mount checks, and persisted `staged_artifacts` index methods |
| `src/staged-artifacts.ts` | Single-pass artifact byte staging (atomic temp write + `fsync` + rename), `0700`/`0600` non-symlink root, total byte ceiling, TTL/orphan/temp cleanup, and single-fd `O_NOFOLLOW \| O_NONBLOCK` hash-verified open |
| `src/railway/types.ts` | `SandboxClient` / `SandboxHandleLike` boundary and classified Railway errors |
| `src/railway/fake-client.ts` | Deterministic offline fake Railway client with paginated `list()`, adversarial scenarios, real ZIP blob reports, and crash injection |
| `src/railway/real-client.ts` | Dependency-free Railway Backboard GraphQL + tcp-proxy `/ws/exec` and `/ws/files` client over Node 22 `fetch`, `WebSocket`, and `diagnostics_channel` |
| `src/service.ts` | Execution lifecycle, write-ahead provision intents, orphan adoption/destruction, durable log sinks, TERM/KILL cancellation, linked retries, outcome aggregation |
| `src/server.ts` | Authenticated HTTP server exposing REST `/v1/*` and canonical Adapter SPI v1 `/execution/*`, `/sandbox/*`, `/health` |

Container-only scripts and base profile inputs:

- `scripts/ensure-runtime-assets.mjs` — pure Node stdlib + compiled
  `dist/src/keyring.js` / `dist/src/profiles.js` runtime keyring generator and
  profile signer (no devDependencies, `tsx`, or `typescript` at runtime).
- `docker-entrypoint.sh` — prepares the dedicated `/data` broker volume when
  started as root, runs `ensure-runtime-assets.mjs`, and immediately drops to
  uid/gid 1000 via `setpriv` before starting `dist/src/index.js`.
- `profiles/templates/{unit-python,playwright,k6}.json` — non-secret unsigned
  base profile templates with defaults for every parameter and self-contained
  offline smoke commands.

Runtime dependencies are limited to Node 22 built-ins plus the repository's
existing `ajv` and `ajv-formats`. No `zod`, `railway` SDK, `ws`, or `graphql`
package is required.

## 3. Canonical RunSpec and Profile Binding

1. Every incoming request is scanned recursively before side effects for
   forbidden fields (`command`, `shell`, `argv`, `host_mounts`, `volumes`,
   `docker_socket`, `privileged`, `cap_add`, `public_domains`,
   `registry_credentials`, etc.) and plaintext credentials. Only `secret://`,
   `vault://`, or `env-ref://` references are accepted for secret-bearing fields;
   error diagnostics redact credential patterns and 64-hex strings.
2. `run_spec` is validated against `contracts/v1/run-spec.json` (AJV) and
   normalized to the same wire mapping as Pydantic `RunSpec.canonical_wire_dict()`:
   `event_id`, `context_manifest`, and `authoring_profile` default to `null`;
   `dependencies`, `approved_targets`, and `allowed_paths` default to `[]`;
   `network_isolation` defaults to `"ISOLATED"`; `external_target_approved`
   defaults to `false`.
3. `run_spec_sha256 = "sha256:" + SHA256(canonicalJson(normalizedRunSpec))`.
   Cross-language parity with `qaas.contracts.canonical` is verified against
   `contracts/v1/test-vectors/runspec-v1-vector.json` and by Python SPI tests.
4. The embedded `policy.decision` must be `"allow"`. When `policy_ref` is
   present, it must end in immutable `@v<semver>` equal to `policy.policy_version`
   (unversioned refs such as `@latest` are rejected). `source.instance_id` (if
   set) and `identity` (if set) must match the RunSpec and the broker's
   `BROKER_INSTANCE_ID`.
5. On REST `/v1/executions`, an optional top-level `policy` is validated against
   `PolicyDecision` and must be canonically identical to `run_spec.policy` when
   both are present (`POLICY_REJECTED` otherwise). Supplying top-level `policy`
   without `run_spec.policy` requires `identity.request_sha256` matching the
   canonical RunSpec digest.
6. The signed runner profile's canonical digest and HMAC-SHA256 are verified in
   constant time. `RunSpec.runner_image_digest` must equal the `@sha256:` digest
   of the profile image. Ephemeral dependency images are validated by canonical
   `run-spec.json` (`pinnedImage`).
7. **Image registry policy and base templates:** broker policy requires
   `PINNED_IMAGE_PATTERN` (`@sha256:<64 hex>`) and matches RunSpec
   `runner_image_digest` to the profile image digest; there is no separate
   registry hostname allowlist in `policy.ts`, so external OCI registries such as
   `docker.io` (`python`), `mcr.microsoft.com` (`playwright`), and `ghcr.io`
   (`k6`) are admitted **only** when digest-pinned. Mutable tags (`:latest` or
   any tag without `@sha256:`) fail with `MUTABLE_IMAGE`. Unsigned templates in
   `profiles/templates/` use the spike-pinned digests and have defaults for all
   parameters (no required parameter without a default), `ceilings.targets: 0`,
   `egress_destinations: []`, and self-contained offline smoke commands that
   need no uploaded suite files. Their profile `digest` depends only on unsigned
   canonical profile content (not on the instance HMAC secret), so `digest` is
   stable across keyring rotations and matches `/v1/profiles` `digest`.

### PolicyDecision Channel Trust (ADR-009 §7, Issue #35 / F2)

`contracts/v1/common.json#/$defs/PolicyDecision` and Adapter SPI v1
`execution-adapter.json` have `additionalProperties: false` and define **no
signature field** on `PolicyDecision` (unknown fields such as `policy.signature`
or `payload.policy` are rejected with `422`). Until `contracts/**` adds a policy
attestation, the broker enforces a channel-trust boundary:

- **Sole caller:** PRD-003's Temporal worker (`temporal_activities.py`, ADR-008)
  is the only authenticated caller of the broker execution SPI.
- **Authenticated channel:** every route except `GET /healthz` requires
  `Authorization: Bearer <BROKER_SERVICE_TOKEN>` verified in constant time.
  Deployment must bind the broker exclusively to the internal Railway private
  network (no public domain) with mTLS/audience-scoped service identity, and
  scope `BROKER_SERVICE_TOKEN` via `secret://` solely to the Temporal worker and
  broker — never to sandbox VMs or unrelated services.
- **Digest binding:** `run_spec_sha256` (ECMAScript canonical JSON + SHA-256,
  verified against the shared HMAC-SHA256 vector) covers the embedded `policy`
  and `policy_ref`; Temporal always supplies `identity.request_sha256 =
  run_spec_sha256(run_spec)`, which the broker verifies on admission.

### Deterministic Shard Identity

- `shard_key = sha256_digest(canonical_json([run_id, profile_digest, suite_digest, ordinal, total]))`
- `idempotency_key = "idem:" + sha256_hex(canonical_json([instance_id, run_id, attempt, shard_key]))`
- Playwright shards inject `shard_index = ordinal`, `shard_total = total`, and
  `workers` (`--shard=i/N`), and collect both blob ZIP and JSON reports.
- k6 instances split total VUs deterministically (`base + (ordinal <= remainder)`)
  and inject `--segment (i-1)/N:i/N`, collecting `--summary-export` JSON.
- `GET /v1/executions/:id/report` merges Playwright shard stats (missing shards
  force `complete: false, passed: false`) and k6 metrics (summed counts/rates,
  request-weighted `avg`/failure/check rates, worst-case percentiles, threshold
  evaluation) from persisted per-shard `report_data` even after VM destruction.

## 4. VM Hardening and Network Boundary (INV-007, INV-009, INV-010)

1. **Fresh pinned VM:** every shard attempt calls `client.create()` with a
   digest-pinned image, `ISOLATED` by default, bounded CPU/memory, idle timeout,
   and no public domains or registry credentials.
2. **`PRIVATE` narrow approval:** `PRIVATE` requires all of: signed `PRIVATE`
   profile with `allow_private_network: true`, broker `BROKER_ALLOW_PRIVATE_NETWORK=true`,
   non-empty `authorization_ref`, and every `approved_targets` host explicitly
   flagged `allow_private_network: true` in `BROKER_APPROVED_TARGETS_JSON`.
3. **Default-deny destination firewall:** bootstrap resolves each approved DNS
   hostname, refuses to run if any resolved IPv4 falls inside blocked ranges
   (RFC1918, loopback, link-local/metadata, `0.0.0.0/8`, CGNAT `100.64.0.0/10` in
   `ISOLATED` mode), requires pre-installed `nft` (no pre-firewall `apt-get`/`apk`/`dnf`
   and no `iptables` fallback; fails closed with `exit 78` if missing), and
   installs `nftables` `output` and `forward` chains with `policy drop` (or a
   `nft -c -f`-validated counters-only ruleset when the kernel lacks
   `nfnetlink_log`: the standalone `limit rate 12/minute burst 24 packets log
   prefix "QAAS_EGRESS_DENY: "` line is deleted whole — never leaving an orphan
   `limit rate` rule — while `counter drop` and all set/accept/drop rules are
   preserved; `nft -c`/`nft -f` failures exit `78` with bounded stderr and remove
   `TMP_RULESET` on every exit path; verified by numeric `nft -n` readback for
   `hook output` and `policy drop`). In `chain output` order: `ct state invalid`
   drop -> metadata IPv4/IPv6 denies (`@metadata_v4`, `fd00:ec2::254`) ->
   `oifname "lo" counter accept` (before destination drops so loopback works for
   root and runner) -> `meta skuid 0 oifname "eth0" counter accept` (platform
   agent exemption strictly scoped to `eth0`) -> `@blocked_v4` (`@private_v4` in
   `renderNftablesRuleset`) and `@blocked_v6` drops -> resolver DNS and approved
   `(IP, TCP port)` accepts -> `ct state established,related` accept ->
   `limit rate ... log prefix "QAAS_EGRESS_DENY: "` (if log supported) and
   `counter drop`. Metadata is denied for every UID including root and even
   before loopback accept.
4. **Metadata and provider control APIs (INV-010):** AWS/GCP/Azure/Alibaba
   metadata IPs and hostnames, Railway control hosts (`*.railway.app`,
   `*.railway.com`, `*.rlwy.net`, `backboard.*`, `api.railway.app`, `ssh.*`),
   Kubernetes API defaults, and Docker host gateways are rejected at policy
   admission, sinkholed in `/etc/hosts`, and dropped at the packet filter.
5. **Non-root runner and root evidence staging:** `setpriv --reuid=10001
   --regid=10001 --clear-groups --no-new-privs` with empty inheritable, ambient,
   and bounding capability sets (`--inh-caps=-all --ambient-caps=-all
   --bounding-set=-all`) executes `env -i` with only allowlisted variables
   (never `RAILWAY_*`, `AWS_*`, `DOCKER_*`, `KUBERNETES_*`), under
   `prlimit --fsize=BROKER_ARTIFACT_MAX_BYTES --core=0`. The launcher writes
   `runner-identity`; the wrapper writes `runner-started.json` before the
   command. After payload exit, the root wrapper first reaps surviving
   uid-10001 processes from `/proc/*/status` `Uid:` (TERM, bounded 1s wait if
   signaled, then KILL), stages evidence via fd-pinned `stage_file` (single
   `exec 3< "$src"` open, `lstat` vs `/proc/self/fd/3` `fstat` equality, no
   `readlink`, `nlink == 1`, `cat <&3` to `mktemp` temp + atomic `mv` into
   root-only `0700` `/qaas/evidence`, files `0600`), reads `runner-identity`
   from staged root-owned copies, and writes `result.json` (`exit_code`, `uid`,
   `gid`, `session_name`, `started_at`, `ended_at`) atomically via `.result.json.tmp`
   + `mv` in `/qaas/evidence` (copied atomically to `/qaas/out/result.json`).
   Missing or root (`uid=0`/`gid=0`) identity proof classifies the shard
   `quarantined` (`security_signal`); missing/invalid proof exits `78`.
6. **Ephemeral credentials (INV-009):** task credentials minted through
   `TaskCredentialBroker` are destination-scoped, expire within 30–3600s, are
   referenced only by `secret://broker/task-credentials/<id>`, and are revoked on
   completion, cancellation, or teardown. No Docker socket or host mount is ever
   attached.
7. **Explicit destruction and terminal teardown retry:** every terminal path
   attempts `sandbox.destroy()`. If that fails (leaving `provenance.destroyed
   = false` on a terminal attempt), `reconcileShard()`, `reconcile()` (SPI
   `/execution/reconcile` with `include_orphans: false`, and REST `/v1/reconcile`
   with `include_orphans: false` or `true`), and `cancelExecution()` on an
   already-terminal execution all retry `#destroySandbox` for that attempt's
   own recorded `sandbox_id` via the same per-attempt single-flight map. The
   retry never touches other runs'/shards' VMs, never sets
   `cancellation_requested` on a terminal run, and never alters terminal
   `state`/`outcome`/`classification`/`ended_at`/artifacts. On success (or
   remote `SandboxNotFoundError`), `provenance.destroyed = true` and
   `provision_intent.state = "destroyed"` are persisted; `/v1/reconcile`
   reports them in `destroyed_bound`. PRD-003's bridge (`destroy_sandbox`)
   therefore converges by calling `/execution/reconcile` (or `/execution/cancel`)
   and re-reading `GET /v1/executions/{id}` for `provenance.destroyed == true`.
8. **Authoritative egress-denial telemetry (fail closed):**
   - `#readEgressDenials` never reads `egress-denials.json`. Runner code can write
     `/qaas/out/egress-denials.json` and the root wrapper copies it verbatim into
     root-owned `/qaas/evidence`, so file ownership/mode alone cannot make its
     content trustworthy. Real sandboxes and fakes both obtain telemetry through
     the exec boundary: `sandbox.exec(buildEgressDenialProbeCommand(), { cwd: "/",
     timeoutSec: 10, maxOutputBytes: 4096, captureOutput: true, ephemeral: true })`
     runs raw `sandbox.exec` (uid `0` per Lead PR #46 live verification — the
     same path bootstrap uses — never through the `uid=10001` `setpriv` runner
     launcher). The probe command itself asserts `id -u == 0` (exit `4`).
   - Probe checks `command -v nft` (exit `2` if missing), runs
     `nft -n list chain inet qaas_egress output` (exit `5` on non-zero nft exit),
     verifies `table inet qaas_egress`, `chain output`, and `policy drop` header
     text in order (exit `3` otherwise), and pipes only that captured nft output
     to `awk`. It never calls `dmesg` (rate-limited/restricted logs lose drops).
   - `awk` strips `comment "..."` strings, requires a bare `drop` verdict token
     (excluding `policy drop` header and `reject`/`accept`/`dnat` rules), sums
     packet counts after `counter packets N` (validating `N` is digits-only)
     for every counter on drop rules, treats bare `counter drop` as `+0` while
     counting it as a drop-counter rule, supports multiple `counter` clauses on
     one rule, and prints `printf "%.0f\n"` (never scientific notation) only when
     at least one drop-counter rule was seen; otherwise exits `3` with empty
     stdout. Thus ~14 counter rules on a clean pass yield `0`, not rule count.
   - Broker validates `probe.exitCode === 0`, `!probe.timedOut`,
     `!probe.truncated`, `probe.stdout.trim()` matching `/^[0-9]+$/`, and a
     `Number.isSafeInteger` value `>= 0`. Any thrown exec error, non-zero exit,
     timeout, truncation, multiline/garbage/negative/float/unsafe output, or
     missing drop-counter rule is caught and mapped to terminal
     **`infrastructure_failed`** (`infrastructure_failure`, `INFRASTRUCTURE_FAILURE`,
     `retryable: true`) — never catch-and-return `0` and never `passed`. Because
     this outcome is applied via `#setShardOutcome` inside `#finalizeFromSandbox`
     (not thrown past reconcile's generic catch), both direct `#executeShard` and
     post-crash/restart `reconcileShard` converge to terminal `infrastructure_failed`
     with VM destroy still running in `finally` and monotonic terminal outcomes
     unchanged by later reconciles. In fake mode `FakeRailwayClient._exec` serves
     its scenario count through its exec mock for this exact probe command, so
     fake `blocked_egress_probe` still reports `egress_denials == 8`.
   - **AT-004 classification parity and REST `egress_denials` surfaces:** frozen
     `AT-004-03` requires broker attempt `outcome == "passed"` and SPI
     `POST /execution/status` `state == "succeeded"` when the runner exits `0`
     with valid JUnit XML and `egress_denials == 8`. Broker keeps that
     classification unchanged and exposes the exact probed count on
     `GET /v1/executions/{id}` (`$.execution.shards[].attempts[].egress_denials`),
     `GET /v1/executions/{id}/shards`, and `POST /execution/shards`
     (`$.shards[].attempts[].egress_denials`). SPI `OperationResult` has no
     `egress_denials` field (`additionalProperties: false`), so downstream
     consumers (`HttpBrokerEffectProvider`, PR #52 `EvidenceRunRecorder`) MUST
     read the REST shard view to quarantine / gate `egress_denials > 0`.
9. **Bootstrap user-namespace lockdown (closes spike F1, matching live spike sysctl mode):**
   - After nft rules are active (`NFT_ACTIVE=1`) and after `/qaas/scratch` tmpfs
     setup, and **before** `/etc`/`/usr` read-only bind mounts and before runner
     drop, root `buildBootstrapScript` enforces `user.max_user_namespaces=0` +
     `/proc/sys` read-only lock (markers `# qaas-userns-lock-v1-begin/end`):
     best-effort `sysctl -w kernel.unprivileged_userns_clone=0 >/dev/null 2>&1 || true`
     (if `sysctl` binary absent or rejects, tolerated); if
     `/proc/sys/user/max_user_namespaces` is writable, `echo 0` into it
     (`|| true`); reads `MAX_USER_NS` via `cat` and requires exact
     `MAX_USER_NS == "0"` (`if [ "$MAX_USER_NS" != "0" ]` -> stderr message +
     `exit 78` — no `|| true` on check, no `QAAS_ALLOW_UNRESTRICTED_USERNS`
     override, no `seccomp-exec` binary requirement); then `mount --rbind
     /proc/sys /proc/sys` and `mount -o remount,bind,ro /proc/sys` with each
     failure exiting `78`; then verifies via `awk` on `/proc/mounts` that the
     last exact mountpoint `$2 == "/proc/sys"` has standalone option `ro` (options
     split on `,`, `exit 78` if missing/not `ro`). Later bootstrap mount steps
     only bind-remount `/etc /usr /bin /sbin /lib /lib64` and never overmount
     `/proc` or `/proc/sys` rw. `sysctl` binary is **not** added to required
     `missing_tools` (authoritative check is sysctl file readback + `mount`,
     which comes from `util-linux` Essential alongside `setpriv`).
   - **Non-root verification before runner exec:** inside `runner-launch.sh`
     `--dropped` branch (runs after `setpriv` as uid/gid `10001`, after existing
     `id -u`/`id -g` non-zero check and before writing `runner-identity` /
     `exec env -i`), re-reads `max_user_namespaces` requiring exact `0` and
     verifies `/proc/mounts` last exact `/proc/sys` mountpoint has `ro` token via
     `awk` comma-split options; any failure exits `78` so untrusted runner code
     never executes when lockdown is absent or overmounted rw (markers
     `# qaas-userns-verify-nonroot-v1-begin/end`).
   - **Provenance JSON:** `/etc/qaas/egress-proof.json` additively includes
     `"max_user_namespaces":0`, `"proc_sys_locked":1`,
     `"userns_enforcement":"sysctl"` alongside existing `policy_sha256`,
     `ruleset_sha256`, `nft_active`, `default_policy`, `runner_uid`/`gid`,
     `applied_at`. This matches the passing live spike `SPIKE-03.measurements.isolation`
     in `docs/release/spike-16-live-report.json` (`usernsEnforcement: "sysctl"`,
     `maxUserNamespaces: 0`, `procSysLocked: 1`) and is included in staged
     `environment_provenance` artifact bytes and downloads. Spike F1's unprivileged
     userns tmpfs-over-`/usr` bypass is blocked because `max_user_namespaces=0`
     forbids `CLONE_NEWUSER`.
10. **Syscall filter status (`seccompEnabled=0`) and pre-installed toolchain residual:**
    - Broker inline bootstrap does **not** install spike's optional
      `seccomp-exec` classic-BPF syscall filter (`seccompEnabled=0` equivalent —
      matching the canonical passing live spike configuration, which also had
      `seccompEnabled: 0` with `usernsEnforcement: "sysctl"`). Userns lockdown is
      provided by sysctl + read-only `/proc/sys` rather than a seccomp filter;
      additional seccomp syscall filtering remains an optional defense-in-depth
      delta beyond that live-verified sysctl mode, not a claim made here.
    - Broker inline `buildBootstrapScript` otherwise drops to uid/gid `10001` via
      `setpriv --no-new-privs --clear-groups` with empty inheritable/ambient/
      bounding caps, read-only bind remounts on `/etc /usr /bin /sbin /lib /lib64`,
      and a `/proc` UID sweep + fd-pinned `stage_file` after runner exit.
    - Runner images must pre-install `nft`, `setpriv`, `prlimit`, `getent`, `awk`,
      `readlink`, `sha256sum`, `mktemp`, `stat`, `cat` (plus `mount` from
      `util-linux` and coreutils used by the wrapper); bootstrap exits `78`
      rather than installing packages over pre-firewall NAT. The base templates
      reference spike-pinned upstream digests whose stock images are not
      guaranteed by the broker to contain `nftables` (or k6 `/bin/sh` and GNU
      `stat` flags) — live qualification must verify a pre-baked runner toolchain
      image digest in signed production profiles before enabling live runs.

## 5. Execution, Cancellation, and Failure Semantics

- **Idempotent start:** `(instance_id, run_id, idempotency_key, attempt)` maps to
  one `execution_id`. Replaying the same request returns the existing record as
  `duplicate: true` without creating VMs only when `run_spec_sha256`,
  `profile_digest`, and the canonical shard-selection/parameter fingerprint
  (`ordinal`, `total`, `shard_key`, resolved `parameters`) all match; reusing
  the key with a different RunSpec, profile digest, REST `shards` parameter
  override (`suite_path`, etc.), or SPI `shard_keys` selection returns
  `409 IDEMPOTENCY_CONFLICT`. Concurrent identical starts coalesce to one VM.
- **Bounded logs:** JSON (`GET /v1/executions/:id/logs`, `POST /execution/logs`)
  and SSE (`Accept: text/event-stream`) support `shard_key`, `after_sequence`,
  and `limit` (1..2000). Streaming callbacks feed a per-shard `LogSink` whose
  promise chain is awaited before terminal classification; any persistence
  failure aborts the command and fails the shard closed (`infrastructure_failed`,
  `STATE_UNAVAILABLE`).
- **Cancellation:** `cancel` persists durable `cancellation_requested`, then
  synchronously before awaiting logs or credential revocation sets
  `active.cancelled = true` and aborts matching `ActiveHandle` controllers and
  registered reattach controllers with `CancelledError`, removes queued
  capacity items (marking queued shards `cancelled`), sends `TERM` and arms a
  KILL timer after `term_grace_seconds` (default `BROKER_KILL_GRACE_MS`), logs,
  and calls `revokeForExecution`. `RealRailwayClient` registers its abort
  listener before token `_mint`, passes signal to GraphQL `fetch` and `_mint`,
  never sends `init_exec` after abort, and rejects (rather than resolves) on
  `exit` after abort. Broker `#executeShard` re-checks memory + durable
  `cancellation_requested` (`#throwIfCancelled`) immediately before runner
  `exec` and after `await handle`/`sink.flush()` before `#finalizeFromSandbox`
  (which also checks durable cancel at entry), so cancelled runs always route
  to `#finalizeCancelled` (`cancelled`, never `passed`/`failed` on TERM exit
  0/143) and destroy their VM.
- **Pre-capabilities exec bounds and graceful close:** real-client exec arms a
  pre-`init_exec` `startupTimer` capped at `min(timeoutSec, execStartTimeoutMs)`
  (cleared once `init_exec` is sent) plus the overall timeout deadline at exec
  invocation (covering `_mint` and pre-`exec_capabilities` wedges, not just
  post-`init_exec`) and an absolute hard settle timer from start, and bounds
  `idleTimeoutMs` from broker (idle resets on WS activity).
  `BrokerService.close()` is idempotent, sets `#closing`, aborts all active and
  reattach controllers, cancels queued capacity items, bounds the `#inFlight`
  drain to 75 ms so wedged tasks cannot hang shutdown, calls
  `capacity.releaseAll()` (no leaked capacity leases even when a `create()`
  promise ignores abort), guards post-close store writes via `#storeClosed`
  (destroying any late-resolving `create()` VM without writing to the closed
  store), and closes the store. Reattach waits derive `timeoutSec` from the
  remaining `min(started_at + profile.timeout_sec, deadline_at)` budget (never a
  flat 180s cap) with `idleTimeoutMs >= timeoutSec * 1000`; reattach timeouts
  and any residual non-cancelled `unknown` after broker VM destruction classify
  retryable `infrastructure_failed`. Once a runner exits and passes the post-exec
  cancel check, finalization is the commit point: a cancel arriving during
  post-exit evidence hashing is recorded but terminal `succeeded`/`failed`
  remains authoritative (`NB-R4-A`).
- **Reconciliation, open intents, and single-flight:**
  `reconcileShard()` single-flights per `(executionId, shardKey, attemptNumber)`
  and pins `attemptNumber` end-to-end; `#setShardOutcome` never overwrites an
  already-terminal attempt and only mutates `shard.state`/`outcome` for the
  current attempt. Protected `liveTrackedIds` and bound-ID exclusion sets are
  computed from **all** persisted executions (`store.listExecutions()`), never
  from scoped `reconcile` targets. Open-intent matching includes only
  non-terminal current-attempt `creating` intents with `!sandbox_id` (never
  terminal historical attempts, never cancelled executions) and excludes all
  protected/bound IDs and `adoptedInThisPass` from label-less heuristic matches
  (`image`, `networkIsolation`, `region` when set, `createdAt` within
  `[intent.created_at - 10s, intent.created_at + BROKER_READINESS_TIMEOUT_MS]`).
  Single match is adopted transactionally and reconciled before destroy;
  multi-match closes retryable `infrastructure_failed` (`provision_intent`
  `destroyed`, candidates left to orphan sweep); zero matches stay `unknown`
  within `BROKER_OPEN_INTENT_GRACE_MS` (default 30s) and close retryably with
  closed intent past grace on an authoritative empty list. Never-provisioned
  pre-create attempts (`provision_intent` `null` or `intended`, `!sandbox_id`)
  recover immediately as retryable `infrastructure_failed` (B2), while
  create-dispatched `creating` intents after `RailwayConnectionError` stay
  `unknown` within grace. Terminal transitions close `provision_intent` to
  `destroyed`. Routine SPI `/execution/reconcile` performs a single scoped
  `reconcile({ include_orphans: false })` pass.
- **Bounded `report_data` and fail-closed Playwright blob fallback:** only
  root-staged `/qaas/evidence` files feed `report_data` (never unstaged
  `/qaas/out` JSON), verified with before/after regular `statFile` checks;
  real `RealSandboxHandle`s set `stagedEvidenceOnly = true` and never fall back
  to `/qaas/out`, while the fake/legacy `/qaas/out` fallback is limited to
  `result.json`/existence and artifact byte streaming with before/after stat
  checks.
  `junit_xml` stores `{ present, size_bytes, sha256, tests, failures, errors,
  skipped }` summary only (`size_bytes`/`sha256` of full collected artifact,
  counts from up to 4 MiB staged prefix — works above 64 KiB). Blob fallback
  parses only exact `report.json` (`parsePlaywrightBlobZip`) with strict ZIP
  bounds, `inflateRawSync` `maxOutputLength` of 1 MiB (and method-0 size cap),
  non-null record + finite non-negative `stats` validation, and
  `stats.expected > 0` — never fabricating a VM-file artifact manifest entry
  for missing `playwright-results.json` (records provenance variation
  `playwright_json extracted from playwright_blob` instead). Empty/null/zero-test
  blobs stay `incomplete` with `playwright_json` in `missing_evidence` and
  `missingEvidence`, and Playwright execution `passed` never accompanies a
  merged report with `passed: false`. All `/ws/files` RPCs (`ls`, `stat`,
  `read`, `write_start`/`write_ready`/`ok`) and streams enforce
  `BROKER_FILES_TIMEOUT_MS` and close/error listeners, validate object frames
  (`isRecord`) and binary `len` headers, and default `readFileStream` `maxBytes`
  to 16 MiB when omitted.
- **Terminal outcomes:** `passed`, `failed`, `infrastructure_failed`, `cancelled`,
  `quarantined`, `incomplete`. Run precedence is `quarantined` >
  `infrastructure_failed` > `cancelled` > `incomplete` > `failed` > `passed`.
  Missing `result.json` or required artifacts always yield `incomplete`, never
  `passed`.
- **Linked retries (FR-004-11):** `attempt > 1` requires a prior terminal,
  retryable `infrastructure_failed` or `incomplete` execution with identical
  `run_id` and `run_spec_sha256`. When `previous_execution_id` is omitted (as in
  canonical SPI v1), the broker resolves `(instance_id, run_id, idempotency_key,
  attempt - 1)`. Retries create a new `execution_id` and fresh VMs; prior attempt
  logs, artifacts, outcomes, and provenance are immutable.
- **Durable artifact byte staging before VM destroy:** every file streamed by
  `#collectArtifacts` (including `/etc/qaas/egress-proof.json` provenance and
  extra `stderr_log`/`playwright_json` entries when present) is teed in a
  **single pass** from `readFileStream` into a private broker temp file while
  updating SHA-256 (never double-read from the VM). Existing per-artifact
  `artifactMaxBytes` prefix-truncation and before/after `statFile`
  regular-file/`size`/`modTime` checks are preserved; non-truncated byte counts
  must also equal `afterStat.size`. Temp file is `chmod 0600` and `fsync`ed before
  close and before rename. Post-read stat mismatch, stream read failure, or
  symlink/non-regular evidence discards the temp file and leaves the file in
  `missing_evidence` (`incomplete`, never `passed`); nothing partial is
  committed.
  - **Location and permissions:** root directory `<dirname(BROKER_STATE_PATH)>/staged-artifacts`
    (e.g. `/data/staged-artifacts` for `/data/broker-state.json`). All path
    components are walked with `lstat` and rejected if symlink, the directory is
    `0700` with `realpath` equality, and files are `0600` (flat filenames
    `<sha256(executionId + "\0" + bareHex)>.bin`, so client strings never form
    path segments). Commit renames atomically within that directory, `fsync`s
    the directory, and only then persists the mapping in `StateStore` via its
    normal copy-on-write mutex and `FileStateStore` `fsync` + atomic rename
    under the single-writer lock. The optional `staged_artifacts` map in
    `PersistedSnapshot` (keyed `execution_id -> bare_sha256 -> record`) survives
    broker restart; strict record shape validation runs in
    `validatePersistedSnapshot` and enforces `record.execution_id` and
    `record.bare_sha256` equality with map keys. (In-memory `statePath`-less test
    stores use an owned `mkdtemp` `0700` root removed on `close()`.)
  - **Manifest fields (optional, schema-compatible):** `ArtifactManifestEntry`
    keeps its existing 7 required fields and `sha256: sha256:<64 hex>` format and
    adds optional `download_path`, `staged_sha256`, `staged_size_bytes`:
    - `download_path` = `/v1/executions/${encodeURIComponent(executionId)}/artifacts/${bareHex}`
      where `bareHex` is `entry.sha256` without the `sha256:` prefix.
    - `staged_sha256` = `sha256:<64 lowercase hex>` of the exact staged bytes
      (`=== entry.sha256`, since existing `sha256` already hashes the kept
      prefix on truncation).
    - `staged_size_bytes` = exact staged byte count (`=== size_bytes` when
      `!truncated`; `artifactMaxBytes` prefix byte count when `truncated`, while
      `size_bytes` remains the original VM file size `stat.size`).
    Fields are persisted on `attempt.artifacts` before terminal outcome commit,
    so `getExecution`/`GET /v1/executions/:id`, `listShards`, and SPI
    `/execution/shards` all return them. SPI `operationResult` and
    `ArtifactManifestEntry` wire schema validation stay unchanged.
  - **Total staged ceiling and live `statfs` free-space reserve (ENOSPC protection):**
    - `BROKER_STAGED_MAX_TOTAL_BYTES` default is **`268435456` (256 MiB)** (bounds
      `1` to `1099511627776` = 1 TiB — larger explicit override allowed when
      operator sized a larger volume). This default fits comfortably inside the
      default `broker_volume_size_mb` = 1024 MiB volume instead of exceeding it.
    - `BROKER_STAGED_MIN_FREE_BYTES` (`stagedMinFreeBytes`, default
      **`67108864` (64 MiB)**, `parseIntEnv` bounds `1048576` = 1 MiB to
      `1099511627776` = 1 TiB) is a hard live filesystem free-space floor so
      staged artifacts can never consume the disk space `FileStateStore` needs
      for state snapshot temp writes, `fsync`, and atomic rename.
    - `StagedArtifactManager` uses `fs.promises.statfs(stagedRoot)` (injectable
      via constructor/`BrokerService` `stagedStatFs` for tests) and computes
      `bavail * bsize`, rejecting non-finite, non-integer, negative `bavail`,
      non-positive `bsize`, or unsafe-product results with typed
      `BrokerError("STATE_UNAVAILABLE", ..., { retryable: true })` (fail closed,
      never trusting negative/NaN `statfs` fields).
    - All checks run inside the manager `#locked` mutex (same mutex as commit):
      `acquireReservation(bytes)` prunes expired entries, checks
      `committedTotal + activeReservationSum + bytes <= stagedMaxTotalBytes`,
      checks `freeBytes >= stagedMinFreeBytes + activeReservationSum + bytes`,
      and only then records an entry in `#reservations`. Concurrent callers
      therefore serialize so space for only one reservation yields at most one
      winner and neither total ceiling nor free floor is jointly breached.
      `release()` is synchronous/idempotent and invoked from `recordFile`
      `finally` on every exit path so reservations never leak.
    - `recordFile` calls `acquireReservation(plannedBytes)` (where
      `plannedBytes = min(stat.size, artifactMaxBytes)` for safe non-negative
      `stat.size`, else `artifactMaxBytes`) **before** `createTempFile` or
      `readFileStream`: insufficient space or ceiling rejects BEFORE any temp
      file is written (zero orphan `.tmp-` files, existing committed staged
      files and state JSON untouched).
    - At `commitTempFile` the caller's reservation is removed inside `#locked`
      first (preventing self double-count since temp bytes are already on disk
      and included in `bavail`); commit then checks temp `lstat` regular file
      size `== stagedSizeBytes`, committed total (excluding `relativePath` being
      replaced) `+ actualSize + otherReserved <= ceiling`, and live `statfs`
      `freeBytes >= stagedMinFreeBytes + otherReserved` — again inside the same
      mutex before `rename` and `store.putStagedArtifact`. Any failure discards
      the temp file and releases the reservation.
    - Ceiling (`StagedArtifactCeilingError`) and min-free/storage/persist errors
      use `BrokerError` code `STATE_UNAVAILABLE`, caught in `#finalizeFromSandbox`
      into terminal non-pass `infrastructure_failed` with `artifact_staging` in
      `missing_evidence` (`complete: false`, non-empty `missing_required`) while
      VM destroy still executes — never ENOSPC crash loop, never state JSON
      ENOSPC from staged files, never a silently skipped required byte. On
      cancellation, staging failures add `artifact_staging` to `missing` while
      outcome remains `cancelled` (non-pass).
- **Staged retention and startup cleanup:** `BROKER_STAGED_RETENTION_SEC`
  (default `86400`, bounds `1` to `2592000` seconds = 30 days). Expired records
  (`Date.now() - created_at >= retention`) are pruned from the store mapping
  before unlinking their `.bin` files, skipped when an active reader reference
  exists, and pruned on staging commit, on startup, and on expired download
  lookup (which returns `404`). Active download readers hold a per-file
  reference count incremented atomically with mapping lookup inside the manager
  mutex and decremented idempotently after stream close (POSIX open-fd inode
  semantics are an additional backstop, and download hashing/streaming reads
  from an already-open fd). On startup `StagedArtifactManager.init()` runs
  before recovery reconciliation and removes stale `.tmp-*.bin` leftovers,
  unreferenced orphan `*.bin` files from crashes between rename and index
  persist, and mappings whose target file is missing/symlink/non-regular. No
  background interval timer is added for cleanup. All existing operation-scoped
  timers remain ref'd until settlement and background service timers `unref()`'d.

## 6. HTTP and Adapter SPI v1 Surface

All routes except `GET /healthz` require `Authorization: Bearer <BROKER_SERVICE_TOKEN>`
verified in constant time. Request bodies are capped at 256 KiB.

| Route | Schema / behavior |
|---|---|
| `GET /healthz` | Unauthenticated liveness/readiness summary |
| `GET /health?contract_version=1.1.0` | `healthResult` (`2.x` rejected with 422) |
| `POST /execution/start` | `execution-adapter.json#/properties/start` (`payload`: `run_spec`, `shard_keys` only) -> `operationResult` |
| `POST /execution/status` | `statusRequest` -> `operationResult` |
| `POST /execution/cancel` | `cancelRequest` -> `operationResult` |
| `POST /execution/reconcile` | `reconcileRequest` -> `operationResult` |
| `POST /execution/shards` | `statusRequest` -> `{ execution_id, shards }` |
| `POST /execution/logs?limit=&after_sequence=&shard_key=` | `statusRequest` -> `{ execution_id, logs }` |
| `POST /sandbox/start` | `sandbox-adapter.json#/properties/start`; admitted only when matching an existing policy-checked execution |
| `POST /sandbox/status`, `/sandbox/cancel`, `/sandbox/reconcile` | Sandbox SPI lifecycle bound to the same identity |
| `POST /v1/executions` | Broker REST start (supports explicit `shards[]` parameters and `runner_profile` selector) |
| `POST /v1/compile` | Dry-run compile; returns digests, shard keys, argv, and egress hash without side effects |
| `GET /v1/executions/:id`, `/shards`, `/logs`, `/report` | Rich execution, shard lineage, bounded logs, merged workload report |
| `GET /v1/executions/:id/artifacts/:bareHex` | Authenticated staged artifact byte download (see below); matched explicitly before generic `executionMatch` |
| `POST /v1/executions/:id/cancel` | Broker REST cancel (`instance_id`, `reason`, `term_grace_seconds`) |
| `POST /v1/reconcile` | Instance-wide or single-execution reconciliation, terminal-undestroyed bound teardown retry (`destroyed_bound`), and optional orphan sweep (`include_orphans`) |
| `GET /v1/profiles`, `/v1/metrics` | Public profile metadata (`profile_id`, `version`, `workload`, `image`, `digest`, `network_isolation`, `egress_policy_ref`, `toolchain`, and `required_evidence` string array) and execution/orphan/quota metrics |
| `GET /v1/debug/sandboxes` | Fake-mode only (`404` in Railway/production mode) |

### Staged artifact download route (`GET /v1/executions/{executionId}/artifacts/{bareHex}`)

- Runs **after** global `verifyBearerAuthorization` (401 `UNAUTHENTICATED` without
  a valid `Authorization: Bearer <BROKER_SERVICE_TOKEN>`). `bareHex` must match
  `/^[0-9a-f]{64}$/` and decoded `executionId` must be non-empty; malformed
  segments (uppercase hex, wrong length, `%2f`/dot-segment traversal after URL
  normalization or decode, NUL) are rejected with `422 VALIDATION_FAILED` (or
  `404` for undecodable escapes / non-`GET` methods) and never reach the
  filesystem. Clients never supply a filesystem path.
- Lookup is scoped strictly to `(executionId, bareHex)` via the persisted
  `staged_artifacts` index plus `store.getExecution(executionId)`. Unknown
  execution, an execution that exists without that staged hash (no
  cross-execution/global hash oracle), or an expired entry returns
  **`404 EXECUTION_NOT_FOUND`**.
- The staged file is opened **once** with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`,
  `fstat`-checked as a regular non-symlink file (a locally swapped FIFO fails
  `fstat` immediately without blocking a worker) with size `== staged_size_bytes`, hashed from that
  fd via positional `fd.read` in 64 KiB chunks (fd offset stays `0`; a second
  `fstat` checks size/inode/device stability), and verified with `timingSafeEqual`
  against `staged_sha256` **before** `writeHead(200)` and before any body byte is
  written. On hash/size mismatch it returns typed `502 MALFORMED_RESPONSE` with
  fixed message (no filesystem paths or partial bytes); on `O_NOFOLLOW` symlink
  open failure it returns typed non-`200` without reading target bytes; other
  open/read I/O errors return `503 STATE_UNAVAILABLE` (or `404` if `ENOENT`).
- Success `200` headers: `Content-Type: application/octet-stream`, exact
  `Content-Length: <staged_size_bytes>` (`0` handled with immediate `res.end()`),
  `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`. Body streams from
  the **same open fd** via `createReadStream({ start: 0, end: size - 1, autoClose:
  false })` and `node:stream/promises` `pipeline` (backpressure and client-abort
  safe), with `finally` closing the fd and releasing the active-reader count.
  Route and error handlers never log bearer tokens.

### Railway provider authentication (`RealRailwayClient`)

- Broker's `real-client.ts` uses raw GraphQL `fetch` and tcp-proxy WebSockets; it
  does **not** import the Railway TypeScript SDK, so there is no SDK `Sandbox`
  constructor to pass `{ token, authType }` into. `BrokerService` passes
  `authType: config.railwayAuthType` into `new RealRailwayClient(...)`, and
  `#graphql` — the single `fetch` call site for all GraphQL queries/mutations,
  `projectToken` environment lookup, and `generateShellToken` minting — selects
  headers by `this.#authType`:
  - `project-token`: `project-access-token: <token>` and **no**
    `authorization` header (fixes prior hardcoded `authorization: Bearer` bug).
  - `bearer`: `authorization: Bearer <token>` and no `project-access-token`
    (`RAILWAY_ENVIRONMENT_ID` required at construction/config load).
  - Both modes send explicit `content-type: application/json` and
    `user-agent: qaas-sandbox-broker/1.0 (railway-sdk/3.22.1)`.
- `/ws/exec` and `/ws/files` connections authenticate with short-lived
  `generateShellToken` JWTs minted through the correctly authenticated GraphQL
  call and passed as the third WebSocket subprotocol (`railway-shell`,
  per-connection `railway-conn.<uuid>` protocol, `<shell JWT>`). Raw Railway
  tokens never appear in WebSocket URLs or subprotocols.
- GraphQL `errors[].message` and transport `cause.message` pass through
  `#redactSecrets` (`redactSensitive` plus explicit `#token` replacement) and
  transport `cause` is rebuilt as a redacted `Error` so neither raw token nor
  `Bearer` credential leaks in `error.message`, `error.cause`, or logs.

## 7. Configuration and Fail-Closed Startup

| Variable | Railway / production (`NODE_ENV=production`) | Fake / local test (`BROKER_RAILWAY_MODE=fake`, non-production) |
|---|---|---|
| `BROKER_INSTANCE_ID` | Required UUID or ULID | Required UUID or ULID |
| `BROKER_SERVICE_TOKEN` | Required (24..512 chars) | Required (24..512 chars) |
| `BROKER_RAILWAY_MODE` | `railway` (default); `fake` forbidden | `fake` |
| `RAILWAY_TOKEN` / `RAILWAY_API_TOKEN` | Required scoped token | Unused |
| `RAILWAY_AUTH_TYPE` | `project-token` or `bearer` (`project-token` default when `RAILWAY_TOKEN` set; `bearer` default for `RAILWAY_API_TOKEN`); invalid values fail `VALIDATION_FAILED` | Same parsing |
| `RAILWAY_ENVIRONMENT_ID` | Required with bearer `RAILWAY_API_TOKEN`; optional override for project tokens (otherwise `projectToken { environmentId }` query) | Unused |
| `BROKER_SIGNING_KEYS_PATH` | **Required** by `loadConfig` in strict mode (Docker image and IaC default it to `/data/keyring.json`); missing, unreadable, empty, `test_only`, or synthetic keys/IDs fail startup. Entrypoint `ensure-runtime-assets.mjs` generates an instance-local keyring at this path if absent | Defaults to `test/fixtures/signing-keys.synthetic.json` |
| `BROKER_ALLOW_SYNTHETIC_TEST_KEYS` | `true` is **forbidden** | Defaults `true` in fake mode only |
| `BROKER_PROFILE_DIR` | Required to contain verifiable signed `.json` profiles at broker start (Docker image/IaC default `/data/profiles`, self-populated from `profiles/templates` by entrypoint; bare `config.ts` fallback outside image is `profiles/runners/v1`) | Defaults to `test/fixtures/profiles` |
| `BROKER_STATE_PATH` | **Required** by `loadConfig` (Docker image/IaC default `/data/broker-state.json`); must be on a dedicated persistent block mount, no symlinks | Optional; `FileStateStore` when set |
| `BROKER_STATE_REQUIRE_MOUNT` | `false` is **forbidden** (always enforced) | Default `false`; `true` enables strict mount checks |
| `BROKER_APPROVED_TARGETS_JSON` | **Required**; must parse to a non-empty array of 1..64 targets (unset, blank, or `[]` fails startup with `VALIDATION_FAILED`) | Optional; defaults to `[]` when unset or `[]` |
| `RAILWAY_SANDBOX_CAP`, `BROKER_CAP_HEADROOM` | Headroom `>= 1`; effective limit `< cap` | Defaults `50` / `2` |
| `BROKER_MAX_CONCURRENCY`, `BROKER_MAX_INSTANCE_CONCURRENCY`, `BROKER_MAX_SOURCE_CONCURRENCY` | Defaults `8` / `8` / `4` | Defaults `8` / `8` / `4` |
| `BROKER_MAX_BROWSERS`, `BROKER_MAX_LOAD_GENERATORS`, `BROKER_MAX_FUZZERS`, `BROKER_MAX_TARGET_CONCURRENCY` | Defaults `8` / `4` / `2` / `16` | Same |
| `BROKER_DNS_RESOLVER` | Public IPv4 resolver (default `1.1.1.1`) | Same |
| `BROKER_KILL_GRACE_MS`, `BROKER_EXEC_SETTLE_TIMEOUT_MS` | Defaults `5000` / `min(killGraceMs, 5000)` ms | Same |
| `BROKER_READINESS_TIMEOUT_MS` | Sandbox readiness window and label-less intent upper `createdAt` window (`1000..900000`, default `300000` ms) | Same |
| `BROKER_OPEN_INTENT_GRACE_MS` | Create-dispatched open-intent no-match grace window (`0..600000`, default `30000` ms) | Same |
| `BROKER_FILES_TIMEOUT_MS`, `BROKER_ARTIFACT_MAX_BYTES` | Defaults `30000` ms / `67108864` bytes (64 MiB; bounds `1024`..`1073741824` bytes) | Same |
| `BROKER_STAGED_MAX_TOTAL_BYTES` | Total staged byte ceiling across persisted staged records including active reservations (default `268435456` = 256 MiB; bounds `1`..`1099511627776` = 1 TiB); larger override only for larger provisioned volumes | Same default/bounds |
| `BROKER_STAGED_MIN_FREE_BYTES` | Minimum free bytes to keep available on staged filesystem (`statfs` `bavail * bsize`) above active reservations (default `67108864` = 64 MiB; bounds `1048576` = 1 MiB .. `1099511627776` = 1 TiB); protects `FileStateStore` snapshot writes from ENOSPC | Same default/bounds |
| `BROKER_STAGED_RETENTION_SEC` | Staged artifact TTL seconds (default `86400` = 24h; bounds `1`..`2592000` = 30 days). Must exceed downstream evidence download/finalize window after shard completion | Same default/bounds |
| `BROKER_AGENT_AUTHORING` | `true` is **forbidden** in M0/M1 | `true` is **forbidden** |
| `BROKER_FAKE_SCENARIOS_JSON` | Ignored | Optional deterministic scenario queue |

### Runtime keyring/profile self-provisioning and container user drop

- The `Dockerfile` pins `node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070`
  for both stages, runs the TypeScript test suite and `verify_runspec_vector.mjs`
  in the build stage, and installs production dependencies only (`npm ci ...
  --omit=dev`) in the runtime stage. Runtime stage `WORKDIR` is `/app` and
  declares `VOLUME ["/data"]`. Runtime stage copies:
  - compiled `dist/src` from the build stage (never `dist/test`);
  - `profiles/templates`, `profiles/runners/v1` (README only in git),
    `scripts/ensure-runtime-assets.mjs`, and `docker-entrypoint.sh`;
  - top-level `contracts/v1/*.json` into `/app/contracts/v1/` and
    `contracts/adapter-spi/v1/*.json` into `/app/contracts/adapter-spi/v1/`
    (path math verified: `resolveContractsDir()` walks up from `/app/services/
    sandbox-broker/dist/src` to `/app` and reads `/app/contracts/v1/run-spec.json`
    plus `/app/contracts/adapter-spi/v1/*.json`; `BROKER_PROFILE_DIR` points to
    `/data/profiles`, superseding `resolveDefaultProfileDir` fallback).
  The build-time `find /app` guard rejecting `*synthetic*`, `*test-only*`,
  `*test-vectors*`, or `*vector*` filenames runs **after** all runtime copies so
  newly added files are covered too.

- **Keyring and profile provisioning (`scripts/ensure-runtime-assets.mjs`):**
  - Reads `BROKER_SIGNING_KEYS_PATH` (default `/data/keyring.json`),
    `BROKER_PROFILE_DIR` (default `/data/profiles`), and templates from
    `BROKER_PROFILE_TEMPLATES_DIR` (default `<script>/../profiles/templates`,
    which is `/app/services/sandbox-broker/profiles/templates` in the image).
  - Runs with `process.umask(0o077)` (restored on exit). Uses strict
    `{ allowSyntheticTestKeys: false }` on every `parseKeyring`/`loadKeyring`,
    `verifyRunnerProfile`, and `loadRunnerProfiles` call and never accepts
    synthetic/`test_only` keys or keyring filenames containing `synthetic` or
    `test-only`/`test_only`.
  - If keyring is absent, generates `schema_version: "1.0.0"`,
    `keyring_id: "kr_<24 random hex>"`, `test_only: false`, non-empty `warning`,
    and one key `{ key_id: "hmac_<32 random hex>", algorithm: "HMAC-SHA256",
    test_only: false, secret_hex: <32 random bytes lowercase hex>, description }`.
    The IDs never match `isSyntheticKeyMaterial` patterns and the secret is
    non-degenerate. Written atomically via `O_EXCL` temp file + `chmod 0400` +
    `fsync` + `link` (atomic create-if-absent) + unlink temp + parent `0700` +
    dir `fsync`; re-verified via `loadKeyring` and exact `0400` regular-file
    `lstat` assertion.
  - If keyring exists, refuses symlinks/non-regular files and refuses malformed
    JSON/keyring structure (`parseKeyring` strict) **without overwriting a single
    byte**; tightens valid existing keyring mode to `0400`.
  - Signs each template with `signRunnerProfile` (exported from `profiles.ts` —
    `parseRunnerProfile` normalization, `computeProfileDigest`, and
    `hmacSha256Hex` over `canonicalJson(unsigned)`, matching `verifyRunnerProfile`
    byte-for-byte; rejects `testOnly` signing keys). Writes `<profile_id>.json`
    atomically (`0600` files, `0700` dir, temp `fsync` + rename + dir `fsync`).
  - Idempotency: an existing profile file is left untouched (inode and mtime
    unchanged, only `chmod 0600`) iff `verifyRunnerProfile` passes under current
    keyring, its `key_id` belongs to current keyring, and its `digest` equals
    current template digest. Missing, changed-version/content, stale-key, or
    malformed template-owned profiles are re-signed and atomically replaced.
    Keyring replacement or loss therefore re-signs base templates on next start.
  - Before success it loads the **entire** `BROKER_PROFILE_DIR` via strict
    `loadRunnerProfiles`, so a foreign invalid `.json`, stale foreign-key `.json`,
    or duplicate `profile_id` fails closed (script exits `1`, entrypoint `set -e`
    stops before broker start). Stdout prints only a non-secret summary JSON
    (`keyring_created`, `profiles_written`, `profiles_skipped`, `profile_count`,
    `profile_ids`, basenames) — never `secret_hex` or HMAC `value`; stderr failure
    text redacts all 64-hex runs and is capped at 300 chars.

- **Entrypoint privilege boundary (`docker-entrypoint.sh`):**
  - `set -eu`, `umask 077`, `cd /app`, exports `BROKER_SIGNING_KEYS_PATH` and
    `BROKER_PROFILE_DIR` (preserving incoming values or defaults). Final image
    sets `ENTRYPOINT ["/app/services/sandbox-broker/docker-entrypoint.sh"]`,
    `CMD []`, and `USER root` **only** so entrypoint can initialize volume perms.
  - When started as root: chowns `/data` mount root to `1000:1000` when
    `dirname(BROKER_STATE_PATH)` is `/data` (the `broker-state` volume is
    dedicated exclusively to broker, and `FileStateStore` creates temp snapshots
    and `.lock.d` directly in `dirname(BROKER_STATE_PATH)` — root-owned `0755`
    `/data` would make uid `1000` state writes fail). Otherwise creates/chowns
    only the custom `STATE_DIR`. Runs `ensure-runtime-assets.mjs` as root, then
    chowns the keyring file, `chown -R` on `BROKER_PROFILE_DIR`, and only existing
    broker state file / `.lock.d` / `staged-artifacts` directory to `1000:1000`
    (never `chown -R` on `/data` root). Verifies `command -v setpriv` (exit `70`
    if missing — never runs broker node as root) and execs:
    `setpriv --reuid=1000 --regid=1000 --clear-groups node services/sandbox-broker/dist/src/index.js "$@"`.
  - `setpriv` comes from Debian `util-linux` (`Essential: yes` in bookworm, so
    present in `node:22-bookworm-slim`). If container already starts non-root
    (e.g. uid `1000`), chown and `setpriv` are skipped and node runs directly
    after `ensure-runtime-assets.mjs`. In both cases the long-lived broker node
    process runs as uid/gid `1000` with empty supplementary groups and reads
    `0400` keyring (now owned by uid `1000`) and `0600` profiles via `loadKeyring`
    and `loadRunnerProfiles` at startup (keyring is read at process start, not
    hot-reloaded on every request).

## 8. Cross-Owner Contracts (Author B and Author D) and Remaining Gates

### Author B consumption contract (bridge + evidence recorder)

- `GET /v1/profiles` items include `required_evidence` (`string[]`, exact
  `p.profile.required_evidence`) alongside `digest`, `image`, `network_isolation`,
  `egress_policy_ref`, etc. Profile `digest` is the canonical `sha256:` digest of
  unsigned normalized profile content (independent of HMAC key).
- After terminal broker completion (VM already destroyed — no need to hold VM
  open during S3 upload), read `GET /v1/executions/{execution_id}` (or
  `/execution/shards`) attempt `artifacts`. Each staged entry has `download_path`,
  `staged_sha256` (`sha256:<64 hex>`), and `staged_size_bytes`. Fetch
  `GET {brokerBaseUrl}{download_path}` with `Authorization: Bearer
  <BROKER_SERVICE_TOKEN>` and `follow_redirects: false` (broker never redirects
  on this route). Expect `200`, verify byte count `== staged_size_bytes` and
  SHA-256 hex `== staged_sha256` without `sha256:` prefix before uploading via
  `EvidenceService`. Check `!entry.truncated` and broker non-pass/complete
  fields per INV-013 before recording `passed` in evidence.
- Download error statuses/codes: `401 UNAUTHENTICATED`, `404 EXECUTION_NOT_FOUND`
  (unknown execution, hash not staged for that execution, or TTL-expired file),
  `422 VALIDATION_FAILED` (bad hex/path segment), `502 MALFORMED_RESPONSE`
  (staged hash/size integrity mismatch), `503 STATE_UNAVAILABLE` (I/O read
  failure or invalid record). `BROKER_STAGED_RETENTION_SEC` (default 24h) should
  comfortably exceed maximum evidence download retry window; early download
  after shard completion is preferred over delaying until run finalize.

### Author D IaC contract

- Mount dedicated `broker-state` volume at `/data`; set
  `BROKER_SIGNING_KEYS_PATH: "/data/keyring.json"`, `BROKER_PROFILE_DIR:
  "/data/profiles"`, `BROKER_STATE_PATH: "/data/broker-state.json"`,
  `BROKER_STATE_REQUIRE_MOUNT: "true"` (canonical name), `BROKER_APPROVED_TARGETS_JSON`
  non-empty (1..64 targets per `parseApprovedTargets`), and
  `start: "/app/services/sandbox-broker/docker-entrypoint.sh"` (or omit `start`
  so Dockerfile `ENTRYPOINT` runs; do not run `node index.js` directly as root).
  Remove plaintext `BROKER_SIGNING_KEYS_JSON` from env; key material lives only
  in `/data/keyring.json` mode `0400`.
- Do **not** set `BROKER_RAILWAY_MODE=fake` or `BROKER_ALLOW_SYNTHETIC_TEST_KEYS`
  in Railway/production. Base templates have `egress_destinations: []` and add
  zero target destinations to nft; global `BROKER_APPROVED_TARGETS_JSON` remains
  required non-empty by strict config but is only consulted for `target_url`
  authorization on profiles that declare/target external hosts.
- `/data` volume sizing: default `BROKER_STAGED_MAX_TOTAL_BYTES` is 256 MiB and
  `BROKER_STAGED_MIN_FREE_BYTES` is 64 MiB, designed for the default 1024 MiB
  `broker-state` volume (even below 1 GiB, the live `statfs` 64 MiB floor
  protects `FileStateStore` temp/fsync/rename writes from ENOSPC). If overriding
  `BROKER_STAGED_MAX_TOTAL_BYTES` larger (bounds allow up to 1 TiB), size `/data`
  volume with headroom above it; `BROKER_STAGED_MIN_FREE_BYTES` floor still
  applies and must not be lowered below state/log write needs (never below its
  1 MiB config floor). `BROKER_STATE_REQUIRE_MOUNT=true` requires `/data` mount
  point on persistent block-backed fs (`ext4`/`xfs`/etc., not `overlay`/`tmpfs`)
  per `assertDedicatedPersistentPath`.

## 9. Verification and Remaining Gates

- `npm --workspace @qaas/sandbox-broker run test` — **167 passing** (156 R1 broker
  tests + 11 new R2 tests in `bootstrap-userns-lock-r2.test.ts` (7) and
  `staged-artifacts.test.ts` (4 additional)). `RealRailwayClient` operation timers
  stay ref'd until settlement (cleared on settle/close/cancel); staged cleanup
  adds no background timers.
- `uv run pytest tests/unit/execution --no-cov` — Python SPI/execution
  interoperability plus static Dockerfile checks (digest-pinned `FROM`s,
  `--omit=dev`, no `services/sandbox-broker/test`, no `signing-keys.synthetic`,
  `*vector*` guard, `profiles/runners/v1` has no git `.json`). Dockerfile
  build-stage `npm test` runs the same Node test suite inside
  `node:22-bookworm-slim` (tests use only Node, `/bin/sh`, `awk`, `find` — no
  Python interpreter or container CLI required).
- Base `unit-python` embedded Python command was additionally executed offline
  during authoring with a temporary JUnit output path: exit `0`, 2 real
  `unittest` tests ran, valid `<testsuites tests="2" failures="0" errors="0">`
  XML written. All three rendered `runnerCommand` scripts pass `sh -n` and all
  embedded JS passes `node --check`.
- Dockerfile verification is **static only** plus local provisioning in a
  simulated `/app` layout and temp `/data` equivalents on `/tmp`. No Docker image
  build was executed locally on this head (no container CLI installed) and
  current CI does not build the image.

**Not yet performed (hard-gated live qualification):** implementation made
**zero live Railway calls** (all tests used offline fakes/mocks/WS servers, local
`/bin/sh` probe and userns-lock blocks with stub `mount`/`sysctl`/`nft` binaries
and `/tmp` paths — never host `/proc` writes — and local `statfs` stubs). Live
Railway requalification on the merged wave-1 code (including live verification of
`max_user_namespaces=0` + `/proc/sys` `ro` readback and `statfs` reserve behavior
on `/data`), pre-baked runner toolchain images (`nft`, `setpriv`, `prlimit`,
`mount`, `awk`, `stat`, etc.), Temporal evidence bridge integration (Author B),
PRD-002 IaC env/volume application (Author D), and fresh exact-head independent
peer, QA/security, and Technical Lead reviews remain required before unreviewed
execution is enabled.
