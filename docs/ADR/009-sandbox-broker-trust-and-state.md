# ADR-009: Sandbox Broker Trust Boundary, Durable State, and Crash Recovery

## Status

**Proposed** (2026-12-16; round-3 remediation 2026-12-18) — requires independent
QA/security review (`needs-independent-qa`). Spike #16 live Railway feasibility
passed 12/12 in PR #46 (`fix/railway-spike-live-remediation`, pending its
independent review/merge); unreviewed production execution remains gated on
PR #46 merge, PRD-003 Temporal HTTP integration (#44), PRD-002 IaC wiring, and
fresh exact-head review of this PR.

## Context

ADR-005 designates a thin Node.js 22/TypeScript Railway Sandbox broker as the
sole holder of the engagement's Railway API token and the compiler of
policy-checked RunSpecs and signed runner profiles into fresh Sandbox VMs.

An independent audit (`audit-keen-blue.md`) of the legacy PRD-004 candidate found
three classes of critical defects:

- **(a) Synthetic signing keys accepted in production paths:** the public HMAC
  secret `a2c49ba6...8672` (`qaas-synthetic-hmac-v1`) and shared vector key
  `02d63f98...7d5` (`qaas-synthetic-runspec-vector-v1`) were not blocklisted, so
  copying a keyring and flipping `test_only=false` bypassed checks. The runtime
  `Dockerfile` copied synthetic keyrings and profiles into the image and pinned
  its base image only by tag.
- **(b) Railway mode defaulting to synthetic key material:** path defaults were
  partially guarded, but startup did not enforce `test_only` on key contents,
  and `NODE_ENV=production` did not prevent selecting fake mode.
- **(c) Optional memory-only state and crash windows:**
  `BROKER_STATE_REQUIRE_MOUNT=false` bypassed mount verification; mount detection
  missed symlinks, bind/aufs/fuse filesystems, and container root overlays;
  cross-hostname locks were stolen after a fixed 30s timeout without heartbeat or
  fencing; in-memory state mutated before `persist()` succeeded; `#log()`
  swallowed persistence errors; a crash between `sandbox.create()` and saving
  `sandbox_id` leaked orphan VMs; and losing `session_name` before exit-0
  completion misclassified a passing shard as `failed` (`exitCode: null`).

At the same time, PRD-001 (`fa8c233`) unified `contracts/v1/RunSpec` and the
Adapter SPI v1 schemas, which the broker must consume without modifying shared
contracts.

## Decision

### 1. Keyring Trust and Synthetic Material Exclusion

- Keyrings must carry an explicit boolean `test_only` at the root **and** on
  every key. Mixed test/production keyrings, missing markers, duplicate key IDs,
  empty keyrings, non-256-bit keys, and degenerate keys (all-zero or repeated
  single byte) are rejected.
- Outside explicit fake/test mode (`BROKER_RAILWAY_MODE=fake` and
  `NODE_ENV !== "production"`), the broker rejects:
  - any `test_only: true` key or keyring;
  - any secret matching `KNOWN_SYNTHETIC_SECRETS` (both PRD-004 and PRD-001
    public vector secrets), regardless of `test_only` or `key_id` renaming;
  - any `key_id` or `keyring_id` in `KNOWN_SYNTHETIC_KEY_IDS` or matching a
    synthetic/test-only/fixture naming pattern;
  - keyring filenames containing `synthetic` or `test-only`.
- Even in fake mode, a blocklisted secret marked `test_only: false` is rejected
  as a copy-and-flip attempt.
- `NODE_ENV=production` forbids `BROKER_RAILWAY_MODE=fake` and
  `BROKER_ALLOW_SYNTHETIC_TEST_KEYS=true`. Railway/production mode requires
  `BROKER_SIGNING_KEYS_PATH` and `BROKER_STATE_PATH` explicitly.
- The runtime Docker stage installs production dependencies only, copies only
  compiled `dist/src`, top-level canonical JSON schemas (`contracts/v1/*.json`
  and `contracts/adapter-spi/v1/*.json`, excluding `examples/` and
  `test-vectors/` so the public PRD-001 vector secret is not shipped in the
  runtime image), and the (empty in git) `profiles/runners/v1` directory, and
  fails the build if any `*synthetic*`, `*test-only*`, `*test-vectors*`, or
  `*vector*` file appears under `/app`. Both `FROM` lines are digest-pinned.

### 2. Durable Copy-on-Write State and Single-Writer Locking

- **Persist before publish:** every mutation clones the current snapshot, applies
  the change to the draft, writes a same-directory temp file, `fsync`s the file,
  atomically `rename`s it over `state.json`, and `fsync`s the parent directory.
  Only after all steps succeed is the in-memory snapshot swapped. Persistence
  failures propagate to the caller and leave memory identical to disk.
- **No hidden log failures:** `#log()` is awaited. Streaming stdout/stderr
  callbacks feed a serialized `LogSink`; a write failure aborts the running
  command and transitions the shard to `infrastructure_failed`
  (`STATE_UNAVAILABLE`, retryable).
- **Strict volume verification:** in Railway/production mode,
  `BROKER_STATE_REQUIRE_MOUNT=false` is rejected at config load and in the
  `FileStateStore` constructor. Startup rejects `/tmp`, `/var/tmp`, `/dev/shm`,
  `/run`, `/proc`, `/sys`, `/dev` prefixes, any symlink component in the state
  path, symlinked state files, container root (`/`) mounts, read-only mounts, and
  any filesystem outside `ext4`, `xfs`, `btrfs`, `zfs`, `f2fs`, `reiserfs`, `jfs`.
- **Atomic lock + heartbeat:** exclusive ownership uses atomic `mkdir(lockDir)`,
  an atomically written `owner.json` (`lock_id`, `pid`, `hostname`, `boot_id`,
  `/proc/<pid>/stat` start time), and a periodic `fsync`ed `heartbeat.json`.
  Heartbeat failure marks the store fatally unhealthy and blocks further writes.
- **No cross-host lock stealing:** a lock is reclaimed automatically **only**
  when `hostname` and `boot_id` match the current host and the recorded PID is
  verified dead (`ESRCH`) or recycled (live PID with a different `/proc` start
  time). Foreign-hostname locks, unknown-boot locks, and live PIDs are never
  reclaimed by elapsed time; startup fails closed with `STATE_LOCK_HELD` and
  operator remediation instructions. `close()` removes the lock directory only
  if `lock_id` still matches. If lock acquisition fails after `mkdir(lockDir)`
  (for example while writing `owner.json` or the initial heartbeat), the
  partially created lock directory is removed so no ownerless lock blocks the
  next startup.

### 3. Write-Ahead Provision Intents and Paginated Orphan Reconciliation

- Before calling `client.create()`, the broker persists a `provision_intent`
  (`intent_id`, shard `idempotency_key`, image, region, network mode, resource
  size, egress policy digest, deterministic `session_name`, `created_at`) in
  state `"intended"`, then `"creating"`.
- A `RailwayConnectionError` during `client.create()` (where the mutation may
  have reached Railway) is classified `unknown`, never `infrastructure_failed`.
- On startup and on `reconcile()`, the broker pages through `client.list()`
  (`first: 50`, following `nextCursor` up to 200 pages):
  - Remote VMs matching an open provision intent (by `QAAS_PROVISION_INTENT_ID`
    label when available, else by image + network mode + `createdAt >= intent.created_at - 10s`)
    are **adopted**: `sandbox_id` and provenance are persisted before
    reconciliation. Railway's GraphQL `Sandbox` type exposes no custom labels,
    so `RealRailwayClient` relies on the deterministic `(image, networkIsolation,
    createdAt)` heuristic scoped to the engagement's environment; ambiguous
    multi-match candidates fail safe (never adopted, destroyed as orphans).
  - Every **non-terminal** persisted attempt with a bound `sandbox_id` and
    `provenance.destroyed === false` — including attempts marked `unknown` or
    `reconciling` during startup — is treated as **live-tracked** during the
    orphan sweep, so per-shard `reconcileShard()` can reattach by
    `session_name` or read `result.json` before the VM is destroyed. Terminal
    attempts whose prior `destroy()` failed are still swept and destroyed.
  - Any remote VM not backing a non-terminal tracked attempt is **destroyed**,
    counted in `orphan_count` / `destroyed_orphans`, and marked destroyed in
    durable state. `RealSandboxHandle.destroy()` polls the asynchronous
    `DESTROYING -> DESTROYED` transition (bounded by
    `BROKER_DESTROY_TIMEOUT_MS`, default 15s) and fails closed if the VM does
    not reach `DESTROYED`.
- **Restart before provisioning:** if a broker restarts while a shard is still
  `queued` (or crashed after `insertExecution` before any `provision_intent`
  was persisted), no remote side effect was ever initiated. Startup and
  `reconcileShard()` classify it `infrastructure_failed` (`retryable: true`)
  rather than non-retryable `unknown`, so Temporal can immediately link
  `attempt + 1`. Likewise, if `client.connect()` returns
  `SandboxNotFoundError` and no `result.json` exists, the attempt is
  `infrastructure_failed` (`retryable: true`).

### 4. Deterministic Sessions and Authoritative Exit Codes

- `session_name` is derived deterministically from
  `SHA256([instance_id, run_id, shard_key, attempt])` and persisted **before**
  `sandbox.exec()` starts, so reattaching by `durable_session_name` never runs a
  command twice.
- On reconciliation, if `session_name` was lost, the broker locates the runner
  session by its `# qaas-runner-exec-v1` command marker and reads
  `/qaas/out/result.json`.
- When a valid `result.json` with non-root `uid=10001`, `gid=10001` exists, its
  `exit_code` is authoritative even if the live session's `exitCode` is `null`.
  Thus an exit-0 run recovered after a crash is `passed` (provided all required
  artifacts exist), never `failed`. If `result.json` is absent, the shard is
  `incomplete` (or `unknown` if the sandbox cannot be reached), never `passed`.
- **Root-owned evidence staging & symlink confinement (INV-007):** `/qaas` is
  root-owned (`0755`); only `/qaas/work` and `/qaas/out` are writable by
  `uid=10001`. After the payload exits, the root runner wrapper stages evidence
  into `/qaas/evidence` (`0700`, `root:root`, files `0600`), accepting only
  regular non-symlink files whose `readlink -f` path matches the literal
  `/qaas/out/...` path (rejecting symlinks, `..`, and directory escapes). The
  broker reads evidence from `/qaas/evidence` (falling back to `/qaas/out` only
  when no staged file exists, e.g. adopted legacy VMs) and independently
  rejects symlinks (`S_IFLNK`), non-regular files, and blob entry names that are
  not plain `*.zip` basenames.
- **Bounded `report_data`:** `playwright_json` and `k6_summary` are persisted in
  durable state only when the raw and canonical JSON each fit within 256 KiB;
  `junit_xml` is stored only as a bounded `{ present, size_bytes, sha256 }`
  summary rather than raw XML. Oversized or unparseable reports are omitted from
  `state.json` while their artifact digests remain recorded.
- **Playwright report contract:** the signed Playwright profile runs
  `--reporter=blob,line,json` with `PLAYWRIGHT_BLOB_OUTPUT_DIR=/qaas/out/blob-report`
  and `PLAYWRIGHT_JSON_OUTPUT_NAME=/qaas/out/playwright-results.json` (Playwright
  otherwise writes `blob-report/` under the working directory and never writes
  JSON). If `playwright-results.json` is absent, the broker extracts
  `report.json` from the collected `playwright_blob` ZIP via
  `parsePlaywrightBlobZip()` so real blob-only runs still merge and pass.

### 5. Strict-Mode Approved Targets (Security Finding F3 / Issue #36)

- When `strictMode` is active (`BROKER_RAILWAY_MODE=railway` or
  `NODE_ENV=production`), `BROKER_APPROVED_TARGETS_JSON` must be explicitly set
  and parse to a non-empty array of 1..64 target entries. Unset, blank, or `[]`
  values fail closed at startup with `BrokerError("VALIDATION_FAILED", ...)`.
- `BrokerService` independently rejects a strict-mode `BrokerConfig` whose
  `approvedTargets` array is empty, so manually constructed configs cannot
  bypass broker-side target, port, `allow_load`, `allow_security`, or
  `allow_private_network` checks.
- Explicit fake/test mode (`BROKER_RAILWAY_MODE=fake` with non-production
  `NODE_ENV`) retains the empty default so unit tests need not configure
  external targets.

### 6. Canonical Contract Consumption and Observations for the Lead

The broker compiles AJV validators directly from `contracts/v1/run-spec.json`
and `contracts/adapter-spi/v1/*.json`. Four contract observations are reported
to the Lead without modifying shared contracts:

1. **`pinnedImage` vs golden `unit-python`:** `contracts/v1/common.json#/$defs/pinnedImage`
   requires `<registry>/<path>@sha256:<hex>` (no `:tag@sha256:` and no
   single-segment `python@sha256:`), while PRD-001's golden `unit-python` profile
   (`sha256:588625cb...`) uses `python:3.11-slim-bookworm@sha256:ef56ae98...`.
   The broker accepts any OCI image ref with a mandatory `@sha256:` suffix for
   signed profiles and binds `RunSpec.runner_image_digest` to that digest;
   `environment.dependencies[].image` remains strictly validated by
   `run-spec.json`.
2. **`sandbox-adapter.json` `runner_image_digest`:** typed as `$defs/pinnedImage`
   (full OCI ref), not `$defs/digest`; the broker compares the `@sha256:` portion.
3. **`execution-adapter.json` `start.payload`:** allows only `run_spec` and
   `shard_keys`. Required suite/script paths and target URLs are derived from
   `run_spec.playbook`, signed profile defaults, and `approved_targets[0]`.
   Callers needing explicit per-shard parameter overrides use `POST /v1/executions`.
4. **`cancelRequest`:** has no `provider_handle` property (`additionalProperties:
   false` in `contracts/adapter-spi/v1/common.json`, unlike `statusRequest` and
   `reconcileRequest`), so `/execution/cancel` must resolve by `identity`;
   sending `provider_handle` on `/execution/cancel` is rejected with `422`.
5. **`PolicyDecision.checked_by` naming:** the golden RunSpec uses
   `"policy-service"` (hyphen) while PRD-003 `temporal_activities.py` records the
   policy actor as `"policy_service"` (underscore). SPI v1 constrains
   `checked_by` only to 1..128 characters, so the broker validates the schema
   without hardcoding a principal allowlist that would reject either producer.
6. **PRD-003 (`a114543`) Temporal ↔ broker SPI seam (read-only audit):**
   - *Compatible:* canonical `RunSpec` wire mapping, `run_spec_sha256`
     (PRD-003 `run.input_digest == run_spec_sha256(run_spec)` matches
     `identity.request_sha256`), `PolicyDecision` (`allow`, `1.1.0` matching
     `policy_ref`), canonical/HMAC vectors, and constant-time bearer auth.
   - *Gap A — no HTTP `EffectProvider` client yet:* PRD-003 merged the
     `EffectProvider` Protocol and `DeterministicFakeProvider`
     (`src/qaas/orchestration/ports.py`) but no HTTP client calling
     `/execution/start`, `/execution/status`, `/execution/cancel`, or
     `/v1/executions` (`src/qaas/orchestration/**` has no broker HTTP caller).
   - *Gap B — 0-based vs 1-based shard ordinals (blocking for a future HTTP
     bridge):* `DeterministicRunWorkflow._ShardPoolState.next_ordinal` starts at
     `0` (`temporal_workflows.py`), and `provision_shard` passes that 0-based
     `ordinal` directly into `compute_shard_key(...)` while formatting
     `shard_id` as `shard-{ordinal + 1:03d}-...`. Canonical
     `contracts/v1/test-vectors/runspec-v1-vector.json` (`ordinal: 1`) and the
     broker (`1..total` contiguous ordinals) are **1-based**. Passing PRD-003's
     0-based `shard_key` in `payload.shard_keys` would fail broker validation.
   - *Gap C — lifecycle granularity:* PRD-003 drives per-shard
     `provision_sandbox -> issue_credentials -> start_command -> execute_tests
     -> finalize_artifacts -> revoke/destroy` and expects `sandbox_vm_id` and
     `command_handle` handles. Broker `/execution/start` is execution-scoped
     (`run_spec` + `shard_keys`) and returns `provider_handle = exec_<id>` after
     internally managing VMs, credentials, runner exec, and teardown;
     `/sandbox/start` admits only an already policy-checked execution.
   - *Gap D — cancel/status mapping:* SPI `cancelRequest` has no
     `provider_handle`, so `/execution/cancel` resolves by the original
     `compute_shard_idempotency_key` identity (not Temporal's `:exec`/`:test`
     sub-keys). The bridge must also map SPI `operationResult.state`
     (`accepted|running|waiting|...`) to PRD-003 `EffectOutcome.state`
     (`succeeded|failed|unknown`) by polling `/execution/status`.

### 7. PolicyDecision Channel Trust (Security Finding F2 / Issue #35)

**Contract constraint (why `PolicyDecision` is not independently signed):**
`contracts/v1/common.json#/$defs/PolicyDecision` defines only `decision`
(`const: "allow"`), `policy_version` (semver), `checked_by` (1..128 chars), and
`checked_at` (nullable timestamp), with `additionalProperties: false`.
`contracts/adapter-spi/v1/execution-adapter.json` `start.payload` likewise has
`additionalProperties: false` and admits only `run_spec` and `shard_keys`.
Neither SPI v1 schema carries a `PolicyDecision` signature field, and
`contracts/**` is outside PR #29's ownership. Adding a signature property to
`policy` or `payload` is therefore rejected with `422 VALIDATION_FAILED` today.

**Channel-trust boundary (decision):** for M1, `PolicyDecision` authenticity is
anchored in the authenticated Temporal-to-broker channel plus digest-bound
RunSpec admission rather than a standalone decision signature:

1. **Temporal is the sole authenticated execution caller.** Per ADR-008 and
   PRD-003, the Temporal worker (`src/qaas/orchestration/temporal_activities.py`)
   is the only runtime role that invokes the broker execution SPI. Every broker
   route except `GET /healthz` requires `Authorization: Bearer
   <BROKER_SERVICE_TOKEN>` verified in constant time (`src/auth.ts` SHA-256
   pre-hash + `timingSafeEqual`; 24..512 characters, no default).
2. **Private-network, audience-scoped transport (deployment requirement).** The
   broker must be exposed only on the engagement's internal Railway private
   network with no public domain. Railway private networking, service-mesh/edge
   mTLS, and an audience-scoped `BROKER_SERVICE_TOKEN` provisioned via
   `secret://` references exclusively to the Temporal worker and the broker
   authenticate the channel. Because `PolicyDecision` is unsigned in v1,
   possession of `BROKER_SERVICE_TOKEN` on the private network confers policy
   submission authority within the broker's signed-profile, digest-pin,
   egress, and target-allowlist ceilings; PRD-002 IaC must never inject this
   token into sandbox VMs or other services.
3. **Digest-bound policy snapshot.** `run_spec_sha256 = "sha256:" +
   SHA256(canonicalJson(normalizedRunSpec))` covers the embedded `policy` and
   `policy_ref`. PRD-003 always sends `identity.request_sha256 =
   run.input_digest = run_spec_sha256(run_spec)`, which the broker verifies
   whenever present (`409 IDEMPOTENCY_CONFLICT` on mismatch). Python/TypeScript
   canonicalization and HMAC-SHA256 parity are proven against
   `contracts/v1/test-vectors/runspec-v1-vector.json`.
4. **Broker-enforced policy predicates (`src/policy.ts`):**
   - `policy.decision == "allow"` (AJV `const` plus runtime check).
   - `policy_ref`, when present, must end in immutable `@v<semver>` and equal
     `policy.policy_version` exactly; unversioned refs such as `@latest` or a
     missing `@v` suffix fail with `POLICY_REJECTED`.
   - Top-level `StartExecutionRequest.policy` (REST `/v1/executions`) is
     validated against the `PolicyDecision` schema and must be canonically
     identical to `run_spec.policy` when both are present (`prd/CHANGELOG.md`).
     When `run_spec.policy` is omitted, supplying top-level `policy` requires
     `identity.request_sha256` matching the canonical RunSpec digest; REST
     `identity` is validated against SPI `idempotencyIdentity` and must match
     both `instance_id` and `run_id`.
   - Production `environment.class`, `authoring_profile`, non-zero model
     budgets/repair limits, mutable images, and (in strict mode) an empty broker
     target allowlist all fail closed before any VM is created.

**Residual risk and follow-up:** a compromised Temporal worker or leaked
`BROKER_SERVICE_TOKEN` could attach an `allow` snapshot to any RunSpec that
otherwise passes signed-profile, image-digest, egress, and target checks. A
future contract revision should add a policy attestation (for example
`policy.signature` = HMAC-SHA256 over canonical `(instance_id, run_id,
run_spec_sha256, policy_version, checked_by, checked_at)` under a dedicated
policy key) and require verification in strict mode once `contracts/**` admits
the field.

### 8. Round-3 Peer/QA Remediation and Live Railway microVM Carry-overs (PR #46)

Round-3 independent peer (`peer-pr29`) and QA/security (`qa-pr29`) reviews, plus
live 12/12 Railway microVM qualification on `fix/railway-spike-live-remediation`
(PR #46), drove the following lifecycle, resource-bound, and VM invariants:

1. **End-to-end cancellation (Peer B1 / QA-2):** each shard registers its
   `ActiveHandle` / `AbortController` in `#activeHandles` synchronously before
   transitioning to `provisioning` (before `client.create()`), passes the signal
   into `client.create()` and the root `bootstrap` exec, and re-checks both the
   in-memory flag and durable `cancellation_requested` after `create()`, after
   bootstrap, after egress proof verification, and immediately before runner
   `exec`. Cancelling during VM creation or bootstrap skips/aborts the runner,
   destroys the VM, and classifies `cancelled`.
2. **Explicit TERM -> grace -> KILL + settle deadlines (QA-4):** Railway's
   `ExecHandle.kill()` delivers a single signal with no automatic escalation.
   `RealRailwayClient` sends `TERM`, escalates to `KILL` after `killGraceMs`,
   and arms a post-KILL hard settle timer (default
   `min(killGraceMs, 5000)` ms, overridable via
   `BROKER_EXEC_SETTLE_TIMEOUT_MS`) plus an optional `idleTimeoutMs`. If a wedged
   agent or half-open tcp-proxy delivers neither `exit` nor `close`, the exec
   rejects with `ExecInterruptedError` so the shard reconciles instead of
   leaking a concurrency slot forever. `CapacityController` also attaches
   rejection handlers when releasing leases so no abort path creates an
   unhandled rejection.
3. **Wire- and heap-bounded artifacts and logs (Peer B3 / OBS-1 / OBS-2):**
   `RealSandboxHandle.readFileStream(path, { maxBytes })` stats the file, sends
   `length = min(stat.size, maxBytes + 1)` on `/ws/files`, enqueues binary frames
   incrementally without buffering or UTF-16 round-tripping, closes the socket
   as soon as the bound or `FILES_READ_END` is reached, and aborts on consumer
   `cancel()`. `readFileText(path, { length })` bounds the wire read and rejects
   oversized or malformed frames; all `/ws/files` handshakes, RPCs, and stream
   idle periods are bounded by `BROKER_FILES_TIMEOUT_MS` (default 30s).
   `onStdout`/`onStderr` stop at `maxOutputBytes` counted in UTF-8 bytes (with
   streaming UTF-8 decoding across frame boundaries), and `#log()` slices log
   chunks by UTF-8 bytes rather than UTF-16 code units.
4. **Idempotency and SPI binding (QA-5 / Peer NB-1 / NB-2 / OBS-3 / OBS-4):**
   - Concurrent in-process `startExecution()` calls catch
     `IDEMPOTENCY_CONFLICT` from `insertExecution` and return the winning record
     as `duplicate: true` when `run_spec_sha256` and `profile_digest` match.
   - `sha256:` `shard_keys` validate against the resolved signed `profileDigest`
     even when optional `execution_profile.sha256` is omitted.
   - SPI `provider_handle` lookups (`status`, `shards`, `logs`, `reconcile`)
     verify `instance_id`, `run_id`, `idempotency_key`, and `attempt` against
     `identity` (`403 CROSS_ENGAGEMENT` / `409 IDEMPOTENCY_CONFLICT`).
   - SPI `start.deadline` (`deadline_at` and `timeout_seconds`) and RunSpec
     deadlines are validated pre-VM (expired deadlines fail `POLICY_REJECTED`)
     and cap the runner's `timeoutSec` via persisted `deadline_at`.
   - REST `identity.attempt` and `identity.idempotency_key` must match the
     top-level `attempt` and `run_spec.idempotency_key`.
5. **Pre-firewall toolchain and nftables correctness (Peer NB-3 / OBS-5, live
   `SPIKE-06`/`SPIKE-07`):** runner images must pre-install `nft`, `setpriv`,
   `prlimit`, `getent`, `awk`, `readlink`, `sha256sum`, and `mktemp`; bootstrap
   fails closed (`exit 78`) rather than running `apt-get`/`apk`/`dnf` over
   unrestricted NAT before the firewall is active. The unreachable `iptables`
   fallback (`NFT_ACTIVE=0` vs required `nft_active === 1`) is removed. When the
   Railway kernel lacks `nfnetlink_log`, bootstrap renders a counters-only
   ruleset to a `0600` `mktemp` file, validates with `nft -c -f`, applies with
   `nft -f <file>`, and verifies `hook output` + `policy drop` via numeric
   `nft -n list table inet qaas_egress`.
6. **Railway PID 1 (`rlwy-init`) preservation (live `SPIKE-06`/`SPIKE-07`):**
   `policy drop` on `hook output` orders rules as: `ct state invalid` drop ->
   cloud-metadata IPv4/IPv6 denies -> **`meta skuid 0 oifname "eth0" counter
   accept`** -> private/loopback/control IPv4 and IPv6 ULA denies -> loopback /
   resolver / approved `(ip, port)` accepts -> `ct state established,related`
   accept -> `QAAS_EGRESS_DENY` log + drop. Without the root-only exemption
   after metadata denies and before private/IPv6 denies, `rlwy-init` health
   probes and `fd12::10` DNS fail and tcp-proxy drops the VM into recovery mode.
   Untrusted payloads run as `uid=10001` with `no_new_privs`, empty capability
   sets, and read-only `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, so they
   can never match `skuid=0`; validated approved hosts are pinned in `/etc/hosts`
   before DNS is restricted.
7. **SFTP visibility and disk ceilings (live `SPIKE-05` / `SPIKE-10`):** Railway's
   host-side SFTP (`/writeable/merged`) cannot see guest tmpfs mounts, so
   `/qaas/out` stays on the root ext4 filesystem (never a guest tmpfs), while
   `/qaas/scratch` is a size-capped `tmpfs` (`nosuid,nodev,noexec`) for runner
   scratch files. The root wrapper runs the payload under
   `prlimit --fsize=BROKER_ARTIFACT_MAX_BYTES --core=0` so no single payload
   file can exhaust the VM root filesystem.
8. **Hypervisor CPU ceiling (live `SPIKE-04`):** Railway enforces `resources.cpu`
   at the Firecracker hypervisor (`max(1, ceil(cpu))` guest vCPUs); guest cgroup
   v2 `cpu.max` remains `max 100000`. Broker provenance and capacity accounting
   therefore rely on profile `resources.cpu` + hypervisor vCPU count rather than
   expecting a finite guest `cpu.max`, while `memoryGB` is enforced in guest
   cgroup v2 `memory.max`.
9. **Task credential minting disposition (Peer NB-4d):** artifact collection is
   broker-pull over short-lived, sandbox-scoped `/ws/files` shell tokens held
   only in `RealRailwayClient`. No artifact-upload token is minted or injected
   into the untrusted VM, so `TaskCredentialBroker.mint()` remains an unwired
   interface boundary reserved for a future push-based artifact store;
   `revokeForExecution()` still runs on every terminal, cancellation, and
   teardown path.

## Consequences

### Positive

- Copy-and-flip synthetic keys, renamed keyrings, fake-mode downgrade in
  production, mount-check bypasses, symlinked state paths, and split-brain lock
  stealing all fail closed at startup or mutation time.
- Empty or unset broker target allowlists fail closed in strict mode, and
  conflicting/unversioned `PolicyDecision` snapshots are rejected before VM
  creation.
- Broker crashes at any point in the VM lifecycle converge to a safe state:
  no duplicate command execution, no silent log loss, no leaked orphan VMs, and
  no false `passed` or false `failed` classifications.
- Zero new runtime npm dependencies beyond existing `ajv`/`ajv-formats`; all 53
  TypeScript tests and 32 Python SPI/startup tests run offline in seconds.

### Negative / Trade-offs

- A single-writer JSON snapshot with full-file `fsync` per mutation is simple
  and auditable for M1 shard volumes, but caps write throughput and retains up to
  `BROKER_LOG_MAX_CHUNKS` log entries per execution. A future PostgreSQL-backed
  store can implement the same `StateStore` interface if volume grows.
- Cross-host lock recovery requires operator confirmation (or a future fenced
  lease via PostgreSQL) rather than automatic failover, matching Railway
  Volumes' single-replica RWO model.
- `FileStateStore` strict mount checks are Linux-specific (`/proc/self/mountinfo`,
  `/proc/<pid>/stat`); non-Linux production deployments are not supported for M1.

## Verification

- `npm run --workspace services/sandbox-broker typecheck`
- `npm run --workspace services/sandbox-broker test` (53/53 passing)
- `TOKIO_WORKER_THREADS=2 uv run pytest tests/unit/execution --no-cov --at-report=docs/release/at-004-report.json`
  (32 passing; scoped AT-004-01..05 evidence only — full-suite coverage runs
  write to a separate `--at-report` path so `at-001`..`at-003` stay untouched)
- Local Docker build + runtime inspection + fail-closed startup check.

## References

- [ADR-005: Railway-First Platform](005-railway-first-platform.md)
- [ADR-008: Durable Orchestration and Side-Effect Ownership on Temporal](008-durable-orchestration.md)
- [Canonical RunSpec v1](../architecture/runspec-v1.md)
- [Sandbox Broker Architecture](../architecture/sandbox-broker.md)
- `prd/Agentic-QE-PRDs.yaml` (PRD-004, INV-007, INV-009, INV-010, INV-013, INV-014)
