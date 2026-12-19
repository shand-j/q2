# ADR-009: Sandbox Broker Trust Boundary, Durable State, and Crash Recovery

## Status

**Proposed** (2026-12-16; round-3 and round-4 remediation 2026-12-18) — requires independent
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

- **Two-phase intent state vs pre-create intents:** before calling
  `client.create()`, the broker persists a `provision_intent` (`intent_id`,
  shard `idempotency_key`, image, region, network mode, resource size, egress
  policy digest, deterministic `session_name`, `created_at`) in state
  `"intended"`, then durably transitions it to `"creating"` before invoking
  `client.create()`. This distinguishes **never-provisioned pre-create** states
  from **create-dispatched** states:
  - *Never-provisioned pre-create* (`!attempt.sandbox_id` and either
    `provision_intent === null` — e.g. a `queued` shard that never entered
    `#executeShard` — or `provision_intent.state === "intended"` persisted
    before `create()` was dispatched): no `sandboxCreate` call was ever
    initiated. `init()` and `reconcileShard()` classify these immediately
    `infrastructure_failed` (`retryable: true`, closing `provision_intent` to
    `"destroyed"` when non-null) so a linked `attempt + 1` can start without
    waiting 30s (preserves original Peer B2 recovery).
  - *Create-dispatched open intent* (`provision_intent.state === "creating"`):
    `sandboxCreate` was or may have been dispatched. A
    `RailwayConnectionError` during `client.create()` is classified `unknown`
    (`outcome: "unknown"`, `retryable: false`), never `infrastructure_failed`,
    and keeps `provision_intent` in `"creating"`. It respects the open-intent
    grace window and is never force-closed on a single early empty `list()`.
- **Open-intent eligibility (`openIntents`):** remote intent matching only
  considers `creating` intents that also satisfy **all** of:
  `!attempt.sandbox_id`, `!isTerminalState(attempt.state)`, non-terminal
  outcome (`outcome` is `null` or `"unknown"`),
  `attempt.attempt === shard.current_attempt`, and
  `!execution.cancellation_requested`. Terminal historical attempts and
  non-current attempts are never in `openIntents`. `#setShardOutcome` sets
  `provision_intent.state = "destroyed"` on **every** terminal transition
  (unless an explicit `patch.provision_intent` is supplied, which terminal
  callers set to `"destroyed"`), including `infrastructure_failed` with
  `provenance: null` — a terminal attempt never retains an open intent.
- **Protected IDs come from all persisted executions:** `liveTrackedIds`
  (non-terminal attempts with `sandbox_id` and `provenance.destroyed !== true`),
  `boundOrReservedIds` (all non-`destroyed` `attempt.sandbox_id` and
  `attempt.provenance.sandbox_id` values across all attempts), and
  `openIntents` are always computed from `store.listExecutions()` — **never**
  from the filtered `targets` of a scoped `reconcile({ execution_id })`. A
  scoped reconcile of run A therefore never destroys or cross-adopts run B's
  live VM. Orphan sweep re-reads `store.listExecutions()` immediately before
  sweeping so any VM bound between matching and sweep is also protected.
  `reconcileShard()`'s internal intent lookup runs with `sweepOrphans: false`
  and `onlyIntent` restricted to that shard's pinned attempt, so per-shard
  reconciliation never triggers a global orphan sweep.
- **Paginated matching and heuristic bounds:** on `reconcile()` with
  `include_orphans: true` (and for targeted `reconcileShard` open-intent
  resolution), the broker pages through `client.list()` (`first: 50`,
  following `nextCursor` up to 200 pages, deduplicating by VM `id`). For each
  open `creating` intent, `matches` excludes `DESTROYED`/`DESTROYING`, every ID
  in `liveTrackedIds` and `boundOrReservedIds`, and `adoptedInThisPass` (updated
  immediately on each adoption in the pass so two open intents can never adopt
  the same VM):
  - **Label match** (when client listings supply `qaas.provision_intent_id`,
    e.g. `FakeRailwayClient`): label equals `intent.intent_id` (still subject to
    the exclusion sets above). Railway's GraphQL `Sandbox` type exposes no
    custom labels, so production `RealRailwayClient` listings never carry
    labels and always use the heuristic below.
  - **Label-less heuristic (`RealRailwayClient`):** `image === intent.image`,
    `networkIsolation === intent.network_isolation`, `region` equal to
    `intent.region` when `intent.region` is non-null, and `createdAt` within
    `[intent.created_at - 10s, intent.created_at + createWindowMs]` where
    `createWindowMs = BROKER_READINESS_TIMEOUT_MS` (default `300_000` ms / 5
    min, bounded to `[1_000, 900_000]` ms). Both lower clock-skew tolerance and
    upper provisioning-window bound are enforced.
- **Deterministic closure per match count** (all via guarded `#setShardOutcome`
  calls that only mutate non-terminal current attempts):
  - `matches.length === 1`: **adopt** via `#adoptSandbox`. Inside the
    `store.updateExecution` transaction `#adoptSandbox` re-checks the attempt
    exists, `attemptNumber === shard.current_attempt`, attempt is
    non-terminal, `draft.cancellation_requested` is false,
    `attempt.provision_intent` is still `creating` with the same `intent_id`,
    and `sandbox_id` is `null` (or already `remote.id`). It then binds
    `sandbox_id`, `"bound"` intent, and provenance and sets only that current
    attempt/shard to `unknown` (`#refreshExecutionSummary` updates execution
    summary); it never regresses another `current_attempt`'s `shard.state`.
    The adopted VM is reconciled from its session/`result.json` before
    post-reconcile VM destruction.
  - `matches.length > 1` (ambiguous): **never adopted.** The attempt is closed
    deterministically `infrastructure_failed` (`retryable: true`, message
    `"ambiguous multi-match provision intent; candidates left to orphan sweep"`,
    `provision_intent.state: "destroyed"`) so it never re-enters `openIntents`.
    Genuinely unbound candidates are then cleaned by the orphan sweep, while
    protected tracked/bound VMs are never sweep candidates.
  - `matches.length === 0` **within grace** (`BROKER_OPEN_INTENT_GRACE_MS`,
    default `30_000` ms / 30s): attempt stays `unknown` with open `creating`
    intent and `retryable: false`.
  - `matches.length === 0` **past grace** on an authoritative paginated list:
    closed `infrastructure_failed` (`retryable: true`, message
    `"Authoritative Railway sandbox list confirmed no VM exists for provision intent; safe to retry"`,
    `provision_intent.state: "destroyed"`).
- **Orphan sweep and live tracking:** with `sweepOrphans` enabled, every
  remote VM not in `DESTROYED`/`DESTROYING` and not backing a non-terminal
  protected `sandbox_id` (plus VMs adopted in this pass) is destroyed, counted
  in `orphan_count` / `destroyed_orphans`, and marked destroyed in durable
  state. `RealSandboxHandle.destroy()` polls `DESTROYING -> DESTROYED`
  bounded by `BROKER_DESTROY_TIMEOUT_MS` (default 15s). Routine SPI
  `/execution/reconcile` (and `/sandbox/reconcile`) runs **one**
  `service.reconcile({ execution_id, include_orphans: false })` call — no
  separate `reconcileShard` loop plus second reconcile, and no global orphan
  destruction from routine status reconciliation. REST `/v1/reconcile` still
  honors explicit `include_orphans` (default `true`) with globally protected
  `liveTrackedIds`.
- **Terminal-undestroyed destroy retry (`R3-B1`, PRD-003 bridge contract):**
  when a terminal attempt (`passed`, `failed`, `cancelled`,
  `infrastructure_failed`, `incomplete`, or `quarantined`) has a bound
  `sandbox_id` and `provenance.destroyed === false` (because `#destroySandbox`
  hit a transport error during terminal teardown), `#reconcileShardPinned`
  retries `#destroySandbox` directly against **that attempt's own recorded
  `sandbox_id`** — never adopting or sweeping any other VM. This retry runs
  through the same per-attempt `#reconcileInFlight` single-flight map and is
  triggered by:
  - `reconcileShard(executionId, shardKey)`;
  - `reconcile({ execution_id, ... })` — including SPI `POST /execution/reconcile`
    and `/sandbox/reconcile` (`include_orphans: false`) and REST `POST /v1/reconcile`
    (with `include_orphans: false` or `true`) for every terminal-undestroyed
    attempt of the target execution(s);
  - `cancelExecution()` on an already-terminal execution (which retries teardown
    of its own undestroyed bound VMs **without** setting
    `cancellation_requested` or altering any terminal outcome).

  On success — or `SandboxNotFoundError` confirming the remote VM is already
  absent — `#markSandboxDestroyedById` sets `provenance.destroyed = true` and
  `provision_intent.state = "destroyed"` while leaving `attempt.state`,
  `attempt.outcome`, `classification`, `ended_at`, `artifacts`, and audit
  handles untouched. On persistent transport failure, the terminal outcome
  remains intact and `provenance.destroyed` stays `false` so the next reconcile
  or cancel nudge retries again. REST `/v1/reconcile` reports confirmed bound
  teardowns in `destroyed_bound: [{ execution_id, shard_key, attempt, sandbox_id }]`
  (distinct from untracked `destroyed_orphans`). Thus the PRD-003 Temporal HTTP
  bridge (PR #45 `HttpBrokerEffectProvider.destroy_sandbox` /
  `query_by_identity(SANDBOX_DESTROY)`), upon observing a terminal shard with
  `provenance.destroyed == false`, can call `POST /execution/reconcile`
  (`{ contract_version: "1.1.0", identity: <original IdempotencyIdentity>,
  provider_handle: "exec_...", reason: "destroy" }`) or `POST /execution/cancel`,
  receive `200 operationResult` with the unchanged terminal `state`
  (`succeeded` / `cancelled` / `failed`), and observe
  `shards[].attempts[].provenance.destroyed == true` on `GET /v1/executions/{id}`
  (or `/execution/shards`) — converging teardown without `include_orphans: true`
  or a broker restart.
- **Single-flight and monotonic terminal outcomes:** `reconcileShard()` is
  single-flight per `(executionId, shardKey, attemptNumber)` via
  `#reconcileInFlight`: concurrent callers (from `#executeShard` disconnect
  recovery, `reconcile()`, external calls, and HTTP SPI `/execution/reconcile`)
  coalesce onto one shared `Promise` removed in `finally`, so sibling
  reconcilers never connect to or destroy the same VM concurrently or race a
  second `connect` into `SandboxNotFoundError` after the first reconciler
  destroyed the VM. `attemptNumber` is pinned once and passed through the
  entire pinned run (never re-reading `latestAttempt` mid-run or after
  adoption). Entry checks and store callbacks return early when the attempt
  is missing or `attemptNumber !== shard.current_attempt`; already-terminal
  attempts (`isTerminalState(attempt.state)` or non-`unknown` non-null
  `outcome`) run only `#retryTerminalDestroy` above, never reattach or outcome
  mutation. `#setShardOutcome` enforces monotonic terminal outcomes globally
  (never overwrites an already-terminal attempt) and only writes `shard.state` /
  `shard.outcome` when `attemptNumber === shard.current_attempt`. `#log`
  bounds and durable `cancellation_requested` checks apply throughout.
  During bound reconciliation, reattach controllers are registered in
  `#reattachControllers`, linked to the active shard controller signal when
  present, given `timeoutSec` derived from the remaining runner/execution
  deadline and `idleTimeoutMs >= timeoutSec * 1000` (§8.1), re-check durable
  `cancellation_requested` before and
  after `reattach`/`handle` and before `#finalizeFromSandbox`, and are aborted
  by `cancelExecution()` and `close()`. If `client.connect()` raises
  `SandboxNotFoundError` on a non-terminal attempt with no recovered result,
  the attempt becomes `infrastructure_failed` (`retryable: true`, intent
  closed) — never overwriting a terminal `passed` or other terminal state.
  Reconciled VMs that the reconciler connected to are destroyed once after
  result/session reading (or on failure) in `finally`.

### 4. Deterministic Sessions and Authoritative Exit Codes

- `session_name` is derived deterministically from
  `SHA256([instance_id, run_id, shard_key, attempt])` and persisted **before**
  `sandbox.exec()` starts, so reattaching by `durable_session_name` never runs a
  command twice.
- On reconciliation, if `session_name` was lost, the broker locates the runner
  session by its `# qaas-runner-exec-v1` command marker and reads staged
  `result.json` (with verified `/qaas/out` fallback for unstaged VMs).
- When a valid `result.json` with non-root `uid=10001`, `gid=10001` exists, its
  `exit_code` is authoritative even if the live session's `exitCode` is `null`.
  Thus an exit-0 run recovered after a crash is `passed` (provided all required
  artifacts exist), never `failed`. If `result.json` is absent, the shard is
  `incomplete` (or `unknown` if the sandbox cannot be reached), never `passed`.
- **Root-owned evidence staging & survivor reaping (INV-007):** `/qaas` is
  root-owned (`0755`); only `/qaas/work` and `/qaas/out` are writable by
  `uid=10001`, while `/qaas/evidence` is `root:root` `0700` (not enterable or
  writable by `uid=10001`). After payload exit (`RC=$?` captured) and **before**
  any `head -c`/`cat`/`stage_file` read of `/qaas/out`, the root runner wrapper
  scans `/proc/<pid>/status` for real `Uid:` `10001` (skipping its own `$$`),
  sends `TERM` to surviving uid-10001 processes, sleeps a bounded `1s` if any
  were signaled, then sends `KILL` to any still-running uid-10001 processes.
  This reaps background/`setsid` payload children that closed stdio and
  survived payload leader exit so they cannot mutate `/qaas/out` during root
  staging. `stage_file` then stages evidence into `/qaas/evidence` (`0700`,
  files `0600`) without `readlink` or path re-open:
  - Validates literal `/qaas/out/` source and `/qaas/evidence/` destination
    prefixes and rejects `..`; requires non-symlink `directory` ancestors
    below `/qaas/out` and `[ -f "$src" ] && [ ! -L "$src" ]`.
  - Captures `lstat` metadata `stat -c '%F|%d|%i|%h|%u|%g|%s|%Y'` (`pre_meta`),
    opens fd 3 **once** (`exec 3< "$src"`), captures `fstat` of the open
    descriptor via `stat -L ... /proc/self/fd/3` (`post_meta`), and requires
    exact `pre_meta == post_meta` before reading a single byte. A symlink or
    path swap between metadata check and open yields a different inode/device
    in `post_meta` and aborts. It also requires `nlink == 1` and owner uid `0`
    or `10001` on the VM (the check also allows local `id -u` only when the
    wrapper itself runs non-root, as in hermetic local shell tests; on VM the
    wrapper euid is `0`, so allowed owners are strictly `0` and `10001`).
  - Reads bytes only from the pinned fd (`cat <&3 > "$tmp"`) into an `mktemp`
    file in the destination root-owned directory, closes fd 3, re-stats
    `$src` after reading and requires metadata still equal `post_meta`, then
    `chmod 0600`, best-effort `chown 0:0`, and atomic `mv -f` rename to `$dst`.
    Any failure deletes the temp file and leaves `$dst` untouched. `result.json`
    is written atomically into `/qaas/evidence` from verified `runner-identity`
    and copied to `/qaas/out/result.json` via temp + `mv`.
- **Broker evidence confinement and `/qaas/out` fallback limits:**
  `report_data` (`playwright_json`, `k6_summary`, `junit_xml` summary, and
  Playwright blob ZIPs used for fallback) is read **only from root-staged
  `/qaas/evidence/...` paths** — unstaged `/qaas/out` files are never embedded
  into `report_data`. Staged reads verify `#assertRegularEvidence` (non-dir,
  non-`S_IFLNK`, regular mode bits), matching `statFile` `size` and `modTime`
  before and after bounded reading, and matching byte count for full JSON/ZIP
  reads; mismatch fails closed into omitted `report_data` / missing evidence.
  `RealSandboxHandle` sets `stagedEvidenceOnly = true`, so real Railway handles
  **never** fall back to `/qaas/out` when `/qaas/evidence/<rel>` is absent — they
  fail closed as missing evidence. The `/qaas/out` fallback is retained only for
  fake/legacy unstaged handles (`#evidenceExists`/`result.json` recovery and
  artifact byte streaming), with before/after regular-file `statFile` (`size`
  and `modTime`) checks and bounded streaming `sha256`/`size`. Residual
  assumption: those multi-RPC `/ws/files` fallback checks on fake/legacy handles
  are sequential RPCs, not one server-side open fd, so a pathological swap
  replacing bytes with an identical size and `modTime` between RPCs cannot be
  fully excluded there — which is why such unstaged bytes never enter
  `report_data`, never occur on real handles, and all broker-created VMs
  root-stage evidence via fd-pinned `stage_file` after reaping runner-uid
  survivors.
- **Bounded `report_data`:** `playwright_json` and `k6_summary` are persisted in
  durable state only when the parsed value is a non-null non-array object whose
  serialized JSON fits within 256 KiB; total serialized `report_data` is also
  guarded to ≤ 256 KiB. `junit_xml` is stored only as a bounded summary
  `{ present: true, size_bytes, sha256, tests, failures, errors, skipped }`
  (never raw XML): `size_bytes` and `sha256` are taken from the full collected
  artifact stream, and summary counts are extracted from a bounded up-to-4 MiB
  staged XML prefix so JUnit files larger than 64 KiB still populate
  `shards_reported` and summary counts. Oversized, changed, or unparseable
  reports are omitted from `report_data` while verified artifact digests remain.
- **Playwright report contract and fail-closed blob fallback:** the signed
  Playwright profile runs `--reporter=blob,line,json` with
  `PLAYWRIGHT_BLOB_OUTPUT_DIR=/qaas/out/blob-report` and
  `PLAYWRIGHT_JSON_OUTPUT_NAME=/qaas/out/playwright-results.json` (and
  `FakeRailwayClient` parses `PLAYWRIGHT_JSON_OUTPUT_NAME` from both `'KEY=val'`
  and `KEY='val'` forms so fake runs genuinely produce and stage the JSON
  report when the `json` reporter is enabled). `parsePlaywrightBlobZip()`
  enforces:
  - Strict EOCD search requiring `eocd + 22 + commentLen === byteLength`, no
    zip64 sentinels or multi-disk archives, `cdOffset + cdSize <= eocd`, exact
    parsed central entry count matching `cdSize`/`count`, `offset + 46` bounds
    before central reads, local header `localOffset + 30 <= byteLength` and
    `<= cdOffset` before `getUint16`/`getUint32`, local method/name equal to
    central, and `start + compressedSize <= byteLength` before slicing. All
    structural failures and inflate/`RangeError` errors are normalized to
    `BrokerError("MALFORMED_RESPONSE", ...)` — never raw `RangeError`/`TypeError`.
  - Entry name match is **exactly** `name === "report.json"` (no
    `endsWith("report.json")` suffix or `../../report.json` traversal match);
    duplicate or encrypted `report.json` entries are rejected. Absent exact
    `report.json` throws — it never returns synthetic zero-test stats.
  - Bounded decompression: method `0` requires `compressed.byteLength === uncompressedSize`
    within `MAX_BLOB_REPORT_BYTES` (`1 MiB`); method `8` uses
    `inflateRawSync(compressed, { maxOutputLength: MAX_BLOB_REPORT_BYTES })`
    (`1 MiB` cap) after checking declared `compressedSize` and `uncompressedSize`
    against the same `1 MiB` bound, and verifies actual inflated byte length
    equals declared `uncompressedSize` before decoding/parsing. Declared-size
    bombs and header-lying deflate bombs both reject during/before inflate.
  - Parsed JSON must be a non-null non-array object whose `stats` is a record of
    finite non-negative numbers with numeric `expected >= 0` (`null`, arrays,
    `{}`, negative/non-numeric stats throw).
  In `BrokerService` fallback, a parsed blob `report.json` satisfies
  `playwright_json` **only** when `stats.expected > 0` (non-zero tests) and its
  serialized JSON fits in 256 KiB. It is stored in
  `report_data["playwright_json"]` with explicit provenance variation
  `"playwright_json extracted from playwright_blob"` — the broker **never
  fabricates a `playwright-results.json` `ArtifactManifestEntry`** pointing to
  a file that does not exist on the VM. Empty ZIP, missing `report.json`,
  `null`/array report, or zero-test `report.json` leaves `playwright_json` in
  `missing_evidence` and `missingEvidence`, yields `incomplete` (never
  `passed`), and keeps merged `getRunReport()` at `complete: false, passed: false`.
  For Playwright executions, `passed` also requires a valid `playwright_json`
  report with `expected > 0`, `unexpected === 0`, `flaky === 0`, and no `errors`;
  `unexpected > 0`/`flaky > 0`/non-empty `errors` with exit code 0 classifies
  `failed` (`test_failure`), so execution `passed` never accompanies a merged
  report with `passed: false`.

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

### 8. Round-3 / Round-4 Remediation and Live Railway microVM Carry-overs (PR #46)

Round-3 peer (`peer-pr29`) and QA/security (`qa-pr29`) reviews, round-4 reviews
(`peer-pr29-r2` RB-1..RB-7 / RNB-1..RNB-7, `qa-pr29-r2` R2-1..R2-8 and QA
non-blockings, and Technical Lead `L-B1` S1–S3), plus live 12/12 Railway microVM
qualification previously performed on `fix/railway-spike-live-remediation`
(PR #46, separate branch/head from this PR) drive the following invariants:

1. **End-to-end cancellation (Peer B1 / RB-1 / RB-2 / QA-2 / R2-3 / R2-4):**
   - Each shard registers its `ActiveHandle` / `AbortController` in
     `#activeHandles` synchronously before `provisioning` (before
     `client.create()`), passes `controller.signal` into `client.create()` and
     bootstrap/runner `exec`, and calls `await this.#throwIfCancelled(...)`
     (checking **both** `active.cancelled`/`signal.aborted` and durable
     `cancellation_requested` in store, aborting in-memory controller on
     durable cancel) after `create()`, after bootstrap, after egress proof,
     right before runner `exec`, and again after `await handle` +
     `sink.flush()` before `#finalizeFromSandbox`. `#finalizeFromSandbox` also
     checks durable `cancellation_requested` at entry and delegates to
     `#finalizeCancelled`. Cancelled runs therefore never finalize `passed` or
     `failed` even if a TERM-trapping payload exits `0` (or `143`) and writes
     `result.json` afterwards.
   - `cancelExecution()` persists durable `cancellation_requested` first, then
     **synchronously before any further `await`** (`#log`, queued store write,
     `revokeForExecution`) sets `active.cancelled = true` and
     `active.controller.abort(new CancelledError(reason))` on every matching
     `ActiveHandle`, aborts matching reattach controllers in
     `#reattachControllers`, sends `handle.kill("TERM")` (best-effort,
     rejection-handled) and arms a single `unref()`d `killTimer` for `KILL`
     after `termGraceMs ?? killGraceMs`. Queued capacity items are removed and
     queued shards marked `cancelled` (closing any `provision_intent`), then
     credentials are revoked via `revokeForExecution`. In-memory abort
     therefore never lags behind durable `cancellation_requested` by a log or
     credential-revocation await.
   - Reattach controllers are linked to the active shard controller signal when
     an active handle exists and are aborted by `cancelExecution()` (by
     `(executionId)` lookup) and `close()`. Reattach `timeoutSec` is derived from
     the **remaining durable runner/execution budget** —
     `max(5s, ceil(min(attempt.started_at + profile.timeout_sec, execution.deadline_at) - now))` —
     rather than a flat 180s cap, and reattach `idleTimeoutMs` is
     `max(reattachTimeoutSec * 1000, 120s)` so a quiet, healthy long-running
     Playwright/k6 suite within its runner deadline is never prematurely killed
     (`R4-B1`). If the reattach deadline does fire, `finally` destroys the VM
     and the rejection (`ExecInterruptedError` with `timedOut: true`) classifies
     retryable **`infrastructure_failed`** (`timed_out: true`), matching
     `#executeShard` and permitting linked `attempt + 1`. As a final invariant,
     whenever `#reconcileShardPinned`'s `finally` successfully destroys the VM
     (`provenance.destroyed === true`) on a non-cancelled attempt that would
     otherwise remain `unknown` (for example a transient socket drop during
     reattach), the attempt transitions to retryable `infrastructure_failed` —
     a broker-destroyed VM is never left stranded in non-retryable `unknown`.
   - **Post-exit finalization linearization (`NB-R4-A`):** once the runner
     process has exited and passed the post-exec `#throwIfCancelled` check,
     `#finalizeFromSandbox` is the commit point for the completed workload's
     result. A `cancelExecution` arriving while `#finalizeFromSandbox` is
     hashing/reading staged evidence records `cancellation_requested: true` (and
     revokes credentials / destroys the VM on teardown) but does **not**
     retroactively convert an already-completed `passed`/`failed` outcome to
     `cancelled`. Callers — including the PRD-003 Temporal HTTP bridge (#44) —
     must treat terminal `succeeded`/`failed` as authoritative even when
     `cancellation_requested` was set during post-exit finalization.
2. **Real-client abort ordering, start deadlines, and close drain (RB-1 / R2-4 / R2-8):**
   - `#graphql` passes a composed `AbortSignal` (caller signal combined with
     `AbortSignal.timeout`, default `graphqlTimeoutMs` = `filesTimeoutMs` 30s)
     to `fetch` **and** races the fetch promise against caller abort
     (`#withSignal`, attaching `.catch` to the losing fetch promise) so abort
     settles promptly even if an injected fetch mock ignores `signal`.
     `create()` checks `signal.aborted` at entry and after environment lookup,
     passes signal to `sandboxCreate` (`timeoutMs: readinessTimeoutMs`), and if
     aborted after `sandboxCreate` already responded passes `#waitForRunning`
     catch to return a `RealSandboxHandle` to the already-created VM so the
     caller (`#executeShard`) persists binding, re-checks cancellation, and
     destroys that VM (never leaked). Pre-response abort rejects promptly; any
     server-side VM whose create response never arrived is unbound and removed
     by the global-protected orphan sweep.
   - `#startExec` rejects synchronously on an already-aborted signal before
     minting or opening a WebSocket, registers the `abort` listener **before**
     `await _mint`, passes the signal to `_mint`, and re-checks `settled` /
     `signal.aborted` after `_mint`, before/after `new WS`, in `ws.onopen`, and
     in `exec_capabilities` **before** sending `init_exec`. If aborted before
     `init_exec` was sent, it rejects immediately with `signal.reason`
     (abort reason) and closes any socket — `init_exec` is never sent after
     abort. Once `init_exec` is sent, abort runs idempotent
     `beginTermination("abort")` (TERM -> KILL after `killGraceMs` + bounded
     settle timer). After abort (`terminating` abort or `signal.aborted`), an
     `exit` frame (or socket close/error) **rejects** with the abort reason
     rather than resolving `{ exitCode }`. Timeout termination keeps
     `timedOut: true` semantics: `result.timedOut` or
     `ExecInterruptedError.timedOut` classifies `infrastructure_failed`
     (`retryable: true`, `timed_out: true`) without keeping the timed-out VM.
   - Absolute exec deadline timers are armed **at exec invocation**, not on
     `exec_capabilities`: a dedicated pre-`init_exec` `startupTimer` capped at
     `min(timeoutSec * 1000, execStartTimeoutMs)` (`execStartTimeoutMs` default
     `min(readinessTimeoutMs, 60s)`) bounds `_mint` hangs and
     pre-`exec_capabilities` wedges even when `timeoutSec` is large, and is
     cleared as soon as `init_exec` is sent so healthy long-running commands are
     never cut off by the startup cap. The overall `timeoutSec * 1000` deadline
     (or `execStartTimeoutMs` when `timeoutSec` is omitted) plus an absolute hard
     settle timer at
     `startDeadline + killGraceMs + execSettleTimeoutMs + 50` ms from start bound
     the post-start phase. A
     timeout before `init_exec` rejects immediately and closes the socket with
     `ExecInterruptedError` (`timedOut: true`); post-`init_exec` timeout/abort
     escalates TERM -> KILL with `graceMs + execSettleTimeoutMs` settle
     deadline that always closes WS and settles. Socket `error` after
     `init_exec`/`exec_started` rejects with `ExecInterruptedError` (not
     `ExecNotStartedError`), reserving `ExecNotStartedError` for failures before
     start. Broker passes bounded `idleTimeoutMs` on bootstrap (60s) and runner
     (`max(60s, min(runnerTimeoutSec*1000, 120s))`); idle timer resets on exec
     WS messages while `timeoutSec` remains the absolute total ceiling.
     `RealRailwayClient` operation-scoped timers (exec startup, timeout, kill,
     settle, idle, hard-deadline, and `/ws/files` open/RPC/read/stream/write
     timers) are **ref'd while the operation is pending** and cleared on every
     settle/close/cancel path, matching real TCP socket semantics so standalone
     callers and mock-WebSocket Node 22 `node --test` workers never exit with
     `unsettled top-level await` (exit 13) / `cancelledByParent`. Only
     `BrokerService` background timers (store heartbeat, cancel KILL escalation,
     bounded `close()` drain) are `unref()`'d.
   - `BrokerService.close()` is idempotent (`#closePromise`), sets `#closing = true`
     (queued capacity callbacks skip via `#closing`, and
     `capacity.cancelAllQueued()` clears queued entries), aborts all active
     and reattach controllers with `CancelledError("broker shutting down")`,
     sends best-effort `TERM`, awaits `Promise.allSettled` of in-flight
     execution and reconciliation promises raced against a bounded **75 ms**
     drain timer so tasks ignoring abort (e.g. a wedged `create()` promise)
     cannot hang `close()`, clears kill timers, calls `capacity.releaseAll()`
     so active leases and queued entries are all released (later task
     completion calling `release(leaseId)` is idempotent), sets
     `#storeClosed` to block post-close state/log mutations, and closes the
     store. If a `client.create()` implementation ignores abort and resolves
     only **after** `close()` has finished, `#executeShard` detects
     `#storeClosed` immediately on resolution, destroys the late VM best-effort,
     and returns without writing to the closed store. The bounded drain also
     satisfies `close()` completing well under 150 ms with default `killGraceMs`
     while leases read `0` immediately after.
3. **Wire-, protocol-, and heap-bounded WS and files RPCs (B3 / OBS-1 / OBS-2 / R2-7 / RNB-1..3 / NB-R2-A..D):**
   - All WebSocket JSON handlers (`exec`, `#withFiles` `call`, `readFileText`,
     `readFileStream`, `writeFile` `write_ready` and `ok` phases) parse inside
     `try` and validate non-null non-array object (`isRecord`) **before** any
     property access. `"null"`, arrays, primitives, and syntax-invalid JSON
     reject/error the pending operation/stream and close the socket (in
     `exec` an empty `{}` object has no matching type and is ignored cleanly),
     all inside `try` guards so nothing escapes into `uncaughtException`.
     Binary `/ws/files` frames shorter than 12 bytes or whose declared `len`
     (`uint32` at offset 8) differs from `byteLength - 12` are rejected with
     `RailwayConnectionError` rather than `Math.min` clamping partial payloads.
   - `readFileStream(path, { maxBytes })` defaults `maxBytes` to a finite
     `MAX_FILE_TEXT_BYTES_DEFAULT` (**16 MiB**) when omitted, so wire read
     `length` is always bounded by `min(stat.size, maxBytes + 1)` — never
     silently `stat.size` unbounded. It streams incrementally, closes WS on
     cap/END/cancel/error, and supports optional `options.signal` abort.
     Enqueue is bounded by that `limit` (broker always passes bounded
     `artifactMaxBytes`), though not throttled to `controller.desiredSize` —
     accepted non-blocking trade-off since peak buffered bytes per stream are
     capped by `limit`.
   - `writeFile` `write_ready` and final `ok` waits now each enforce a
     `filesTimeoutMs` RPC timer **and** `close`/`error` listeners with symmetric
     listener/timer cleanup on every settle path (success, error frame,
     timeout, close, and send failure); `writeFile` closes WS via `#withFiles`
     `finally` on rejection. `call()` (`ls`/`stat`) also cleans up on
     timeout/close/error/malformed frame. Therefore **all** `/ws/files`
     handshakes, RPCs (`ls`, `stat`, `read`, `write_start`/`ok` write flow), and
     stream idle periods are genuinely bounded by `BROKER_FILES_TIMEOUT_MS`
     (default 30s). `readFileText` bounds wire `length` and rejects oversized
     or malformed frames. `onStdout`/`onStderr` stop at `maxOutputBytes` in
     UTF-8 bytes with streaming decoding, and `#log()` slices by UTF-8 bytes.
4. **Idempotency and SPI binding (QA-5 / Peer NB-1 / NB-2 / RNB-4 / OBS-3 / OBS-4):**
   - Duplicate detection compares `run_spec_sha256`, `profile_digest`, **and**
     a canonical shard-selection fingerprint (`canonicalSha256` of the sorted
     `(ordinal, total, shard_key, parameters)` list) in both the `existing`
     pre-check and the `insertExecution` conflict winner check. Replaying the
     same RunSpec with different REST `shards` parameter overrides (e.g.
     different `suite_path`) or different SPI `payload.shard_keys` selection
     returns `409 IDEMPOTENCY_CONFLICT` instead of silently returning the
     earlier execution; identical replays and concurrent identical starts
     still return `duplicate: true` (concurrent identical starts coalesce to
     one VM).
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
   `prlimit`, `getent`, `awk`, `readlink`, `sha256sum`, `mktemp`, `stat`, and
   `cat` (checked by `missing_tools` in bootstrap, which also relies on coreutils
   `id`/`head`/`mv`/`mkdir`/`rm` and `/proc`); bootstrap fails closed (`exit 78`)
   rather than running `apt-get`/`apk`/`dnf` over unrestricted NAT before the
   firewall is active. The unreachable `iptables` fallback (`NFT_ACTIVE=0` vs
   required `nft_active === 1`) is removed. When the Railway kernel lacks
   `nfnetlink_log`, bootstrap renders a counters-only ruleset to a `0600`
   `mktemp` file, validates with `nft -c -f`, applies with `nft -f <file>`,
   and verifies `hook output` + `policy drop` via numeric
   `nft -n list table inet qaas_egress`.
6. **Railway PID 1 (`rlwy-init`) and loopback nft rule order (live `SPIKE-06`/`SPIKE-07`, Peer RB-7):**
   `chain output` under `policy drop` on `hook output` (in **both**
   `bootstrap.ts` generated `$NFT_FILE` script block and
   `egress.ts` `renderNftablesRuleset`) orders rules as:
   1. `ct state invalid counter drop`;
   2. cloud-metadata IPv4 `@metadata_v4 counter drop` and IPv6
      `fd00:ec2::254 counter drop` (strictly first after `ct invalid`);
   3. **`oifname "lo" counter accept`** — placed **after** metadata denies and
      **before** private/blocked IPv4 and IPv6 destination drops so loopback to
      `127.0.0.1` (`127.0.0.0/8` is in `@blocked_v4`/`@private_v4`) and `::1`
      (`::1/128` is in `@blocked_v6`) is accepted for both root and uid-10001;
   4. **`meta skuid 0 oifname "eth0" counter accept`**
      (`PLATFORM_AGENT_EXEMPTION`) — scoped strictly to `oifname "eth0"`, after
      metadata denies and before private/blocked and IPv6 ULA drops so
      `rlwy-init` health probes and `fd12::10` DNS continue working on `eth0`
      while metadata and loopback bypass paths stay constrained;
   5. `ip daddr @blocked_v4` (or `@private_v4` in `egress.ts`) `counter drop`
      and `ip6 daddr @blocked_v6 counter drop` — non-loopback interface traffic
      to loopback CIDRs or private/blocked addresses is still dropped;
   6. resolver UDP/TCP 53 accepts and approved `(ip, TCP port)` accepts;
   7. `ct state established,related counter accept`;
   8. `QAAS_EGRESS_DENY` log (when `nfnetlink_log` supported) + `counter drop`.
   Untrusted payloads run as `uid=10001` with `no_new_privs`, empty capability
   sets, and read-only `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, so they
   cannot match `skuid=0` on `eth0`; validated approved hosts are pinned in
   `/etc/hosts` before DNS is restricted.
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
- Broker crashes or concurrent reconcile/cancel races at any point in the VM
  lifecycle converge to a safe state: no duplicate command execution, no
  cross-execution or cross-intent VM adoption, no destruction of another
  run's live bound VM, monotonic terminal outcomes that lagging reconcilers
  cannot overwrite, no silent log loss, no leaked orphan VMs, and no false
  `passed` or false `failed`/`cancelled` classifications after cancellation.
- Zero new runtime npm dependencies beyond existing `ajv`/`ajv-formats`; all
  110 TypeScript broker tests and the Python SPI/startup/regression tests run
  offline in seconds.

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
- Label-less open-intent recovery relies on bounded `(image, networkIsolation,
  region, createdAt window)` matching within the environment: ambiguous
  multi-match intents close retryably without adoption rather than risking a
  wrong VM, and create-dispatched intents wait up to `BROKER_OPEN_INTENT_GRACE_MS`
  (default 30s) before an authoritative empty list permits retry. This
  intentionally trades immediate retry after create transport loss for
  never overlapping attempt `N+1` with an unconfirmed attempt `N` VM.

## Verification

- `npm --workspace @qaas/sandbox-broker run typecheck`
- `npm --workspace @qaas/sandbox-broker test` (110/110 passing: 53 prior broker
  tests + 47 round-4 regression tests across `remediation-r4.test.ts` and
  `real-client-r4.test.ts`, plus 5 round-5 reattach/event-loop regression tests
  in `remediation-r5.test.ts` and 5 round-6 terminal-teardown retry tests in
  `remediation-r6.test.ts`, exercising real-client mock WS/abort frames,
  label-less open intents, concurrent single-flight reconcile, loopback nft
  rendering/classification, fd-pinned `stage_file` shell tests, and ZIP bombs).
- `TOKIO_WORKER_THREADS=2 uv run pytest tests/unit/execution --no-cov --at-report=docs/release/at-004-report.json`
  (35 passing: 32 AT-marked tests covering the 56 AT-004-01..05 cases — AT
  case counts and `at-004-report.json` content unchanged and byte-identical —
  plus 3 non-AT round-4 SPI regressions in `test_execution_r4_remediation.py`;
  full-suite coverage runs write to a separate `--at-report` path so
  `at-001`..`at-003` stay untouched).
- Dockerfile verification is **static only** at this head: digest-pinned
  `FROM` lines, top-level schema-only copy (no `test-vectors/`/`examples/`),
  `*synthetic*`/`*test-vectors*`/`*vector*` build-time guard, `USER node`, and
  `npm ci --omit=dev` checks pass in pytest and CI. A Docker image build +
  runtime container check was **not** run locally on this head (no container
  CLI `docker`/`podman`/`buildah`/`nerdctl` is installed in this environment)
  and is **not** part of current `.github/workflows/ci.yml`. Live Railway
  microVM behavior (`rlwy-init` firewall behavior, host SFTP visibility, guest
  mount layout) is attributed to PR #46's spike qualification on its reviewed
  branch/head; this round made no live Railway calls, and round-4 bootstrap/
  runner shell and nft changes were verified offline via `sh -n`, local
  `/bin/sh` execution of extracted `stage_file` and `$NFT_FILE` rendering
  blocks against scratch `/tmp` paths (no firewall commands run), and fake
  clients. Live Railway requalification on this code remains part of the
  external holds below.

## References

- [ADR-005: Railway-First Platform](005-railway-first-platform.md)
- [ADR-008: Durable Orchestration and Side-Effect Ownership on Temporal](008-durable-orchestration.md)
- [Canonical RunSpec v1](../architecture/runspec-v1.md)
- [Sandbox Broker Architecture](../architecture/sandbox-broker.md)
- `prd/Agentic-QE-PRDs.yaml` (PRD-004, INV-007, INV-009, INV-010, INV-013, INV-014)
