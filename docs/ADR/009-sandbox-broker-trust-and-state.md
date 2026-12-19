# ADR-009: Sandbox Broker Trust Boundary, Durable State, and Crash Recovery

## Status

**Proposed** (2026-12-16; round-3/4 remediation 2026-12-18; R5/R6 lifecycle and
wave-1 live hardening addenda 2026-12-19) — requires independent QA/security
review (`needs-independent-qa`). PRs #29 (broker R1–R6, including `R3-B1`) and
#46 (spike #16 live feasibility, 12/12 on reviewed head) are merged in wave-1 base
`b22a821`. The wave-1 hardening addendum (§9) extends this ADR on branch
`feat/m1-broker-live-hardening`; unreviewed production execution remains gated on
PRD-003 Temporal evidence integration, PRD-002 IaC wiring/apply, live Railway
requalification on the merged wave-1 heads, and fresh exact-head independent
peer/QA/Lead reviews.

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
  `BROKER_SIGNING_KEYS_PATH` and `BROKER_STATE_PATH` explicitly in `loadConfig`
  (the container image and IaC set them to `/data/keyring.json` and
  `/data/broker-state.json`; `docker-entrypoint.sh` also exports those defaults
  before invoking node). Keyring path defaults never point at synthetic keys.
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

### 9. Wave-1 Live Hardening (Project-Token Auth, Drop-Counter Telemetry, Staged Downloads, Runtime Provisioning)

#### 9.1 Provider token scheme isolation (`project-access-token` vs `Bearer`)

- **Root cause:** `RealRailwayClient` stored `this.#authType` (and `BrokerService`
  passed `config.railwayAuthType`), but `#graphql` hardcoded `authorization:
  Bearer ${this.#token}` on every GraphQL POST. Railway project tokens require
  the `project-access-token` header; sending them as Bearer fails authentication.
- **Decision:** `#graphql` (the sole `this.#fetch` call site in `real-client.ts`,
  covering `projectToken { environmentId }` lookup, `sandboxCreate`/`Destroy`/
  `Heartbeat`, `sandbox`/`sandboxes` queries, and `generateShellToken` shell-JWT
  minting) sends `project-access-token: <token>` with **no `authorization`
  header** when `#authType === "project-token"`, and `authorization: Bearer
  <token>` with no `project-access-token` when `#authType === "bearer"` (bearer
  requires non-empty `RAILWAY_ENVIRONMENT_ID` at construction and `loadConfig`).
  Both modes always send explicit `content-type: application/json` and
  `user-agent: qaas-sandbox-broker/1.0 (railway-sdk/3.22.1)`.
- **SDK / WS / shell-token audit:** broker runtime does not import the Railway
  TypeScript SDK (spike's `{ token }` -> default `bearer` SDK gotcha does not
  apply to an SDK client because none is constructed; raw GraphQL header
  selection is explicit above). `/ws/exec` and `/ws/files` authenticate using
  the short-lived minted shell JWT in subprotocols `[railway-shell,
  railway-conn.<uuid>, <jwt>]` — raw project/API tokens never appear in WS URLs
  or subprotocols. All shell JWT mints go through the fixed `#graphql` header
  builder.
- **Secret non-leakage:** `#redactSecrets` applies `redactSensitive` (which
  redacts `Bearer ...`, common token formats, private-key headers, and 64-hex
  strings) and replaces any remaining `#token` substring with `[REDACTED]`.
  GraphQL error messages pass through `#redactSecrets`; transport failures wrap
  a fresh `cause` `Error` carrying only the redacted message (no raw underlying
  `Error` cause chain retaining unredacted header echoes). `BrokerError` also
  redacts in its constructor, `safeErrorMessage` redacts logs, and download route
  never logs authorization headers.

#### 9.2 Authoritative fail-closed nft drop-packet telemetry

- **Root causes:** prior `buildEgressDenialProbeCommand` ran `grep -c
  "QAAS_EGRESS_DENY\|counter"` on `nft` output (counting accept counter rules and
  `counter` occurrences -> ~14 false denials on clean pass) plus `dmesg` lines,
  and `#readEgressDenials` read runner-writable `egress-denials.json` first,
  ignored `probe.exitCode`, took only `split("\n")[0]`, and caught all errors
  returning `0` (fail-open spoof/telemetry loss).
- **Probe contract (`buildEgressDenialProbeCommand`):**
  - Single shell script starting with `# qaas-egress-denial-probe-v1`, `set -u`,
    executed by `#readEgressDenials` via raw `sandbox.exec` (`cwd: "/"`,
    `timeoutSec: 10`, `maxOutputBytes: 4096`, `captureOutput: true`,
    `ephemeral: true`) — privileged root uid `0` per PR #46 live confirmation,
    **never** wrapped in `setpriv` runner launcher or runner command script.
  - Asserts `id -u == 0` (`exit 4`), `command -v nft` (`exit 2`), captures
    `nft -n list chain inet qaas_egress output` and requires exit `0` (`exit 5`),
    and requires `table inet qaas_egress` ... `chain output` ... `policy drop`
    substrings in order (`exit 3`). Never calls `dmesg`.
  - Pipes only captured nft text to POSIX `awk`: removes `comment "..."` spans,
    selects lines with a bare `drop` verdict field (`$i == "drop"` and previous
    field not `"policy"`), so `policy drop;` headers, `counter accept`, `reject`,
    and `dnat` counter rules are excluded. On each drop rule with `counter`,
    sums digits-only `packets N` operands after each `counter` token (skipping
    past `bytes M`), adds `0` for bare `counter drop`, supports multiple
    `counter` clauses per rule, rejects malformed `counter packets` operands
    (`bad = 1`), requires `found >= 1` drop-counter rule, and prints only
    `printf "%.0f\n"` (no locale grouping, no `1e+06` scientific notation), else
    `exit 3` in `END` with no stdout.
- **Broker validation and convergence:** `#readEgressDenials` never reads
  `egress-denials.json` in any mode. It requires `probe.exitCode === 0`,
  `!probe.timedOut`, `!probe.truncated`, `probe.stdout.trim()` matching
  `^[0-9]+$`, and `Number.isSafeInteger(count) && count >= 0`; any failure or
  rejection throws typed `BrokerError("INFRASTRUCTURE_FAILURE", ...,
  { retryable: true })` (never `0`). `#finalizeFromSandbox` catches telemetry
  errors and calls `#setShardOutcome` directly with terminal
  `infrastructure_failed` (`infrastructure_failure`, `INFRASTRUCTURE_FAILURE`,
  `retryable: true`, `egress_denials: 0` placeholder numeric field alongside
  non-pass outcome). Handling inside `#finalizeFromSandbox` is deliberate:
  reconcile's generic catch would otherwise map thrown errors to non-terminal
  `unknown`. Consequences: both execute and reconcile paths converge to
  terminal non-pass with VM destroy still running in `finally`, monotonic
  terminal outcomes preserved (`#setShardOutcome` never overwrites terminal),
  and `R3-B1` terminal-undestroyed `#retryTerminalDestroy` still retries failed
  destroys through reconcile/cancel. In fake mode `FakeRailwayClient._exec`
  implements this probe command by returning its scenario `count`, preserving
  fake `blocked_egress_probe` expectations (`egress_denials == 8`, `passed`)
  without reading VM files in broker code.

#### 9.3 Durable staged artifact bytes and authenticated download contract

- **Single-pass tee before destroy:** `#collectArtifacts` tees bytes from one
  `readFileStream` call into a broker temp file while computing SHA-256 (no
  second VM read, no TOCTOU re-open race between hash and staged bytes).
  Per-artifact `artifactMaxBytes` bound, prefix truncation, and before/after
  `statFile` regular/non-symlink + `size`/`modTime` checks are preserved (plus
  `size === afterStat.size` when not truncated). Stream/temp failure, post-read
  stat change, or size mismatch discards temp file (`unlink`) and yields missing
  evidence -> `incomplete` (non-pass); ceiling/storage/persist failures fail
  closed to `infrastructure_failed` with `artifact_staging` in `missing_evidence`
  and `complete: false` (`cancelled` outcomes stay `cancelled` with `missing`
  recorded). Nothing partial is ever committed or served.
- **Non-symlink atomic storage under state dir:** staged root is
  `<dirname(path.resolve(BROKER_STATE_PATH))>/staged-artifacts` (`0700`; every
  path component checked by `lstat` for symlinks and `realpath` equality after
  creation). Temp files are `.tmp-<uuid>.bin` created with
  `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` and `0600`, explicitly `chmod 0600`,
  `fsync`ed, closed, then atomically `rename`d to flat content-keyed name
  `<sha256(executionId + "\0" + bareHex)>.bin` followed by directory `fsync`.
  Only after file rename + dir `fsync` is the mapping persisted via `StateStore`
  methods (`putStagedArtifact`, `getStagedArtifact`, `listStagedArtifacts`,
  `removeStagedArtifactsWhere`) in optional `PersistedSnapshot.staged_artifacts`
  (`execution_id -> bare_sha256 -> { execution_id, bare_sha256, relative_path,
  staged_sha256, staged_size_bytes, created_at }`), using existing copy-on-write
  `StateStore` mutex and `FileStateStore` atomic temp write + file `fsync` +
  rename + dir `fsync` under single-writer lock. Crash between file rename and
  index persist leaves an unreferenced `.bin` orphan that startup cleanup
  unlinks; crash before rename leaves a `.tmp-*.bin` that startup cleanup
  unlinks. `validatePersistedSnapshot` validates optional `staged_artifacts`
  records strictly (including key equality `rec.execution_id === outerKey` and
  `rec.bare_sha256 === innerKey` and `relative_path` matching
  `^[0-9a-f]{64}\.bin$`), rejecting corrupt mappings at startup. Older state
  files without `staged_artifacts` load unchanged.
- **Manifest and SPI compatibility:** `ArtifactManifestEntry` adds ONLY optional
  `download_path`, `staged_sha256`, `staged_size_bytes`; its 7 required fields
  and `sha256` `sha256:<64 lowercase hex>` format are unchanged. `download_path`
  is exactly `/v1/executions/${encodeURIComponent(executionId)}/artifacts/${bareHex}`;
  `staged_sha256` is digest of exact staged bytes (`== sha256` here because
  existing `sha256` already hashed only the kept prefix on truncation);
  `staged_size_bytes` equals `size_bytes` when `!truncated` and kept prefix
  length when `truncated` (`size_bytes` remains original `stat.size` when
  truncated). Fields ride on persisted `attempt.artifacts` so `getExecution`,
  `listShards`, and `/execution/shards` expose them without touching
  `operationResult` schema.
- **Total staged ceiling and live `statfs` free floor (see §9.7 for R2 details):**
  `BROKER_STAGED_MAX_TOTAL_BYTES` defaults to `268435456` (256 MiB; `parseIntEnv`
  bounds `1`..`1099511627776` = 1 TiB — larger explicit override allowed for
  larger volumes) and `BROKER_STAGED_MIN_FREE_BYTES` defaults to `67108864`
  (64 MiB; bounds `1048576`..`1099511627776`). Both ceiling and `statfs`
  free-floor checks run inside the manager mutex with active reservations
  counted, so staged files can neither exceed ceiling nor consume state-write
  reserve. Exhaustion/floor rejection throws typed `STATE_UNAVAILABLE`
  `BrokerError` (`StagedArtifactCeilingError` for ceiling), never silently drops
  required bytes, and never partially commits. Local temp write/`fsync`/rename/
  index failures also throw typed `STATE_UNAVAILABLE` rather than returning
  `false` into `incomplete`.
- **Download route (`GET /v1/executions/{executionId}/artifacts/{bareHex}`):**
  - Registered in `server.ts` after global `verifyBearerAuthorization` and
    before generic `executionMatch` (generic regex does not match it, and
    explicit registration keeps it unambiguous). Non-`GET` on that pattern ->
    404.
  - Validates `executionId` non-empty after `decodeURIComponent` and `bareHex`
    `^[0-9a-f]{64}$` (422 `VALIDATION_FAILED`; malformed percent-encoding -> 404).
    Checks `store.getExecution(executionId)` and `store.getStagedArtifact`
    strictly keyed by `(executionId, bareHex)` — 404 `EXECUTION_NOT_FOUND` for
    unknown execution, hash not staged under that execution, or expired entry
    (no cross-execution/global hash oracle). Never resolves client-supplied
    paths (`relative_path` from server-written index is regex-checked and joined
    to verified staged root only).
  - Opens once with `open(fullPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)`,
    `fstat`s regular non-symlink (`O_NONBLOCK` is a no-op on regular files and
    makes a locally swapped FIFO fail `fstat` immediately with `502
    MALFORMED_RESPONSE` instead of blocking a libuv worker until a writer
    arrives) and `size === staged_size_bytes`, hashes from fd using
    positional `fd.read` in 64 KiB chunks (fd offset remains `0`), re-`fstat`s
    size/inode/device stability, and compares SHA-256 against `staged_sha256`
    with `timingSafeEqual` **before** writing headers/body. Mismatch returns
    fixed-message typed `502 MALFORMED_RESPONSE` (no filesystem path, no file
    bytes); symlink/`ELOOP` open fails typed non-`200` without following target;
    `ENOENT` -> `404 EXECUTION_NOT_FOUND`; other open/read I/O errors ->
    `503 STATE_UNAVAILABLE`.
  - Streams body from the **same open fd** via `createReadStream({ start: 0,
    end: size - 1, autoClose: false })` piped through `stream/promises.pipeline`
    (`res.end()` immediately for `size === 0`) with `Content-Type:
    application/octet-stream`, exact `Content-Length`, `X-Content-Type-Options:
    nosniff`, `Cache-Control: no-store`. `finally` closes fd and releases active
    reader count exactly once; `pipeline` handles backpressure and client abort
    and server catch never writes error body after headers sent.
- **TTL and active readers:** `BROKER_STAGED_RETENTION_SEC` default `86400`,
  bounds `1`..`2592000` seconds. `created_at` (ISO timestamp) age `>=` TTL marks
  record expired. Active-reader reference counts live in `StagedArtifactManager`
  keyed by `relative_path`; lookup+increment runs inside the same manager mutex
  as expiry prune + store removal + file unlink, so a sweep never unlinks a file
  held by an active reader (and POSIX open-fd inode semantics additionally keep
  already-open fds valid). Cleanup runs on `service.init()` (after
  `store.init()` acquired the single-writer lock and before recovery reconcile),
  opportunistically on staging commit, and on expired download access. Startup
  cleanup removes expired inactive entries, missing/symlink-target mappings,
  stale `.tmp-*.bin` temp files, and unreferenced orphan `*.bin` files while
  leaving non-matching filenames untouched. No new `setInterval` background
  timer is introduced; stream/fd handles are closed via `finally`.

#### 9.4 Runtime keyring and signed base profile provisioning on `/data`

- **Non-secret templates (`profiles/templates/*.json`):** `unit-python`,
  `playwright`, `k6` are unsigned (`signature` omitted — provisioner refuses
  templates containing `signature`) and contain zero secrets. Every declared
  parameter is `required: false` with a `default` (provisioner enforces
  `spec.default !== undefined`), so SPI `/execution/start` (`payload` carrying
  only `run_spec` and `shard_keys`, no parameter overrides) and REST
  `parameters: {}` resolve all parameters via `validateParameters(profile, {})`.
  All three have `ceilings.targets: 0`, `network_isolation: "ISOLATED"`,
  `allow_private_network: false`, and `egress_destinations: []` (zero external
  destinations added to nft; offline smoke commands). Images are pinned to the
  spike `PINNED_IMAGES` digests (`python:3.11-slim@sha256:7032...`,
  `mcr.microsoft.com/playwright:v1.49.1-noble@sha256:70e3...`,
  `ghcr.io/grafana/k6:0.54.0@sha256:1f40...`) and pass `PINNED_IMAGE_PATTERN`
  policy (`policy.ts` has no registry-host allowlist; `mcr.microsoft.com` and
  `ghcr.io` are accepted only with digest pin; mutable tags rejected).
- **Self-contained non-vacuous commands (run as uid/gid `10001` via broker
  launcher):**
  - Runner evidence mechanics: broker's `buildRunnerExecCommand` (root wrapper)
    runs payload through `/etc/qaas/runner-launch.sh` (`setpriv --reuid=10001
    --regid=10001 ... --no-new-privs` caps `-all` + `env -i`), captures
    `/qaas/out/stdout.log`/`stderr.log`, stages allowlisted files via fd-pinned
    `stage_file` from root-only `0700` `/qaas/evidence` (`0600` files), and
    writes `/qaas/evidence/result.json` with exact fields `schema_version`,
    `exit_code`, `uid`, `gid`, `session_name`, `started_at`, `ended_at`.
    `#finalizeFromSandbox` classifies `passed` only with `result.json`
    `uid === 10001`/`gid === 10001`, `exit_code === 0`, empty `missing_evidence`
    (all `required_evidence` collected and non-symlink), and (for Playwright
    workload) non-empty `expected > 0` report with zero `unexpected`/`flaky`/
    `errors`.
  - `unit-python`: `python3 -c` (843-char token, <= 1024 limit) runs a real
    2-test `unittest.TestCase` (`assertEqual` math and SHA-256 length),
    constructs JUnit XML `<testsuites tests="2" failures="0" errors="0">` with
    matching `<testsuite>` and 2 `<testcase>` elements from actual result counts,
    writes `${junit_path}` (default `/qaas/out/junit.xml`, pattern constrained
    to `/qaas/out/*.xml`), prints summary, exits `0` only if `r.wasSuccessful()
    and n > 0`. `required_evidence` = `result_json`, `junit_xml` (staged from
    `/qaas/out/junit.xml` via `policy.ts` `evidencePaths` including `junit_path`),
    `stdout_log`, `environment_provenance` (`/etc/qaas/egress-proof.json`).
  - `playwright`: `node -e` script locates `chromium-*` under `/ms-playwright`
    (`chrome-linux/chrome` binary path verified by SPIKE-11 on this pinned
    image), renders a local HTML file in `/qaas/scratch` with headless Chromium
    `--dump-dom` asserting `<title>qaas-pw-ok</title>` and script-produced
    `ok-42`, writes Playwright JSON `{ stats: { expected: 1, unexpected: ... },
    suites: [...], errors: [...] }` to `PLAYWRIGHT_JSON_OUTPUT_NAME`
    (`/qaas/out/playwright-results.json`), exits `0` only on real assertion
    success. `required_evidence` = `result_json`, `playwright_json`,
    `stdout_log`, `environment_provenance` (no blob zip required for single
    smoke pass; `native_sharding` Playwright metadata retained with
    `ceilings.browsers: 4` and `shard_index`/`shard_total`/`workers` declared
    with defaults so `planShardInputs` injected keys all validate).
  - `k6`: `/bin/sh -c` writes an inline ES module to `/qaas/scratch/k6-smoke.js`
    exporting `default` (`check` assertion) and `handleSummary(data)` returning
    `{ "${summary_path}": JSON.stringify({ metrics: data.metrics }) }` (k6
    writes exact summary path; shape always has `metrics` object for
    `mergeK6Summaries`), then `exec k6 run --vus ${vus} --duration
    ${duration_sec}s ...` propagating k6 exit code. Parameters `summary_path`
    (default `/qaas/out/k6-summary.json`), `vus` (default `1`), `duration_sec`
    (default `5`), plus `segment_start` (`"0/1"`) / `segment_end` (`"1/1"`)
    defaults for `native_sharding.kind === "k6"` injected shard fields.
    `required_evidence` = `result_json`, `k6_summary`, `stdout_log`,
    `environment_provenance`.
  - All three set `HOME: "/qaas/scratch"` (and `TMPDIR` defaults to
    `/qaas/scratch`) because bootstrap makes `/qaas/out` `0700` uid `10001`,
    `/qaas/work` `0755` uid `10001` (cwd), and `/qaas/scratch` tmpfs owned by
    `10001`, whereas `/home/qaas-runner` stays root-owned `0755`. Parameters
    interpolate before `shq` per-token quoting (`buildRunnerExecCommand`
    `options.argv.map(shq)`), and `validateParameterValue` forbids shell
    metacharacters in string parameter values — verified by byte-exact `sh`
    roundtrip tests.
- **HMAC keyring format and provisioning algorithm:** `keyring.ts` expects JSON
  `{ schema_version: "1.0.0", keyring_id, test_only: false, warning, keys: [{
  key_id, algorithm: "HMAC-SHA256", test_only: false, secret_hex, description? }] }`.
  Provisioner generates random `keyring_id` (`kr_` + 24 hex) and `key_id`
  (`hmac_` + 32 hex — neither matches `SYNTHETIC_ID_PATTERN` nor known synthetic
  IDs), `secret_hex` = 32 random bytes lowercase hex (64 chars, checked against
  all-zero/repeated-byte/known-synthetic secrets by strict `parseKeyring` with
  `allowSyntheticTestKeys: false`), non-empty non-synthetic `warning`. Writes
  `0400` atomically via `O_EXCL` temp + `fsync` + `link` (fails `EEXIST` safely
  if raced) + unlink temp + dir `fsync`; parent dir `0700`; final `lstat` mode
  asserted `0o400`. Existing valid keyring is loaded via strict `loadKeyring`
  (so basename and content rules enforced) and tightened to `0400`; malformed
  or symlinked existing keyring is refused with non-zero exit and never
  overwritten.
- **Profile signing and idempotency:** `profiles.ts` exports
  `signRunnerProfile(raw, key)` which validates/normalizes via
  `parseRunnerProfile`, computes `computeProfileDigest(unsigned)` and
  `hmacSha256Hex(key.secretHex, canonicalJson(unsigned))`, returns signed
  `RunnerProfile`, and refuses `testOnly` keys. This guarantees the signed
  profile passes `verifyRunnerProfile` strict. Output `<profile_id>.json` files
  (`loadRunnerProfiles` loads `.json` except `signing-keys*`) are `0600` in a
  `0700` `BROKER_PROFILE_DIR`, atomically written via `fsync` + rename. Existing
  file is skipped (inode/mtime unchanged) iff `verifyRunnerProfile` strict
  passes, signature `key_id` is in current keyring, and `existing.digest ===
  signed.digest`. Otherwise template-owned target is atomically replaced
  (changed template content/version or stale key). Finally `loadRunnerProfiles`
  loads the entire directory strict — any foreign invalid/stale/duplicate `.json`
  fails startup closed before broker runs. No key bytes or HMAC `value` are ever
  printed to stdout/stderr/logs.

#### 9.5 Container packaging and privilege drop to uid/gid 1000

- `Dockerfile` keeps the two digest-pinned `node:22-bookworm-slim` `FROM` stages
  and runs `npm run build`, `npm run test` (all broker tests), and
  `verify_runspec_vector.mjs` in build stage. Build stage copies
  `profiles/templates`, `docker-entrypoint.sh`, `scripts`, and
  `Dockerfile.dockerignore` so committed tests reading those files run
  identically inside image build (`node:22-bookworm-slim` has `/bin/sh`, `awk`
  via Priority-required `mawk`, `find`, `setpriv` via Essential `util-linux`;
  tests need neither Python nor Docker CLI).
- Runtime stage installs `--omit=dev` production deps, copies compiled
  `dist/src` (`COPY --from=build`), `profiles/runners/v1` (README only — zero
  `.json` files in git per `AT-004` static test), `profiles/templates`,
  `scripts/ensure-runtime-assets.mjs`, `docker-entrypoint.sh`, and top-level
  `contracts/v1/*.json` + `contracts/adapter-spi/v1/*.json` under
  `/app/contracts/...`. `WORKDIR /app`, `ENV BROKER_PROFILE_DIR=/data/profiles`,
  `ENV BROKER_SIGNING_KEYS_PATH=/data/keyring.json`, `ENV BROKER_STATE_PATH=
  /data/broker-state.json`, `VOLUME ["/data"]`, `ENTRYPOINT
  ["/app/services/sandbox-broker/docker-entrypoint.sh"]`, `CMD []`.
  Existing `find /app` synthetic/vector filename guard runs after all copies.
- `USER root` in Dockerfile is explicitly justified: entrypoint runs as root
  only when container starts as root, chowns `/data` mount root to `1000:1000`
  (required so `FileStateStore` uid `1000` can create `${statePath}.*.tmp` files
  and `${statePath}.lock.d` directly in `/data` on the exclusive `broker-state`
  volume), creates non-default `STATE_DIR` with `1000:1000` ownership if
  `dirname(BROKER_STATE_PATH)` differs, runs `ensure-runtime-assets.mjs`, and
  chowns ONLY broker-specific paths (keyring file, `BROKER_PROFILE_DIR`, existing
  regular non-symlink state file, existing non-symlink `.lock.d` and
  `staged-artifacts` dirs) to `1000:1000` — never recursive `chown` on `/data`
  root or unrelated paths. Then `exec setpriv --reuid=1000 --regid=1000
  --clear-groups node services/sandbox-broker/dist/src/index.js "$@"` (with
  `command -v setpriv` check exiting `70` rather than falling back to root).
  Already-non-root start skips chown/setpriv, runs `ensure-runtime-assets.mjs`
  and `exec node services/sandbox-broker/dist/src/index.js "$@"` directly. Final
  long-lived node process is always uid/gid `1000` with cleared supplementary
  groups. Keyring `0400` and profiles `0600` are owned by uid `1000` after chown
  and read once at broker startup via `loadKeyring`/`loadRunnerProfiles`.

#### 9.6 HTTP surface addition: `/v1/profiles` `required_evidence`

- `GET /v1/profiles` (authenticated like all non-`/healthz` routes) adds
  `required_evidence: [...p.profile.required_evidence]` to each profile item
  alongside all prior fields, enabling Author B's evidence planner to derive
  per-profile `ArtifactRequirement` entries from the exact profile contract
  rather than guessing filenames. No SPI request/response schema changes.

#### 9.7 User Namespace Sysctl Lockdown (F1 Closure) and `statfs` ENOSPC Reserve (Pre-review R2)

**Userns lockdown (closes spike F1 in broker inline bootstrap):**
- Live spike evidence (`docs/release/spike-16-live-report.json`
  `SPIKE-03.measurements.isolation`) proved Railway microVMs allow root to enforce
  sysctl mode without any seccomp binary: `bootstrapUid: 0, runnerUid: 10001,
  maxUserNamespaces: 0, usernsEnforcement: "sysctl", procSysLocked: 1,
  seccompEnabled: 0`. Broker inline bootstrap now implements that exact proven
  mode without `seccomp-exec` and without any unrestricted override flag.
- Root block placement and sequence (`# qaas-userns-lock-v1-begin/end`): placed
  after nft ruleset applied and verified (`NFT_ACTIVE=1`) and after scratch
  tmpfs mount attempts, before launcher file creation and before read-only
  bind mounts of `/etc /usr /bin /sbin /lib /lib64` (later mount steps never
  touch `/proc`). Runs `sysctl -w kernel.unprivileged_userns_clone=0
  >/dev/null 2>&1 || true` (best-effort; `sysctl` binary not required in
  `missing_tools`), writes `0` to `/proc/sys/user/max_user_namespaces` when
  `-w` (`|| true`), reads `MAX_USER_NS` with `|| echo -1`, and exits `78` with
  stderr diagnostic when `[ "$MAX_USER_NS" != "0" ]` (no `|| true` on check, no
  `QAAS_ALLOW_UNRESTRICTED_USERNS`). Requires `mount --rbind /proc/sys
  /proc/sys` and `mount -o remount,bind,ro /proc/sys` to succeed (`exit 78` on
  either failure), then runs `awk` over `/proc/mounts` requiring at least one
  exact `$2 == "/proc/sys"` row whose comma-split `$4` options contain token
  `"ro"` on the last matching row (`ro` reset per match so a later rw overmount
  fails closed). Sets `PROC_SYS_LOCKED=1` only after all checks pass.
- Non-root pre-exec check (`# qaas-userns-verify-nonroot-v1-begin/end` inside
  `runner-launch.sh` `--dropped` branch after `id -u`/`id -g != 0` check and
  before `runner-identity`/`exec env -i`): re-reads `max_user_namespaces`
  requiring exact `"0"` and re-checks `/proc/mounts` last `/proc/sys` mountpoint
  `ro` option via `awk`, exiting `78` on any mismatch so runner `exec` is never
  reached without active lockdown (also catches non-propagated or overmounted
  `/proc/sys`).
- Provenance: `/etc/qaas/egress-proof.json` adds `"max_user_namespaces":$MAX_USER_NS`
  (verified `0`), `"proc_sys_locked":$PROC_SYS_LOCKED` (`1`), and
  `"userns_enforcement":"sysctl"`. Existing `#verifyEgressProof` required fields
  and all R1–R6 seeded test fixtures remain compatible (additive JSON keys
  only), and staged `environment_provenance` downloads carry the fields.
- `seccompEnabled=0` is stated honestly: no classic-BPF filter is installed by
  broker bootstrap, matching the canonical passing live spike `SPIKE-03` sysctl
  mode (`seccompEnabled: 0`). F1 unprivileged userns bypass (`CLONE_NEWUSER`)
  is closed by `max_user_namespaces=0` + locked `/proc/sys`, verified root and
  non-root.

**Staged ENOSPC protection (`statfs` floor + reservations):**
- Motivation: `BlueprintConfig.broker_volume_size_mb` default is 1024 MiB (min
  256 MB). R1's 4 GiB staged ceiling exceeded the default volume, and staging
  never checked filesystem free space, risking `FileStateStore` snapshot
  `fsync`/rename `ENOSPC`.
- Config: `BROKER_STAGED_MAX_TOTAL_BYTES` default lowered to `268435456` (256
  MiB; min/max bounds unchanged `1`..`1099511627776` so larger explicit override
  remains possible on larger volumes). New `stagedMinFreeBytes` /
  `BROKER_STAGED_MIN_FREE_BYTES` default `67108864` (64 MiB), `parseIntEnv` bounds
  `1048576`..`1099511627776`, `number` type consistent with `stagedMaxTotalBytes`.
- Manager (`StagedArtifactManager`): `fs.promises.statfs(root)` (or injected
  `statfs` dependency on manager / optional `stagedStatFs` on `BrokerService`
  constructor) computes `bavail * bsize` with strict finite/non-negative integer
  and positive `bsize` and safe-product checks — invalid/NaN/negative stats fail
  closed `STATE_UNAVAILABLE` (`retryable: true`). `acquireReservation(bytes)`
  runs inside the existing manager `#locked` mutex, prunes expired inactive
  staged files, and checks both `committed + reserved + bytes <= maxTotal` and
  `freeBytes >= minFree + reserved + bytes` before recording `id -> bytes` in
  `#reservations`. `release()` is idempotent and synchronous (`Map.delete`),
  called in `recordFile` `finally` on all paths.
- `#collectArtifacts` acquires reservation (`plannedBytes = min(stat.size,
  artifactMaxBytes)` for safe non-negative `stat.size`, else `artifactMaxBytes`)
  **before** `createTempFile` or `readFileStream` — low space rejects before any
  temp bytes are written. Commit consumes `reservationId` inside `#locked`
  (removed from `#reservations` before computing `otherReserved` so self is not
  double-counted against `bavail` which already reflects written temp blocks),
  verifies temp `lstat` regular size equals `stagedSizeBytes`, checks
  `currentTotalExcludingReplaced + stagedSizeBytes + otherReserved <= maxTotal`
  and `freeBytes >= minFree + otherReserved`, then renames, `fsync`s dir, and
  persists index via `store.putStagedArtifact`. Failure removes reservation and
  discards temp file. All failures are `STATE_UNAVAILABLE` `BrokerError` ->
  `#finalizeFromSandbox` terminal `infrastructure_failed` (`artifact_staging`
  in `missing_evidence`, `complete: false`) + VM destroy, leaving committed
  staged files and `FileStateStore` state JSON intact and writable.

#### 9.8 Live QA R2 Remediation (R3): Destroy Selection Sets, Counters-Only nft Line Deletion, and Egress-Denial Gating

Independent live QA on `063f6514` proved project-token auth, shell-token mint,
userns lock, and drop-counter probe worked on real microVMs, but exposed two
latent `main` defects that had been masked by the earlier `Bearer` auth failure:

- **B1 — `sandboxDestroy` GraphQL selection set and null semantics:** Railway's
  `sandboxDestroy` returns `Sandbox` (an object), so omitting subfields caused
  HTTP 400 `GRAPHQL_VALIDATION_FAILED` on every teardown and orphan sweep,
  leaking `RUNNING` VMs. All 8 broker GraphQL documents now live in the frozen
  `RAILWAY_GRAPHQL_DOCUMENTS` map (`real-client.ts`) with explicit selections
  on every object/connection field (`sandboxDestroy { id status environmentId }`;
  `generateShellToken` remains scalar). `_destroy` throws
  `SandboxNotFoundError(id)` when `data.sandboxDestroy == null` (matching
  `_heartbeat`); `RealSandboxHandle.destroy()` resolves idempotently when the VM
  is already gone, and `BrokerService.#destroySandbox` marks already-absent VMs
  destroyed (`provenance.destroyed = true`, intent `destroyed`,
  `sandboxes_destroyed_total += 1`) without emitting `sandbox_destroy_failed`.
- **B2 — Counters-only nft fallback on kernels without `nfnetlink_log`:** the
  previous `sed` stripped only `log prefix "..."`, leaving a verdict-less
  `limit rate 12/minute burst 24 packets` line that `nft -c -f` rejected
  (`exit 78`). Bootstrap now renders `limit rate 12/minute burst 24 packets log
  prefix "QAAS_EGRESS_DENY: "` (rate limit before log, so logging is
  rate-limited) immediately before the standalone `counter drop` verdict, and
  counters-only mode deletes the entire `QAAS_EGRESS_DENY` log rule line while
  preserving every set, accept, drop, and final `counter drop` rule. Both
  `nft -c -f` and `nft -f` failures capture bounded (130-char, whitespace-
  flattened) stderr in the `exit 78` diagnostic, and `TMP_RULESET` is removed
  via `cleanup_bootstrap` on check/load failure, after apply, and on `EXIT`.
  Also fixes a latent `%%s` printf in the allowed-destination loop that emitted
  literal `%s` instead of the resolved IPv4 address.
- **§4 — `egress_denials` classification and cross-PR quarantine gate:** frozen
  `AT-004-03` (`tests/unit/execution/test_execution_spi_acceptance.py:172-174`)
  requires broker attempt `outcome == "passed"` and SPI `state == "succeeded"`
  when a runner exits `0` with valid JUnit XML and `egress_denials == 8`;
  changing broker classification would break AT-004 byte-identity. Broker
  therefore preserves AT-004 classification and exposes the exact root-probed
  `egress_denials` on all three REST shard surfaces:
  `GET /v1/executions/{id}` (`$.execution.shards[].attempts[].egress_denials`),
  `GET /v1/executions/{id}/shards` and `POST /execution/shards`
  (`$.shards[].attempts[].egress_denials`). SPI `POST /execution/status`
  (`OperationResult`, `additionalProperties: false`) has no `egress_denials`
  field. `HttpBrokerEffectProvider` reads `/shards` and maps `egress_denials > 0`
  to `security_signal` / `quarantined`; PR #52's `EvidenceRunRecorder` evidence
  `passed` gate MUST explicitly require `egress_denials == 0` from the REST
  shard view (or honor bridge quarantine) before issuing green evidence.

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
  167 TypeScript broker tests and the Python SPI/startup/regression tests run
  offline in seconds.
- Project-token credentials now authenticate with the correct Railway
  `project-access-token` scheme on GraphQL and shell-token mint calls, without
  leaking raw tokens into Bearer headers, WebSocket subprotocols, or errors.
- Egress-denial telemetry reports real nft drop-rule packet counts instead of
  rule counts and fails closed to terminal `infrastructure_failed` (with VM
  destroy and monotonic outcomes) on missing `nft`, missing chain/drop-counter
  rules, timeout, non-zero exit, truncation, or malformed output. Runner-writable
  files can never zero or forge firewall telemetry.
- Verified artifact bytes are available via an authenticated, execution-scoped,
  hash-verified HTTP download route after VM destroy and broker restart, bounded
  by per-artifact size and total staged ceiling and bounded TTL cleanup that
  never unlinks active readers' files. Staged artifact integrity mismatches
  return typed errors without serving corrupted bytes or leaking paths.
- Container starts without pre-existing key material files on `/data`: keyring
  and signed base profiles self-provision idempotently with strict non-synthetic
  validation and restrictive `0400`/`0600`/`0700` modes, and the broker node
  process runs as uid/gid `1000` (not root). Base profiles execute self-contained
  offline smoke workloads with all parameter defaults so SPI start without
  parameter overrides produces genuine broker evidence and exit-code outcomes.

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
- Staged artifact bytes live on the broker's local `/data` volume rather than a
  shared object store until Author B's evidence bridge uploads verified bytes to
  S3: download URLs are served by the broker replica holding that volume
  (consistent with single-replica RWO broker model), are subject to TTL expiry
  (`BROKER_STAGED_RETENTION_SEC`, default 24h -> `404` after expiry), and share a
  bounded total ceiling (`BROKER_STAGED_MAX_TOTAL_BYTES`, default 256 MiB) plus a
  live `statfs` minimum-free reserve (`BROKER_STAGED_MIN_FREE_BYTES`, default
  64 MiB) under which ceiling/free-floor exhaustion intentionally fails
  executions closed (`infrastructure_failed`, retryable) instead of dropping
  required bytes or starving state JSON writes with ENOSPC. Each artifact stage
  adds broker-local disk `fsync` + index snapshot `fsync` + `statfs` syscall cost
  and keeps `staged_artifacts` index entries in state JSON until TTL/startup
  pruning.
- Runtime-generated HMAC keyring on `/data` is instance-local: rotating or losing
  `/data/keyring.json` invalidates prior signatures (re-signed automatically for
  base templates on next container start, while historical execution
  `profile_digest` values remain immutable audit records; in-flight
  `RunSpec`s signed against a previous template `version` must be re-compiled
  with current digest if template content changes). Keyring is loaded at broker
  startup — runtime key/profile changes require container restart. Foreign
  non-template `.json` files in `BROKER_PROFILE_DIR` that do not verify under the
  current keyring block startup by design (fail closed).

## Verification

- `npm --workspace @qaas/sandbox-broker run typecheck` and
  `npm --workspace @qaas/sandbox-broker test` (**167/167 passing** at R2 head:
  156 R1 tests including R1–R6 remediations and R1 hardening tests, plus 11 new
  R2 tests: userns static ordering/`sh -n`/no-override checks, provenance JSON
  field check, root sysctl lock shell behavior with stub `mount`/`sysctl`/`cat`
  on `/tmp` fake sysctl and mounts files — success, non-zero despite write,
  rbind/remount/table-ro failures, unreadable sysctl, best-effort sysctl
  tolerance — non-root `ro`/exact-mountpoint/topmost-overmount checks, config
  256 MiB/64 MiB defaults and bounds, `statfs` low-free pre-write rejection and
  commit-time drop with zero orphan temp files, invalid/NaN/negative `statfs`
  fail-closed, concurrent reservation floor/ceiling serialization, default
  256 MiB cumulative ceiling boundary with HTTP download preservation, and
  end-to-end low-`statfs` `infrastructure_failed` + VM destroy + store health;
  R1 tests covered exact project-token/Bearer headers, shell-token mint
  headers, WS non-leakage, error redaction, real `/bin/sh` + `awk` probe
  execution with stub `nft` binaries, drop-only counter matrix, fail-closed
  probe failure matrix on execute and reconcile with VM destroy, staged byte
  downloads after VM destroy and broker restart, 401/404 scoping, tamper/size/
  symlink rejection, traversal rejection, truncation field preservation,
  total ceiling fail-closed, TTL active-reader protection, startup orphan/temp
  cleanup, keyring `0400`/profile `0600` modes and strict parse/verify, script
  idempotency/refusal/key-rotation behavior, simulated `/app` provisioning,
  SPI `/execution/start` with no parameter overrides, `/v1/profiles`
  `required_evidence`, and static Dockerfile/entrypoint/dockerignore checks).
- `TOKIO_WORKER_THREADS=1 uv run pytest tests/unit/execution --no-cov
  --at-report=/tmp/broker-live-hardening-at004-check.json` — 35 pre-existing
  Python SPI/execution tests (AT-004-01..05 cases unchanged; committed
  `docs/release/at-004-report.json` byte-identical / zero git diff, never
  regenerated in place for verification).
- Base `unit-python` embedded Python code was run locally against a `/tmp`
  JUnit output path during authoring: exit `0`, 2 real `unittest` tests
  executed and reported `OK`, valid JUnit XML written with `tests="2"`.
- Dockerfile verification is **static only** plus local provisioning in a
  simulated `/app` directory layout and temp state/profile dirs on `/tmp`: a
  Docker image build + container start was **not** run locally on this head
  (no container CLI `docker`/`podman`/`buildah`/`nerdctl` installed) and is
  **not** part of current `.github/workflows/ci.yml`. Zero live Railway calls
  were made by this wave-1 author.

**Userns status (closed by sysctl lock in §9.7):** spike F1 unprivileged userns
bypass is closed in broker inline bootstrap by enforcing
`user.max_user_namespaces=0` readback and read-only `/proc/sys` bind+remount
(both verified via `/proc/mounts` `awk` in root bootstrap and again non-root in
`runner-launch.sh` immediately before runner exec, `exit 78` on any failure,
no override flags). Remaining non-blocking-for-offline-review /
live-qualification-blocking notes:

1. **`seccompEnabled=0` (no classic-BPF syscall filter — matches passing live
   spike config):** broker bootstrap does not install spike `seccomp-exec`'s
   optional classic-BPF filter blocking syscall classes like `bpf`/`ptrace`/
   `mount` directly (unprivileged `CLONE_NEWUSER` userns creation is disabled by
   `max_user_namespaces=0`). This matches the canonical passing live spike
   `SPIKE-03` mode (`usernsEnforcement: "sysctl"`, `seccompEnabled: 0`). Only the
   spike's alternative seccomp-filtered fallback mode is outside inline broker
   bootstrap; if an environment cannot set `user.max_user_namespaces=0` or mount
   `/proc/sys` ro, broker bootstrap intentionally fails closed `78` rather than
   falling back to seccomp or unrestricted userns.
2. **Runner image pre-installed toolchain on spike-pinned upstream digests:**
   broker refuses pre-firewall package installation and exits `78` unless
   `nft`, `setpriv`, `prlimit`, `getent`, `awk`, `readlink`, `sha256sum`,
   `mktemp`, `stat`, `cat` (and `mount` from `util-linux` + wrapper
   coreutils/`id`/`head`) exist in the image (`sysctl` binary is best-effort
   `|| true` and not mandatory because `/proc/sys/user/max_user_namespaces`
   readback is authoritative). The spike local proof installed `nftables`,
   `libcap2-bin`, `iproute2`, etc. onto a custom `python:3.11-slim`-based image;
   stock `python:3.11-slim`, `mcr.microsoft.com/playwright`, and
   `ghcr.io/grafana/k6` digests are not verified by this wave to include all of
   them (nor k6 `/bin/sh` + GNU `stat -c` / `awk` compatibility). Live
   qualification must run with pre-baked, digest-pinned runner images satisfying
   the toolchain contract (referenced by operator-signed profiles or updated
   approved template digests after spike/live verification).
3. **Staged storage locality and Docker build not run:** staged bytes are
   broker-local on the single replica's `/data` volume (TTL-bounded, default
   24h), not a shared object store until Author B uploads to S3. Docker image
   build was **not** run locally (no container CLI). Live requalification still
   owed (independent QA with credentials only): live project-token GraphQL
   auth, live nft counter probe readback, live readback of
   `max_user_namespaces=0` and `ro` `/proc/sys` on Railway microVM + runner
   non-root check, `/data` volume fs/ownership and `statfs` reserve under load,
   staged download after restart, and Author B S3 ingestion.

## References

- [ADR-005: Railway-First Platform](005-railway-first-platform.md)
- [ADR-008: Durable Orchestration and Side-Effect Ownership on Temporal](008-durable-orchestration.md)
- [Canonical RunSpec v1](../architecture/runspec-v1.md)
- [Sandbox Broker Architecture](../architecture/sandbox-broker.md)
- `prd/Agentic-QE-PRDs.yaml` (PRD-004, INV-007, INV-009, INV-010, INV-013, INV-014)
