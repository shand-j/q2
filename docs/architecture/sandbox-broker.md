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
  reads `RAILWAY_TOKEN` (project-scoped, recommended) or `RAILWAY_API_TOKEN`
  (bearer, requires `RAILWAY_ENVIRONMENT_ID`). Provider tokens are never placed
  in RunSpecs, sandbox environment variables, command lines, logs, or artifacts.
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
| `src/profiles.ts` | Signed runner profile schema/semantic validation, constant-time HMAC verification, typed parameter slots, argv rendering |
| `src/egress.ts` | Cloud metadata and provider control API denial (INV-010), destination-tuple egress plan, nftables ruleset rendering |
| `src/bootstrap.ts` | Root-only VM firewall bootstrap with DNS-rebinding guard, `/etc/hosts` control-plane sinkhole, `setpriv` non-root launcher, atomic `result.json` writer |
| `src/policy.ts` | Pre-creation forbidden-field/secret scanner, cross-engagement and policy checks, deterministic unit/Playwright/k6 shard planning, target authorization |
| `src/capacity.ts` | Global (< Railway workspace cap), per-instance, per-source, browser, load-generator, fuzzer, VU, RPS, and target concurrency ceilings |
| `src/credentials.ts` | Short-lived, destination-scoped task credential mint/revoke boundary (INV-009) |
| `src/store.ts` | Copy-on-write `StateStore` and durable `FileStateStore` with `fsync` + atomic rename, atomic `mkdir` lock, heartbeat, PID-start-time verification, and mount checks |
| `src/railway/types.ts` | `SandboxClient` / `SandboxHandleLike` boundary and classified Railway errors |
| `src/railway/fake-client.ts` | Deterministic offline fake Railway client with paginated `list()`, adversarial scenarios, real ZIP blob reports, and crash injection |
| `src/railway/real-client.ts` | Dependency-free Railway Backboard GraphQL + tcp-proxy `/ws/exec` and `/ws/files` client over Node 22 `fetch`, `WebSocket`, and `diagnostics_channel` |
| `src/service.ts` | Execution lifecycle, write-ahead provision intents, orphan adoption/destruction, durable log sinks, TERM/KILL cancellation, linked retries, outcome aggregation |
| `src/server.ts` | Authenticated HTTP server exposing REST `/v1/*` and canonical Adapter SPI v1 `/execution/*`, `/sandbox/*`, `/health` |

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
   `nft -c -f`-validated counters-only ruleset without log statements when the
   kernel lacks `nfnetlink_log`, verified by numeric `nft -n` readback for
   `hook output` and `policy drop`). In `chain output` order: `ct state invalid`
   drop -> metadata IPv4/IPv6 denies (`@metadata_v4`, `fd00:ec2::254`) ->
   `oifname "lo" counter accept` (before destination drops so loopback works for
   root and runner) -> `meta skuid 0 oifname "eth0" counter accept` (platform
   agent exemption strictly scoped to `eth0`) -> `@blocked_v4` (`@private_v4` in
   `renderNftablesRuleset`) and `@blocked_v6` drops -> resolver DNS and approved
   `(IP, TCP port)` accepts -> `ct state established,related` accept ->
   `QAAS_EGRESS_DENY:` log (if log supported) and `counter drop`. Metadata is
   denied for every UID including root and even before loopback accept.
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
| `POST /v1/executions/:id/cancel` | Broker REST cancel (`instance_id`, `reason`, `term_grace_seconds`) |
| `POST /v1/reconcile` | Instance-wide or single-execution reconciliation, terminal-undestroyed bound teardown retry (`destroyed_bound`), and optional orphan sweep (`include_orphans`) |
| `GET /v1/profiles`, `/v1/metrics` | Public profile metadata (no secrets) and execution/orphan/quota metrics |
| `GET /v1/debug/sandboxes` | Fake-mode only (`404` in Railway/production mode) |

## 7. Configuration and Fail-Closed Startup

| Variable | Railway / production (`NODE_ENV=production`) | Fake / local test (`BROKER_RAILWAY_MODE=fake`, non-production) |
|---|---|---|
| `BROKER_INSTANCE_ID` | Required UUID or ULID | Required UUID or ULID |
| `BROKER_SERVICE_TOKEN` | Required (24..512 chars) | Required (24..512 chars) |
| `BROKER_RAILWAY_MODE` | `railway` (default); `fake` forbidden | `fake` |
| `RAILWAY_TOKEN` / `RAILWAY_API_TOKEN` | Required scoped token | Unused |
| `RAILWAY_ENVIRONMENT_ID` | Required with bearer `RAILWAY_API_TOKEN` | Unused |
| `BROKER_SIGNING_KEYS_PATH` | **Required**; missing, unreadable, empty, `test_only`, or synthetic keys/IDs fail startup | Defaults to `test/fixtures/signing-keys.synthetic.json` |
| `BROKER_ALLOW_SYNTHETIC_TEST_KEYS` | `true` is **forbidden** | Defaults `true` in fake mode only |
| `BROKER_PROFILE_DIR` | Defaults to `profiles/runners/v1` (provision signed profiles at deploy) | Defaults to `test/fixtures/profiles` |
| `BROKER_STATE_PATH` | **Required**; must be on a dedicated persistent block mount, no symlinks | Optional; `FileStateStore` when set |
| `BROKER_STATE_REQUIRE_MOUNT` | `false` is **forbidden** (always enforced) | Default `false`; `true` enables strict mount checks |
| `BROKER_APPROVED_TARGETS_JSON` | **Required**; must parse to a non-empty array of 1..64 targets (unset, blank, or `[]` fails startup with `VALIDATION_FAILED`) | Optional; defaults to `[]` when unset or `[]` |
| `RAILWAY_SANDBOX_CAP`, `BROKER_CAP_HEADROOM` | Headroom `>= 1`; effective limit `< cap` | Defaults `50` / `2` |
| `BROKER_MAX_CONCURRENCY`, `BROKER_MAX_INSTANCE_CONCURRENCY`, `BROKER_MAX_SOURCE_CONCURRENCY` | Defaults `8` / `8` / `4` | Defaults `8` / `8` / `4` |
| `BROKER_MAX_BROWSERS`, `BROKER_MAX_LOAD_GENERATORS`, `BROKER_MAX_FUZZERS`, `BROKER_MAX_TARGET_CONCURRENCY` | Defaults `8` / `4` / `2` / `16` | Same |
| `BROKER_DNS_RESOLVER` | Public IPv4 resolver (default `1.1.1.1`) | Same |
| `BROKER_KILL_GRACE_MS`, `BROKER_EXEC_SETTLE_TIMEOUT_MS` | Defaults `5000` / `min(killGraceMs, 5000)` ms | Same |
| `BROKER_READINESS_TIMEOUT_MS` | Sandbox readiness window and label-less intent upper `createdAt` window (`1000..900000`, default `300000` ms) | Same |
| `BROKER_OPEN_INTENT_GRACE_MS` | Create-dispatched open-intent no-match grace window (`0..600000`, default `30000` ms) | Same |
| `BROKER_FILES_TIMEOUT_MS`, `BROKER_ARTIFACT_MAX_BYTES` | Defaults `30000` ms / `67108864` bytes (64 MiB) | Same |
| `BROKER_AGENT_AUTHORING` | `true` is **forbidden** in M0/M1 | `true` is **forbidden** |
| `BROKER_FAKE_SCENARIOS_JSON` | Ignored | Optional deterministic scenario queue |

The `Dockerfile` pins `node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070`
for both stages, runs the TypeScript test suite and `verify_runspec_vector.mjs`
in the build stage, installs production dependencies only in the runtime stage,
and asserts at build time that no `*synthetic*` or `*test-only*` file exists in
`/app`.

## 8. Verification and Remaining Gates

- `npm --workspace @qaas/sandbox-broker run typecheck`
- `npm --workspace @qaas/sandbox-broker test` (110 offline tests passing:
  53 prior + 47 round-4 regression tests in `remediation-r4.test.ts` and
  `real-client-r4.test.ts` + 5 round-5 reattach/event-loop tests in `remediation-r5.test.ts`
  + 5 round-6 terminal-teardown retry tests in `remediation-r6.test.ts`).
  `RealRailwayClient` operation timers stay ref'd until settlement (cleared on
  settle/close/cancel) so pending exec/file calls never let Node exit unsettled.
- `TOKIO_WORKER_THREADS=2 uv run pytest tests/unit/execution --no-cov --at-report=docs/release/at-004-report.json`
  (35 passing: 32 AT-marked tests covering the 56 AT-004-01..05 cases plus 3
  non-AT round-4 regressions in `test_execution_r4_remediation.py`;
  `at-004-report.json` contains only `AT-004-01..05` with case counts unchanged).
- Dockerfile checks in pytest and CI are **static only** (digest-pinned base
  images, production-only install, runtime stage copies only top-level
  `contracts/v1/*.json` and `contracts/adapter-spi/v1/*.json` and excludes
  `test-vectors/`/`examples/`/`synthetic`/`vector` files, `USER node`). No Docker
  image build was executed locally on this head because no container CLI
  (`docker`/`podman`/`buildah`/`nerdctl`) is installed in this environment, and
  current CI does not build the image. Static checks confirm the runtime
  stage excludes synthetic keys/profiles; live microVM evidence (including
  earlier live fail-closed container observations and `rlwy-init` firewall
  behavior) is attributed to PR #46's spike qualification on its own branch/head,
  not re-run on this head.

**Not yet performed (hard-gated):** no live Railway API calls were executed in
round-4 remediation (all verification used offline fakes/mocks/WS servers and
local `/bin/sh` tests of extracted script blocks). Live VM requalification on
the round-4 code (spike #16 / PR #46 reviewed merge and requalification),
Temporal activity wiring (PRD-003 / #44), PRD-002 IaC env/volume wiring
(`BROKER_SIGNING_KEYS_PATH`, `BROKER_STATE_PATH`, `BROKER_APPROVED_TARGETS_JSON`,
production signed profiles, pre-installed runner toolchain), and fresh exact-head
independent peer, QA/security, and Technical Lead reviews remain required
before unreviewed execution is enabled.
