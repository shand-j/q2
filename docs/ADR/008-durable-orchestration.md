# ADR-008: Durable Orchestration and Side-Effect Ownership on Temporal

## Status

**Accepted** (2026-12-17)

Implements [ADR-005](005-railway-first-platform.md) §2 for PRD-003 within the
clean repository boundary of [ADR-006](006-clean-q2-repository-boundary.md) and
the per-engagement Railway topology of
[ADR-007](007-railway-instance-deployment.md).

## Context

Milestone M1 (`Deterministic instance MVP`) requires durable, idempotent factory
runs with an explicit 13-state run state machine, idempotent intent submission,
a single durable owner for every external side effect, unknown-outcome
reconciliation, a bounded retry taxonomy, pre-effect budget enforcement, durable
human-approval and capacity waits, safe cancellation with TERM/KILL cleanup,
and an asynchronous TTL orphan reconciler.

Railway deployments and native sandbox primitives do not provide these workflow
semantics on their own, and nested retry domains (task queues, agent graphs, or
provider SDK auto-retries) would violate `INV-004` by repeating external side
effects. In M0/M1 all agent authoring and model inference capabilities are
disabled (`agent_authoring=false`, inference `disabled` / `fail_closed`).

Live Railway credentials are not available in the build environment
(`BLOCKED_MISSING_RAILWAY_CREDENTIALS`), so live Railway Temporal + PostgreSQL
qualification remains an explicit open gate alongside independent QA/security
review (`needs-independent-qa`).

## Decision

### 1. Temporal and instance-local PostgreSQL are the sole outer owners

Self-hosted Temporal on Railway, backed by instance-local PostgreSQL, is the
**only** outer workflow, durable timer, retry, and side-effect owner (`INV-004`).
Temporal workers execute activities and never run test commands in-process.

Celery, Redis, LangGraph, LangChain, Argo Workflows, Kubernetes, Testkube,
gVisor, Kata Containers, and direct Playwright execution are excluded from this
runtime. LangGraph checkpoints are not introduced in M0/M1; any future M3+
authoring graph is confined to a single activity with outer retries disabled.

### 2. Durable run state machine and idempotent intent submission

`RunStateService` (`src/qaas/orchestration/state.py`) wraps the canonical
`RunStateMachine` loaded from
`contracts/adapter-spi/v1/run-state-machine.json`:

- Runs are keyed idempotently on `(instance_id, intent_id, idempotency_key)`
  (`FR-003-02`). `OrchestrationStore.get_or_create_run` performs the lookup,
  uniqueness check, and submission insert atomically (under a lock in memory;
  via unique-constraint `flush()` + `IntegrityError` translation on SQL), so
  concurrent identical starts all succeed and link their submissions to the
  single `run_id`, while concurrent conflicting digests persist exactly one run
  and raise `IdempotencyConflictError` (`security_signal`) without leaking raw
  `IntegrityError`.
- Every guarded transition is appended to `orchestration_transitions` with a
  monotonic `sequence`, `from_state`, `to_state`, `guard`, `actor`,
  `causation_id`, `policy_version`, `input_digest`, and `occurred_at`
  (`FR-003-01`). Terminal states (`PROPOSED`, `REJECTED`, `FAILED`, `CANCELLED`,
  `QUARANTINED`) have no outbound transitions (`terminal_outbound_transitions: []`).
- Run updates use optimistic version checks (`expected_version`). Replaying a
  transition with the same `(to_state, actor, causation_id)` after a worker
  crash returns the already-persisted record instead of duplicating history.

### 3. Transactional side-effect ownership ledger

`SideEffectLedger` (`src/qaas/orchestration/ledger.py`, persisted in
`orchestration_side_effects`) assigns exactly one `temporal` activity owner and
one idempotency strategy to each external effect (`FR-003-03`):

| Effect kind | Owning activity | Idempotency strategy | M0/M1 status |
|---|---|---|---|
| `sandbox_create` | `orchestration.provision_shard` | `query_before_create` | Enabled |
| `credential_issue` | `orchestration.provision_shard` | `query_before_create` | Enabled |
| `command_start` | `orchestration.execute_shard` | `provider_key` | Enabled |
| `test_execute` | `orchestration.execute_shard` | `provider_key` | Enabled |
| `artifact_finalize` | `orchestration.finalize_run` | `append_only_digest` | Enabled |
| `notification` | `orchestration.notify_run` | `provider_key` | Enabled |
| `credential_revoke` | `orchestration.cancel_run_work` | `provider_key` | Enabled |
| `sandbox_destroy` | `orchestration.cancel_run_work` | `provider_key` | Enabled |
| `inference` | `orchestration.inference` | `disabled_fail_closed` | **Disabled (fails closed)** |
| `proposal_write` | `orchestration.proposal_write` | `disabled_fail_closed` | **Disabled (fails closed)** |

Each entry stores the original `IdempotencyIdentity`, `request_sha256`,
attempt lineage (`previous_effect_id`), `provider_handle`, lease expiry, and
state (`pending`, `in_flight`, `succeeded`, `failed`, `unknown`, `reconciled`,
`compensated`). Before dispatch, `begin()` commits `in_flight`; after dispatch,
`succeed()`, `fail()`, or `mark_unknown()` records the outcome.

If a worker crashes after the provider applied an operation but before
`succeed()` committed, the ledger entry stays `in_flight`. `begin()` **never**
returns `should_dispatch=True` for an `in_flight` entry, even after its lease
expires: the owning activity must first force read-only reconciliation by the
original `IdempotencyIdentity`. Only when the provider positively confirms the
original request was **not** applied (`reconcile_applied=False`) may `begin()`
re-dispatch; otherwise the confirmed handle is adopted with zero duplicate
create. Background sweeps respect unexpired leases so they never race a live
worker. Revoke/destroy idempotency digests bind only the target resource and
operation (never the human-readable `reason`), making cleanup idempotent across
activity, cancellation, and TTL paths.

### 4. Retry taxonomy, repeated-signature stop, and pre-effect budgets

`RetryClassifier` (`src/qaas/orchestration/retry.py`) loads
`contracts/adapter-spi/v1/error-taxonomy.json` (`FR-003-04`, `FR-003-08`):

- Only `provider_throttle` and pre-dispatch `infrastructure_failure` retry
  inline, with bounded attempts and deterministic SHA-256-jittered exponential
  backoff (no `random` in workflow code).
- `unknown` (and post-dispatch `infrastructure_failure`) always routes to
  reconciliation by original identity before any new effect.
- `product_failure` and `test_failure` are classified without blind Temporal
  retries; `test_failure` consumes repair budget only in M3+ authoring.
- `missing_context` requests a new approved `ContextBundle`; `security_signal`
  quarantines immediately; `malformed_response` fails closed in M0/M1 and
  permits at most one structured-output retry only when agents are enabled.
- `FailureSignatureGuard` normalizes UUIDs, bare/sharded hex IDs, addresses,
  and line numbers out of failure signatures and stops repair loops when an
  identical signature repeats.

`BudgetEnforcer` (`src/qaas/orchestration/budgets.py`) checks deadline,
repair iteration, token, model-spend, shard/instance sandbox concurrency, and
campaign run/spend ceilings **before** each new external effect (`FR-003-07`).
Non-finite (`inf`/`NaN`) budget limits and usages are rejected at validation.
Completed shards destroy their VMs and revoke credentials immediately after
capturing evidence references so concurrency caps reflect live resources.

### 5. Deterministic Temporal workflows and durable timer waits

`DeterministicRunWorkflow` (`src/qaas/orchestration/temporal_workflows.py`)
contains no wall-clock reads, UUIDv4 generation, randomness, or I/O:

- Approval and capacity waits use Temporal durable timers
  (`workflow.wait_condition(..., timeout=...)`), holding **zero** worker
  threads, model sessions, or sandbox VMs while suspended (`FR-003-05`).
- `open_wait` transitions `PROVISIONING`/`AUTHORING -> WAITING_APPROVAL` as
  `temporal` and `EVALUATING -> WAITING_APPROVAL` as `acceptance_service`, and
  releases any pre-wait sandbox allocation. `resolve_wait` honors the persisted
  `resume_state`: `PROVISIONING`/`AUTHORING`/`EXECUTING` as
  `authenticated_approver`, and `PROPOSED` (`approved_publish`) as
  `proposal_publisher`.
- `check_capacity` returns a tri-state (`granted` | `wait` | `failed`); an
  expired deadline fails immediately and never opens a capacity wait on a
  terminal run. Workflow entry and `_check_cancelled` reject terminal run
  states before any side effect.
- Wait expiry follows the configured `reject` path (`REJECTED` for approval,
  `FAILED` / `capacity_deadline_exceeded` for capacity) or `dormant` path
  (parks the run with zero held resources; `replay` starts a fresh workflow
  execution that resumes from the durable PostgreSQL state in a **new
  `attempt` lineage**).
- **Replay semantics:** because terminal states have no outbound transitions,
  `replay` on a terminal run (including `FAILED`) is rejected
  (`terminal_run_replay_forbidden`, audited `denied`); callers supersede a
  terminal run by submitting a new linked `run_id`. Only non-terminal dormant
  waits are replayable, incrementing `RunRecord.attempt` so fresh VMs and
  credentials are provisioned for the new attempt.
- `COMMAND_START` and `TEST_EXECUTE` failures share one classification path:
  `security_signal` transitions `EXECUTING -> QUARANTINED`, halts remaining
  shard scheduling (`_halt_shards` + terminal-state activity guards), persists
  and preserves `QUARANTINED` on the offending shard (`preserve_phase=True`)
  while cleaning up VMs/credentials, and **never** finalizes artifacts.
  Post-apply `unknown` timeouts and terminal provisioning failures mark shards
  incomplete and release VMs/credentials immediately.
- **Single gate evaluator:** `finalize_run` (invoked by the workflow join after
  all shard workers settle) is the **only** path that evaluates run gates. It
  waits until every shard of the current `attempt` is in a terminal phase,
  persists `ARTIFACT_FINALIZE` through the ledger, and requires every shard to
  be `COMPLETED` + `PASSED` before `EVALUATING -> PROPOSED`. Its terminal gate
  verdict (including `PROPOSED` after a post-timeout shard reconciliation) is
  authoritative over earlier transient shard exceptions.
- **Canonical 1-based shard ordinals:** `_ShardPoolState.next_ordinal` starts at
  `1`, `_shard_worker` dispatches contiguous ordinals `1..shard_count`, and
  `provision_shard` passes that 1-based `ordinal` directly into
  `compute_shard_key(run_id, profile_digest, suite_digest, ordinal, total)` and
  formats `shard-{ordinal:03d}-<key-prefix>`. `ShardState.ordinal` enforces
  `ge=1`, and out-of-range ordinals fail closed (`invalid_shard_ordinal`)
  before any provider call. This matches
  `contracts/v1/test-vectors/runspec-v1-vector.json` (`ordinal: 1`) and PRD-004
  `computeShardKey` / `planShardInputs` (`idx + 1`, contiguous `1..total`).

### 6. Cancellation, TERM/KILL cleanup, and partial evidence

`TemporalOrchestrationService.cancel` persists `cancel_requested=True` and
transitions the run to `CANCELLED` **before** signaling the workflow
(`FR-003-06`):

- The `cancel` signal immediately stops shard workers from scheduling new
  ordinals, preventing new shard scheduling well within the 10-second
  `NFR-003-02` bound. `cancel_observed_monotonic` records the first observation
  of durable cancellation by active work so `propagation_ms` measures
  persistence-to-stop latency separately from the intentional TERM grace wait.
- In-flight `execute_shard` activities observe the durable cancellation flag
  and **reload the durable run** inside `_cleanup_one_shard` before computing
  `grace`, so cleanup honors the caller's persisted `term_grace_seconds` (both
  shorter and longer than the 10s default) rather than the stale pre-cancel
  snapshot: send `TERM`, wait up to `term_grace_seconds` via
  `provider.wait_command_stopped`, escalate to `KILL` only if the command is
  still running after the grace period, revoke ephemeral credentials
  (`INV-009`), and destroy sandbox VMs.
- **Explicit run cancellation vs Temporal worker shutdown:** durable
  PostgreSQL state (`RunRecord.cancel_requested` / `CANCELLED`) is the
  authority for domain cancellation, and `activity.cancellation_details()` /
  `activity.is_worker_shutdown()` distinguish Temporal worker-shutdown
  cancellation (`worker_shutdown=True`). Explicit run cancellation still runs
  TERM -> grace -> KILL cleanup via `_watch_run_cancelled` / `cancel_run_work`.
  Activity cancellation caused by **graceful worker shutdown** (`SIGTERM` /
  `SIGINT` deploy restart) must **never** cancel the remote broker execution,
  wipe `sandbox_vm_id` / `credential_id` / `command_handle`, or mark the shard
  `CANCELLED`: `execute_shard` and `provision_shard` detach without destructive
  cleanup and raise a retryable `ApplicationError` (`infrastructure_failure`,
  `non_retryable=False`) so Temporal retries the activity on a live worker.
  Ledger entries left `IN_FLIGHT` are reconciled by original identity on
  re-entry (`reconcile_effect(..., force=True)` in a heartbeated bounded poll
  loop) and reattach to the running/terminal broker shard without re-creating
  the execution. Post-test cleanup (`_release_completed_shard_resources`) is
  likewise worker-shutdown aware, and `_run_ledger_cleanup` reconciles stranded
  `IN_FLIGHT` `CREDENTIAL_REVOKE`/`SANDBOX_DESTROY` rows read-only by original
  identity instead of returning unconfirmed forever; background `sweep()` also
  reconciles lease-expired `IN_FLIGHT` rows. `execute_tests` polling emits
  heartbeats every 5 seconds so `heartbeat_timeout` is not tripped during long
  broker runs.
- `cancel` is idempotent after workflow close and on `DORMANT` runs: duplicate
  cancels or signals to an already-completed Temporal execution fall back to
  idempotent `cancel_run_work` cleanup rather than raising `RPCError`.
- Partial evidence references (including partial stdout captured at command
  start) are preserved on `ShardState.evidence_refs`, and every uncompleted or
  unscheduled shard is recorded as `INCOMPLETE`/`CANCELLED`, never `PASSED`
  (`INV-013`). Per-shard `cleanup_stats` make summaries exact across restarts.
- **Confirmed-only cleanup (fail closed):** `terminate_and_cleanup_shard`,
  `ledger_revoke`, and `ledger_destroy` count `term_signals`, `kill_signals`,
  `vms_destroyed`, and `credentials_revoked` and set local `revoked_at` only for
  provider outcomes positively confirmed (`succeeded` and terminal/stopped or
  revoked/destroyed confirmation). A failed TERM is never counted and never
  blindly escalated to KILL. Any unconfirmed termination, revocation, or
  destruction preserves the corresponding resource handle(s) on the shard row
  in `TERMINATING` phase with `cleanup_stats["cleanup_unconfirmed"] = 1` (never
  falsely marking `CANCELLED` or wiping handles for a VM that may still be
  running). `cancel_run` raises `CleanupUnconfirmedError` (`cleanup_unconfirmed`)
  when any cleanup is unconfirmed — Temporal retries `cancel_run_work` and the
  TTL reconciler retries `TERMINATING` shards on later sweeps; no false success
  audit row is written. `ledger_revoke`/`ledger_destroy` reconcile prior
  `UNKNOWN` rows via read-only `query_by_identity` before any re-dispatch and
  link fresh ledger attempts after non-retryable prior `FAILED` rows. Closed-phase
  shards (`COMPLETED`/`CANCELLED`/`INCOMPLETE`) carrying `cleanup_unconfirmed=1`
  are never skipped: `sweep()` re-drives their cleanup and `cancel_run` raises
  `CleanupUnconfirmedError`. For broker-managed executions, `destroy_sandbox`
  and `query_by_identity(SANDBOX_DESTROY)` require positive broker ground truth
  (`attempts[-1].provenance.destroyed == True`, or authoritative execution 404 /
  cancelled-before-VM-binding), because PRD-004 marks shards terminal before its
  `finally` teardown and swallows VM `destroy()` network errors with
  `provenance.destroyed=False`. While `provenance.destroyed=False`, the bridge
  first allows a short grace poll for the broker's in-flight `finally` teardown,
  then **actively** invokes `POST /execution/reconcile` (PRD-004 R6 per-shard
  `#destroySandbox` retry) and, for terminal executions still undestroyed,
  `POST /v1/reconcile` (`include_orphans: true`) in both `destroy_sandbox` and
  `query_by_identity(SANDBOX_DESTROY)` (used by `reconcile_effect`), polling
  until `provenance.destroyed=True` or returning retryable
  `sandbox_destroy_unconfirmed`; command-stop is never accepted as
  VM-destruction proof. `revoke_credentials` never equates
  `cancellation_requested=True` on a running shard with revocation; it awaits
  terminal state within a bounded window or returns retryable
  `credential_revoke_unconfirmed`.

### 7. Asynchronous reconciliation and TTL backstop

`OrchestrationReconciler` (`src/qaas/orchestration/reconcile.py`) and the
long-lived `OrphanReconcilerWorkflow` (`FR-003-09`):

- Query providers by original `IdempotencyIdentity` (never mutating) to resolve
  `unknown` outcomes and adopt already-created VMs, commands, credentials, and
  completed test results onto their shard rows. **Reconciliation never promotes
  run state or skips `ARTIFACT_FINALIZE`:** adopting one shard's `TEST_EXECUTE`
  result leaves `run.state` untouched (and sibling shards running) until the
  owning workflow's `finalize_run` join finalizes artifacts and evaluates all
  shards of the attempt.
- **Strict classification mapping (`INV-013`):** one shared predicate
  (`is_genuine_pass_result` in `reconcile.py`) requires `classification ==
  "passed"`, integer exit code `0` (or omitted), empty `missing_evidence`, and
  zero egress denials across direct `execute_shard`, lease/sweep
  `reconcile_effect`, the cached `COMPLETED`/`PASSED` fast path, and
  `finalize_run`. Verified passes persist integer evidence in
  `ShardState.cleanup_stats` (`verified_pass=1`, `exit_code=0`,
  `missing_evidence_count=0`, `egress_denials=0`, `cleanup_unconfirmed=0`);
  unverified cached `PASSED` rows fail closed and `finalize_run` `all_passed`
  requires verified pass stats. A `TEST_EXECUTE` outcome's `state == "succeeded"`
  only means the query/effect completed; its `result["classification"]` is mapped
  strictly: `infrastructure_failed` uses the bounded infrastructure retry
  taxonomy and settles `INFRASTRUCTURE_FAILED` (non-passed) at ceiling; `failed`
  / `product_failed` / `product_failure` -> `FAILED`; `test_failed` /
  `test_failure` -> `FAILED` (`test_failure`); `security_signal` / `quarantined`
  -> shard and run `QUARANTINED` (shard phase `TERMINATING` if cleanup is
  unconfirmed); `cancelled` -> `CANCELLED` shard only after confirmed cleanup;
  `incomplete` / `unknown` / missing / unrecognized classification (including
  `passed` with non-zero exit or missing evidence) fails closed non-passed.
  Non-retryable `infrastructure_failure` provider outcomes (`retryable=False`)
  are honored without blind retries, and re-entered activities settle already
  `FAILED` ledger rows instead of stranding shards in `RUNNING`. `finalize_run`
  settles non-passed attempts to `REJECTED` (or `QUARANTINED`), never `PROPOSED`.
- **Security signals are never masked or treated as not-applied:**
  `query_by_identity` converts only transient read/transport/5xx failures to
  `unknown` and preserves `401`/`403` as `failed` `security_signal` (and other
  non-transient failures as classified). `reconcile_effect` routes `failed`
  query outcomes to `ledger.fail` (never `mark_reconciled(applied=False)` which
  would permit blind re-dispatch) and transitions an eligible running run to
  `QUARANTINED` on `security_signal`.
- Recover runs stuck in expired approval/capacity waits.
- Reclaim orphaned sandboxes, active commands, shards, and credentials
  belonging to missing, terminal, or dormant runs, expired credentials, or
  exceeded per-shard execution deadlines (`provisioned_at` +
  `max(execution_policy.timeout_seconds, ttl_override)` / run deadline — never
  `run.updated_at`, and `ttl_seconds` only raises the floor, so healthy
  long-running runs are never killed mid-test). Provider-side backstops use the
  `EffectProvider` protocol (`list_resource_owners`) and route mutations through
  the ledger. `orphans_remaining` counts only true orphaned resources,
  excluding healthy active runs.

### 8. Authenticated FastAPI router, SPI service, and telemetry

- `TemporalOrchestrationService` (`src/qaas/orchestration/service.py`)
  implements the PRD-001 `OrchestrationAdapter` SPI (`start`, `status`,
  `cancel`, `reconcile`, `health`) plus `approve` and `replay`, rejecting
  unsupported contract major versions and cross-instance identities before
  side effects.
- `start` validates the full `StartRequest` against
  `contracts/adapter-spi/v1/orchestration-adapter.json` (`start.payload` allows
  **only** `intent_id` and `run_spec`, `additionalProperties: false`). Approval,
  shard expansion, and wait policies are resolved deterministically from
  canonical `RunSpec` fields (`execution_profile`, `resources`, `policy`,
  `policy_ref`, `write_scope`, `playbook`) plus instance-scoped server-side
  `profile_options` (`RunExecutionOptions`) — never from extra payload keys.
- `api.py` exposes `/orchestration/{start,status,cancel,reconcile,approve,replay}`
  matching `contracts/adapter-spi/v1/openapi.json`. Callers authenticate with
  instance-scoped HMAC-SHA256 bearer tokens (`qaas1.<payload>.<hmac>`; empty
  `sub` or `roles` rejected as `401`) and are authorized by role and reviewer
  scope (empty `reviewers` fails closed). `/health` enforces the required
  `contract_version` query parameter (`/healthz` is a parameterless liveness
  alias).
- Every allowed, denied (401/403/404/409/422), and failed request appends an
  immutable hash-chained audit record (`orchestration_audit`), with
  `service.cancel` as the single owner of the `run.cancel` success record (no
  duplicate router row). Unauthenticated denials record
  `actor="unauthenticated"` (client headers cannot spoof identity). The hash
  chain binds `audit_id`, `actor`, deduplicated + sorted `roles`, action,
  target, outcome, reason, request digest, and `previous_digest`, verifiable via
  `verify_audit_chain`; SQL sequence allocation uses a PostgreSQL advisory
  transaction lock plus bounded `IntegrityError` retry.
- `telemetry.py` provides OpenTelemetry spans and metrics for trace/run/intent/
  attempt/activity/owner/retry/budget attributes (including `record_retry` on
  permitted retries). It is no-op safe unless `OTEL_EXPORTER_OTLP_ENDPOINT` is
  explicitly configured (`https://` endpoints use TLS).

### 9. Deployment entrypoints, Alembic schema, and PRD-004 HTTP bridge

- **Entrypoint shims:** `src/qaas/api/main.py` (`qaas.api.main:app`) and
  `src/qaas/workflows/worker.py` (`python -m qaas.workflows.worker`) share
  fail-closed `RuntimeSettings` validation (`src/qaas/api/config.py`) before
  opening Temporal or database connections. Both refuse agent authoring,
  inference, non-PostgreSQL URLs outside `QAAS_ENV=test`/`fake`, plaintext
  HMAC keys, and cross-engagement `InstanceConfig` references.
- **Alembic `0002_orchestration`:** creates the eight `orchestration_*` tables,
  composite primary keys, foreign keys, unique constraints, and indexes in
  `qaas_app` in exact parity with `qaas.orchestration.db.Base.metadata`. All
  columns use portable SQLAlchemy types (`String`, `Integer`, `Boolean`,
  `Float`, `Text`, `JSON`); there are **no Postgres-only column types**
  (`JSONB`, `UUID`, `ARRAY`, or native `TIMESTAMP` — timestamps are canonical
  RFC 3339 `String(40)`). The only PostgreSQL-specific SQL is the runtime audit
  sequence guard `SELECT pg_advisory_xact_lock(hashtext(:iid))`, gated on
  `bind.dialect.name == "postgresql"`. Offline PostgreSQL DDL compilation and
  real-SQLite upgrade/downgrade/metadata parity are verified in
  `tests/unit/deployment/test_orchestration_migration.py`.
- **HTTP `EffectProvider` bridge (`src/qaas/orchestration/broker_provider.py`):**
  `HttpBrokerEffectProvider` implements the PRD-003 `EffectProvider` protocol
  over `httpx.AsyncClient` against the PRD-004 broker:
  - **Fail-closed auth and config:** activated only when `BROKER_BASE_URL` is
    configured (otherwise production retains `UnavailableEffectProvider`;
    `qaas.api.providers` documents this split). Bearer tokens resolve
    exclusively from `BROKER_TOKEN_REF` (`env-ref://VAR` or `secret://scope/name`,
    default `env-ref://BROKER_SERVICE_TOKEN`); plaintext `BROKER_TOKEN`/
    `QAAS_BROKER_TOKEN`, missing tokens, or non-reference values refuse
    startup. `load_broker_provider_config` validates URL, token reference, and
    resolved token **before** `build_worker_runtime` creates an engine or calls
    `temporal_client_factory`; `worker.main()` maps both `ConfigValidationError`
    and `MissingScopedTokenError` to exit code `2` (`worker_startup_refused`).
    Token comparison uses SHA-256 pre-hashing + `hmac.compare_digest`
    (matching PRD-004 `auth.ts`), and tokens are redacted from all errors.
  - **Gap B/C (execution-scoped lifecycle):** `provision_sandbox` single-flights
    `POST /execution/start` (or `POST /v1/executions` when explicit per-shard
    parameters are configured) with the full contiguous `1..total` `shard_keys`
    plan, adopting `exec_<id>` as the execution-scoped handle so concurrent
    per-shard calls never create duplicate executions. `issue_credentials` and
    `start_command` bind to the policy-checked execution (the broker mints
    destination-scoped credentials and compiles the signed runner command inside
    the VM; arbitrary commands fail closed). `execute_tests` polls
    `/execution/status` and reads `/v1/executions/{id}/shards` to translate this
    shard's terminal outcome (`passed`, `product_failure`, `test_failure`,
    `security_signal`/egress denial, `infrastructure_failed`, `incomplete`)
    without fabricating passes or `s3://` URIs. `finalize_artifacts` collects
    the broker's per-shard artifact manifests once every shard is terminal.
  - **Sibling-safe cleanup:** because the broker destroys each shard VM and
    revokes credentials in its own `finally` block, `revoke_credentials` and
    `destroy_sandbox` confirm terminal shard state without cancelling active
    sibling shards, and request `/execution/cancel` only while this shard is
    still active (e.g. cancellation during provisioning).
  - **Gap D (identity and outcome translation):** `terminate_command`,
    `cancel_execution`, and `query_by_identity` resolve the original RunSpec
    `idempotency_key` (from cached bindings, `run_spec_loader`, or verified
    `GET /v1/executions/{id}` view) rather than `:exec`/`:test` sub-keys or
    per-shard `idem:` keys, because SPI `cancelRequest` forbids `provider_handle`
    and the broker indexes executions by `(instance_id, run_id,
    run_spec.idempotency_key, attempt)`. PRD-004 `9541ec2a` additionally
    requires `provider_handle` on `status`/`reconcile` to match `identity`'s
    `run_id`/`idempotency_key`/`attempt` (and `cancel` looks up by `identity`
    alone); the bridge therefore resolves and verifies run-level identity
    before sending `provider_handle` (and falls back to identity lookup on 404
    for cleanup/reconcile paths so stale handles never masquerade as absent
    VMs). `request_sha256` sent to the broker is only ever the verified RunSpec
    digest (from `run_spec_sha256(spec)` or `view.run_spec_sha256`) or omitted
    when unknown — `_dump_spi_request` uses `exclude_none=True` on
    `StatusRequest`/`CancelRequest`/`ReconcileRequest` (which have no required
    nullable fields) and never on canonical `run_spec` (which keeps explicit
    `null` for `event_id`, `context_manifest`, `authoring_profile`). Never send
    `request_sha256: null` (`common.json` types it as optional string).
    Post-dispatch timeouts, transport disconnects, 5xx responses, and broker
    `unknown` states map to `EffectOutcome.state == "unknown"`
    (`outcome_unknown=True`) so the side-effect ledger routes to read-only
    reconciliation; a still-running shard stays `unknown` during
    `TEST_EXECUTE` reconciliation until a terminal classification exists.
  - **Pre-dispatch and response identity binding (security):** before caching
    `_run_specs` or emitting any HTTP request, `provision_sandbox` validates
    `run_spec.instance_id == identity.instance_id == config.instance_id`
    (plus `source.instance_id` scope), `run_spec.run_id == identity.run_id`,
    `run_spec.intent_id` against `identity` and durable stored RunSpec when
    loaded for the same `(instance_id, run_id)`, `request_sha256` when present,
    and `idempotency_key` (exact RunSpec key, allowlisted RunSpec sub-key
    suffixes `:cred`/`:exec`/`:test`/`:revoke`/`:destroy`/`:finalize:N`/
    `:notify:event`, or canonical `idem:<64hex>` shard key with in-range
    `shard_id` ordinal — bound to the derived shard key/ID whenever a shard
    plan is registered or a canonical 12-hex `shard_id` is presented) — any
    mismatch fails closed with `failed` `security_signal` and zero HTTP calls.
    Returned `OperationResult.identity` (`instance_id`, `run_id`, `attempt`,
    `idempotency_key` whenever key authority was resolved from RunSpec/loader/
    broker view rather than prefix sniffing, `request_sha256` required to match
    whenever the expected digest is set, non-null `shard_id` when present),
    `OperationResult.provider_handle`, and `GET /v1/executions/{id}` view
    `run_id`/`attempt` are verified before caching handles or reporting
    `succeeded`; mismatches return `security_signal` `broker_identity_mismatch`
    without adopting foreign handles. A bare 404 on an unresolved synthetic
    `idem:` key (no cached/loaded RunSpec or handle) is never treated as
    `already_absent` proof by cleanup/cancel methods. When
    `execution_profile.sha256` is omitted, `resolve_profile_digest` resolves
    the broker's signed profile digest via `GET /v1/profiles` (cached) so local
    shard keys, shard IDs, and listed credential handles match the broker. If
    `/v1/profiles` fails or lacks a valid digest for the requested
    `(profile_id, version)`, `resolve_profile_digest` raises
    `ProfileResolutionError` (never returning `""`): `provision_shard` fails
    closed with a classified `ApplicationError` before persisting shard rows,
    and `_ensure_execution` returns a classified `failed` outcome without
    dispatching `/execution/start`.
  - **Shard keys, suite digest, and termination confirmation:**
    `compute_suite_digest` (`src/qaas/orchestration/sharding.py`) mirrors PRD-004
    `policy.ts` `computeSuiteDigest` (`canonicalSha256({repository, revision,
    profile_digest, execution_profile, acceptance_profile})` from the canonical
    wire mapping when `source.suite_digest` is omitted) and is shared by
    `provision_shard` and `_ensure_execution`. When `execution_profile.sha256`
    is present, `shard_keys` are canonical `sha256:` keys; when omitted,
    ordinal keys `"<ordinal>/<total>"` are sent so PRD-004's `planShardInputs`
    derives broker keys with its own `profileDigest` identically on both
    `d830e3d9` (`sha256 ?? ""`) and `9541ec2a` (`loaded.digest`). `terminate_command`
    reports `terminated=True` only when the broker confirms terminal/stopped
    state (or verified already-terminal/absent execution); `accepted`/`running`
    cancel responses return `terminated=False` so TERM grace wait and KILL
    escalation run. `destroy_sandbox` on an active shard confirms execution
    teardown after cancel (otherwise returns retryable `failed`
    `sandbox_destroy_unconfirmed` and never false `destroyed=True`), while
    completed-shard cleanup stays sibling-safe and broker credential revocation
    is awaited inside PRD-004 `cancelExecution` (`revokeForExecution`).
  - **Canonical resource handles and restart discovery:** bridge
    `ShardState.sandbox_vm_id` and `command_handle` are execution-scoped
    `exec_<id>` handles. `list_active_resources` and `list_resource_owners`
    report those same canonical `exec_<id>` handles (plus deterministic
    `credential_id`s and matching owners keys), seed tracked executions from
    durable store shard handles so listings survive worker restart, and map
    broker `sbx_...` VM IDs to their owning `exec_<id>` execution so explicit
    `sbx_...` cleanup resolves the execution rather than returning false
    `already_absent`.
  - **`PolicyDecision.checked_by`:** the digest-bound embedded
    `run_spec.policy` (`"policy-service"` in the golden fixture) is forwarded
    verbatim so `request_sha256` is unchanged; PRD-003's internal transition
    actor remains `"policy_service"`. `normalize_policy_checked_by` is provided
    only for constructing new policy snapshots prior to hashing.
  - **M1 completion notifications (`NB-1`):** `load_broker_provider` wires
    `AuditLogNotifier` (`src/qaas/orchestration/notifications.py`) into
    `HttpBrokerEffectProvider` so `orchestration.notify_run` after `PROPOSED`
    (or other terminal gate states) completes cleanly without external channel
    credentials. M1 has no configured external outbound notification channel;
    `AuditLogNotifier` persists a `run.notify` audit record (or structured log
    when no store is wired) and returns `succeeded` with explicit
    `delivered=False` and `outbound_enabled=False` (it never claims external
    delivery) and deduplicates repeat calls per notification
    `idempotency_key` using exact whitespace-delimited `notify_key=<key>` token
    matching (`is_notification_audit_for`, with exact legacy `notify:<key>`
    token support — never prefix substrings, so `PROPOSED_V2` cannot swallow
    `PROPOSED`). Audit `request_digest` binds `(notification_key, event,
    run_id, attempt, run_spec_sha256)`. `query_by_identity(NOTIFICATION)` never
    reconciles from broker execution state or the shared `run.input_digest`: it
    verifies a persisted `run.notify` row for that exact notification key or
    returns `unknown`. Unexpected exceptions from `call()` in
    `_run_effect` mark the ledger `FAILED` (retryable `infrastructure_failure`,
    `outcome_unknown=False`) and re-raise the original exception so Temporal
    retries and re-invokes the sink rather than stranding `IN_FLIGHT` rows.
    Directly constructed `HttpBrokerEffectProvider` instances left with
    `notifier=None` still fail closed (`notifier_unconfigured`), and
    `RunExecutionOptions.notify_on_complete` (default `True`) propagates
    through `build_workflow_input` to `RunWorkflowInput.notify_on_complete` as
    an explicit opt-out seam. The TTL owner backstop resolves each resource's
    actual execution `attempt` (never hardcoded `1`) and deduplicates
    `orphans_remaining` across handle kinds. Agents and inference remain
    disabled and fail closed (`agent_authoring=false`, inference `fail_closed`).

## Consequences

### Positive

- Exactly one durable retry and side-effect owner exists across worker crashes,
  duplicate submissions, provider timeouts, and cancellations (`INV-004`,
  `INV-005`, `INV-008`, `INV-009`).
- `AT-003-01` through `AT-003-05` run against Temporal's real time-skipping
  test server with restartable workers, proving no duplicate side effects,
  resource-free durable waits, <10s cancellation stop, and zero-orphan cleanup.
- Agents and inference remain disabled and fail closed in M0/M1.

### Trade-offs and shared-file integration boundaries

- **Execution-scoped cancel can interrupt active siblings on early per-shard
  termination (M1 limitation):** PRD-004 (`d830e3d9` and `9541ec2a`) exposes only
  execution-scoped `POST /execution/cancel` (`cancelRequest` forbids
  `provider_handle`). Completed-shard `revoke_credentials` / `destroy_sandbox`
  is **sibling-safe** (no `/execution/cancel` sent once the target shard or
  execution is terminal). However, terminating a shard that is **still active**
  on the broker (single-shard timeout / TTL lifetime backstop before shard
  terminal, orphan cleanup of an active shard, or security-quarantine cleanup
  when cleanup is not already terminal) requests `/execution/cancel` for the
  shared execution, which stops healthy active sibling shards sharing that
  execution. PRD-003 mitigates the correctness impact by reconciling every
  sibling's outcome strictly by identity (never marking cancelled/missing
  sibling results as `passed` — `INV-013` routes them to non-passed `REJECTED`
  or quarantine outcomes rather than `PROPOSED`). True per-shard cancellation
  requires a future PRD-004 broker contract addition; changing `contracts/**`
  or `services/**` is outside PRD-003 ownership.

- Strict path ownership covers `src/qaas/orchestration/**`, `src/qaas/api/**`,
  `src/qaas/workflows/**`, `src/qaas/deployment/migrations/versions/0002_*.py`,
  `tests/unit/{orchestration,api,workflows,deployment}/**`,
  `docs/release/at-003-report.json`, and `docs/ADR/008-durable-orchestration.md`.
  `contracts/**`, `services/sandbox-broker/**`, `src/qaas/evidence/**`, and
  `src/qaas/execution/**` remain owned by PRD-001/004/005.
- `aiosqlite` is locked in the `dev` extra on `main`, so `uv sync --extra dev`
  runs the real-SQLite store and migration suites without skips. Live
  PostgreSQL + Temporal + broker smoke/restart qualification on Railway remains
  **`BLOCKED_MISSING_RAILWAY_CREDENTIALS`** (spike #16 / issue #4).
- Regenerating `docs/release/at-003-report.json` with `exit_status: 0` uses
  `uv run pytest tests/unit/orchestration --at-report=docs/release/at-003-report.json --no-cov`
  (the full-suite `uv run pytest --at-report=...` run enforces the repo-wide
  >=80% branch-coverage gate and produces identical `AT-003-*` entries).

## References

- [ADR-005: Railway-First Platform](005-railway-first-platform.md)
- [ADR-006: Clean `shand-j/q2` Repository Boundary](006-clean-q2-repository-boundary.md)
- [ADR-007: Railway Instance Deployment Blueprint](007-railway-instance-deployment.md)
- `prd/Agentic-QE-PRDs.yaml` (`PRD-003`, bundle v1.1.0)
- `contracts/adapter-spi/v1/orchestration-adapter.json`
- `contracts/adapter-spi/v1/run-state-machine.json`
- `contracts/adapter-spi/v1/error-taxonomy.json`
- `docs/release/at-003-report.json`
