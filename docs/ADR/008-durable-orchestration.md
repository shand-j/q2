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
  (and Temporal `CancelledError` on shutdown) and **reload the durable run**
  inside `_cleanup_one_shard` before computing `grace`, so cleanup honors the
  caller's persisted `term_grace_seconds` (both shorter and longer than the
  10s default) rather than the stale pre-cancel snapshot: send `TERM`, wait up
  to `term_grace_seconds` via `provider.wait_command_stopped`, escalate to
  `KILL` only if the command is still running after the grace period, revoke
  ephemeral credentials (`INV-009`), and destroy sandbox VMs.
- `cancel` is idempotent after workflow close and on `DORMANT` runs: duplicate
  cancels or signals to an already-completed Temporal execution fall back to
  idempotent `cancel_run_work` cleanup rather than raising `RPCError`.
- Partial evidence references (including partial stdout captured at command
  start) are preserved on `ShardState.evidence_refs`, and every uncompleted or
  unscheduled shard is recorded as `INCOMPLETE`/`CANCELLED`, never `PASSED`
  (`INV-013`). Per-shard `cleanup_stats` make summaries exact across restarts.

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
    configured (otherwise production retains `UnavailableEffectProvider`).
    Bearer tokens resolve exclusively from `BROKER_TOKEN_REF`
    (`env-ref://VAR` or `secret://scope/name`, default
    `env-ref://BROKER_SERVICE_TOKEN`); plaintext `BROKER_TOKEN`/
    `QAAS_BROKER_TOKEN`, missing tokens, or non-reference values refuse
    startup. Token comparison uses SHA-256 pre-hashing + `hmac.compare_digest`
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
    `idempotency_key` (from cached bindings, `GET /v1/executions/{id}`, or the
    durable `RunRecord` via `run_spec_loader` after a worker restart) rather
    than `:exec`/`:test` sub-keys or per-shard `idem:` keys, because SPI
    `cancelRequest` forbids `provider_handle` and the broker indexes executions
    by `(instance_id, run_id, run_spec.idempotency_key, attempt)`.
    Post-dispatch timeouts, transport disconnects, 5xx responses, and broker
    `unknown` states map to `EffectOutcome.state == "unknown"`
    (`outcome_unknown=True`) so the side-effect ledger routes to read-only
    reconciliation; a still-running shard stays `unknown` during
    `TEST_EXECUTE` reconciliation until a terminal classification exists.
  - **`PolicyDecision.checked_by`:** the digest-bound embedded
    `run_spec.policy` (`"policy-service"` in the golden fixture) is forwarded
    verbatim so `request_sha256` is unchanged; PRD-003's internal transition
    actor remains `"policy_service"`. `normalize_policy_checked_by` is provided
    only for constructing new policy snapshots prior to hashing.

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
