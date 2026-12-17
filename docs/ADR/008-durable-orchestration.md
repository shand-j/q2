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
  (`FR-003-02`). Every original and duplicate submission is recorded in
  `orchestration_submissions` and linked to the single `run_id`. Reusing an
  idempotency key with a different canonical `RunSpec` SHA-256 digest raises
  `IdempotencyConflictError` (`security_signal`) before any side effect.
- Every guarded transition is appended to `orchestration_transitions` with a
  monotonic `sequence`, `from_state`, `to_state`, `guard`, `actor`,
  `causation_id`, `policy_version`, `input_digest`, and `occurred_at`
  (`FR-003-01`). Terminal states have no outbound transitions.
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
`succeed()` committed, re-entry of the Temporal activity sees `in_flight` and
**forces reconciliation by the original `IdempotencyIdentity`** instead of
issuing a second create. Background sweeps respect unexpired leases so they
never race a live worker.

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
- `FailureSignatureGuard` normalizes volatile IDs/line numbers out of failure
  signatures and stops repair loops when an identical signature repeats.

`BudgetEnforcer` (`src/qaas/orchestration/budgets.py`) checks deadline,
repair iteration, token, model-spend, shard/instance sandbox concurrency, and
campaign run/spend ceilings **before** each new external effect (`FR-003-07`).
Completed shards destroy their VMs and revoke credentials immediately after
capturing evidence references so concurrency caps reflect live resources.

### 5. Deterministic Temporal workflows and durable timer waits

`DeterministicRunWorkflow` (`src/qaas/orchestration/temporal_workflows.py`)
contains no wall-clock reads, UUIDv4 generation, randomness, or I/O:

- Approval and capacity waits use Temporal durable timers
  (`workflow.wait_condition(..., timeout=...)`), holding **zero** worker
  threads, model sessions, or sandbox VMs while suspended (`FR-003-05`).
- `open_wait` transitions `PROVISIONING -> WAITING_APPROVAL` when approval is
  required and releases any pre-wait sandbox allocation.
- Wait expiry follows the configured `reject` path (`REJECTED` for approval,
  `FAILED` / `capacity_deadline_exceeded` for capacity) or `dormant` path
  (parks the run with zero held resources; `replay` starts a fresh workflow
  execution that resumes from the durable PostgreSQL state).

### 6. Cancellation, TERM/KILL cleanup, and partial evidence

`TemporalOrchestrationService.cancel` persists `cancel_requested=True` and
transitions the run to `CANCELLED` **before** signaling the workflow
(`FR-003-06`):

- The `cancel` signal immediately stops shard workers from scheduling new
  ordinals, preventing new shard scheduling well within the 10-second
  `NFR-003-02` bound.
- In-flight `execute_shard` activities observe the durable cancellation flag
  (and Temporal `CancelledError` on shutdown) and execute cleanup: send `TERM`
  to active commands, escalate to `KILL` if the grace period leaves the command
  running, revoke ephemeral credentials (`INV-009`), and destroy sandbox VMs.
- Partial evidence references (including partial stdout captured at command
  start) are preserved on `ShardState.evidence_refs`, and every uncompleted or
  unscheduled shard is recorded as `INCOMPLETE`/`CANCELLED`, never `PASSED`
  (`INV-013`). Per-shard `cleanup_stats` make summaries exact across restarts.

### 7. Asynchronous reconciliation and TTL backstop

`OrchestrationReconciler` (`src/qaas/orchestration/reconcile.py`) and the
long-lived `OrphanReconcilerWorkflow` (`FR-003-09`):

- Query providers by original `IdempotencyIdentity` (never mutating) to resolve
  `unknown` outcomes and adopt already-created VMs, commands, or credentials.
- Recover runs stuck in expired approval/capacity waits.
- Reclaim orphaned sandboxes, active commands, shards, and credentials
  belonging to terminal runs or exceeding TTL backstops, emitting audit records
  and OpenTelemetry orphan/lag metrics until `orphans_remaining == 0`.

### 8. Authenticated FastAPI router, SPI service, and telemetry

- `TemporalOrchestrationService` (`src/qaas/orchestration/service.py`)
  implements the PRD-001 `OrchestrationAdapter` SPI (`start`, `status`,
  `cancel`, `reconcile`, `health`) plus `approve` and `replay`, rejecting
  unsupported contract major versions before side effects.
- `api.py` exposes `/orchestration/{start,status,cancel,reconcile,approve,replay}`
  matching `contracts/adapter-spi/v1/openapi.json`. Callers authenticate with
  instance-scoped HMAC-SHA256 bearer tokens (`qaas1.<payload>.<hmac>`) and are
  authorized by role and reviewer scope; cross-instance access is rejected.
  Every allowed and denied mutating request appends an immutable hash-chained
  audit record (`orchestration_audit`).
- `telemetry.py` provides OpenTelemetry spans and metrics for trace/run/intent/
  attempt/activity/owner/retry/budget attributes. It is no-op safe unless
  `OTEL_EXPORTER_OTLP_ENDPOINT` is explicitly configured.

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

- Strict path ownership confines this change to `src/qaas/orchestration/**`,
  `tests/unit/orchestration/**`, `docs/release/at-003-report.json`, and
  `docs/ADR/`. `pyproject.toml`, `uv.lock`, `contracts/**`, `deployment/**`,
  and `services/**` are untouched.
- ADR-007 references `qaas.api.main:app` and `qaas.workflows.worker` as
  deployment start commands, and Alembic migrations live in
  `src/qaas/deployment/migrations/versions/`. Wiring those entrypoint shims and
  adding the Alembic revision for the `orchestration_*` tables in `qaas_app`
  require coordinated follow-up with the deployment owner rather than editing
  another PRD's paths in this PR.
- Offline unit/AT execution uses `InMemoryOrchestrationStore` with the same
  transactional contract as `SqlAlchemyOrchestrationStore`; live PostgreSQL +
  Temporal smoke/restart qualification on Railway remains
  **`BLOCKED_MISSING_RAILWAY_CREDENTIALS`**.

## References

- [ADR-005: Railway-First Platform](005-railway-first-platform.md)
- [ADR-006: Clean `shand-j/q2` Repository Boundary](006-clean-q2-repository-boundary.md)
- [ADR-007: Railway Instance Deployment Blueprint](007-railway-instance-deployment.md)
- `prd/Agentic-QE-PRDs.yaml` (`PRD-003`, bundle v1.1.0)
- `contracts/adapter-spi/v1/orchestration-adapter.json`
- `contracts/adapter-spi/v1/run-state-machine.json`
- `contracts/adapter-spi/v1/error-taxonomy.json`
- `docs/release/at-003-report.json`
