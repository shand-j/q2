# ADR-012: Instance-Local Observability, Security Operations, and Engagement Economics

## Status

**Proposed** (2026-12-20) — requires independent QA/security review
(`needs-independent-qa`). Implements PRD-012 (bundle v1.1.0, milestone M2,
Wave 6) on top of [ADR-005](005-railway-first-platform.md),
[ADR-007](007-railway-instance-deployment.md),
[ADR-008](008-durable-orchestration.md),
[ADR-009](009-sandbox-broker-trust-and-state.md), and
[ADR-010](010-webhook-gateway.md). Live M2 Railway qualification remains open;
this change makes zero live Railway calls.

## Context

PRD-012 requires each client engagement to operate with correlated telemetry,
actionable operational/security alerts, tested incident runbooks, bounded
sandbox capacity below Railway workspace limits, optional warm sandboxes that
cannot leak state between users, and transparent per-engagement cost and
outcome scorecards (`FR-012-01..10`, `NFR-012-01..02`, `AT-012-01..05`).

Constraints inherited from earlier PRDs and parallel Wave 6 work:

- **Instance-local only (`INV-001`):** no centralized cross-client operational
  datastore, no cross-engagement reads or cost attribution.
- **Deterministic M0–M2 baseline (`INV-003`, `INV-011`):** agent authoring and
  inference are disabled by default; model route must be explicit
  (`disabled`/`none`) and undeclared fallback fails closed.
- **Evidence independence (`FR-012-02`):** original run results, finalized
  `EvidenceBundle`s, and artifact bytes in the instance bucket/filesystem must
  remain addressable when the telemetry or reporting backend is down.
- **No pager noise (`FR-012-04`):** ordinary product test failures and rejected
  proposals are QE work items, never operational pages.
- **Disjoint ownership:** `prd-007-engineer` concurrently owns Alembic
  `0005_knowledge` and `src/qaas/deployment/migrations/{__init__,env}.py`.
  PRD-012 must not add an Alembic revision or edit `migrations/**`,
  `contracts/**`, `pyproject.toml`, or upstream `orchestration/**`,
  `evidence/**`, `events/**`, `api/**`, or `services/**`.

## Decision

### 1. Instance-local operations plane (`src/qaas/ops/`)

All PRD-012 services live in a new `qaas.ops` package operating on the
engagement's own PostgreSQL (`qaas_app`) or FK-enabled SQLite database and blob
store. Every record carries `instance_id`; cross-instance access raises
`CrossInstanceOpsError` or returns an empty/not-found result without leaking
foreign existence.

### 2. Identity correlation and explicit telemetry gaps (`FR-012-01`, `NFR-012-01`)

`CorrelationContext` (`correlation.py`) carries all twelve PRD-012 identities:
`instance_id`, `event_id`, `intent_id`, `workflow_id`, `run_id`, `attempt`,
`sandbox_id`, `shard_id`, `proposal_id`, `model_route`, `artifact_id`, and
`acceptance_id` (plus `evidence_id`, `idempotency_key`, and W3C `trace_id`).
`ModelRoute.disabled()` serializes explicitly as `disabled:none:none` rather
than omitting the route.

Every terminal run (`PROPOSED`, `REJECTED`, `FAILED`, `CANCELLED`,
`QUARANTINED`) and every model call is checked against its required identity
set. Missing identities produce a durable `TelemetryGapRecord` in
`ops_telemetry_gaps` (and a `qaas.ops.telemetry_gaps` metric) rather than
silently dropping the signal. `OpsTelemetry.verify_correlation_coverage`
verifies that every terminal run and model call in the synthetic suite has
complete identities or an explicit gap (`INV-005`).

### 3. Approved-metadata scrubbing, durable outbox, and independent evidence (`FR-012-02`)

`TelemetrySanitizer` (`telemetry.py`) enforces an allowlist of correlation IDs
and operational metadata keys:

- Prompt, completion, raw source, PII, credential, authorization, cookie, and
  raw-payload keys are rejected in `strict=True` mode and stripped (with
  `redacted_keys` recorded) in non-blocking instrumentation mode.
- Secret references must use `secret://`, `vault://`, or `env-ref://`.
- `qaas.artifact_uri` values are parsed with `urllib.parse.urlsplit` and must
  be credential-free (`username`/`password`/`query`/`fragment` rejected).
- String values are scrubbed with `GatewayRedactor`, token/private-key/URL
  userinfo regexes, email masking, raw 64-hex masking, and bounded truncation
  with a SHA-256 suffix.

`OpsTelemetry` journals every sanitized envelope to `ops_telemetry_outbox`
(bounded, drop-oldest with `dropped` accounting) **before** export.
`flush()` catches backend unavailability/transport errors and leaves envelopes
buffered without raising into workflow or evidence paths.

`IndependentEvidenceReader` reads run headers from `OrchestrationStore`,
finalized bundles/artifacts from `EvidenceStore`, and original bytes from
`ArtifactBlobStore` (verifying size and SHA-256), completely bypassing the
telemetry backend.

### 4. Operational monitoring and actionable alerting (`FR-012-03`, `FR-012-04`)

`OperationalMonitor` (`monitoring.py`) computes a point-in-time
`OperationalSnapshot` over a read-only `ProjectionSnapshot` of upstream
`orchestration_*`, `evidence_*`, and `events_*` rows plus ops cost/review/lease
records:

1. Terminal-state rate (`terminal_runs / total_runs` with explicit definition).
2. Artifact completeness (`complete_bundles / total_bundles`, missing required
   artifacts, failed/unknown uploads and `artifact_finalize` effects).
3. Queue delay (outbox `created_at -> dispatched_at` or `now` when pending).
4. Duplicate submissions prevented and unreconciled duplicate side effects.
5. Orphan VMs, commands, and credentials (owned by missing, terminal, or
   dormant runs, or expired).
6. Unreplayed dead-letter backlog and oldest age.
7. Connector checkpoint age and stale connectors.
8. Review latency (decided + pending proposals from `EVALUATING -> PROPOSED`).
9. Cost by category, task type, run, and daily/run budget utilization.

`OperationalAlerter` (`alerts.py`) evaluates only actionable operational and
security conditions (`ActionableCondition`): workflow backlog, evidence
ingestion failure, unexpected egress, Railway control API attempts, route
fallback, configuration/policy mismatch, runaway spend, stuck cancellation,
dead-letter backlog, stale connector checkpoints, sandbox cap saturation,
duplicate side effects, and orphan leaks. Every rule must resolve to a
registered versioned runbook (`RB-012-*@v1.0.0`) at construction time.
Alerts deduplicate on `(instance_id, condition, dedupe_key)`, auto-resolve when
the condition clears, and require `ops_responder`, `security_responder`, or
`incident_commander` to acknowledge. Ordinary QE outcomes (`QeOutcome`) create
`QeWorkItem` rows only and never create alerts.

### 5. Executable, policy-checked incident runbooks (`FR-012-05`)

Ten versioned runbooks (`RB-012-authoring-disablement`, `source-quarantine`,
`credential-revocation`, `node-isolation`, `stuck-runs`, `storage-outage`,
`connector-recovery`, `restore`, `rollback`, `teardown`) live in
`docs/runbooks/*.yaml` and are mirrored by `builtin_runbooks()`; unit tests
assert exact parity.

`RunbookExecutor` enforces:

- Runbook-level `allowed_roles` and per-step `required_role` (`OpsRole`:
  `ops_responder`, `security_responder`, `release_manager`,
  `incident_commander`).
- Independent approval (`approver != operator` with `incident_commander` or
  `release_manager`) for every destructive or approval-gated step.
- Immutable hash-chained `ops_audit` records for starts, steps, denials,
  recovery checks, and completion, reusing PRD-003's `compute_audit_digest` /
  `verify_audit_chain`.
- Mandatory post-runbook `recovery_checks`; any failure raises
  `RunbookVerificationError` and records `status="failed"`.

`InstanceOpsController` implements actions against instance-local stores and
the injected `EffectProvider` (zero live Railway calls): durable
`InstanceControls` kill switches, PRD-006 source kill-switch hooks, confirmed
credential revocation, TERM -> grace -> KILL stuck-run cleanup with
`state=CANCELLED` + transition persisted atomically, partial `evidence_refs`
preservation, `QUARANTINED` shard preservation, and hold-aware orphan
reclamation (VMs, commands, and credentials).

### 6. Capacity pools and fail-closed warm-pool reset (`FR-012-06`, `FR-012-07`)

`CapacityManager` (`capacity.py`) separates six `CapacityClass` pools:
`control`, `authoring` (quota 0 / fail-closed while `agent_authoring` is
false), `unit_api`, `browser`, `load`, and `high_risk`.

- `instance_max_sandboxes < workspace_sandbox_cap`, and
  `instance_max_sandboxes <= workspace_sandbox_cap - reserved_headroom`.
- `sum(class_quotas.values()) <= instance_max_sandboxes`.
- Per-source concurrency quotas, workspace-wide active ceiling, and durable
  FIFO queueing bounded by per-source and per-instance queue limits.
- Shard-idempotent acquisition (`(instance_id, run_id, attempt, shard_id)`),
  idempotent release, and TTL expiry promotion.

Fresh Railway Sandbox VMs remain the default (`warm_pool_enabled=False`).
`WarmPoolManager` permits optional warm reuse only for sanitized, versioned,
toolchain-only checkpoints whose filesystem, processes (no `uid=10001`
survivors), browser state, credentials, and network identity (rotated session,
flushed conntrack/DNS, fresh network namespace) are all proven reset, with
matching image/toolchain digests and `sanitized=True` provenance. Checks run
both at checkpoint registration and again at handout; any unproven dimension
marks the entry `discarded`, audits the reason, destroys the VM via the
provisioner, and falls back to a fresh VM. `high_risk` workloads never reuse
warm sandboxes.

### 7. Engagement economics, scorecards, and reconciliation (`FR-012-08..10`, `NFR-012-02`)

`EconomicsEngine` (`economics.py`) attributes seven `CostCategory` values
(`infrastructure`, `execution`, `storage`, `network`, `model`,
`consultant_review`, `client_review`) to exactly one `instance_id` and
`task_type`. Disabled model routes must carry `$0`. Allocated/estimated rows
require an explicit `allocation_basis`. `record_cost` rejects references to
foreign/missing runs, missing invoices, or mismatched invoice categories.
`build_report` reconciles attributed rows to `InvoiceRecord`s within
`CostTolerance.amount_tolerance_usd = $0.01`.

`ScorecardEngine` (`scorecards.py`) computes `RatioMetric`s with explicit
denominator definitions:

- **Flake rate:** non-infrastructure failed shard executions that pass on a
  later attempt of the same `(run_id, shard_id)` (plus explicit
  `flaky_count`) divided by terminal non-cancelled, non-`infrastructure_failed`
  shard executions.
- **Proposal acceptance rate:** `accepted`/`promoted` proposals divided by
  terminally reviewed proposals (`accepted`, `promoted`, `rejected`); pending
  proposals are excluded.
- **Cost per accepted proposal:** total attributed cohort USD divided by
  accepted/promoted proposal count.

Any zero denominator returns `value=None` and `status="insufficient_data"`.
Scorecards segment by repository, task, profile, model route, and autonomy
level. `OutcomeClaim` enforces `observed`, `platform_contributed`, or
`estimated` labels with matching `BaselineRecord`, cohort, absolute counts,
confounders and client-owned `ClientAssumption`s (plus rationale/method for
contributed/estimated claims), and verifies observed counts against underlying
records. `assert_reconciled` recomputes health and cost totals from raw rows
(`count_tolerance=0`, `amount_tolerance_usd=$0.01`, `ratio_tolerance=1e-6`)
and raises `ReconciliationError` on any drift.

### 8. Migration coordination seam — deferred `0006_operations`

`OpsBase.metadata` (`store.py`) defines 15 `ops_*` tables using **only portable
SQLAlchemy types** (`String`, `Integer`, `Float`, `Text`, `JSON`; RFC 3339
`String(40)` timestamps; no Postgres-only `JSONB`, `UUID`, `ARRAY`, or native
`TIMESTAMP`), matching ADR-008 §9. `SqlAlchemyOpsStore` uses an in-process
write lock plus `pg_advisory_xact_lock` on PostgreSQL for audit sequence
allocation.

Because PRD-007 concurrently owns `0005_knowledge` and
`src/qaas/deployment/migrations/{__init__,env}.py`, this PR intentionally does
**not** add an Alembic revision or edit `migrations/**`. Instead:

- `SqlAlchemyOpsStore.create_schema()` creates the `ops_*` tables directly on
  instance-local PostgreSQL or SQLite.
- `build_ops_async_engine()` attaches the `.evidence` and `.events` SQLite
  sidecars with `PRAGMA foreign_keys=ON` so all four schemas share one
  FK-enforced connection (on PostgreSQL they are native schemas).
- `OpsProjectionReader` reads `orchestration_*`, `evidence_*`, and `events_*`
  strictly read-only.

**Follow-up seam (`0006_operations`):** immediately after PRD-007 (#8) merges,
a small migration PR will add
`src/qaas/deployment/migrations/versions/0006_operations.py` with
`down_revision = "0005_knowledge"` creating `OpsBase.metadata` tables and
indexes, add `OpsBase.metadata` to `target_metadata` in `migrations/env.py`,
and advance `SCHEMA_REVISION_HEAD` to `"0006_operations"`. Until then,
`ops_*` tables are provisioned via `create_schema()` and upstream tables remain
at `0004_events`/`0005_knowledge` without conflict.

## Consequences

### Positive

- Complete, queryable identity chains survive telemetry backend outages, and
  original evidence bytes remain independently verifiable (`AT-012-01`).
- Operators are paged only for actionable operational/security conditions with
  a direct, versioned runbook link; QE failures and rejections stay in QE work
  tracking (`AT-012-02`).
- Incident rehearsals prove blast-radius containment, evidence/audit
  preservation, and deterministic capability survival under least-privilege
  roles (`AT-012-03`).
- Workspace sandbox caps hold below Railway plan limits under concurrent
  bursts, and warm sandboxes fail closed to fresh VMs on any unproven reset
  dimension (`AT-012-04`).
- Cost and outcome reports reconcile to raw run/artifact/review/invoice rows
  with explicit denominators and honest attribution labels (`AT-012-05`).

### Trade-offs and open gates

- `ops_*` schema provisioning uses `create_schema()` until the deferred
  `0006_operations` follow-up lands after PRD-007.
- Queue and capacity locks are process-local around transactional SQL writes;
  multi-replica worker deployments rely on row uniqueness constraints and
  Temporal's single outer owner (`INV-004`) for cross-process serialization.
- Live M2 Railway qualification and independent QA/security review remain open
  (`Refs #13`, not `Closes #13`).

## Verification

- `tests/unit/ops/test_ops_at_012_01_correlation_outage.py` (`AT-012-01`)
- `tests/unit/ops/test_ops_at_012_02_actionable_alerting.py` (`AT-012-02`)
- `tests/unit/ops/test_ops_at_012_03_incident_rehearsal.py` (`AT-012-03`)
- `tests/unit/ops/test_ops_at_012_04_capacity_warm_pool.py` (`AT-012-04`)
- `tests/unit/ops/test_ops_at_012_05_economics_attribution.py` (`AT-012-05`)
- `tests/unit/ops/test_ops_unit_components.py` (edge cases and fail-closed paths)
- Machine-readable report: `docs/release/at-012-report.json`

## References

- [ADR-005: Railway-First Platform](005-railway-first-platform.md)
- [ADR-007: Railway Instance Deployment](007-railway-instance-deployment.md)
- [ADR-008: Durable Orchestration](008-durable-orchestration.md)
- [ADR-009: Sandbox Broker Trust and State](009-sandbox-broker-trust-and-state.md)
- [ADR-010: Webhook Gateway](010-webhook-gateway.md)
- `docs/architecture/observability-economics.md`
- `docs/runbooks/README.md`
- `governance/action-matrix.yaml`, `governance/invariant-traceability.yaml`
