# Observability, Reliability, Security Operations, and Engagement Economics

PRD-012 (`src/qaas/ops/`, ADR-012) provides the instance-local operations and
engagement-economics plane for one client engagement (`INV-001`). It never
calls live Railway APIs in the offline path, never introduces a cross-client
datastore, and keeps agents/models disabled by default (`ModelRoute.disabled()`
= `disabled:none:none`).

## 1. Component map

```text
                 ┌────────────────────────────────────────────────────────┐
                 │              Instance-local PostgreSQL / SQLite        │
                 │  orchestration_* │ evidence_* │ events_* (read-only)   │
                 │  ops_* (identity links, gaps, outbox, alerts, work     │
                 │  items, reviews, runbooks, leases, warm pool, costs,   │
                 │  invoices, claims, instance_controls, hash-chained     │
                 │  ops_audit)                                            │
                 └───────▲───────────────▲───────────────▲────────────────┘
                         │               │               │
   RunSpec/Event ──► CorrelationContext  │               │
                         │               │               │
              ┌──────────┴───────┐       │               │
              │  OpsTelemetry    │       │               │
              │  - Sanitizer     │       │               │
              │  - Gap check     │       │               │
              │  - Outbox flush  │       │               │
              └──────┬─────┬─────┘       │               │
        outage: keep  │     │ healthy    │               │
        in ops_outbox ▼     ▼            │               │
                 TelemetryBackend   IndependentEvidenceReader
                 (OTLP / memory)    (OrchestrationStore + EvidenceStore
                                     + ArtifactBlobStore, SHA-256 check)
                         │               │               │
                         ▼               ▼               ▼
              OperationalMonitor ──► OperationalAlerter   CapacityManager
              (9 health signals +    - Actionable alerts  - 6 classes
               security signals)      (RB-012-*@v1.0.0)    - Source quotas
                                      - QE work items      - Workspace cap
                                      (never paged)        - WarmPoolManager
                                                              │ (5-dim reset)
                                                              ▼
   RunbookExecutor ──► InstanceOpsController            EconomicsEngine
   (RB-012-* YAML,      (kill switches, revoke,         (7 cost categories,
    role + approval     TERM/KILL, orphan sweep,         invoice reconcile)
    + ops_audit +       reconnect, replay, restore,
    recovery checks)    rollback, export)
                                      │
                                      ▼
                              ScorecardEngine
                              (flake rate, acceptance rate,
                               cost/accepted proposal,
                               5 segment dimensions,
                               observed/contributed/estimated
                               claims, NFR-012-02 reconcile)
```

## 2. Identity correlation and telemetry outage behavior

### Identity chain (`FR-012-01`, `INV-005`)

`CorrelationContext` binds:

| Field | Source |
|---|---|
| `instance_id` | Engagement `InstanceConfig.instance_id` |
| `event_id` | `EventEnvelope.event_id` / `RunSpec.event_id` |
| `intent_id` | Deterministic intent / `RunSpec.intent_id` |
| `workflow_id` | `qaas-run-{instance_id}-{run_id}` |
| `run_id`, `attempt` | `RunRecord.run_id`, `RunRecord.attempt` |
| `sandbox_id`, `shard_id` | Broker VM/execution handle, canonical `shard-{ordinal:03d}-...` |
| `proposal_id` | `Proposal.proposal_id` / `evidence_proposal_refs` |
| `model_route` | Explicit `disabled:none:none` in M0–M2; `fallback_blocked` on undeclared fallback |
| `artifact_id`, `evidence_id` | `StoredArtifact.artifact_id`, `EvidenceBundle.evidence_id` |
| `acceptance_id` | Independent `ReviewDecisionRecord.decision_id` |

`OpsTelemetry.record_terminal_run` and `record_model_call` validate required
identities. Any missing identity writes an explicit `TelemetryGapRecord` to
`ops_telemetry_gaps` (`NFR-012-01`); `verify_correlation_coverage` confirms
zero uncovered terminal runs or model calls, counting only `terminal_run` gaps
for terminal runs and only `model_call` gaps for model calls (outbox eviction
gaps never mask missing run identities).

### Content policy

- Only allowlisted correlation and operational metadata keys are exported;
  non-finite floats (`NaN`/`inf`) are rejected.
- Secret references must use `secret://`, `vault://`, or `env-ref://`.
- Artifact URIs must be credential-free `s3://`, `evidence://`, `http://`, or
  `https://` references without query strings or fragments.
- Prompts, raw source, PII fields, credentials, cookies, and raw request/
  response bodies are rejected in strict mode and stripped in instrumentation
  mode. All string values — attributes, `*_ref`/`artifact_uri` paths, signal
  names (<=256 chars), free-form correlation IDs, model-route labels (including
  `route_id` and disabled-route normalization to `none:none`), and gap
  attributes — pass through token, URL-userinfo, private-key, email, and
  `[0-9a-fA-F]{64,}` scrubbing plus length-bounded truncation. `sha256:`-prefixed
  hex secrets are redacted unless registered via `allowed_digests` /
  `register_digest()`; typed digest keys (`qaas.digest`, `qaas.image_digest`,
  `qaas.artifact_uri`) preserve `sha256:<64hex>` / `@sha256:<64hex>`.

### Backend outage (`FR-012-02`, `AT-012-01`)

1. Signals are appended to `ops_telemetry_outbox` before export with atomically
   assigned, durable per-instance sequences (`ops_telemetry_state`), so clean
   flush + restart never reuses exported sequence numbers.
2. `flush()` and `inspect_run()` bound every backend call with `asyncio.wait_for`
   — `health()` at `health_timeout_seconds` (default
   `min(0.5s, backend_timeout_seconds)`), `export()` and `query()` at
   `backend_timeout_seconds` (default `2.0s`, sized for a 2048-envelope
   OTLP/gRPC batch on Railway) — and contain all `Exception`s,
   returning `backend_available=False` and retaining envelopes without raising
   into run, runbook, or evidence paths.
3. Bounded outbox evictions increment durable `dropped_pending` (reported in
   `flush().dropped`) and emit `TelemetryGapRecord(subject_kind="telemetry_outbox")`.
4. During the outage, identity links remain queryable from `ops_identity_links`
   and original run results/bundles/artifact bytes remain readable through
   `IndependentEvidenceReader` (SHA-256 + size verified against
   `ArtifactBlobStore`; appended or missing blobs return `False`, never crash).
5. On recovery, `flush()` exports the backlog in sequence order and deletes
   acknowledged rows.

## 3. Monitoring and alert routing (`FR-012-03`, `FR-012-04`)

| Signal / condition | Default threshold | Alert | Runbook |
|---|---|---|---|
| Workflow/outbox queue delay | `> 120s` with queued entries | `WORKFLOW_BACKLOG` | `RB-012-stuck-runs@v1.0.0` |
| Evidence ingestion failure | `>= 1` failed/unknown upload or finalize | `EVIDENCE_INGESTION_FAILURE` | `RB-012-storage-outage@v1.0.0` |
| Unexpected egress | `>= 1` denied egress event | `UNEXPECTED_EGRESS` (SEV1) | `RB-012-node-isolation@v1.0.0` |
| Railway control API attempt | `>= 1` attempt | `RAILWAY_CONTROL_API_ATTEMPT` (SEV1) | `RB-012-node-isolation@v1.0.0` |
| Undeclared model route fallback | `>= 1` blocked fallback | `ROUTE_FALLBACK` (SEV1) | `RB-012-authoring-disablement@v1.0.0` |
| Configuration/policy mismatch | Approved != observed digest or policy drift | `CONFIGURATION_MISMATCH` | `RB-012-rollback@v1.0.0` |
| Runaway spend | Window > `$25` or run > `$5` | `RUNAWAY_SPEND` | `RB-012-authoring-disablement@v1.0.0` |
| Stuck cancellation | `cancel_requested` unconfirmed `> 60s` | `STUCK_CANCELLATION` | `RB-012-stuck-runs@v1.0.0` |
| Dead-letter backlog | `>= 3` unreplayed or oldest `> 300s` | `DEAD_LETTER_BACKLOG` | `RB-012-connector-recovery@v1.0.0` |
| Connector checkpoint age | `> 600s` | `CONNECTOR_CHECKPOINT_STALE` | `RB-012-connector-recovery@v1.0.0` |
| Sandbox cap saturation | Active / instance ceiling `>= 0.9` | `SANDBOX_CAP_SATURATION` | `RB-012-stuck-runs@v1.0.0` |
| Duplicate side effect | `>= 1` unreconciled duplicate | `DUPLICATE_SIDE_EFFECT` (SEV1) | `RB-012-stuck-runs@v1.0.0` |
| Orphan resource leak | `>= 1` orphan VM/command/credential | `ORPHAN_RESOURCE_LEAK` | `RB-012-teardown@v1.0.0` |
| Ordinary product test failure / rejected proposal | Any | **None** — `QeWorkItem` only | — |

Alerts deduplicate on `(instance_id, condition, dedupe_key)`, scrub details,
auto-resolve when cleared, re-fire (`FIRING`, `resolved_at=None`) on recurrence,
and require `ops_responder`, `security_responder`, or `incident_commander` to
acknowledge.

## 4. Incident runbooks (`FR-012-05`)

See [`docs/runbooks/README.md`](../runbooks/README.md) for the full catalog.
Execution invariants:

- **Pre-flight** runbook and per-step least-privilege `OpsRole` checks
  (`ops_responder`, `security_responder`, `release_manager`,
  `incident_commander`) run before step 1; unauthorized executions record
  `status="denied"` with zero side effects.
- Destructive or approval-gated steps require an independent approver compared
  after `strip().casefold()` canonicalization (`approver != operator`).
- Every start, step, denial, failure, recovery check, and completion appends a
  hash-chained `ops_audit` row (`verify_audit_chain`) whose `request_digest`
  binds the redacted action `params`.
- Recovery checks must pass before an execution is marked `succeeded`. Any step
  failure, failed check, or exception marks `status="failed"` and audits
  `runbook.failed` — never stuck in `running`.
- Missing `restore_handler`, `rollback_handler`, or `replay_handler` fails
  closed (no simulated restore/rollback or false DLQ replay success).
- Stuck-run cleanup persists `cancel_requested` + `CANCELLED` header and
  transition atomically, runs TERM -> grace -> KILL, revokes credentials, and
  destroys VMs while preserving partial `evidence_refs` and `QUARANTINED`
  classifications. Orphan reclamation skips resources under active
  `QUARANTINE`, `SECURITY`, or `LEGAL` holds.

## 5. Capacity pools and warm-pool safety (`FR-012-06`, `FR-012-07`)

```text
workspace_sandbox_cap (Railway plan limit)
  > instance_max_sandboxes + reserved_headroom   (workspace active ceiling)
      >= sum(class_quotas)                       (6 isolated classes)
          >= active per class
              >= active per (instance, source_id) <= source_quota
```

Excess requests enter durable FIFO `QUEUED` state up to per-source and
per-instance queue ceilings; further requests fail closed with
`CapacityExceededError`. Authoring is fail-closed while `agent_authoring` is
disabled. All managers sharing an `OpsStore` serialize acquire/release/promote
under the workspace-scoped `store.capacity_guard()` (engine-shared
`capacity_lock()` plus a PostgreSQL `pg_advisory_xact_lock` across instances),
parse TTLs as aware datetimes (`parse_iso`), refresh TTL on promotion, and
persist `allow_warm` so fresh-only queued requests never receive warm VMs.

Warm sandboxes are **off by default** (`warm_pool_enabled=False`). When
explicitly enabled, a warm VM is handed out only if all six checks pass at
registration **and** at handout, claimed atomically via
`OpsStore.claim_warm_pool_entry` (`ready -> leased` CAS):

1. `filesystem`: canonical POSIX paths (`posixpath.normpath`, rejecting `..`,
   `.`, `//`, NULs) inside an explicit allowlist (`/opt/toolchain/`,
   `/ms-playwright/`, pinned `/usr/bin/*`, `/etc/qaas/*`); explicit denies for
   `/qaas/*`, `/home`, `/root`, `/tmp`, `/etc/cron*`, `/usr/local`,
   `/opt/qaas/runner-work`, etc.
2. `processes`: only allowlisted init/broker processes; zero `uid=10001`
   survivors.
3. `browser_state`: empty (no cookies, storage, profiles, or cache).
4. `credentials`: empty (no env tokens, shell JWTs, or secret mounts).
5. `network_identity`: rotated `session_id` matching `NetworkResetProof`,
   `conntrack_flushed=True`, `dns_cache_cleared=True`,
   `fresh_network_namespace=True`.
6. `provenance`: `sanitized=True`, pinned `image_digest`, matching
   `toolchain_digest`, expected `checkpoint_version`, and `attested_by` in
   `authorized_attesters` (default `sandbox_broker`).

Any failure marks the entry `discarded`, writes an audit record, destroys the
VM, and provisions a fresh VM. `high_risk` never uses the warm pool.

## 6. Economics, scorecards, and reconciliation (`FR-012-08..10`, `NFR-012-02`)

### Cost attribution

Every `CostRecord` binds `(instance_id, task_type, category)` with
`amount_usd == quantity * unit_price_usd`. Categories: `infrastructure`,
`execution`, `storage`, `network`, `model` (`$0` with explicit disabled route
in M0–M2), `consultant_review`, `client_review`. Allocated/estimated rows
require `allocation_basis`. `record_cost` validates run and proposal ownership
and invoice category/period. Sums use `math.fsum` and reject `NaN`/`inf`/
overflow via `ReconciliationError`. Invoices reconcile to attributed rows
within `$0.01`.

### Documented formula denominators

| Metric | Numerator | Denominator | Zero denominator |
|---|---|---|---|
| Flake rate | Non-infra failed shard executions that pass on a later attempt of the same `(run_id, shard_id)` (+ explicit `flaky_count`) | Terminal non-cancelled, non-`infrastructure_failed` shard executions in cohort | `null`, `insufficient_data` |
| Proposal acceptance rate | `accepted` + `promoted` proposals | Terminally reviewed proposals (`accepted` + `promoted` + `rejected`); pending excluded | `null`, `insufficient_data` |
| Cost per accepted proposal | Total attributed cohort USD | Accepted + promoted proposals in cohort | `null`, `insufficient_data` |
| Terminal-state rate | Runs in `PROPOSED`, `REJECTED`, `FAILED`, `CANCELLED`, `QUARANTINED` | All runs created in cohort window | `null`, `insufficient_data` |
| Artifact completeness | Bundles with `completeness.complete == true` | All finalized bundles in cohort window | `null`, `insufficient_data` |

Segments: `repository`, `task_type`, `profile`, `model_route`,
`autonomy_level` (`A1` deterministic default, `A2` when an authoring profile is
present). Shared costs (`run_id=None`) are allocated to a unique matching
segment bucket or an explicit `unattributed_shared:<task_type>` bucket so every
dimension's segment totals sum to `overall.total_cost_usd` within `$0.01`.

### Outcome claims

Every `OutcomeClaim` carries `label` (`observed`, `platform_contributed`,
`estimated`), `baseline` (metric, value, window, cohort, source, sample size),
absolute numerator/denominator, `cohort`, `confounders`, `client_assumptions`
(owner + approver + timestamp), and `evidence_refs`.
`platform_contributed` additionally requires `contribution_rationale`,
non-empty `confounders`, and client assumptions; `estimated` requires
`estimation_method`, non-empty `confounders`, and client assumptions. Observed
counts are checked against underlying records.

### NFR-012-02 reconciliation tolerances

- Counts: exact (`count_tolerance = 0`).
- USD amounts and invoice residuals: `<= $0.01` (`amount_tolerance_usd`).
- Ratios: `<= 1e-6` (`ratio_tolerance`).

`ScorecardEngine` aggregates costs via `_safe_fsum` (`OverflowError`/non-finite
-> `ReconciliationError`). `ScorecardEngine.assert_reconciled` recomputes facts
from raw rows on every call — including `model_cost_usd`,
`uninvoiced_cost_usd`, `unattributed_cost_rows`, `model_route_labels`, and
per-invoice reconciliations — so mutated or stale reports raise
`ReconciliationError`.

## 7. Persistence and migration seam

`OpsBase.metadata` uses portable SQLAlchemy types only. Until the deferred
`0006_operations` Alembic revision lands (in a small follow-up PR after
PRD-007's `0005_knowledge` merges), `SqlAlchemyOpsStore.create_schema()`
provisions `ops_*` tables directly, `build_ops_async_engine()` attaches the
`.evidence` and `.events` SQLite sidecars with `PRAGMA foreign_keys=ON`, and
`OpsProjectionReader` reads upstream `orchestration_*`, `evidence_*`, and
`events_*` tables strictly read-only.
