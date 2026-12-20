# ADR-010: Webhook Gateway, Event Routing, Transactional Outbox, and Replay

## Status

**Accepted** (2026-12-19; PRD-006 M2 deterministic event activation baseline)

Implements [ADR-005](005-railway-first-platform.md) and [ADR-008](008-durable-orchestration.md)
for PRD-006 (`FR-006-01..11`, `NFR-006-01..02`, `AT-006-01..06`) without modifying
the PRD-001 contracts, PRD-003 orchestration internals, PRD-004 sandbox broker, or
PRD-005 evidence store.

## Context

M2 activates deterministic test execution from signed source-control, CI/CD,
deployment, incident, schedule, manual consultant, and CDEvents inputs. Provider
webhooks are unauthenticated internet traffic until verified, arrive at least once,
can be reordered or duplicated across provider retries, and can burst during
incidents or CI storms. Executing tests, calling models, or mutating cloud
resources inside the webhook request would couple provider availability to sandbox
capacity and violate Temporal's sole outer side-effect ownership (`INV-004`).

Key constraints:

- **One engagement instance per deployment:** no shared multi-tenant event bus or
  cross-engagement state (`INV-001`, `INV-002`).
- **Deterministic M2 posture:** `agent_authoring=false`, inference `disabled` with
  `fail_closed` fallback, and `event_activation` must be explicitly enabled.
- **Event text is never authorization:** PR titles, bodies, commit messages, issue
  text, and labels are untrusted data and are never consulted to select actions,
  environments, or write scopes.
- **Persistence precedes acknowledgment:** an accepted webhook must durably commit
  both the minimal `EventEnvelope` and its outbox entry before returning `202`
  within `p95 < 2s` (`NFR-006-01`).
- **Zero duplicate external side effects:** repeated deliveries, reordered JSON
  payloads with fresh delivery IDs, worker restarts, and policy-corrected replays
  must converge on existing event, intent, and run identities (`NFR-006-02`).

## Decision

### 1. Dedicated `events` package and schema (`0004_events`)

All gateway code lives in `src/qaas/events/` behind `EventGatewayService` and
`create_events_router(service, authenticate=...)`. Persistence uses SQLAlchemy 2.0
async sessions against a dedicated `events` PostgreSQL schema on `qaas_app`
(attached as `<resolved_main_db>.events` on SQLite, matching PR #49's
`0003_evidence` sidecar pattern).

Alembic revision `0004_events` (`0003_evidence -> 0004_events`) creates nine
tables with exact ORM DDL parity:

- `events_event_envelopes`: minimal canonical `EventEnvelope` JSON plus scope,
  status, and dedupe columns; `raw_payload_ref` is `NULL` unless raw retention is
  explicitly enabled by data policy.
- `events_outbox`: transactional outbox with deterministic `outbox_id`, canonical
  SPI `StartRequest`, lease owner/expiry, bounded attempts, and backoff.
- `events_dead_letters`: redacted reason code/detail, safe `event://<event_id>`
  payload reference, payload SHA-256, policy version, retryability, and replay
  lineage. Raw payloads and plaintext secrets are never stored.
- `events_poll_checkpoints`: cursor, high-watermark, optimistic `version`, and
  crash-safe `in_flight` page state.
- `events_source_states`: per-source kill switch that blocks new work without
  deleting envelopes or audit history.
- `events_subject_revisions`: latest `(revision, observed_at)` watermark per
  pull-request subject for out-of-order detection.
- `events_storm_groups`: active grouping windows bounding runs per group key.
- `events_rate_buckets`: durable per-source and per-instance token buckets and
  sliding-window counters so limits survive worker restarts.
- `events_audit`: append-only hash-chained audit log covering accepted events,
  duplicates, stale suppressions, rate limits, ingress rejections, outbox
  transitions, kill-switch changes, dead letters, and replays.

### 2. Provider verification and replay windows

- **GitHub (`github`):** constant-time HMAC-SHA256 verification of
  `X-Hub-Signature-256` (`hmac.compare_digest`) over the exact raw request bytes.
  `X-Hub-Timestamp` (when present) is checked against a configurable tolerance
  window (default 300s). Standard GitHub webhooks sign only the body without a
  timestamp header, so `verification.signed_at` records the gateway verification
  time and replay protection relies on `X-GitHub-Delivery` uniqueness plus
  canonical payload/subject dedupe.
- **Generic HMAC / CDEvents (`generic_hmac`, `cdevents`):** constant-time
  HMAC-SHA256 (`X-QaaS-Signature-256`) with mandatory `X-QaaS-Timestamp` inside
  the replay window.
- **Bearer providers (`bearer`):** constant-time token comparison, optional
  timestamp window enforcement, and connection allowlist checks.
- **Transport hardening:** strict `application/json` / `application/*+json`
  content types, `Content-Length` pre-check plus streaming byte cap (default
  256 KiB), strict UTF-8 JSON parsing rejecting `NaN`/`Infinity`, duplicate object
  keys, excessive nesting, and non-object roots, followed by Draft 2020-12 JSON
  Schema validation per provider event family.

Secrets are referenced exclusively via instance-scoped `secret://`, `vault://`,
or `env-ref://` URIs resolved through `SecretResolver`; webhook verification
identities are separate from orchestration and execution identities.

### 3. Deterministic policy and canonical RunSpec compilation

`EventPolicyEngine` evaluates `InstanceConfig` plus an immutable, versioned
`EventPolicyBundle` (`policy_version` semver):

1. Fail-closed instance boundary, `agent_authoring=false`, inference disabled
   with `fail_closed`, and `event_activation=true`.
2. Source connection allowlist, kill-switch state, repository/project match, and
   `allowed_events` match. Violations are rejected at ingress (`401`/`403`) and
   hash-chain audited without creating an envelope or workflow.
3. Deterministic `(provider_event, provider_action) -> ActionMapping` lookup
   configured in policy, never derived from free-text payload fields.
4. Normalized action allowlist, non-production `EnvironmentClass` allowlist
   (`production` is always denied per `INV-014`), data classification allowlist,
   runner profile resolution, and 40-character git revision requirement.
   Authenticated in-scope events failing these correctable mapping/policy checks
   are persisted as redacted, retryable dead letters (no workflow created).
5. Out-of-order pull-request revisions older than the persisted watermark follow
   `RevisionPolicy` (default `suppress`: persisted as `stale` and audited without
   an outbox entry).

Allowed events compile a canonical `RunSpec` (`write_scope.type="report_only"`,
`authoring_profile=None`, `model_budget_usd=0`, `max_repair_iterations=0`,
digest-pinned runner profile, `PolicyDecision(decision="allow")`) and strict
Adapter SPI `StartRequest` keyed by `(instance_id, intent_id, idempotency_key)`.

### 4. Two-layer deduplication and transactional outbox

- **Layer 1 (gateway, inside one DB transaction):**
  - Unique `(instance_id, source_connection, provider_delivery_id)` when a
    delivery ID is supplied; reuse with a different payload hash or subject
    fails closed with `409 Conflict` and a security audit entry.
  - Unique `(instance_id, dedupe_key)` where
    `dedupe_key = "dedupe:" + canonical_sha256({instance_id, source_connection, event_type, payload_sha256, subject})`.
    This suppresses identical canonical payloads delivered under different
    delivery IDs and is the documented fallback when delivery IDs are absent.
- **Layer 2 (deterministic intent / PRD-003):** `intent_id` and
  `idempotency_key = "{instance_id}:{intent_id}:event-v1"` derive from the
  normalized subject, revision, environment, and action, and `run_id` is
  deterministic from `(instance_id, intent_id, idempotency_key)`. Even if a
  payload varies slightly, PRD-003 links duplicate submissions to the existing
  `run_id` without a second run or transition.

The outbox dispatcher claims rows via an atomic conditional
`UPDATE ... RETURNING` (`FOR UPDATE SKIP LOCKED` on PostgreSQL) bounded by
`outbox_concurrency` and lease expiry. Unknown outcomes trigger best-effort
`reconcile`, a durable `status` check by original identity, and an idempotent
`start` retry with the identical `StartRequest`. Retryable failures use bounded
exponential backoff; exhausted or non-retryable failures dead-letter with
redacted diagnostics.

### 5. Rate limits, storm grouping, consultant replay, and polling

- **Rate limits:** durable per-source and per-instance token buckets plus sliding
  windows. Excess deliveries are either retained inspectably as `queued` /
  `grouped` (default) or rejected with `429` and `Retry-After`; every decision is
  audited.
- **Storm grouping:** events group by configured dimensions (`incident`,
  `deployment`, `revision`, `failure_signature`, `repository`, or opt-in
  `pull_request`) within a time window, capped by `max_runs_per_group` accepted
  runs in one active group row. Revision/repository dimensions include
  `event_type` so distinct event types on the same commit are not collapsed, and
  new PR commits are never suppressed by an earlier commit's group. Same-intent
  mutations dedupe by `intent_identity` before storm-cap accounting. Up to
  `max_grouped_events` additional events are retained as `grouped`; further
  events are retained as `queued` (`storm_group_capacity_exceeded`). Retained
  events remain inspectable and replayable via `GET /v1/events` and
  `GET /v1/events/{event_id}` without automatic promotion after window expiry.
- **Authenticated replay:** `POST /v1/events/{event_id}/replay` requires an
  authenticated `consultant_launcher` / `human_reviewer` (or `events:replay`
  scope) matching the instance ID; cross-instance callers and unprivileged roles
  fail closed with `403`. Replay re-evaluates **current** policy (including kill
  switches and non-production environment rules) and reuses the original
  `event_id`, `dedupe_key`, `intent_id`, `run_id`, and `idempotency_key`.
- **Checkpointed polling:** `CheckpointedPoller` persists each fetched page as
  `in_flight` before ingesting records, advances the offset after each durable
  accept, and commits `cursor = next_cursor` only when the page is drained. A
  crash resumes the uncommitted suffix before fetching further pages, while
  delivery/content dedupe suppresses already-seen records. Under
  `rate_limit.on_exceed="reject"`, a `rate_limited` record pauses draining
  without advancing its offset or committing `next_cursor`; the next poll
  resumes that suffix after capacity refills, so rejected records are never
  skipped.

## Consequences

- Webhook acknowledgment performs zero test execution, model calls, or Temporal
  network I/O; measured p95 over 150 concurrent signed deliveries on SQLite is
  well below the 2-second `NFR-006-01` target.
- All six acceptance scenarios (`AT-006-01..06`) pass against Alembic-migrated,
  FK-enabled SQLite and real `TemporalOrchestrationService` with time-skipping
  Temporal workers and worker restarts (`docs/release/at-006-report.json`).
- Mounting into `qaas.api.main` is an explicit composition-root seam documented
  in `docs/architecture/webhook-gateway.md`; PRD-006 does not edit
  `src/qaas/api/**`.
- Live M2 Railway qualification (managed PostgreSQL, real GitHub/CDEvents
  provider deliveries, and independent QA) remains an open merge/exit gate for
  issue #7.

## Alternatives Considered

- **Synchronous execution in the webhook handler:** rejected; violates Temporal
  side-effect ownership, burst ceilings, and `NFR-006-01`.
- **Shared cross-engagement event bus (Redis/Kafka):** rejected; violates
  one-Railway-project-per-engagement isolation and adds unapproved dependencies.
- **Storing raw webhook payloads by default:** rejected; violates data
  minimization (`FR-006` non-goals, `InstanceConfig.data_policy`).
- **Dedupe on delivery ID alone:** rejected; providers issue fresh delivery GUIDs
  on manual redeliveries, which would duplicate runs.
