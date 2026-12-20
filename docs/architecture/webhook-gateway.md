# Webhook Gateway, Event Routing, and Replay (PRD-006, M2)

`src/qaas/events/` implements verified event ingestion, deterministic policy
routing, transactional outbox activation, storm/rate limiting, dead letters,
authenticated consultant replay, and checkpointed polling for one engagement
instance. Architectural rationale is recorded in
[ADR-010](../ADR/010-webhook-gateway.md).

## 1. Request and dispatch flow

```text
Provider / Consultant / Schedule / Poller
        |
        v
create_events_router (/v1/events/*)
        |
        v
EventGatewayService
  1. Verify: kill switch -> Content-Type -> bounded body -> HMAC/bearer ->
     timestamp window -> strict JSON -> Draft 2020-12 provider schema
  2. Normalize: GitHub PR/CI/deployment/push, generic CI/deployment/incident,
     CDEvents (CloudEvents 1.0), schedule, manual, or polled record -> EventEnvelope
  3. Persist atomically (EventsStore.accept_envelope):
     dedupe -> durable token bucket/window -> revision watermark ->
     EventPolicyEngine -> storm group -> INSERT envelope + outbox + audit
        |
        |  202 Accepted (only after COMMIT; zero test/model/Temporal I/O)
        v
OutboxDispatcher (lease + conditional UPDATE ... RETURNING)
        |
        v
TemporalOrchestrationService.start(StartRequest)   [PRD-003 SPI]
        |
        v
DeterministicRunWorkflow -> policy-checked activities -> sandbox broker
```

## 2. HTTP API and mount seam

`create_events_router(service, *, authenticate)` returns an `APIRouter` with
prefix `/v1/events`:

| Method | Path | Auth | Success | Purpose |
|---|---|---|---|---|
| `POST` | `/v1/events/webhooks/{connection_id}` | Provider HMAC-SHA256 / bearer | `202` | Verified provider webhook ingress |
| `POST` | `/v1/events/manual` | Consultant (`consultant_launcher` / `human_reviewer` / `events:write`) | `202` | Authenticated manual activation |
| `POST` | `/v1/events/schedules/{schedule_id}/trigger` | Consultant (or internal timer caller) | `202` | Trigger a configured schedule |
| `POST` | `/v1/events/{event_id}/replay` | Consultant (`events:replay`, fail-closed `403`) | `202` | Replay under current policy |
| `GET` | `/v1/events/dead-letters` | Instance reader (`viewer`, `consultant_launcher`, `human_reviewer`, `policy_service`) | `200` | List redacted dead letters |
| `GET` | `/v1/events` | Instance reader | `200` | List inspectable events (`?status=`) |
| `GET` | `/v1/events/{event_id}` | Instance reader | `200` | Event envelope + outbox status |
| `GET` | `/v1/events/{event_id}/audit` | Instance reader | `200` | Hash-chained event audit history |
| `POST` | `/v1/events/sources/{connection_id}/kill-switch` | Consultant (`events:replay` / launcher / reviewer) | `200` | Disable/enable source without deleting audit |

Webhook ingress uses the connection's provider verification identity, never the
control-plane orchestration bearer token. All other endpoints require the
injected `Authenticator`, verify `caller.instance_id == service.instance_id`,
and fail closed with `401`/`403` on missing, foreign, or unprivileged callers.

### Composition-root mount seam (`qaas.api.main`)

Per wave ownership, PRD-006 does **not** edit `src/qaas/api/main.py`. Once PRD-003
wiring enables `feature_flags.event_activation` for an M2 engagement, the control
API mounts the router at the composition root as follows:

```python
from qaas.events import EventGatewayService, bearer_authenticate, create_events_router
from qaas.orchestration.db import build_session_factory

session_factory = build_session_factory(resolved_engine)
events_service = EventGatewayService(
    instance_config=settings.instance_config,
    orchestrator=resolved_service,
    session_factory=session_factory,
    telemetry=events_telemetry,  # EventsTelemetry.noop() or configure_from_env(env)
)
app.include_router(
    create_events_router(
        events_service,
        authenticate=bearer_authenticate(resolved_authenticator),
    )
)
```

`EventGatewayService` runs no startup DDL; schema creation is owned exclusively
by Alembic `0004_events`. A background worker loop can drive
`await events_service.dispatch_outbox()` alongside Temporal workers.

## 3. Storage layout and migration (`0004_events`)

- **PostgreSQL:** `events` schema on the instance-local `qaas_app` database
  (`CREATE SCHEMA IF NOT EXISTS events`), using `JSONB` for envelope/outbox/checkpoint
  documents.
- **SQLite (offline/tests):** attached sidecar `<resolved_main_db>.events` (or
  `:memory:` with `StaticPool`), with `PRAGMA foreign_keys=ON` and
  `PRAGMA busy_timeout=15000`. `build_events_async_engine` attaches the sidecar on
  every connection, and `0004_events` also self-attaches when invoked directly.
- **Revision chain:** `0001_instance_baseline -> 0002_orchestration ->
  0003_evidence -> 0004_events` (single head).

Tables: `events_event_envelopes`, `events_outbox`, `events_dead_letters`,
`events_poll_checkpoints`, `events_source_states`, `events_subject_revisions`,
`events_storm_groups`, `events_rate_buckets`, `events_audit`.

## 4. Deduplication and ordering rules

1. **Delivery identity:** `(instance_id, source_connection, provider_delivery_id)`
   is unique when `provider_delivery_id` is non-null. Identical payload hash and
   normalized subject return the original `event_id`/`outbox_id` as `duplicate`;
   any mismatch returns `409 event_idempotency_conflict`.
2. **Canonical content + subject (and absent-delivery-ID fallback):**
   `dedupe_key = "dedupe:" + canonical_sha256({instance_id, source_connection, event_type, payload_sha256, subject})`
   is unique per instance. Reordered JSON keys or insignificant whitespace hash
   identically and dedupe even when a provider assigns a fresh delivery GUID.
3. **Deterministic intent/run identity:**
   `intent_id = uuid5(instance_id, canonical_sha256({connection_id, subject_key, revision, environment, action}))`,
   `idempotency_key = "{instance_id}:{intent_id}:event-v1"`, and
   `run_id = uuid5(instance_id, intent_id, idempotency_key)`. Retries and replays
   converge on the same PRD-003 run.
4. **Out-of-order PR revisions:** `events_subject_revisions` tracks the newest
   `observed_at` and `head.sha` per `(instance_id, connection_id, pull_request)`.
   A different older revision arriving after a newer head is persisted as
   `stale` (default `RevisionPolicy.out_of_order="suppress"`) with an audit
   record and no outbox entry.

## 5. Rate limits, storms, and inspectability

- `RateLimitPolicy` enforces a durable token bucket (`burst_capacity`,
  `refill_per_second`) and sliding window (`window_seconds`,
  `max_events_per_window`) per source, plus `instance_max_events_per_window`.
- `on_exceed="group"` (default) or `"queue"` retains excess events as `grouped` /
  `queued` with no new outbox row; `"reject"` returns `429` with `Retry-After`.
  Both paths write `events_audit` records so no delivery disappears silently.
- `StormPolicy` groups bursts by `incident`, `deployment`, `revision`,
  `failure_signature`, `repository` (default order), or opt-in `pull_request`.
  Revision and repository keys include `event_type` so distinct event types on
  one commit remain independent, and a new commit on an active PR is never
  suppressed by an older commit's group. Up to `max_runs_per_group` distinct
  intents are accepted as runs in the single active group row per window;
  subsequent events are retained as `grouped` up to `max_grouped_events`, after
  which further events are retained as `queued`
  (`reason_code="storm_group_capacity_exceeded"`). Same-intent payload mutations
  (same subject, revision, environment, and action) are deduplicated by intent
  identity (`duplicate` / `intent_already_queued`) before storm-cap accounting
  and never inflate `event_count`. Retained `grouped`/`queued` events reference
  `group_id` and remain readable and replayable via `GET /v1/events` and
  `GET /v1/events/{event_id}`; they are not auto-promoted after window expiry.
- Outbox claiming is capped by `outbox_concurrency` and active lease count, and
  PRD-003 caps per-run shard concurrency at
  `execution_policy.quotas.max_concurrent_sandboxes`.

## 6. Dead letters and authenticated replay

- Dead letters store `reason_code`, redacted `reason_detail` (`redact_text`),
  `safe_payload_ref = "event://<event_id>"`, `payload_sha256`, `policy_version`,
  `retryable`, and replay lineage (`replayed_at`, `replayed_by`, `replay_event_id`).
- Correctable mapping/policy denials (unmapped event, disallowed action or
  non-production environment, missing runner profile, invalid git revision) are
  retryable; scope/auth failures, cross-instance access, and `production`
  environments fail closed and cannot create workflows.
- `ReplayService` requires an authenticated consultant (`consultant_launcher`,
  `human_reviewer`, or `events:replay`) in the same instance, re-evaluates
  **current** policy (including source kill switches and `INV-014`), and
  requeues the same `event_id`/`dedupe_key`/`intent_id`/`run_id`/`idempotency_key`.
  Original dead-letter rows and hash-chained audit entries are preserved.

## 7. Checkpointed polling fallback

`CheckpointedPoller` works with any `PollingSourceClient` returning ordered
`PollPage(records, next_cursor, high_watermark, has_more)`:

1. Load `(instance_id, connection_id)` checkpoint (`version` checked on every write).
2. If `in_flight` exists from an interrupted run, drain its remaining suffix
   before calling `fetch_page`.
3. Otherwise fetch a page and persist `in_flight = {records, next_cursor, offset: 0}`
   before ingesting any record.
4. Ingest each record via `EventGatewayService.ingest_polled_record` (ordinary
   `EventEnvelope` path with `provider_delivery_id = "poll:<conn>:<record_id>"`),
   advancing `offset` after each durable commit. If ingress returns
   `rate_limited` (`on_exceed="reject"`, nothing persisted), draining pauses
   before that record without advancing `offset` or committing `next_cursor`,
   and the next `poll_once` resumes the in-flight suffix once capacity refills.
   Under `on_exceed="queue"`/`"group"` the retained envelope is durable, so the
   offset and cursor advance without gaps.
5. Commit `cursor = next_cursor` and clear `in_flight` when the page completes.

## 8. Telemetry

`EventsTelemetry` is no-op safe by default (`NoOpTracer`/`NoOpMeter`), supports
in-memory `recording()`, and configures OTLP gRPC via `configure_from_env` only
when `OTEL_EXPORTER_OTLP_ENDPOINT` is set.

- **Spans:** `qaas.events.outbox.dispatch`, `qaas.events.replay`,
  `qaas.events.poll` carrying `instance_id`, `connection_id`, `event_id`,
  `intent_id`, `run_id`, `outbox_id`, `outbox_attempt`, and `policy_version`.
- **Metrics:** `qaas.events.acceptance_latency` (histogram, seconds),
  `qaas.events.verification_failures`, `qaas.events.duplicate_suppressions`,
  `qaas.events.grouped`, `qaas.events.rate_limited`, `qaas.events.dead_letters`,
  `qaas.events.replays`, `qaas.events.source_quarantine`,
  `qaas.events.outbox_attempts`, `qaas.events.stale_suppressions`.

## 9. Acceptance evidence and live qualification holds

- `docs/release/at-006-report.json` covers `AT-006-01..06` (18 test cases, 6/6 AT
  IDs passed, 0 failed, 0 skipped) against Alembic `0004`-migrated FK-enabled
  SQLite and real `TemporalOrchestrationService` + time-skipping workers.
- `NFR-006-01`: 150 concurrent signed webhook deliveries on SQLite measured p95
  acknowledgment latency well under 2 seconds with event + outbox committed
  before `202` and zero synchronous test/model calls.
- `NFR-006-02`: duplicate deliveries, reordered payloads with fresh delivery IDs,
  worker restarts, unknown-outcome retries, and replays produced zero duplicate
  external side effects.
- **Open holds for issue #7:** live M2 Railway qualification against managed
  Railway PostgreSQL with real provider secret bindings and independent QA/security
  review remain required before issue #7 can close.
