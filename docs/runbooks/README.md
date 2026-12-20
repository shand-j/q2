# PRD-012 Incident Runbooks (`RB-012-*`)

Every runbook in this directory is a **versioned, executable policy document**
validated by `qaas.ops.records.RunbookDefinition` and executed by
`qaas.ops.runbooks.RunbookExecutor`. The YAML files are generated from
`qaas.ops.runbooks.builtin_runbooks()`; unit tests assert exact parity so the
documented procedure and the executable procedure cannot drift.

All actions run against **instance-local** PostgreSQL/SQLite stores, the
evidence blob store, and the injected `EffectProvider` (Temporal worker /
sandbox broker boundary). Operators never paste raw secrets, source code, or
client payloads into runbook parameters, alerts, or audit reasons.

## Least-privilege roles and separation of duties

| Role | Scope |
|---|---|
| `ops_responder` | Reliability operations: stuck runs, orphan reconciliation, connector replay, storage reconnect, telemetry outbox drain. |
| `security_responder` | Security containment: authoring/model kill switches, source quarantine, credential/consultant revocation, node isolation, forced VM destruction. |
| `release_manager` | Lifecycle changes: reviewed rollback, verified backup/restore, final evidence export, engagement teardown. |
| `incident_commander` | Independent approver for destructive or irreversible steps (forced VM destruction, broker token rotation, evidence restore, instance token revocation). |

Enforced invariants (`AT-012-03`):

1. **Pre-flight least privilege per step:** every step declares `required_role`.
   All step role requirements are checked **before** step 1 executes; an
   operator lacking any required role is recorded `status="denied"` with zero
   partial side effects and a hash-chained `ops_audit` denial.
2. **Canonical separation of duties:** operator and approver identities are
   canonicalized (`strip().casefold()`) before comparison. Any step with
   `destructive: true` or `requires_approval: true` requires an `approver`
   distinct from `operator` holding `incident_commander` or `release_manager`
   (whitespace/case self-approval variants are denied).
3. **Immutable, target-bound audit:** start, each step outcome, each recovery
   check, denials, failures, and completion append `AuditRecord` rows chained
   via `compute_audit_digest` (`verify_audit_chain` must pass). Step and check
   `request_digest`s commit to the redacted action `params`.
4. **Evidence and audit preservation:** runbooks never delete
   `orchestration_*`, `evidence_*`, or `events_*` history, never wipe partial
   `ShardState.evidence_refs`, and never overwrite a `QUARANTINED` shard with
   `CANCELLED`. Resources protected by active `QUARANTINE`, `SECURITY`, or
   `LEGAL` holds are excluded from orphan reclamation.
5. **Fail-closed handlers and verified recovery:** missing `restore_handler`,
   `rollback_handler`, or `replay_handler` returns `ok=False` (never a simulated
   success). A runbook is marked `succeeded` only after every `recovery_checks`
   entry passes; any step failure, failed check, or raised exception marks the
   execution terminally `failed`, audits `runbook.failed`, and re-raises.

## Runbook catalog

| Runbook | Primary trigger | Blast radius containment | Evidence / audit preserved | Recovery verification |
|---|---|---|---|---|
| [`RB-012-authoring-disablement@v1.0.0`](authoring-disablement.yaml) | `route_fallback`, `runaway_spend` | Disables agent authoring and undeclared fallback routes for this instance only. | Run history, bundles, and spend ledger retained. | Deterministic execution still enabled; audit chain valid. |
| [`RB-012-source-quarantine@v1.0.0`](source-quarantine.yaml) | Compromised webhook/polling source | Disables one `connection_id` kill switch and pauses its poller; other sources unaffected. | Historical envelopes, DLQ, and `events_audit` retained. | Source rejects new ingress; deterministic path preserved. |
| [`RB-012-credential-revocation@v1.0.0`](credential-revocation.yaml) | Leaked consultant or sandbox credential | Revokes target ephemeral credentials, consultant identity, and rotates broker token ref. | Revocation timestamps and actor chain retained; no plaintext secrets logged. | Zero unrevoked target credentials; audit chain valid. |
| [`RB-012-node-isolation@v1.0.0`](node-isolation.yaml) | `unexpected_egress`, `railway_control_api_attempt` | Isolates one node and force-destroys the compromised VM with approval. | Exports quarantined manifest; quarantined shards and holds untouched. | Provider confirms VM destroyed; healthy workers unaffected. |
| [`RB-012-stuck-runs@v1.0.0`](stuck-runs.yaml) | `workflow_backlog`, `stuck_cancellation`, `duplicate_side_effect`, `sandbox_cap_saturation` | Persists `cancel_requested`, stops scheduling, TERM -> grace -> KILL, revokes creds, destroys VMs. | Partial `evidence_refs` preserved; unknown outcomes reconciled by identity. | Run terminal with `cleanup_unconfirmed == 0`; zero orphans. |
| [`RB-012-storage-outage@v1.0.0`](storage-outage.yaml) | PostgreSQL/bucket/model outage, `evidence_ingestion_failure` | Fails closed on writes; telemetry buffered in `ops_telemetry_outbox`. | Original artifacts remain independently addressable via `IndependentEvidenceReader`. | Storage read/write probe passes; outbox drains; evidence readable. |
| [`RB-012-connector-recovery@v1.0.0`](connector-recovery.yaml) | `dead_letter_backlog`, `connector_checkpoint_stale` | Resumes one connector from its durable checkpoint and replays DLQ under current policy. | Dedupe keys (`provider_delivery_id`, payload hash, intent key) prevent duplicate runs. | Zero unreplayed DLQ rows for the connector; audit chain valid. |
| [`RB-012-restore@v1.0.0`](restore.yaml) | Bucket/PostgreSQL data loss or corruption | Restores only verified same-instance export manifests with approval. | Bundle SHA-256 and artifact digests verified before and after restore. | Restored bundle and all artifact bytes match digests. |
| [`RB-012-rollback@v1.0.0`](rollback.yaml) | `configuration_mismatch`, failed deployment | Reverts one service to a prior `SUCCESS` deployment ID via reviewed plan. | Never restores over PostgreSQL/bucket history; never broadens disabled flags. | Target deployment active; deterministic flags intact. |
| [`RB-012-teardown@v1.0.0`](teardown.yaml) | Engagement closure or unrecoverable compromise | Exports final manifest, revokes all instance tokens, reclaims blueprint-owned sandboxes. | Final signed export manifest and audit head digest emitted. | Zero live VMs, commands, or credentials; audit chain valid. |
