# ADR-011: Checkpointed Ingestion, Instance-Local Knowledge, and ContextBundles

## Status

**Accepted** (2026-12-20; PRD-007 M2 deterministic knowledge baseline)

Implements [ADR-005](005-railway-first-platform.md), [ADR-008](008-durable-orchestration.md),
and [ADR-010](010-webhook-gateway.md) for PRD-007 (`FR-007-01..11`,
`NFR-007-01..02`, `AT-007-01..07`, `INV-006`, `INV-012`) without modifying PRD-001
contracts, PRD-003 orchestration, PRD-004 sandbox broker, PRD-005 evidence store,
or PRD-006 event gateway internals.

## Context

M2 activates deterministic quality knowledge for one engagement instance: narrow
read-only source connectors (repository, issue/specification, test history,
deployment, and minimized observability), versioned `KnowledgeRecord` stewardship,
metadata-filtered full-text retrieval, and bounded, revision-pinned
`ContextBundle` assembly.

Key constraints:

- **Instance-local knowledge only (`INV-012`):** knowledge lives in the
  engagement's own PostgreSQL database (`knowledge` schema on `qaas_app`). No
  shared cross-client memory, background cross-engagement learning, or external
  memory/vector/graph service is permitted.
- **Agents and ingestion workers cannot promote knowledge (`INV-006`,
  `FR-007-05`):** agents and workers may write only `candidate` records and
  immutable observations. Verification, candidate promotion, verified-rule
  correction, confidence elevation, retention changes, contradiction resolution,
  and cross-record supersession require an authenticated `knowledge_steward` or
  `client_owner` and otherwise fail closed with `403`.
- **Data minimization before persistence (`FR-007-02`):** raw production streams,
  personal data, and credentials must be stripped or redacted before any database
  write or model context assembly.
- **Crash-safe resumability (`NFR-007-01`):** connector restarts must produce
  zero unexplained gaps and zero duplicate `KnowledgeRecord` versions for
  unchanged source content.
- **Deterministic M2 posture:** `agent_authoring=false` and inference
  `disabled`/`fail_closed` remain unchanged; no external model or embedding calls
  are made by default.

## Decision

### 1. Dedicated `knowledge` package, schema, and `0005_knowledge` migration

All code lives in `src/qaas/knowledge/`. Persistence uses SQLAlchemy 2.0 async
sessions against `KnowledgeBase.metadata` (PostgreSQL schema `knowledge` on
`qaas_app`; attached SQLite sidecar `<resolved_main_db>.knowledge` in offline
tests, alongside `.evidence` and `.events` with `PRAGMA foreign_keys=ON`).

Alembic revision `0005_knowledge` (`0004_events -> 0005_knowledge`, single head)
runs `CREATE SCHEMA IF NOT EXISTS knowledge` on PostgreSQL and creates nine
tables with exact ORM DDL parity:

- `knowledge_records`: composite PK `(instance_id, knowledge_id, version)`
  preserving every version; canonical `KnowledgeRecord` JSON document plus
  relational filter columns (`verification_state`, `knowledge_kind`,
  `classification`, `valid_from_ts`/`valid_to_ts` epoch bounds, `environment`,
  `repository`, `revision`, `task_id`, `task_tags`, `instruction_trust`), a
  self-FK for cross-record `supersedes`, and CHECK constraints (`version >= 1`,
  `0 <= confidence <= 1`, `candidate` cannot be `verified`, paired `supersedes`
  columns).
- `knowledge_links`: version-pinned typed edges (`depends_on`, `contradicts`,
  `supports`, `supersedes`, `derived_from`) with `open`/`resolved` contradiction
  state and steward resolution attribution.
- `knowledge_observations`: append-only immutable observations linked to runs,
  evidence, and knowledge IDs; exposed with no mutation API.
- `knowledge_checkpoints`: optimistic-versioned connector cursor, high watermark,
  crash-safe `in_flight` page buffer, health status, and freshness bound.
- `knowledge_rejected_records`: safe rejected-record reports storing only
  digests, redacted field paths, and reason codes — never raw payloads, PII, or
  secrets.
- `knowledge_source_dedupe`: unique `(instance_id, connector_id,
  record_key_digest, source_material_sha256)` written in the same transaction as
  the record version so restarts suppress unchanged content atomically.
- `knowledge_context_bundles`: immutable emitted `ContextBundle` documents,
  minimized entries, and connector-health snapshots for historical audits.
- `knowledge_embeddings`: optional vectors keyed by `(route_id, index_version)`
  for hybrid retrieval lineage.
- `knowledge_stewardship_audit`: append-only hash-chained audit log
  (`previous_digest` -> `record_digest`) for writes and stewardship decisions.

### 2. Read-only checkpointed connectors (`FR-007-01`, `FR-007-10`)

`BaseConnector` implements the `ConnectorAdapter` interface (`discover`,
`read_batch`, `checkpoint`, `resume`, `health`) over a `ReadOnlySource` protocol
that exposes no mutation methods. `InMemoryReadOnlySource` and
`FileRepositorySource` provide synthetic and file-backed reference sources;
`FileRepositorySource` confines reads to `root`, rejects symlinks and traversal,
and matches approved `allowed_path_globs` where `*` stays within a path segment
and `**` spans segments.

Scope checks enforce approved repositories, path globs, issue labels,
non-production environments, valid git revisions, and data classifications before
any record is persisted. Out-of-scope records produce safe rejection reports.

Crash-safe protocol (matching PRD-006 polling):

1. Persist each fetched page as `in_flight` (`records`, `next_cursor`,
   `high_watermark`, `offset=0`) *before* ingesting any record.
2. Ingest each record and advance `in_flight.offset` after its durable commit.
3. Commit `cursor = next_cursor` and clear `in_flight` only when the page drains.

On restart, an uncommitted `in_flight` suffix drains first; a record committed
just before a crash (before its offset advanced) is suppressed by
`knowledge_source_dedupe` rather than duplicated. Source changes append a new
`candidate`/`unverified` version; if the prior version was `verified`, it remains
verified until a steward reviews the new candidate (`INV-012`).

`evaluate_connector_health` / `collect_ingestion_health` classify every
configured connector as `healthy`, `partial` (interrupted in-flight page or
rejected records), `failed`, `stale` (checkpoint age exceeds
`stale_after_seconds`), or `never_run`. A successful empty-source poll also
persists `last_success_at` and transitions the connector to `healthy`, and
`repo://` object URIs are checked against `allowed_repositories` for every
connector kind (even when `allowed_path_globs` is empty).

### 3. Pre-persistence data minimization (`FR-007-02`)

`DataMinimizer` runs before persistence and context assembly, including direct
`KnowledgeStore.write_record` and `KnowledgeStore.write_observation` calls:

- Allowlist mode retains only approved aggregate fields, sanitized exemplars
  (bounded by `max_exemplars`), and credential-free source links; redact mode
  strips sensitive keys recursively while preserving non-sensitive fields.
- Reuses centralized secret detection/redaction (`qaas.contracts.redaction`,
  `GatewayRedactor`) plus Stripe `sk_live_`/`sk_test_`/`rk_live_` keys, JWTs,
  `key=value` credentials, complete or truncated/unterminated PEM blocks,
  zero-width-normalized emails, SSNs, phones, IPv4s, and Luhn-valid cards.
- Scrubs URL userinfo (including `@` in passwords and bracketed `[REDACTED]`
  userinfo), sensitive query parameters, and `#access_token=...`/`#token=...`
  fragments on approved links, `source_object.uri`, `content_ref`, provenance
  `source`/`evidence_ref`, observation `source` (and audit reasons), steward
  resolution notes, and embedded URLs in free text, nested dicts, and lists;
  malformed URLs are redacted safely rather than raising `ValueError`, and
  `ContextAssembler` applies `sanitize_uri` again when emitting `source_objects`.
- Pseudonymizes `user_id`/`customer_id`/`account_id`/`actor_id` (including
  `*_user_id` suffixes) in both modes and inside nested structures.
- Handles non-finite floats and deep nesting without crashing digest computation.
- Emits `RejectedRecordReport` entries containing only `record_key_digest`,
  `payload_sha256`, redacted field paths (`[SENSITIVE_KEY]` for credential
  keys), and category-level reason codes.

### 4. Stewardship RBAC and versioning (`FR-007-03..05`, `INV-006`, `INV-012`)

`KnowledgeStore.write_record` authorizes every write via
`authorize_record_write`:

- **Agents / ingestion workers / consultants:** may create `candidate` records in
  `unverified` state with `confidence <= 0.5`, `instruction_trust =
  untrusted_data`, bounded retention (`30d`/`90d`/`180d`/`365d`), and no
  cross-record supersession; may append immutable observations. Confidence
  elevation, retention changes, non-candidate kinds, non-unverified states, and
  trusted-instruction authorship fail closed with `403`.
- **`knowledge_steward` / `client_owner`:** may verify `curated`/`episodic`/
  `consultancy_heuristic` records, promote a candidate by writing a new
  `curated`/`episodic` `verified` version, correct verified rules (marking the
  prior version `superseded` and `is_current=False`), elevate confidence, change
  retention, mark disputed/expired, and resolve contradictions.

Every steward verification/promotion/correction supersedes **all** prior
versions of that `(instance_id, knowledge_id)` (worker revisions supersede only
prior unverified candidates, keeping the last verified rule active until steward
review), and retrieval additionally filters out any verified version that has a
newer verified version via an explicitly aliased self-subquery
(`knowledge_records AS newer_vr` correlated on `newer_vr.version >
knowledge_records.version`). Current trusted retrieval therefore resolves
exactly one latest verified rule even on legacy/restored duplicate-verified
rows, while `explain_historical_bundle` resolves every pinned version of an old
ContextBundle (including its original text, provenance, and `superseded_by`).

Unprivileged callers cannot mutate verified rules via relationships: direct
`add_link(contradicts)` on a verified rule fails closed with `403`, and inline
candidate `contradicts` links are recorded as unendorsed proposals
(`steward_endorsed=False`) that neither mutate nor downgrade verified rules until
a steward reviews them. Resolving a steward-endorsed dispute restores records to
`verified` once no other **steward-endorsed** open disputes remain (unendorsed
agent proposals never block re-verification). RBAC is enforced before idempotent
replay lookup, `viewer` receives `403` on all write endpoints, `row.document` is
synchronized with `verification_state` on every transition, and audit
`MAX(sequence)+1` allocation is serialized via an in-process write lock plus
PostgreSQL `pg_advisory_xact_lock(hashtext(:iid))`.

### 5. Metadata-first retrieval and optional hybrid route (`FR-007-06..08`)

`KnowledgeRetriever.retrieve` applies all metadata filters in SQL *before*
ranking: instance, verification states, `valid_from <= as_of < valid_to`
(numeric epoch columns), classification ceiling, repository (column, object URI,
or provenance), single or multi `(repository, revision)` sets, environment, task,
and task tags. User-supplied `LIKE` patterns escape `%`, `_`, and `\` with
`ESCAPE '\'`, and the SQLite `LIKE` fallback scores whole tokens rather than
substrings. `ContextAssembler` applies the exact same filter predicate
(`record_matches_filter`) to `pinned_refs`, excluding out-of-scope pins with
explicit `pinned_record_filtered:<reason>` omissions. Pinned entries compute
their trust label before `_build_entry` so token accounting matches the exact
rendered `[TRUSTED]`/`[UNCERTAIN]` prefix.

- **PostgreSQL:** `to_tsvector('english', title || ' ' || content_text) @@
  plainto_tsquery('english', query)` ranked by `ts_rank_cd`.
- **SQLite:** an ephemeral in-memory FTS5 index over the pre-filtered candidate
  rows provides BM25 ranking with zero persistent shadow tables (preserving
  Alembic metadata parity), falling back to a deterministic `LIKE`/token scorer
  when FTS5 is unavailable.
- **Exact identifiers and tie-breaking:** exact identifier matches receive a
  deterministic boost; ties break by `(-score, knowledge_id, -version)`.
- **Optional hybrid (`FR-007-07`):** `EmbeddingRoute` is unconfigured and
  fail-closed by default (`UnconfiguredEmbeddingRoute`). `ApprovedEmbeddingRoute`
  binds a route to one engagement instance; `DeterministicLocalEmbeddingRoute`
  provides an offline lexical-hash projection for synthetic qualification.
  Hybrid scoring combines normalized FTS, cosine similarity, exact-identifier
  boost, and a stewardship tie-break, recording `embedding_route` and
  `embedding_index_version` lineage.

### 6. Deterministic ContextBundle assembly (`FR-007-08..10`, `NFR-007-02`)

`ContextAssembler.assemble`:

1. Validates instance-scoped 40-hex `source_revisions` and resolves `as_of`
   (supplied by the caller for reproducible runs, else from the injected clock).
2. Retrieves verified records first, then explicitly requested uncertain
   candidates/disputed records (`include_uncertain=True`).
3. Scopes open contradictions to records relevant to the task/repository/selected
   context, downgrades records involved in steward-endorsed unresolved
   contradictions to `uncertain`, and emits `ContextContradiction` entries with
   exact `<knowledge_id>@<version>` refs (labeling unendorsed candidate proposals
   as awaiting steward review without downgrading verified rules).
4. Labels trusted facts strictly: `verified` + `curated`/`episodic` + valid at
   `as_of` + not contradicted (`NFR-007-02`). `consultancy_heuristic` and
   unverified/disputed records are always `uncertain`. Repository-ingested text
   is `untrusted_data` and is never promoted to trusted instructions.
5. Enforces `token_budget` deterministically (UTF-8 bytes / 4 per rendered
   entry, pinned refs first, then `(-score, knowledge_id, -version)`), recording
   every skipped record in `omitted_context` (`token_budget_exceeded`,
   `max_records_exceeded`, `pinned_record_not_found`).
6. Surfaces partial, failed, stale, and never-run connectors in both
   `AssembledContext.ingestion_health` and `ContextBundle.omitted_context`
   (`ingestion_<status>:<detail>`).
7. Normalizes the wire mapping via `context_bundle_to_wire` (omitting unset
   non-nullable optionals), derives a deterministic `context_id` from the
   canonical unsigned document, and computes `bundle_sha256` over
   `context_bundle_to_wire` excluding `bundle_sha256`. Unchanged inputs produce
   byte-identical bundles.

### 7. Portable, confined export and restore (`FR-007-11`)

`KnowledgeExporter` / `KnowledgeRestorer` implement `q2-knowledge-export/1`
directory exports confined under `QAAS_EXPORT_ROOT` (reusing PRD-005's confined
path resolver; fail-closed if unset, on traversal, or on symlinks), including
`source_dedupe.json` so unchanged source re-indexing after restore creates zero
duplicate versions. The manifest pins per-file SHA-256, byte size, and row
counts plus an overall `manifest_sha256`. Referenced native `EvidenceBundle`s are
exported and restored through PRD-005 `EvidenceExporter` / `EvidenceRestorer`
under `evidence/`. Restores verify all digests and validate every row's
`instance_id` (via `.get("instance_id")`, rejecting missing keys cleanly with
`403` rather than raising `KeyError`) across all sections *before* writing,
reject cross-engagement rows and restores with `403` (full rollback), insert in
FK-safe order, and are idempotent while rejecting conflicting rows.

### 8. Telemetry

`KnowledgeTelemetry` is no-op safe by default (`NoOpTracer`/`NoOpMeter`),
supports in-memory `recording()`, and configures OTLP gRPC only when
`OTEL_EXPORTER_OTLP_ENDPOINT` is set. Spans and metrics cover connector sync,
checkpoint version/age, source version, ingestion lag, duplicate suppression,
rejected records, knowledge version, candidate aging, stale selections,
retrieval `query_id`, `ranking_policy`, `embedding_route`, `index_version`,
ContextBundle digest/token size, and authorization denials.

## Consequences

- All 11 FRs, both NFRs, and all seven acceptance scenarios (`AT-007-01..07`)
  pass offline against real Alembic `0005_knowledge`-migrated, FK-enabled SQLite
  with all three sidecars attached (`docs/release/at-007-report.json`: 49 AT
  cases, 7/7 AT IDs passed, 0 failed, 0 skipped; 61 tests in `tests/unit/knowledge`).
- Zero new runtime dependencies, zero external model/vector calls, and zero
  edits to `contracts/**`, `pyproject.toml`, or other PRDs' source packages.
- Live M2 Railway qualification against managed PostgreSQL (including `tsvector`
  ranking and optional `pgvector`) and independent QA/security review remain open
  gates for issue #8; this PR uses `Refs #8`, not `Closes #8`.

## Alternatives Considered

- **Shared cross-engagement memory service or ChromaDB:** rejected; violates
  `INV-012` and the clean-repository boundary (ADR-006).
- **Persistent SQLite FTS5 virtual tables in the main schema:** rejected; FTS5
  shadow tables break exact ORM/Alembic metadata parity. Ephemeral FTS5 over
  SQL-filtered candidates provides BM25 with zero schema drift.
- **In-place mutation of verified rules or candidate auto-promotion:** rejected;
  violates `FR-007-04`, `FR-007-05`, `INV-006`, and historical explainability.
- **Storing raw production payloads before redaction:** rejected; violates
  `FR-007-02` and data-minimization security controls.
