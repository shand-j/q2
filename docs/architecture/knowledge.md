# Checkpointed Ingestion, Quality Knowledge, and ContextBundles (PRD-007, M2)

`src/qaas/knowledge/` implements read-only checkpointed source connectors,
pre-persistence data minimization, versioned instance-local `KnowledgeRecord`
stewardship, metadata-first full-text and optional hybrid retrieval,
deterministic `ContextBundle` assembly, and confined export/restore for one
engagement instance. Architectural rationale is recorded in
[ADR-011](../ADR/011-checkpointed-knowledge.md).

## 1. Data flow

```text
Read-only Source (repo / issue / test-history / deployment / observability)
        |
        v
BaseConnector (ConnectorAdapter: discover / read_batch / checkpoint / resume / health)
  1. Scope check: repo, path globs (** / *), issue labels, non-prod env, class
  2. DataMinimizer: allowlist/redact -> approved aggregates, sanitized exemplars,
     credential-free links + safe RejectedRecordReport
  3. Source-material dedupe (knowledge_source_dedupe, same DB transaction)
  4. KnowledgeStore.write_record (candidate/unverified only for workers)
        |
        v
KnowledgeStore (PostgreSQL `knowledge` schema / SQLite `.knowledge` sidecar)
  - knowledge_records (all versions preserved)
  - knowledge_links (typed edges + contradiction resolution)
  - knowledge_observations (immutable)
  - knowledge_checkpoints (optimistic version + in_flight page)
  - knowledge_rejected_records / knowledge_context_bundles / knowledge_embeddings
  - knowledge_stewardship_audit (hash-chained)
        |
        v
KnowledgeRetriever -> ContextAssembler
  1. SQL metadata filters BEFORE ranking (task, repo, revision, env, class,
     validity at as_of, verification state)
  2. PG tsvector/tsquery OR SQLite ephemeral FTS5 BM25 (LIKE fallback)
     [+ optional ApprovedEmbeddingRoute hybrid cosine similarity]
  3. Contradiction downgrade, trust labeling, token-budget packing
  4. Canonical ContextBundle v1 + deterministic context_id + bundle_sha256
        |
        v
KnowledgeExporter / KnowledgeRestorer (QAAS_EXPORT_ROOT confined,
  q2-knowledge-export/1 + referenced PRD-005 native EvidenceBundles)
```

## 2. Storage layout and migration (`0005_knowledge`)

- **Revision chain:** `0001_instance_baseline -> 0002_orchestration ->
  0003_evidence -> 0004_events -> 0005_knowledge` (single head).
- **PostgreSQL:** `CREATE SCHEMA IF NOT EXISTS knowledge` on `qaas_app`, `JSONB`
  documents, numeric epoch columns (`valid_from_ts`, `valid_to_ts`,
  `observed_at_ts`) for exact validity filtering.
- **SQLite (offline/tests):** attached `<resolved_main_db>.knowledge` alongside
  `.evidence` and `.events` with `PRAGMA foreign_keys=ON` and
  `PRAGMA busy_timeout=15000`. `build_knowledge_async_engine` attaches all three
  sidecars on every connection (using `StaticPool` for `:memory:`), and
  `0005_knowledge` self-attaches when invoked directly.
- **Tables (9):** `knowledge_records`, `knowledge_links`,
  `knowledge_observations`, `knowledge_checkpoints`,
  `knowledge_rejected_records`, `knowledge_source_dedupe`,
  `knowledge_context_bundles`, `knowledge_embeddings`,
  `knowledge_stewardship_audit`.
- **Service startup:** `KnowledgeStore` runs no DDL; schema creation is owned
  exclusively by Alembic.

## 3. Connector protocol and health (`FR-007-01`, `FR-007-10`)

`ConnectorSpec` binds `(connector_id, instance_id, kind, connector_version,
scope, stale_after_seconds)`. `ConnectorScope` restricts repositories, path
globs, issue labels, environments, and data classifications. Repository
connectors require non-empty `allowed_path_globs`.

`BaseConnector.resume(max_pages=20, crash_after=None)`:

1. Loads `(instance_id, connector_id)` checkpoint (`version` checked on every
   write).
2. Drains any persisted `in_flight` page suffix before calling `discover`.
3. Persists `in_flight` before ingesting a fetched page; advances `offset` after
   each durable record or rejection commit.
4. Deduplicates unchanged source material via `knowledge_source_dedupe` (covers
   `record_key`, sanitized title/text, minimized payload, `source_version`,
   source object digest, repository, revision, environment, and sorted tags).
5. Writes new/changed source records as `candidate` + `unverified` with full
   `KnowledgeProvenance(source, source_version, connector_version, evidence_ref)`.
   If a prior version was already `verified`, the worker's new candidate version
   does **not** supersede the verified rule; a steward must review it.

`health()` / `collect_ingestion_health(...)` return `ConnectorHealth` with
`status` in `healthy | partial | failed | stale | never_run`, checkpoint version,
in-flight offset, rejected count, lag, and checkpoint age. A successful
empty-source poll persists `last_success_at` and reports `healthy`; `repo://`
object URIs are validated against `allowed_repositories` on all connector kinds.

## 4. Data minimization (`FR-007-02`, `AT-007-02`)

`DataMinimizer(MinimizationPolicy(mode="allowlist" | "redact"))`:

- **Allowlist (default for observability):** keeps only
  `allowed_aggregate_fields`, `allowed_exemplar_fields` (capped at
  `max_exemplars`), and `allowed_link_fields`. Direct `write_record` and
  `write_observation` calls also pass through `DataMinimizer`.
- **Credential & PII stripping:** sensitive keys (`is_sensitive_key`),
  `password`/`token`/`authorization`/`cookie`/`headers`, `key=value` secrets,
  Stripe keys (`sk_live_`/`sk_test_`/`rk_live_`), complete or truncated PEM
  blocks, zero-width-normalized email, SSN, phone, IPv4, JWT, Luhn-valid cards,
  URL userinfo (including `@` and bracketed `[REDACTED]` userinfo), sensitive
  query params, and URL fragments (`#access_token=...`) are removed or replaced
  with `[REDACTED]` on approved links, `source_object.uri`, `content_ref`,
  provenance `source`/`evidence_ref`, observation `source` + audit reasons,
  resolution notes, and embedded URLs; malformed URLs are redacted without
  raising, and `source_objects` are re-sanitized via `sanitize_uri` at assembly.
  `user_id`/`customer_id`/`account_id`/`actor_id` (and `*_user_id`) are
  pseudonymized as `pseudonym:sha256:<16 hex>` in both modes and nested objects.
- **Safe rejection reports:** `RejectedRecordReport` stores `record_key_digest`,
  `payload_sha256`, `reason_code`, category-level `reason_detail`, and sanitized
  `field_paths` (`[SENSITIVE_KEY]` for credential keys). Payloads with no
  surviving approved content, `restricted` classification, or (when
  `reject_on_secret=True`) literal secrets are rejected outright.

## 5. Stewardship RBAC (`FR-007-03..05`, `INV-006`, `INV-012`)

| Action | `agent` / `ingestion_worker` / `consultant` | `knowledge_steward` / `client_owner` |
|---|---|---|
| Write `candidate` (`unverified`, confidence `<= 0.5`, bounded retention) | Allow | Allow |
| Write immutable `ObservationCreate` | Allow | Allow |
| Write `curated` / `episodic` / `consultancy_heuristic` | `403` | Allow |
| Verify / promote candidate to `curated` or `episodic` | `403` | Allow (new version; supersedes all prior versions) |
| Correct verified rule (supersede all prior versions) | `403` | Allow |
| Elevate confidence or change retention | `403` | Allow (new version, audited) |
| Dispute verified rule via `add_link(contradicts)` / resolve | `403` | Allow (note required to resolve) |
| Propose candidate `contradicts` edge (`steward_endorsed=False`) | Allow (never mutates/downgrades verified rules) | Allow |
| Mark `disputed` / `expired`, cross-record `supersedes` | `403` | Allow |
| Author `steward_authored` instructions | `403` | Allow |
| Export / restore | `403` (except consultant export) | Allow |

RBAC is enforced before idempotent replay lookup, `row.document` stays in sync
with `verification_state` on every transition, and resolving an endorsed dispute
restores `verified` once no other steward-endorsed open disputes remain
(unendorsed proposals do not block re-verification). Every write appends a
hash-chained `knowledge_stewardship_audit` row in the same serialized transaction
(in-process write lock + PG `pg_advisory_xact_lock(hashtext(:iid))`).
Cross-instance callers fail closed with `403` on all operations.

## 6. Retrieval and hybrid embeddings (`FR-007-06..08`)

`RetrievalFilter` is applied in SQL before ranking:

- `verification_states` (default `(verified,)`), `valid_from <= as_of` and
  (`valid_to IS NULL OR valid_to > as_of`), `max_classification`.
- `repository` (column, `repo://` URI, or provenance `source`), `source_revision`
  (column, object/content digest, or provenance `source_version`), and
  `repository_revisions` (full set for multi-revision requests). SQL `LIKE`
  patterns escape `%`, `_`, and `\` with `ESCAPE '\'`, and at most the latest
  verified version per `knowledge_id` is returned (aliased `newer_vr` correlated
  `NOT EXISTS`) unless history is requested.
- `environment` (exact or global `NULL`), `task_id` (exact or global `NULL`),
  `task_tags` (subset), `exclude_refs`. `pinned_refs` are checked with the same
  `record_matches_filter` predicate, omitted as
  `pinned_record_filtered:<reason>` on any mismatch, and token-counted with
  their final `[TRUSTED]`/`[UNCERTAIN]` prefix.

Ranking combines:

1. FTS score: PostgreSQL `ts_rank_cd(to_tsvector('english', ...),
   plainto_tsquery('english', ...))`, or SQLite BM25 over an ephemeral in-memory
   FTS5 index (`bm25(fts, 4.0, 1.0)`), or deterministic `LIKE`/token scoring.
2. Exact identifier boost (`+5.0` per matched identifier, `+2.0` in title).
3. Stewardship tie-break (`+0.25` for `verified` `curated`/`episodic`).
4. Optional hybrid (`mode="hybrid"`): `0.6 * norm_fts + 0.4 * max(0, cosine)`,
   requiring an `ApprovedEmbeddingRoute` bound to `caller.instance_id` and
   matching `route_id` / `index_version`. Unconfigured or unapproved routes fail
   closed with `EmbeddingRouteUnavailableError` (no external calls).
5. Deterministic tie-break `(-score, knowledge_id, -version)`.

## 7. ContextBundle assembly and trust (`FR-007-08..10`, `NFR-007-02`)

`ContextAssembler.assemble(caller, ContextAssemblyRequest)`:

- **Trust labels:** an entry is `trusted` only if `verified`, `curated` or
  `episodic`, valid at `as_of`, and not involved in an open contradiction.
  Everything else selected (candidates, disputed records, contradicted rules,
  `consultancy_heuristic`, historical pinned versions) is `uncertain` and listed
  in `AssembledContext.uncertain_record_refs`.
- **Instructions:** `trusted_instructions` contains only `trusted` entries with
  `instruction_trust == steward_authored`. Connector-ingested repository files
  (including `AGENTS.md` or prompt-injection text) are always `untrusted_data`.
- **Contradictions:** open `contradicts` edges scoped to the task/repository or
  selected records emit `ContextContradiction(record_refs=["<id>@<ver>", ...])`;
  only steward-endorsed open disputes downgrade verified rules to `uncertain`.
- **Ingestion health:** non-healthy required/configured connectors emit
  `OmittedContext(scope="connector:<id>", reason="ingestion_<status>:<detail>")`
  and appear in `AssembledContext.ingestion_health`.
- **Budget:** entries are packed in deterministic order until `token_budget`
  (`sum(ceil(utf8_bytes / 4))`) or `max_records` is reached; skipped records emit
  `OmittedContext` with `token_budget_exceeded` / `max_records_exceeded`.
- **Digest & reproducibility:** `context_bundle_to_wire` strips unset non-nullable
  optionals; `context_id` is a deterministic UUID over the canonical unsigned
  bundle, and `bundle_sha256 = canonical_sha256(wire_without_digest)`. Assembling
  twice with unchanged inputs and fixed `as_of` yields byte-identical JSON.
- **Historical explainability:** `explain_historical_bundle` resolves each pinned
  `<id>@<version>` to its preserved row, showing `verification_state_at_assembly`,
  `current_verification_state`, `superseded_by`, original `content_text`, and
  provenance.

## 8. Export and restore (`FR-007-11`, `AT-007-07`)

`KnowledgeExporter.export_directory(caller, instance_id, destination)` writes
`q2-knowledge-export/1` under `QAAS_EXPORT_ROOT` (`manifest.json`, `records.json`,
`links.json`, `observations.json`, `checkpoints.json`, `rejections.json`,
`bundles.json`, `embeddings.json`, `audit.json`, `source_dedupe.json`, and
optional `evidence/`). `KnowledgeRestorer.restore_directory(caller, source)`
requires `knowledge_steward`/`client_owner`, verifies `manifest_sha256` and every
section SHA-256/size/count before writing, validates every row's `instance_id`
via `.get("instance_id")` across all sections (`403` + full rollback on any
foreign or missing `instance_id`, never raw `KeyError`), rejects
cross-instance exports (`403`), restores native evidence via PRD-005
`EvidenceRestorer`, and inserts idempotently in FK-safe order (preserving source
dedupe continuity) while rejecting conflicting rows.

## 9. Telemetry and acceptance evidence

- **Spans:** `qaas.knowledge.connector.sync`, `qaas.knowledge.record.write`,
  `qaas.knowledge.retrieve`, `qaas.knowledge.context.assemble`,
  `qaas.knowledge.export`, `qaas.knowledge.restore`.
- **Metrics:** `qaas.knowledge.ingestion_lag`, `checkpoint_age`,
  `duplicate_suppressions`, `rejected_payloads`, `candidate_aging`,
  `stale_selections`, `context_size`, `authorization_denials`.
- **Acceptance evidence:** `docs/release/at-007-report.json` covers
  `AT-007-01..07` (49 AT cases, 7/7 AT IDs passed, 0 failed, 0 skipped; 61 tests
  in `tests/unit/knowledge`) on real Alembic `0005_knowledge`-migrated FK-enabled
  SQLite with `.evidence`, `.events`, and `.knowledge` sidecars attached.
- **Open holds for issue #8:** live M2 Railway qualification on managed
  PostgreSQL (FTS and optional `pgvector`) and independent QA/security review
  remain required before issue #8 can close.
