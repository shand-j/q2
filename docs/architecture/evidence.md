# Evidence Bundles, Artifact Storage, and Run History (PRD-005)

**Status:** M1 preparation complete against canonical contracts v1.1.0 (`fa8c233`); live Railway bucket/PostgreSQL integration and qualification remain gated on PRD-002, PRD-003, and PRD-004.
**Package:** `src/qaas/evidence/`
**Contracts consumed (read-only):** `contracts/v1/evidence-bundle.json`, `contracts/v1/run-spec.json`, `contracts/adapter-spi/v1/artifact-storage-adapter.json`, `contracts/adapter-spi/v1/reporting-adapter.json`
**Invariants:** `INV-007` (all uploaded artifacts are untrusted), `INV-013` (no complete/pass status with missing mandatory shards or artifacts), `INV-015` (export and restore are tested lifecycle operations).

## 1. Component Map

| Module | Responsibility |
|---|---|
| `models.py` | SQLAlchemy 2.0 `EvidenceBase` (`MetaData(schema="evidence")`) and 11 prefixed `evidence_*` tables, lifecycle/audit enums. |
| `specs.py` | Closed Pydantic domain specifications (`RunEvidencePlan`, `ShardRequirement`, `ArtifactRequirement`, `ArtifactUploadSpec`, `StoredArtifact`, `EvidenceDefect`, `EvidenceHold`, `RetentionDecision`). |
| `storage.py` | `ArtifactBlobStore` protocol, confined `LocalFilesystemBlobStore`, and Railway-ready `S3BlobStore` (`boto3`, path-style endpoints, multipart, presigned GET). |
| `uploads.py` | `ResumableUploadManager` (contiguous chunks, staging parts, SHA-256 verification, staging cleanup) and `ArtifactStorageAdapter` SPI v1 facade. |
| `safety.py` | `ArtifactSafetyInspector`: media allowlist, executable/MIME sniffing, zip/gzip/tar bomb & traversal bounds, `nh3` HTML sanitization, credential redaction/quarantine, safe download headers. |
| `completeness.py` | `CompletenessEvaluator` (deterministic required-shard and verified-artifact evaluation) and `assert_passing_qualification`. |
| `store.py` | `EvidenceStore` protocol, concurrency-safe `InMemoryEvidenceStore`, and `SqlAlchemyEvidenceStore` (`AsyncSession` / `asyncpg`). |
| `registry.py` | `EvidenceRegistry`: RunSpec digest binding, shard lineage, immutable bundle finalization, canonical `bundle_sha256`, safe separate-origin reads, holds, and proposal links. |
| `retention.py` | `RetentionEngine` and `RetentionPolicy`: classification/category retention windows, legal/quarantine/proposal hold protection, audited deletion and retry backlog. |
| `export_restore.py` | `EvidenceExporter` and `EvidenceRestorer` for the backend-independent `q2-evidence-export/1` directory or deterministic `.tar` format. |
| `reporting.py` | `AllureViewGenerator` and `ReportingAdapter` SPI v1 producing replaceable Allure 2 per-run views linked to immutable artifacts. |
| `service.py` | `EvidenceService` facade enforcing separate read/write/finalize/retention/export/restore permissions and instance scoping. |
| `router.py` | `build_evidence_router(service, authenticate=...)` FastAPI router factory with injected authentication and `EvidenceRoute` error mapping. |
| `telemetry.py` | OpenTelemetry tracer/meter instruments for lineage, ingest, retries, completeness, rejected content, deletion backlog, and restores. |

## 2. Canonical Lineage and Integrity Digests

1. **RunSpec binding (`FR-005-01`):** `RunEvidencePlan.from_run_spec` computes `run_spec_sha256` via `qaas.contracts.canonical.run_spec_sha256`, normalizing through `RunSpec.canonical_wire_dict()` identically to the PRD-004 TypeScript sandbox broker. `EvidenceRegistry.create_plan` recomputes the digest and rejects mismatches (`DigestMismatchError`) and cross-instance RunSpecs (`CrossInstanceAccessError`).
2. **Environment provenance (`FR-005-02`):** `EvidenceEnvironment` records digest-pinned runner/dependency OCI images, sandbox VM ID, region, resource size, network isolation mode (`ISOLATED` default), egress network policy reference, runtime/browser versions, and synthetic data snapshot digest. `environment.image_digest` must appear in `environment.images`.
3. **Shard attempt lineage:** Every required shard is materialized as a `ShardResult` (`shard_id`, `attempt`, `terminal_classification`, `required_artifacts_present`, `previous_attempt_id`). Retry attempts link to prior attempts without mutating prior finalized bundles.
4. **Bundle integrity digest:** `bundle_to_wire(bundle)` and `finalize_bundle` serialize the canonical `EvidenceBundle` wire form, omitting unset optional `environment` keys (`sandbox_vm_id`, `image_digest`, `region`, `resource_size`, `network_mode`, `node_pool`) while always preserving required nullable keys (`data_snapshot`, including `null`, and `ended_at`). `bundle_sha256 = canonical_sha256(wire_without_bundle_sha256)`. Every finalized document is validated against both `contracts/v1/evidence-bundle.json` (JSON Schema Draft 2020-12) and `qaas.contracts.models.EvidenceBundle` (schema failures surface as typed `EvidenceError(code="bundle_contract_invalid")`, never an unhandled Pydantic `ValidationError`), and re-verified on every `get_bundle` read and export/restore.
5. **Artifact digests (`FR-005-03`, `FR-005-09`):** Incoming bytes must match the declared `sha256:<hex>` digest before inspection (`declared_digest`). If active HTML or credentials are sanitized/redacted, the stored immutable object is hashed again (`ArtifactManifest.digest`), while `declared_digest` and the original size/digest are retained in the redacted `EvidenceDefect` audit record so lineage remains explicit.

## 3. Resumable Uploads and Idempotency (`FR-005-03`, `NFR-005-02`)

`ArtifactStorageAdapter` implements the Adapter SPI v1 operations (`start`, `status`, `cancel`, `reconcile`, `health`):

- **Start:** Validates per-artifact size ceilings (`UploadPolicy.per_type_max_bytes` capped by `max_artifact_bytes`) and media-type allowlist before any storage write. Sessions are keyed by `(instance_id, run_id, attempt, shard_id, idempotency_key)`; repeating `start` with the same `request_sha256` returns the original `provider_handle` (`upl_<upload_id>`). Reusing an identity with a different payload/digest raises `UploadConflictError` (`security_signal`, non-retryable).
- **Chunk streaming:** `write_chunk(upload_id, offset, data)` requires contiguous offsets (`offset == bytes_received`) and enforces `UploadPolicy.max_chunk_bytes` (default 8 MiB) before any staging write; the router also rejects oversized `Content-Length` headers on `PUT /v1/evidence/uploads/{id}/chunks` before buffering the request body (`size_limit_exceeded`, HTTP `413`). Each chunk is written to an instance-scoped staging key (`staging/<instance>/<run>/<attempt>/<upload_id>/part-NNNNNN-<digest16>`) with its own SHA-256. Part insertion and upload progress (`bytes_received`, `part_count`, `state`, `retry_count`, `updated_at`) are updated **atomically in a single transaction** (`SELECT ... FOR UPDATE` in `SqlAlchemyEvidenceStore.add_upload_part`, lock-protected in `InMemoryEvidenceStore`), avoiding optimistic-version conflicts between part append and progress updates. Retrying a previously committed chunk (lost acknowledgement after interruption) is recognized by `(byte_offset, size_bytes, digest)` and increments `retry_count` in the same transaction without duplicating bytes.
- **Resume:** Clients call `status` to obtain the current state and resume from the committed `bytes_received` offset. Staging parts survive worker/client restarts in the blob backend.
- **Finalize and artifact identity:** Verifies `bytes_received == size_bytes`, streams all parts through a disk-spooled buffer to verify the full SHA-256, runs hostile-content inspection, writes the immutable object atomically to `originals/...` (or `quarantine/...`), inserts one logical `StoredArtifact` keyed by `(instance_id, run_id, attempt, shard_id, artifact_id)`, marks the upload `succeeded`, and deletes all staging parts. Sandbox provenance (`runner_identity`, `sandbox_vm_id`) is persisted on `evidence_uploads` and survives SQL reload into `StoredArtifact`. Artifact IDs are globally unique: reusing an `artifact_id` across instances, runs, attempts, shards, media types, filenames, or digests raises `CrossInstanceAccessError` / `UploadConflictError` **before** writing a final blob, so foreign artifacts are never aliased, existing blobs are never clobbered, and failed finalization deletes any newly written blob. Bundle finalization is re-checked inside `put_artifact` under the same lock/transaction, so an upload racing `finalize_bundle` can never leave an unbound artifact on a finalized attempt (`EvidenceImmutableError`). Requesting finalization multiple times returns the same artifact and produces exactly one manifest entry and one stored object.
- **Cancel / reconcile:** `cancel` idempotently transitions active uploads to `cancelled` and removes staging parts (already-succeeded uploads remain immutable). `reconcile` resolves `unknown` outcomes by original identity and completes finalization when all expected bytes are present.

## 4. Deterministic Completeness and Qualification (`FR-005-04`, `INV-013`, `NFR-005-01`)

`CompletenessEvaluator` iterates required shards in `(ordinal, shard_id)` order and required artifacts in declared order, producing byte-stable `missing_required` keys and `reasons`:

- Missing or `incomplete` shard terminal result -> `shard:<shard_id>:terminal_result`.
- Unplanned shard result not declared in the run plan -> `shard:<shard_id>:unplanned` (`record_shard_result` also rejects undeclared shard IDs and `result.attempt != attempt` at ingestion).
- Shard reporting `terminal_classification="passed"` with a non-zero `exit_code` -> `shard:<shard_id>:exit_code` (also rejected at ingestion with `invalid_shard_result`).
- Missing, unverified, quarantined, wrong media type, oversized, or insufficient count of required artifact -> `artifact:<shard_id>:<artifact_type>` (quarantined artifacts never satisfy required artifacts).

`derive_status` enforces:
- `completeness.complete` is `True` **only** when `missing_required` is empty and the run has ended.
- Any quarantined required artifact or shard -> `quarantined`.
- Otherwise, missing mandatory evidence maps non-passing shard outcomes to their terminal classification and maps an all-green (`passed`) shard set with missing evidence to `incomplete` — **never** `passed`.
- `assert_passing_qualification(bundle)` raises `CompletenessViolationError` unless `status == passed`, `completeness.complete == True`, `missing_required == []`, every shard passed with required artifacts present, and every artifact carries a valid SHA-256 digest. Every missing item is also recorded as an auditable `EvidenceDefect(action=recorded_missing)`.

## 5. Hostile-Artifact Pipeline (`FR-005-05`, `FR-005-09`, `INV-007`)

All uploaded bytes are treated as hostile:

1. **Transport and media bounds:** Declared size/type checked at `start` and again on streamed bytes. `application/octet-stream` is accepted only for signature-sniffed safe payloads; active binaries are always rejected.
2. **Executable and MIME sniffing:** Rejects ELF, all `MZ` binaries (both DOS `MZ` headers regardless of whether `e_lfanew` parses to `PE\0\0` and corrupt/out-of-range PE offsets), Mach-O, Java class, WASM, OLE2 compound documents, and `#!` scripts (including UTF-8 BOM-prefixed `#!`) (`disguised_executable`). Raster (`image/png`, `image/jpeg`, `image/webp`), zip, gzip, and tar signatures must match the declared media type; PNG payloads additionally undergo structural validation (8-byte signature, leading 13-byte `IHDR` with valid dimensions/bit-depth/color-type/compression/filter/interlace, per-chunk CRC32, at least one `IDAT`, terminal zero-length `IEND`, and no trailing bytes/polyglot payload). Text formats must be valid UTF-8 without NUL/control bytes or binary signatures (`mime_mismatch`).
3. **Archive bounds and in-archive credential scanning:** ZIP central directory and streamed decompression, streaming multi-member gzip (`zlib`), and tar headers are checked without extracting to disk:
   - Entry count `<= max_archive_entries` (default 4096) enforced for ZIP, TAR, and every member of a multi-member gzip stream.
   - Cumulative uncompressed bytes `<= max_uncompressed_bytes` (default 256 MiB) and per-entry `<= max_single_entry_bytes` (default 128 MiB).
   - Expansion ratio `<= max_expansion_ratio` (default 100x for payloads >= 1 KiB).
   - Nested archive depth `<= max_archive_depth` (default 2); deeper archives are rejected.
   - Encrypted ZIP entries, path traversal (`../`, absolute paths, backslashes, drive letters, NULs), symlinks, hardlinks, and device/FIFO entries are rejected (`archive_bomb` / `archive_traversal`).
   - **Member secret scanning (FR-005-09):** Every regular member `<= max_scan_member_bytes` (default 32 MiB) is inspected recursively. UTF-8 and UTF-16LE/BE (BOM or NUL-pattern detected) text/JSON/NDJSON/HAR/log/XML/HTML members (including extensionless Playwright trace resources) are scanned with `redact_secrets`: under `secret_action="redact"` (default), credentials are replaced with `[REDACTED]` (redacted text members are normalized to UTF-8, recording `source_encoding` when non-UTF-8) and the ZIP/TAR/GZIP is deterministically repacked (fixed timestamps/uid/gid/modes), recomputing the stored artifact SHA-256 and size while retaining the original upload digest as `declared_digest`; under `secret_action="quarantine"`, the archive is quarantined. Nested archives are scanned recursively up to `max_archive_depth` and repacked upward if a nested member changes. Raster images must pass signature/PNG structure checks and are scanned (along with all binary members, including BOM-prefixed binary blobs) for PEM private-key blocks, cloud/GitHub/Slack/Railway/OpenAI/synthetic tokens, JWTs, and Basic auth in both single-byte and UTF-16 encodings; matches quarantine the artifact (`secret_detected`). Any member or nested archive exceeding `max_scan_member_bytes` is quarantined with an auditable `unscanned_archive_member` defect — archives are never verified with unscanned oversized members. Audit details record only redacted member names, pattern kinds, and archive digests, never raw secrets.
4. **HTML sanitization (`nh3`):** Allows formatting/table/structural tags only. Removes contents of `script`, `style`, `iframe`, `frame`, `object`, `embed`, `applet`, `svg`, `math`, `template`, `noscript`, `portal`, `form` controls; strips all `on*` handlers, `srcdoc`, `style`, `formaction`, `src`/`srcset` (no external tracking/active loads), and non-HTTP(S) URLs. Links receive `rel="noopener noreferrer nofollow"`. Changes emit an `active_content_sanitized` defect.
5. **Credential and data-class controls:** Text/JSON/NDJSON artifacts are scanned for sensitive JSON keys (redacting string, numeric, and nested values while preserving booleans, empty strings, and references), cloud/GitHub/Slack/Railway/OpenAI/synthetic tokens, JWTs, Bearer/Basic auth, URL passwords, and `key = value` credentials. `secret://`, `vault://`, and `env-ref://` references and non-secret fields (`token_budget`, `max_tokens`) are preserved. Default policy redacts text credentials (`[REDACTED]`); binary private-key/token patterns, `secret_action="quarantine"`, and forbidden classifications (`confidential`, `restricted` in M0/M1) quarantine the artifact. All exception messages, `EvidenceDefect.detail`, `UploadSession.error`, and router error responses pass through `redact_diagnostic` / `redact_payload`, so audit rows and HTTP errors never contain raw secret values.
6. **Separate artifact origin and safe headers:** `SafetyPolicy.artifact_origin` (e.g. `https://artifacts.<instance>.example`) serves artifact content separately from the control plane. Control-plane reads always force `Content-Disposition: attachment`. Inline preview is honored only when `on_artifact_origin=True` for sanitized HTML/plain text/raster images, always with:
   - `X-Content-Type-Options: nosniff`
   - `Content-Security-Policy: sandbox; default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`
   - `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Referrer-Policy: no-referrer`, `Cache-Control: private, no-store`

## 6. Database Schema for PRD-003 Migration Integration

No `migrations/**` files are created in PRD-005. PRD-003 owns Alembic and should register `qaas.evidence.models.EvidenceBase.metadata` in `src/qaas/deployment/migrations/env.py` (`target_metadata` list + `include_schemas=True`) and create the `evidence` PostgreSQL schema in the instance-local evidence database.

All 11 tables use schema `evidence`, prefix `evidence_`, portable `JSON` with PostgreSQL `JSONB` variant, and deterministic constraint names (`NAMING_CONVENTION`). Every identifier and foreign-key column uses `VARCHAR(64)` (`ID_MAX_LENGTH = 64`) so both 26-character ULIDs and 36-character canonical UUIDs (produced by `specs.new_id()` and allowed by `common.json#/$defs/identifier`) are stored without truncation on PostgreSQL. `SqlAlchemyEvidenceStore.upsert_plan` preserves staged `plan["shard_results"]` across plan updates and raises `CrossInstanceAccessError` if `(run_id, attempt)` already exists under a different `instance_id`.

| Table | Primary Key | Notable Columns | Constraints / Indexes |
|---|---|---|---|
| `evidence_runs` | `(run_id, attempt)` | `instance_id`, `run_spec_sha256`, `status`, `plan` (JSONB), `started_at`, `ended_at`, `created_at`, `updated_at` | Index on `instance_id` |
| `evidence_bundles` | `evidence_id` | `instance_id`, `run_id`, `attempt`, `run_spec_sha256`, `status`, `bundle_sha256`, `document` (JSONB), `completeness` (JSONB), `started_at`, `ended_at`, `finalized_at` | Unique `(instance_id, run_id, attempt)`, unique `bundle_sha256`, indexes on `instance_id`, `run_id` |
| `evidence_shards` | `shard_row_id` (bigint identity) | `evidence_id` FK -> `evidence_bundles` (CASCADE), `instance_id`, `run_id`, `shard_id`, `attempt`, `terminal_classification`, `required_artifacts_present`, `previous_attempt_id`, `sandbox_vm_id`, `exit_code`, `runner_identity` | Unique `(evidence_id, shard_id)`, indexes on `evidence_id`, `instance_id` |
| `evidence_artifacts` | `artifact_id` | `instance_id`, `run_id`, `attempt`, `evidence_id` FK -> `evidence_bundles` (RESTRICT, nullable), `shard_id`, `artifact_type`, `uri`, `storage_key`, `filename`, `media_type`, `size_bytes`, `digest`, `declared_digest`, `classification`, `retention`, `status`, `runner_identity`, `sandbox_vm_id`, `quarantine_reason`, `created_at`, `updated_at`, `deleted_at` | Unique `(instance_id, run_id, attempt, shard_id, artifact_id)`, index `(instance_id, status, created_at)`, index on `run_id`, `evidence_id` |
| `evidence_uploads` | `upload_id` | `instance_id`, `run_id`, `attempt`, `shard_id`, `idempotency_key`, `request_sha256`, `artifact_id`, `artifact_type`, `filename`, `media_type`, `expected_size_bytes`, `expected_digest`, `classification`, `retention`, `runner_identity`, `sandbox_vm_id`, `bytes_received`, `part_count`, `retry_count`, `state`, `provider_handle`, `error` (JSONB), `created_at`, `updated_at` | Unique `(instance_id, run_id, attempt, shard_id, idempotency_key)`, indexes on `instance_id`, `run_id` |
| `evidence_upload_parts` | `part_row_id` (bigint identity) | `upload_id` FK -> `evidence_uploads` (CASCADE), `part_number`, `byte_offset`, `size_bytes`, `digest`, `storage_key`, `created_at` | Unique `(upload_id, part_number)`, index on `upload_id` |
| `evidence_defects` | `defect_id` | `instance_id`, `run_id`, `attempt`, `evidence_id`, `artifact_id`, `shard_id`, `defect_type`, `severity`, `action`, `detail` (JSONB, redacted), `created_at` | Indexes on `instance_id`, `run_id`, `evidence_id`, `artifact_id` |
| `evidence_holds` | `hold_id` | `instance_id`, `scope`, `target_id`, `hold_type`, `reason`, `active`, `created_by`, `created_at`, `released_at`, `released_by` | Index `(instance_id, scope, target_id, active)` |
| `evidence_proposal_refs` | `(proposal_id, evidence_id)` | `instance_id`, `proposal_status`, `updated_at` | FK `evidence_id` -> `evidence_bundles` (RESTRICT), index on `instance_id` |
| `evidence_retention_events` | `event_id` | `instance_id`, `artifact_id`, `action`, `reason`, `policy`, `created_at` | Indexes on `instance_id`, `artifact_id` |
| `evidence_projections` | `projection_id` | `evidence_id` FK -> `evidence_bundles` (CASCADE), `instance_id`, `projection_kind`, `state`, `uri`, `error` (JSONB), `created_at`, `updated_at` | Unique `(evidence_id, projection_kind)`, index on `instance_id` |

**Required Railway/PostgreSQL integration notes for PRD-002/003/004:**
- Railway PostgreSQL role used by the evidence service needs `USAGE`/`CREATE` on schema `evidence` (or migrations run as owner and grant least-privilege `SELECT/INSERT/UPDATE/DELETE` to the runtime role).
- Instance-local bucket provisioning should enable bucket-level encryption and block public access; if S3 Object Lock is desired for WORM retention, the bucket must be created with Object Lock enabled (control-plane holds and proposal-reference checks in `RetentionEngine` are mandatory regardless).
- Temporal activities in PRD-003 should call `EvidenceService` / `ArtifactStorageAdapter` for artifact finalization and bundle finalization rather than writing objects directly.

## 7. Retention, Legal/Quarantine Holds, and Proposal Protection (`FR-005-06`)

- **Window resolution:** Quarantined artifacts use `quarantine_days` (default 30d). Other artifacts parse compact `retention` strings (`12h`, `30d`, `4w`, `1y`), falling back to `classification_days`; category ceilings (`category_max_days`, e.g. video 14d, trace 30d, screenshot/log 60d) cap unbounded media, and `max_days` (365d) caps all classes.
- **Protection precedence:** Active holds (`artifact`, `bundle`, or `run` scope; `legal`, `quarantine`, `security`, `proposal` types) take precedence, followed by references from non-terminal/active/accepted proposals (`draft`, `validated`, `qualified`, `accepted`, `promoted`, `quarantined`). Rejected proposals do not block expiry.
- **Audited deletion and `pending_deletion`:** Every evaluation writes an `evidence_retention_events` row (`retained`, `protected_hold`, `protected_proposal`, `pending_deletion`, `deleted`). Expired unprotected artifacts are deleted from object storage first, then marked `deleted` with `deleted_at`. Storage errors persist `ArtifactStatus.PENDING_DELETION` on the artifact (so it is no longer served as `verified` or counted as verified), increment `qaas.evidence.deletion.backlog`, and are retried on the next sweep; a hold placed while an artifact is `pending_deletion` protects it from retry deletion (`protected_hold`). Nothing is silently deleted.
- **Hold immutability and post-finalization quarantine semantics:** Finalized `EvidenceBundle` documents are immutable historical snapshots and are never rewritten by later holds. `put_hold` is insert-only/idempotent: an existing `hold_id` cannot be overwritten, deactivated, or reactivated outside `release_hold` (conflicting writes raise `EvidenceImmutableError`), and restore never overwrites an existing hold. Placing an artifact-scoped `quarantine` hold on a `verified` artifact transitions its live status to `quarantined` (blocking reads without `artifact:quarantine_read`); when the artifact is already bound to a finalized bundle, a `hold_placed` `EvidenceDefect(action="quarantined")` is recorded against that `evidence_id` with `detail.qualification_revoked=true` so live qualification revocation is auditable without mutating the immutable bundle. Releasing the last active quarantine hold on an artifact restores `verified` **only** when its quarantine was hold-imposed (`quarantine_reason IS NULL`); upload-time safety quarantines (`secret_detected`, `unscanned_archive_member`, `forbidden_classification`) are never lifted by hold release. `verify_artifact_digest` continues to report byte-level SHA-256 integrity even for quarantined objects so forensic/quarantine reads can be verified.

## 8. Portable Export and Restore (`q2-evidence-export/1`, `FR-005-07`, `INV-015`)

Exports are independent of Allure, ReportPortal, Langfuse, and Temporal history. Two equivalent encodings are supported: a directory tree or a deterministic uncompressed `.tar` (`PAX_FORMAT`, sorted entries, `mtime=0`, `uid=gid=0`, mode `0o600`):

```text
manifest.json                 # format="q2-evidence-export/1", bundle/artifact index, counts, manifest_sha256
bundles/<evidence_id>.json    # canonical EvidenceBundle wire JSON
objects/sha256/<hex>          # original immutable bytes, content-addressed by SHA-256
audit/plans.json              # RunEvidencePlan lineage (canonical RunSpec + required shards/artifacts)
audit/artifacts.json          # full StoredArtifact records (including quarantine state)
audit/defects.json            # redacted hostile-content and missing-evidence events
audit/holds.json              # active and released holds
audit/proposals.json          # proposal-to-bundle references and statuses
audit/retention.json          # retention decision history
```

- **Export:** Verifies every bundle's `bundle_sha256` and streams every artifact while re-checking SHA-256 and size before writing. Quarantined artifacts are excluded unless `include_quarantined=True`. Directory creation and file commits are anchored to an opened root directory FD (`os.open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)`) with `dir_fd`-relative `O_NOFOLLOW` directory walks, `O_EXCL | O_NOFOLLOW` temporary files, `os.fchmod(0o600)`, root/device-inode `samestat` re-verification, and `os.replace(..., src_dir_fd=..., dst_dir_fd=...)`, closing check-to-write TOCTOU symlink-swap windows. Parent directories use mode `0o700` and files/archives `0o600`.
- **Restore validation, atomicity, and verification:** Validates `manifest_sha256`; validates every manifest bundle `path` (`bundles/...`) and artifact `object_path` (`objects/sha256/...`) with `_safe_relative_path` (rejecting absolute paths, `..`, `.`/empty segments, backslashes, NULs, and unexpected prefixes); rejects duplicate members, symlinks, hardlinks (`st_nlink > 1` on directory inputs), devices, FIFOs (opened with `O_NONBLOCK` + `fstat` regular-file check so restore never blocks the event loop), and oversized entries; and reads every directory file via `dir_fd`-anchored `openat`/`O_NOFOLLOW`. All bundles (v1 JSON Schema + Pydantic + canonical `bundle_sha256`), artifacts, audit records, cross-record identities, and existing-hold compatibility are pre-validated **before** any target mutation. Restore never overwrites or deactivates an existing hold (`ExportIntegrityError` / `EvidenceImmutableError`). Blobs are written first and re-verified by streaming SHA-256 from the target `ArtifactBlobStore` *after* writing; only then are plans, artifact rows, bundles + artifact bindings (atomic in `save_bundle`), defects, holds, proposal references, and retention history persisted, followed by a `registry.get_bundle` parity check. On any failure, newly created blobs are deleted and newly inserted rows are removed via `store.rollback_restore`. Exact same-store idempotent restore is supported; cross-instance handover requires a fresh target scope so primary keys do not collide.
- **Caller instance binding and remapping:** `EvidenceService.restore_export(..., instance_id=...)` and `POST /v1/evidence/restores` bind restores to the authenticated `Principal.instance_id`. A `target_instance_id` differing from the caller's instance is rejected (`CrossInstanceAccessError`, HTTP `403`); when `target_instance_id` is omitted (`None`), `manifest.instance_id` must equal the caller's instance. Exact restores (`target_instance_id=None`) preserve all identifiers and digests byte-for-byte. Explicit remapping into the caller's own instance (`target_instance_id=<caller_instance_id>`) remaps instance IDs in plans, RunSpecs, bundles, and records and recomputes `run_spec_sha256` and `bundle_sha256` consistently. Direct `EvidenceRestorer` calls without `caller_instance_id` are reserved for trusted internal handover tooling.
- **Export-root confinement (`QAAS_EXPORT_ROOT`, security finding F4 / #37):** Request-supplied `destination` (`POST /v1/evidence/exports`) and `source` (`POST /v1/evidence/restores`) paths are never used as unrestricted filesystem paths:
  - **Configuration:** `EvidenceService(..., export_root=...)`, `EvidenceExporter(..., export_root=...)`, `EvidenceRestorer(..., export_root=...)`, and `build_evidence_router(..., export_root=...)` accept an explicit root; when unset, all four fall back to the `QAAS_EXPORT_ROOT` environment variable (`resolve_export_root` / `EXPORT_ROOT_ENV`). An explicit `export_root` passed to `build_evidence_router` overrides the service default for HTTP requests.
  - **Fail closed when unconfigured:** If neither an explicit root nor `QAAS_EXPORT_ROOT` is set — or the configured root does not exist, is inaccessible, or is not a directory — `EvidenceService.export_bundles`, `EvidenceService.restore_export`, direct `EvidenceExporter` / `EvidenceRestorer` operations, and the router endpoints fail closed with `ExportRootNotConfiguredError` (`export_root_not_configured`, `security_signal`, HTTP `403`).
  - **Strict path resolution (`resolve_confined_export_path`):** The root is canonicalized with `Path.resolve(strict=True)`. Relative request paths are anchored beneath the resolved root. Requests are rejected with `ExportIntegrityError` (`export_integrity_failure`, HTTP `403`) if they are empty, contain NUL bytes, backslashes, or `..` traversal segments, name an absolute path lexically outside the root (even if a symlink outside points back inside), or traverse **any** symlink component below the root (including internal links, dangling links, and symlink loops). The final resolved path is re-checked with `is_relative_to(root)`.
  - **Restore existence check:** Restore sources are resolved with `strict=True` inside the root before `is_dir()` / tar dispatch, so missing sources raise `EvidenceNotFoundError` (HTTP `404`) without probing paths outside the root.
  - **Authorization first & path privacy:** `evidence:export` / `evidence:restore` permission checks run **before** root configuration or path validation, so unauthorized callers cannot probe server configuration or paths. Confinement and restore read error messages never include resolved server filesystem paths.
  - **Programmatic callers:** Trusted internal callers (e.g. Temporal handover activities) may pass `export_root=` explicitly per call to `EvidenceService.export_bundles` / `restore_export` or to `EvidenceExporter` / `EvidenceRestorer`; the same strict confinement rules apply. `EvidenceService.create_plan` and `EvidenceRegistry.create_plan` also accept an explicit `instance_id=` check for direct Temporal callers, matching `start_upload` and `record_shard_result`.

## 9. Replaceable Allure Per-Run Views (`FR-005-08`)

`ReportingAdapter` implements the Reporting SPI v1 (`start`, `status`, `cancel`, `reconcile`, `health`):

- `projection_kind="allure"` generates Allure 2 `allure-results/<uuid>-result.json` (parsed from verified JUnit XML when present, bounded to 5000 cases with DTD/entity declarations forbidden; otherwise one result per shard), `*-container.json` (whose `children` list contains only that shard's result UUIDs), `environment.properties`, `categories.json`, and a script-free `index.html` summary with a strict CSP meta tag.
- Every Allure result carries `run_spec_sha256`, `bundle_sha256`, and `evidence_id` parameters plus `links` to immutable artifact URLs on the separate artifact origin. Shards/runs with missing mandatory evidence are projected as `broken`, never `passed`.
- Projections are stored under `projections/<evidence_id>/allure/` and tracked in `evidence_projections`; they never mutate original evidence and can be deleted and regenerated at will.
- `projection_kind="reportportal"` returns a classified non-retryable `reportportal_not_configured` failure in M1 (optional cross-run projection is disabled by default).

## 10. API Router and Permission Separation

PRD-003 mounts the router without modifying `src/qaas/evidence/`:

```python
from qaas.evidence.router import Principal, build_evidence_router
from qaas.evidence.service import EvidenceService

evidence_service = EvidenceService(store, blobs, export_root="/var/lib/qaas/exports")
app.include_router(
    build_evidence_router(evidence_service, authenticate=authenticate_request)
)
```

`authenticate(request) -> Principal` returns the caller's `subject`, authoritative `instance_id`, and `permissions`. Client-supplied instance IDs are always checked against `Principal.instance_id`.

| Permission | Endpoints / Operations |
|---|---|
| `evidence:write` | `POST /v1/evidence/plans`, `POST /v1/evidence/plans/{run_id}/{attempt}/shards` |
| `evidence:finalize` | `POST /v1/evidence/plans/{run_id}/{attempt}/finalize` |
| `evidence:read` | `GET /v1/evidence/bundles/{id}`, `POST /v1/evidence/bundles/{id}/allure` |
| `artifact:write` | `POST /v1/evidence/uploads/start`, `PUT /v1/evidence/uploads/{id}/chunks` (8 MiB chunk cap; `413` above) |
| `artifact:finalize` | `POST /v1/evidence/uploads/{id}/finalize` |
| `artifact:read` | `GET /v1/evidence/artifacts/{id}` (always `attachment` on control plane) |
| `artifact:quarantine_read` | Required in addition to `artifact:read` to read quarantined artifacts |
| `artifact:retention` | `POST /v1/evidence/holds`, `POST /v1/evidence/retention/run`, explicit deletion |
| `evidence:export` | `POST /v1/evidence/exports` (confined to `QAAS_EXPORT_ROOT` / `export_root`; `403` if unconfigured or escaping) |
| `evidence:restore` | `POST /v1/evidence/restores` (bound to `Principal.instance_id`, confined to `QAAS_EXPORT_ROOT` / `export_root`; `403` if cross-instance, unconfigured, or escaping) |

## 11. Storage and Environment Configuration

`S3StorageConfig.from_env()` reads Railway bucket and standard S3 environment variables:

- Bucket: `RAILWAY_BUCKET_NAME` (fallback `S3_BUCKET`, `AWS_S3_BUCKET`)
- Endpoint: `RAILWAY_BUCKET_ENDPOINT` (fallback `S3_ENDPOINT_URL`, `AWS_ENDPOINT_URL`)
- Credentials: `RAILWAY_BUCKET_ACCESS_KEY_ID` / `RAILWAY_BUCKET_SECRET_ACCESS_KEY` (fallback `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`), wrapped in `pydantic.SecretStr` so diagnostics never leak them
- Region: `RAILWAY_BUCKET_REGION` (fallback `AWS_DEFAULT_REGION`, `AWS_REGION`, default `us-east-1`)
- Addressing & prefix: `S3_PATH_STYLE` (default `true` for Railway S3-compatible buckets), `S3_PREFIX` (default `evidence`)
- **S3 digest semantics:** `put_object` stores full-object SHA-256 in `Metadata.sha256`. `S3BlobStore.head()` reports `BlobInfo.digest` only from `Metadata.sha256` or a `ChecksumSHA256` explicitly marked `ChecksumType == "FULL_OBJECT"`; multipart composite `ChecksumSHA256` values are never misreported as the object SHA-256 (`digest=""` means unverified until streamed via `iter_bytes`, which `verify_artifact_digest`, `read_artifact`, and export always do).
- **S3 encryption & download URLs:** When `S3StorageConfig.server_side_encryption` is set, both `put_object` and multipart `create_multipart_upload` pass `ServerSideEncryption`. `S3BlobStore.download_url` sanitizes `filename` via `sanitize_filename` and strips unsafe characters from `ResponseContentType` before signing `ResponseContentDisposition`/`ResponseContentType`, preventing header-parameter injection in presigned URLs.

Filesystem export and restore (`EvidenceService` and `build_evidence_router`) are confined to `QAAS_EXPORT_ROOT` (or an explicit `export_root=` argument, which takes precedence). The directory must already exist and be a directory; leaving `QAAS_EXPORT_ROOT` unset disables `/v1/evidence/exports` and `/v1/evidence/restores` (HTTP `403`, `export_root_not_configured`). Operators should provision the root with mode `0o700` on an instance-local volume separate from blob storage.

## 12. OpenTelemetry Telemetry

- **Spans:** `evidence.upload.start`, `evidence.upload.finalize`, `evidence.shard.record`, `evidence.bundle.finalize`, `evidence.retention.evaluate`, `evidence.export.restore`, `evidence.reporting.allure`, carrying `qaas.instance_id`, `qaas.run_id`, `qaas.attempt`, `qaas.shard_id`, `qaas.artifact_id`, `qaas.evidence_id`, and `qaas.digest` (never payload content or secrets).
- **Metrics:** `qaas.evidence.artifacts.ingested`, `qaas.evidence.artifacts.rejected`, `qaas.evidence.upload.retries`, `qaas.evidence.completeness.decisions`, `qaas.evidence.retention.actions`, `qaas.evidence.deletion.backlog`, `qaas.evidence.broken_links`, `qaas.evidence.ingest.duration`, `qaas.evidence.restore.operations`.

## 13. Verification and Acceptance Evidence

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest tests/unit/evidence --no-cov --at-report=docs/release/at-005-report.json
uv run pytest --cov=qaas --cov-fail-under=80
npm test
uv run python scripts/contracts/validate_fixtures.py
```

`tests/unit/evidence/` contains 88 test functions (124 collected cases) covering `AT-005-01` through `AT-005-05` (multi-shard lineage and retry binding, nullable `data_snapshot` contract parity, interrupted/resumed uploads and double finalization, missing-shard/missing-screenshot/quarantined/unplanned-shard/non-zero-exit completeness gates, crafted HTML/archive bombs/multi-member gzip limits/DOS-MZ and fake-PNG spoofing/UTF-16 and raster-appended secret redaction and quarantine/audit diagnostic redaction, retention/hold/proposal protection and `pending_deletion` persistence, directory and tar export/restore into a fresh store with tamper rejection, `QAAS_EXPORT_ROOT` path/traversal/symlink/hardlink/FIFO confinement, dir-FD TOCTOU anchoring, caller-instance restore binding, active legal-hold protection, post-write digest verification and rollback, Allure projections, S3 multipart SSE/path-style and presigned filename sanitization via `botocore.stub.Stubber`, local FS confinement, SQLAlchemy DDL on PostgreSQL/SQLite dialects, real async-SQLite upload provenance and atomic bundle binding/collision rollback, and the authenticated FastAPI router).

**Remaining gate:** Live Railway bucket and PostgreSQL qualification (including Alembic migration generation by PRD-003, bucket provisioning by PRD-002, and sandbox-broker handoff by PRD-004) is pending those PRDs and independent QA/security review (`needs-independent-qa`).
