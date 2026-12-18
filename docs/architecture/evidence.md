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
4. **Bundle integrity digest:** `bundle_to_wire(bundle)` serializes the canonical `EvidenceBundle` wire form, omitting unset optional `environment` keys (`sandbox_vm_id`, `image_digest`, `region`, `resource_size`, `network_mode`, `node_pool`) while preserving required nullable keys (`data_snapshot`, `ended_at`). `bundle_sha256 = canonical_sha256(wire_without_bundle_sha256)`. Every finalized document is validated against both `contracts/v1/evidence-bundle.json` (JSON Schema Draft 2020-12) and `qaas.contracts.models.EvidenceBundle`, and re-verified on every `get_bundle` read and export/restore.
5. **Artifact digests (`FR-005-03`, `FR-005-09`):** Incoming bytes must match the declared `sha256:<hex>` digest before inspection (`declared_digest`). If active HTML or credentials are sanitized/redacted, the stored immutable object is hashed again (`ArtifactManifest.digest`), while `declared_digest` and the original size/digest are retained in the redacted `EvidenceDefect` audit record so lineage remains explicit.

## 3. Resumable Uploads and Idempotency (`FR-005-03`, `NFR-005-02`)

`ArtifactStorageAdapter` implements the Adapter SPI v1 operations (`start`, `status`, `cancel`, `reconcile`, `health`):

- **Start:** Validates per-artifact size ceilings (`UploadPolicy.per_type_max_bytes` capped by `max_artifact_bytes`) and media-type allowlist before any storage write. Sessions are keyed by `(instance_id, run_id, attempt, shard_id, idempotency_key)`; repeating `start` with the same `request_sha256` returns the original `provider_handle` (`upl_<upload_id>`). Reusing an identity with a different payload/digest raises `UploadConflictError` (`security_signal`, non-retryable).
- **Chunk streaming:** `write_chunk(upload_id, offset, data)` requires contiguous offsets (`offset == bytes_received`). Each chunk is written to an instance-scoped staging key (`staging/<instance>/<run>/<attempt>/<upload_id>/part-NNNNNN-<digest16>`) with its own SHA-256. Part insertion and upload progress (`bytes_received`, `part_count`, `state`, `retry_count`, `updated_at`) are updated **atomically in a single transaction** (`SELECT ... FOR UPDATE` in `SqlAlchemyEvidenceStore.add_upload_part`, lock-protected in `InMemoryEvidenceStore`), avoiding optimistic-version conflicts between part append and progress updates. Retrying a previously committed chunk (lost acknowledgement after interruption) is recognized by `(byte_offset, size_bytes, digest)` and increments `retry_count` in the same transaction without duplicating bytes.
- **Resume:** Clients call `status` to obtain the current state and resume from the committed `bytes_received` offset. Staging parts survive worker/client restarts in the blob backend.
- **Finalize:** Verifies `bytes_received == size_bytes`, streams all parts through a disk-spooled buffer (constant memory) to verify the full SHA-256, runs hostile-content inspection, writes the immutable object atomically to `originals/...` (or `quarantine/...`), inserts one logical `StoredArtifact` keyed by `(instance_id, run_id, attempt, shard_id, artifact_id)`, marks the upload `succeeded`, and deletes all staging parts. Requesting finalization multiple times returns the same artifact and produces exactly one manifest entry and one stored object. New artifacts cannot be finalized after the attempt's bundle is finalized (`EvidenceImmutableError`).
- **Cancel / reconcile:** `cancel` idempotently transitions active uploads to `cancelled` and removes staging parts (already-succeeded uploads remain immutable). `reconcile` resolves `unknown` outcomes by original identity and completes finalization when all expected bytes are present.

## 4. Deterministic Completeness and Qualification (`FR-005-04`, `INV-013`, `NFR-005-01`)

`CompletenessEvaluator` iterates required shards in `(ordinal, shard_id)` order and required artifacts in declared order, producing byte-stable `missing_required` keys and `reasons`:

- Missing or `incomplete` shard terminal result -> `shard:<shard_id>:terminal_result`.
- Missing, unverified, quarantined, wrong media type, oversized, or insufficient count of required artifact -> `artifact:<shard_id>:<artifact_type>` (quarantined artifacts never satisfy required artifacts).

`derive_status` enforces:
- `completeness.complete` is `True` **only** when `missing_required` is empty and the run has ended.
- Any quarantined required artifact or shard -> `quarantined`.
- Otherwise, missing mandatory evidence maps non-passing shard outcomes to their terminal classification and maps an all-green (`passed`) shard set with missing evidence to `incomplete` — **never** `passed`.
- `assert_passing_qualification(bundle)` raises `CompletenessViolationError` unless `status == passed`, `completeness.complete == True`, `missing_required == []`, every shard passed with required artifacts present, and every artifact carries a valid SHA-256 digest. Every missing item is also recorded as an auditable `EvidenceDefect(action=recorded_missing)`.

## 5. Hostile-Artifact Pipeline (`FR-005-05`, `FR-005-09`, `INV-007`)

All uploaded bytes are treated as hostile:

1. **Transport and media bounds:** Declared size/type checked at `start` and again on streamed bytes. `application/octet-stream` is accepted only for signature-sniffed safe payloads; active binaries are always rejected.
2. **Executable and MIME sniffing:** Rejects ELF, PE (`MZ` + `PE\0\0`), Mach-O, Java class, WASM, OLE2 compound documents, and `#!` scripts (`disguised_executable`). Raster (`image/png`, `image/jpeg`, `image/webp`), zip, gzip, and tar signatures must match the declared media type; text formats must be valid UTF-8 without NUL bytes or binary signatures (`mime_mismatch`).
3. **Archive bounds and in-archive credential scanning:** ZIP central directory and streamed decompression, streaming multi-member gzip (`zlib`), and tar headers are checked without extracting to disk:
   - Entry count `<= max_archive_entries` (default 4096).
   - Cumulative uncompressed bytes `<= max_uncompressed_bytes` (default 256 MiB) and per-entry `<= max_single_entry_bytes` (default 128 MiB).
   - Expansion ratio `<= max_expansion_ratio` (default 100x for payloads >= 1 KiB).
   - Nested archive depth `<= max_archive_depth` (default 2); deeper archives are rejected.
   - Encrypted ZIP entries, path traversal (`../`, absolute paths, backslashes, drive letters, NULs), symlinks, hardlinks, and device/FIFO entries are rejected (`archive_bomb` / `archive_traversal`).
   - **Member secret scanning (FR-005-09):** Every regular member `<= max_scan_member_bytes` (default 32 MiB) is inspected recursively. UTF-8 text/JSON/NDJSON/HAR/log/XML/HTML members (including extensionless UTF-8 Playwright trace resources) are scanned with `redact_secrets`: under `secret_action="redact"` (default), credentials are replaced with `[REDACTED]` and the ZIP/TAR/GZIP is deterministically repacked (fixed timestamps/uid/gid/modes), recomputing the stored artifact SHA-256 and size while retaining the original upload digest as `declared_digest`; under `secret_action="quarantine"`, the archive is quarantined. Nested archives are scanned recursively up to `max_archive_depth` and repacked upward if a nested member changes. Raster images with verified magic bytes are allowed; executables inside archives are rejected (`disguised_executable`); binary members containing PEM private-key blocks or high-confidence token patterns are quarantined (`secret_detected`). Any member or nested archive exceeding `max_scan_member_bytes` cannot be safely scanned in memory and is quarantined with an auditable `unscanned_archive_member` defect — archives are never verified with unscanned oversized members. Audit details record only member names, pattern kinds, and archive digests, never raw secrets.
4. **HTML sanitization (`nh3`):** Allows formatting/table/structural tags only. Removes contents of `script`, `style`, `iframe`, `frame`, `object`, `embed`, `applet`, `svg`, `math`, `template`, `noscript`, `portal`, `form` controls; strips all `on*` handlers, `srcdoc`, `style`, `formaction`, `src`/`srcset` (no external tracking/active loads), and non-HTTP(S) URLs. Links receive `rel="noopener noreferrer nofollow"`. Changes emit an `active_content_sanitized` defect.
5. **Credential and data-class controls:** Text/JSON/NDJSON artifacts are scanned for sensitive JSON keys, cloud/GitHub/Slack/Railway/OpenAI/synthetic tokens, JWTs, Bearer/Basic auth, URL passwords, and `key = value` credentials. `secret://`, `vault://`, and `env-ref://` references and non-secret fields (`token_budget`, `max_tokens`) are preserved. Default policy redacts text credentials (`[REDACTED]`); binary private-key blocks, `secret_action="quarantine"`, and forbidden classifications (`confidential`, `restricted` in M0/M1) quarantine the artifact. Audit defects record pattern names and digests only — **never** raw secret values.
6. **Separate artifact origin and safe headers:** `SafetyPolicy.artifact_origin` (e.g. `https://artifacts.<instance>.example`) serves artifact content separately from the control plane. Control-plane reads always force `Content-Disposition: attachment`. Inline preview is honored only when `on_artifact_origin=True` for sanitized HTML/plain text/raster images, always with:
   - `X-Content-Type-Options: nosniff`
   - `Content-Security-Policy: sandbox; default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`
   - `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Referrer-Policy: no-referrer`, `Cache-Control: private, no-store`

## 6. Database Schema for PRD-003 Migration Integration

No `migrations/**` files are created in PRD-005. PRD-003 owns Alembic and should register `qaas.evidence.models.EvidenceBase.metadata` in `migrations/env.py` (`target_metadata` list + `include_schemas=True`) and create the `evidence` PostgreSQL schema in the instance-local evidence database.

All 11 tables use schema `evidence`, prefix `evidence_`, portable `JSON` with PostgreSQL `JSONB` variant, and deterministic constraint names (`NAMING_CONVENTION`). Every identifier and foreign-key column uses `VARCHAR(64)` (`ID_MAX_LENGTH = 64`) so both 26-character ULIDs and 36-character canonical UUIDs (produced by `specs.new_id()` and allowed by `common.json#/$defs/identifier`) are stored without truncation on PostgreSQL. `SqlAlchemyEvidenceStore.upsert_plan` preserves staged `plan["shard_results"]` across plan updates and raises `CrossInstanceAccessError` if `(run_id, attempt)` already exists under a different `instance_id`.

| Table | Primary Key | Notable Columns | Constraints / Indexes |
|---|---|---|---|
| `evidence_runs` | `(run_id, attempt)` | `instance_id`, `run_spec_sha256`, `status`, `plan` (JSONB), `started_at`, `ended_at`, `created_at`, `updated_at` | Index on `instance_id` |
| `evidence_bundles` | `evidence_id` | `instance_id`, `run_id`, `attempt`, `run_spec_sha256`, `status`, `bundle_sha256`, `document` (JSONB), `completeness` (JSONB), `started_at`, `ended_at`, `finalized_at` | Unique `(instance_id, run_id, attempt)`, unique `bundle_sha256`, indexes on `instance_id`, `run_id` |
| `evidence_shards` | `shard_row_id` (bigint identity) | `evidence_id` FK -> `evidence_bundles` (CASCADE), `instance_id`, `run_id`, `shard_id`, `attempt`, `terminal_classification`, `required_artifacts_present`, `previous_attempt_id`, `sandbox_vm_id`, `exit_code`, `runner_identity` | Unique `(evidence_id, shard_id)`, indexes on `evidence_id`, `instance_id` |
| `evidence_artifacts` | `artifact_id` | `instance_id`, `run_id`, `attempt`, `evidence_id` FK -> `evidence_bundles` (RESTRICT, nullable), `shard_id`, `artifact_type`, `uri`, `storage_key`, `filename`, `media_type`, `size_bytes`, `digest`, `declared_digest`, `classification`, `retention`, `status`, `runner_identity`, `sandbox_vm_id`, `quarantine_reason`, `created_at`, `updated_at`, `deleted_at` | Unique `(instance_id, run_id, attempt, shard_id, artifact_id)`, index `(instance_id, status, created_at)`, index on `run_id`, `evidence_id` |
| `evidence_uploads` | `upload_id` | `instance_id`, `run_id`, `attempt`, `shard_id`, `idempotency_key`, `request_sha256`, `artifact_id`, `artifact_type`, `filename`, `media_type`, `expected_size_bytes`, `expected_digest`, `classification`, `retention`, `bytes_received`, `part_count`, `retry_count`, `state`, `provider_handle`, `error` (JSONB), `created_at`, `updated_at` | Unique `(instance_id, run_id, attempt, shard_id, idempotency_key)`, indexes on `instance_id`, `run_id` |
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
- **Audited deletion:** Every evaluation writes an `evidence_retention_events` row (`retained`, `protected_hold`, `protected_proposal`, `pending_deletion`, `deleted`). Expired unprotected artifacts are deleted from object storage first, then marked `deleted` with `deleted_at`. Storage errors transition the artifact to `pending_deletion` and increment `qaas.evidence.deletion.backlog` for retry on the next sweep. Nothing is silently deleted.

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

- **Export:** Verifies every bundle's `bundle_sha256` and streams every artifact while re-checking SHA-256 and size before writing. Quarantined artifacts are excluded unless `include_quarantined=True`. Parent directories are created with mode `0o700` and files/archives with `0o600`.
- **Restore:** Validates `manifest_sha256`, rejects absolute paths, `..`, backslashes, duplicate members, symlinks/hardlinks/devices, and oversized entries; validates every bundle against the v1 JSON Schema + Pydantic and re-checks `bundle_sha256`; verifies every content-addressed object's SHA-256 before and after writing to the target `ArtifactBlobStore`; recreates plans, bundles, artifact bindings, defects, holds, proposal references, and retention history; and finally re-reads every restored bundle through `EvidenceRegistry.get_bundle` to confirm parity.
- **Instance remapping:** Exact restores (`target_instance_id=None`) preserve all identifiers and digests byte-for-byte. Optional handover to a new instance (`target_instance_id=...`) remaps instance IDs in plans, RunSpecs, bundles, and records and recomputes `run_spec_sha256` and `bundle_sha256` consistently (requiring a fresh target store so primary keys do not collide).
- **Export-root confinement (`QAAS_EXPORT_ROOT`, security finding F4 / #37):** Request-supplied `destination` (`POST /v1/evidence/exports`) and `source` (`POST /v1/evidence/restores`) paths are never used as unrestricted filesystem paths:
  - **Configuration:** `EvidenceService(..., export_root=...)` and `build_evidence_router(..., export_root=...)` accept an explicit root; when unset, `EvidenceService` falls back to the `QAAS_EXPORT_ROOT` environment variable (`EXPORT_ROOT_ENV`). An explicit `export_root` passed to `build_evidence_router` overrides the service default for HTTP requests.
  - **Fail closed when unconfigured:** If neither an explicit root nor `QAAS_EXPORT_ROOT` is set — or the configured root does not exist, is inaccessible, or is not a directory — `EvidenceService.export_bundles`, `EvidenceService.restore_export`, and the router endpoints fail closed with `ExportRootNotConfiguredError` (`export_root_not_configured`, `security_signal`, HTTP `403`).
  - **Strict path resolution (`resolve_confined_export_path`):** The root is canonicalized with `Path.resolve(strict=True)`. Relative request paths are anchored beneath the resolved root. Requests are rejected with `ExportIntegrityError` (`export_integrity_failure`, HTTP `403`) if they are empty, contain NUL bytes, backslashes, or `..` traversal segments, name an absolute path lexically outside the root (even if a symlink outside points back inside), or traverse **any** symlink component below the root (including internal links, dangling links, and symlink loops). The final resolved path is re-checked with `is_relative_to(root)`.
  - **Restore existence check:** Restore sources are resolved with `strict=True` inside the root before `is_dir()` / tar dispatch, so missing sources raise `EvidenceNotFoundError` (HTTP `404`) without probing paths outside the root.
  - **Authorization first & path privacy:** `evidence:export` / `evidence:restore` permission checks run **before** root configuration or path validation, so unauthorized callers cannot probe server configuration or paths. Confinement error messages never include resolved server filesystem paths.
  - **Programmatic callers:** Trusted internal callers (e.g. Temporal handover activities) may pass `export_root=` explicitly per call to `EvidenceService.export_bundles` / `restore_export` or to `EvidenceExporter` / `EvidenceRestorer`; the same strict confinement rules apply.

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
| `artifact:write` | `POST /v1/evidence/uploads/start`, `PUT /v1/evidence/uploads/{id}/chunks` |
| `artifact:finalize` | `POST /v1/evidence/uploads/{id}/finalize` |
| `artifact:read` | `GET /v1/evidence/artifacts/{id}` (always `attachment` on control plane) |
| `artifact:quarantine_read` | Required in addition to `artifact:read` to read quarantined artifacts |
| `artifact:retention` | `POST /v1/evidence/holds`, `POST /v1/evidence/retention/run`, explicit deletion |
| `evidence:export` | `POST /v1/evidence/exports` (confined to `QAAS_EXPORT_ROOT` / `export_root`; `403` if unconfigured or escaping) |
| `evidence:restore` | `POST /v1/evidence/restores` (confined to `QAAS_EXPORT_ROOT` / `export_root`; `403` if unconfigured or escaping) |

## 11. Storage and Environment Configuration

`S3StorageConfig.from_env()` reads Railway bucket and standard S3 environment variables:

- Bucket: `RAILWAY_BUCKET_NAME` (fallback `S3_BUCKET`, `AWS_S3_BUCKET`)
- Endpoint: `RAILWAY_BUCKET_ENDPOINT` (fallback `S3_ENDPOINT_URL`, `AWS_ENDPOINT_URL`)
- Credentials: `RAILWAY_BUCKET_ACCESS_KEY_ID` / `RAILWAY_BUCKET_SECRET_ACCESS_KEY` (fallback `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`), wrapped in `pydantic.SecretStr` so diagnostics never leak them
- Region: `RAILWAY_BUCKET_REGION` (fallback `AWS_DEFAULT_REGION`, `AWS_REGION`, default `us-east-1`)
- Addressing & prefix: `S3_PATH_STYLE` (default `true` for Railway S3-compatible buckets), `S3_PREFIX` (default `evidence`)
- **S3 digest semantics:** `put_object` stores full-object SHA-256 in `Metadata.sha256`. `S3BlobStore.head()` reports `BlobInfo.digest` only from `Metadata.sha256` or a `ChecksumSHA256` explicitly marked `ChecksumType == "FULL_OBJECT"`; multipart composite `ChecksumSHA256` values are never misreported as the object SHA-256 (`digest=""` means unverified until streamed via `iter_bytes`, which `verify_artifact_digest`, `read_artifact`, and export always do).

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

`tests/unit/evidence/` contains 59 test functions (71 collected cases) covering `AT-005-01` through `AT-005-05` (multi-shard lineage and retry binding, interrupted/resumed uploads and double finalization, missing-shard/missing-screenshot/quarantined completeness gates, crafted HTML/archive bombs/disguised executables/secret redaction and quarantine, retention/hold/proposal protection, directory and tar export/restore into a fresh store with tamper rejection, `QAAS_EXPORT_ROOT` path/traversal/symlink confinement and fail-closed router behavior, Allure projections, S3 multipart/path-style via `botocore.stub.Stubber`, local FS confinement, SQLAlchemy DDL on PostgreSQL/SQLite dialects, SQL store CRUD, and the authenticated FastAPI router).

**Remaining gate:** Live Railway bucket and PostgreSQL qualification (including Alembic migration generation by PRD-003, bucket provisioning by PRD-002, and sandbox-broker handoff by PRD-004) is pending those PRDs and independent QA/security review (`needs-independent-qa`).
