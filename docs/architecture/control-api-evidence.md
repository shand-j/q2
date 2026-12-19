# Control API Evidence Runtime and `/v1/evidence` Mount (M1)

This document describes the M1 evidence runtime wiring owned by the control API
and Temporal workflow worker, the broker bridge handoff for staged artifacts,
and the role-to-permission mapping used when mounting PRD-005's evidence router.

## 1. Environment switch (`QAAS_EVIDENCE_MODE`)

| Value | Meaning |
| --- | --- |
| unset, empty, or `disabled` (case-insensitive, trimmed) | Default. Existing orchestration behavior is preserved. `EvidenceService` is not auto-constructed and `/v1/evidence` is only mounted if an `evidence_service` is explicitly injected (DI tests). `/healthz` reports `"evidence_mode": "disabled"`. |
| `required` (case-insensitive, trimmed) | Production PRD-005 mode on both `control-api` and `workflow-worker`. `/healthz` reports `"evidence_mode": "required"`. `EvidenceService` uses `SqlAlchemyEvidenceStore` on `settings.database_url` (database `qaas_app`, PostgreSQL schema `evidence`) and `S3BlobStore` backed by the instance S3 bucket. |
| anything else | Rejected at `load_runtime_settings` with `ConfigValidationError` (worker CLI exits 2 via `worker.main`). |

### Required S3 and export root configuration

`S3StorageConfig.from_env` reads (Railway bucket variables first, AWS aliases
second): bucket (`RAILWAY_BUCKET_NAME` / `S3_BUCKET` / `AWS_S3_BUCKET`), endpoint
(`RAILWAY_BUCKET_ENDPOINT` / `S3_ENDPOINT_URL` / `AWS_ENDPOINT_URL`), region
(`RAILWAY_BUCKET_REGION` / `AWS_DEFAULT_REGION` / `AWS_REGION`, default `us-east-1`),
access key (`RAILWAY_BUCKET_ACCESS_KEY_ID` / `AWS_ACCESS_KEY_ID`), and secret key
(`RAILWAY_BUCKET_SECRET_ACCESS_KEY` / `AWS_SECRET_ACCESS_KEY`).

In `required` mode, startup fails closed with `ConfigValidationError` before
opening Temporal connections if bucket, endpoint, access key, or secret key is
missing, if the endpoint is not `http(s)://`, or if the endpoint points at an
instance metadata host (`169.254.169.254`, `metadata.google.internal`, etc.).

`S3BlobStore` receives an explicitly constructed `boto3` client built from a
`boto3.Session` given explicit `aws_access_key_id` / `aws_secret_access_key`
(never ambient IMDS credential resolution) with `s3v4` signing, path-style
addressing (configurable via `S3_PATH_STYLE`), and configured timeouts/retries.
Constructing the evidence runtime performs **zero network or IMDS calls**.

### Database ownership and DDL

- Evidence tables live in PostgreSQL schema `evidence` on the same logical
  database as `settings.database_url` (`qaas_app`). Application code **never**
  runs `metadata.create_all` and never opens a separate `qaas_evidence` DB.
- Alembic migration `0003_evidence` (owned by the migrations track) creates and
  drops the schema and 11 tables in `preDeploy`.
- Control API and worker reuse their application `AsyncEngine` for
  `SqlAlchemyEvidenceStore(async_sessionmaker(engine, expire_on_commit=False))`.
  Disposal is done once by the existing API lifespan / worker shutdown path;
  caller-injected shared engines and caller-supplied `service.evidence_runtime`
  instances are never disposed by `create_app_from_env` (tracked via explicit
  runtime-creation ownership), and `EvidenceRuntime.aclose()` is idempotent.
- The worker builds `TemporalOrchestrationService` before connecting to Temporal
  so `build_orchestration_service` wires the recorder to the **same**
  `HttpBrokerEffectProvider` instance used by activities (no duplicate broker
  HTTP connection pool). Any recorder-owned broker HTTP client (created only if
  no broker bridge exists in the environment) is closed by
  `EvidenceRuntime.aclose()` on shutdown.

### `QAAS_EXPORT_ROOT`

If set, `build_evidence_runtime` creates the directory with
`mkdir(parents=True, exist_ok=True, mode=0o700)` and passes it consistently to
`EvidenceService` and `build_evidence_router`. If unset, `export_root` is `None`:
`POST /v1/evidence/exports` and `POST /v1/evidence/restores` fail closed with
HTTP 403 (`export_root_not_configured` for callers holding export/restore
permissions; permission-denied 403 otherwise).

## 2. Evidence API mounting and authentication

`build_evidence_router` already sets `prefix="/v1/evidence"`, so `main.py` mounts
it with `app.include_router(router)` (adding another `prefix="/v1/evidence"`
would wrongly produce `/v1/evidence/v1/evidence/...`). Routes live at:

- `POST /v1/evidence/plans`, `POST /v1/evidence/plans/{run_id}/{attempt}/shards`,
  `POST /v1/evidence/plans/{run_id}/{attempt}/finalize`
- `POST /v1/evidence/uploads/start`, `PUT /v1/evidence/uploads/{upload_id}/chunks`,
  `POST /v1/evidence/uploads/{upload_id}/finalize`
- `GET /v1/evidence/bundles/{evidence_id}`, `POST /v1/evidence/bundles/{evidence_id}/allure`
- `GET /v1/evidence/artifacts/{artifact_id}`
- `POST /v1/evidence/holds`, `POST /v1/evidence/retention/run`
- `POST /v1/evidence/exports`, `POST /v1/evidence/restores`

Authentication adapts the orchestration `Authenticator` (the injected DI
authenticator in `create_app` / `create_app_from_env`, or `load_authenticator`
from `env-ref://` HMAC key) to the evidence router:

1. Calls `await authenticator.authenticate(request.headers.get("authorization"))`.
2. Orchestration `UnauthenticatedError` becomes HTTP **401** (`{"detail": "unauthenticated"}`)
   — raised as FastAPI `HTTPException`, which `EvidenceRoute` passes through to
   Starlette's HTTP exception handler (not turned into 500).
3. Token instance mismatch (`HmacBearerAuthenticator` `CrossInstanceAccessError`
   or `caller.instance_id != settings.instance_id`) raises evidence
   `CrossInstanceAccessError` mapped by `EvidenceRoute` to HTTP **403**.
   `Principal.instance_id` is always `caller.instance_id` from the verified
   token, never from body/query. Cross-instance plan bodies, restore
   `target_instance_id`, or foreign bundles fail with 403/404 per router/store
   semantics and never leak cross-instance records.

## 3. Role-to-permission mapping (least privilege, fail-closed allowlist)

The only role strings defined by `governance/action-matrix.yaml` and
`src/qaas/orchestration/api.py` are `consultant_launcher`, `policy_service`,
`temporal_worker`, `sandbox_broker`, `sandbox_runner`, `acceptance_service`,
`human_reviewer`, `knowledge_steward`, and `proposal_agent`. The generic strings
`admin`, `operator`, and `viewer` appear in neither file.

| Tier | Roles | Granted evidence permissions |
| --- | --- | --- |
| Read-only | `viewer` (read alias), `human_reviewer`, `consultant_launcher` | `evidence:read`, `artifact:read` |
| Bundle-read only | `policy_service` | `evidence:read` (no raw artifact byte download) |
| Internal worker authoring | `temporal_worker` | Read-only permissions + `evidence:write` (plan create / shard result), `artifact:write` (upload start / chunk), `artifact:finalize` (upload finalize), `evidence:finalize` (bundle finalize) |
| Denied (fail closed) | `admin`, `operator`, `sandbox_broker`, `sandbox_runner`, `acceptance_service`, `knowledge_steward`, `proposal_agent`, any unrecognized string | None (`frozenset()` -> every evidence endpoint returns HTTP 403) |

Rationale and safety properties:

- `artifact:read` is the permission `registry.read_artifact` checks for artifact
  downloads (`GET /artifacts/{artifact_id}`). Quarantined artifact reads
  additionally require `artifact:quarantine_read`, which is **not** granted to
  any role.
- **Human roles cannot author evidence over HTTP.** `consultant_launcher` starts
  and reads runs (`run.start_deterministic`, `_READ_ROLES`) and `human_reviewer`
  approves runs (`_APPROVE_ROLES`); neither holds `artifact.upload` in
  `action-matrix.yaml` (`allowed_roles: ["sandbox_runner", "temporal_worker"]`).
  Granting plan/upload/finalize permissions to human callers would let a token
  forge a zero-artifact `passed` bundle for a nonexistent `run_id` (frozen
  `EvidenceService` trusts `PLAN_PERMISSION`/`FINALIZE_PERMISSION` callers).
- **Only `temporal_worker` authors evidence over HTTP**, matching
  `artifact.upload` in `action-matrix.yaml`. `sandbox_runner` receives no
  control-plane HTTP upload permission because its matrix `artifact.upload`
  grant is a destination-scoped short-lived S3 URL inside the VM, not the
  control-plane API.
- `policy_service` holds only `egress.approve_destination` in the matrix; it gets
  `evidence:read` for bundle metadata review but no raw artifact download.
- **No role receives `artifact:retention` (which also gates `/holds`),
  `evidence:export`, or `evidence:restore` by default.** The matrix defines no
  retention/export/restore action IDs, and `admin` holds zero privileges in
  `orchestration/api.py` or `action-matrix.yaml`. Per the wave-1 contract, those
  permissions may only be granted if the policy role matrix explicitly grants
  them; until then `admin` and all other roles fail closed with HTTP 403.
  `EvidenceService` itself still fails closed with `export_root_not_configured`
  when `QAAS_EXPORT_ROOT` is unset for any future explicitly authorized caller.
- Multiple roles union their permissions. Adding unknown roles never adds
  permissions.

## 4. Temporal activity evidence recorder (`EvidenceRunRecorder`)

All evidence side effects run **inside Temporal activities** (`provision_shard`,
`execute_shard`, `finalize_run`) via an optional `evidence_recorder` on
`ActivityDeps` (`None` when `QAAS_EVIDENCE_MODE` is `disabled`). Workflow code in
`temporal_workflows.py` never imports or calls boto3, asyncpg, SQLAlchemy, or
httpx and never touches evidence objects directly. The worker activity handler
list (`orchestration_activity_handlers`, 13 handlers) is unchanged, so existing
test workers and `worker.py` registrations stay compatible.

- **Plan (`ensure_plan`)**: created idempotently in `provision_shard` (before
  sandbox side effects) and defensively on demand. Uses canonical `run_spec`
  wire dict and `run_spec_sha256` verified equal to durable `run.input_digest`.
  `shard_id`s and 1-based ordinals (`1..total`) use `shard_identity_parts` with
  the exact `total` passed to `provision_shard` and the broker-resolved signed
  profile digest (from `/v1/profiles` when `execution_profile.sha256` omitted).
  Each profile `required_evidence` kind becomes an `ArtifactRequirement` with
  `media_types=["application/json", "application/xml", "application/zip", "text/plain"]`,
  `min_count=1`, `max_size_bytes=min(BROKER_ARTIFACT_MAX_BYTES, 64 MiB)` (default
  cap 64 MiB), `required=True`. Missing/empty `required_evidence` fails closed
  with non-retryable `EvidencePlanConfigError` — vacuous pass is impossible.
- **Runner environment image**: real broker profile images use tagged digest
  pins (`python:3.11-slim-bookworm@sha256:...`,
  `mcr.microsoft.com/playwright/python:v1.49.0-noble@sha256:...`,
  `grafana/k6:0.55.0@sha256:...`). `_pinned_image_ref` strips the mutable tag
  while preserving the exact `@sha256:<64 lowercase hex>` digest and normalizes
  Docker Hub prefixes (`docker.io/library/python@sha256:...`,
  `docker.io/grafana/k6@sha256:...`) to satisfy the canonical `pinnedImage`
  pattern. The broker profile image digest must equal
  `RunSpec.runner_image_digest` (matching broker policy); mismatch fails closed
  with `EvidencePlanConfigError` (`security_signal`). `environment.image_digest`
  and `environment.images[0]` are always the runner image — never a dependency
  sidecar — and `dependencies=[]` is valid.
- **Broker parameters & REST attempts**: `HttpBrokerEffectProvider` validates
  parameter maps strictly (at most 64 bounded `str|int|float|bool` primitives
  per shard; invalid keys/values fail non-retryably with `invalid_shard_parameters`
  before dispatch rather than silently falling back to default SPI parameters).
  Parameterized `POST /v1/executions` requests include top-level `"attempt"`
  matching `identity.attempt` so linked attempts >=2 pass broker validation.
  REST `422 VALIDATION_FAILED` responses map to `malformed_response` (or
  `missing_context` when a prior attempt is required), never `product_failure`.
- **Per-shard ingestion**: broker staged bytes are persisted on broker durable
  storage before VM destruction, so uploads run after shard completion without
  holding VMs open (VM teardown confirmation via `provenance.destroyed` is
  unchanged). `execute_shard` passes the exact broker `execution_id` explicitly.
  The recorder reads `GET /v1/executions/{id}` **and**
  `GET /v1/executions/{id}/shards` from broker ground truth, selects the
  current/last attempt record, matches the orchestration shard via canonical
  `shard_key`/`ordinal`/`shard_id` (rejecting duplicate or unplanned shard
  entries), and downloads staged entries via
  `HttpBrokerEffectProvider.fetch_staged_artifact` (bearer auth, strict bounded
  `/v1/executions/{id}/artifacts/{hex}` path allowlist with `[A-Za-z0-9_-]{1,128}`
  execution IDs, finite positive timeout, typed input errors, `from None`
  transport errors so `traceback.format_exception` never leaks bearer tokens,
  `follow_redirects=False`, HTTP 200 check, `Content-Length` equality when
  present, immediate stop on byte overrun, exact byte-count equality, and
  SHA-256 equality against `staged_sha256` — unverified bytes are never uploaded).
- **Upload path**: `EvidenceService.start_upload` -> `write_chunk` (contiguous
  offsets, chunks `min(4 MiB, policy.max_chunk_bytes)`) -> `finalize_upload`
  (runs `ArtifactSafetyInspector` scanning/quarantine/redaction and SHA-256
  verification). No code inserts `VERIFIED` rows directly or manually binds
  artifacts. `ArtifactUploadSpec` fields: `artifact_id` is a deterministic UUID
  (`Identifier` pattern is UUID/ULID-only) derived from canonical upload
  identity with a 12-hex `staged_sha256` digest suffix; `digest` is normalized
  `staged_sha256`, `size_bytes` is `staged_size_bytes`, `artifact_type` is
  `evidence_kind`, `media_type` is manifest `media_type`, `classification` is
  `internal`, `sandbox_vm_id` is the real Railway VM id (`provenance.sandbox_id`
  or attempt `sandbox_id`, never blank or an `exec_` handle), `runner_identity`
  is `uid:<runner_uid>` or `"qaas-runner"`. Deterministic `idempotency_key` and
  `canonical_sha256(payload)` `request_sha256` make Temporal activity retries
  converge to the same `upload_id` and `StoredArtifact`.
- **Shard result & egress/VM pass gates**: `record_shard_result` is called at
  most once per planned shard per attempt (skips already-recorded shards after a
  live quarantine recheck and skips mutation once the attempt bundle is
  finalized). Evidence pass requires ALL of:
  - broker shard `outcome == "passed"`, `state == "passed"`, `exit_code == 0`,
    not timed out, and no `missing_evidence`;
  - a real Railway `sandbox_vm_id` (non-blank, non-`exec_`) consistent across
    `attempt.sandbox_id` and `provenance.sandbox_id` when both are present;
  - `egress_denials == 0` (valid non-negative integer, identical on both
    `GET /v1/executions/{id}` and `GET /v1/executions/{id}/shards`) and no
    `security_signal`/`quarantined` classification — even when SPI
    `/execution/status` reports `succeeded` or raw attempt `outcome` is
    `passed` (e.g. `egress_denials=8` quarantines and blocks `PROPOSED`);
  - terminal execution/shard `complete is not False` (when the execution is
    terminal), unique `1..total` broker shard ordinals/keys, all required kinds
    satisfied by `VERIFIED` matching artifacts, no required-kind `truncated`,
    no quarantined upload, and zero download/upload problems.
  Otherwise `terminal_classification` is a truthful non-pass `ShardStatus` and
  `exit_code` is non-zero. `execute_shard` only marks a shard `PASSED` when the
  recorder confirms `complete=True`.
- **Bundle finalize**: runs after the ledger `ARTIFACT_FINALIZE` effect (for
  already-terminal runs such as `QUARANTINED` or `force_terminal` settlement it
  persists the evidence bundle without invoking `provider.finalize_artifacts`,
  preserving quarantine semantics). Any planned shard not yet recorded is
  ingested from broker ground truth or given a non-pass `ShardExecutionResult`
  fallback so every planned shard is represented. If profile/plan resolution
  failed for a non-security reason before a plan existed, a strictly non-pass
  fallback plan (requiring an unsatisfiable `unresolved_plan_evidence` kind) is
  persisted so terminal runs in `required` mode still produce an
  `EvidenceBundle`; security/digest mismatches never write fallback plans.
  `requested_status` is precomputed through `CompletenessEvaluator.derive_status`
  so `service.finalize_run` requests `passed` only when evidence and all
  orchestration run gates pass; `assert_passing(bundle)` is called on passing
  bundles and any `CompletenessViolationError` prevents a pass outcome. Finalize
  result dicts carry the real `evidence_id` (`bundle.evidence_id`) and
  `bundle_sha256` — never a synthetic `manifest_...` ID.
- **Non-`PROPOSED` bundle pass invariant (QA-B1):** `finalize_run` computes
  `run_gate_ok = local_all_passed and artifact_finalize_ok and not
  current.cancel_requested and not current.dormant and current.state ==
  EVALUATING` **before** calling `_safe_evidence_finalize` (where
  `artifact_finalize_ok` also requires the ledger `ARTIFACT_FINALIZE` result's
  `complete` flag not to be `False`). The recorder receives `run_gate_ok` as its
  pass-request gate and requests `RunStatus.PASSED` only when `run_gate_ok` is
  true (and `completeness.complete` holds). Consequently, when shard artifacts
  genuinely pass but `ARTIFACT_FINALIZE` retry exhausts, `cancel_requested=True`,
  or `dormant=True`, the run settles `REJECTED` with `all_passed=False` **and** a
  persisted non-pass (`failed`) immutable `EvidenceBundle` — `assert_passing`
  raises `CompletenessViolationError` and export/restore never treats it as a
  passing (`status="passed"`) bundle. A post-finalize reload of `current` still
  guards the `PROPOSED` transition against mid-finalize cancellation.

## 5. Timeouts, halt, and finalization resilience

- `execute_shard`: `start_to_close_timeout = max(2100s, execution_timeout_seconds + 300s)`
  (`execution_timeout_seconds` is wired from
  `HttpBrokerEffectProvider.execution_timeout_seconds`, default 1800s -> 2100s),
  `heartbeat_timeout = 60s`. Heartbeats are sent every <=5s by
  `_call_with_cancel_watch`, every broker poll iteration in
  `HttpBrokerEffectProvider.execute_tests`, and during evidence upload chunks.
- `provision_shard`: `start_to_close_timeout = 420s` (exceeds 300s broker sandbox
  readiness default plus margin); no heartbeat timeout is set so a 300s readiness
  wait is never killed prematurely.
- Activity retry policy remains bounded (`maximum_attempts=3`) with `_NON_RETRYABLE`
  classes non-retried. `unknown` provider outcomes are not blindly retried by
  Temporal; they reconcile via the side-effect ledger and `query_by_identity`
  using original idempotency keys.
- Halt on non-retryable shard failure: `_shard_worker` unwraps `ActivityError`
  causes and sets `_halt_shards` on non-retryable shard failures, and
  `_execute_shards` inspects `self._pool.tasks` in deterministic list order.
  A sibling shard's product failure does not abort still-active shards during
  credential binding or command start. Halt runs `orchestration.cancel_run_work`
  (ledger-backed TERM/KILL, credential revocation, VM destroy confirming
  `provenance.destroyed`, and broker execution cancellation for cross-worker
  broker runs) before bounded `finalize_run`. Halted run IDs are discarded once
  the run settles terminally so worker memory stays bounded.
- `finalize_run` propagates transient `ARTIFACT_FINALIZE`, `EXECUTING->EVALUATING`
  transition, and evidence store/S3 failures as retryable `ApplicationError`
  (`non_retryable=False`) so Temporal's bounded `RetryPolicy(maximum_attempts=3)`
  actually retries before `_finalize_settled` falls back to
  `force_terminal=True` (which also persists a non-pass `EvidenceBundle` and
  returns its real `evidence_id`/`bundle_sha256`). Non-security fallback from
  `REQUESTED` settles `REJECTED` via `policy_service` rather than mislabeling
  recovery as `security_signal`/`QUARANTINED`. `all_passed` is `True` **only**
  when the durable run reaches `PROPOSED` with all local, ledger, and evidence
  gates genuinely passing — never on `REJECTED`/`FAILED`/`QUARANTINED`.

## 6. Cross-owner notes (frozen modules)

- **JSON canonicalization vs `staged_sha256` (N8, frozen `src/qaas/evidence/`):**
  `src/qaas/evidence/safety.py` `_redact_structured_json` re-renders
  `application/json` artifacts with `json.dumps(..., indent=2, sort_keys=True)`
  even when zero secrets are detected. Consequently `sha256(stored_blob)` equals
  `StoredArtifact.digest` / bundle `ArtifactManifest.digest` for every artifact,
  while for `application/json` it can differ from the broker's original
  `staged_sha256` (retained on the upload spec's declared `digest`). Consumers
  must verify stored JSON against the bundle manifest digest; changing frozen
  `safety.py` to skip re-rendering when there are zero redaction hits belongs to
  the evidence-owner track in a separate PR.
