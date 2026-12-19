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
  caller-injected shared engines are never disposed by the evidence runtime.
  Any recorder-owned broker HTTP client (created only if no broker bridge was
  passed in) is closed by `EvidenceRuntime.aclose()` on shutdown.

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

## 3. Role-to-permission mapping (least privilege, explicit allowlist)

Role names in this repository (`governance/action-matrix.yaml`,
`orchestration/api.py`) are `consultant_launcher`, `human_reviewer`,
`temporal_worker`, `policy_service`, `sandbox_broker`, `sandbox_runner`,
`acceptance_service`, `knowledge_steward`, `proposal_agent`. Generic ingress
aliases `viewer`, `operator`, `admin` are also recognized explicitly.

| Tier | Roles | Granted evidence permissions |
| --- | --- | --- |
| Viewer (read-only) | `viewer`, `human_reviewer`, `policy_service` | `evidence:read`, `artifact:read` |
| Operator | `operator`, `consultant_launcher`, `temporal_worker` | Viewer permissions + `evidence:write` (plan create / shard result), `artifact:write` (upload start / chunk), `artifact:finalize` (upload finalize), `evidence:finalize` (bundle finalize) |
| Admin | `admin` | Operator permissions + `artifact:retention` (holds / retention run), `evidence:export`, `evidence:restore` |
| Unknown / other machine roles | `sandbox_broker`, `sandbox_runner`, `acceptance_service`, `knowledge_steward`, `proposal_agent`, any unrecognized string | None (`frozenset()` -> all evidence endpoints fail closed with HTTP 403) |

Rationale and safety properties:

- `artifact:read` is the permission `registry.read_artifact` checks for artifact
  downloads (`GET /artifacts/{artifact_id}`). Quarantined artifact reads
  additionally require `artifact:quarantine_read`, which is **not** granted by
  default to any tier above.
- `human_reviewer` and `policy_service` are read-only here: reviewers approve
  runs/proposals but do not create evidence plans or upload artifacts.
- `consultant_launcher` starts runs (`run.start_deterministic`) and
  `temporal_worker` uploads artifacts (`artifact.upload` in `action-matrix.yaml`),
  so both map to operator.
- `artifact:retention`, `evidence:export`, and `evidence:restore` are **never**
  granted to viewer or operator roles. Although `instance.teardown` in
  `governance/action-matrix.yaml` lists `consultant_launcher` and `human_reviewer`
  as allowed roles, that high-level action is gated by approvals and conditions
  (`export completed`, `retention and legal holds evaluated`); it is not a grant
  of raw evidence retention/export/restore API permissions. Only explicit
  `admin` receives those three permissions.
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
- **Per-shard ingestion**: broker staged bytes are persisted on broker durable
  storage before VM destruction, so uploads run after shard completion without
  holding VMs open (VM teardown confirmation via `provenance.destroyed` is
  unchanged). `execute_shard` passes the exact broker `execution_id` explicitly.
  The recorder reads `GET /v1/executions/{id}` from broker ground truth, selects
  the current/last attempt record, matches the orchestration shard via canonical
  `shard_key`/`ordinal`/`shard_id`, and downloads staged entries via
  `HttpBrokerEffectProvider.fetch_staged_artifact` (bearer auth, strict relative
  `/v1/executions/{id}/artifacts/{hex}` path allowlist, `follow_redirects=False`,
  HTTP 200 check, `Content-Length` equality when present, immediate stop on byte
  overrun, exact byte-count equality, and SHA-256 equality against
  `staged_sha256` — unverified bytes are never uploaded).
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
  or attempt `sandbox_id`, never an `exec_` handle), `runner_identity` is
  `uid:<runner_uid>` or `"qaas-runner"`. Deterministic `idempotency_key` and
  `canonical_sha256(payload)` `request_sha256` make Temporal activity retries
  converge to the same `upload_id` and `StoredArtifact`.
- **Shard result**: `record_shard_result` is called at most once per planned
  shard per attempt (skips already-recorded shards and skips mutation once the
  attempt bundle is finalized, avoiding `EvidenceImmutableError`). Evidence
  pass requires broker genuine pass, `exit_code == 0`, `egress_denials == 0`, not
  timed out, no `missing_evidence`, all required kinds satisfied by `VERIFIED`
  matching artifacts, no required-kind `truncated`, no quarantined upload, and
  zero download/upload problems. Otherwise `terminal_classification` is a
  truthful non-pass `ShardStatus` and `exit_code` is non-zero.
- **Bundle finalize**: runs after the ledger `ARTIFACT_FINALIZE` effect (for
  already-terminal runs such as `QUARANTINED` it persists the evidence bundle
  without invoking `provider.finalize_artifacts`, preserving quarantine
  semantics). Any planned shard not yet recorded is ingested from broker ground
  truth or given a non-pass `ShardExecutionResult` fallback so every planned
  shard is represented. `requested_status` is precomputed through
  `CompletenessEvaluator.derive_status` so the first `service.finalize_run`
  call requests `passed` only when evidence and local shard gates both pass;
  `assert_passing(bundle)` is called on passing bundles and any
  `CompletenessViolationError` prevents a pass outcome. Finalize result dicts
  carry the real `evidence_id` (`bundle.evidence_id`) and `bundle_sha256` — never
  a synthetic `manifest_...` ID — and orchestration run state transitions only
  through `RunStateService.transition` allowed transitions (`PROPOSED` only when
  local shards pass, `ARTIFACT_FINALIZE` succeeded, evidence bundle passed
  `assert_passing`, and run is not cancelled/dormant).

## 5. Timeouts, halt, and finalization resilience

- `execute_shard`: `start_to_close_timeout = max(2100s, execution_timeout_seconds + 300s)`
  (default 2100s for 1800s provider execution timeout), `heartbeat_timeout = 60s`.
  Heartbeats are genuinely sent every <=5s by `_call_with_cancel_watch`, every
  broker poll iteration in `HttpBrokerEffectProvider.execute_tests`, and during
  evidence upload chunks/artifacts.
- `provision_shard`: `start_to_close_timeout = 420s` (exceeds 300s broker sandbox
  readiness default plus margin); no heartbeat timeout is set so a 300s readiness
  wait is never killed prematurely.
- Activity retry policy remains bounded (`maximum_attempts=3`) with `_NON_RETRYABLE`
  classes non-retried. `unknown` provider outcomes are not blindly retried by
  Temporal; they reconcile via the side-effect ledger and `query_by_identity`
  using original idempotency keys.
- Halt on non-retryable shard failure: `_shard_worker` sets `_halt_shards` and
  `_execute_shards` uses deterministic `workflow.wait(..., return_when=FIRST_EXCEPTION)`
  so it does not block on stuck sibling `execute_shard` activities. It then runs
  existing registered activity `orchestration.cancel_run_work` (which records
  the cooperative halt flag and terminates/cleans active shards via ledger-backed
  TERM/KILL, credential revocation, and VM destroy confirming `provenance.destroyed`,
  plus broker execution cancellation for cross-worker broker runs) before
  awaiting pool completion and running bounded `finalize_run`. Temporal
  `task.cancel()` is deliberately **not** used to halt sibling activities
  because `RequestCancelActivity` can strand `WAIT_CANCELLATION_COMPLETED`
  workflows and is misclassified as worker shutdown by activity cancellation
  handlers.
- `finalize_run` cleans/reconciles active shards, treats `ARTIFACT_FINALIZE`
  unknown/retryable failures as non-pass evidence (`raise_on_failure=False` and
  catches `ApplicationError`), and always settles the durable run to a terminal
  state (`PROPOSED` only on genuine pass; else `REJECTED` from `EVALUATING`,
  `FAILED` via allowed transitions, or preserved `QUARANTINED`/`FAILED`).
  Broker bridge `finalize_artifacts` cancels active stragglers, polls a bounded
  grace window, and returns retryable `infrastructure_failure` (not `unknown`)
  only if shards remain active. Workflow `_finalize_settled` applies bounded
  retry (`maximum_attempts=3`) and a last-resort `force_terminal=True` call of
  the same registered `orchestration.finalize_run` activity so runs never
  remain stuck non-terminal in `EXECUTING`, `EVALUATING`, or `PROVISIONING`.
