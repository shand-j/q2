# ADR-007: Railway Instance Deployment Blueprint and Reviewed-Plan Lifecycle

## Status

**Accepted** (2026-12-16; amended 2026-12-19 for M1 wave-1 runtime readiness — see §2 note and §6 below)

Implements [ADR-005](005-railway-first-platform.md) for PRD-002 within the clean
repository boundary of [ADR-006](006-clean-q2-repository-boundary.md). Supersedes
the unreviewed `/root/worktrees/prd-002-railway-iac` candidate design.

## Context

Each client engagement requires an independent Railway project containing the
FastAPI control API, self-hosted Temporal, Python workflow workers, the Node.js
22 sandbox broker, OpenTelemetry collection, instance-local PostgreSQL logical
databases, and an S3-compatible evidence bucket. Provisioning must be repeatable,
reviewable, and auditable without sharing runtime state across engagements or
embedding credentials in source.

An earlier unreviewed candidate (`/root/worktrees/prd-002-railway-iac`) was
audited (`docs/release/recovery-audit.md`, `/root/q2-goals/audit-keen-blue.md`)
and found to have:

- Zero automated tests and an unregistered CLI.
- Placeholder repeated-nibble image digests (`1111...`, `2222...`).
- A broken worker module reference and deployment of a stub API.
- A `preDeploy` hook that only ran `CREATE DATABASE` without Alembic migrations.
- An omitted `BROKER_SIGNING_KEYS_JSON` binding for the sandbox broker.
- External `.railway` npm dependencies (`zod`, `railway`) not present in the clean
  root workspace.

## Decision

### 1. Versioned Railway TypeScript blueprint with zero new root dependencies

`.railway/railway.ts` (`BLUEPRINT_VERSION = "1.0.0"`) is the single Railway IaC
blueprint. It uses only erasable TypeScript syntax and `railway/iac` primitives
(`project`, `group`, `service`, `postgres`, `bucket`, `volume`, `image`, `ref`,
`preserve`, `defineRailway`; `github` is declared in ambient types for the
alternative source-build option documented in `docs/release/container-images.md`).

- Runtime configuration is validated by a dependency-free `parseBlueprintConfig`
  function (no `zod` dependency).
- Local ambient types (`.railway/railway.d.ts` + `.railway/tsconfig.json`) model
  the `railway@3.22.x` `railway/iac` surface so `tsc --noEmit` runs with the
  existing root TypeScript devDependency.
- Every container image must be pinned by `@sha256:<64 hex>` and carry an
  approved builder-provenance prefix and signature reference (`sigstore://`,
  `cosign://`, or `hmac://`). Default platform images use distinct release
  digests rather than placeholders.
- The blueprint contains no hardcoded Railway UUIDs, no generated
  `*.up.railway.app` domains, and no plaintext secrets. Secrets are expressed
  exclusively as `secret://`, `vault://`, or `env-ref://` references resolved via
  Railway shared-variable references or `preserve()`.

### 2. Credential isolation and M0/M1 fail-closed defaults

- `sandbox-broker` is the **only** service receiving `RAILWAY_TOKEN`
  (project/environment-scoped, `RAILWAY_AUTH_TYPE=project-token`). *(Amended
  2026-12-19: broker profile signing keys moved out of env vars —
  `BROKER_SIGNING_KEYS_JSON` is removed; keyring lives at
  `BROKER_SIGNING_KEYS_PATH=/data/keyring.json` on the `/data` volume, provisioned
  with `0400` permissions by the broker `docker-entrypoint.sh`.)*
- `control-api` and `workflow-worker` never receive Railway API tokens; workers
  and control-api authenticate to the broker over private networking with
  `BROKER_SERVICE_TOKEN` resolved from the same `QAAS_BROKER_SERVICE_TOKEN`
  shared-variable reference (`BROKER_BASE_URL` set explicitly on both alongside
  `SANDBOX_BROKER_URL`).
- `AGENT_AUTHORING`, `EVENT_ACTIVATION`, and `INGESTION` default to `"false"` on
  all services; `agent_authoring=true` is rejected at contract validation.
- Inference defaults to disabled with `fallback_policy="fail_closed"`. When a
  client-provided endpoint is configured and unavailable, preflight and inference
  health checks fail closed with zero consultancy, public, or Railway fallback.

### 3. Real Alembic `preDeploy` migrations

`control-api` runs `python -m qaas.deployment.migrations` before startup. It
idempotently creates `qaas_app`, `qaas_evidence`, `temporal`, and
`temporal_visibility` using validated identifiers and discrete `PG*` credentials,
runs Alembic `upgrade head` (`src/qaas/deployment/migrations/`). *(Amended
2026-12-19: wave-1 evidence tables live in schema `evidence` on `qaas_app` via
`0003_evidence` per wave-1 contract §1; API/worker do not open a separate
`qaas_evidence` evidence connection.)* Database `URL` objects are passed through
`cfg.attributes` so credentials never enter `configparser` or logs.

### 4. Read-only preflight and exact reviewed-plan lifecycle

All Railway interactions go through the `RailwayBackend` interface:

- **Preflight is strictly read-only** and must pass within 300 seconds
  (`NFR-002-01`). It validates workspace ownership (`consultancy` vs `client`),
  project/instance ownership, in-engagement environment stage, region/bucket
  residency, project/environment-scoped token, sandbox capability/concurrency,
  and ownership of every source, egress, Temporal, telemetry, artifact, database,
  inference, and secret destination. Foreign references are identified by JSON
  path and safe hostname/reference before any resource is created.
- **Saved plans are digest-pinned and redacted.** `create_plan` records
  `base_state_digest`, per-resource actions, destructive classifications, and
  the exact `desired` state, hashing them into `plan_digest`.
- **Approval binds a declared reviewer to one exact `plan_digest`** via
  instance-scoped HMAC-SHA256 (`env-ref://` key). Destructive actions (bucket or
  PostgreSQL region replacement, volume shrink, resource deletion, teardown)
  require explicit `approve_destructive=True`.
- **Apply consumes only the reviewed plan**, rejects state drift, polls every
  submitted deployment **by ID** until `SUCCESS`, and verifies PostgreSQL and
  bucket history survive.
- **Inventory is signed and complete (`NFR-002-02`)**: 100% of blueprint-managed
  stateful and privileged resources plus deployments and identities are covered.
- **Upgrade and rollback never delete stateful history or broaden disabled
  feature flags.** Rollback reverts a service image by prior `SUCCESS` deployment
  ID without touching PostgreSQL or bucket data.
- **Teardown requires destructive approval** and deletes in dependency-safe order
  until zero orphaned resources remain across all environments.

### 5. Deterministic offline backend and fail-closed live boundary

`InMemoryRailwayBackend` provides deterministic offline qualification with
JSON-persisted state, workspace quotas, destination ownership probes, deployment
state transitions, and persistent PostgreSQL/bucket history.

`LiveRailwayBackend` fails closed with `MissingScopedTokenError` unless an
`env-ref://` token and `QAAS_RAILWAY_TOKEN_SCOPE=project_environment` are present,
and refuses unreviewed live mutations even when a token is supplied. Live Railway
qualification remains gated on scoped credentials and CTO plan approval.

## Consequences

### Positive

- Clean, fully tested implementation (`tests/unit/deployment/`, 100% pass,
  `AT-002-01`..`AT-002-04` evidence in `docs/release/at-002-report.json`) with no
  legacy code or git-history import.
- Strong separation of duties: only the broker holds provider credentials; plans
  are redacted, reviewer-signed, and drift-checked; inventories are signed and
  complete.
- Real schema migrations replace ad-hoc `CREATE DATABASE` hooks.
- Root `package.json`, `package-lock.json`, `pyproject.toml`, and `contracts/`
  remain untouched.

### Trade-offs

- Local ambient `railway/iac` types must be kept in sync when upgrading the
  Railway CLI/SDK major version.
- Offline evaluation uses a lightweight `railway/iac` test shim; live
  `railway config plan` / `apply` compatibility must still be verified during
  gated live Railway qualification.
- `qaas.api.main:app` and `qaas.workflows.worker` start commands depend on
  PRD-003 delivering those modules, and `services/sandbox-broker` on PRD-004.

### 6. M1 wave-1 runtime readiness alignment (amendment 2026-12-19)

- **Runtime `InstanceConfig` and evidence env:** `BlueprintConfig` carries non-secret
  `instanceConfig` (`instance_config` serialized with
  `model_dump(mode="json", by_alias=True, exclude_unset=True)` so both JSON Schema
  and `load_runtime_settings` round-trip exact input keys), `brokerApprovedTargetsJson`,
  and `exportVolumeSizeMb`. Both `control-api` and `workflow-worker` receive
  `QAAS_INSTANCE_CONFIG_JSON`, matching `QAAS_INSTANCE_ID`,
  `QAAS_EVIDENCE_MODE: "required"`, and identical S3 bucket references. Evidence
  tables live in schema `evidence` on `qaas_app` (wave-1 contract §1).
- **Bucket references instead of S3 `preserve()`:** `railway.ts` uses `ref(artifacts,
  <VAR>)` (real `railway@3.22.1` `ref()` produces `{type:"reference",
  resource:"bucket.artifacts", output}` with `${{artifacts.<VAR>}}` string form;
  offline shim `ref()` emits `$ref` objects mapped to `railway-ref://...` by
  `render.py`, keeping shim `kind`/`config.env` node shape unchanged). Per official
  Railway bucket docs, S3 bucket name uses `BUCKET` (not `RAILWAY_BUCKET_NAME` and
  not resource label `"artifacts"`), endpoint uses `ENDPOINT`, region uses `REGION`,
  and read-write keys use `ACCESS_KEY_ID`/`SECRET_ACCESS_KEY`. All three env naming
  families (`RAILWAY_BUCKET_*`, `S3_*`, `AWS_*`) are set to those identical refs so
  `S3StorageConfig.from_env` resolves consistently even with `ignore: ["RAILWAY_*"]`.
  `preserve()` remains only for operator-managed `otel-collector`
  `OTEL_EXPORTER_OTLP_ENDPOINT` (never a literal `"preserve()"` runtime env string).
- **Export volume:** `control-api` mounts `volume.control-evidence-export` at
  `/evidence-exports` with `QAAS_EXPORT_ROOT=/evidence-exports`; worker omits
  `QAAS_EXPORT_ROOT` so export/restore fail closed (403). Image prepares directory
  for uid `10001`, and Railway named-volume uid `10001` writability is an explicit
  deployment prerequisite verified at live QA (see `deployment.md` §8.2).
- **Broker strict config and targets:** `start` is
  `/app/services/sandbox-broker/docker-entrypoint.sh`, `image()` source has no
  `rootDirectory`, keyring/profile/state paths are `/data/keyring.json`,
  `/data/profiles`, `/data/broker-state.json` with `BROKER_STATE_REQUIRE_MOUNT=true`,
  and `BROKER_APPROVED_TARGETS_JSON` is built from `InstanceConfig` egress
  destinations in exact `parseApprovedTargets` schema (`{host, ports}` only from
  `render.py`; DNS hosts only because broker rejects IP literals;
  `.railway.internal`, metadata, and provider control hosts excluded; 1..16 ports
  per host; complete 1..64 distinct hosts emitted in full — `>64` distinct hosts
  raises `ConfigValidationError` at render and **never truncates**, `0` also fails
  closed). Preflight `broker.approved_targets` validates broker parser entry rules
  (string or object entries, `ports` default `[443]`, strict boolean flags,
  `allow_private_network: true` disallowed — mirrored by TS
  `requireBrokerApprovedTargets` with host/flag parity) and cross-checks exact
  completeness against `instance_config` via the same pure helper inside
  `try/except` (no uncaught preflight raises). Additional preflight checks
  `broker.config_bounds` (exact strict `loadConfig` numeric bounds `[1,128]`,
  `[1,1000]`, strict headroom `[1,100]` and `effectiveConcurrencyLimit` cross-field
  rules, also aligned in `RenderOptions`/`BlueprintConfig`/`parseBlueprintConfig`),
  `runtime.instance_config` (also requires `INFERENCE_ENABLED == "false"`), and
  `evidence.s3_config` run without weakening cross-engagement, secret, or
  destination checks. `INFERENCE_ENABLED: "false"` is unconditional in `railway.ts`
  `disabledFlags` on all 6 services even while AT-002-03 `client_inference_config`
  preflight route health checks continue to evaluate the configured client route
  and fail closed (`AT-002-01`..`AT-002-04` reports unchanged).
- **Migration preDeploy timeout:** `control-api` keeps `preDeploy: ["python -m
  qaas.deployment.migrations"]` and sets `deploy: { preDeployTimeoutSeconds: 600 }`
  (the location real SDK 3.22.1 `normalizeDeploy` serializes; verified against real
  `dist/iac/index.js`). Worker has no `preDeploy` and depends on migrated DB.
- **Python Dockerfiles and image gate honesty:** `docker/control-api.Dockerfile` and
  `docker/workflow-worker.Dockerfile` build from repo root on
  `python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1`
  (verified public registry multi-arch digest), install `uv==0.13.16`, run
  `uv sync --frozen --no-dev`, copy `contracts/`, set `PYTHONPATH=/app/src` and venv
  `PATH`, and run as `USER 10001` with exact exec-form `CMD` arrays and sibling
  `<Dockerfile>.dockerignore` files. They are verified by static checks and
  equivalent offline `uv sync` layout smoke (no Docker daemon available).
  `DEFAULT_PLATFORM_IMAGES` GHCR digests remain **unbuilt policy placeholders**;
  GitHub App `packages:write` is HTTP 422 and anonymous GHCR pull-token mint is 403,
  and `verify_image_pin` is offline string policy only. **M1 image gate is not met**
  until Path (a) (grant App `packages:write` + public GHCR/registry creds + CI
  build/cosign/digest-pin with `RenderOptions.image_overrides` and `image_signatures`)
  or Path (b) (Railway `github()` source builds with `build.dockerfilePath` at a
  pinned `commitSha` and follow-up `plan.py`/`railway.ts` source-mode support) is
  completed. Details: `docs/release/container-images.md`.

## References

- [Container images and runtime env contract](../release/container-images.md)
- [ADR-005: Railway-First Platform](005-railway-first-platform.md)
- [ADR-006: Clean `shand-j/q2` Repository Boundary](006-clean-q2-repository-boundary.md)
- `docs/architecture/deployment.md`
- `docs/release/at-002-report.json`
- `docs/release/recovery-audit.md`
