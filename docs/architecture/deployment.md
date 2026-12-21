# Independent Instance Deployment and Configuration (PRD-002)

**Status:** Implemented for offline/fake-backend qualification (M1)  
**Blueprint version:** `1.0.0` (`.railway/railway.ts`)  
**Decision record:** [ADR-007](../ADR/007-railway-instance-deployment.md)  
**Invariants:** `INV-001` (single engagement ownership), `INV-002` (no copied runtime state), `INV-009` (credential isolation), `INV-011` (fail-closed inference)

## 1. Overview

PRD-002 renders, preflights, plans, applies, inventories, upgrades, rolls back, and tears down **one independent Railway project per client engagement** from the versioned Railway TypeScript blueprint `.railway/railway.ts` plus a validated `qaas.contracts.InstanceConfig`.

No central fleet database, shared tenant resolver, shared client database, or shared bucket exists. Railway environments (`validation`, `development`, `staging`, `production`) separate stages **within one engagement only**, never different clients.

All code lives in `src/qaas/deployment/` and `.railway/`:

| Path | Responsibility |
|---|---|
| `.railway/railway.ts` | Versioned Railway IaC blueprint (`defineRailway`, `blueprintManifest`, runtime input validation) |
| `.railway/railway.d.ts`, `.railway/tsconfig.json` | Local ambient `railway/iac` types so `tsc --noEmit` runs with zero new root npm dependencies |
| `.railway/testing/` | Offline Node 22 evaluator (`evaluate.mjs` + `iac-shim.mjs`) that evaluates the real `railway.ts` without Railway credentials |
| `src/qaas/deployment/render.py` | Contract + OFS validation, static blueprint safety checks, deterministic graph evaluation, digests |
| `src/qaas/deployment/secrets.py` | `secret://` / `vault://` / `env-ref://` validation, cross-engagement scope rejection, in-memory HMAC signing |
| `src/qaas/deployment/images.py` | Digest-pin (`@sha256:...`) and builder-provenance / signature-reference verification |
| `src/qaas/deployment/backend.py` | `RailwayBackend` protocol, deterministic `InMemoryRailwayBackend`, fail-closed `LiveRailwayBackend` |
| `src/qaas/deployment/preflight.py` | Read-only preflight checks (`NFR-002-01` < 5 min) and fail-closed inference health checks |
| `src/qaas/deployment/plan.py` | Redacted, digest-pinned `SavedPlan`, destructive-change classification, reviewer-signed `PlanApproval` |
| `src/qaas/deployment/inventory.py` | Signed resource inventory with 100% stateful/privileged coverage (`NFR-002-02`) |
| `src/qaas/deployment/lifecycle.py` | Exact-plan apply, `SUCCESS`-by-ID verification, history-preserving upgrade/rollback, verified teardown |
| `src/qaas/deployment/migrations/` | Idempotent logical database provisioning + Alembic migrations (`preDeploy` hook) |
| `src/qaas/deployment/cli.py` | Typer CLI (`render`, `preflight`, `plan`, `apply`, `inventory`, `upgrade`, `rollback`, `teardown`) |
| `src/qaas/deployment/live_iac.py` | Beta `LiveIacDriver` backed by the `railway` CLI (`config apply`, deployment status reads); unsupported reads/mutations fail closed |
| `src/qaas/deployment/readiness.py` | Client readiness report with explicit checks for images, source commits, shared variables, token scope, plan approval, signing key, and unsupported live reads |
| `src/qaas/consultant/cli.py` | Consultant CLI (`init`, `validate`, `deploy` read-only preflight, `install` live provisioning, `preflight`, `configure`, `smoke`, `activate`, `rollback`, `status`, `export`, `teardown`) |

## 2. Managed Resource Topology

Every resource is private by default, pinned by digest, and tagged with `QAAS_MANAGED_BY=qaas-blueprint`, `QAAS_BLUEPRINT_VERSION`, and `QAAS_INSTANCE_ID`.

| Group | Resource | Image / Engine | Networking & Health | State / Privilege |
|---|---|---|---|---|
| `Control` | `control-api` | `ghcr.io/shand-j/q2/control-api@sha256:...` (FastAPI, `docker/control-api.Dockerfile` with `CMD ["uvicorn","qaas.api.main:app","--host","0.0.0.0","--port","8080"]` and non-root `USER 10001`; default GHCR digest is an unbuilt policy pin — see below) | Private `control-api.railway.internal:8080`; `/healthz`; `preDeploy: ["python -m qaas.deployment.migrations"]` with `deploy.preDeployTimeoutSeconds: 600`; mounts `volume.control-evidence-export` at `/evidence-exports` | Privileged (holds instance HMAC key + DB/bucket credentials + broker client token; **no** Railway API token) |
| `Control` | `temporal-server` | `docker.io/temporalio/auto-setup@sha256:...` | Private `temporal-server.railway.internal:7233` | Sole outer durable workflow/retry owner |
| `Control` | `temporal-ui` | `docker.io/temporalio/ui@sha256:...` | Private `temporal-ui.railway.internal:8080`; `/healthz` | Internal only |
| `Control` | `otel-collector` | `docker.io/otel/opentelemetry-collector-contrib@sha256:...` | Private `otel-collector.railway.internal:4317`; `healthcheckPath` `/healthz` (collector `OTELCOL_HEALTH_CHECK_PORT` is `13133`; `health_check` extension root path/port note in `container-images.md` §9) | Instance-local telemetry |
| `Workers` | `workflow-worker` | `ghcr.io/shand-j/q2/workflow-worker@sha256:...` (`python -m qaas.workflows.worker`, `docker/workflow-worker.Dockerfile` with `CMD ["python","-m","qaas.workflows.worker"]` and non-root `USER 10001`) | Temporal polling worker with **no HTTP server** and **no `healthcheck` HTTP path** in IaC; `QAAS_EXPORT_ROOT` omitted | Privileged (Temporal side-effect owner; calls broker via `BROKER_SERVICE_TOKEN`; **no** Railway API token) |
| `Execution` | `sandbox-broker` | `ghcr.io/shand-j/q2/sandbox-broker@sha256:...` (Node 22; `image()` source has **no `rootDirectory`**; `start: "/app/services/sandbox-broker/docker-entrypoint.sh"`) | Private `sandbox-broker.railway.internal:8080`; `/healthz`; mounts `volume.broker-state` at `/data` | **Sole holder** of `RAILWAY_TOKEN` (`RAILWAY_AUTH_TYPE=project-token`); profile keyring is a `0400` file at `/data/keyring.json` (`BROKER_SIGNING_KEYS_PATH`), **not** an env var |
| `Data` | `postgres` + logical DBs | Railway `postgres("postgres")` with managed volume `volume.postgres` | Private `postgres.railway.internal:5432` | Stateful + privileged; daily backup schedule |
| `Data` | `artifacts` | Railway `bucket("artifacts")` (S3-compatible) | Private; name, endpoint, region, access key, and secret referenced via `${{artifacts.BUCKET}}`, `${{artifacts.ENDPOINT}}`, `${{artifacts.REGION}}`, `${{artifacts.ACCESS_KEY_ID}}`, `${{artifacts.SECRET_ACCESS_KEY}}` (`ref()`) | Stateful + privileged original evidence store |
| `Data` | `broker-state` | Railway `volume("broker-state")` (`sizeMB = brokerVolumeSizeMb`) | Mounted only on `sandbox-broker` at `/data` | Stateful broker state, keyring, and signed profile store |
| `Data` | `control-evidence-export` | Railway `volume("control-evidence-export")` (`sizeMB = exportVolumeSizeMb`, default `1024`) | Mounted only on `control-api` at `/evidence-exports` | Stateful export staging store (uid 10001 writability prerequisite — see §8.2) |

> **Image status warning:** the default `ghcr.io/shand-j/q2/{control-api,workflow-worker,sandbox-broker}@sha256:...` digests are **unbuilt policy placeholder digests**. Anonymous GHCR token mints return HTTP 403, the GitHub App lacks `packages:write` (HTTP 422), and `verify_image_pin` is offline string policy (`mode="offline-policy"`), **not** cryptographic signature verification. See [`docs/release/container-images.md`](../release/container-images.md) for exact digests, blockers, and unblocking paths.

### Logical PostgreSQL databases and Alembic migrations

`postgres("postgres")` provisions the instance-local PostgreSQL server and its managed volume. Before `control-api` starts, its `preDeploy` hook runs (`preDeployTimeoutSeconds: 600` via real SDK `deploy` config):

```bash
python -m qaas.deployment.migrations
```

`run_db_migrations()` (and wave-1 Author C migration hardening, contract §1):

1. Connects using discrete `PGHOST`/`PGPORT`/`PGUSER`/`PGPASSWORD` variables (populated on both `control-api` and `workflow-worker` from `pg.env.*` refs) via `sqlalchemy.engine.URL.create` / normalized `postgresql+asyncpg` URLs (never an embedded-password URL in source or logs).
2. Validates logical database identifiers against `^[a-z][a-z0-9_]{0,62}$` (`LOGICAL_DATABASES`: `qaas_app`, `qaas_evidence`, `temporal`, `temporal_visibility`). In wave 1, **evidence persistence does not open a separate `qaas_evidence` connection**: `settings.database_url` is `qaas_app` (`QAAS_DATABASE_NAME: "qaas_app"`), and evidence tables live in PostgreSQL **schema `evidence`** on `qaas_app` (11 `EvidenceBase.metadata` tables).
3. Runs **Alembic `upgrade head`** (`src/qaas/deployment/migrations/`). Wave-1 migration chain is `0001_instance_baseline` -> `0002_orchestration` -> `0003_evidence` (Author C's PR adds `0003_evidence`, `include_schemas=True`, bounded cold-start retry, and conditional `deployment_instance_metadata` upsert using `QAAS_INSTANCE_ID`, `QAAS_BLUEPRINT_VERSION`, and `QAAS_CONFIG_DIGEST` when set). Passing `URL` objects through `cfg.attributes` keeps credentials out of `configparser` and logs.
4. `workflow-worker` has **no `preDeploy`**: it depends on `control-api` `preDeploy` migrations having completed before activities execute against migrated tables. Clean-install staging order and worker eager Temporal connect behavior are documented in `docs/release/container-images.md` §8.1.

## 3. Hosting Profiles and M0/M1 Feature Flags

`InstanceConfig.hosting.workspace_owner` selects one of two independent profiles:

| Binding | Consultancy-hosted | Client-hosted |
|---|---|---|
| `workspace_owner` | `consultancy` | `client` |
| `workspace` | `synthetic-consultancy-ws` (example) | `synthetic-client-ws` (example) |
| `project` | Dedicated engagement project (e.g. `synthetic-engagement-alpha`) | Dedicated engagement project (e.g. `synthetic-engagement-beta`) |
| `reviewers` | Consultancy QE reviewer with `deployment:approve` | Client QE lead with `deployment:approve` |
| `inference_profile` | Disabled by default; `fallback_policy: "fail_closed"` | Disabled by default, or client-provided endpoint with `fallback_policy: "fail_closed"` |
| `secret_refs` | Instance-scoped `secret://railway/...`, `vault://...`, or `env-ref://...` | Separate instance-scoped references |

Across **all** profiles:

- `feature_flags.agent_authoring` defaults to `false` and is rejected by contract validation if set to `true`.
- `AGENT_AUTHORING`, `EVENT_ACTIVATION`, and `INGESTION` are set to `"false"` on every service.
- `deterministic_execution`, instance-local PostgreSQL/bucket storage, and OpenTelemetry remain enabled.
- `inference_profile.fallback_policy` is always `"fail_closed"`. No consultancy, public, or Railway fallback endpoint is rendered.
- Public control domains are disabled unless `enablePublicControlDomain=true`, `publicControlDomain` is set, and `publicControlApproved=true`.
- Sandboxes default to `ISOLATED`; `PRIVATE` requires instance-owned destinations tagged with an approved private purpose (enforced by `InstanceConfig`).

## 4. Read-Only Preflight (`AT-002-02`, `AT-002-03`, `NFR-002-01`)

`run_preflight()` invokes **only read-only** `RailwayBackend` methods (`get_workspace`, `get_project`, `list_resources`, `get_capacity`, `verify_token`, `probe_destination`). It performs **zero** mutations; activation is blocked unless every check passes within the 300-second (`NFR-002-01`) budget:

1. **Workspace & ownership:** workspace exists and `owner` matches `hosting.workspace_owner`.
2. **Project & environment:** project is either clean (to be created by reviewed plan) or already owned by the same `instance_id`; environment is an in-engagement stage (`validation`/`development`/`staging`/`production`).
3. **Region & residency:** compute region and bucket region (`sjc`, `iad`, `ams`, `sin`) are supported by the workspace; inference route residency matches workspace/region residency.
4. **Token scope:** token reference resolves to a valid `project_environment`-scoped token (account- or workspace-wide tokens are rejected).
5. **Sandbox capability & capacity:** sandbox capability is enabled and `max_concurrent_sandboxes <= sandbox_cap - headroom`, including currently active sandboxes.
6. **Cross-engagement destination & credential rejection:** every source, connector, egress destination, bucket, logical database, Temporal/OTLP endpoint, and secret reference must belong to this `instance_id` and `hosting.project`. Hosts resolving to another engagement's resources, foreign project names, and foreign UUID/ULID secret scopes are rejected **before any resource is created**, reporting `offending_path` (JSON path) and `offending_ref` (hostname/reference) without ever echoing secret values. Cloud metadata IPs/hostnames and provider control APIs are rejected.
7. **Internal topology & credential isolation:** `RAILWAY_TOKEN` exists only on `sandbox-broker`; Temporal and OTLP use `.railway.internal` endpoints; `retry_owner` is `temporal`.
8. **Inference fail-closed:** `check_inference_health()` probes the declared client/consultancy endpoint. When disabled it reports `disabled` / `fail_closed`. When enabled and unreachable (or foreign-owned), it reports `fail_closed`, sets `fallback_attempted=False` and `fallback_target=None`, fails preflight, and leaves `deterministic_execution_available=True`.
9. **Runtime wiring checks (additive in M1 wave 1, hardened in R2):**
   - `broker.approved_targets`: `sandbox-broker` `BROKER_APPROVED_TARGETS_JSON` must be a 1..64 entry JSON array of string or `{host, ports}` broker `parseApprovedTargets` forms (allowed keys `host`, `ports`, `allow_load`, `allow_security`, `allow_private_network` only; `ports` default `[443]`; 1..16 integer ports `1..65535` rejecting booleans; non-IP non-private/non-internal DNS `host` per `is_valid_broker_approved_host`), with **strict boolean** `allow_*` values (non-boolean rejected) and **`allow_private_network: true` disallowed** by blueprint least-privilege policy. It must ALSO **completely match** the expected approved targets recomputed from `rendered.config.instance_config` via `build_broker_approved_targets` (`load_instance_config` + helper run inside `try/except` so invalid or `>64` declared `instance_config` fails preflight cleanly without raising): exact set equality on normalized `(host, ports, allow_load, allow_security)` — any omitted declared host, altered port, or undeclared extra target fails preflight. `render.py` never truncates `>64` hosts (`ConfigValidationError` at render). Failures report fixed `offending_path` and safe `offending_ref` identifiers (`BROKER_APPROVED_TARGETS_JSON` / `instance_config`), never target payloads or secrets.
   - `broker.config_bounds`: validates rendered `sandbox-broker` `service_env` numeric values against broker `config.ts` strict `loadConfig` `parseIntEnv` bounds (`BROKER_MAX_CONCURRENCY` `[1,128]`, `RAILWAY_SANDBOX_CAP` `[1,1000]`, `BROKER_CAP_HEADROOM` `[1,100]` strict, `BROKER_MAX_INSTANCE_CONCURRENCY` `[1,128]`, `BROKER_MAX_SOURCE_CONCURRENCY` `[1,128]`) and cross-field limits (`BROKER_MAX_INSTANCE_CONCURRENCY <= RAILWAY_SANDBOX_CAP - BROKER_CAP_HEADROOM` and `effectiveConcurrencyLimit` `1 <= min(...) < cap`). Non-numeric/out-of-range strings fail cleanly (`ValueError` caught/avoided; `offending_ref` is env variable name only, never raw value). `RenderOptions`/`BlueprintConfig`/`railway.ts` `parseBlueprintConfig` carry matching Pydantic/`requireInt` bounds (`sandboxCap` `[1,1000]`, `sandboxCapHeadroom` `[1,100]`, `maxInstanceConcurrency`/`maxSourceConcurrency` `[1,128]`).
   - `runtime.instance_config`: `control-api` and `workflow-worker` `QAAS_INSTANCE_CONFIG_JSON` parse to the identical JSON object with `instance_id == rendered.instance_id == QAAS_INSTANCE_ID`, non-empty `BROKER_BASE_URL` on both, `AGENT_AUTHORING == "false"`, `INFERENCE_ENABLED == "false"` on both, and no `BROKER_TOKEN`/`QAAS_BROKER_TOKEN` plaintext-token env keys.
   - `evidence.s3_config`: both services set `QAAS_EVIDENCE_MODE == "required"` with consistent `railway-ref://` S3 bucket/endpoint/region/credential refs across `RAILWAY_BUCKET_*` and `AWS_*` aliases and identical values across services (never `preserve()`); `QAAS_EXPORT_ROOT == "/evidence-exports"` on `control-api` and absent on `workflow-worker`.

### Preflight clean-install vs post-deploy probe semantics (strict in wave 1)

`preflight.py` destination probes remain **strict and unchanged** in wave 1 (`internal.temporal` and `internal.telemetry` still require `.railway.internal` and `probe.reachable`, and all cross-engagement/ownership/secret checks are unchanged):

- **Fake backend (`InMemoryRailwayBackend`):** `probe_destination` returns `reachable=True` by default unless a host is placed in `unavailable_hosts` or overridden with `set_destination`, so offline clean-install preflight passes and tests exercise configured reachability/ownership failures deterministically.
- **Live backend (`LiveRailwayBackend`) today:** not implemented for live qualification — every method calls `_blocked()`, raising `MissingScopedTokenError` without a scoped token or `DeploymentError` even with a token. It fails closed rather than weakening checks.
- **Future `LiveRailwayBackend` PR design (not implemented in wave 1):**
  - **Pre-install (`project is None` clean install):** `.railway.internal` services do not exist yet (and `.railway.internal` DNS is private to Railway's internal network, unreachable by direct TCP from an external operator workstation). Pre-install live probes should therefore validate internal topology **declaratively** (expected `.railway.internal` names, ports 7233/4317, ownership/same-project, zero foreign tokens) and TCP-probe **external pre-existing destinations** only. Upgrades (`project is not None` with existing services) may keep strict live internal probes via a private-network-capable probe. Cross-engagement ownership and secret checks stay strict in both phases.
  - **Post-deploy (after apply reaches `SUCCESS`):** verify `control-api`/`sandbox-broker` via Railway's own healthcheck status and `temporal-server.railway.internal:7233` / `otel-collector.railway.internal:4317` via an in-private-network probe (e.g. broker/exec task inside Railway), never external local DNS resolution.

Full pre-install/post-deploy design and `plan.py` residuals (`plan.py:61` worker `healthcheck` hardcode and `plan.py:83-89` non-`broker-state` volume `size_mb` default — `plan.py` not owned by Author D) are documented in `docs/release/container-images.md` §9.

## 5. Reviewed Saved-Plan Lifecycle (`AT-002-04`)

```text
render ──► preflight (read-only) ──► plan (saved digest) ──► reviewer approval
   ──► apply (exact plan_digest only) ──► poll deployments by ID to SUCCESS
   ──► signed inventory ──► upgrade / rollback ──► verified teardown
```

1. **Render:** `render_instance()` validates `InstanceConfig` through both JSON Schema and Pydantic (`validate_contract`), rejects plaintext secrets, verifies runner/service image digests and provenance (offline policy — `image_overrides` and additive `image_signatures` overrides supported via `RenderOptions`), optionally validates OFS v0.2.0 factory bindings (`validate_ofs_factory_references`), statically checks `.railway/railway.ts` (no UUID literals, no `*.up.railway.app`, no private keys, `BLUEPRINT_VERSION` match, digest-pinned `DEFAULT_PLATFORM_IMAGES`), populates `BlueprintConfig` with `instance_config` (`config.model_dump(mode="json", by_alias=True, exclude_unset=True)`, round-trip validated), `broker_approved_targets_json` (deterministic filtered DNS `{host, ports}` targets, failing closed if empty), and `export_volume_size_mb`, evaluates `railway.ts` via Node 22 (`.railway/testing/evaluate.mjs` with `QAAS_BLUEPRINT_CONFIG_JSON`, with a pure-Python fallback), extracts `service_env` from graph nodes (`$ref` -> `railway-ref://`, `$shared` -> `shared-ref://`), enforces token isolation, and computes `config_digest = canonical_sha256(...)`.
2. **Plan:** `create_plan()` requires a passing preflight bound to `rendered.config_digest`, reads live resources, computes `base_state_digest`, classifies each resource (`create`, `update`, `replace`, `delete`, `no_op`), redacts the diff via `redact_payload`, embeds the exact `desired` configuration, and computes `plan_digest`. Bucket region changes, PostgreSQL region changes, volume shrinks, and any resource deletion are marked `destructive`.
3. **Approve:** `approve_plan()` requires a reviewer declared in `InstanceConfig.reviewers` with `deployment:approve` (or `instance:approve` / `proposal:review`) scope and signs `{plan_digest, reviewer_id, approved_destructive, signed_at}` with the instance HMAC key (`env-ref://` only). Destructive plans additionally require `approve_destructive=True`.
4. **Apply:** `apply_reviewed_plan()` verifies the approval signature, exact `plan_digest`, `rendered_config_digest`, and unchanged `base_state_digest` (optimistic concurrency against drift). It applies only `plan.desired` / `plan.changes`, polls every submitted deployment **by ID** until `SUCCESS` (failing on `FAILED`/`CRASHED`/`REMOVED`/timeout), and verifies PostgreSQL run rows and bucket object digests are preserved.
5. **Inventory (`NFR-002-02`):** `build_inventory()` reconciles all live services, databases, buckets, volumes, variables, domains, tokens, schedules, sandboxes, checkpoints, deployments, and identities, verifies **100%** of blueprint-managed stateful and privileged resources are present, and signs the canonical inventory with HMAC-SHA256. `verify_inventory()` detects any tampering.
6. **Upgrade:** `upgrade_instance()` rejects any change to `instance_id` or broadening of previously disabled feature flags (`agent_authoring`, `event_activation`, `ingestion`, `inference_profile.enabled`), as well as disabling `deterministic_execution`. Image/config updates redeploy services in place without deleting PostgreSQL, volumes, or buckets.
7. **Rollback:** `rollback_instance()` targets a prior `SUCCESS` deployment ID and reverts only that service's image reference. It never deletes, replaces, or restores over PostgreSQL or bucket history, and refuses feature-flag broadening.
8. **Teardown:** `teardown_instance()` requires an approved destructive teardown plan, deletes resources in dependency-safe order (sandboxes → schedules → tokens → domains → variables → services/deployments → checkpoints → identities → volumes → buckets → logical databases → project), and verifies **zero orphans** remain across all environments before deleting the project.

## 6. CLI Usage (Offline Fake Backend)

Set a synthetic 32-byte hex signing key in the environment (never commit it):

```bash
export QAAS_INSTANCE_SIGNING_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
CFG=tests/fixtures/deployment/instance-consultancy-hosted.json
STATE=.qaas/deployment-state.json

uv run python -m qaas.deployment.cli render --config "$CFG" --out .qaas/rendered
uv run python -m qaas.deployment.cli preflight --config "$CFG" --state "$STATE"
uv run python -m qaas.deployment.cli plan --config "$CFG" --out .qaas/plan.json \
  --state "$STATE" --reviewer rev-consultant-1
uv run python -m qaas.deployment.cli apply --config "$CFG" \
  --plan .qaas/plan.json --approval .qaas/plan.approval.json --state "$STATE"
uv run python -m qaas.deployment.cli inventory --config "$CFG" \
  --plan-digest "$(python -c 'import json; print(json.load(open(".qaas/plan.json"))["plan_digest"])')" \
  --out .qaas/inventory.json --state "$STATE"
uv run python -m qaas.deployment.cli upgrade --config "$CFG" \
  --previous-config "$CFG" --reviewer rev-consultant-1 --state "$STATE"
uv run python -m qaas.deployment.cli rollback --config "$CFG" \
  --deployment-id <dep-id> --reviewer rev-consultant-1 --state "$STATE"
uv run python -m qaas.deployment.cli teardown --config "$CFG" \
  --reviewer rev-consultant-1 --approve-destructive --state "$STATE"
```

## 7. Offline Verification vs. Live Railway Qualification

- **Verified offline:** Deployment tests in `tests/unit/deployment/` run against `InMemoryRailwayBackend` and the offline Node evaluator for `.railway/railway.ts` (`test_render.py` AT markers and nodeids unchanged so committed `at-002-report.json` AT sections match byte-for-byte), plus new non-AT `test_render_runtime_readiness.py` (rendered env booted through `load_runtime_settings`/`load_authenticator`/`load_broker_provider`, real broker `parseApprovedTargets`/`loadConfig` strict checks compiled from `config.ts`, `parseBlueprintConfig` negative cases, preflight tamper checks) and `test_python_dockerfiles.py` (static Dockerfile/`.dockerignore` checks and equivalent `uv sync --frozen --no-dev` layout smoke proving `/app` `parents[3]` -> `/app/contracts/v1` schema loading and `qaas.api.main` / `qaas.workflows.worker` imports). `tsc --noEmit -p .railway/tsconfig.json` passes and `railway.ts` was also evaluated offline against real `railway@3.22.1` `dist/iac/index.js` during author verification.
- **Images NOT built/published:** No `docker build` was run (no Docker daemon on author host), no image was pushed to GHCR, no cosign binary verification was performed, and `DEFAULT_PLATFORM_IMAGES` GHCR digests remain unbuilt policy placeholders. Live deployment of default GHCR digests will fail image pull until Path (a) or Path (b) in `docs/release/container-images.md` is executed.
- **Fail-closed live boundary:** `LiveRailwayBackend` requires `env-ref://QAAS_RAILWAY_TOKEN` (or `--token-ref`) **and** `QAAS_RAILWAY_TOKEN_SCOPE=project_environment`. Without both, every live operation raises `MissingScopedTokenError` before any subprocess or network call. Even with a token present, operations raise `DeploymentError` until live qualification is explicitly enabled.
- **Pending live qualification:** Real Railway workspace provisioning, `railway config plan` / `railway config apply --plan`, operator seeding of the four shared secret variables listed in §8.1, live deployment `SUCCESS` polling, cosign/sigstore verification against a live registry, uid 10001 `/evidence-exports` volume write check (§8.2), live Temporal/PostgreSQL/S3 evidence `required` smoke runs (after Author B/C merges), and adversarial VM egress qualification (`INV-007`/`009`/`010`) remain **gated on published images/source builds, scoped credentials, and CTO plan approval**. No live Railway resources were accessed or modified by this change.

## 8. Runtime Env, Shared Secrets, and Export Volume Contract

Detailed tables live in [`docs/release/container-images.md`](../release/container-images.md); summary for operators:

### 8.1 Rendered runtime env and secret shared variables to seed

- Both `control-api` and `workflow-worker` receive:
  - `QAAS_INSTANCE_CONFIG_JSON: JSON.stringify(cfg.instanceConfig)` and `QAAS_INSTANCE_ID: cfg.instanceId` (where `cfg.instanceConfig.instance_id === cfg.instanceId` is enforced by `parseBlueprintConfig`), `PGHOST`/`PGPORT`/`PGUSER`/`PGPASSWORD` refs, `QAAS_DATABASE_NAME: "qaas_app"`, `BROKER_BASE_URL` and `SANDBOX_BROKER_URL` both `http://sandbox-broker.railway.internal:8080`, `BROKER_SERVICE_TOKEN` from shared ref, `QAAS_EVIDENCE_MODE: "required"`, identical S3 `ref(artifacts, ...)` env (`RAILWAY_BUCKET_*`, `S3_*`, `AWS_*` families all pointing to the same `BUCKET`/`ENDPOINT`/`REGION`/`ACCESS_KEY_ID`/`SECRET_ACCESS_KEY` refs — **never `preserve()`**, and `BUCKET` used because Railway docs specify `RAILWAY_BUCKET_NAME` on a bucket is *not* the S3 API bucket name).
  - M0/M1 flags: `AGENT_AUTHORING`, `EVENT_ACTIVATION`, `INGESTION` all `"false"` (exact env names checked by `_check_disabled_flags` in `src/qaas/api/config.py`), and `INFERENCE_ENABLED: "false"` **unconditionally on all 6 services** (set in `railway.ts` `disabledFlags`, independent of `cfg.inferenceEnabled`). `QAAS_INFERENCE_FALLBACK_POLICY: "fail_closed"`, `QAAS_DETERMINISTIC_EXECUTION`. For the AT-002-03 fixture `client_inference_config` (`inference_profile.enabled: true` in payload), runtime env still renders `INFERENCE_ENABLED: "false"` on every service while `run_preflight`/`check_inference_health` still evaluate the configured client route from `instanceConfig`/`cfg.inference_chat_endpoint` and fail closed when unreachable (`inference.fail_closed` fail, `fallback_attempted=False`, `deterministic_execution_available=True`). `load_runtime_settings` passes its env flag check (`_check_disabled_flags`) and fails closed only on the enabled `inference_profile.enabled` payload invariant for that fixture; standard disabled `InstanceConfig` profiles build settings cleanly.
  - `QAAS_SECRET_REFS_JSON` (`JSON.stringify(cfg.secretRefs)` — non-secret `env-ref://`/`secret://`/`vault://` URIs only).
- `control-api` additionally receives `QAAS_EXPORT_ROOT: "/evidence-exports"`, `QAAS_INVENTORY_HMAC_KEY` from `sharedRef(ctx, cfg.inventoryHmacKeySharedName)`, and `CONTROL_API_TOKEN` from `sharedRef(ctx, cfg.controlApiTokenSharedName)`. `workflow-worker` omits `QAAS_EXPORT_ROOT` (export/restore fail closed 403) and omits `QAAS_INVENTORY_HMAC_KEY` (least privilege). `QAAS_INSTANCE_CONFIG_JSON` uses `config.model_dump(mode="json", by_alias=True, exclude_unset=True)` — plain dump fails JSON Schema (`null` for non-nullable optional fields) and `exclude_none=True` fails (`null` required keys like `inference_profile.chat_route`), whereas `exclude_unset=True` round-trips exact input keys.
- `sandbox-broker` receives strict broker config: `start` `/app/services/sandbox-broker/docker-entrypoint.sh`, `BROKER_SIGNING_KEYS_PATH: "/data/keyring.json"`, `BROKER_PROFILE_DIR: "/data/profiles"`, `BROKER_STATE_PATH: "/data/broker-state.json"`, `BROKER_STATE_REQUIRE_MOUNT: "true"` (plus legacy `BROKER_REQUIRE_MOUNT: "true"` alias), `BROKER_APPROVED_TARGETS_JSON` from `render.py` (complete 1..64 `{host, ports}` objects, non-private DNS hosts only, `.railway.internal`/IP/metadata/control hosts excluded, ports unioned/sorted; fails render with `ConfigValidationError` if empty OR if `>64` distinct valid hosts — never truncates), `RAILWAY_AUTH_TYPE: "project-token"`, `RAILWAY_TOKEN` via `sharedRef` (broker only), `BROKER_SERVICE_TOKEN` via `sharedRef`, `BROKER_ALLOW_PRIVATE_NETWORK: "false"`. Keyring and signed profiles live on `/data` volume and are generated by Author A's entrypoint (`ensure-runtime-assets.mjs`), replacing env-based `BROKER_SIGNING_KEYS_JSON`.

Four `sharedRef` shared variable names must be seeded by operator/deploy backend in Railway **project shared variables for the target environment before apply / first deploy** (`ctx.shared[name]` -> `${{shared.<name>}}` at runtime; offline `rendered.service_env` shows `shared-ref://<name>` and never secret values):

| Shared variable name (Railway shared vars) | Service env var receiving it | Format requirement |
|---|---|---|
| `RAILWAY_BROKER_TOKEN` | `RAILWAY_TOKEN` (`sandbox-broker` only) | Non-empty Railway project/environment-scoped token (`project-token` auth; broker-only `INV-009`) |
| `QAAS_BROKER_SERVICE_TOKEN` | `BROKER_SERVICE_TOKEN` (`sandbox-broker`, `workflow-worker`, `control-api` — same shared var everywhere) | 24..512 non-whitespace characters (`\S{24,512}`) |
| `QAAS_INSTANCE_HMAC_KEY` | `QAAS_INVENTORY_HMAC_KEY` (`control-api` only) | Exactly **64 hex chars** (`[0-9a-fA-F]{64}`, 32 random bytes) and >=4 distinct byte values for production `load_authenticator` |
| `QAAS_CONTROL_API_TOKEN` | `CONTROL_API_TOKEN` (`control-api`) | Non-empty operator-generated token string (32+ random bytes hex/base64url recommended) |

`QAAS_BROKER_SIGNING_KEYS` (`brokerSigningKeysSharedName` field default) is **no longer referenced** by `railway.ts` — it is replaced by `/data/keyring.json` on the `broker-state` volume (field retained in `BlueprintConfig` for wire compatibility). `preserve()` remains only on `otel-collector` `OTEL_EXPORTER_OTLP_ENDPOINT` (operator-managed optional telemetry setting); in real SDK `preserve()` returns `{type:"preserve"}` (Railway `preserveExisting`), never a literal `"preserve()"` string injected at runtime.

### 8.2 Export root volume uid 10001 writability prerequisite

`control-api` mounts `volume.control-evidence-export` at `/evidence-exports` and sets `QAAS_EXPORT_ROOT: "/evidence-exports"`. `docker/control-api.Dockerfile` creates and `chown`s `/evidence-exports` to `10001:10001` in the image, **but Railway mounts the named volume over that directory**. If Railway initializes the volume root as `root:root` `0755`, uid `10001` cannot write exports until ownership is initialized. Before relying on live exports, QA/operator must verify `/evidence-exports` is writable by uid `10001` (and if root-owned on mount, run a one-time root initialization `chown -R 10001:10001 /evidence-exports` via a separate init task/deployment, never leaving `control-api` running as root). This is a flagged deployment prerequisite, not a claim that live export volume permissions are already verified.

## 9. Live-client deployment vertical slice (beta)

A real-client provisioning path is available behind explicit gates. The existing
`deploy` command remains read-only; the new `qaas-consultant install` command is
the only CLI path that performs live Railway mutations.

### 9.1 Source-build mode

`.railway/railway.ts` supports an optional `sourceBuildMode` on
`BlueprintConfig`. When enabled, services build from a pinned Git commit
(`sourceBuildCommitSha`) rather than a pre-built GHCR digest. The offline shim
validates the commit SHA format. Digest-pinned images remain the default.

### 9.2 `LiveIacDriver`

`src/qaas/deployment/live_iac.py` drives Railway through the official `railway`
CLI only. It requires explicit `RAILWAY_PROJECT_ID` and
`RAILWAY_ENVIRONMENT_ID`, passes them on every scoped call, and uses
`--json --yes` for noninteractive operation.

Supported operations:

- `verify_token` — proves project/environment scope with a real `railway
  deployment list` read.
- `list_resources` — infers existing services from `railway deployment list`
  output (non-service resources are not readable via the beta CLI).
- `list_deployments` / `get_deployment` — reads deployment status via `railway
  deployment list`. `railway deployment --id` is not used because it does not
  exist; exact-ID filtering is performed client-side.
- `apply_plan` — produces a native pinned plan artifact with `railway config plan
  --out`, records its `planId`/`configEtag` in the q2 `SavedPlan`, and applies
  exactly that artifact with `railway config apply --plan`. `--confirm-destructive`
  is added only when the plan is destructive.

All other operations fail closed. Token values are redacted from logs and errors;
subprocess calls use bounded timeouts.

### 9.3 `install` command gates

`qaas-consultant install` requires:

- `--railway-backend live`
- `--reviewer <reviewer-id>`
- `--signing-key-ref env-ref://QAAS_INSTANCE_SIGNING_KEY` (or equivalent)
- `--confirm --confirm-instance-id <exact-instance-id>`

It renders the full `InstanceConfig`, runs genuine readiness checks, creates and
signs a saved plan with live resource listing, verifies the signed approval,
refuses destructive changes, verifies the target is empty for a clean install,
applies the native Railway plan artifact, and polls each returned deployment ID
to `SUCCESS`. Health evidence is built from actual deployment data, including
source-build commit verification. `--preflight-only` stops after the readiness
report and plan artifacts.

### 9.4 Client readiness report

`src/qaas/deployment/readiness.py` produces an explicit fail-closed report.
`deployment_ready` is `True` only when every check passes. Any `fail` or
`blocked` issue prevents apply. Checks cover image pinning, placeholder images,
source-build commit SHA, required shared variables, token scope via real read,
plan approval, signing key presence, and whether the driver supports the reads
required for install.

### 9.5 Live-only caveats

The beta slice intentionally does not verify:

- Full live inventory and drift detection for upgrades (only services with
  deployments are observable via `railway deployment list`).
- That PostgreSQL logical databases, buckets, and volumes retain history.
- Real GitHub commit existence and Railway source-build success.
- Network egress and sandbox-broker profile behavior inside the provisioned VM.

These require gated live qualification against a real Railway project. See
[ADR-013](../ADR/013-live-client-deployment-vertical-slice.md) for the full
decision record.
