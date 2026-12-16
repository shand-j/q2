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

## 2. Managed Resource Topology

Every resource is private by default, pinned by digest, and tagged with `QAAS_MANAGED_BY=qaas-blueprint`, `QAAS_BLUEPRINT_VERSION`, and `QAAS_INSTANCE_ID`.

| Group | Resource | Image / Engine | Networking & Health | State / Privilege |
|---|---|---|---|---|
| `Control` | `control-api` | `ghcr.io/shand-j/q2/control-api@sha256:...` (FastAPI, entrypoint delivered by PRD-003) | Private `control-api.railway.internal:8080`; `/healthz`; `preDeploy: ["python -m qaas.deployment.migrations"]` | Privileged (holds instance HMAC key + DB/bucket credentials; **no** Railway API token) |
| `Control` | `temporal-server` | `docker.io/temporalio/auto-setup@sha256:...` | Private `temporal-server.railway.internal:7233` | Sole outer durable workflow/retry owner |
| `Control` | `temporal-ui` | `docker.io/temporalio/ui@sha256:...` | Private `temporal-ui.railway.internal:8080`; `/healthz` | Internal only |
| `Control` | `otel-collector` | `docker.io/otel/opentelemetry-collector-contrib@sha256:...` | Private `otel-collector.railway.internal:4317`; `/healthz` | Instance-local telemetry |
| `Workers` | `workflow-worker` | `ghcr.io/shand-j/q2/workflow-worker@sha256:...` (`python -m qaas.workflows.worker`, PRD-003) | Private `workflow-worker.railway.internal:8080` | Privileged (Temporal side-effect owner; calls broker via `BROKER_SERVICE_TOKEN`) |
| `Execution` | `sandbox-broker` | `ghcr.io/shand-j/q2/sandbox-broker@sha256:...` (Node 22, PRD-004) | Private `sandbox-broker.railway.internal:8080`; `/healthz`; mounts `volume.broker-state` at `/data` | **Sole holder** of `RAILWAY_TOKEN` (project/environment-scoped) and `BROKER_SIGNING_KEYS_JSON` |
| `Data` | `postgres` + logical DBs | Railway `postgres("postgres")` with managed volume `volume.postgres` | Private `postgres.railway.internal:5432` | Stateful + privileged; daily backup schedule |
| `Data` | `artifacts` | Railway `bucket("artifacts")` (S3-compatible) | Private; credentials via `preserve()` | Stateful + privileged original evidence store |
| `Data` | `broker-state` | Railway `volume("broker-state")` | Mounted only on `sandbox-broker` | Stateful broker checkpoint/reconciliation store |

### Logical PostgreSQL databases and Alembic migrations

`postgres("postgres")` provisions the instance-local PostgreSQL server and its managed volume. Before `control-api` starts, its `preDeploy` hook runs:

```bash
python -m qaas.deployment.migrations
```

`run_db_migrations()`:

1. Connects using discrete `PGHOST`/`PGPORT`/`PGUSER`/`PGPASSWORD` variables via `sqlalchemy.engine.URL.create` (never an embedded-password URL in source or logs).
2. Idempotently creates four separate logical databases, validating each identifier against `^[a-z][a-z0-9_]{0,62}$`:
   - `qaas_app` — control-plane runs, workflow metadata, transactional side-effect ledger.
   - `qaas_evidence` — `EvidenceBundle` metadata, artifact manifests, retention/holds.
   - `temporal` — Temporal history/persistence.
   - `temporal_visibility` — Temporal visibility store.
3. Runs **Alembic `upgrade head`** (`src/qaas/deployment/migrations/`) on `qaas_app` and `qaas_evidence`, recording `deployment_instance_metadata` (`instance_id`, `blueprint_version`, `config_digest`, `schema_revision`, `applied_at`). Passing the `URL` object through `cfg.attributes` keeps credentials out of `configparser` and avoids `%`-interpolation failures.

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

## 5. Reviewed Saved-Plan Lifecycle (`AT-002-04`)

```text
render ──► preflight (read-only) ──► plan (saved digest) ──► reviewer approval
   ──► apply (exact plan_digest only) ──► poll deployments by ID to SUCCESS
   ──► signed inventory ──► upgrade / rollback ──► verified teardown
```

1. **Render:** `render_instance()` validates `InstanceConfig` through both JSON Schema and Pydantic (`validate_contract`), rejects plaintext secrets, verifies runner/service image digests and provenance, optionally validates OFS v0.2.0 factory bindings (`validate_ofs_factory_references`), statically checks `.railway/railway.ts` (no UUIDs, no `*.up.railway.app`, no private keys, `BLUEPRINT_VERSION` match, digest-pinned images), evaluates the graph via Node 22 (with a pure-Python fallback), enforces token isolation, and computes `config_digest = canonical_sha256(...)`.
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

- **Verified offline:** All 45 tests in `tests/unit/deployment/` (40 `@pytest.mark.at("AT-002-01".."AT-002-04")` cases) run against `InMemoryRailwayBackend` and the offline Node evaluator for `.railway/railway.ts`, plus `tsc --noEmit -p .railway/tsconfig.json` and offline SQLite Alembic migrations. Machine-readable evidence is in `docs/release/at-002-report.json`.
- **Fail-closed live boundary:** `LiveRailwayBackend` requires `env-ref://QAAS_RAILWAY_TOKEN` (or `--token-ref`) **and** `QAAS_RAILWAY_TOKEN_SCOPE=project_environment`. Without both, every live operation raises `MissingScopedTokenError` before any subprocess or network call. Even with a token present, unreviewed live mutations raise `DeploymentError` until live qualification is explicitly enabled.
- **Pending live qualification:** Real Railway workspace provisioning, `railway config plan` / `railway config apply --plan`, live deployment `SUCCESS` polling, cosign/sigstore verification against a live registry, live Temporal/PostgreSQL/bucket smoke runs, and adversarial VM egress qualification (`INV-007`/`009`/`010`, owned with PRD-004/PRD-013) remain **gated on scoped client/consultancy credentials and CTO plan approval**. No live Railway resources (including any `coglabs` workspace) were accessed or modified.
- **Downstream entrypoints:** `control-api` (`qaas.api.main:app`) and `workflow-worker` (`qaas.workflows.worker`) start commands reference modules owned by PRD-003; `services/sandbox-broker` is owned by PRD-004.
