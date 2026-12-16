# ADR-007: Railway Instance Deployment Blueprint and Reviewed-Plan Lifecycle

## Status

**Accepted** (2026-12-16)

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
(`project`, `group`, `service`, `postgres`, `bucket`, `volume`, `image`,
`preserve`, `defineRailway`).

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
  (project/environment-scoped) and `BROKER_SIGNING_KEYS_JSON`.
- `control-api` and `workflow-worker` never receive Railway API tokens; workers
  authenticate to the broker over private networking with `BROKER_SERVICE_TOKEN`.
- `AGENT_AUTHORING`, `EVENT_ACTIVATION`, and `INGESTION` default to `"false"` on
  all services; `agent_authoring=true` is rejected at contract validation.
- Inference defaults to disabled with `fallback_policy="fail_closed"`. When a
  client-provided endpoint is configured and unavailable, preflight and inference
  health checks fail closed with zero consultancy, public, or Railway fallback.

### 3. Real Alembic `preDeploy` migrations

`control-api` runs `python -m qaas.deployment.migrations` before startup. It
idempotently creates `qaas_app`, `qaas_evidence`, `temporal`, and
`temporal_visibility` using validated identifiers and discrete `PG*` credentials,
then runs Alembic `upgrade head` on `qaas_app` and `qaas_evidence` from
`src/qaas/deployment/migrations/`. Database `URL` objects are passed through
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

## References

- [ADR-005: Railway-First Platform](005-railway-first-platform.md)
- [ADR-006: Clean `shand-j/q2` Repository Boundary](006-clean-q2-repository-boundary.md)
- `docs/architecture/deployment.md`
- `docs/release/at-002-report.json`
- `docs/release/recovery-audit.md`
