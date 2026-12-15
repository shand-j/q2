# Agentic QE PRD Bundle Changelog

## 1.1.0 — 2026-12-14 (Railway-First Architecture Revision)

**Status:** Approved  
**Decision record:** [ADR-005](../docs/ADR/005-railway-first-platform.md)  
**Supersedes:** Bundle `1.0.0` (`architecture_revision: 2026-12-10`, status `ready_for_estimation`)

### Decision Summary

Bundle v1.1.0 changes the default hosting, deployment, execution, and sandbox platform from cloud-agnostic Kubernetes (Helm + Testkube/Kubernetes Jobs + gVisor/Kata) to **Railway-first**:

- **Railway TypeScript IaC (`.railway/railway.ts`)** with one Railway project per client engagement (consultancy-hosted or client-hosted workspace).
- **Self-hosted Temporal on Railway** with instance-local PostgreSQL as the **sole outer durable workflow and side-effect/retry owner**.
- **Thin Node.js 22/TypeScript Railway Sandbox broker** creating **one fresh, digest-pinned Railway Sandbox VM per attempt/shard**.
- **Railway PostgreSQL** (separate logical databases for app/evidence and Temporal), **Railway S3-compatible bucket**, and **OpenTelemetry**.

This is an explicit, versioned architecture decision. No Kubernetes-era requirement was silently waived: affected requirements and acceptance tests were rewritten to preserve or strengthen their original security, determinism, idempotency, and lifecycle intent on Railway.

### Explicit Replacements and Non-Waivers

| Area | v1.0.0 Default | v1.1.0 Default | Invariant Strength |
|---|---|---|---|
| Deployment | Helm/Terraform/GitOps on Kubernetes | Railway TypeScript IaC (`.railway/railway.ts`), one Railway project per engagement | Strengthened: reviewed `railway config plan` saved-plan digest recorded |
| Outer orchestration | Temporal with Argo alternative; ADR-001 LangGraph / ADR-004 Celery in repo | Self-hosted Temporal on Railway is sole durable side-effect/retry owner | Unchanged/strengthened: Celery/Redis and Argo excluded; LangGraph/OFS restricted to inner worker state in M3+ |
| Execution broker | Testkube standalone or Kubernetes Job broker | Thin Node.js 22/TypeScript Railway Sandbox broker | Unchanged: policy-checked RunSpecs and signed runner profiles only |
| Sandbox isolation | Kubernetes Jobs / Agent Sandbox with gVisor or Kata | Fresh pinned Railway Sandbox VM per attempt/shard, non-root runner, `ISOLATED` default (`PRIVATE` only when narrowly approved) | Unchanged/strengthened: VM-level default-deny destination egress firewall required; `ISOLATED` NAT alone is not accepted as egress control |
| Metadata & artifacts | Instance-local PostgreSQL and S3-compatible storage | Railway PostgreSQL (separate app/evidence and Temporal DBs) and Railway bucket with PostgreSQL metadata | Unchanged |
| Excluded from default | N/A | Kubernetes, Helm, Testkube, Argo, gVisor, Kata, Celery, Redis | Moved to `architecture.excluded_default_components` and `optional_future_boundaries` |

### Section-by-Section Changes

- **Bundle metadata:** `schema_version` and `bundle.version` set to `1.1.0`; `bundle.status` set to `approved`; `bundle.architecture_revision` set to `2026-12-14`.
- **`architecture`:**
  - Updated `default_components` (`deployment`, `orchestration`, `execution`, `sandbox`, `metadata`, `artifacts`, `inference`, `telemetry`).
  - Added `excluded_default_components` (`Kubernetes`, `Helm`, `Testkube`, `Argo Workflows`, `gVisor`, `Kata Containers`, `Celery`, `Redis`) and `optional_future_boundaries`.
  - Updated `reusable_assets` and `forbidden_runtime_dependencies` to prohibit agent/OFS outer retry ownership and direct provider/Railway control API access.
- **`global_invariants`:** Generalized `INV-010` to: "Network egress is default-deny with explicit destination policies; cloud metadata and provider control APIs (including Railway control APIs and Kubernetes APIs where present) are denied unless separately approved." All 15 invariants retain their identifiers and strengths; `INV-001` through `INV-009` and `INV-011` through `INV-015` are unchanged.
- **`shared_contracts`:**
  - `InstanceConfig.required_fields.hosting`: Railway `provider`, `workspace`, `project`, `environment`, `region`, `stage` (replacing mandatory `cluster_or_namespace`/`node_pools`; those fields remain optional/deprecated in `contracts/v1/instance-config.json` solely for v1.0.0 wire compatibility).
  - `InstanceConfig.required_fields.resource_inventory`: covers `services`, `databases`, `buckets`, `volumes`, `variables`, `domains`, `tokens`, `schedules`, `sandboxes`, `checkpoints`, `deployments`, and identity destinations.
  - `InstanceConfig.required_fields.execution_policy`: adds `sandbox_profile` (`ISOLATED` default) and `retry_ownership: temporal`.
  - `RunSpec.required_fields.environment`: adds `region`, `network_isolation`, `resource_size`, and `sandbox_profile`.
  - `EvidenceBundle.required_fields.environment`: records `sandbox_vm_id`, `image_digest`, `region`, `resource_size`, and `network_mode`.
  - Added `common_rules.outer_retry_owner` (`temporal`) and contract cross-field validation rules.
- **PRD-001 (v1.1.0):** Added `x-qaas` extension schema, OpenAPI 3.1 adapter bindings, deterministic Python/TypeScript codegen, and conditional Testkube licensing scope (`FR-001-03`, `FR-001-07`). `AT-001-01`..`AT-001-05` IDs and purposes preserved. Independent recovery-audit reconciliation in PRD-001:
  - Removed Railway-only `"const"` lock-in from `Agentic-QE-PRD-Schema.json` `architecture.default_components` so bundle schema validation stays structural and portable across hosting profiles.
  - Added JSON Schema `if/then` parity on `InstanceConfig.hosting` requiring `workspace`, `project`, `environment`, and `stage` when `provider == "railway"` (and `cluster_or_namespace` when `provider == "kubernetes"`).
  - Unified the canonical `RunSpec` v1 contract across PRD-001 and PRD-004 (see **RunSpec v1 Unification** below).
  - Added `PRD-009` / `AT-009-04` to `INV-010` traceability in both `Agentic-QE-PRDs.yaml` and `governance/invariant-traceability.yaml`.
  - Corrected the `railway` npm SDK repository to `https://github.com/railwayapp/railway-ts-sdk` in `governance/license-register.yaml`.
- **PRD-002 (v1.1.0):** Rewritten for `.railway/railway.ts`, per-engagement Railway projects, consultancy-hosted vs client-hosted workspaces/projects, full Railway resource preflight (`FR-002-04`), secret/token boundaries (`FR-002-06`), Railway resource inventory (`FR-002-07`), deployment-ID upgrade/rollback (`FR-002-08`), and per-engagement project isolation (`FR-002-09`). `AT-002-01`..`AT-002-04` updated accordingly.
- **PRD-003 (v1.1.0):** Self-hosted Temporal on Railway; explicit ownership of Railway sandbox/deployment effects (`FR-003-03`, `FR-003-09`); OFS/LangGraph confined to single authoring activity (`FR-003-10`); Railway API token restricted to broker/control boundary. `AT-003-02` and `AT-003-05` updated for Railway sandbox reconciliation and TERM/KILL + VM destruction.
- **PRD-004 (v1.1.0):** Policy-checked RunSpec and signed runner-profile compilation with rejection of arbitrary images, mutable tags, shell commands, host mounts, credentials, and unapproved targets (`FR-004-01`); replaced Testkube/Kubernetes Job adapters with the Railway Sandbox execution adapter (`FR-004-02`); pinned source/test revisions, runner and dependency image digests, lockfiles, browser/driver versions, locale, timezone, seeds, and synthetic-data snapshots (`FR-004-03`); deterministic shard keys and per-shard attempt lineage (`FR-004-04`); native Playwright sharding and k6 distributed execution (`FR-004-05`); fresh pinned VM per attempt/shard with non-root runner (`FR-004-06`); explicit INV-007/009/010 enforcement and default-deny egress firewall (`FR-004-07`); ephemeral dependencies using pinned images and synthetic data without a privileged Docker socket or cross-engagement network (`FR-004-08`); Railway workspace concurrency caps (`FR-004-09`); normalized terminal outcome taxonomy (`FR-004-10`); linked infrastructure retry attempts preserving prior logs/provenance (`FR-004-11`); safe ephemeral agent workspaces through the same adapter with `agent_authoring` disabled by default and provider control APIs forbidden (`FR-004-12`). `AT-004-01`..`AT-004-05` updated.
- **PRD-005, PRD-006, PRD-007, PRD-008, PRD-010, PRD-011 (v1.0.0 content retained):** Purposes and platform-neutral requirements unchanged; they consume the revised shared contracts and instance-local PostgreSQL/bucket boundaries.
- **PRD-009 (v1.1.0):** Prohibits direct provider/Railway API access by agents (`FR-009-07`, security controls, `AT-009-04`).
- **PRD-012 (v1.1.0):** Railway sandbox capacity/concurrency caps below workspace limits (`FR-012-06`), fresh-VM default with sanitized toolchain-only checkpoints (`FR-012-07`), Railway token revocation and sandbox destruction runbooks (`FR-012-05`), and Railway cost attribution (`FR-012-08`). `AT-012-03` and `AT-012-04` updated.
- **PRD-013 (v1.1.0):** Railway sandbox timeout/reconnect/unknown-outcome fault injection (`FR-013-06`), default-deny egress and Railway control API adversarial qualification (`FR-013-07`), Railway workspace/project profile rendering (`FR-013-08`). `AT-013-02` and `AT-013-04` updated.
- **PRD-014 (v1.1.0):** Railway project/workspace ownership handover (`FR-014-04`, `AT-014-03`), active sandbox destruction and Railway token revocation (`FR-014-05`), and verified teardown of Railway services, sandboxes, checkpoints, deployments, volumes, buckets, databases, variables, domains, tokens, and schedules (`FR-014-07`, `AT-014-05`).
- **Traceability:** Stable IDs preserved across all 14 PRDs, 144 FRs, 28 NFRs, 74 ATs, and 15 INVs. Dependency DAG, milestone membership, FR/NFR -> AT, and INV -> PRD/AT references revalidated.
- **Licensing (`governance/license-register.yaml`):** Testkube mixed MIT/TCL review is now conditional on selecting the optional Testkube backend. Exact records added for `railway` npm SDK (MIT, >=3.22.1), Railway CLI (MIT), `open-factory-spec` v0.2.0 (MIT, commit `cc7327b088b68f45a84b41153f2b9d6882b5b4cd`), Temporal (MIT), PostgreSQL (PostgreSQL License), FastAPI/Pydantic/SQLAlchemy/Alembic (MIT), OpenTelemetry (Apache-2.0), Playwright (Apache-2.0), k6 (AGPL-3.0, isolated runner boundary), MinIO/S3 boundary, Allure (Apache-2.0), and Node.js 22 (MIT).

### RunSpec v1 Unification (PRD-001 / PRD-004 Reconciliation)

PRD-001 and PRD-004 previously carried divergent RunSpec definitions. v1.1.0 defines **one canonical RunSpec v1** (`contracts/v1/run-spec.json` + `qaas.contracts.models.RunSpec`):

- **Policy authorization:** `policy` is an optional embedded `PolicyDecision` snapshot (`decision: "allow"`, `policy_version`, `checked_by`, `checked_at`) and `policy_ref` is an optional immutable versioned reference (`qaas://policy-bundles/<id>@v<semver>`). When both are present, `policy.policy_version` MUST equal the `policy_ref` version. A RunSpec MUST carry an `allow` policy snapshot (embedded or supplied identically on `StartExecutionRequest.policy`) before PRD-004 broker admission; the embedded snapshot is covered by `run_spec_sha256` and HMAC.
- **`environment.class`:** `ephemeral-nonprod` (default), `instance-local-integration`, `ephemeral`, `staging`, `synthetic`. `production` is excluded because the PRD-004 policy engine rejects it (`POLICY_REJECTED`) and INV-014 forbids automated production deployment.
- **`environment.data_class`:** Restricted to `synthetic` and `internal` in M0/M1 in both JSON Schema (`RunDataClassification`) and Pydantic. No PRD in M0/M1 requires `public`, `confidential`, or `restricted` RunSpecs; broader `DataClassification` values remain available for artifact/knowledge classification and explicit denial rules.
- **Egress policy:** `egress_policy_ref` is canonical (matching `InstanceConfig.network_policy.egress_policies[].policy_id` and OFS `x-qaas.egressPolicyRef`). The PRD-004 `egress_policy` spelling is accepted as a deprecated alias; if both are present they MUST be equal.
- **Source & dependencies:** `source.revision` remains a 40-hex Git commit SHA (consistent with `ContextBundle` and OFS `pinnedCommitSha`); optional `source.suite_digest` (`sha256:...`) pins the test suite for deterministic shard keys. `environment.dependencies` uses pinned `{name, image}` objects (`@sha256:...`), tightening PRD-004's unpinned string form per `FR-004-03`.
- **Target approval:** `approved_targets`, `external_target_approved`, and `authorization_ref` are explicit; `external_target_approved: true` requires a non-empty `authorization_ref`.
- **Resources & write scope:** Canonical resource keys (`deadline_seconds`, `max_repair_iterations`, `model_budget_usd`, `max_concurrent_shards`) accept PRD-004 aliases (`deadline`, `repair_limit`, `model_budget`, `shard_limit`) with equality checks when both are supplied. `write_scope.type` adds `test_paths` and `branch` (proposal-only, repository-relative `allowed_paths` required; never direct production deploys).
- **Shared golden vector:** `contracts/v1/examples/run-spec.json` (byte-identical to `tests/fixtures/contracts/valid/run-spec.json`) uses PRD-004's signed `unit-python@1.0.0` profile (`sha256:588625cb...`), image digest (`sha256:ef56ae98...`), and `netpol-unit-python-v1`. `contracts/v1/test-vectors/runspec-v1-vector.json` pins canonical JSON, `run_spec_sha256`, HMAC-SHA256, and deterministic shard-key outputs for both Python and Node.js 22.

### Blocked Conditions Carried Forward

Railway `ISOLATED` mode still permits outbound NAT traffic. Until VM-level default-deny egress, non-root execution, credential exclusion, and metadata/Railway control API denial are demonstrated in Railway sandbox qualification, unreviewed execution must remain **blocked** rather than declared compliant.
