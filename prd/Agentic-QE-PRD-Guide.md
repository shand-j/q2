# Agentic QE Machine-Readable PRD Pack

**Version:** 1.1.0  
**Status:** Approved  
**Architecture revision:** 2026-12-14  
**Architecture:** One independent Railway project per client engagement; reusable code, Railway TypeScript IaC, and templates, not a shared multi-tenant runtime

## Purpose

This pack decomposes the Agentic QE reference architecture into 14 independently estimable product requirements documents. It is intended for platform engineers, QE engineers, security reviewers, consultant launch teams, and build agents.

The PRDs specify **what to build and how to prove it works**. They are not claims that the capabilities have already been implemented.

Version 1.1.0 adopts the **Railway-first platform** recorded in [ADR-005](../docs/ADR/005-railway-first-platform.md) and [CHANGELOG.md](CHANGELOG.md). Kubernetes, Helm, Testkube, Argo, gVisor, Kata, Celery, and Redis are excluded from the default Railway release and remain optional future adapters only.

## Files

| File | Role |
|---|---|
| `Agentic-QE-PRDs.yaml` | Canonical YAML bundle containing architecture, shared contracts, milestones, 14 PRDs, and invariant traceability |
| `Agentic-QE-PRDs.json` | Deterministically generated JSON rendering (sorted keys, 2-space indent, trailing newline) |
| `Agentic-QE-PRD-Schema.json` | JSON Schema Draft 2020-12 (`1.1.0`) for bundle structural validation |
| `CHANGELOG.md` | Versioned v1.0.0 to v1.1.0 Railway-first decision record |
| `../contracts/v1/` | JSON Schema Draft 2020-12 definitions for the seven shared contracts |
| `../contracts/adapter-spi/v1/` | Language-neutral adapter SPIs, state machine, error taxonomy, and OpenAPI 3.1 binding |
| `../contracts/x-qaas/v1/extension.json` | Validated `x-qaas` extension schema for OFS v0.2.0 factory templates |
| `../governance/` | Threat model, action matrix, license register, component inventory, and invariant traceability |

The YAML file is canonical; `Agentic-QE-PRDs.json` is regenerated from it via `python -m qaas.contracts.bundle`. Do not edit both independently.

## Railway-First Default Architecture

| Layer | Default implementation |
|---|---|
| Deployment | Railway TypeScript IaC (`.railway/railway.ts`) with one Railway project per client engagement (consultancy-hosted or client-hosted workspace); environments separate stages within one engagement |
| Orchestration | Self-hosted Temporal on Railway with instance-local PostgreSQL; Temporal is the sole outer durable workflow and side-effect/retry owner |
| Execution | Thin Node.js 22/TypeScript Railway Sandbox broker with one fresh, digest-pinned sandbox VM per attempt/shard |
| Sandbox | Railway Sandboxes (`ISOLATED` default, `PRIVATE` only when narrowly approved) with VM-level non-root runner and default-deny destination-specific egress firewall |
| Metadata | Railway PostgreSQL (separate logical databases for app/evidence and Temporal) |
| Artifacts | Railway S3-compatible bucket with PostgreSQL metadata; reporting is a replaceable projection |
| Retrieval | Railway PostgreSQL full-text search; optional pgvector |
| Inference | Thin per-instance provider adapter; optional LiteLLM Proxy; disabled by default and `fail_closed` |
| Telemetry | OpenTelemetry |

OFS v0.2.0 blueprints and LangGraph may describe inner worker-local agent work in later milestones only; neither may own outer retries, side effects, or independent QE acceptance.

## PRD Map

| PRD | Milestone | Depends on | Build outcome |
|---|---|---|---|
| **PRD-001 — Foundation, Contracts, and Adapter Boundaries** | M0 | None | Seven schemas, x-qaas extension, fixtures, adapter SPIs, deterministic codegen, compatibility checks, license register, and invariant mapping |
| **PRD-002 — Independent Instance Deployment and Configuration** | M1 | 001 | Railway TypeScript IaC, per-engagement Railway projects, preflight, reviewed plans, consultancy/client hosting and inference profiles, inventory, upgrade, and rollback |
| **PRD-003 — Durable Orchestration and Side-Effect Ownership** | M1 | 001, 002 | Self-hosted Temporal state machine, idempotency, approval waits, retry taxonomy, budgets, cancellation, and reconciliation |
| **PRD-004 — Sandboxed Deterministic Test-Execution Factory** | M1 | 001–003 | Railway Sandbox execution broker/adapter, fresh pinned VM per shard, signed runner profiles, deterministic shards, reproducibility, default-deny egress, and workload ceilings |
| **PRD-005 — Evidence Bundles, Artifact Storage, and Run History** | M1 | 001, 002, 004 | Complete integrity-protected evidence in Railway bucket/PostgreSQL, safe artifact ingestion, retention, portable history, and reporting projections |
| **PRD-006 — Webhook Gateway, Event Routing, and Replay** | M2 | 001–005 | Verified events, EventEnvelopes, outbox/deduplication, storm controls, dead letters, replay, schedules, and polling fallback |
| **PRD-007 — Checkpointed Ingestion, Quality Knowledge, and ContextBundles** | M2 | 001, 002, 005, 006 | Narrow read-only ingestion, local knowledge, stewardship, full-text/optional vector retrieval, and bounded context |
| **PRD-008 — Per-Instance Inference Adapter and Budget Enforcement** | M3 | 001, 002, 007 | Separate chat/embedding routes, data-class controls, hard budgets, lineage, fail-closed behavior, and route qualification |
| **PRD-009 — Proposal-Only Test-Automation and Exploratory Agent Factory** | M3 | 003–005, 007, 008 | Mixed deterministic/agentic authoring in fresh sandboxes, no direct provider/Railway API access, bounded repair/exploration, and reproducible Proposal drafts |
| **PRD-010 — Independent Quality Gates, Acceptance, and Proposal Publication** | M3 | 001, 004, 005, 009 | Independent behavioral/oracle/security gates, granular acceptance states, review, and idempotent publication |
| **PRD-011 — Consultant Launch Console, Review Queue, and QE Playbooks** | M2 | 002, 003, 005–007 | Nine-step launch, smoke pack, progressive activation, operational views, bounded review queues, and QE playbooks |
| **PRD-012 — Observability, Reliability, Security Operations, and Engagement Economics** | M2 | 002–006 | Correlated telemetry, actionable alerts, incident runbooks, Railway sandbox capacity/concurrency caps, cost attribution, and outcome scorecards |
| **PRD-013 — Private Evaluation, Release Qualification, and Blueprint Promotion** | M4 | 001–012 | Private task sets, controlled comparisons, Railway sandbox fault/security qualification, second-consultant rehearsal, canary, and rollback |
| **PRD-014 — Export, Restore, Handover, and Verified Teardown** | M4 | 002, 005, 007, 011, 012 | Signed exports, same-engagement restore, Railway project/workspace handover, access revocation, retention, and verified orphan-free teardown |

Dependencies are also encoded explicitly in each PRD's `depends_on` array. The table abbreviates consecutive ranges for readability; the YAML/JSON is authoritative.

## Milestone Activation

### M0 — Blueprint and contracts

Build PRD-001. Exit when contracts, fixtures, adapter boundaries, threat model, license register, and invariant traceability pass clean validation (`AT-001-01` through `AT-001-05`).

### M1 — Deterministic instance MVP

Build PRD-002 through PRD-005. Exit when a clean per-engagement Railway project reproducibly runs and cancels existing tests in fresh Railway Sandbox VMs, captures and exports complete evidence, and tears down cleanly. No agent or model is required (`agent_authoring = false`). Full lifecycle restore and handover qualification occur in M4.

### M2 — Event activation and knowledge

Build PRD-006, PRD-007, PRD-011, and PRD-012. Exit when signed events trigger deduplicated deterministic work, ingestion resumes from checkpoints, and a consultant can complete the launch smoke test.

### M3 — Proposal-only agent workers

Build PRD-008, PRD-009, and PRD-010 to complete the target agentic-QE capability, after the deterministic path is qualified. Agent activation remains conditional per engagement and per task, and can be disabled for safety or cost. A deterministic-only deployment is a useful early or fallback configuration, but it is not completion of the agentic-QE build. PRD-010 is mandatory before any agent-originated proposal can be published.

### M4 — Engagement qualification and lifecycle

Build PRD-013 and PRD-014. Exit when a second consultant can launch a fresh Railway project and when export, restore, Railway workspace/project handover, rollback, and verified teardown pass.

## Machine-Readable Conventions

- `global_invariants` contains 15 architecture rules that apply across PRDs.
- `shared_contracts` defines InstanceConfig, EventEnvelope, ContextBundle, RunSpec, EvidenceBundle, Proposal, and the internal KnowledgeRecord schema.
- `milestones` maps PRDs to usable capability releases and defines exit gates.
- `prds[].requirements` contains functional requirements with stable `FR-xxx-yy` identifiers.
- `prds[].nonfunctional_requirements` contains measurable initial targets with stable `NFR-xxx-yy` identifiers.
- Every requirement has a `verified_by` array linking to acceptance tests in the same PRD.
- `prds[].acceptance_tests` contains structured `given`, `when`, and `then` cases with stable `AT-xxx-yy` identifiers.
- `prds[].done_when` defines the build-completion condition beyond individual test cases.
- `invariant_traceability` links every architecture invariant to implementing PRDs and acceptance tests.
- `build_completion_rule` defines dependency, required-agent-capability, conditional-activation, and evidence rules for the pack as a whole.

## Build-Agent Consumption

1. Validate the selected bundle against `Agentic-QE-PRD-Schema.json` and regenerate JSON deterministically.
2. Select a milestone and topologically order its PRDs using `depends_on`.
3. Implement only the selected PRD's `build_scope`; treat `non_goals` and `architecture.excluded_default_components` as explicit exclusions.
4. Preserve all global invariants and shared-contract semantics even when a requirement does not repeat them.
5. Implement acceptance tests using their stable IDs and emit machine-readable results against those IDs.
6. Do not mark a PRD complete until its requirements, linked acceptance tests, and `done_when` conditions pass.
7. Record blueprint, schema, runner, policy, sandbox image digest, and evaluation-set versions in the release evidence manifest defined by PRD-013.
8. Treat numeric NFR values as initial engineering targets. Changes require a versioned decision and updated acceptance evidence, not silent relaxation.
9. Run `railway config plan`, inspect the redacted saved plan, and obtain explicit approval before applying or performing destructive actions.

## Architecture Boundaries

The build must not introduce:

- A shared multi-tenant control plane or global tenant/workspace resolver
- A cross-instance client-memory service or background learning between engagements
- A mandatory centralized inference gateway
- Runtime state copied from one engagement to another
- Agent, LangGraph, or OFS blueprint ownership of outer retries or side effects
- Direct provider or Railway control API access from agents or sandboxes
- Agent self-acceptance, autonomous business-oracle promotion, or direct production deployment
- A reporting or telemetry backend as the only copy of original test evidence
- Kubernetes, Helm, Testkube, Argo, gVisor, Kata, Celery, or Redis in the default Railway release

Reusability belongs in Railway TypeScript IaC modules, signed digest-pinned images, contracts, profiles, adapters, evaluation packs, smoke tests, and consulting playbooks. Runtime state remains local to each engagement instance.

## Validation Baseline

The supplied v1.1.0 bundle has been checked for:

- JSON Schema Draft 2020-12 conformance (`1.1.0`) and duplicate-key-free parsing
- Exactly 14 PRDs, 5 milestones, 7 shared contracts, and exact milestone membership
- An acyclic dependency graph with no dependency on a later milestone
- Unique requirement, NFR, test, and invariant identifiers
- Complete requirement-to-test and invariant-to-test references
- 15 traced global invariants including generalized INV-010 provider-control API denial
- Byte-deterministic JSON generation and semantic YAML == JSON equivalence
- No TODO, TBD, FIXME, or pending placeholders

Current content totals: **14 PRDs, 144 functional requirements, 28 nonfunctional requirements, and 74 acceptance tests**.
