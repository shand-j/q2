# Agentic QE Machine-Readable PRD Pack

**Version:** 1.0.0  
**Status:** Ready for estimation and build planning  
**Architecture:** One independent infrastructure instance per client engagement; reusable code and templates, not a shared multi-tenant runtime

## Purpose

This pack decomposes the research architecture into 14 independently estimable product requirements documents. It is intended for platform engineers, QE engineers, security reviewers, consultant launch teams, and build agents.

The PRDs specify **what to build and how to prove it works**. They are not claims that the capabilities have already been implemented.

## Files

| File | Role |
|---|---|
| `Agentic-QE-PRDs.yaml.txt` | Canonical YAML bundle containing architecture, shared contracts, milestones, 14 PRDs, and invariant traceability |
| `Agentic-QE-PRDs.json.txt` | Semantically equivalent JSON rendering for tools that prefer JSON |
| `Agentic-QE-PRD-Schema.json.txt` | JSON Schema Draft 2020-12 for bundle structural validation |

The YAML and JSON files contain the same data. Choose one as the build-system input; do not edit both independently.

## PRD Map

| PRD | Milestone | Depends on | Build outcome |
|---|---|---|---|
| **PRD-001 — Foundation, Contracts, and Adapter Boundaries** | M0 | None | Seven schemas, fixtures, adapter interfaces, compatibility checks, license register, and invariant mapping |
| **PRD-002 — Independent Instance Deployment and Configuration** | M1 | 001 | Clean rendering, preflight, identity/secrets, independent hosting/inference profiles, inventory, upgrade, and rollback |
| **PRD-003 — Durable Orchestration and Side-Effect Ownership** | M1 | 001, 002 | Durable state machine, idempotency, approval waits, retry taxonomy, budgets, cancellation, and reconciliation |
| **PRD-004 — Sandboxed Deterministic Test-Execution Factory** | M1 | 001–003 | Testkube/Job execution, signed runner profiles, deterministic shards, reproducibility, isolation, and workload ceilings |
| **PRD-005 — Evidence Bundles, Artifact Storage, and Run History** | M1 | 001, 002, 004 | Complete integrity-protected evidence, safe artifact ingestion, retention, portable history, and reporting projections |
| **PRD-006 — Webhook Gateway, Event Routing, and Replay** | M2 | 001–005 | Verified events, EventEnvelopes, outbox/deduplication, storm controls, dead letters, replay, schedules, and polling fallback |
| **PRD-007 — Checkpointed Ingestion, Quality Knowledge, and ContextBundles** | M2 | 001, 002, 005, 006 | Narrow read-only ingestion, local knowledge, stewardship, full-text/optional vector retrieval, and bounded context |
| **PRD-008 — Per-Instance Inference Adapter and Budget Enforcement** | M3 | 001, 002, 007 | Separate chat/embedding routes, data-class controls, hard budgets, lineage, fail-closed behavior, and route qualification |
| **PRD-009 — Proposal-Only Test-Automation and Exploratory Agent Factory** | M3 | 003–005, 007, 008 | Mixed deterministic/agentic authoring, bounded repair and exploration, and reproducible Proposal drafts |
| **PRD-010 — Independent Quality Gates, Acceptance, and Proposal Publication** | M3 | 001, 004, 005, 009 | Independent behavioral/oracle/security gates, granular acceptance states, review, and idempotent publication |
| **PRD-011 — Consultant Launch Console, Review Queue, and QE Playbooks** | M2 | 002, 003, 005–007 | Nine-step launch, smoke pack, progressive activation, operational views, bounded review queues, and QE playbooks |
| **PRD-012 — Observability, Reliability, Security Operations, and Engagement Economics** | M2 | 002–006 | Correlated telemetry, actionable alerts, incident runbooks, capacity controls, cost attribution, and outcome scorecards |
| **PRD-013 — Private Evaluation, Release Qualification, and Blueprint Promotion** | M4 | 001–012 | Private task sets, controlled comparisons, fault/security injection, second-consultant rehearsal, canary, and rollback |
| **PRD-014 — Export, Restore, Handover, and Verified Teardown** | M4 | 002, 005, 007, 011, 012 | Signed exports, same-engagement restore, client handover, access revocation, retention, and orphan-free closure |

Dependencies are also encoded explicitly in each PRD's `depends_on` array. The table abbreviates consecutive ranges for readability; the YAML/JSON is authoritative.

## Milestone Activation

### M0 — Blueprint and contracts

Build PRD-001. Exit when contracts, fixtures, adapter boundaries, threat model, license register, and invariant traceability pass clean validation.

### M1 — Deterministic instance MVP

Build PRD-002 through PRD-005. Exit when a clean instance reproducibly runs and cancels existing tests, captures and exports complete evidence, and tears down cleanly. No agent or model is required. Full lifecycle restore and handover qualification occur in M4.

### M2 — Event activation and knowledge

Build PRD-006, PRD-007, PRD-011, and PRD-012. Exit when signed events trigger deduplicated deterministic work, ingestion resumes from checkpoints, and a consultant can complete the launch smoke test.

### M3 — Proposal-only agent factories

Build PRD-008, PRD-009, and PRD-010 to complete the target agentic-QE capability, after the deterministic path is qualified. Agent activation remains conditional per engagement and per task, and can be disabled for safety or cost. A deterministic-only deployment is a useful early or fallback configuration, but it is not completion of the agentic-QE build. PRD-010 is mandatory before any agent-originated proposal can be published.

### M4 — Engagement qualification and lifecycle

Build PRD-013 and PRD-014. Exit when a second consultant can launch a fresh instance and when export, restore, handover, rollback, and verified teardown pass.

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

1. Validate the selected bundle against the supplied schema.
2. Select a milestone and topologically order its PRDs using `depends_on`.
3. Implement only the selected PRD's `build_scope`; treat `non_goals` as explicit exclusions.
4. Preserve all global invariants and shared-contract semantics even when a requirement does not repeat them.
5. Implement acceptance tests using their stable IDs and emit machine-readable results against those IDs.
6. Do not mark a PRD complete until its requirements, linked acceptance tests, and `done_when` conditions pass.
7. Record blueprint, schema, runner, policy, model, and evaluation-set versions in the release evidence manifest defined by PRD-013.
8. Treat numeric NFR values as initial engineering targets. Changes require a versioned decision and updated acceptance evidence, not silent relaxation.

## Architecture Boundaries

The build must not introduce:

- A shared multi-tenant control plane or global tenant/workspace resolver
- A cross-instance client-memory service or background learning between engagements
- A mandatory centralized inference gateway
- Runtime state copied from one engagement to another
- Agent self-acceptance, autonomous business-oracle promotion, or direct production deployment
- A reporting or telemetry backend as the only copy of original test evidence

Reusability belongs in infrastructure modules, signed images, contracts, profiles, adapters, evaluation packs, smoke tests, and consulting playbooks. Runtime state remains local to each engagement instance.

## Validation Baseline

The supplied bundle has been checked for:

- JSON Schema conformance and duplicate YAML keys
- Exactly 14 PRDs and exact milestone membership
- An acyclic dependency graph with no dependency on a later milestone
- Unique requirement, NFR, test, and invariant identifiers
- Complete requirement-to-test and invariant-to-test references
- Seven shared contracts and 15 traced global invariants
- Equivalent YAML and JSON data
- No TODO, TBD, FIXME, or pending placeholders

Current content totals: **14 PRDs, 144 functional requirements, 28 nonfunctional requirements, and 74 acceptance tests**.
