# Q2 Technical Documentation

`shand-j/q2` is a Railway-first, per-engagement Agentic Quality Engineering platform.
Every runtime resource belongs to exactly one client engagement instance, agents and
models are disabled by default, and deterministic execution and evidence come first.

This portal links the architecture records, canonical contracts, PRDs, governance,
runbooks, release evidence, and task-oriented consultant documentation. All paths are
relative to the repository root unless noted.

## Quick links

| Audience | Start here |
|---|---|
| Consultants launching or operating an engagement | [Consultant docs index](consultant/index.md) |
| Platform engineers and new contributors | [Development guide](development.md) |
| Architects and reviewers | [Architecture overview](architecture/README.md) |
| Security reviewers | [Threat model](../governance/threat-model.md) · [Action matrix](../governance/action-matrix.yaml) · [ADR index](ADR/README.md) |
| Release owners | [M1 readiness](release/m1-readiness.md) · [Release evidence](release/) |

## Documentation map

### Architecture

- [Architecture overview](architecture/README.md) — current system layout, component map,
  trust boundaries, and deeper reading for every subsystem.
- Per-subsystem deep dives:
  - [Deployment and configuration](architecture/deployment.md) — Railway TypeScript IaC,
    render/preflight/plan/apply/rollback/teardown, signed inventory.
  - [Durable orchestration](ADR/008-durable-orchestration.md) — Temporal workflows,
    side-effect ledger, run state machine, cancellation, reconciliation.
  - [Sandbox broker and execution](architecture/sandbox-broker.md) — Node.js 22 broker,
    Railway Sandbox VMs, default-deny egress, runner profiles.
  - [Evidence runtime](architecture/control-api-evidence.md) — `/v1/evidence` API,
    artifact upload, bundle finalization, role-to-permission mapping.
  - [Webhook gateway](architecture/webhook-gateway.md) — event ingestion, dedupe,
    replay, polling connectors.
  - [Knowledge and ContextBundles](architecture/knowledge.md) — checkpointed ingestion,
  record versioning, retrieval, stewardship.
  - [Inference adapter](architecture/inference.md) — profile-owned routes, budgets,
    fail-closed behavior.
  - [Proposals and agents](architecture/proposal-agents.md) — proposal-only authoring
    factory, bounded generation.
  - [Independent acceptance](architecture/independent-acceptance.md) — quality gates,
    reviewer decisions, publication.
  - [Private evaluation and release qualification](architecture/private-evaluation-release.md) —
    release harness, blueprint promotion.
  - [Consultant launch console](architecture/consultant-launch.md) — CLI and optional
    web console for launch, smoke, activation, review queues, playbooks.
  - [Engagement lifecycle](architecture/engagement-lifecycle.md) — export, restore,
    handover, verified teardown.
  - [Observability and economics](architecture/observability-economics.md) — telemetry,
    alerts, cost/outcome scorecards.

### Contracts and canonical PRDs

- [PRD bundle (YAML source of truth)](../prd/Agentic-QE-PRDs.yaml) — v1.1.0, 14 PRDs,
  acceptance tests, global invariants, milestone map.
- [Deterministic JSON bundle](../prd/Agentic-QE-PRDs.json) — regenerated from YAML by
  `uv run python -m qaas.contracts.bundle`.
- [JSON Schemas](../contracts/v1/) — `InstanceConfig`, `EventEnvelope`, `ContextBundle`,
  `RunSpec`, `EvidenceBundle`, `Proposal`, `KnowledgeRecord`.
- [Adapter SPI](../contracts/adapter-spi/v1/) — language-neutral interfaces, OpenAPI 3.1,
  error taxonomy, 13-state run state machine.
- [OFS v0.2.0 extension](../contracts/x-qaas/v1/) — validated `x-qaas` extensions for
  QE profiles, egress, budget, and evidence references.

### Architecture Decision Records

- [ADR index](ADR/README.md) — accepted and proposed ADRs (005–012) plus notes on the
  legacy 001–004 boundary.

### Governance

- [Threat model](../governance/threat-model.md) — trust boundaries, Railway-specific
  threats, OWASP Agentic Top 10 mapping, blocked conditions.
- [Action matrix](../governance/action-matrix.yaml) — roles, actions, autonomy levels,
  invariants, required evidence.
- [Component inventory](../governance/component-inventory.yaml) — managed components and
  ownership.
- [Invariant traceability](../governance/invariant-traceability.yaml) — mapping each
  global invariant to implementing PRDs and acceptance tests.
- [License register](../governance/license-register.yaml) — repository, feature, and
  image-digest license evidence.

### Executable runbooks

- [Runbook index](runbooks/README.md) — versioned incident runbooks validated against
  `qaas.ops.runbooks`, with least-privilege roles and immutable audit chains.

### Release evidence

- [M1 readiness](release/m1-readiness.md) — exit-gate status, acceptance-test matrix,
  live spike results, blockers.
- [AT reports](release/) — `at-001-report.json` through `at-014-report.json`.
- [Container image notes](release/container-images.md) — digests, build blockers,
  unblocking paths.
- [Manifest schema](release/manifest-schema.md) — signed release manifest requirements.

### Development and consultant guides

- [Development guide](development.md) — setup, toolchain, workflows, quality gates,
  contract/codegen, docs testing.
- [Consultant docs](consultant/index.md) — task-oriented launch, configuration, smoke,
  activation, operations, review, playbooks, handover/teardown, security,
  troubleshooting, and API reference.

## Ownership and update rules

1. **PRDs are canonical.** `prd/Agentic-QE-PRDs.yaml` is the single source of truth.
   Regenerate `prd/Agentic-QE-PRDs.json` with `uv run python -m qaas.contracts.bundle`.
2. **Contracts and models stay in parity.** `contracts/v1/*.json` and
   `src/qaas/contracts/models.py` must match. Regenerate generated types with
   `uv run python scripts/contracts/generate_contract_types.py`.
3. **Do not hand-edit generated files.** `src/qaas/contracts/generated_types.py` and
   `contracts/v1/generated/types.ts` are generated.
4. **Disjoint ownership.** Each PRD owns specific source paths; do not edit another
   PRD's files without coordination. Docs are shared infrastructure and may link to
   any PRD-owned doc, but technical accuracy must be preserved.
5. **Synthetic fixtures only.** Never commit client data, tokens, private keys, or
   `.env` files. Reference secrets with `secret://`, `vault://`, or `env-ref://`.
6. **Independent review.** Every PR requires independent QA/security review; authors
   never approve or merge their own PR.
7. **Live claims must be qualified.** Docs must distinguish offline/synthetic behavior
   from live-only seams. Do not claim an unconfigured live path passes.

## Status of this documentation layer

- `docs/README.md`, `docs/development.md`, `docs/architecture/README.md`, and the
  `docs/consultant/` task set are introduced by this change.
- The read-only documentation library is mounted by the control API at `/v1/docs`
  (see [Consultant API reference](consultant/api.md)).
- For implementation status of each PRD, see the AT reports in `docs/release/` and the
  PRD bundle in `prd/Agentic-QE-PRDs.yaml`.
