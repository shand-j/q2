# Q2 Architecture Overview

Q2 is a Railway-first, per-engagement Agentic Quality Engineering platform. Every
runtime resource, identity, secret, and retention policy belongs to exactly one
engagement instance. Temporal is the sole outer durable workflow, retry, and
side-effect owner. One fresh, digest-pinned Railway Sandbox VM runs each attempt
or shard.

This page gives a high-level map of the system. Follow the per-subsystem links
for implementation details, PRD boundaries, and acceptance-test evidence.

## Current milestone scope

- **M0 / M1** (deterministic instance MVP): contracts, deployment, orchestration,
  sandbox execution, and evidence are implemented and pass offline qualification.
  Live managed Railway PostgreSQL + S3 qualification is still pending.
- **M2** (events, knowledge, consultant console): webhook gateway, checkpointed
  ingestion, consultant launch/review/playbook workflows.
- **M3** (proposal-only agents): inference adapter, authoring factory, independent
  acceptance gates.
- **M4** (qualification and lifecycle): private evaluation, release qualification,
  export/restore, handover, verified teardown.

Agents and models are disabled by default in all milestones until explicitly
qualified and activated (`agent_authoring = false`).

## Component and module map

| Subsystem | Source modules | Docs | PRD | Purpose |
|---|---|---|---|---|
| **Contracts** | `src/qaas/contracts/`, `contracts/v1/`, `contracts/adapter-spi/v1/`, `contracts/x-qaas/v1/` | [Contracts](../README.md#contracts-and-canonical-prds) | PRD-001 | Canonical schemas, Pydantic models, adapter SPIs, OFS v0.2.0 extensions, compatibility checks. |
| **Deployment** | `src/qaas/deployment/`, `.railway/railway.ts` | [deployment.md](deployment.md) | PRD-002 | Render, preflight, plan, apply, upgrade, rollback, inventory, teardown of one Railway project per engagement. |
| **Orchestration** | `src/qaas/orchestration/`, `src/qaas/workflows/` | [durable-orchestration.md](../ADR/008-durable-orchestration.md) | PRD-003 | Temporal workflows, run state machine, side-effect ledger, idempotency, cancellation, reconciliation. |
| **Execution** | `services/sandbox-broker/`, `src/qaas/orchestration/ports.py`, `src/qaas/orchestration/broker_provider.py` | [sandbox-broker.md](sandbox-broker.md) | PRD-004 | Node.js 22 broker that compiles policy-checked RunSpecs into fresh Railway Sandbox VMs. |
| **Evidence** | `src/qaas/evidence/`, `src/qaas/api/main.py` | [control-api-evidence.md](control-api-evidence.md) | PRD-005 | EvidenceBundle registry, artifact upload/finalization, completeness, retention, `/v1/evidence`. |
| **Events** | `src/qaas/events/` | [webhook-gateway.md](webhook-gateway.md) | PRD-006 | Webhook ingress, EventEnvelope normalization, dedupe, outbox, replay, polling connectors, `/v1/events`. |
| **Knowledge** | `src/qaas/knowledge/` | [knowledge.md](knowledge.md) | PRD-007 | Checkpointed ingestion, KnowledgeRecord versioning, ContextBundles, retrieval. |
| **Inference** | `src/qaas/inference/` | [inference.md](inference.md) | PRD-008 | Per-instance chat/embedding adapter, budgets, fail-closed routes, kill switches. |
| **Proposals** | `src/qaas/proposals/` | [proposal-agents.md](proposal-agents.md) | PRD-009 | Proposal-only authoring factory, bounded generation, task selection. |
| **Acceptance** | `src/qaas/acceptance/` | [independent-acceptance.md](independent-acceptance.md) | PRD-010 | Independent quality gates, reviewer registry, signed decisions, publication. |
| **Consultant** | `src/qaas/consultant/`, `src/qaas/documentation/` | [consultant-launch.md](consultant-launch.md), [Consultant docs](../consultant/index.md) | PRD-011 | Launch console, review queue, playbooks, `/v1/docs` documentation library. |
| **Operations** | `src/qaas/ops/` | [runbooks](../runbooks/README.md), [observability-economics.md](observability-economics.md) | PRD-012 | Telemetry, alerts, incident runbooks, capacity, cost/outcome scorecards. |
| **Lifecycle** | `src/qaas/lifecycle/` | [engagement-lifecycle.md](engagement-lifecycle.md) | PRD-014 | Export, restore, handover, verified teardown, closure report. |
| **Qualification** | `src/qaas/qualification/` | [private-evaluation-release.md](private-evaluation-release.md) | PRD-013 | Private evaluation harness, release qualification, blueprint promotion. |
| **Control API** | `src/qaas/api/` | [control-api-evidence.md](control-api-evidence.md) | PRD-001..005 | FastAPI control plane, authentication, router composition, `/healthz`. |
| **Documentation API** | `src/qaas/documentation/` | [Consultant API reference](../consultant/api.md) | PRD-011 | Read-only `/v1/docs` catalog/document/source endpoints. |

## Trust boundaries

The threat model defines six primary boundaries. Controls are fail-closed:
external input is untrusted, secrets stay out of sandboxes, and policy is
enforced by deterministic services outside prompts.

```text
[Consultant CLI / CI / Signed Webhooks]
        |  (TB-1: OIDC / HMAC-SHA256 verification)
        v
[Railway Service: FastAPI Control API + Policy PDP]
        |  (TB-2: authenticated internal API, idempotency key)
        v
[Railway Service: Self-hosted Temporal + Python Workers]
        |  (TB-3: policy-checked activities + PostgreSQL side-effect ledger)
        +--------------------> [Railway PostgreSQL: app/evidence DB & Temporal DB]
        |  (TB-4: scoped internal RPC; Railway token stays in broker)
        v
[Railway Service: Node.js 22/TS Sandbox Broker]
        |  (TB-5: Railway control API, project/env-scoped token)
        v
[Railway Sandbox VM: fresh pinned image per attempt/shard]
   - VM bootstrap: default-deny egress firewall, drop to non-root runner
   - Untrusted test code, browser, k6, API fuzzer
        |  (TB-6: destination-scoped short-lived upload URL)
        v
[Railway S3-compatible Bucket] <--> [Artifact Safety / Completeness Evaluator]
        |
        v
[Allure projection / Client Export]
```

See [Threat model](../../governance/threat-model.md) for risks, mitigations, and
blocked conditions.

## Data flow at a glance

1. A source event (webhook, schedule, poll, or manual consultant request) is
   verified and normalized into an `EventEnvelope`.
2. The event maps to a deterministic `StartRequest` with a canonical `RunSpec`.
3. Temporal owns the run workflow: provision shard, execute in a fresh Railway
   Sandbox VM, record shard results, finalize artifacts, evaluate completeness.
4. The sandbox broker holds the only project/environment-scoped Railway token and
   creates/destroys VMs. VMs run with default-deny egress, non-root runners, and
   no control-plane credentials.
5. Evidence (logs, results, screenshots, environment provenance) is staged by the
   broker and persisted to the instance-local PostgreSQL registry and S3 bucket.
6. For M3+ agentic work, proposals pass through independent acceptance gates and
   reviewer decisions before Temporal-owned publication.

## Deeper reading by role

- **Platform / infrastructure engineer:** [deployment.md](deployment.md),
  [sandbox-broker.md](sandbox-broker.md), [ops runbooks](../runbooks/README.md).
- **Workflow / backend engineer:** [engagement-lifecycle.md](engagement-lifecycle.md),
  [control-api-evidence.md](control-api-evidence.md).
- **Integration engineer:** [webhook-gateway.md](webhook-gateway.md),
  [knowledge.md](knowledge.md).
- **AI / agent engineer:** [inference.md](inference.md),
  [proposal-agents.md](proposal-agents.md), [independent-acceptance.md](independent-acceptance.md).
- **Release / qualification engineer:** [private-evaluation-release.md](private-evaluation-release.md),
  [engagement-lifecycle.md](engagement-lifecycle.md), [release evidence](../release/).
- **Consultant / operator:** [Consultant docs](../consultant/index.md),
  [consultant-launch.md](consultant-launch.md).
- **Security reviewer:** [Threat model](../../governance/threat-model.md),
  [ADR index](../ADR/README.md), [action matrix](../../governance/action-matrix.yaml).

## Implementation vs. live-only seams

Many modules include synthetic or in-memory backends for offline testing and
qualification. The following seams remain fail-closed until explicitly configured
with live credentials:

- `LiveRailwayBackend` in `src/qaas/deployment/backend.py` raises
  `MissingScopedTokenError` without a project/environment-scoped Railway token.
- Broker live mode requires `RAILWAY_TOKEN` on the broker service.
- Managed PostgreSQL + S3 evidence runs require real bucket/DB credentials.
- Inference endpoints are disabled by default (`inference_profile.enabled: false`).
- Agent authoring is disabled by default (`agent_authoring: false`).

Offline tests and synthetic smoke packs are real behavior, not claims that the
live path passes.
