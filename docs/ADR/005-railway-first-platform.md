# ADR-005: Railway-First Platform and Durable Orchestration Boundaries

## Status

**Accepted** (2026-12-14)

Supersedes the Kubernetes-first default hosting and execution decision in the
v1.0.0 Agentic QE PRD bundle. Clarifies and narrows ADR-001 (LangGraph) and
ADR-004 (Celery) for the Railway-first M0/M1 release.

## Context

The v1.0.0 Agentic QE build pack assumed cloud-agnostic Kubernetes with Helm,
Testkube (or Kubernetes Jobs), and gVisor/Kata isolation tiers as the default
delivery path. ADR-001 selected LangGraph as the primary orchestration
framework, and ADR-004 selected Celery with Redis for distributed task
processing.

Operating a Kubernetes control plane per client engagement imposes significant
provisioning, node-pool, and upgrade overhead for consultancy-led engagements.
Railway now supplies the default compute and hosting primitives needed by the
platform: per-engagement projects, TypeScript infrastructure as code, managed
PostgreSQL and S3-compatible buckets, self-hosted services, and ephemeral Linux
sandbox VMs.

At the same time, Railway deployment orchestration and native sandbox modes do
not provide durable business workflows, approval waits, compensation,
idempotent side-effect reconciliation, or destination-specific egress control.
`ISOLATED` sandboxes block private-service access but still permit outbound
internet traffic through NAT. The architecture must therefore assign each
responsibility to exactly one owner and prove security invariants explicitly
rather than assuming the hosting provider enforces them.

## Decision

Adopt **Railway-first** as the default hosting and operating platform for the
M0/M1 release (canonical PRD bundle v1.1.0), with the following ownership
boundaries.

### 1. Hosting and deployment: Railway

- Use **Railway TypeScript IaC (`.railway/railway.ts`)** plus the Railway CLI
  for repeatable project configuration, reviewed plans (`railway config plan`),
  installs, upgrades, and rollbacks.
- Provision **one Railway project per client engagement**, in either the
  consultancy's or the client's Railway workspace. Railway environments separate
  stages (`validation`, `development`, `staging`, `production`) within one
  engagement; they never separate different clients.
- Use Railway services for the Python/FastAPI control API, self-hosted Temporal,
  Python Temporal workers, a thin Node.js 22/TypeScript sandbox broker, and
  OpenTelemetry collection.
- Use **Railway PostgreSQL** with separate logical databases for application,
  run/evidence metadata and Temporal persistence, plus an instance-local
  **Railway S3-compatible bucket** for original evidence objects.

### 2. Durable orchestration: Temporal is the sole outer owner

- **Self-hosted Temporal on Railway** owns all outer durable workflows, state
  transitions, timers, approval/capacity waits, retries, compensation, budgets,
  and cancellation.
- Temporal activities are the **sole side-effect owners** for sandbox creation,
  command start, test execution, artifact finalization, notifications,
  inference calls, and proposal publication, backed by a transactional
  PostgreSQL side-effect ledger.
- Unknown outcomes from Railway sandbox operations or external providers must
  be reconciled by the original run/attempt/shard idempotency identity before
  any new creation is attempted.

### 3. Clarification of ADR-001 (LangGraph) and OFS

- ADR-001 is narrowed: **LangGraph is not the platform orchestrator**. It may
  only describe inner, worker-local agent state inside a single Temporal
  authoring activity in M3 or later, with outer retries disabled.
- Open Factory Spec (OFS v0.2.0) blueprints describe portable workers, skills,
  playbooks, automations, and benchmarks. OFS templates and LangGraph graphs
  must never own outer retries, side effects, or independent QE acceptance.
- In M0/M1, `agent_authoring` defaults to `false` and no model or agent loop is
  activated.

### 4. Clarification of ADR-004 (Celery)

- ADR-004 is superseded for the Railway-first release: **Celery and Redis are
  excluded** from the default Railway instance.
- Durable queuing, scheduling, and worker restart recovery are provided by
  Temporal and PostgreSQL rather than a second task queue and retry domain.

### 5. Execution and sandboxing: Railway Sandbox broker and fresh VMs

- A thin **Node.js 22/TypeScript Railway Sandbox broker** is the only component
  that holds a project/environment-scoped Railway API token and calls Railway
  control APIs. Agents, sandboxes, and RunSpecs never receive provider tokens.
- Every execution attempt/shard runs in **one fresh, digest-pinned Railway
  Sandbox VM**. Playwright native sharding and k6 distributed execution run
  beneath the common execution adapter.
- Sandboxes default to **`ISOLATED`** network mode; **`PRIVATE`** is permitted
  only when narrowly approved for an explicit internal test destination.
- A VM-level initialization step configures a **default-deny,
  destination-specific egress firewall**, drops privileges to a **non-root
  runner**, blocks cloud metadata and provider control APIs (Railway and
  Kubernetes APIs where present), and enforces command deadlines, TERM/KILL
  cancellation, bounded output, and explicit VM destruction (INV-007, INV-009,
  INV-010).

### 6. Excluded and optional-future components

Kubernetes, Helm, Testkube, Argo Workflows, Kubernetes Jobs, gVisor, Kata
Containers, Celery, and Redis are **not part of the default Railway release**.
They may return only as optional, separately qualified client-hosted adapters
behind the versioned contracts in `contracts/v1/` and `contracts/adapter-spi/v1/`.
Testkube's mixed MIT/TCL licensing review is conditional on selecting that
optional backend.

## Consequences

### Positive

- One toolchain and one Railway project per engagement reduce provisioning,
  operational, and cost-attribution complexity.
- Temporal provides durable execution, approval waits, and single-owner retry
  semantics without Redis/Celery or Kubernetes controllers.
- Versioned contracts, adapter SPIs, original evidence export, and Railway IaC
  preserve a viable exit path to client-hosted or Kubernetes adapters.

### Negative / Trade-offs

- Stronger dependency on Railway managed primitives (Sandboxes, PostgreSQL,
  buckets, TypeScript IaC) and Railway workspace concurrency/cost limits.
- Self-hosting Temporal and enforcing VM-level egress firewalls require
  explicit operational runbooks and adversarial qualification.
- Node.js 22/TypeScript is introduced for the sandbox broker alongside the
  Python control plane.

### Blocked Conditions

If Railway sandbox qualification cannot demonstrate VM isolation, non-root
execution, credential exclusion, default-deny destination-specific egress,
blocked metadata/Railway control API access, cancellation/reconnect semantics,
or complete cleanup, unreviewed execution on Railway must be reported as
**blocked**. Invariants INV-007, INV-009, and INV-010 must not be weakened or
silently waived.

## References

- `prd/Agentic-QE-PRDs.yaml` (v1.1.0) and `prd/CHANGELOG.md`
- `governance/threat-model.md` and `governance/action-matrix.yaml`
- Legacy ADR-001 (LangGraph) and ADR-004 (Celery): superseded/narrowed as
  recorded in [ADR-006](006-clean-q2-repository-boundary.md) and the
  [ADR index](README.md)
