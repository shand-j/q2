# Architecture Decision Records (`shand-j/q2`)

| ADR | Title | Status | Notes |
|---|---|---|---|
| [005](005-railway-first-platform.md) | Railway-First Platform and Durable Orchestration Boundaries | Accepted (2026-12-14) | Default hosting on Railway, Temporal sole durable side-effect owner, Railway Sandbox VMs per attempt/shard, agents disabled in M0/M1. |
| [006](006-clean-q2-repository-boundary.md) | Clean `shand-j/q2` Repository Boundary and Candidate Salvage Provenance | Accepted (2026-12-15) | Rejects legacy `48dfe04` and git-history imports; records reviewed `52581ff` file salvage and canonical contract ownership. |
| [007](007-railway-instance-deployment.md) | Railway Instance Deployment Blueprint and Reviewed-Plan Lifecycle | Accepted (2026-12-16) | Per-engagement Railway TypeScript IaC, reviewed saved plans, credential isolation, and real Alembic `preDeploy` migrations. |
| [008](008-durable-orchestration.md) | Durable Orchestration and Side-Effect Ownership on Temporal | Accepted (2026-12-17) | Temporal + instance-local PostgreSQL as sole workflow/retry/side-effect owner; transactional ledger, unknown-outcome reconciliation, durable timer waits, TERM/KILL cancellation, and fail-closed M0/M1 agents/inference. |
| [009](009-sandbox-broker-trust-and-state.md) | Sandbox Broker Trust Boundary, Durable State, and Crash Recovery | Proposed (2026-12-16) | Fail-closed keyring/profile HMAC trust, copy-on-write single-writer state with mount/PID fencing, write-ahead provision intents, deterministic sessions, and PolicyDecision channel-trust boundary. |
| [010](010-webhook-gateway.md) | Webhook Gateway, Event Routing, Transactional Outbox, and Replay | Accepted (2026-12-19) | Constant-time provider verification, deterministic InstanceConfig policy/RunSpec compilation, `events` schema + `0004_events` migration, two-layer dedupe, transactional outbox, storm/rate-limit bounds, authenticated replay, and checkpointed polling. |
| [011](011-checkpointed-knowledge.md) | Checkpointed Ingestion, Instance-Local Knowledge, and ContextBundles | Accepted (2026-12-20) | Read-only scoped connectors with crash-safe checkpoints and content dedupe, pre-persistence PII/secret minimization, `knowledge` schema + `0005_knowledge` migration, fail-closed steward RBAC, metadata-first FTS/optional hybrid retrieval, deterministic token-budgeted ContextBundles, and confined export/restore. |
| [012](012-observability-economics.md) | Instance-Local Observability, Security Operations, and Engagement Economics | Proposed (2026-12-20) | Correlated scrubbed telemetry with outage outbox and independent evidence access, actionable runbook-linked alerts vs QE work items, least-privilege audited runbooks, sub-capacity pools and fail-closed warm-pool reset, and reconciled per-instance cost/outcome scorecards (`0006_operations` seam deferred until after PRD-007). |
| [013](013-live-client-deployment-vertical-slice.md) | Live-Client Railway Deployment Vertical Slice (Beta) | Proposed (2026-12-21) | Real-client source-build mode, `LiveIacDriver` via `railway` CLI, `qaas-consultant install` command, client readiness report, and explicit live-only caveats. |

## Historical Note on Legacy ADRs 001–004

The hackathon repository (`/root/q-agent@48dfe04`) contained ADRs 001 (LangGraph
as primary orchestrator), 002 (ChromaDB for vectors), 003 (FastAPI for REST API),
and 004 (Celery for distributed tasks). Per [ADR-006](006-clean-q2-repository-boundary.md),
those files are not carried into `shand-j/q2`:

- **ADR-001 & ADR-004:** Superseded for outer orchestration by [ADR-005](005-railway-first-platform.md)
  (self-hosted Temporal on Railway is the sole durable workflow/retry owner;
  Celery, Redis, and LangGraph outer orchestration are excluded).
- **ADR-002:** Optional future retrieval concern; M0/M1 uses Railway PostgreSQL
  full-text search (pgvector only as a later optional adapter).
- **ADR-003:** FastAPI remains the Python control API framework in the M0/M1
  dependency set; stub hackathon API routes are not carried forward.
