# Architecture Decision Records (`shand-j/q2`)

| ADR | Title | Status | Notes |
|---|---|---|---|
| [005](005-railway-first-platform.md) | Railway-First Platform and Durable Orchestration Boundaries | Accepted (2026-12-14) | Default hosting on Railway, Temporal sole durable side-effect owner, Railway Sandbox VMs per attempt/shard, agents disabled in M0/M1. |
| [006](006-clean-q2-repository-boundary.md) | Clean `shand-j/q2` Repository Boundary and Candidate Salvage Provenance | Accepted (2026-12-15) | Rejects legacy `48dfe04` and git-history imports; records reviewed `52581ff` file salvage and canonical contract ownership. |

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
