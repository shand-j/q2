# AGENTS.md — `shand-j/q2`

Guidance for coding agents and engineers working in this repository.

## Architecture (Railway-first, PRD bundle v1.1.0)

- **One Railway project per client engagement** (consultancy-hosted or client-hosted workspace), configured with Railway TypeScript IaC (`.railway/railway.ts`) and reviewed saved plans. Environments separate stages within one engagement, never clients.
- **Self-hosted Temporal on Railway** (with instance-local PostgreSQL) is the **sole outer durable workflow, retry, and side-effect owner**. All sandbox creation, command start, artifact finalization, notifications, inference calls, and proposal publication go through policy-checked Temporal activities backed by the side-effect ledger.
- **Node.js 22/TypeScript sandbox broker** (`services/sandbox-broker`, npm workspace) is the only runtime component holding a project/environment-scoped Railway token. It compiles policy-checked RunSpecs and signed runner profiles into one fresh, digest-pinned Railway Sandbox VM per attempt/shard with a non-root runner and VM-level default-deny destination egress (`ISOLATED` default; `PRIVATE` only when narrowly approved). `ISOLATED` NAT alone is not egress control.
- **Storage & telemetry:** Railway PostgreSQL (separate logical databases for app/evidence and Temporal), one S3-compatible bucket per instance for original artifacts, and OpenTelemetry.
- **OFS v0.2.0:** `templates/ofs/v0.2.0/` uses validated `x-qaas` extensions for QE profile/egress/budget/evidence references. OFS blueprints never own outer retries or external side effects; OFS scorers are advisory-only and never grant QE acceptance.
- **Agents & models disabled in M0/M1:** `agent_authoring = false`, inference `disabled`/`fail_closed` with no consultancy/public fallback. In M3+, LangGraph/OFS may describe inner worker state inside a single Temporal activity only.

## Repository & Legacy Boundary

- `shand-j/q2` starts from a clean history. **Never** fetch, merge, cherry-pick, or add remotes from legacy `/root/q-agent` or import commit `48dfe04` (hackathon LangGraph/Celery/direct-Playwright/stub-API code).
- **Never** reintroduce `src/qaas/core`, `agents`, `test_creation`, `tasks`, `contextual`, `knowledge`, `nlp`, `execution/playwright_engine.py`, stub `api` routes, `test-apps/`, `tests/eval`, or automatic `human_approved = True`.
- Do not add LangGraph, LangChain, Celery, Redis, ChromaDB, Helm, Argo, gVisor, Kata, or Testkube to the default runtime. Kubernetes/Testkube are optional future adapters behind `contracts/` only.
- Python uses the `src/qaas` layout (`pyproject.toml` + `uv.lock`). Node services live under `services/*` (`package.json` workspaces, Node `>=22`).

## Canonical Contracts

- `prd/Agentic-QE-PRDs.yaml` is the single source of truth for the PRD bundle; regenerate `prd/Agentic-QE-PRDs.json` with `uv run python -m qaas.contracts.bundle --write`.
- `contracts/v1/*.json` (JSON Schema Draft 2020-12) and `src/qaas/contracts/models.py` (Pydantic v2) must stay in parity. `contracts/v1/RunSpec` is the single canonical RunSpec shared with the TypeScript broker; golden fixtures and canonicalization/HMAC vectors live in `contracts/v1/examples/` and `contracts/v1/test-vectors/`.
- Contract changes within major `1` must pass `scripts/contracts/check_contract_compat.py`. Breaking changes require a major version bump and an explicit migration record in `prd/CHANGELOG.md`.
- Regenerate types with `uv run python scripts/contracts/generate_contract_types.py`; never hand-edit `generated_types.py` or `contracts/v1/generated/types.ts`.

## Workflow & Quality Gates

- Make small conventional commits (`feat(contracts): ...`, `fix(prd): ...`, `docs(adr): ...`, `ci: ...`, `test(ofs): ...`).
- Respect disjoint file ownership across parallel PRDs; do not edit another PRD's paths without coordination.
- **Never approve or merge your own PR.** Every PR requires independent QA/security review (`needs-independent-qa`).
- Run before pushing:
  - `uv run ruff check .`
  - `uv run ruff format --check .`
  - `uv run mypy`
  - `uv run pytest --at-report docs/release/at-001-report.json` (branch coverage `>=80%`)
  - `uv run python -m qaas.contracts.bundle`
  - `uv run python scripts/contracts/generate_contract_types.py --check`
  - `uv run python scripts/contracts/check_contract_compat.py`
  - `uv run python scripts/contracts/validate_fixtures.py`
  - `uv run python scripts/ofs/validate_ofs.py`
  - `npm test`

## Security & Evidence

- Fixtures and templates must be synthetic only. Never commit tokens, private keys, `.env` files, or client runtime state.
- Reference secrets via `secret://`, `vault://`, or `env-ref://`; plaintext credential fields are rejected and redacted from diagnostics.
- Mark acceptance tests with `@pytest.mark.at("AT-xxx-yy")` using stable IDs from `prd/Agentic-QE-PRDs.yaml` and commit machine-readable AT evidence for the PRD you implement.
