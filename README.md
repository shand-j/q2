# QaaS — Railway-First Deterministic Agentic QE

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Node 22+](https://img.shields.io/badge/node-22+-green.svg)](https://nodejs.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

`shand-j/q2` is the clean, versioned repository for the Railway-first Agentic Quality Engineering platform.

- **One independent Railway project per client engagement** (consultancy-hosted or client-hosted workspace), deployed via Railway TypeScript IaC (`.railway/railway.ts`).
- **Self-hosted Temporal on Railway** is the sole outer durable workflow, retry, and side-effect owner.
- **Thin Node.js 22/TypeScript Sandbox broker** executes policy-checked RunSpecs in one fresh, digest-pinned Railway Sandbox VM per attempt/shard with non-root execution and default-deny destination egress.
- **Railway PostgreSQL** (separate logical databases for app/evidence and Temporal) and an **S3-compatible bucket** store metadata and original evidence; **OpenTelemetry** provides correlated telemetry.
- **Open Factory Spec (OFS) v0.2.0** with validated `x-qaas` extensions describes portable workers, skills, playbooks, automations, and benchmarks.
- **Agents and models are disabled in M0/M1** (`agent_authoring = false`). Deterministic execution and evidence come first.

See [ADR-005](docs/ADR/005-railway-first-platform.md) and [ADR-006](docs/ADR/006-clean-q2-repository-boundary.md) for the platform and repository boundary decisions.

## Documentation

- [Technical documentation portal](docs/README.md) — architecture, contracts, PRDs, ADRs, governance, runbooks, release evidence, and development guide.
- [Consultant task docs](docs/consultant/index.md) — launch, configuration, smoke/activation, operations, review, playbooks, handover/teardown, security, troubleshooting, and API reference.
- [Development guide](docs/development.md) — setup, toolchain, workflows, quality gates, AT evidence, and contracts/codegen.

## Repository Layout

| Path | Purpose |
|---|---|
| `prd/` | Canonical PRD bundle v1.1.0 (YAML source of truth, deterministic JSON, Draft 2020-12 schema, changelog) |
| `contracts/v1/` | Seven shared JSON Schemas (`InstanceConfig`, `EventEnvelope`, `ContextBundle`, `RunSpec`, `EvidenceBundle`, `Proposal`, `KnowledgeRecord`) |
| `contracts/adapter-spi/v1/` | Language-neutral adapter SPIs, OpenAPI 3.1 bindings, error taxonomy, and 13-state run state machine |
| `contracts/x-qaas/v1/` | Validated `x-qaas` OFS extension contract |
| `governance/` | Threat model, action matrix, component inventory, license register, and 15-invariant traceability |
| `templates/ofs/v0.2.0/` | Consultancy-hosted and client-hosted OFS v0.2.0 factories plus hash-verified upstream schemas |
| `src/qaas/contracts/` | Pydantic v2 models, redaction, validation, compatibility checker, and run state machine |
| `src/qaas/ofs/` | Safe OFS loader, cross-file/invariant validator, and deterministic mapper |
| `src/qaas/testing/` | Deterministic `--at-report` pytest plugin keyed by `AT-xxx-yy` IDs |
| `scripts/contracts/`, `scripts/ofs/` | CI validation, deterministic codegen, compatibility, and OFS CLI entrypoints |
| `services/` | Node.js 22/TypeScript workspace services (e.g. `sandbox-broker`, delivered by PRD-004) |
| `docs/` | Architecture, runbooks, release evidence, development guide, and consultant task documentation |

## Prerequisites

- Python **3.11+** (CI uses Python 3.11)
- [`uv`](https://docs.astral.sh/uv/) for Python dependency and virtualenv management
- Node.js **22+** and npm

## Setup

```bash
uv sync --extra dev
npm install
```

## Quality Gates

```bash
# Lint and format
uv run ruff check .
uv run ruff format --check .

# Strict static typing on the qaas package
uv run mypy

# Unit/contract/OFS tests with branch coverage (>=80%) and AT report
uv run pytest --at-report=docs/release/at-001-report.json

# Canonical PRD bundle validation and YAML -> JSON parity
uv run python -m qaas.contracts.bundle

# Deterministic Python/TypeScript contract type generation check
uv run python scripts/contracts/generate_contract_types.py --check

# Backward-compatibility check against the previous released bundle
uv run python scripts/contracts/check_contract_compat.py

# Golden contract fixture corpus + schema/Pydantic parity
uv run python scripts/contracts/validate_fixtures.py

# OFS v0.2.0 upstream provenance, schema, cross-file, and x-qaas validation
uv run python scripts/ofs/validate_ofs.py

# Cross-language RunSpec canonicalization / SHA-256 / HMAC vector (Node 22)
npm test
```

## Acceptance Evidence

Acceptance tests use stable `@pytest.mark.at("AT-xxx-yy")` markers. The `--at-report=<path>` plugin writes a deterministic JSON report (no timestamps or durations) recording pass/fail/skip counts per AT ID. PRD-001 evidence is committed at `docs/release/at-001-report.json`.

## Security & Contribution Rules

- Synthetic fixtures only; never commit client data or credentials.
- Plaintext secrets are rejected and redacted from validation diagnostics; use `secret://`, `vault://`, or `env-ref://` references.
- Authors never approve or merge their own pull requests; independent QA/security review is required.
- Read [AGENTS.md](AGENTS.md) before making changes.

## License

MIT — see [LICENSE](LICENSE). Third-party and managed-service boundaries are tracked in `governance/license-register.yaml`.
