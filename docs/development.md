# Development Guide

This guide covers local setup, daily workflows, quality gates, acceptance-test
evidence, contract/codegen workflows, and lightweight docs testing for `shand-j/q2`.

## Prerequisites

- Python **3.11+**
- [`uv`](https://docs.astral.sh/uv/) for Python dependencies and virtualenvs
- Node.js **22+** and npm
- Git with `git-lfs` if you work with large test fixtures

## Initial setup

```bash
uv sync --extra dev
npm install
```

This installs the Python `qaas` package in editable mode, development tools
(ruff, mypy, pytest), and Node dependencies for the broker/tests.

## Repository layout essentials

| Path | Purpose |
|---|---|
| `prd/` | Canonical PRD bundle v1.1.0 (YAML source of truth + JSON) |
| `contracts/v1/` | Shared JSON Schemas and golden fixtures |
| `contracts/adapter-spi/v1/` | Language-neutral adapter SPIs and OpenAPI 3.1 bindings |
| `contracts/x-qaas/v1/` | Validated OFS v0.2.0 extensions |
| `src/qaas/` | Python implementation (`contracts`, `deployment`, `orchestration`, `evidence`, `events`, `knowledge`, `inference`, `acceptance`, `proposals`, `consultant`, `ops`, `workflows`, etc.) |
| `services/sandbox-broker/` | Node.js 22/TypeScript Railway Sandbox broker |
| `services/q2-team-orchestrator/` | Team orchestrator service |
| `tests/` | Unit, contract, and OFS tests |
| `docs/` | Architecture, runbooks, release evidence, and consultant docs |
| `governance/` | Threat model, action matrix, component inventory, invariants, license register |

## Common development workflows

### Run the test suite with AT evidence

```bash
uv run pytest --at-report=docs/release/at-001-report.json
```

The `--at-report` plugin writes a deterministic JSON report keyed by
`@pytest.mark.at("AT-xxx-yy")` markers. Branch coverage must stay `>=80%`.

### Render and preflight a synthetic instance

```bash
export QAAS_INSTANCE_SIGNING_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
CFG=tests/fixtures/deployment/instance-consultancy-hosted.json

uv run python -m qaas.deployment.cli render --config "$CFG" --out .qaas/rendered
uv run python -m qaas.deployment.cli preflight --config "$CFG" --state .qaas/deployment-state.json
```

These commands use the offline `fake` Railway backend by default. Live Railway
operations require a project/environment-scoped token and remain fail-closed until
explicitly configured.

### Run the consultant smoke pack locally

```bash
uv run qaas-consultant init --instance synthetic-eng-alpha \
  --consultant dev-consultant --token "$(QAAS_CONSULTANT_MASTER_KEY=synthetic-key-64hexchars uv run python -c 'from qaas.consultant.credentials import default_credential_provider; print(default_credential_provider().expected_token(\"synthetic-eng-alpha\"))')" \
  --config tests/fixtures/deployment/instance-consultancy-hosted.json

uv run qaas-consultant smoke --instance synthetic-eng-alpha \
  --consultant dev-consultant --token <token> --synthetic-smoke
```

Use `--synthetic-smoke` only for local verification. Without it, the pack is
fail-closed and reports `unconfigured` for live-only seams.

### Start the control API locally (DI / test mode)

The production entrypoint is `qaas.api.main:app`. For local development you can
inject a `TemporalOrchestrationService` and `Authenticator` directly; otherwise
`create_app_from_env()` loads fail-closed configuration from the environment.

See `src/qaas/api/main.py` and `src/qaas/orchestration/api.py` for composition
examples. Do not run the control API with production secrets on a developer
workstation.

## Quality gates

Run these before any push. CI enforces them.

```bash
# Lint and format
uv run ruff check .
uv run ruff format --check .

# Strict static typing
uv run mypy

# Tests with branch coverage and AT report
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

# Cross-language RunSpec canonicalization / SHA-256 / HMAC vectors
npm test
```

If any gate fails, fix the root cause before committing. Do not bypass gates with
`# noqa` or `type: ignore` without a brief comment explaining why.

## Acceptance-test evidence

Acceptance tests use stable `@pytest.mark.at("AT-xxx-yy")` markers from
`prd/Agentic-QE-PRDs.yaml`. The `--at-report=<path>` plugin emits a deterministic
JSON report (no timestamps or durations) recording pass/fail/skip counts per AT ID.

- Commit AT evidence for the PRD you implement under `docs/release/at-xxx-report.json`.
- Do not overwrite another PRD's AT report unless you own that PRD.
- Keep AT IDs stable; changing an ID is a breaking documentation change.

## Contracts and codegen workflow

1. Edit the YAML PRD bundle or JSON Schema only if you own the corresponding PRD.
2. Regenerate the JSON bundle:
   ```bash
   uv run python -m qaas.contracts.bundle --write
   ```
3. Regenerate Pydantic/Python and TypeScript types:
   ```bash
   uv run python scripts/contracts/generate_contract_types.py
   ```
4. Run compatibility and fixture validation:
   ```bash
   uv run python scripts/contracts/check_contract_compat.py
   uv run python scripts/contracts/validate_fixtures.py
   ```
5. Breaking changes within major version `1` require a migration record in
   `prd/CHANGELOG.md` and an explicit major-version bump.

Never hand-edit `src/qaas/contracts/generated_types.py` or
`contracts/v1/generated/types.ts`.

## Docs testing

Docs are plain Markdown with relative links. Keep them accurate and avoid
broken internal links.

### Check internal links

A small docs-only link checker is provided at `docs/_scripts/check_links.py`:

```bash
uv run python docs/_scripts/check_links.py
```

It scans `README.md` and `docs/**/*.md`, extracts relative Markdown links, and
reports any path that does not resolve. Anchors are accepted but not verified.
External URLs are skipped.

### Style guidelines

- Use sentence case for headings.
- Prefer short sections, tables, and checklists.
- Use `path/to/file.ts:42` for code locations.
- Use synthetic values and `secret://`/`vault://`/`env-ref://` references only.
- Distinguish implemented offline/synthetic behavior from live-only seams.

## Security and contribution reminders

- Synthetic fixtures only; never commit client data or credentials.
- Plaintext secrets are rejected and redacted from validation diagnostics.
- Authors never approve or merge their own PR; independent QA/security review is
  required.
- Read [AGENTS.md](../AGENTS.md) before making changes.
