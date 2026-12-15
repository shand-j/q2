# Railway-First M0/M1 Checkpoint Log (`shand-j/q2`)

Repository: `https://github.com/shand-j/q2`  
Base: `origin/main` (`59bb0e6`)  
Issue: [#2 — PRD-001 Foundation, Contracts, and Adapter Boundaries](https://github.com/shand-j/q2/issues/2)  
Branch: `feat/prd-001-foundation`

> All work in `shand-j/q2` starts from clean `origin/main` worktrees. No git history is imported from `/root/q-agent`; reviewed candidate paths at `52581ff` are salvaged selectively and remediated per `docs/release/recovery-audit.md`. Authors never approve or merge their own PRs.

| Slice | Branch / PR | Owning role | Paths | Validation | Acceptance IDs | Unresolved / follow-up |
|---|---|---|---|---|---|---|
| Wave 0 guardrails | `feat/prd-001-foundation` (PR pending) | Platform Architect | `pyproject.toml`, `uv.lock`, `package.json`, `package-lock.json`, `AGENTS.md`, `README.md`, `.gitignore`, `.editorconfig`, `LICENSE`, `src/qaas/testing/at_report.py`, `tests/conftest.py`, `.github/workflows/ci.yml` | `uv lock` (84 packages); `npm ci`; deterministic `--at-report` plugin | AT-001-04 (report determinism) | None |
| PRD bundle v1.1.0 reconciliation | `feat/prd-001-foundation` (PR pending) | Platform Architect | `prd/*` | Draft 2020-12 schema valid; zero Railway `const` lock-in; YAML↔JSON byte-identical regeneration; all 14 PRDs / 144 FRs / 28 NFRs / 74 ATs / 15 INVs preserved | AT-001-01, AT-001-04 | None |
| Canonical contracts & RunSpec v1 | `feat/prd-001-foundation` (PR pending) | Platform Architect | `contracts/*`, `src/qaas/contracts/*`, `scripts/contracts/*`, `tests/unit/contracts/*`, `tests/fixtures/contracts/*` | Ruff, strict MyPy, pytest + branch coverage; `check_contract_compat.py` compatible; Node 22 Ajv + `tsc` + HMAC vector verified | AT-001-01..AT-001-05 | PRD-004 must adopt canonical `RunSpec` and digest-pin broker `Dockerfile` base image |
| OFS v0.2.0 templates & validator | `feat/prd-001-foundation` (PR pending) | Platform Architect | `templates/ofs/v0.2.0/*`, `src/qaas/ofs/*`, `scripts/ofs/validate_ofs.py`, `tests/unit/ofs/*`, `tests/fixtures/ofs/*` | Upstream `PROVENANCE.json` SHA-256 verified against `/root/upstream-ref/ofs-v0.2.0`; consultancy + client `x-qaas` bindings validated against canonical `InstanceConfig` | AT-001-01, AT-001-02, AT-001-04 | None |
| Governance & ADRs | `feat/prd-001-foundation` (PR pending) | Platform Architect | `governance/*`, `docs/ADR/*`, `docs/architecture/runspec-v1.md`, `docs/release/recovery-audit.md` | 15/15 invariants traced in bundle and governance; `railway-ts-sdk` repo URL verified | AT-001-05 | Live Railway feasibility gates remain for PRD-002/PRD-004 |

## PRD-001 Final Gate Summary

Validated on Python 3.11.18 (`uv 0.13.13`, 84 locked packages) and Node 22+ (`npm 11.21.3`):

| Gate | Command | Result |
|---|---|---|
| Ruff lint | `uv run ruff check .` | All checks passed (0 errors) |
| Ruff format | `uv run ruff format --check .` | 174 files already formatted |
| MyPy strict | `uv run mypy` | Success: no issues found in 20 source files |
| Pytest + coverage (post-QA review B1–B5) | `uv run pytest --cov=qaas --cov-fail-under=80 --at-report=docs/release/at-001-report.json` | **286 passed**, **91.69%** branch coverage (gate >=80%; `canonical.py` 100%) |
| AT evidence | `docs/release/at-001-report.json` | 5/5 AT IDs passed (`AT-001-01`: 33, `AT-001-02`: 54, `AT-001-03`: 6, `AT-001-04`: 28, `AT-001-05`: 6); byte-identical across clean double runs |
| PRD bundle | `uv run python -m qaas.contracts.bundle` | PRD bundle v1.1.0 valid; YAML↔JSON semantically equal and byte-deterministic |
| Contract codegen | `uv run python scripts/contracts/generate_contract_types.py --check` | Python + TypeScript outputs up to date |
| Compatibility | `uv run python scripts/contracts/check_contract_compat.py` | `compatible: true` against `previous-bundle` (major 1 → 1) |
| RunSpec vector | `uv run python scripts/contracts/generate_runspec_vector.py --check` + `npm test` | ECMAScript float formatting, 16 number vectors, 5 fractional RunSpec vectors, `run_spec_sha256`, HMAC-SHA256, and shard keys verified in Python and Node (Ajv + strict `tsc`) |
| Fixtures & governance | `uv run python scripts/contracts/validate_fixtures.py` | 27 valid + 56 invalid fixtures pass; 15/15 invariants traced; `railway-ts-sdk` URL verified |
| OFS v0.2.0 | `uv run python scripts/ofs/validate_ofs.py --upstream-ref /root/upstream-ref/ofs-v0.2.0` | Upstream SHA-256 provenance intact; consultancy/client templates and `x-qaas` bindings valid |
| GitHub Actions CI (PR #20, pre-review head `2748817`) | [Run 49658722889](https://github.com/shand-j/q2/actions/runs/49658722889) | Both jobs green; post-review CI run recorded on PR #20 |

### Commits on `feat/prd-001-foundation`

- `a94fc09` `ci: add Wave 0 clean repository guardrails and AT report plugin`
- `4f409a0` `feat(prd): reconcile PRD bundle v1.1.0 and close audit caveats`
- `3c9098b` `feat(contracts): unify canonical RunSpec v1, SPIs, and governance`
- `43e5d37` `feat(ofs): add OFS v0.2.0 templates, validator, and x-qaas bindings`
- `0c724fa` `docs(release): add ADR-005/006, recovery audit, and PRD-001 AT evidence`
- `68ef3b7` `fix(ci): install Node 22 deps in Python job and surface subprocess diagnostics`
- `d4f80b3` `test(ofs): handle PermissionError when probing optional upstream reference`
