# ADR-006: Clean `shand-j/q2` Repository Boundary and Candidate Salvage Provenance

## Status

**Accepted** (2026-12-15)

Establishes `shand-j/q2` as a clean-history repository, rejects the legacy
hackathon baseline and unreviewed candidate history, and defines the canonical
ownership and selective file-salvage rules for PRD-001.

## Context

Prior Agentic QE work exists in two places outside `shand-j/q2`:

1. **Legacy hackathon baseline (`/root/q-agent` commit `48dfe04`)**:
   - In-process LangGraph orchestration (`src/qaas/core`, `agents`),
     Celery/Redis task distribution, direct local-disk Playwright execution
     (`execution/playwright_engine.py`), stub FastAPI routes (`api/routes`),
     ChromaDB/vector experiments, `test-apps/` (including the upstream Inflectra
     playground), and an evaluation harness (`tests/eval`).
   - Automatic `human_approved = True` after a passing test-creation run,
     violating INV-008 (no self-acceptance) and INV-014 (proposal-only output).
   - Legacy `pyproject.toml` pulling LangChain, LangGraph, Celery, ChromaDB,
     sentence-transformers, Playwright, and other unused dependencies, plus an
     aspirational `README.md` and legacy `AGENTS.md`.
2. **Unverified post-`48dfe04` candidate work (`/root/q-agent` through `52581ff`)**:
   - Added PRD bundle v1.1.0, `contracts/`, `src/qaas/contracts/`,
     `templates/ofs/v0.2.0/`, `src/qaas/ofs/`, `governance/`, and ADR-005.
   - Never imported into `shand-j/q2` via git history. An independent recovery
     audit (`/root/q2-goals/audit-keen-blue.md`) identified five contract/PRD/
     governance caveats plus a RunSpec divergence between PRD-001 and PRD-004,
     and confirmed zero live Railway tests had been run in `/root/q-agent`.

Importing either history would carry broken baseline gates (1.37% coverage,
2,225 Ruff errors, 165 MyPy errors in the legacy baseline), prohibited runtime
dependencies, stub APIs, and ambiguous contract ownership into `shand-j/q2`.

## Decision

### 1. Clean repository history

- `shand-j/q2` starts from `origin/main` (`59bb0e6`). All implementation branches
  are created as fresh worktrees from `origin/main`.
- **Never** run `git fetch /root/q-agent`, `git remote add` pointing at
  `/root/q-agent` or `shand-j/q-agent`, `git merge`, or `git cherry-pick` from
  legacy/candidate repositories. Never push to `shand-j/q-agent`.
- Candidate files are salvaged **only** by copying specific reviewed paths at a
  pinned commit (`52581ff`) into a clean `q2` worktree, then applying audited
  fixes and validating them under `q2` CI gates.

### 2. Rejected artifacts (hard boundary)

The following are **excluded** from `shand-j/q2` and must not be reintroduced:

- `src/qaas/core`, `agents`, `test_creation`, `tasks`, `contextual`, `knowledge`,
  `nlp`, `execution/playwright_engine.py`, `api` stubs, `test-apps/`,
  `tests/eval`, `tests/unit/test_state.py`, `.DS_Store`, legacy `pyproject.toml`,
  and legacy `AGENTS.md`.
- Automatic `human_approved = True` or any agent self-acceptance path.
- Default runtime dependencies on LangGraph, LangChain, Celery, Redis, ChromaDB,
  Playwright (in the Python control plane), Helm, Argo, gVisor, Kata, or Testkube.
- Legacy hackathon ADRs 001 (LangGraph as primary orchestrator), 002 (ChromaDB),
  and 004 (Celery). Their constraints are superseded by ADR-005; only FastAPI as
  the control API framework carries forward into the M0/M1 dependency set.

### 3. Salvaged and remediated artifacts (provenance)

| Source (`/root/q-agent@52581ff`) | Disposition in `shand-j/q2` |
|---|---|
| `prd/*` | Salvaged; fixed all 5 audit caveats (portable bundle schema without Railway `const` lock-in, schema/contract parity, `INV-010` + `PRD-009`/`AT-009-04`, complete `CHANGELOG.md` incl. `FR-004-01/08/12`, deterministic YAML→JSON regeneration) |
| `contracts/v1/*`, `contracts/adapter-spi/v1/*`, `contracts/x-qaas/v1/*` | Salvaged; added `InstanceConfig.hosting` `if/then` parity, unified canonical `RunSpec` v1, regenerated `generated/types.ts` with all 7 interfaces |
| `src/qaas/contracts/*` | Salvaged; added `canonical.py` and `references.py`, fixed local `$ref` resolution and `allOf` enum handling in `compatibility.py`, aligned Pydantic models with JSON Schema |
| `scripts/generate_contract_types.py`, `scripts/check_contract_compat.py` | Moved to `scripts/contracts/`; fixed enum constant naming, TS interface emission, repo-relative report paths, and added `--check` |
| `templates/ofs/v0.2.0/*`, `src/qaas/ofs/*` | Salvaged; verified `upstream/PROVENANCE.json` SHA-256 hashes match `/root/upstream-ref/ofs-v0.2.0`; added runner/automation `x-qaas` consistency checks and `validate_ofs_factory_references` |
| `governance/*` | Salvaged; corrected `railway` SDK repository to `https://github.com/railwayapp/railway-ts-sdk`; verified all 15 invariants traced |
| `docs/ADR/005-railway-first-platform.md` | Salvaged as the platform decision record |
| `tests/unit/contracts/*`, `tests/fixtures/contracts/*`, `tests/unit/ofs/*`, `tests/fixtures/ofs/*` | Salvaged and extended with RunSpec unification, schema/Pydantic parity, AT report plugin, and OFS contract-binding tests |

### 4. Canonical contract ownership

- **`prd/Agentic-QE-PRDs.yaml`** is the single source of truth for the PRD bundle;
  `prd/Agentic-QE-PRDs.json` is generated deterministically and never edited by hand.
- **`contracts/v1/run-spec.json` + `qaas.contracts.models.RunSpec`** are the single
  canonical `RunSpec` v1 definition for both Python and the Node.js 22 sandbox
  broker (`services/sandbox-broker`, delivered by PRD-004). Downstream PRDs must
  import or generate from `contracts/` rather than defining parallel DTOs.
- **`contracts/v1/examples/run-spec.json`** and
  **`contracts/v1/test-vectors/runspec-v1-vector.json`** are the shared golden
  fixture and canonicalization/SHA-256/HMAC-SHA256/shard-key vector across languages.
- **`qaas.testing.at_report`** (`--at-report=<path>`) is the single repository-wide
  pytest plugin for `AT-xxx-yy` machine-readable acceptance evidence.

## Consequences

### Positive

- `q2` has a minimal, auditable dependency graph and passes strict Ruff, MyPy,
  branch-coverage (`>=80%`), contract, compatibility, OFS, and Node 22 vector gates
  from its first PR.
- Clear provenance separates reviewed design assets from rejected hackathon code.
- A single canonical RunSpec and shared test vector prevent Python/TypeScript
  contract drift between PRD-001 and PRD-004.

### Trade-offs

- Candidate history is not preserved in `q2` git history; provenance is recorded
  here and in `docs/release/recovery-audit.md` instead.
- Downstream PRDs (PRD-002 through PRD-005) must rebase their candidate DTOs onto
  `qaas.contracts.models.RunSpec` and the shared vector rather than copying files
  from `/root/worktrees/*`.

## References

- [ADR-005: Railway-First Platform](005-railway-first-platform.md)
- `docs/release/recovery-audit.md`
- `docs/architecture/runspec-v1.md`
- `AGENTS.md`
