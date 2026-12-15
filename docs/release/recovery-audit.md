# PRD-001 Recovery Audit and Salvage Record (`shand-j/q2`)

**Date:** 2026-12-15 UTC  
**Branch:** `feat/prd-001-foundation` (from `origin/main` `59bb0e6`)  
**Decision record:** [ADR-006](../ADR/006-clean-q2-repository-boundary.md)  
**Independent audit input:** `/root/q2-goals/audit-keen-blue.md`  
**Secret statement:** No credentials, tokens, private keys, client data, or `.env` files were copied into `shand-j/q2`. All fixtures, keys, and HMAC vectors are synthetic and marked `test_only` where applicable.

## 1. Legacy Boundary

- **Rejected baseline (`48dfe04`):** Hackathon import containing LangGraph/Celery orchestration, direct local-disk Playwright execution, stub FastAPI routes, automatic `human_approved = True`, legacy `pyproject.toml`/`AGENTS.md`/`README.md`, `test-apps/`, and `tests/eval`. None of its code or git history was imported.
- **Rejected upstream playground:** `test-apps/playground` (Inflectra UI Test Automation Playground, Apache-2.0) is not product code and was excluded.
- **No git-history import:** `/root/q-agent` was never added as a remote, fetched, merged, or cherry-picked. Reviewed files were copied by path from `52581ff` into a clean `origin/main` worktree and remediated before commit.
- **No live Railway claim:** Zero live Railway tests were run in `/root/q-agent` or in PRD-001. Railway sandbox qualification remains a gated prerequisite for unreviewed execution (INV-007/009/010).

## 2. Resolution of the Five Independent Audit Caveats

| # | Audit caveat | Resolution in PRD-001 |
|---|---|---|
| 1 | `Agentic-QE-PRD-Schema.json` hardcoded Railway components via `"const"` | Replaced all 7 `"const"` entries under `architecture.default_components.properties` with portable structural validation (`type: string`, `minLength: 1`, descriptive annotations). Verified by `test_audit_caveat_1_bundle_schema_has_no_railway_const_lockin`, which validates a non-Railway component map against the schema. |
| 2 | `contracts/v1/instance-config.json` `$defs.hosting` lacked JSON Schema conditionals matching Pydantic | Added `allOf` `if/then` rules requiring `workspace`, `project`, `environment`, `stage` when `provider == "railway"` and `cluster_or_namespace` when `provider == "kubernetes"`. Added `invalid/instance-config-railway-missing-stage.json` and parametrized two-layer parity tests. |
| 3 | `INV-010` traceability omitted PRD-009 (`AT-009-04`) | Added `PRD-009` and `AT-009-04` to `INV-010` in both `prd/Agentic-QE-PRDs.yaml` and `governance/invariant-traceability.yaml`; verified all 15 invariants match across bundle and governance in `AT-001-05`. |
| 4 | `prd/CHANGELOG.md` omitted `FR-004-01`, `FR-004-08`, `FR-004-12` | Completed the PRD-004 entry to enumerate all 12 FRs (`FR-004-01` through `FR-004-12`), added a **RunSpec v1 Unification** section, and added a regression test asserting every PRD-004 requirement ID appears in `CHANGELOG.md`. |
| 5 | `governance/license-register.yaml` listed wrong `railway` repo; broker `Dockerfile` base image tag-pinned | Corrected `railway-npm-sdk.repository` to `https://github.com/railwayapp/railway-ts-sdk` (enforced in `validate_fixtures.py` and `AT-001-05`). The broker `Dockerfile` belongs to PRD-004 (`services/sandbox-broker`, outside PRD-001 ownership) and is flagged for PRD-004 to digest-pin before merge. |

## 3. RunSpec Divergence Resolution (PRD-001 vs PRD-004)

PRD-004 (`/root/worktrees/prd-004-sandbox-broker`) was inspected **read-only** (`services/sandbox-broker/src/contracts.ts`, `canonical.ts`, `policy.ts`, `profiles/runners/v1/unit-python.json`, `src/qaas/execution/models.py`).

One canonical `RunSpec` v1 now lives in `contracts/v1/run-spec.json` and `qaas.contracts.models.RunSpec`:

- **Policy:** `policy_ref` + embedded `policy` snapshot (`decision: "allow"`, `policy_version`, `checked_by`, `checked_at`). Version equality enforced when both are present; `policy` required before broker execution.
- **Environment class:** `ephemeral-nonprod`, `instance-local-integration`, `ephemeral`, `staging`, `synthetic`; `production` excluded (matches PRD-004 `POLICY_REJECTED` and INV-014).
- **`data_class`:** Restricted to `synthetic` and `internal` in M0/M1 in both JSON Schema (`RunDataClassification`) and Pydantic. No M0/M1 PRD requires broader classes.
- **Egress:** `egress_policy_ref` canonical; `egress_policy` accepted as a deprecated alias requiring equality when both are set.
- **Source & dependencies:** 40-hex Git `revision` + optional `suite_digest`; dependencies restricted to pinned `{name, image}` objects (`FR-004-03`).
- **Resources & write scope:** Canonical keys + PRD-004 aliases with equality checks; `write_scope.type` adds proposal-only `test_paths` and `branch`.
- **Shared golden fixture & vector:** `contracts/v1/examples/run-spec.json` (byte-identical to `tests/fixtures/contracts/valid/run-spec.json`) uses PRD-004's `unit-python@1.0.0` profile (`sha256:588625cb...`), image digest (`sha256:ef56ae98...`), and `netpol-unit-python-v1`. `contracts/v1/test-vectors/runspec-v1-vector.json` pins canonical JSON, `run_spec_sha256` (`sha256:707e2b35...`), HMAC-SHA256, and shard keys, verified independently by Node 22 (`scripts/contracts/verify_runspec_vector.mjs`).

Full details: `docs/architecture/runspec-v1.md`.

## 4. Additional Candidate Defects Fixed During Salvage

- **TypeScript codegen (`scripts/contracts/generate_contract_types.py`):**
  - Fixed `_const_name` turning `REQUESTED` into `R_E_Q_U_E_S_T_E_D`.
  - Fixed `CONTRACT_TITLES` comparison so all seven TypeScript interfaces are emitted (previously zero were emitted).
  - Fixed invalid `export interface X extends { ... }` syntax into valid `export interface X { ... }`, verified with `tsc --noEmit --strict`.
  - Added `--check` mode for CI drift detection.
- **Compatibility checker (`src/qaas/contracts/compatibility.py`):**
  - Fixed `_Resolver.resolve` failing to resolve local `#/$defs/...` references against the current document root.
  - Fixed JSON Schema type-name mapping (`str` → `string`) and `allOf`-composed `enum` extraction.
  - Made CLI report paths repo-relative for cross-machine determinism.
- **Canonical JSON (`src/qaas/contracts/canonical.py`):**
  - Fixed `UNDEFINED` sentinel filtering (`isinstance` check) and ECMAScript integral-float serialization (`1.0` → `1`, `-0.0` → `0`).
- **OFS validator & bindings (`src/qaas/ofs/validator.py`, `src/qaas/contracts/references.py`):**
  - Added runner and automation `engagementRef` / `runnerProfileRef` / `egressPolicyRef` consistency checks against `factory.yaml`.
  - Added `validate_x_qaas_references` and `validate_ofs_factory_references` binding OFS `x-qaas` refs and image digests to canonical `InstanceConfig`.
  - Removed the machine-specific `/root/upstream-ref/ofs-v0.2.0` default from `scripts/ofs/validate_ofs.py` and guarded optional reference probing against `PermissionError` under Python 3.11.18 for non-root CI users (`d4f80b3`).

## 5. Per-Artifact Salvage Decisions

| Path (copied from `/root/q-agent@52581ff`) | Decision |
|---|---|
| `prd/Agentic-QE-PRDs.yaml`, `prd/Agentic-QE-PRD-Schema.json`, `prd/Agentic-QE-PRD-Guide.md` | **Salvaged + fixed** (caveats 1–4; JSON regenerated deterministically from YAML) |
| `contracts/v1/*`, `contracts/x-qaas/v1/*`, `contracts/adapter-spi/v1/*` | **Salvaged + fixed** (hosting `if/then`, canonical RunSpec v1, regenerated `types.ts`) |
| `src/qaas/__init__.py` | **Replaced** with clean Railway-first package docstring |
| `src/qaas/contracts/*` | **Salvaged + fixed** (added `canonical.py`, `references.py`; fixed `compatibility.py`, `models.py`, `common.py`) |
| `templates/ofs/v0.2.0/*`, `src/qaas/ofs/*` | **Salvaged + verified** (`PROVENANCE.json` SHA-256 hashes match `/root/upstream-ref/ofs-v0.2.0` byte-for-byte; runner/automation checks added) |
| `governance/*` | **Salvaged + fixed** (`railway-ts-sdk` URL; all 15 invariants traced) |
| `docs/ADR/005-railway-first-platform.md` | **Salvaged** (references updated to ADR-006 / ADR index) |
| `docs/ADR/001*`, `002*`, `003*`, `004*`, `docs/ARCHITECTURE.md`, hackathon docs | **Rejected** (superseded by ADR-005/006; historical note in `docs/ADR/README.md`) |
| `scripts/generate_contract_types.py`, `scripts/check_contract_compat.py` | **Moved & fixed** into `scripts/contracts/`; added `validate_fixtures.py`, `generate_runspec_vector.py`, `verify_runspec_vector.mjs`, `scripts/ofs/validate_ofs.py` |
| `tests/unit/contracts/*`, `tests/fixtures/contracts/*`, `tests/unit/ofs/*`, `tests/fixtures/ofs/*` | **Salvaged + extended** (unified RunSpec fixtures, parity tests, AT plugin tests, OFS binding fixtures/tests) |
| `pyproject.toml`, `README.md`, `AGENTS.md`, `.gitignore`, `LICENSE`, `package.json`, `uv.lock`, `.github/workflows/ci.yml` | **Created fresh** for `shand-j/q2` (Python 3.11 `uv` + Node 22 workspaces; no hackathon dependencies) |
| `src/qaas/core`, `agents`, `test_creation`, `tasks`, `contextual`, `knowledge`, `nlp`, `api`, `test-apps/`, `tests/eval`, `tests/unit/test_state.py`, `.DS_Store` | **Rejected** (hard legacy boundary) |

## 6. Independent QA/Security Review Remediation (PR #20, `agent-5`)

Independent reviewer `agent-5` returned `REQUEST CHANGES` on head `2748817` with five blocking findings (B1–B5) and four hardening observations. All were reproduced and fixed with regression tests in `tests/unit/contracts/test_qa_review_regressions.py`:

| Finding | Root cause | Resolution |
|---|---|---|
| **B1 (HIGH):** Python vs Node canonical float divergence (`1e-05` vs `0.00001`, `1e-07` vs `1e-7`) | Python `json.dumps` switches to scientific notation below `1e-4` and pads exponents | Implemented ECMAScript `Number::toString` shortest round-trip formatting (`format_ecmascript_number` + recursive serializer in `src/qaas/contracts/canonical.py`), UTF-16 code-unit key sorting, and added 16 number vectors + 5 fractional RunSpec vectors (`0.00001`, `0.000001`, `1e-7`, `1.5`, `2.5`) verified in both Python and Node (`verify_runspec_vector.mjs`). |
| **B2 (HIGH):** camelCase/plural secret redaction bypass + array echo leak | `SENSITIVE_KEY_RE` required `_` boundaries; `_safe_jsonschema_message` fell back to `str(error.message)`; Pydantic `extra_forbidden` echoed offending property names in `loc` | Added camelCase/PascalCase boundary splitting, plural/compound credential key detection, and recursive literal collection (`redaction.py`). Replaced all JSON Schema fallback messages with echo-free validator/constraint messages, and redacted all path segments in `_format_path`. |
| **B3 (HIGH):** Non-zero `repair_limit` / `model_budget` aliases rejected | Default `0` canonical values were compared even when omitted by the caller | Alias equality now checks `self.model_fields_set` so it applies only when both keys are explicitly supplied; added `resolved_max_repair_iterations` and `resolved_model_budget_usd`. |
| **B4 (MEDIUM):** `approved_targets` URI format and `authorization_ref` parity | Python `jsonschema` ran without a `FormatChecker` and Pydantic used plain `str` | Registered `CONTRACT_FORMAT_CHECKER` (`uri` + strict UTC `date-time`), added non-mutating `UriString` in Pydantic, required `authorization_ref` for non-empty `approved_targets` in both JSON Schema and Pydantic, and verified parity against Node AJV. |
| **B5 (MEDIUM):** Direct `model_validate()` parity for ports, ints, and `secret_ref` | Non-strict Pydantic coerced `True`/`"1800"`; ports lacked `1..65535`; `secret_ref` used prefix-only pattern | Added `PortInt` (`1..65535`, strict), `JsonInt` (rejects booleans/strings), `StrictBool`, strict floats, and exact `SecretRef` pattern across all seven contracts and Adapter SPI models. |
| Hardening 1: `run_spec_sha256(dict)` skipped default normalization | Raw dicts were hashed as-is | `run_spec_sha256` now validates/normalizes mappings via `RunSpec.model_validate(...).canonical_wire_dict()`. |
| Hardening 2: Metadata/control-plane egress hosts accepted | Defense-in-depth gap | `EgressDestination` (JSON Schema `not.enum` + Pydantic) and `RunEnvironment.approved_targets` reject cloud metadata IPs/hostnames, Railway control APIs (`api.railway.app`, `backboard.railway.app`), and Kubernetes default API hosts. |
| Hardening 3: Tracked `.DS_Store` | Present in initial commit `59bb0e6` | Removed from git index (`git rm --cached .DS_Store`); remains ignored by `.gitignore`. |
| Hardening 4: CI cleanliness & action pinning | `git diff --exit-code` missed untracked files; actions pinned by major tag | CI now fails unless `git status --porcelain` is empty, and all third-party actions are pinned to full commit SHAs. |

### Concurrent `main` Update (PR #17) and CI Artifact Isolation

While PR #20 was in review, `origin/main` advanced to `fd1a5b1` (PR #17, `delivery/prd-backlog`), adding `scripts/delivery/validate_backlog.py` without a `pyproject.toml`. Because PR CI validates the merge commit (`refs/pull/20/merge`), the new strict Ruff configuration flagged that unowned script. Per disjoint file ownership, `scripts/delivery` is excluded in `pyproject.toml` (`tool.ruff.extend-exclude`) until its owning workstream aligns it with Ruff; `src/qaas`, `tests/`, `scripts/contracts/`, and `scripts/ofs/` remain 100% strict. CI AT/coverage outputs are written to git-ignored `.artifacts/` so the `git status --porcelain` cleanliness gate verifies generated source files only.
