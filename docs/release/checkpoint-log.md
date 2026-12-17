# Railway-First M0/M1 Checkpoint Log (`shand-j/q2`)

Repository: `https://github.com/shand-j/q2`  
Current `origin/main`: `037bdff` (PR [#18](https://github.com/shand-j/q2/pull/18) Lark collaboration merged 2026-12-17T12:34:57Z, on top of PR [#32](https://github.com/shand-j/q2/pull/32) sandbox-broker CI tests and PR [#39](https://github.com/shand-j/q2/pull/39) deployment rollback flag-guard merged 2026-12-17, and PR #27 PRD-002 Railway IaC `7194721` merged 2026-12-16)  
Integration branch: `delivery/m1-lead-integration`  
Coordination issue: [#25 — Scale cloud delivery to parallel specialist agents](https://github.com/shand-j/q2/issues/25)  
Completed M0 issue: [#2 — PRD-001 Foundation, Contracts, and Adapter Boundaries](https://github.com/shand-j/q2/issues/2) (`Done`)

> All work in `shand-j/q2` starts from clean `origin/main` worktrees. No git history is imported from `/root/q-agent`; reviewed candidate paths at `52581ff` are salvaged selectively and remediated per `docs/release/recovery-audit.md`. Authors never approve or merge their own PRs.

## M0 / PRD-001 Checkpoint (Merged 2026-12-15T22:46:09Z)

All PRD-001 slices landed via PR [#20](https://github.com/shand-j/q2/pull/20) (merge commit `fa8c233f4fb33356fceca64c905184d653e01792`, head `17fbaf0`) after independent QA approval and green required CI.

| Slice | Branch / PR | Owning role | Paths | Validation | Acceptance IDs | Unresolved / follow-up |
|---|---|---|---|---|---|---|
| Wave 0 guardrails | `feat/prd-001-foundation` (PR #20 merged) | Platform Architect | `pyproject.toml`, `uv.lock`, `package.json`, `package-lock.json`, `AGENTS.md`, `README.md`, `.gitignore`, `.editorconfig`, `LICENSE`, `src/qaas/testing/at_report.py`, `tests/conftest.py`, `.github/workflows/ci.yml` | `uv lock` (84 packages); `npm ci`; deterministic `--at-report` plugin; CI artifacts isolated in ignored `.artifacts/` | AT-001-04 (report determinism) | None |
| PRD bundle v1.1.0 reconciliation | `feat/prd-001-foundation` (PR #20 merged) | Platform Architect | `prd/*` | Draft 2020-12 schema valid; zero Railway `const` lock-in; YAML↔JSON byte-identical regeneration; all 14 PRDs / 144 FRs / 28 NFRs / 74 ATs / 15 INVs preserved | AT-001-01, AT-001-04 | None — v1.1.0 is now canonical and `approved` |
| Canonical contracts & RunSpec v1 | `feat/prd-001-foundation` (PR #20 merged) | Platform Architect | `contracts/*`, `src/qaas/contracts/*`, `scripts/contracts/*`, `tests/unit/contracts/*`, `tests/fixtures/contracts/*` | Ruff, strict MyPy, pytest + branch coverage; `check_contract_compat.py` compatible; Node 22 Ajv + `tsc` + HMAC vector verified | AT-001-01..AT-001-05 | PRD-004 must adopt canonical `RunSpec` and digest-pin broker `Dockerfile` base image |
| OFS v0.2.0 templates & validator | `feat/prd-001-foundation` (PR #20 merged) | Platform Architect | `templates/ofs/v0.2.0/*`, `src/qaas/ofs/*`, `scripts/ofs/validate_ofs.py`, `tests/unit/ofs/*`, `tests/fixtures/ofs/*` | Upstream `PROVENANCE.json` SHA-256 verified against `/root/upstream-ref/ofs-v0.2.0`; consultancy + client `x-qaas` bindings validated against canonical `InstanceConfig` | AT-001-01, AT-001-02, AT-001-04 | None |
| Governance & ADRs | `feat/prd-001-foundation` (PR #20 merged) | Platform Architect | `governance/*`, `docs/ADR/*`, `docs/architecture/runspec-v1.md`, `docs/release/recovery-audit.md` | 15/15 invariants traced in bundle and governance; `railway-ts-sdk` repo URL verified | AT-001-05 | Live Railway feasibility gates remain for PRD-002/PRD-004 |

### PRD-001 Final Gate Summary

Validated on Python 3.11.18 (`uv 0.13.13`, 84 locked packages) and Node 22+ (`npm 11.21.3`):

| Gate | Command | Result |
|---|---|---|
| Ruff lint | `uv run ruff check .` | All checks passed (0 errors) |
| Ruff format | `uv run ruff format --check .` | 174 files already formatted (pre-delivery validator) |
| MyPy strict | `uv run mypy` | Success: no issues found in 20 source files |
| Pytest + coverage (post-QA review B1–B5) | `uv run pytest --cov=qaas --cov-fail-under=80 --at-report=docs/release/at-001-report.json` | **286 passed**, **91.69%** branch coverage (gate >=80%; `canonical.py` 100%) |
| AT evidence | `docs/release/at-001-report.json` | 5/5 AT IDs passed (`AT-001-01`: 33, `AT-001-02`: 54, `AT-001-03`: 6, `AT-001-04`: 28, `AT-001-05`: 6); byte-identical across clean double runs |
| PRD bundle | `uv run python -m qaas.contracts.bundle` | PRD bundle v1.1.0 valid; YAML↔JSON semantically equal and byte-deterministic |
| Contract codegen | `uv run python scripts/contracts/generate_contract_types.py --check` | Python + TypeScript outputs up to date |
| Compatibility | `uv run python scripts/contracts/check_contract_compat.py` | `compatible: true` against `previous-bundle` (major 1 → 1) |
| RunSpec vector | `uv run python scripts/contracts/generate_runspec_vector.py --check` + `npm test` | ECMAScript float formatting, 16 number vectors, 5 fractional RunSpec vectors, `run_spec_sha256`, HMAC-SHA256, and shard keys verified in Python and Node (Ajv + strict `tsc`) |
| Fixtures & governance | `uv run python scripts/contracts/validate_fixtures.py` | 27 valid + 56 invalid fixtures pass; 15/15 invariants traced; `railway-ts-sdk` URL verified |
| OFS v0.2.0 | `uv run python scripts/ofs/validate_ofs.py --upstream-ref /root/upstream-ref/ofs-v0.2.0` | Upstream SHA-256 provenance intact; consultancy/client templates and `x-qaas` bindings valid |
| GitHub Actions CI (PR #20) | [Actions](https://github.com/shand-j/q2/actions) | Both required jobs green on merge head `17fbaf0` |

### Commits on `feat/prd-001-foundation`

- `a94fc09` `ci: add Wave 0 clean repository guardrails and AT report plugin`
- `4f409a0` `feat(prd): reconcile PRD bundle v1.1.0 and close audit caveats`
- `3c9098b` `feat(contracts): unify canonical RunSpec v1, SPIs, and governance`
- `43e5d37` `feat(ofs): add OFS v0.2.0 templates, validator, and x-qaas bindings`
- `0c724fa` `docs(release): add ADR-005/006, recovery audit, and PRD-001 AT evidence`
- `68ef3b7` `fix(ci): install Node 22 deps in Python job and surface subprocess diagnostics`
- `d4f80b3` `test(ofs): handle PermissionError when probing optional upstream reference`
- `db79403` `fix(contracts): harden secret redaction and JSON Schema/Pydantic parity`
- `a226f27` `ci: tighten workflow cleanliness, pin action SHAs, and refresh QA evidence`
- `dd3ffd0` `ci: exclude concurrently merged delivery scripts from PRD-001 Ruff gate`
- `17fbaf0` `ci: isolate CI AT and coverage outputs in ignored .artifacts directory`

---

## M1 Parallel Execution Checkpoint (2026-12-16 UTC)

Recorded by the Integration, Backlog & Release owner (branch `delivery/m1-integration`, worktree `/root/worktrees/m1-release-integration`). Full M1 gate tracking lives in `docs/release/m1-readiness.md`.

### Backlog, Project 5 & Tooling Integration

- **Live Project 5 (`shand-j` #5):**
  - `#2` (PRD-001) → `Done` / `P0` (issue closed by PR #20 merge `fa8c233`).
  - `#3` (PRD-002), `#4` (PRD-003), `#5` (PRD-004), `#6` (PRD-005) → `In progress` / `P0` (contract-backed preparation authorized by Technical Lead; completion gated on prerequisites + live Railway qualification).
  - `#16` (RAILWAY-SPIKE) → remains `Ready` / `P0` (live probes blocked on scoped `RAILWAY_TOKEN`; PR #19 remediating QA findings).
  - `#7`–`#15` (M2–M4) → remain `Todo` (`P1`/`P2`), gated on `depends_on`.
- **`scripts/delivery` Ruff debt cleared (PR #20 QA follow-up):** Fixed all 83 Ruff findings (71 `E501`, 6 `D103`, 2 `D102`, 1 `D101`, 1 `C420`, 1 `B007`, 1 `SIM102`) plus format drift in `scripts/delivery/validate_backlog.py`; removed `"scripts/delivery"` from `[tool.ruff] extend-exclude` in `pyproject.toml`. `uv run ruff check .` and `uv run ruff format --check .` pass repo-wide (177 files) with zero exclusions for `scripts/delivery`.
- **Validator aligned to landed v1.1.0 bundle:** `validate_backlog.py` now defaults to canonical `prd/Agentic-QE-PRDs.{json,yaml}` (v1.1.0, `approved`) instead of the superseded v1.0.0 root `.txt` snapshots, keeps stdlib-only runtime with guarded optional `yaml`, writes repo-relative evidence paths, and checks issue state dynamically against `project_status` (`Done` ↔ `CLOSED`, otherwise `OPEN`) alongside dynamic Project 5 and PR state comparison.
- **`delivery/prd-issue-map.json` & `DELIVERY-ORDER.md` synced:** Canonical v1.1.0 metadata, `INV-010` provider-control-API rule (adding `PRD-009` / `AT-009-04`), M1 `development` branches, PR #20 `MERGED`, PR #19 QA findings, and coordination PRs #18/#23/#24 recorded. `delivery/backlog-validation.json` regenerated: **14 passed, 0 failed, 0 skipped (exit 0)**.

### Active M1 Roster (9 concurrent specialists + Lead; disjoint ownership)

| # | Role | Owned paths | Branch / Worktree | PR & head | Status |
|---|---|---|---|---|---|
| 1 | QA/security reviewer — quota | Read-only review of PR #24 | detached `/root/q2-worktrees/qa-pr-24` | #24 `ff9dd56` | QA requested changes (B1 SIGHUP exit 129 at t+6s; missed real pauses; false-positive Lead resume; uncapped 60s retry) |
| 2 | QA/security reviewer — Lark router | Read-only review of PR #23 | detached `/root/q2-worktrees/qa-pr-23` | #23 `26fccfb` | QA requested changes (missing live group scope; `--reply-to` flag defect; premature dedup mark) |
| 3 | QA reviewer — Lark docs | Read-only review of PR #18 | detached `/root/q2-worktrees/qa-pr-18` | #18 `409d6f7` | QA approved; Lead review recorded (merge held for CI + Copilot gate) |
| 4 | Spike #16 remediation owner | `spikes/railway-feasibility/**`, `docs/release/railway-feasibility-spike.md` | `/root/q2-worktrees/railway-feasibility-spike` (`spike/railway-feasibility`) | #19 `dce65cf` | Fixing R1 (`setsid` orphan escape), R2 (`SPIKE-10` bytes), R3 (x32 seccomp) |
| 5 | PRD-002 Railway IaC owner | `.railway/**`, `src/qaas/deployment/**`, `tests/unit/deployment/**`, `docs/architecture/deployment*.md`, `docs/ADR/007-*` | `/root/worktrees/m1-prd-002-iac` (`feat/prd-002-railway-iac`) | Pending | Contract-backed preparation |
| 6 | PRD-003 Temporal + persistence owner | `src/qaas/orchestration/**`, `src/qaas/persistence/**`, `src/qaas/api/**`, `migrations/**`, `tests/unit/orchestration/**`, `tests/unit/persistence/**`, `docs/architecture/orchestration*.md` | `/root/worktrees/m1-prd-003-temporal` (`feat/prd-003-temporal`) | Pending | Contract-backed preparation |
| 7 | PRD-004 Sandbox broker owner | `services/sandbox-broker/**`, `tests/unit/execution/**`, `docs/architecture/sandbox-broker*.md` | `/root/worktrees/m1-prd-004-broker` (`feat/prd-004-sandbox-broker`) | Pending | Remediating recovered trust/signing/state defects |
| 8 | PRD-005 Evidence prep owner | `src/qaas/evidence/**`, `tests/unit/evidence/**`, `docs/architecture/evidence*.md` | `/root/worktrees/m1-prd-005-evidence` (`feat/prd-005-evidence`) | Pending | Preparation (persistence gated on PRD-003 DB patterns) |
| 9 | Integration, backlog & release owner | `delivery/**`, `scripts/delivery/**`, `docs/release/checkpoint-log.md`, `docs/release/m1-*`, `pyproject.toml` (Ruff exclude only) | `/root/worktrees/m1-release-integration` (`delivery/m1-integration`) | Pending | Ruff debt cleared; Project 5 + map synced; release logs updated |

### Current Release Blockers

1. **No `RAILWAY_TOKEN` in sandbox:** Live `SPIKE-01..12` exit `20` (`BLOCKED_MISSING_RAILWAY_CREDENTIALS`); Issue #16 stays open and PRD-004 unreviewed execution / M1 live qualification remain blocked. Protected `coglabs` website is untouched.
2. **PR #19 R1 fix in flight:** `setsid`/daemonized grandchildren survive `run-bounded.sh` SIGTERM/timeout at `dce65cf`; R2/R3 fixes also pending before QA re-review.
3. **Copilot `ACTOR_INELIGIBLE`:** `POST /pulls/{N}/requested_reviewers` for `copilot-pull-request-reviewer[bot]` returns success (HTTP 201) on #18/#19/#23/#24, but GitHub leaves `reviewRequests: []` and submits no Copilot review. Treated as an unresolved merge-gate blocker on every PR until resolved by the CTO/seat admin.
4. **Coordination PRs #23 and #24 have blocking QA findings:** PR #23 (`26fccfb`) lacks live group-event scope and has outbound `--reply-to` / premature-dedup defects; PR #24 (`ff9dd56`) SIGHUP-kills real resumes at t+6s (exit 129), misses real quota pauses, false-positives on the live Lead session, and retries every 60s uncapped. PR #18 (`409d6f7`) is QA-approved and Lead-reviewed but held for CI + Copilot gate.
5. **PRD-002..005 incomplete:** No M1 implementation PRs opened yet; prerequisite chain, Wave 5 fresh-context QA rehearsals, export/restore, and signed M1 manifest remain pending.

---

## M1 State Recovery Checkpoint (2026-12-16 UTC, second entry)

Recorded by the Integration, Backlog & Release owner (branch `delivery/m1-lead-integration`, worktree `/var/lib/q2/team/author-pr33/repo`). This entry supersedes stale PR-state records; full M1 gate tracking lives in `docs/release/m1-readiness.md`. *(Corrected per the independent QA reviews of PR #33 and the independent developer peer review at `bccafc7` on 2026-12-17: PR #23 approval/conflict state, the unverifiable PR #19/#27 QA-approval claims, the PR #28/#29 gate records, issue #40 gate set, the #19 retrospective outcome, the #32/#39/#18 merges, the #31/#38 live heads, the self-describing `--offline` committed validation report, and PRD-004/PRD-005 linked PRs in `development.pull_requests`.)*

### State Recovered

Delivery tracking docs (`m1-readiness.md`, `prd-issue-map.json`, `backlog-validation.json`) drifted from verified reality after the 2026-12-16 merge wave. Recovered state:

- **Merged on `main`:** PR #17 (backlog bootstrap), #19 (spike/railway-feasibility at `fb9c163`, head `341f99e` — R1–R4 remediation commits present; **no QA approval of the merged head recorded as a PR review on GitHub**; retrospective QA of the spike head **landed on #19 at 2026-12-16T19:18:44Z with verdict PASS-WITH-GAPS** — tree unchanged on `main` @ `7194721` at review time, R1–R4 verified fixed with executed proofs, two non-blocking gaps: no committed unit regression test for the exit-21 protected-env path, and the single-active-`run-bounded.sh`-per-UID constraint the M1 broker must serialize or cgroup), #20 (PRD-001 at `fa8c233`), #26 (delivery/m1-integration at `4ac4aad`), #27 (PRD-002 Railway IaC at `7194721`, head `e6e2325` — merged with green CI, sole QA review REQUEST CHANGES at `e6e2325`; no QA approval of the merged head on record; issue #3 intentionally left open pending live AT-002; PR #39 merged 2026-12-17T12:16Z fixing part of HIGH-3), #32 (sandbox-broker CI tests), and #18 (Lark collaboration at `037bdff`, head `0954deb`, merged 2026-12-17T12:34:57Z with green CI and QA + Lead approvals at `0954deb`).
- **Map data fixes:** RAILWAY-SPIKE PR #19 recorded `OPEN` → `MERGED`; PRD-002 `development.pull_requests` populated with PR #27 `MERGED`; PRD-004 `development.pull_requests` populated with PR #29 `OPEN` (`17fe2345`, `feat/prd-004-sandbox-broker`) and PRD-005 `development.pull_requests` populated with PR #28 `OPEN` (`460aeb71`, `feat/prd-005-evidence`) so `github_issues_live` live-verifies their state/head/URL; `coordination.open_pull_requests` records #23 (`716a5106`, `CONFLICTING`), #24 (`7da8b2cd`), #28 (`460aeb71`), #29 (`17fe2345`), #31 (`a18f18fe`), and #38 (`5e8c12b1`); `coordination.recently_merged_pull_requests` records #18 (`037bdff`), #39 (`fda5c47`), and #32 (`37c6852`).
- **Validator & committed report:** `delivery/backlog-validation.json` is the committed **`--offline`** run (`"mode": "offline"`): **9 passed, 0 failed, 5 skipped (exit 0)** — all five GitHub checks (`github_milestones`, `github_labels`, `github_issues_live`, `github_project_fields`, `github_project_items`) skip with reason `--offline specified`. A **live** run (`"mode": "live"`) executes the GitHub checks and requires **`gh >= 2.33`** (for `gh project`) plus **`read:project`** scope to execute the two Project 5 checks:
  - With `gh >= 2.33` and `read:project`: 14 checks execute (14 passed when Project 5 matches the map).
  - With `gh >= 2.33` without `read:project`: `validate_backlog.py` skips only OAuth/GraphQL scope denials on `github_project_fields` / `github_project_items` (**12 passed, 0 failed, 2 skipped**, exit 0).
  - In this container (`gh 2.23.0`, no ProjectV2 scope), live validation **fails closed**: `github_milestones`, `github_labels`, and `github_issues_live` pass (including #28 and #29), while `github_project_fields` and `github_project_items` fail on `unknown command "project" for "gh"` (**12 passed, 2 failed, 0 skipped**, exit 1). HTTP 404 and GitHub App `Resource not accessible by integration` likewise fail rather than skip (locked in by `tests/unit/delivery/test_validate_backlog.py`). No Project 5 update or live run is claimed in this container.

### Baseline Gates on `main` `7194721` (independently re-run in this recovery)

| Gate | Result |
|---|---|
| `uv run pytest --cov=qaas --cov-branch --cov-fail-under=80` | **331 passed**, **89.71%** branch coverage (gate >=80%) |
| `uv run ruff check` / `uv run mypy` | green (per Lead verification) |
| `npm test` | green — local env required `npm ci` for Node deps first |
| `uv run python scripts/delivery/validate_backlog.py --offline` (committed report on this branch) | Overall: PASS (**9 passed, 0 failed, 5 skipped**), `"mode": "offline"` |
| `uv run python scripts/delivery/validate_backlog.py --no-write` (live in this container) | Overall: FAIL (**12 passed, 2 failed, 0 skipped**, exit 1) — `gh 2.23.0` lacks `gh project`; fails closed as designed |

### Active Roster (12 roles under Technical Lead orchestration)

| # | Role | Branch / PR | Status |
|---|---|---|---|
| 1 | Technical Lead (orchestration) | — | Coordinating recovery + acceptance harness branches |
| 2 | Integration, Backlog & Release owner | `delivery/m1-lead-integration` (PR #33) | Open, remediating independent peer review at `bccafc7` (not approved) |
| 3 | PRD-002 Railway IaC owner | #27 merged `7194721` | Code merged; AT-002 live gates blocked on `RAILWAY_TOKEN` |
| 4 | PRD-003 Temporal + persistence owner | `feat/prd-003-temporal` | New implementation in flight; no PR yet |
| 5 | PRD-004 Sandbox broker owner | #29 `17fe234` | Open, CI green, QA + Lead approved at `17fe234`; merge held on PRD-003 implementation, live spike #16 gates, and issue #40 peer review; security hardening #35/#36 open |
| 6 | PRD-005 Evidence owner | #28 `460aeb7` | Open, CI green, QA + Lead approved (fix for pytest basename collision landed); merge held on PRD-003/live spike #16 gates and issue #40 peer review; security hardening #37 open |
| 7 | Spike #16 remediation owner | #19 merged `fb9c163` | R1–R4 merged; QA PR-review approval of head `341f99e` unrecorded (3× REQUEST CHANGES), but retrospective QA landed on #19 at 2026-12-16T19:18:44Z: **PASS-WITH-GAPS** (two non-blocking gaps); live `SPIKE-01..12` blocked |
| 8 | Quota-recovery owner | #24 `7da8b2c` | CI green at `7da8b2c`; fresh independent QA review at `7da8b2c` (2026-12-17T12:36Z) returned **REQUEST CHANGES** (B6a/registered-role/reset-churn verified fixed; F1 PTY SIGTERM, F2 transient usage outage, F3 stale quota error still reproducible; B6b same-role/workspace supersession guard missing; F4/F5 non-blocking); remediation required |
| 9 | Lark collaboration owner | #18 merged `037bdff` | Merged 2026-12-17T12:34:57Z at head `0954deb` (CI green; QA APPROVE 12:13Z + Lead APPROVE 12:23Z at `0954deb`; prior `409d6f7` approvals superseded) |
| 10 | Lark event-router owner | #23 `716a510` | QA-approved at `7779fe4e` and re-approved at `716a510` (2026-12-16T19:14Z, no blocking findings); `CONFLICTING` against `main`; merge blocked on conflict resolution, live group scope + app publish; awaiting Lead exact-head review + issue #40 peer review |
| 11 | Independent QA/security reviewer | read-only reviews | Retrospective QA of spike head landed on #19 at 2026-12-16T19:18:44Z (PASS-WITH-GAPS); PR #33 reviews returned REQUEST CHANGES (corrections landing in this branch) |
| 12 | Acceptance harness + release manifest tooling owner | #38 `5e8c12b1` | Open, CI green at `5e8c12b1`; author remediating QA REQUEST CHANGES at `0edb878` (2026-12-17T12:13Z); no exact-head approvals yet |
| 13 | Durable team orchestrator owner | #31 `a18f18fe` | Open, CI green at `a18f18fe` (prior QA REQUEST CHANGES at `8981434`); fresh exact-head peer + QA reviews in progress |

### Current Release Blockers

1. **No `RAILWAY_TOKEN` in sandbox:** Live `SPIKE-01..12` exit `20` (`BLOCKED_MISSING_RAILWAY_CREDENTIALS`); AT-002/003/004/005 live gates, rehearsals, and M1 sign-off blocked. No live Railway evidence exists or is claimed. Protected `coglabs` website untouched.
2. **Review gate set per issue #40:** every merge requires independent developer peer review + independent QA/security review + Technical Lead review of the exact head + green required checks + explicit disposition of every finding, with fresh re-review after any material head change.
3. **Open PRs held on fixes, reviews, or live gates:** #24 (`7da8b2cd`, CI green; QA REQUEST CHANGES at 2026-12-17T12:36Z — F1/F2/F3 + B6b remediation in progress), #23 (`716a5106`, QA-approved at `716a510`; `CONFLICTING` against `main`; held on conflict resolution + live Lark group scope/secret gates + app publish, then Lead + peer review per #40), #29 (`17fe2345`, CI green, QA + Lead approved; held on PRD-003 #4 with no merged PR, live spike #16 / missing scoped `RAILWAY_TOKEN`, #40 exact-head peer review; hardening #35/#36 open), #28 (`460aeb71`, CI green, QA + Lead approved; held on PRD-003 #4, PRD-002 buckets, live spike #16 / `RAILWAY_TOKEN`, #40 exact-head peer review; hardening #37 open), #31 (`a18f18fe`, CI green; fresh peer + QA reviews in progress), #38 (`5e8c12b1`, CI green; author remediation of QA REQUEST CHANGES in progress; no exact-head approvals yet), and #33 (this integration PR; under remediation, not approved). Merged 2026-12-17: #32 (`37c6852`), #39 (`fda5c47`), #18 (`037bdff`). Merged code is not marked `Done` without live qualification.
