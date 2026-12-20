# Railway-First M0/M1 Checkpoint Log (`shand-j/q2`)

Repository: `https://github.com/shand-j/q2`  
Current `origin/main`: `b859bb8` (PR [#53](https://github.com/shand-j/q2/pull/53) `tini` PID-1 zombie reaper merged 2026-12-19T14:11:12Z, on top of `6ba3013`: PR [#52](https://github.com/shand-j/q2/pull/52) M1 evidence runtime wiring, broker handoff, and `/v1/evidence` API mount merged 2026-12-19T11:37:11Z, completing M1 Integration Wave 1 code on top of PRs #28 `b22a821`, #29 `9b40874`, #41 `a114543`, #43 `0a2d601`, #45 `5467dc6`, #46 `33c12b0`, #49 `7c6b30c`, #50 `5c912cc`, and #51 `d4dc1f9`; see the 2026-12-19 checkpoint and R2 update below)  
Coordination issue: [#25 — Scale cloud delivery to parallel specialist agents](https://github.com/shand-j/q2/issues/25) · Review policy: [#40](https://github.com/shand-j/q2/issues/40) (Copilot retired)  
Completed M0 issue: [#2 — PRD-001 Foundation, Contracts, and Adapter Boundaries](https://github.com/shand-j/q2/issues/2) (`Done`)  
Open M1 issues (merged code, **not `Done`** pending live gates): [#3](https://github.com/shand-j/q2/issues/3), [#4](https://github.com/shand-j/q2/issues/4), [#5](https://github.com/shand-j/q2/issues/5), [#6](https://github.com/shand-j/q2/issues/6) (`In progress`), [#16](https://github.com/shand-j/q2/issues/16) (`Ready`)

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

---

## M1 Integration Wave 1 Merge & Post-Wave Cleanup Checkpoint (2026-12-19 UTC)

Recorded on branch `chore/m1-post-wave-cleanup` (base `origin/main` `6ba301383e6e027f99908f89b26f7cc634fd82f5`). This entry supersedes the 2026-12-16/17 PR-state and blocker snapshots above; those earlier sections remain as historical records. Full gate tracking lives in `docs/release/m1-readiness.md`.

### Merged Wave 1 / Evidence-Hygiene PRs (live GitHub verified)

| PR | Merge commit | Exact head SHA | Merged at (UTC) | Scope & verified evidence |
|---|---|---|---|---|
| [#41](https://github.com/shand-j/q2/pull/41) | `a11454360edb74cba765aacf2bd0bd2fe52bcabd` | `ea3613e3bad54738cd9edd944571d430c81bad2f` | 2026-12-18T12:03:44Z | PRD-003 durable Temporal orchestration and side-effect ownership |
| [#43](https://github.com/shand-j/q2/pull/43) | `0a2d60119b555d8c4ce26798de027a6f3dd54b71` | `84c149de86f79c37bf1bfd2a748c76553b31c6c1` | 2026-12-18T12:16:00Z | `aiosqlite` dev extra + `uv.lock`, scoped `at-002-report.json` (`AT-002-01..04` only), fail-closed `incomplete` partial-skip aggregation, manifest R1–R3 guards (#42) |
| [#29](https://github.com/shand-j/q2/pull/29) | `9b408743ac09132f0ac72bcaecfaf06461091b61` | `a978072905ceb781bb3e672a37a5837f8ae9cf10` | 2026-12-19T01:18:30Z | PRD-004 Railway Sandbox broker with fail-closed trust and durable state |
| [#45](https://github.com/shand-j/q2/pull/45) | `5467dc6c38fd456d4e70951cf4a15c092ce389c1` | `c8fd5b8c867db91b024452465b88916877ddb026` | 2026-12-19T01:20:46Z | PRD-003 integration shims, 1-based shards, and PRD-004 HTTP bridge |
| [#28](https://github.com/shand-j/q2/pull/28) | `b22a821eef64ed2ed745f3b3eab5d5a442a35025` | `d1d68ce840b8201ba1da8fddfe5cbb1943dea7f1` | 2026-12-19T03:01:44Z | PRD-005 evidence bundles, artifact storage, and run history preparation |
| [#46](https://github.com/shand-j/q2/pull/46) | `33c12b0ac90ed227914816cda56b7ae0875476e2` | `fdc3afcd815a10f15dc5db08ffd578692d36581c` | 2026-12-18T23:57:20Z | Live Railway spike `SPIKE-01..12` **12/12 passed** in `coglabs/q-agent-validation` (canonical run `1b839d63`: 133/133 assertions, `orphans: []`; private-target run `59be55c2`: 134/134; 463/463 sandboxes `DESTROYED`; peer R5 + live QA R5 + Lead APPROVE) |
| [#49](https://github.com/shand-j/q2/pull/49) | `7c6b30cb683477fb304ffee2b68b0f87ddacf626` | `a26fefc29c10a0e9be3f19ff2024665641c416c1` | 2026-12-19T11:03:01Z | `0003_evidence` Alembic migration + hardened migration runner (peer R2 + QA R1 + Lead APPROVE) |
| [#50](https://github.com/shand-j/q2/pull/50) | `5c912ccb1acb978be436fa57978ce8f5ae39a99b` | `57c29790efc4cf70166a723bf5a627f7d67c77c9` | 2026-12-19T11:16:17Z | Railway IaC runtime env, broker config, `volume.control-evidence-export` (`exportVolumeSizeMb` default `1024`), service Dockerfiles (peer R2 + QA R1 + Lead APPROVE) |
| [#51](https://github.com/shand-j/q2/pull/51) | `d4dc1f95a32cff2929cb751ced262dfd671af317` | `467fbca02185a730de330c625d175f22166f0578` | 2026-12-19T11:17:15Z | Broker live project-token auth, egress counter telemetry, durable artifact staging; live broker QA on `coglabs/q-agent-validation`: `broker_left_running_orphans_count: 0`, 473/473 sandboxes `DESTROYED`, 0 secret leaks (peer R1 + live QA R2 + Lead APPROVE) |
| [#52](https://github.com/shand-j/q2/pull/52) | `6ba301383e6e027f99908f89b26f7cc634fd82f5` | `be7ac40aa1108016a665bf49c3511e0fd347a624` | 2026-12-19T11:37:11Z | M1 evidence runtime wiring, broker handoff, `/v1/evidence` API mount, `egress_denials == 0` gate; independent combined-tree verification **PASS** (`1497 passed / 0 failed / 0 skipped`, 87.03% cov, broker 184/184, 24/24 AT parity, all 5 committed `at-001..005` byte-identical) |

Also merged since the previous checkpoint: #24 (`4e956d9`), #31 (`3f6b67e`), #33 (`3e3c25f`), and #38 (`1946406`). As of the 2026-12-19 R1 snapshot, #23 (`ops/lark-event-router` at `e7660f48`) was the only open M1 Wave 1 PR, held on external live Lark credentials/scopes, single-listener topology choice, and #48 pre-live hardening (Copilot retired per #40). **Updated 2026-12-20:** PR #53 (`fix/orchestrator-pid1-reaper`, merge `b859bb8`, head `6271eb7c`, merged 2026-12-19T14:11:12Z) is merged; open PRs are #23 (Lark hold), #54 (this post-wave cleanup PR, R2), and #55 (`feat/prd-006-webhooks`, M2).

### Post-Wave Cleanup on `chore/m1-post-wave-cleanup`

- **`src/qaas/deployment/plan.py` residuals (from `wave5-integration-followups.json` / PR #50 disclosure):**
  - `desired_resource_config` no longer emits an HTTP `healthcheck` for `workflow-worker` (no HTTP server) or `temporal-server`, matching `railway.ts`; `control-api`, `sandbox-broker`, `temporal-ui`, and `otel-collector` keep `/healthz`.
  - `volume.control-evidence-export` `size_mb` now maps to `cfg.export_volume_size_mb` (default `1024`, matching PR #50 IaC) instead of `postgres_volume_size_mb`; `volume.broker-state` maps to `broker_volume_size_mb` and `volume.postgres` stays on `postgres_volume_size_mb`.
  - Regression tests in `tests/unit/deployment/test_render_runtime_readiness.py` verify desired-config parity with `rendered.graph`, apply round-trip `spec_digest` stability, deterministic `NO_OP` re-plan, and destructive `REPLACE` on export-volume shrink.
- **Issue #42 closeout status (`Refs #42`, not `Closes #42`):**
  1. **`aiosqlite` dev-extra / CI lane:** **Resolved.** `aiosqlite>=0.21,<1` was locked in `dev` by PR #43; R1 replaced the 2 orchestration guards, and R2 (after QA B1) replaced the remaining 4 guards in `tests/unit/deployment/test_orchestration_migration.py`, `tests/unit/evidence/conftest.py`, and `tests/unit/evidence/helpers.py` with hard `import aiosqlite` plus live `aiosqlite.Connection` assertions, guarded by an AST test so `git grep -n 'importorskip' -- tests/` returns zero matches. Full pytest runs with **0 skipped**.
  2. **Scoped `docs/release/at-002-report.json`:** **Resolved on `main` (PR #43).** Contains only `AT-002-01..04` and is byte-identical on this branch.
  3. **Manifest R1–R3 fail-closed polish:** **Resolved.** R1 (`status: []`/`{}` unhashable in evidence sections, gates, and attached AT reports → clean `[FAIL]` / exit 1) and R2 (`_resolve_recorded_path` embedded NUL → clean `[FAIL]` / exit 1) guards and regression tests were already merged in PR #43 (`84c149d`) and re-verified here; R1 added an explicit build-time NUL check (`FATAL:` / exit 2) and fixed R3 so an absent/invalid `safety_attestations.release_signature` prints `Signature: invalid (unattested: ...)` instead of `Signature: unsigned (unattested: ...)` above `CHECK FAILED`. R2 (after QA NB-1/NB-2) also converts `--check` `ENAMETOOLONG` (>255-byte path component) and symlink-loop `RuntimeError` into clean `[FAIL]` / exit 1 without tracebacks, and resolves `--repo-root` inside a guarded block so in-process NUL `--repo-root` exits 2 with `FATAL:`.
  4. **Partial-skip `derive_status`:** **Resolved on `main` (PR #43).** Partially skipped ATs derive `incomplete`, populate `incomplete_required_at_ids` and `summary.incomplete`, exit 1, and are rejected as passing release evidence by `build_release_manifest.py`.
  5. **Sync M1 tracking docs:** **Resolved by this cleanup.** `delivery/prd-issue-map.json`, `docs/release/m1-readiness.md`, and this checkpoint log are synced to `6ba3013`; `delivery/backlog-validation.json` regenerated via `validate_backlog.py --offline` (**9 passed / 0 failed / 5 skipped**).
  - **Why #42 is not closed by the author:** per instructions the author does not close #42; the Lead can close #42 after reviewing this PR. Project 5 live field verification/mutation remains externally gated on `read:project` + `gh >= 2.33`.

### Honest Project 5 / Live Qualification Posture

- `project_status` in `delivery/prd-issue-map.json` preserves the last verified live Project 5 values: `#2` `Done`; `#3`, `#4`, `#5`, `#6` `In progress`; `#16` `Ready`; `#7`–`#15` `Todo`. None of `#3`, `#4`, `#5`, `#6`, or `#16` is marked `Done` while managed Railway PostgreSQL/S3 live qualification, Project 5 scope (`read:project` + `gh >= 2.33`), and final M1 live rehearsals remain open.
- **Live PostgreSQL 15 sandbox qualification on `6ba3013` — COMPLETE: PASS.** `/var/lib/q2/lead/evidence/live-pg-sandbox-qualification.json` (generated `2026-12-19T12:05:31.588Z`, after the R1 docs commit) records **PASS** on `6ba3013` (`post-merge-live-pg-plan.md` executed in `coglabs/q-agent-validation`): PostgreSQL `15.20 (Debian 15.20-0+deb12u1)` + `asyncpg` + `READ COMMITTED` + `scram-sha-256`; **19/19 assertions passed**; Alembic `0003_evidence` upgrade/idempotency + `0003 -> 0002` downgrade preserving `public` orchestration rows; `SqlAlchemyEvidenceStore` on Alembic DDL alone (no `create_all`); 5/5 FKs (`23503`) + `FOR UPDATE` row lock + 20/20 indexes matching ORM; 4/4 main + **K=10/10** rounds of 4-OS-process concurrent restore convergence (`_in_process_serialization=False`) with zero duplicate bundles/artifacts and unchanged row digests on repeat; conflicting rebind/digest races failed closed; zero raw `UniqueViolationError` on concurrent `upsert_plan`; **0 orphans across 484/484 `DESTROYED` sandboxes** (VM `87451118-a467-49e8-80db-af9c6e9fece4` `DESTROYED`, 198.7s lifetime); 0 secret-canary hits. **Caveat:** this ran in an ephemeral Railway Sandbox VM, **not** a Railway-managed PostgreSQL service, so #3 managed-instance `Done` remains open.
- **PR #53 (`tini` PID-1 reaper) merged & deployed:** `fix/orchestrator-pid1-reaper` merged 2026-12-19T14:11:12Z (`b859bb88df8f0857ecebca9ee6d2c5399b8c25ea`, head `6271eb7c71ffd1497e725c4dac5c02ed98ff0618`), resolving the pre-#53 PID-1 zombie leak (~934 unreaped grandchildren against `pids.max=1000`) that had caused `EAGAIN` thread-spawn failures in concurrent local review runs. After the coordinated redeploy under `tini` PID 1 (`pids.current` 59, `zombies: 0`), PR #54 R2 re-ran the full offline gate suite in a single uninterrupted green run (see `/var/lib/q2/lead/evidence/author-pr54-r2.md`).
