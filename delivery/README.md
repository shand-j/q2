# PRD-to-Backlog Delivery Package

Machine-readable and human-readable delivery artifacts for the Agentic QE backlog in `shand-j/q2` and [GitHub Project 5](https://github.com/users/shand-j/projects/5).

## Sources

- **Canonical baseline:** `prd/Agentic-QE-PRDs.yaml` (v1.1.0, `approved`; semantically identical to `prd/Agentic-QE-PRDs.json`), landed by **PRD-001** (issue #2, PR [#20](https://github.com/shand-j/q2/pull/20), merge commit `fa8c233`). The v1.0.0 `Agentic-QE-PRDs.*.txt` files remain as historical snapshots with full ID/dependency parity.
- **Approved Railway-first direction:** M0+M1 = PRD-001..005; agents/models disabled. Contract-backed M1 preparation (PRD-002..005) is authorized in parallel; completion is gated on prerequisites and live Railway qualification.

## Files

- `prd-issue-map.json` — canonical machine-readable map of all 14 PRDs to GitHub issues (#2–#15), milestones, delivery waves, dependencies, FR/NFR/AT IDs, owner roles, invariants, Project 5 fields, and the Railway feasibility spike tracking item (#16).
- `DELIVERY-ORDER.md` — concise topological delivery order (Waves 0–8), Railway spike gating, and assignment/completion rules.
- `backlog-validation.json` — committed output of the deterministic offline validation run (`"mode": "offline"`: **9 passed, 0 failed, 5 skipped**, exit 0), regenerated with `python3 scripts/delivery/validate_backlog.py --offline`. The report's top-level `mode` field (`"offline"` or `"live"`) records which run produced it.
- `../scripts/delivery/validate_backlog.py` — Python 3.11+ stdlib-only validator.

## Validation

```bash
# Offline structural/contract checks (committed report mode; skips the 5 GitHub checks)
python3 scripts/delivery/validate_backlog.py --offline

# Live GitHub + Project 5 validation (requires gh >= 2.33 and read:project scope)
python3 scripts/delivery/validate_backlog.py
```

Validates completeness against the canonical bundle (14 PRDs, 15 invariants, 144 FRs, 28 NFRs, 74 ATs), FR/NFR → AT links, invariant traceability, DAG acyclicity, no later-milestone dependencies, and wave monotonicity. Without `--offline`, it also validates live GitHub milestones, labels, issue bodies, assignees, linked PRs (`development.pull_requests`), and Project 5 item Status/Priority/Size via `gh`. Each item's recorded `project_status` (`Todo`, `Ready`, `In progress`, or `Done`) is compared directly to live Project 5 and checked against valid field options, so authorized work in progress does not require a hardcoded `Ready` expectation; `Done` items must have closed GitHub issues and non-`Done` items must have open issues. Exits non-zero on any failure.

Live Project 5 checks (`github_project_fields`, `github_project_items`) require **`gh >= 2.33`** (for the `gh project` subcommand) and a token with **`read:project`** scope:

- With `gh >= 2.33` and `read:project`: all **14 checks** execute (14 passed when Project 5 matches the map).
- With `gh >= 2.33` but without `read:project`: only OAuth/GraphQL scope denials (`missing required scopes`, `insufficient_scopes`, `not been granted the required scopes`) on the two Project 5 checks are recorded as `skip` (**12 passed, 0 failed, 2 skipped**).
- Any other `gh project` error — including `unknown command "project"` from `gh < 2.33` (such as Debian `gh 2.23.0` in this container), HTTP 404, or GitHub App `Resource not accessible by integration` — **fails closed** (**12 passed, 2 failed**, exit 1) rather than being masked as a scope skip.

Use `--offline` to skip all five live GitHub API checks when running locally without network access or a compatible `gh`/token (**9 passed, 0 failed, 5 skipped**). Use `--no-write` to validate without overwriting `backlog-validation.json`.
