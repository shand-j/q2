# PRD-to-Backlog Delivery Package

Machine-readable and human-readable delivery artifacts for the Agentic QE backlog in `shand-j/q2` and [GitHub Project 5](https://github.com/users/shand-j/projects/5).

## Sources

- **Canonical baseline:** `prd/Agentic-QE-PRDs.yaml` (v1.1.0, `approved`; semantically identical to `prd/Agentic-QE-PRDs.json`), landed by **PRD-001** (issue #2, PR [#20](https://github.com/shand-j/q2/pull/20), merge commit `fa8c233`). The v1.0.0 `Agentic-QE-PRDs.*.txt` files remain as historical snapshots with full ID/dependency parity.
- **Approved Railway-first direction:** M0+M1 = PRD-001..005; agents/models disabled. Contract-backed M1 preparation (PRD-002..005) is authorized in parallel; completion is gated on prerequisites and live Railway qualification.

## Files

- `prd-issue-map.json` — canonical machine-readable map of all 14 PRDs to GitHub issues (#2–#15), milestones, delivery waves, dependencies, FR/NFR/AT IDs, owner roles, invariants, Project 5 fields, and the Railway feasibility spike tracking item (#16).
- `DELIVERY-ORDER.md` — concise topological delivery order (Waves 0–8), Railway spike gating, and assignment/completion rules.
- `backlog-validation.json` — committed output of the live backlog and Project 5 validation run.
- `../scripts/delivery/validate_backlog.py` — Python 3.11+ stdlib-only validator.

## Validation

```bash
python3 scripts/delivery/validate_backlog.py
```

Validates completeness against the canonical bundle (14 PRDs, 15 invariants, 144 FRs, 28 NFRs, 74 ATs), FR/NFR → AT links, invariant traceability, DAG acyclicity, no later-milestone dependencies, wave monotonicity, and live GitHub milestones, labels, issue bodies, assignees, linked PRs, and Project 5 item Status/Priority/Size via `gh`. Each item's recorded `project_status` (`Todo`, `Ready`, `In progress`, or `Done`) is compared directly to live Project 5 and checked against valid field options, so authorized work in progress does not require a hardcoded `Ready` expectation; `Done` items must have closed GitHub issues and non-`Done` items must have open issues. Exits non-zero on any failure.

Use `--offline` to skip live GitHub API checks when running locally without network access.
