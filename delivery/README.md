# PRD-to-Backlog Delivery Package

Machine-readable and human-readable delivery artifacts for the Agentic QE backlog in `shand-j/q2` and [GitHub Project 5](https://github.com/users/shand-j/projects/5).

## Sources

- **Canonical baseline:** `Agentic-QE-PRDs.yaml.txt` (v1.0.0; semantically identical to `Agentic-QE-PRDs.json.txt`)
- **Approved Railway-first direction:** `/root/inputs/railway-first-plan.md` (M0+M1 = PRD-001..005; agents/models disabled)
- **Candidate v1.1.0 revision:** treated as **proposed** input only until reconciled and landed in **PRD-001** (issue #2); it preserves all 14 PRD, 144 FR, 28 NFR, 74 AT, and 15 INV IDs, dependencies, and milestone memberships.

## Files

- `prd-issue-map.json` — canonical machine-readable map of all 14 PRDs to GitHub issues (#2–#15), milestones, delivery waves, dependencies, FR/NFR/AT IDs, owner roles, invariants, Project 5 fields, and the Railway feasibility spike tracking item (#16).
- `DELIVERY-ORDER.md` — concise topological delivery order (Waves 0–8), Railway spike gating, and assignment/completion rules.
- `backlog-validation.json` — committed output of the live backlog and Project 5 validation run.
- `../scripts/delivery/validate_backlog.py` — Python 3.11+ stdlib-only validator.

## Validation

```bash
python3 scripts/delivery/validate_backlog.py
```

Validates completeness against the canonical bundle (14 PRDs, 15 invariants, 144 FRs, 28 NFRs, 74 ATs), FR/NFR → AT links, invariant traceability, DAG acyclicity, no later-milestone dependencies, wave monotonicity, and live GitHub milestones, labels, issue bodies, assignees, linked PRs, and Project 5 item Status/Priority/Size via `gh`. Each item's recorded `project_status` (`Todo`, `Ready`, `In progress`, or `Done`) is compared directly to live Project 5 and checked against valid field options, so authorized work in progress does not require a hardcoded `Ready` expectation. Exits non-zero on any failure.

Use `--offline` to skip live GitHub API checks when running locally without network access.
