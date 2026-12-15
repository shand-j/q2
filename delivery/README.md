# PRD-to-Backlog Delivery Package

This directory contains the machine-readable and human-readable artifacts for the Railway-first PRD backlog in GitHub Project 5.

## Sources reconciled

- Original PRD bundle: `/root/q2/Agentic-QE-PRDs.yaml.txt` (v1.0.0, `ready_for_estimation`)
- Approved direction: `/root/inputs/railway-first-plan.md`
- Candidate revision reviewed (not assumed correct): `/root/q-agent/prd/Agentic-QE-PRDs.yaml` (v1.1.0, `approved`)

The backlog issues were generated from the reconciled Railway-first bundle v1.1.0, which preserves all 15 global invariants, stable FR/NFR/AT IDs, and the dependency DAG while adopting Railway as the default hosting, execution, and sandbox platform.

## Files

- `prd-issue-mapping.json` — machine-readable PRD-to-issue mapping with requirements, NFRs, acceptance tests, dependencies, and owner roles.
- `delivery-order.json` — dependency-ordered delivery sequence with blocking relationships.
- `DELIVERY-ORDER.md` — human-readable delivery plan.
- `validate-backlog.py` — script to validate the mapping against the canonical bundle.

## Validation

```bash
python3 delivery/validate-backlog.py
```

The validation checks:
- exactly 14 PRDs map to GitHub issues
- all 15 invariants are represented
- the dependency graph is acyclic
- every FR/NFR/AT ID from the PRDs is accounted for in the mapping
- the delivery order is complete and sequential

## Project

https://github.com/users/shand-j/projects/5
