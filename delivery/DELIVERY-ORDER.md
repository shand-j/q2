# Dependency-Ordered Delivery Plan

*Bundle: `agentic-qe-per-engagement-build-pack` v1.1.0 (approved)*
*Project: https://github.com/users/shand-j/projects/5*

## M0 — Blueprint and contracts

1. **[PRD-001]** Foundation, Contracts, and Adapter Boundaries → Issue #2
   - Blocks: PRD-002, PRD-003, PRD-004, PRD-005, PRD-006, PRD-007, PRD-008, PRD-010, PRD-013

## M1 — Deterministic instance MVP

2. **[PRD-002]** Independent Instance Deployment and Configuration → Issue #3
   - Depends on: PRD-001
   - Blocks: PRD-003, PRD-004, PRD-005, PRD-006, PRD-007, PRD-008, PRD-011, PRD-012, PRD-013, PRD-014

3. **[PRD-003]** Durable Orchestration and Side-Effect Ownership → Issue #4
   - Depends on: PRD-001, PRD-002
   - Blocks: PRD-004, PRD-006, PRD-009, PRD-011, PRD-012, PRD-013

4. **[PRD-004]** Sandboxed Deterministic Test-Execution Factory → Issue #5
   - Depends on: PRD-001, PRD-002, PRD-003
   - Blocks: PRD-005, PRD-006, PRD-009, PRD-010, PRD-012, PRD-013

5. **[PRD-005]** Evidence Bundles, Artifact Storage, and Run History → Issue #6
   - Depends on: PRD-001, PRD-002, PRD-004
   - Blocks: PRD-006, PRD-007, PRD-009, PRD-010, PRD-011, PRD-012, PRD-013, PRD-014

## M2 — Event activation and knowledge

6. **[PRD-006]** Webhook Gateway, Event Routing, and Replay → Issue #7
   - Depends on: PRD-001, PRD-002, PRD-003, PRD-004, PRD-005
   - Blocks: PRD-007, PRD-011, PRD-012, PRD-013

7. **[PRD-007]** Checkpointed Ingestion, Quality Knowledge, and ContextBundles → Issue #8
   - Depends on: PRD-001, PRD-002, PRD-005, PRD-006
   - Blocks: PRD-008, PRD-009, PRD-011, PRD-013, PRD-014

8. **[PRD-012]** Observability, Reliability, Security Operations, and Engagement Economics → Issue #13
   - Depends on: PRD-002, PRD-003, PRD-004, PRD-005, PRD-006
   - Blocks: PRD-013, PRD-014

9. **[PRD-011]** Consultant Launch Console, Review Queue, and QE Playbooks → Issue #12
   - Depends on: PRD-002, PRD-003, PRD-005, PRD-006, PRD-007
   - Blocks: PRD-013, PRD-014

## M3 — Proposal-only agent workers

10. **[PRD-008]** Per-Instance Inference Adapter and Budget Enforcement → Issue #9
   - Depends on: PRD-001, PRD-002, PRD-007
   - Blocks: PRD-009, PRD-013

11. **[PRD-009]** Proposal-Only Test-Automation and Exploratory Agent Factory → Issue #10
   - Depends on: PRD-003, PRD-004, PRD-005, PRD-007, PRD-008
   - Blocks: PRD-010, PRD-013

12. **[PRD-010]** Independent Quality Gates, Acceptance, and Proposal Publication → Issue #11
   - Depends on: PRD-001, PRD-004, PRD-005, PRD-009
   - Blocks: PRD-013

## M4 — Engagement qualification and lifecycle

13. **[PRD-014]** Export, Restore, Handover, and Verified Teardown → Issue #15
   - Depends on: PRD-002, PRD-005, PRD-007, PRD-011, PRD-012

14. **[PRD-013]** Private Evaluation, Release Qualification, and Blueprint Promotion → Issue #14
   - Depends on: PRD-001, PRD-002, PRD-003, PRD-004, PRD-005, PRD-006, PRD-007, PRD-008, PRD-009, PRD-010, PRD-011, PRD-012

---
*Generated automatically from the canonical PRD bundle. Edit the bundle, not this file.*
