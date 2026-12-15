# Agentic QE — Topological Delivery Order

**Repository:** `shand-j/q2` · **Project:** [Project 5 — Project Zero](https://github.com/users/shand-j/projects/5) · **PR:** [#17](https://github.com/shand-j/q2/pull/17)
**Canonical baseline:** `Agentic-QE-PRDs.yaml.txt` v1.0.0 (14 PRDs, 15 invariants, 144 FRs, 28 NFRs, 74 ATs)
**Platform direction:** `/root/inputs/railway-first-plan.md` (approved M0+M1 = PRD-001..005; no active product agents/models in M0/M1)
**Candidate v1.1.0:** Treated as **proposed** until the Technical Lead's audit reconciles it and **PRD-001 (#2)** lands. It preserves all v1.0.0 PRD/FR/NFR/AT/INV IDs, `depends_on` edges, and milestone memberships; every AT ID is revalidated against the merged v1.1.0 revision in PRD-001.

## Delivery Waves

| Wave | Milestone | Scope | Issues | Exit / promotion gate |
|---|---|---|---|---|
| **0** | Repo guardrails | Backlog bootstrap, Project 5 fields, repo guardrails | PR #17 | Milestones M0–M4, required labels, 14 PRD issues + spike, `prd-issue-map.json`, and stdlib validator merged via PR; PR + independent review required, self-merge blocked. |
| **1** | M0 | **PRD-001** + **Railway feasibility spike** (authorized) | #2 (`In progress`, PR #20), #16 (`Ready`, PR #19) | PRD-001 lands v1.1.0 PRD revision, ADR, 7 schemas, fixtures, adapter SPIs, threat model, license register, invariant map (`AT-001-01..05`). Spike #16 proves non-root fresh-VM isolation, VM-level default-deny egress, credential scoping, cancel/reconnect, caps, and cost in synthetic `coglabs` resources only. |
| **2** | M1 | **PRD-002** — Railway per-engagement deployment | #3 | `.railway/railway.ts` saved plans deploy independent consultancy/client Railway projects; cross-engagement refs fail preflight; agents disabled; upgrade/rollback/teardown reconcile (`AT-002-01..04`). |
| **3** | M1 | **PRD-003** + **PRD-004 prep → completion** | #4, #5 | PRD-003 (self-hosted Temporal sole side-effect owner) lands first. PRD-004 (Node.js 22/TS Railway Sandbox broker) preps behind PRD-001..003 contracts; unreviewed execution completes only after PRD-003 **and** spike #16 pass (`AT-003-01..05`, `AT-004-01..05`). |
| **4** | M1 | **PRD-005** — Evidence bundles & artifact storage | #6 | Railway PostgreSQL + bucket evidence lineage, hostile-artifact controls, completeness, retention/holds, and backend-independent export/restore pass (`AT-005-01..05`). |
| **5** | M1 gate | Independent QA, deterministic rehearsals, signed M1 manifest | #2–#6 | Fresh QA context reruns `AT-001..005` with agents disabled: duplicate submit → one run, repeatable pinned suites, safe cancel with incomplete partial evidence, no duplicate VM/effect on worker restart, export/restore, upgrade/rollback history preservation, zero orphan teardown, signed M1 release manifest. |
| **6** | M2 | Event activation, knowledge, ops, consultant launch | #7, #8, #13, #12 | Order: **PRD-006 → PRD-007 & PRD-012 → PRD-011**. Signed events trigger deduplicated runs, checkpointed ingestion resumes, alerts/runbooks/cost reconcile, consultant launch smoke pack passes (`AT-006..007`, `AT-011..012`). |
| **7** | M3 | Proposal-only agent factories & independent acceptance | #9, #10, #11 | Order: **PRD-008 → PRD-009 → PRD-010**. Fail-closed inference; OFS proposal-only workers without direct Railway/provider API access; PRD-010 independent gates mandatory before any agent proposal is published (`AT-008..010`). |
| **8** | M4 | Private evaluation, lifecycle handover, GA manifest | #15, #14 | Order: **PRD-014** (export/restore/Railway workspace handover/revocation/orphan-free teardown) and **PRD-013** (adversarial + fault matrices, second-consultant rehearsal, canary/rollback) emit signed GA release manifest (`AT-013..014`). |

## Topological PRD Sequence

All 14 PRDs in a valid topological order (contiguous by milestone and wave; every dependency precedes its dependents):

| # | PRD | Issue | Milestone | Wave | Depends on | Owner role | FR / NFR / AT | Project 5 |
|---|---|---|---|---|---|---|---|---|
| 1 | **PRD-001** Foundation, Contracts, and Adapter Boundaries | [#2](https://github.com/shand-j/q2/issues/2) (PR [#20](https://github.com/shand-j/q2/pull/20)) | M0 | 1 | — | platform architect | 8 / 2 / 5 | `In progress` · `P0` |
| 2 | **PRD-002** Independent Instance Deployment and Configuration | [#3](https://github.com/shand-j/q2/issues/3) | M1 | 2 | PRD-001 | platform infrastructure engineer | 9 / 2 / 4 | `Todo` · `P0` |
| 3 | **PRD-003** Durable Orchestration and Side-Effect Ownership | [#4](https://github.com/shand-j/q2/issues/4) | M1 | 3 | PRD-001, PRD-002 | workflow engineer | 10 / 2 / 5 | `Todo` · `P0` |
| 4 | **PRD-004** Sandboxed Deterministic Test-Execution Factory | [#5](https://github.com/shand-j/q2/issues/5) | M1 | 3 | PRD-001, PRD-002, PRD-003 | test platform engineer | 12 / 2 / 5 | `Todo` · `P0` |
| 5 | **PRD-005** Evidence Bundles, Artifact Storage, and Run History | [#6](https://github.com/shand-j/q2/issues/6) | M1 | 4 | PRD-001, PRD-002, PRD-004 | evidence and reporting engineer | 9 / 2 / 5 | `Todo` · `P0` |
| 6 | **PRD-006** Webhook Gateway, Event Routing, and Replay | [#7](https://github.com/shand-j/q2/issues/7) | M2 | 6 | PRD-001..005 | integration engineer | 11 / 2 / 6 | `Todo` · `P1` |
| 7 | **PRD-007** Checkpointed Ingestion, Quality Knowledge, and ContextBundles | [#8](https://github.com/shand-j/q2/issues/8) | M2 | 6 | PRD-001, PRD-002, PRD-005, PRD-006 | knowledge and retrieval engineer | 11 / 2 / 7 | `Todo` · `P1` |
| 8 | **PRD-012** Observability, Reliability, Security Operations, and Engagement Economics | [#13](https://github.com/shand-j/q2/issues/13) | M2 | 6 | PRD-002..006 | reliability and security operations engineer | 10 / 2 / 5 | `Todo` · `P1` |
| 9 | **PRD-011** Consultant Launch Console, Review Queue, and QE Playbooks | [#12](https://github.com/shand-j/q2/issues/12) | M2 | 6 | PRD-002, PRD-003, PRD-005, PRD-006, PRD-007 | consultant experience engineer | 10 / 2 / 4 | `Todo` · `P1` |
| 10 | **PRD-008** Per-Instance Inference Adapter and Budget Enforcement | [#9](https://github.com/shand-j/q2/issues/9) | M3 | 7 | PRD-001, PRD-002, PRD-007 | AI platform engineer | 9 / 2 / 5 | `Todo` · `P1` |
| 11 | **PRD-009** Proposal-Only Test-Automation and Exploratory Agent Factory | [#10](https://github.com/shand-j/q2/issues/10) | M3 | 7 | PRD-003, PRD-004, PRD-005, PRD-007, PRD-008 | agentic QE engineer | 12 / 2 / 6 | `Todo` · `P1` |
| 12 | **PRD-010** Independent Quality Gates, Acceptance, and Proposal Publication | [#11](https://github.com/shand-j/q2/issues/11) | M3 | 7 | PRD-001, PRD-004, PRD-005, PRD-009 | QE quality architect | 12 / 2 / 6 | `Todo` · `P1` |
| 13 | **PRD-014** Export, Restore, Handover, and Verified Teardown | [#15](https://github.com/shand-j/q2/issues/15) | M4 | 8 | PRD-002, PRD-005, PRD-007, PRD-011, PRD-012 | engagement lifecycle engineer | 9 / 2 / 5 | `Todo` · `P2` |
| 14 | **PRD-013** Private Evaluation, Release Qualification, and Blueprint Promotion | [#14](https://github.com/shand-j/q2/issues/14) | M4 | 8 | PRD-001..012 | evaluation and release engineer | 12 / 2 / 6 | `Todo` · `P2` |

Ranges above (`PRD-001..005`, `PRD-002..006`, `PRD-001..012`) are display abbreviations; `delivery/prd-issue-map.json` and each issue body list every `depends_on` ID explicitly.

## Wave 1 Live Execution State

Wave 1 was authorized by the Technical Lead to start in parallel with backlog PR #17:

- **PRD-001 (#2):** Project 5 `In progress` / `P0`, assigned to the **Platform Architect** role (`owner_role: platform architect`). Implementation is on branch `feat/prd-001-foundation` in open PR [#20](https://github.com/shand-j/q2/pull/20) (`Closes #2`, linked on Project 5). Candidate v1.1.0 IDs/scope remain **proposed** until PR #20 passes independent QA and merges.
- **RAILWAY-SPIKE (#16):** Project 5 `Ready` / `P0`, owned by the **platform infrastructure engineer** role. Probe suite and local Docker default-deny egress proof are on branch `spike/railway-feasibility` in open PR [#19](https://github.com/shand-j/q2/pull/19) (`Refs #16`). Local proofs (`LOCAL-01`–`LOCAL-07`) passed; live Railway probes (`SPIKE-01`–`SPIKE-12`) currently fail closed with `BLOCKED_MISSING_RAILWAY_CREDENTIALS` until a scoped validation token is supplied for a synthetic `coglabs` environment.

## Railway Feasibility Spike Mapping (#16)

- **Wave 1 tracking item** (`railway-spike`, `security`, `priority:p0`, `m0`, `needs-independent-qa`; Project 5 `Ready` / `P0`; PR [#19](https://github.com/shand-j/q2/pull/19) open on `spike/railway-feasibility`).
- **Feeds PRD-001 (#2):** ADR and v1.1.0 contract/provenance decisions (`INV-010` provider-control-API denial, sandbox network/resource provenance, license register).
- **Hard gate for PRD-004 (#5):** Native Railway `ISOLATED` mode still allows outbound NAT. Unreviewed execution remains **blocked** until spike #16 independently demonstrates VM-level default-deny destination egress (arbitrary internet, cloud metadata, Railway control APIs, private services), non-root fresh-VM isolation, absence of Railway account/project tokens in sandboxes, task-scoped credentials, timeout/TERM/KILL/reconnect/unknown-outcome handling, concurrency below workspace caps, and prompt cleanup.
- **Environment boundary:** Synthetic validation resources only in the authorized `coglabs` project; never read from or mutate the existing `coglabs` website. If any required control cannot be demonstrated, report blocked rather than weakening `INV-007`/`INV-009`/`INV-010` or claiming M1 compliance.

## Assignment & Completion Rules

1. **Backlog control:** Technical Lead authorizes `Ready` items into `In progress` (Wave 1 #2 and #16 authorized; #2 is `In progress` under PR #20, #16 is `Ready` under PR #19); gated `Todo` items move to `Ready` only when all `depends_on` issues meet their contract/completion gates. `scripts/delivery/validate_backlog.py` validates each item's recorded `project_status` (`Todo`, `Ready`, `In progress`, or `Done`) against its live Project 5 status and valid field options rather than assuming a fixed status.
2. **No later-milestone dependencies:** Every PRD depends only on the same or an earlier milestone; `scripts/delivery/validate_backlog.py` enforces this plus DAG acyclicity and wave monotonicity.
3. **AT ID reconciliation:** PRD-001 lands the reconciled v1.1.0 bundle; dependent PRDs verify their stable `AT-xxx-yy` IDs against that merged revision before claiming completion.
4. **Independent QA:** Issues labeled `needs-independent-qa` (PRD-001..005, PRD-010, PRD-013, PRD-014, and spike #16) require verification by a reviewer who did not author the change. Authors never approve their own findings or merge their own PRs.
5. **Completion evidence:** A PRD closes only when all its FRs, NFRs, ATs (with machine-readable results by AT ID), `done_when` conditions, and invariant traceability pass in the declared milestone environment.
