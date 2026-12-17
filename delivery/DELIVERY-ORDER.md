# Agentic QE — Topological Delivery Order

**Repository:** `shand-j/q2` · **Project:** [Project 5 — Project Zero](https://github.com/users/shand-j/projects/5) · **Bootstrap PR:** [#17](https://github.com/shand-j/q2/pull/17) · **Coordination:** [#25](https://github.com/shand-j/q2/issues/25)
**Canonical baseline:** `prd/Agentic-QE-PRDs.yaml` **v1.1.0** (`approved`; 14 PRDs, 15 invariants, 144 FRs, 28 NFRs, 74 ATs), landed by **PRD-001 (#2)** in PR [#20](https://github.com/shand-j/q2/pull/20) (`fa8c233`). Supersedes the v1.0.0 `Agentic-QE-PRDs.*.txt` snapshots while preserving every PRD/FR/NFR/AT/INV ID, `depends_on` edge, and milestone membership.
**Platform direction:** Railway-first M0+M1 = PRD-001..005; no active product agents/models in M0/M1 (`agent_authoring = false`, inference `disabled`/`fail_closed`).

## Delivery Waves

| Wave | Milestone | Scope | Issues | Exit / promotion gate |
|---|---|---|---|---|
| **0** | Repo guardrails | Backlog bootstrap, Project 5 fields, repo guardrails | PR #17 | Milestones M0–M4, required labels, 14 PRD issues + spike, `prd-issue-map.json`, and stdlib validator merged via PR; PR + independent review required, self-merge blocked. |
| **1** | M0 | **PRD-001** (merged) + **Railway feasibility spike** (PR #19 merged; retrospective QA PASS-WITH-GAPS) | #2 (`Done`, PR #20 merged `fa8c233`), #16 (`Ready`, `P0`, PR #19 merged `fb9c163`) | PRD-001 landed v1.1.0 PRD revision, ADRs, 7 schemas, fixtures, adapter SPIs, threat model, license register, invariant map (`AT-001-01..05` green, 91.69% coverage). Spike #16 must prove non-root fresh-VM isolation, VM-level default-deny egress, credential scoping, cancel/reconnect, caps, and cost in synthetic `coglabs` resources only; PR #19 merged with R1–R4 remediations and the retrospective QA PASS-WITH-GAPS landed on #19 at 2026-12-16T19:18:44Z (two non-blocking gaps); live probes remain blocked on scoped `RAILWAY_TOKEN`. |
| **2** | M1 | **PRD-002** — Railway per-engagement deployment (prep authorized) | #3 (`In progress`, `P0`, `feat/prd-002-railway-iac`) | `.railway/railway.ts` saved plans deploy independent consultancy/client Railway projects; cross-engagement refs fail preflight; agents disabled; upgrade/rollback/teardown reconcile (`AT-002-01..04`). Contract-backed preparation proceeds in parallel; completion requires live Railway qualification. |
| **3** | M1 | **PRD-003** + **PRD-004 prep → completion** (prep authorized) | #4 (`In progress`, `P0`, `feat/prd-003-temporal`), #5 (`In progress`, `P0`, `feat/prd-004-sandbox-broker`) | PRD-003 (self-hosted Temporal sole side-effect owner) lands first. PRD-004 (Node.js 22/TS Railway Sandbox broker) remediates recovered trust/state defects and preps behind PRD-001..003 contracts; unreviewed execution completes only after PRD-003 **and** live spike #16 pass (`AT-003-01..05`, `AT-004-01..05`). |
| **4** | M1 | **PRD-005** — Evidence bundles & artifact storage (prep authorized) | #6 (`In progress`, `P0`, `feat/prd-005-evidence`) | Railway PostgreSQL + bucket evidence lineage, hostile-artifact controls, completeness, retention/holds, and backend-independent export/restore pass (`AT-005-01..05`). Preparation proceeds against stable contracts, gated on PRD-003 DB patterns for persistence integration. |
| **5** | M1 gate | Independent QA, deterministic rehearsals, signed M1 manifest | #2–#6 | Fresh QA context reruns `AT-001..005` with agents disabled: duplicate submit → one run, repeatable pinned suites, safe cancel with incomplete partial evidence, no duplicate VM/effect on worker restart, export/restore, upgrade/rollback history preservation, zero orphan teardown, signed M1 release manifest. |
| **6** | M2 | Event activation, knowledge, ops, consultant launch | #7, #8, #13, #12 | Order: **PRD-006 → PRD-007 & PRD-012 → PRD-011**. Signed events trigger deduplicated runs, checkpointed ingestion resumes, alerts/runbooks/cost reconcile, consultant launch smoke pack passes (`AT-006..007`, `AT-011..012`). |
| **7** | M3 | Proposal-only agent factories & independent acceptance | #9, #10, #11 | Order: **PRD-008 → PRD-009 → PRD-010**. Fail-closed inference; OFS proposal-only workers without direct Railway/provider API access; PRD-010 independent gates mandatory before any agent proposal is published (`AT-008..010`). |
| **8** | M4 | Private evaluation, lifecycle handover, GA manifest | #15, #14 | Order: **PRD-014** (export/restore/Railway workspace handover/revocation/orphan-free teardown) and **PRD-013** (adversarial + fault matrices, second-consultant rehearsal, canary/rollback) emit signed GA release manifest (`AT-013..014`). |

## Topological PRD Sequence

All 14 PRDs in a valid topological order (contiguous by milestone and wave; every dependency precedes its dependents):

| # | PRD | Issue | Milestone | Wave | Depends on | Owner role | FR / NFR / AT | Project 5 |
|---|---|---|---|---|---|---|---|---|
| 1 | **PRD-001** Foundation, Contracts, and Adapter Boundaries | [#2](https://github.com/shand-j/q2/issues/2) (PR [#20](https://github.com/shand-j/q2/pull/20) merged) | M0 | 1 | — | platform architect | 8 / 2 / 5 | `Done` · `P0` |
| 2 | **PRD-002** Independent Instance Deployment and Configuration | [#3](https://github.com/shand-j/q2/issues/3) (`feat/prd-002-railway-iac`) | M1 | 2 | PRD-001 | platform infrastructure engineer | 9 / 2 / 4 | `In progress` · `P0` |
| 3 | **PRD-003** Durable Orchestration and Side-Effect Ownership | [#4](https://github.com/shand-j/q2/issues/4) (`feat/prd-003-temporal`) | M1 | 3 | PRD-001, PRD-002 | workflow engineer | 10 / 2 / 5 | `In progress` · `P0` |
| 4 | **PRD-004** Sandboxed Deterministic Test-Execution Factory | [#5](https://github.com/shand-j/q2/issues/5) (`feat/prd-004-sandbox-broker`) | M1 | 3 | PRD-001, PRD-002, PRD-003 | test platform engineer | 12 / 2 / 5 | `In progress` · `P0` |
| 5 | **PRD-005** Evidence Bundles, Artifact Storage, and Run History | [#6](https://github.com/shand-j/q2/issues/6) (`feat/prd-005-evidence`) | M1 | 4 | PRD-001, PRD-002, PRD-004 | evidence and reporting engineer | 9 / 2 / 5 | `In progress` · `P0` |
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

## Wave 1 & M1 Live Execution State

- **PRD-001 (#2):** Project 5 `Done` / `P0`. PR [#20](https://github.com/shand-j/q2/pull/20) merged into `main` at `fa8c233` on 2026-12-15T22:46:09Z after independent QA approval and green CI; issue #2 closed. Bundle v1.1.0 is approved, `AT-001-01..05` are green, and branch coverage is 91.69%.
- **RAILWAY-SPIKE (#16):** Project 5 `Ready` / `P0`, owned by the **platform infrastructure engineer** role. Probe suite and local Docker default-deny egress proof are on branch `spike/railway-feasibility` in open PR [#19](https://github.com/shand-j/q2/pull/19) (`Refs #16`, head `dce65cf`). Local proofs (`LOCAL-01`–`LOCAL-09`) pass and prior findings F1/F2/F4 are verified fixed, but independent QA re-review requested changes on **R1** (`setsid`/daemonized grandchildren survive `run-bounded.sh` SIGTERM/timeout), **R2** (`SPIKE-10` `emittedBytes` off-by-one), and **R3** (x32 syscall bit hardening in `seccomp-exec.c`). Live Railway probes (`SPIKE-01`–`SPIKE-12`) fail closed with `BLOCKED_MISSING_RAILWAY_CREDENTIALS` until a scoped validation token is supplied for a synthetic `coglabs` environment.
- **PRD-002 (#3), PRD-003 (#4), PRD-004 (#5), PRD-005 (#6):** Project 5 `In progress` / `P0`. The Technical Lead authorized contract-backed preparation in disjoint worktrees (see roster below). No PRD may declare completion before its `depends_on` prerequisites, acceptance suites, and live Railway qualification pass.

## Active M1 Parallel Roster & Open Pull Requests

Per the Technical Lead roster on [#25](https://github.com/shand-j/q2/issues/25) (2026-12-16 UTC), 9 specialists plus the Lead run concurrently with disjoint path ownership:

| Role | Scope / branch | Worktree | PR |
|---|---|---|---|
| QA/security reviewer — quota | Read-only review of `delivery/quota-recovery` | `/root/q2-worktrees/qa-pr-24` | [#24](https://github.com/shand-j/q2/pull/24) (`ff9dd56`) — QA requested changes |
| QA/security reviewer — Lark router | Read-only review of `ops/lark-event-router` | `/root/q2-worktrees/qa-pr-23` | [#23](https://github.com/shand-j/q2/pull/23) (`26fccfb`) — QA requested changes |
| QA reviewer — Lark docs | Read-only review of `ops/lark-collaboration` | `/root/q2-worktrees/qa-pr-18` | [#18](https://github.com/shand-j/q2/pull/18) (`409d6f7`) — QA approved; Lead reviewed (merge held) |
| Spike #16 remediation owner | `spikes/railway-feasibility/**` (`spike/railway-feasibility`) | `/root/q2-worktrees/railway-feasibility-spike` | [#19](https://github.com/shand-j/q2/pull/19) (`dce65cf`) |
| PRD-002 Railway IaC owner | `.railway/**`, `src/qaas/deployment/**` (`feat/prd-002-railway-iac`) | `/root/worktrees/m1-prd-002-iac` | Pending |
| PRD-003 Temporal + persistence owner | `src/qaas/orchestration/**`, `persistence/**`, `api/**` (`feat/prd-003-temporal`) | `/root/worktrees/m1-prd-003-temporal` | Pending |
| PRD-004 Sandbox broker owner | `services/sandbox-broker/**` (`feat/prd-004-sandbox-broker`) | `/root/worktrees/m1-prd-004-broker` | Pending |
| PRD-005 Evidence prep owner | `src/qaas/evidence/**` (`feat/prd-005-evidence`) | `/root/worktrees/m1-prd-005-evidence` | Pending |
| Integration, backlog & release owner | `delivery/**`, `scripts/delivery/**`, `docs/release/checkpoint-log.md`, `docs/release/m1-*`, `pyproject.toml` (Ruff exclude only) (`delivery/m1-integration`) | `/root/worktrees/m1-release-integration` | Pending |

Every PR requires green required CI checks, independent QA/security approval of the exact head (no shared authorship), documented Lead review of head + `main` integration, independent developer peer review per issue #40, disposition of every finding, and no unresolved live-release gates. Copilot is retired per issue #40 and is never requested or treated as a blocker. Authors never approve or merge their own PRs.

## Railway Feasibility Spike Mapping (#16)

- **Wave 1 tracking item** (`railway-spike`, `security`, `priority:p0`, `m0`, `needs-independent-qa`; Project 5 `Ready` / `P0`; PR [#19](https://github.com/shand-j/q2/pull/19) open on `spike/railway-feasibility`).
- **Feeds PRD-001 (#2):** ADR and v1.1.0 contract/provenance decisions (`INV-010` provider-control-API denial, sandbox network/resource provenance, license register).
- **Hard gate for PRD-004 (#5):** Native Railway `ISOLATED` mode still allows outbound NAT. Unreviewed execution remains **blocked** until spike #16 independently demonstrates VM-level default-deny destination egress (arbitrary internet, cloud metadata, Railway control APIs, private services), non-root fresh-VM isolation, absence of Railway account/project tokens in sandboxes, task-scoped credentials, timeout/TERM/KILL/reconnect/unknown-outcome handling, concurrency below workspace caps, and prompt cleanup.
- **Environment boundary:** Synthetic validation resources only in the authorized `coglabs` project; never read from or mutate the existing `coglabs` website. If any required control cannot be demonstrated, report blocked rather than weakening `INV-007`/`INV-009`/`INV-010` or claiming M1 compliance.

## Assignment & Completion Rules

1. **Backlog control:** Technical Lead authorizes items into `In progress` (PRD-001 #2 is `Done` under merged PR #20; M1 PRD-002 #3, PRD-003 #4, PRD-004 #5, and PRD-005 #6 are `In progress` for contract-backed preparation; spike #16 remains `Ready` under PR #19). Preparation against stable contracts may run in parallel, but `Done` requires all `depends_on` issues, acceptance suites, and live Railway qualification gates to pass. `scripts/delivery/validate_backlog.py` validates each item's recorded `project_status` (`Todo`, `Ready`, `In progress`, or `Done`) against its live Project 5 status, checks that `Done` items have closed issues while non-`Done` items have open issues, and compares linked PR states dynamically against GitHub.
2. **No later-milestone dependencies:** Every PRD depends only on the same or an earlier milestone; `scripts/delivery/validate_backlog.py` enforces this plus DAG acyclicity and wave monotonicity.
3. **AT ID reconciliation:** PRD-001 lands the reconciled v1.1.0 bundle; dependent PRDs verify their stable `AT-xxx-yy` IDs against that merged revision before claiming completion.
4. **Independent QA:** Issues labeled `needs-independent-qa` (PRD-001..005, PRD-010, PRD-013, PRD-014, and spike #16) require verification by a reviewer who did not author the change. Authors never approve their own findings or merge their own PRs.
5. **Completion evidence:** A PRD closes only when all its FRs, NFRs, ATs (with machine-readable results by AT ID), `done_when` conditions, and invariant traceability pass in the declared milestone environment.
