# M1 Release Readiness — Deterministic Instance MVP (`shand-j/q2`)

**Milestone:** `M1 — Deterministic instance MVP` (PRD-002..005, building on PRD-001)  
**Current `origin/main`:** `037bdff` (PR [#18](https://github.com/shand-j/q2/pull/18) Lark collaboration merged 2026-12-17T12:34:57Z, on top of PR [#32](https://github.com/shand-j/q2/pull/32) sandbox-broker CI tests and PR [#39](https://github.com/shand-j/q2/pull/39) deployment rollback flag-guard merged 2026-12-17, and PR #27 PRD-002 Railway IaC `7194721` merged 2026-12-16)  
**Coordination:** [#25](https://github.com/shand-j/q2/issues/25) · **Project 5:** [Project Zero](https://github.com/users/shand-j/projects/5)  
**Last updated:** 2026-12-17 UTC (Integration, Backlog & Release owner, `delivery/m1-lead-integration`)

> **Release verdict: NO-GO / IN PREPARATION.** M0 contracts and guardrails are merged, and M1 contract-backed preparation is authorized in parallel. M1 cannot be declared complete until all 24 acceptance tests (`AT-001-01..AT-005-05`) pass, live Railway spike #16 proves every isolation/egress/lifecycle gate, export/restore and lifecycle rehearsals pass with zero orphans, the protected website is verified unchanged and healthy, and a signed M1 release manifest is emitted after fresh-context independent QA.

## 1. M0 / M1 Exit Gates

| Gate | Requirement | Status | Evidence / remaining work |
|---|---|---|---|
| **M0 exit** | Contracts, repository skeleton, threat model, and test fixtures are versioned and validated | **MET** (code/contracts) | PR #20 merged at `fa8c233`; PRD bundle v1.1.0 `approved`; 7 canonical schemas + SPIs + fixtures + governance validated; `AT-001-01..05` green; 91.69% branch coverage. Live Railway feasibility (#16) carries forward as a hard M1 gate for PRD-004. |
| **M1 exit** | A clean instance runs, cancels, and tears down existing tests reproducibly with complete evidence and no agent dependency | **NOT MET** | PRD-002 code merged (PR #27 at `7194721`; issue #3 stays open pending live AT-002; PR #39 merged at `fda5c47` fixing part of QA HIGH-3). PRD-003 implementation in flight under Lead orchestration (#4 open, no merged PR). PRD-004 PR #29 open (CI green, QA + Lead approved at `17fe234`; merge held on PRD-003 implementation, live spike #16 gates, and issue #40 exact-head gate set). PRD-005 PR #28 open (CI green at `460aeb7`, QA + Lead approved; merge held on PRD-003/live spike #16 gates and issue #40 exact-head gate set). Live Railway qualification blocked (no scoped `RAILWAY_TOKEN`). Merge gates per issue #40: exact-head independent developer peer review + independent QA/security review + Technical Lead review + green required checks + dispositioned findings. |
| **Agents disabled** | `agent_authoring = false`; inference `disabled` / `fail_closed` with no consultancy or public fallback | **ENFORCED IN CONTRACTS** | Validated by `AT-001-01`/`AT-001-02`; must be re-verified in deployed M1 instance (`AT-002-01`, `AT-002-03`, `AT-004-01`). |
| **Full quality gates** | Ruff lint/format (no `scripts/delivery` exclusion), strict MyPy, pytest branch coverage `>=80%`, contract bundle/codegen/compat/fixtures, OFS validator, `npm test`, backlog validator | **PASS ON `main` (`037bdff`); COMMITTED BACKLOG REPORT IS `--offline`** | 331 tests passed on `main` (`7194721` baseline), 89.71% branch coverage; ruff/mypy/`npm test` green. `scripts/delivery` unexcluded and clean. Committed `delivery/backlog-validation.json` is an `--offline` run (`"mode": "offline"`): **9 passed / 0 failed / 5 skipped**. Live validation (`"mode": "live"`) requires **`gh >= 2.33`** (for `gh project`) plus **`read:project`** scope to execute the two Project 5 checks (with `gh >= 2.33` and no `read:project`, those 2 checks skip with a recorded reason: 12 passed / 2 skipped). In this container (`gh 2.23.0`), live validation fails closed (12 passed / 2 failed, exit 1) because `gh project` is unavailable. Must be re-run on final integrated M1 head. |
| **Export/restore & lifecycle rehearsals** | Backend-independent export/restore, upgrade/rollback history preservation, cancel/reconcile, orphan-free teardown | **PENDING** | Requires PRD-002/003/005 + live Railway (see §4). |
| **Website unchanged & healthy** | Existing `coglabs` website never read from, mutated, or deployed over; verified healthy before/after | **PROTECTED / UNTOUCHED** | No live Railway mutations performed (no token); preflight refuses protected environment ID (see §5). |
| **Signed M1 release manifest** | Machine-readable, cryptographically signed manifest covering all M1 exit evidence | **PENDING** | Schema and required contents defined in §6; emitted only after Wave 5 fresh-context QA. |

## 2. Acceptance Test Status (`AT-001-01` .. `AT-005-05`)

Canonical source: `prd/Agentic-QE-PRDs.yaml` v1.1.0 (24 acceptance tests across PRD-001..005).

| PRD | AT ID | Verification focus | Status | Evidence / gate |
|---|---|---|---|---|
| **PRD-001** | `AT-001-01` | Golden fixture corpus: valid pass, invalid fail for documented reason | **PASS** | PR #20 `fa8c233`; 33 cases in `docs/release/at-001-report.json` |
| PRD-001 | `AT-001-02` | Literal token in `InstanceConfig` rejected before render; secret redacted from diagnostics | **PASS** | PR #20 `fa8c233`; 54 cases |
| PRD-001 | `AT-001-03` | Mock orchestration and execution adapters satisfy identical state/idempotency/error semantics | **PASS** | PR #20 `fa8c233`; 6 cases |
| PRD-001 | `AT-001-04` | Deterministic outputs; breaking contract changes require major-version migration | **PASS** | PR #20 `fa8c233`; 28 cases |
| PRD-001 | `AT-001-05` | Every global invariant has implementation/test links; every component has exact license evidence | **PASS** | PR #20 `fa8c233`; 6 cases |
| **PRD-002** | `AT-002-01` | Consultancy-hosted and client-hosted Railway projects deploy via TypeScript IaC; agents disabled; zero shared client state | **PENDING / BLOCKED (live Railway)** | Code merged via PR #27 (`7194721`); issue #3 open pending AT-002; requires two clean live deployments (no `RAILWAY_TOKEN` yet) |
| PRD-002 | `AT-002-02` | Cross-engagement project/env/bucket/DB/token/egress reference fails preflight before resource creation | **PENDING** | Code merged via PR #27; live preflight qualification pending |
| PRD-002 | `AT-002-03` | Unavailable client inference fails closed with no fallback; deterministic execution still works | **PENDING** | Code merged via PR #27; live qualification pending |
| PRD-002 | `AT-002-04` | PostgreSQL + bucket survive upgrade/rollback; flags do not broaden; teardown leaves zero orphaned Railway resources | **PENDING / BLOCKED (live Railway)** | Code merged via PR #27; live upgrade/rollback/teardown rehearsal blocked |
| **PRD-003** | `AT-003-01` | Duplicate intent + worker restart yield one run ID and one transition history | **PENDING** | Implementation in flight on `feat/prd-003-temporal` (#4); no PR yet; gated on PRD-002 live qualification |
| PRD-003 | `AT-003-02` | Post-timeout unknown outcome reconciles original idempotency identity without duplicate purchase/creation | **PENDING / BLOCKED (live Railway)** | Implementation in flight on `feat/prd-003-temporal` (#4) |
| PRD-003 | `AT-003-03` | Only allowed infra retries occur; product failures classified; hard budget enforced | **PENDING** | Implementation in flight on `feat/prd-003-temporal` (#4); no PR yet |
| PRD-003 | `AT-003-04` | Human-approval and capacity waits recover durably without holding resources; timeout reject/dormant path | **PENDING** | Implementation in flight on `feat/prd-003-temporal` (#4); no PR yet |
| PRD-003 | `AT-003-05` | Cancellation stops new shards, TERM/KILLs commands, destroys VM, revokes credentials, keeps partial evidence incomplete | **PENDING / BLOCKED (live Railway + spike #16)** | Implementation in flight on `feat/prd-003-temporal` (#4) |
| **PRD-004** | `AT-004-01` | Signed `RunSpec` starts one fresh digest-pinned VM; `:latest`, arbitrary shell, host mounts, plaintext secrets, unapproved targets rejected | **PENDING / BLOCKED (PRD-003 + spike #16)** | PR #29 open (CI green, QA + Lead approved at `17fe234`; merge held on PRD-003, live spike #16 gates, and issue #40 peer review) |
| PRD-004 | `AT-004-02` | Pinned unit/integration suite reproducibility across source, images, deps, discovered tests, data snapshot, classifications | **PENDING / BLOCKED (spike #16)** | PR #29 open (CI green, QA + Lead approved at `17fe234`) |
| PRD-004 | `AT-004-03` | Metadata, Railway control API, private-service, privilege-escalation, secret-reading, and unapproved egress probes denied at VM/runner boundary | **PENDING / BLOCKED (spike #16)** | PR #29 open (CI green, QA + Lead approved at `17fe234`); `INV-010` |
| PRD-004 | `AT-004-04` | Unit, Playwright, k6 deterministic shards; native reports merged; workspace/target concurrency ceilings hold | **PENDING / BLOCKED (live Railway)** | PR #29 open (CI green, QA + Lead approved at `17fe234`) |
| PRD-004 | `AT-004-05` | Pass, product failure, worker loss, cancellation, missing shard result classified; retries linked; missing result never passes | **PENDING / BLOCKED (PRD-003 + live Railway)** | PR #29 open (CI green, QA + Lead approved at `17fe234`) |
| **PRD-005** | `AT-005-01` | Multi-shard browser/unit evidence links to exact `RunSpec` and attempt digest | **PENDING / BLOCKED (PRD-004)** | PR #28 open (CI green at `460aeb7`, QA + Lead approved; held on PRD-003/live spike #16 gates and #40 exact-head gate set) |
| PRD-005 | `AT-005-02` | Interrupted large trace upload retried with same identity yields one verified artifact/manifest entry; digest mismatch rejected | **PENDING** | PR #28 open (CI green at `460aeb7`, QA + Lead approved); persistence gated on PRD-003 DB patterns |
| PRD-005 | `AT-005-03` | Missing terminal shard result or absent screenshot explicitly marked incomplete; cannot pass qualification | **PENDING** | PR #28 open (CI green at `460aeb7`, QA + Lead approved); `INV-013` |
| PRD-005 | `AT-005-04` | Hostile HTML, archive bomb, disguised executable, synthetic token bounded/rejected/sanitized/quarantined with audit record | **PENDING** | PR #28 open (CI green at `460aeb7`, QA + Lead approved); `INV-007` |
| PRD-005 | `AT-005-05` | Retention/holds delete only eligible objects; export restores usable metadata and native objects without reporting backend | **PENDING / BLOCKED (live bucket + DB)** | PR #28 open (CI green at `460aeb7`, QA + Lead approved); live bucket/DB blocked on scoped `RAILWAY_TOKEN` |

**Wave 5 fresh-context QA rule:** Even after individual PRs merge, an independent QA reviewer in a fresh context must rerun all of `AT-001..005` with agents disabled against the integrated `main` head before M1 sign-off.

## 3. Live Railway Spike #16 Qualification Gates

Tracking: Issue [#16](https://github.com/shand-j/q2/issues/16) (Project 5 `Ready` / `P0`) · PR [#19](https://github.com/shand-j/q2/pull/19) (`spike/railway-feasibility`, **MERGED** 2026-12-16T09:31:28Z at `fb9c163`, head `341f99e`).

**Local proof status:** `LOCAL-01`–`LOCAL-09` (111 assertions) pass in Docker; QA verified F1 (userns/mount bypass), F2 (IP×port cross-product), F4 (live-probe false-pass guards), tmpfs `ENOSPC`, and pagination/connection-tracking hardening fixed.

**QA remediation status:** PR #19 merged at `fb9c163` (head `341f99e`) with the R1 (`setsid`/daemonized-grandchild reaping on supervisor cancel/timeout), R2 (`SPIKE-10` 66-byte scrollback/stdout byte counting), R3 (x32 ABI syscall kills in `seccomp-exec`), and R4 (bounded readiness waits) remediation commits present on the merged head (`c9e6b42`, `dbccac3`, `f151688`, `341f99e`), plus the `LOCAL-06` setsid regression; local proofs `LOCAL-01..09` are claimed passing with committed evidence. **Independent QA approval of the exact merged head was never recorded as a PR review on GitHub** — all 3 PR #19 reviews are REQUEST CHANGES (latest at `dfd846e`). The Lead-filed retrospective QA of `main`'s `spikes/railway-feasibility` head **landed on PR #19 at 2026-12-16T19:18:44Z with verdict PASS-WITH-GAPS**: tree verified unchanged on `main` @ `7194721` at review time, R1–R4 verified fixed with executed proofs (9/9 local checks, 138/138 assertions), two non-blocking gaps: (1) no committed unit regression test for the exit-21 protected-environment path; (2) the single-active-`run-bounded.sh`-per-UID constraint the M1 broker must serialize or cgroup.

**Live probe status:** `SPIKE-01`–`SPIKE-12` are **BLOCKED** (`BLOCKED_MISSING_RAILWAY_CREDENTIALS`, exit `20`; zero faked passes). Issue #16 intentionally stays OPEN until live gates run.

| Required live gate | What live Railway execution must prove | Current status |
|---|---|---|
| **Non-root isolation** | Fresh digest-pinned VM per attempt/shard; runner drops to `uid=10001` with `NoNewPrivs=1`, `CapEff=0`, `CapBnd=0`, read-only system dirs, user namespaces and mount/clone/seccomp bypasses blocked | Local proven (`LOCAL-02/03/09`); **live blocked** |
| **Credential exclusion** | No `RAILWAY_TOKEN`, account token, or project control token inside the sandbox; task-scoped short-lived credentials only, audience-restricted and revoked at termination (`INV-009`) | Local proven; **live blocked** |
| **Default-deny egress** | VM-level nftables default-drop with exact `(ip, proto, port)` allow tuples (`ISOLATED` default; `PRIVATE` only when narrowly approved); Railway NAT alone is not treated as egress control | Local proven (`LOCAL-02/03`); **live blocked** |
| **Blocked metadata & provider APIs** | Cloud metadata (`169.254.169.254`), Railway control APIs/backboard, unapproved private peers, and arbitrary internet denied and logged (`INV-010`) | Local proven; **live blocked** |
| **Timeout / cancel / reconnect / unknown-outcome** | `TERM`→`KILL` escalation, finite idle-timeout backstop, durable scrollback reattach, idempotent reconciliation after ambiguous timeouts, **zero surviving `setsid`/daemonized descendants** | Local proven; **R1 remediated in merged PR #19** (detached runner-UID reaping + `LOCAL-06` regression); **live blocked** |
| **Bounded output** | Byte-capped capture without SIGPIPE corruption, tmpfs `ENOSPC` still writes valid `result.json`, accurate `emittedBytes` vs captured/full SHA-256 on reattach | Local proven (`LOCAL-04/08`); **R2 remediated in merged PR #19**; live blocked |
| **Reproducibility** | Digest-pinned base image + signed runner profile produce identical toolchain/shard semantics across repeated runs | Local proven; **live blocked** |
| **Concurrency** | Parallel sandboxes stay below Railway workspace/project caps without cross-engagement interference or throttling surprises | **Live blocked** |
| **Measured cost** | Actual vCPU-seconds / GB-seconds from full sandbox lifetime (create→destroy incl. exec) and tracked SDK `bytesIn`/`bytesOut`; no arbitrary budget | Probe instrumentation updated in PR #19; **live blocked** |
| **Zero-orphan cleanup** | Cancel/timeout/normal exit destroy VMs, processes, networks, and temporary resources; paginated sandbox listing fails closed past 100 pages rather than truncating orphan detection | R1 reaping + R3 x32 hardening remediated in merged PR #19; **live blocked** |

## 4. Export/Restore & Lifecycle Rehearsals

All rehearsals must run against synthetic validation engagements only, with agents/models disabled:

1. **Clean dual-profile deploy (`AT-002-01`):** Consultancy-hosted and client-hosted Railway projects reach `SUCCESS` by deployment ID using instance-local Temporal, PostgreSQL, and S3-compatible bucket; no shared runtime state.
2. **Deterministic run & repeat (`AT-003-01`, `AT-004-02`):** Duplicate submission produces one run; repeated pinned suites produce matching shard keys, digests, and classifications.
3. **Active cancellation (`AT-003-05`, `AT-004-05`, `AT-005-03`):** Queued shards stop, active commands receive `TERM`/`KILL`, VM is destroyed, credentials revoked, and partial evidence is persisted as explicitly **incomplete**.
4. **Worker restart / unknown outcome (`AT-003-02`, `AT-004-05`):** Restart after side-effect dispatch reconciles the original idempotency identity; no duplicate VM, deployment, or provider purchase.
5. **Upgrade & rollback (`AT-002-04`):** Railway IaC saved-plan upgrade and rollback preserve PostgreSQL run history and bucket artifacts; feature flags never broaden.
6. **Export & backend-independent restore (`AT-005-05`):** Export metadata + native objects from Railway PostgreSQL/bucket and restore into a clean backend without the reporting service; digests, retention/holds, and quarantine state verified.
7. **Orphan-free teardown (`AT-002-04`, `AT-003-05`):** Teardown reconciles inventory to zero orphaned Railway services, databases, buckets, volumes, domains, tokens, schedules, sandboxes, checkpoints, deployments, or credentials.

**Status:** **PENDING** — PRD-002 deployment code is merged (PR #27) but rehearsals require scoped live Railway credentials; PRD-003/004/005 implementations are in flight (#29 open, #28 open, PRD-003 no PR yet). No live rehearsal has been performed.

## 5. Website-Unchanged & Protected-Resource Verification

- **Protected target:** The existing `coglabs` website (`environmentId = a5695c0b-a63c-4b7b-bbae-b5c5e979e70f`) must never be read from, mutated, or deployed over.
- **Fail-closed guard:** Spike preflight refuses the protected environment ID with `BLOCKED_PROTECTED_ENVIRONMENT` (exit `21`) before any snapshot or mutation (locally verified against a mock GraphQL endpoint).
- **Isolation rule:** All live probes use synthetic validation resources in an authorized validation project/environment only. Railway plan changes or destructive actions require **exact CTO approval** in advance.
- **M1 exit check (pending live access):** Record pre- and post-rehearsal website deployment ID, deployment status, HTTP health check, and content/asset fingerprint to attest that the website remained unchanged and healthy throughout M1 qualification.

## 6. Signed M1 Release Manifest Requirements

The Wave 5 release owner must emit a canonical JSON M1 release manifest (and detached cryptographic signature, e.g. Sigstore/cosign or project release key recorded in `governance/`) containing:

1. **Source identity:** Exact `main` commit SHA and tree digest; PRD bundle v1.1.0 SHA-256 (`prd/Agentic-QE-PRDs.yaml` / `.json`); `contracts/v1` schema digests + `RunSpec` canonicalization/HMAC vector digest; OFS v0.2.0 upstream provenance digest.
2. **Acceptance evidence:** Machine-readable results for all 24 ATs (`AT-001-01..AT-005-05`) mapping every `@pytest.mark.at("AT-xxx-yy")` nodeid to its outcome, plus fresh-context Wave 5 QA rerun report.
3. **Quality gate evidence:** Outputs for `ruff check .`, `ruff format --check .`, `mypy`, `pytest --cov=qaas --cov-fail-under=80`, `qaas.contracts.bundle`, `generate_contract_types.py --check`, `check_contract_compat.py`, `validate_fixtures.py`, `validate_ofs.py`, `npm test`, and `scripts/delivery/validate_backlog.py`.
4. **Live qualification evidence:** `SPIKE-01..12` live report, export/restore rehearsal report, lifecycle (deploy/cancel/restart/upgrade/rollback/teardown) report, zero-orphan inventory reconciliation, and measured cost summary.
5. **Safety attestations:** Website-unchanged/healthy verification record; confirmation that agents/models were disabled throughout; confirmation that no legacy `/root/q-agent` code/history was imported.
6. **Review & merge provenance:** For every merged PR, the issue #40 exact-head gate set: exact head SHA, independent developer peer review approval, independent QA/security review approval (where applicable), Technical Lead exact-head review of head + `main` integration, green required CI checks, explicit disposition (fix or rebuttal) of every finding, and fresh re-review after any material head change.
7. **Signature:** Detached signature over the canonicalized manifest bytes, verifiable offline against the recorded release public key / transparency log entry.

## 7. Current Blockers

| Blocker | Impact | Owner / next action |
|---|---|---|
| **No `RAILWAY_TOKEN` in sandbox** (`BLOCKED_MISSING_RAILWAY_CREDENTIALS`) | Blocks live `SPIKE-01..12`, Issue #16 closure, AT-002..005 live qualification, rehearsals, and M1 sign-off | CTO / Technical Lead to provision a narrowly scoped validation-environment token; never touch `coglabs` website |
| **Exact-head review gate set incomplete on open PRs (issue #40)** | Every merge requires exact-head independent developer peer review + independent QA/security review + Technical Lead review + green required checks + explicit disposition of every finding, with fresh re-review after any material head change | Apply the #40 gate set to all open PRs: #23 (`716a5106`, `CONFLICTING` against `main`, held on conflict resolution + live Lark group scope/secret gates + app publish); #24 (`7da8b2cd`, QA `CHANGES_REQUESTED` at 2026-12-17T12:36Z, author remediation in progress); #29 (`17fe2345`) and #28 (`460aeb71`) (held on PRD-003 #4 with no merged PR, live spike #16 / missing scoped `RAILWAY_TOKEN`, #40 exact-head peer review, and hardening #35/#36 and #37); #31 (`a18f18fe`, CI green, fresh peer + QA reviews in progress); #38 (`5e8c12b1`, CI green, author remediation in progress, no exact-head approvals yet); #33 (under remediation, not approved). Merged 2026-12-17: #32 (`37c6852`), #39 (`fda5c47`), #18 (`037bdff`) |
| **PR #19 merged without a recorded QA PR review approval of the merged head** (`341f99e`; all 3 PR reviews are REQUEST CHANGES, latest at `dfd846e`) | Spike #16 cannot be cited as QA-approved via a PR review; the CTO merge authorization on #19 lacked documented independent QA approval of the exact head | Retrospective QA **landed on #19 at 2026-12-16T19:18:44Z: PASS-WITH-GAPS** (tree unchanged on `main` @ `7194721`; R1–R4 verified fixed with executed proofs; two non-blocking gaps: no committed unit regression test for the exit-21 protected-env path, and the single-active-`run-bounded.sh`-per-UID constraint the M1 broker must serialize or cgroup) |
| **PR #24 QA verdict REQUEST CHANGES at `7da8b2c` (2026-12-17T12:36Z)** — B6a legacy-workspace refusal, registered-role restriction, and reset-churn fixes verified, but F1 (PTY fallback SIGTERMs verified-active turns >30s and marks them FAILED), F2 (transient `get_oauth_usage` failure cancels/re-anchors jobs), and F3 (stale `last_quota_error_at` misclassifies manual pause) remain reproducible; B6b same-role/same-workspace supersession guard missing; F4/F5 non-blocking hardening open | Quota-recovery automation cannot safely recover paused agents | Quota owner to remediate F1/F2/F3 + B6b (with regression tests) and F4/F5 at a new head, then request fresh independent QA re-review + Lead exact-head review + peer review per #40 |
| **PR #23 QA-approved at `7779fe4e` (2026-12-16T02:48Z) and re-approved at `716a510` (2026-12-16T19:14Z, no blocking findings); merge blocked on the live Lark group-message scope round trip + app version publish** | Lark group coordination stays unmerged until the live scope round trip completes | CTO console scope approval and app version publish; then Lead exact-head review + independent developer peer review per issue #40 |
| **PRD-003 implementation not yet PR-ready; PRD-004/005 PRs unmerged (#29 green, #28 green)** | M1 prerequisites, live instance qualification, Wave 5 QA, and signed manifest incomplete | PRD-003 owner implementing under Lead orchestration (#4 open, no merged PR); PRD-004/005 merge held on PRD-003/live spike #16 gates and issue #40 exact-head gate set, with security hardening #35/#36 (broker PolicyDecision trust, strict approved-targets) and #37 (evidence export root) open; acceptance harness + release manifest tooling PR #38 open at `5e8c12b1` (CI green; author remediating QA REQUEST CHANGES at `0edb878`; no exact-head approvals yet) |
