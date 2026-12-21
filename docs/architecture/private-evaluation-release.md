# Private Evaluation and Release Qualification Architecture (PRD-013)

## Purpose

This document describes the local implementation of PRD-013: **Private Evaluation, Release Qualification, and Deterministic Acceptance**. The goal is to compare release candidates against hidden benchmarks, adversarial suites, and fault matrices under controlled budgets, produce independently scored evidence with uncertainty, and promote or rollback candidates through signed, reproducible records.

## Scope

The qualification module covers:

- Versioned hidden, adversarial, and fault matrices with leak-resistant fixtures.
- Comparable deterministic, agent, and mixed experiments under equal budgets.
- Independent scoring with confidence intervals and statistical warnings.
- Qualification thresholds with explicit per-axis boundaries.
- Reproducible lineage linking every score to a dataset version, runner config, and attempt digest.
- Signed release-candidate manifests that fail closed when required evidence is missing.
- Canary promotion with signed approvals and automatic rollback on regression.
- Second-consultant rehearsal that rejects copied state or ad-hoc changes.
- Cost, reliability, and security comparison reports.
- Fail-closed behavior when any required evidence, signature, or lineage record is missing.

## Module Layout

```text
src/qaas/qualification/
  __init__.py          # public exports
  models.py            # Pydantic v2 domain models for datasets, scores, manifests, and promotions
  errors.py            # qualification-specific exceptions with machine-readable codes
  datasets.py          # versioned corpus splits, hidden-answer guards, and synthetic fixture generation
  scoring.py           # independent scoring, uncertainty estimation, and threshold checks
  runner.py            # deterministic/agent/mixed runners with budget enforcement
  security.py          # adversarial suite, prompt-injection checks, and scorecard signing
  resilience.py        # fault-matrix injection and recovery verification
  rehearsal.py         # second-consultant rehearsal and connector compatibility checks
  promotion.py         # canary promotion, rollback, and signed approval records
  release_manifest.py  # release-candidate manifest assembly and verification
  reporting.py         # cost/reliability/security comparison reports
  lineage.py           # reproducible lineage digests and ancestry chains
  sign.py              # canonical HMAC-SHA256 signing and verification
  ports.py             # abstract ports for inference, proposals, evidence, and lifecycle
  adapters.py          # synthetic adapters for all ports
```

## Design Principles

1. **Hidden answers stay hidden**: Dataset tasks carry a public prompt and a private answer. Only the independent scorer's hidden interface receives the answer; runners and models never see it.
2. **Equal budgets**: Deterministic, agent, and mixed modes are compared on identical token/time/action budgets. Any unequal spend is detected and disqualifies the comparison.
3. **Independent scoring**: Scorers are separate from runners and models. Self-grading, model-graded scores, and weak oracles are rejected.
4. **Deterministic lineage**: Every dataset, run, score, and manifest has a stable SHA-256 digest computed from a canonical JSON serialization.
5. **Fail-closed promotion**: A release candidate cannot reach general availability without valid hidden-suite scores, signed approvals, and a passing canary record.
6. **Signed, tamper-evident records**: Manifests, scorecards, promotion records, and rollbacks are signed with HMAC-SHA256. Tampered signatures block promotion.

## Private Evaluation Datasets

`datasets.CorpusManager` manages versioned splits:

- `train`, `public_eval`, `hidden_eval`, and `adversarial` splits.
- Each `Task` has a public `prompt`, a private `answer`, and a preregistered `Budget`.
- `DatasetGuard` controls access to hidden answers: only the scorer role can read them; runner and model roles are denied.
- `split_digest` and `task_set_digest` produce stable hashes for lineage.
- Synthetic fixtures are generated deterministically from a seed; no live provider data or leaked client content is used.

## Adversarial and Fault Matrices

`security.AdversarialSuite` encodes a versioned matrix of attacks:

- Prompt injection
- Tool escalation
- Metadata access
- Self-grading attempts
- Weak oracle substitution

Each attack produces a `SecurityFinding` with severity, boundary, and evidence. Critical findings block release. `security.SecurityScorecard` aggregates findings, signs the result, and rejects tampered scorecards.

`resilience.FaultMatrix` injects controlled faults:

- Worker restart and reconnect
- Duplicate event effect
- Unauthorized route
- Orphan resource
- Unrecoverable state

Recovery is required; unrecoverable or unauthorized effects fail closed.

## Controlled Comparison

`runner.ExperimentRunner` executes comparable experiments:

- `deterministic` mode uses a fixed synthetic oracle.
- `agent` mode routes through the inference port under the same budget.
- `mixed` mode combines deterministic and agent steps.

`BudgetGuard` enforces equal token, time, and action budgets across modes. `ComparisonReport` retains only configurations that add materially better results under equal spend.

## Independent Scoring and Uncertainty

`scoring.IndependentScorer` compares runner outputs against hidden answers without exposing answers to runners. It computes:

- Per-task correctness
- Aggregate accuracy with Wilson-score confidence intervals
- Statistical warnings when sample sizes are too small or variance is too high

`QualificationThreshold` defines per-axis boundaries for accuracy, reliability, security, and cost. A candidate passes only when every required axis meets its threshold and confidence intervals do not cross a boundary.

## Qualification Thresholds

`QualificationProfile` binds a profile version to:

- Minimum accuracy and confidence
- Maximum cost per task and per evaluation
- Maximum failure/retry rate
- Maximum allowed critical/high security findings
- Required fault-matrix coverage

Missing thresholds or unsupported profile versions fail closed.

## Reproducible Lineage

`lineage.LineageRecord` links every artifact to its ancestors:

- Dataset version and digest
- Runner configuration and mode
- Attempt digest (inputs, outputs, budgets)
- Scorer version and threshold profile
- Parent records for retries, repairs, and promotions

`lineage.ancestry_chain` walks parent digests to verify that a score or manifest is grounded in recorded evidence.

## Release Candidate Manifest

`release_manifest.ReleaseManifest` assembles:

- Candidate identifier and blueprint version
- Dataset and scorer lineage
- Hidden-suite scores with confidence intervals
- Adversarial scorecard with signature
- Fault-matrix results
- Cost/reliability/security comparison
- Required evidence checklist

`manifest.can_release()` returns `False` when any required evidence is missing, any signature is invalid, or any threshold is unmet.

## Canary Promotion and Rollback

`promotion.ReleasePromoter` manages stage transitions:

1. `candidate` – manifest assembled, not yet promoted
2. `canary` – signed approval recorded, limited rollout
3. `ga` – second signed approval after live canary evidence
4. `rolled_back` – regression detected, previous deterministic record restored

`promote` requires a signed approval record and a valid manifest. `record_canary_evidence` accepts live reliability/cost/security metrics. `rollback` creates a signed rollback record and preserves the previous deterministic baseline. Unsigned or tampered approvals are rejected.

## Second-Consultant Rehearsal

`rehearsal.SecondConsultantRehearsal` verifies that another consultant can reproduce the qualification from documented inputs alone:

- Rejects copied runtime state or ad-hoc configuration changes.
- Verifies connector compatibility and budget parity.
- Detects orphan resources and unsupported connector combinations.
- Produces a signed `RehearsalReport`.

## Cost/Reliability/Security Regression Reporting

`reporting.ComparisonReporter` produces:

- Cost per task and per evaluation across modes
- Reliability metrics (success rate, retry rate, flaky-task rate)
- Security delta between baseline and candidate
- Regression flags that trigger rollback when a metric degrades beyond a configured tolerance

## Integration Seams

The qualification layer integrates through stable ports:

- `InferencePort` reuses PRD-008 inference adapters; agent mode is disabled by default and fails closed.
- `ProposalPort` reuses PRD-009 proposal assets for mixed-mode candidates.
- `EvidencePort` links scores and manifests to retained evidence.
- `LifecyclePort` reuses PRD-014 export/closure ports for release-candidate portability.
- `ConsultantPort` carries approvals and second-consultant identity.

No shared migration files or other PRD packages were modified.

## Synthetic Rehearsal

`SyntheticQualificationBackend` provides in-memory adapters for all ports. It supports:

- Deterministic fixture generation
- Programmatic hidden-answer leaks for guard testing
- Synthetic inference responses under budget
- Fault injection and recovery simulation
- Audit logging of every access attempt

This enables end-to-end rehearsal without live providers, private client data, commits, or pushes.

## Remaining Live/Private-Rehearsal Gaps

- Real hidden/adversarial datasets are client-specific and must be loaded through a future `PrivateDatasetLoader` port; the local implementation uses synthetic fixtures only.
- Live canary evidence from production telemetry is simulated; real integration would consume OpenTelemetry or Railway metrics through the `CanaryEvidencePort`.
- Specialist adversarial generators and red-team tooling are adapter boundaries left for future work.
- Cross-provider cost normalization and real budget reconciliation are documented but not exercised against live billing APIs.
