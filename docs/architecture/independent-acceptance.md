# Independent Acceptance, Review, and Publication (PRD-010)

## Purpose

PRD-010 adds an independent acceptance domain that evaluates PRD-009 proposals
outside the authoring identity, records reviewer decisions with cryptographic
provenance, and publishes accepted output through Temporal-owned, idempotent
activities. No authoring agent can mark its own work accepted, no similar-agent
identity counts as independent review, and no proposal reaches `ACCEPTED` or
`PROMOTED` with a missing, stale, or failed mandatory gate.

## Scope

- New `src/qaas/acceptance/` package implementing the acceptance service,
  gate evaluator, reviewer registry, publication service, and Temporal
  activities/workflows.
- Synthetic in-memory backends for tests (`SyntheticTestBackend`,
  `SyntheticPublicationBackend`, `InMemoryEvidenceStore`).
- Unit tests in `tests/unit/acceptance/` covering AT-010-01..06 plus
  adversarial cases for self-approval, similar-agent voting, stale evidence,
  signature tampering, idempotency collisions, retry/revalidation, and
  revocation.
- Architecture note and AT evidence report.

## Non-goals

- This slice does not wire acceptance to live source-control providers, Railway,
  or the sandbox broker. Those adapters remain behind the publication-backend
  port and Temporal side-effect ledger for future PRDs.
- It does not change PRD-009 mapper semantics or the canonical `Proposal`
  contract.

## Domain model

```text
Proposal (canonical, draft only from PRD-009)
    |
    v
AcceptanceService.evaluate() -> AcceptanceRecord
    |
    +-> GateEvaluator: ordered cheap-to-expensive gates
    +-> ReviewerRegistry: separation-of-duties + capacity
    +-> SignatureService: HMAC-SHA256 over proposal/diff/context/profile/reviewer
    |
    v
record_review / promote -> ACCEPTED / PROMOTED / REJECTED
    |
    v
AcceptanceActivities.publish() (Temporal-owned, ledger-backed)
    |
    v
PublicationBackend -> pull_request / issue / report / quarantine
```

### Acceptance states

- `PENDING`: record created, gates not yet run.
- `VALIDATED`: cheap gates passed; behavioral/oracle gates still pending or
  changes requested.
- `QUALIFIED`: all mandatory gates passed; awaiting independent reviewer.
- `ACCEPTED`: at least one independent human reviewer approved.
- `PROMOTED`: second independent approver confirmed (configurable).
- `REJECTED`: mandatory gate failed or reviewer rejected with canonical reason.
- `QUARANTINED`: stability gate flagged flakiness; does not block, does not
  accept.

### Gates

Gates run in fixed dependency order with mandatory-gate early stopping:

1. `provenance` – valid context bundle digest, evidence present, `evidence://`
   content reference.
2. `evidence_completeness` – every `evidence_id` present and trusted.
3. `compilation` – patch paths are within `write_scope`.
4. `test_discovery` – at least one test file discovered.
5. `intended_tests` – author-supplied tests pass.
6. `hidden_tests` – independent pre-existing/hidden tests pass.
7. `reproduction` – fail-before/pass-after on pinned defective and fixed
   revisions.
8. `stability` – repeated, reordered, and parallel runs; flaky candidates
   quarantined.
9. `coverage` – diagnostic only; never sufficient alone.
10. `mutation` – oracle-strength score with documented denominator.
11. `assertion_quality` – vacuous assertions, broad snapshots, mock-only
    restatement, arbitrary sleeps.
12. `maintainability` – diff-line budget, duplication.
13. `security` – forbidden patterns.

### Independence rules

The `ReviewerRegistry` enforces, in order:

1. Review capacity is not `UNAVAILABLE`.
2. The identity is registered.
3. The identity is not an authoring agent.
4. The identity is not flagged as similar to the author.
5. The identity is not in the proposal's author set.
6. The identity holds the required scope (`review` or `approve`).

### Signed decisions

`SignatureService.sign()` binds:

- `proposal_id`
- `decision` and `reason`
- reviewer `identity` and `public_key_fingerprint`
- `patch_digest`
- `context_bundle_sha256`
- `profile_id` and `profile_version`
- `decided_at`

using HMAC-SHA256 with an instance-scoped key. Verification uses
`hmac.compare_digest` to avoid timing leaks.

## Publication

`PublicationService` is the only code path that may create or update external
artifacts. It:

- Rejects publication unless the record is `ACCEPTED` or `PROMOTED`.
- Rejects paths outside `write_scope` (`ScopeViolation`).
- Derives a deterministic idempotency key from
  `proposal_id:target:revision`.
- Detects collisions where the same key already belongs to another proposal
  (`IdempotencyConflict`).
- Supersedes old publications on update only when the accepted record ID has
  changed, forcing revalidation after a source conflict or change.
- Supports revocation; double revocation is rejected.

### Temporal integration

`AcceptanceActivities.publish()` wraps the write in the side-effect ledger
(`SideEffectKind.PROPOSAL_WRITE`). It:

- Begins the effect with the canonical request digest.
- Fails closed if the effect is already in flight or completed.
- Calls `PublicationService.publish()` only after ledger reservation.
- Marks the effect `SUCCEEDED` with the provider handle, or `FAILED` with a
  classified `AdapterError`.

`AcceptanceWorkflow` is deterministic: no wall-clock reads, no randomness, no
I/O. It evaluates gates in an activity, waits for `review` and optional
`promote` signals, and records each decision through activities.

## Test strategy

- AT-010-01 independence: author agents and similar agents cannot approve;
  incomplete proposals cannot progress.
- AT-010-02 gate ordering: cheap provenance/evidence gates stop bad candidates
  early; failure classes are product/test/environment/unknown.
- AT-010-03 reproduction/stability: valid reproduction qualifies;
  assertion-weakened candidates are caught; flaky/order-dependent candidates are
  quarantined.
- AT-010-04 oracle quality: coverage is diagnostic; vacuous assertions, weak
  mutation scores, and maintainability violations reject.
- AT-010-05 review semantics: states remain distinct; decisions and reasons are
  signed and immutable; rejection labels are recorded.
- AT-010-06 publication idempotency: duplicate requests create one artifact;
  out-of-scope edits denied; unaccepted proposals blocked; revocation works.
- Adversarial tests cover signature tampering, stale evidence, capacity
  ceilings, idempotency collisions, revalidation, and double revocation.

## Synthetic fixtures

All tests use synthetic data only: UUIDs from fixed namespaces, fake evidence
payloads, in-memory test backends, and local HMAC keys. No live providers,
secrets, or client state are referenced.

## Remaining live/publication-only gaps

- `AcceptanceWorkflow.run()` and `AcceptanceActivities.publish()` with a real
  Temporal worker/server are exercised only through unit-level direct calls and
  signal/query tests. A full Temporal test environment (e.g., temporal-test-
  server) is a future integration step.
- Live source-control adapters (GitHub/GitLab pull request/issue creation) are
  behind the `PublicationBackend` port and not implemented in this slice.
- Reviewer identity federation (OIDC, SSO, key rotation) and production key
  storage are out of scope; `SignatureService` accepts an instance-scoped key.
- Progressive activation gating that links acceptance acceptance to consultant
  launch playbooks (PRD-011) is represented by the `ACCEPTED`/`PROMOTED` state
  boundary but not wired to live activation signals.
