---
name: evidence-quality
description: Advisory-only rubric for QE evidence completeness and provenance; disabled in M0/M1.
workers:
  - qe-runner
  - evidence-reviewer
output: classification
labels:
  - value: complete
    score: 1.0
    description: Every required shard and artifact is present and its SHA-256 digest and provenance match the RunSpec.
  - value: incomplete
    score: 0.0
    description: One or more required shards, artifacts, digests, or provenance fields are missing or mismatched.
passingScore: 1.0
samplingRate: 0
x-qaas:
  llmJudgeEnabled: false
  grantsAcceptance: false
  authorizesExternalEffects: false
  advisoryOnly: true
---
# Evidence Quality Rubric (Advisory Only)

`samplingRate` is `0` by default so LLM-as-a-judge scoring is disabled in the
M0/M1 deterministic release.

- `complete` (score `1.0`): All required shards reported terminal outcomes,
  every required artifact is present with a verified SHA-256 digest, and
  sandbox provenance (VM identity, pinned image digest, region, resource shape,
  network mode) matches the signed RunSpec.
- `incomplete` (score `0.0`): Any required shard result, artifact, digest, or
  provenance field is missing, truncated, quarantined, or mismatched.

This scorer is strictly advisory. It never replaces independent QE acceptance,
never grants release approval, and never authorizes external side effects.
Acceptance is governed solely by the independent acceptance profile and the
human-acceptance gate.
