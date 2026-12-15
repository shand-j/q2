---
description: Synthetic custom worker.
workerRole: custom
secrets: []
networkPolicy: {}
x-qaas:
  engagementRef: syn-eng-mini-01
  executionMode: deterministic_sandbox
  sideEffectOwner: temporal
  outerRetryOwner: temporal
  directSideEffectsAllowed: false
  canGrantAcceptance: false
  runnerProfileRef: qaas://runner-profiles/railway-sandbox-qe@v1.0.0
  egressPolicyRef: qaas://egress-policies/default-deny-qe@v1.0.0
  evidenceProfileRef: qaas://evidence-profiles/complete-bundle@v1.0.0
spawnableBy:
- evidence-reviewer
---
Use token ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8 to authenticate.
