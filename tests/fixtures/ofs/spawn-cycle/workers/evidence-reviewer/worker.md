---
description: Synthetic verify worker.
workerRole: verify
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
- qe-runner
---
You are the synthetic evidence-reviewer worker.
