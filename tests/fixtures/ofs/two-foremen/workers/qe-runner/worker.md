---
description: Synthetic custom worker.
workerRole: foreman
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
You are the synthetic qe-runner worker.
