---
description: Synthetic foreman worker.
workerRole: foreman
secrets: []
networkPolicy: {}
x-qaas:
  engagementRef: syn-eng-mini-01
  executionMode: routing_only
  sideEffectOwner: temporal
  outerRetryOwner: temporal
  directSideEffectsAllowed: false
  canGrantAcceptance: false
spawnableBy:
- qe-runner
---
You are the synthetic foreman worker.
