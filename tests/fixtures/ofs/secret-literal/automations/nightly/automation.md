---
worker: qe-runner
triggers:
- provider: schedule
  event: cron_fired
  schedule:
    cron: 0 1 * * *
- provider: webhook
  event: received
  filter:
    source: synthetic-source
x-qaas:
  engagementRef: syn-eng-mini-01
  deduplicateByDeliveryId: true
  idempotencyOwner: temporal
  directSideEffectsAllowed: false
---
Run synthetic nightly regression.
