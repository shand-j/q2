---
stage: unit-tests
triggers:
- provider: schedule
  event: cron_fired
  schedule:
    name: hourly
    cron: '@hourly'
x-qaas:
  engagementRef: syn-eng-mini-01
  deduplicateByDeliveryId: true
  idempotencyOwner: temporal
  directSideEffectsAllowed: false
runner: railway-sandbox
---
Run the unit-tests stage.
