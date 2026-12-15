---
displayName: Deterministic QE Regression
enabled: true
worker: qe-runner
requiredRepos:
  - owner: synthetic-client-org
    name: client-portal
    codeForge: github
triggers:
  - provider: schedule
    event: cron_fired
    schedule:
      name: nightly-regression
      cron: "0 2 * * *"
  - provider: webhook
    event: received
    filter:
      source: synthetic-source
      eventType: regression_requested
x-qaas:
  engagementRef: syn-eng-client-01
  deduplicateByDeliveryId: true
  idempotencyOwner: temporal
  directSideEffectsAllowed: false
---
Dispatch the pinned deterministic QE regression suite for the client portal
repository. Deduplicate inbound webhook deliveries by
`X-Synthetic-Delivery-Id` before Temporal workflow start, use the signed
runner profile `qaas://runner-profiles/railway-sandbox-qe@v1.0.0`, and preserve
partial evidence on cancellation. Agent/model invocation remains disabled and
client inference fails closed without consultancy or public fallback.
