---
name: shard-triage
description: Classify deterministic shard outcomes without retrying outer side effects or mutating product code.
---
# Deterministic Shard Triage Skill

Classify each completed sandbox command into exactly one outcome:

- `passed`: Command exited 0 and all required result artifacts were finalized.
- `failed`: Product or test assertion failure with complete result artifacts.
- `infrastructure_failed`: Sandbox, broker, or dependency infrastructure
  failure before a trustworthy test verdict.
- `cancelled`: Execution stopped by an explicit Temporal cancellation request.
- `quarantined`: Hostile, active, or policy-forbidden output detected.
- `incomplete`: Missing, truncated, or unreconciled outcome; unknown sandbox
  termination remains incomplete until reconciled by Temporal.

Never retry outer side effects inside a shard and never edit product code.
