# Troubleshooting and recovery

This guide lists common failures, their likely causes, and safe recovery paths.
All examples use synthetic values.

## General diagnostic commands

```bash
# Show launch progress and capabilities
uv run qaas-consultant status --view launch \
  --instance synthetic-eng-alpha --consultant consultant-alice --token "$TOKEN"

# Show operational health
uv run qaas-consultant status --view operations \
  --instance synthetic-eng-alpha --consultant consultant-alice --token "$TOKEN"

# Show review queue
uv run qaas-consultant status --view review \
  --instance synthetic-eng-alpha --consultant consultant-alice --token "$TOKEN"
```

## Launch failures

### `config instance_id does not match --instance`

- **Cause:** The framing config contains an `instance_id` different from the CLI
  `--instance` argument.
- **Recovery:** Align the config and command, or remove the `instance_id` field
  from the framing config.

### `token verification failed`

- **Cause:** The token was derived from the wrong master key or instance.
- **Recovery:** Re-derive the token from the engagement master key for the exact
  `instance_id`.

### `deployment refuses synthetic PASS results`

- **Cause:** `deploy` or `preflight` was invoked without `--instance-config`.
- **Recovery:** Pass the full `InstanceConfig` path.

### `LiveRailwayBackend ... MissingScopedTokenError`

- **Cause:** Live backend selected without a project/environment-scoped Railway
  token.
- **Recovery:** Use `--railway-backend fake` for offline validation, or supply a
  valid scoped token via `--token-ref`.

## Smoke and activation failures

### Smoke `overall: failed`

- **Cause:** One of the eight cases failed, or live-only cases ran without
  `--synthetic-smoke`.
- **Recovery:** Inspect the failing case. If running locally, use
  `--synthetic-smoke`. If a real seam failed, fix the underlying config or
  credential.

### `activation blocked: review queue over capacity`

- **Cause:** Unassigned review items exceed the configured reviewer capacity.
- **Recovery:** Assign or resolve pending items before activating further
  capabilities.

### `--confirm-instance-id does not match`

- **Cause:** Typo in the confirmation instance ID.
- **Recovery:** Re-type the exact `instance_id` shown in the launch context.

## Operational failures

### Run stuck in `WAITING_CAPACITY`

- **Cause:** Railway workspace sandbox concurrency cap reached.
- **Recovery:** Wait for capacity, cancel lower-priority runs, or raise the
  per-instance cap within workspace limits.

### Run stuck in `WAITING_APPROVAL`

- **Cause:** No approval signal received before the deadline.
- **Recovery:** Send an approval via `/orchestration/approve` or let the timeout
  reject/dormant path run.

### `evidence gaps` after a passing shard

- **Cause:** Required artifact missing or shard result not recorded.
- **Recovery:** Re-run the shard, or explicitly record the missing item with a
  reason.

### Dead-letter backlog

- **Cause:** Policy rejects events that should be valid.
- **Recovery:** Inspect reason codes, update policy, and replay correctable dead
  letters one at a time. Do not bulk-replay without review.

## Lifecycle failures

### `RestoreVerificationError`

- **Cause:** Exported manifest does not match restored objects or references.
- **Recovery:** Investigate each discrepancy. Re-export after fixing the source.

### `unexplained_residuals` in closure report

- **Cause:** Resources remain that are not owned by the blueprint or covered by
  an approved residual record.
- **Recovery:** Identify the owner and reason, add an approved residual, or
  remove the resource.

## Recovery principles

1. **Preserve evidence and audit chains.** Never delete orchestration, event, or
   evidence history during recovery.
2. **Fail closed.** If you are unsure whether an action is safe, do not run it.
3. **Use runbooks.** Incident procedures are executable and versioned; ad hoc
   commands bypass audit and role checks.
4. **Test recovery in rehearsal.** Run rollback, restore, and teardown against a
   synthetic instance before production use.

## Escalation

- Security incidents: `security_responder` runbooks.
- Reliability incidents: `ops_responder` runbooks.
- Engagement closure: `release_manager` runbooks.
- See [Runbooks](../runbooks/README.md) for the full catalog.
