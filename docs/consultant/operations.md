# Operate runs and evidence

This guide shows how to inspect runs, evidence gaps, dead letters, connector
checkpoints, knowledge candidates, proposals, and budgets using the consultant
operations view.

## Open the operations view

```bash
uv run qaas-consultant status \
  --instance synthetic-eng-alpha \
  --consultant consultant-alice \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --view operations
```

The operations view is synthetic in the local console: it returns structured
entries that mirror the shape the control API and runbooks use, so you can
rehearse dashboards and alerts without live data.

## What the operations view contains

| Section | Purpose | Typical action |
|---|---|---|
| `runs` | Recent run IDs, status, task type, evidence refs. | Drill into a run via `/orchestration/runs/{run_id}`. |
| `evidence_gaps` | Missing required artifacts or shard results. | Re-run the shard or record the omission explicitly. |
| `dead_letters` | Events that repeatedly failed mapping or policy. | Inspect reason, fix policy, replay via `/v1/events/{event_id}/replay`. |
| `checkpoints` | Connector polling checkpoints and staleness. | Resume or replay from the durable checkpoint. |
| `knowledge_candidates` | Unverified agent/connector observations. | Promote or dispute via knowledge stewardship APIs. |
| `proposals` | Pending review queue items. | Open the review view and assign a reviewer. |
| `budgets` | Synthetic spend snapshots by category. | Compare against engagement budget and caps. |

## Inspect run details

The control API exposes run details to readers with `viewer`, `human_reviewer`,
`consultant_launcher`, or `temporal_worker` roles:

```bash
curl -s -H "Authorization: Bearer $QAAS_CONTROL_API_TOKEN" \
  "https://control-api.railway.internal:8080/orchestration/runs/$RUN_ID"
```

Replace the URL and token with your engagement-specific values. The endpoint
returns the run header, current state, and linked submissions.

## Inspect transition and audit history

```bash
curl -s -H "Authorization: Bearer $QAAS_CONTROL_API_TOKEN" \
  "https://control-api.railway.internal:8080/orchestration/runs/$RUN_ID/transitions"

curl -s -H "Authorization: Bearer $QAAS_CONTROL_API_TOKEN" \
  "https://control-api.railway.internal:8080/orchestration/runs/$RUN_ID/audit"
```

Audit records are hash-chained; tampering is detected by `verify_audit_chain`.

## Evidence gaps

A run is complete only when every required shard has a terminal classification
and every required artifact is present or explicitly recorded as missing. Do not
mark a run passing with missing evidence.

If `evidence_gaps` lists a missing screenshot or shard result:

1. Check whether the shard was cancelled or quarantined.
2. Re-run the shard if the failure was transient.
3. If the evidence cannot be produced, record the explicit missing reason so the
   bundle remains honest.

## Dead letters

Dead-letter reasons include:

- `unmapped_event` — event type/action not in policy.
- `disallowed_action` — action rejected by `InstanceConfig`.
- `invalid_git_revision` — revision does not match the allowlist.
- `missing_runner_profile` — no runner profile for the requested workload.

Recoverable dead letters can be replayed after fixing the policy. Irreversible
failures (scope/auth, cross-instance, `production` environment) cannot be
replayed.

## Operations checklist

- [ ] Open the operations view after each activation.
- [ ] Resolve evidence gaps before using a run as qualification evidence.
- [ ] Monitor dead-letter growth and replay only correctable events.
- [ ] Verify connector checkpoints are advancing and not stale.
- [ ] Keep budgets within engagement caps.

## Common operational issues

| Symptom | Cause | Recovery |
|---|---|---|
| Run stuck in `WAITING_CAPACITY` | Sandbox concurrency cap reached. | Wait for capacity or raise the cap within Railway workspace limits. |
| Run stuck in `WAITING_APPROVAL` | Approval signal not received. | Send approval via `/orchestration/approve` or wait for timeout. |
| `evidence gaps` after pass | Missing artifact or shard result. | Re-run or explicitly record the missing item. |
| Dead-letter backlog growing | Policy rejects valid events. | Update policy and replay; do not bulk-replay without review. |

## Next steps

- [Review and accept proposals](review.md).
- [Use and export QE playbooks](playbooks.md).
