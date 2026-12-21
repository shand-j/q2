# Review and accept proposals

This guide covers the capped, prioritized review queue and the independent
reviewer workflow. Reviewers must be distinct from proposal authors, and
acceptance requires complete evidence and passing gates.

## Review queue overview

The review queue enforces:

- A configurable maximum queue size (`max_queue_size`, default 100).
- A configurable reviewer capacity measured by **unique reviewer IDs** (default 4).
- Priority ordering: `critical` > `high` > `normal` > `low`, then age (oldest first).
- Activation blocked when pending items exceed reviewer capacity or the oldest
  pending item is too old.

## Open the review view

```bash
uv run qaas-consultant status \
  --instance synthetic-eng-alpha \
  --consultant consultant-alice \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --view review
```

Example output:

```json
{
  "reviewer_capacity": 4,
  "active_reviewer_count": 2,
  "max_queue_size": 100,
  "items": [
    {
      "item_id": "...",
      "kind": "proposal",
      "priority": "high",
      "reviewer_id": "reviewer-bob",
      "title": "Add login boundary tests",
      "raw_evidence_refs": ["evidence://..."]
    }
  ],
  "reviewer_loads": {"reviewer-bob": 1}
}
```

## Reviewer requirements

A valid reviewer identity must:

- Be registered in `InstanceConfig.reviewers`.
- Be human or external service (`identity_kind` not `similarity_check`).
- Not be the proposal author or flagged as similar to the author.
- Hold the required scope (`review` or `approve`).
- Be within the configured reviewer capacity.

Authoring agents cannot approve their own proposals.

## Review a proposal

1. Open the proposal diff and raw evidence. Use the control API or web console.
2. Verify the acceptance gate statuses and missing evidence.
3. Record a decision with a reason:

```bash
curl -s -X POST \
  -H "Authorization: Bearer $QAAS_CONTROL_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "run_id": "run-123",
    "decision": "approved",
    "reason": "Evidence complete, hidden tests pass, diff is within scope."
  }' \
  "https://control-api.railway.internal:8080/orchestration/approve"
```

For rejection, use `"decision": "rejected"` and explain the reason.

## Acceptance states

| State | Meaning |
|---|---|
| `PENDING` | Record created, gates not yet run. |
| `VALIDATED` | Cheap gates passed; behavioral/oracle gates pending. |
| `QUALIFIED` | All mandatory gates passed; awaiting independent reviewer. |
| `ACCEPTED` | At least one independent reviewer approved. |
| `PROMOTED` | Second independent approver confirmed (configurable). |
| `REJECTED` | Mandatory gate failed or reviewer rejected. |
| `QUARANTINED` | Stability gate flagged flakiness. |

## Review checklist

- [ ] The proposal author is not the reviewer.
- [ ] Raw evidence and gate results are visible, not just a summary.
- [ ] The diff stays within `write_scope`.
- [ ] Hidden/pre-existing acceptance tests pass.
- [ ] Reproduction evidence shows fail-before/pass-after on pinned revisions.
- [ ] The decision and reason are recorded immutably.

## Common review failures

| Symptom | Cause | Recovery |
|---|---|---|
| `author cannot review their own proposal` | Reviewer is in the author set. | Assign a different reviewer. |
| `review capacity unavailable` | Too many distinct reviewers already active or capacity signal set to `UNAVAILABLE`. | Resolve items or raise capacity within policy. |
| `reviewer lacks scope approve` | Reviewer scope is `review` only. | Use a reviewer with `approve` scope or request scope update. |
| `missing mandatory gate` | Proposal reached review without all gates. | Return to `PENDING` and re-run gates. |

## Next steps

- [Use and export QE playbooks](playbooks.md).
- [Hand over or close the engagement](handover-teardown.md).
