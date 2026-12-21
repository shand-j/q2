# Smoke tests and progressive activation

This guide covers the smoke pack, progressive capability activation, and
selective rollback. Smoke must pass before activation. Activation is fail-closed
and requires explicit instance confirmation.

## Smoke pack overview

The smoke pack exercises eight cases:

1. Signed event verification (HMAC-SHA256).
2. Canonical duplicate replay detection.
3. Deterministic unit sample (synthetic only).
4. Deterministic API sample (synthetic only).
5. Synthetic browser sample (synthetic only).
6. Cancellation acknowledgement (synthetic only).
7. Evidence export manifest (synthetic only).
8. Teardown rehearsal (synthetic only).

By default, cases 3–8 report `unconfigured` rather than `passed` because they
touch live-only seams. Pass `--synthetic-smoke` to enable in-memory test doubles
for local verification.

## Run the smoke pack

```bash
uv run qaas-consultant smoke \
  --instance synthetic-eng-alpha \
  --consultant consultant-alice \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --export-root .qaas/consultant/exports \
  --synthetic-smoke
```

Expected output when passing:

```json
{
  "instance_id": "synthetic-eng-alpha",
  "overall": "passed",
  "cases": [
    {"case_id": "signed_event", "passed": true},
    {"case_id": "duplicate_replay", "passed": true},
    {"case_id": "unit_sample", "passed": true},
    {"case_id": "api_sample", "passed": true},
    {"case_id": "browser_sample", "passed": true},
    {"case_id": "cancellation", "passed": true},
    {"case_id": "export_manifest", "passed": true},
    {"case_id": "teardown_rehearsal", "passed": true}
  ]
}
```

Expected evidence:

- `smoke` launch step completed.
- Smoke result appended to `LaunchState.smoke_history`.
- Export evidence written to `--export-root`.

If any case fails, `overall` is `failed` and activation is blocked.

## Progressive capabilities

Capabilities activate in order. Each step requires the previous capability to
be active, the smoke pack to pass, and the review queue to be within reviewer
capacity.

| Order | Capability | What it enables |
|---|---|---|
| 1 | `deterministic_webhooks` | Verified provider events create deterministic runs. |
| 2 | `schedules` | Time-based triggers through the same event path. |
| 3 | `deterministic_generators` | Deterministic test generators and specialist workers. |
| 4 | `proposal_only_agents` | Proposal-only agent workers (M3+). |

## Activate a capability

```bash
uv run qaas-consultant activate \
  --instance synthetic-eng-alpha \
  --consultant consultant-alice \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --capability deterministic_webhooks \
  --confirm \
  --confirm-instance-id synthetic-eng-alpha
```

Expected output:

```json
{
  "capability": "deterministic_webhooks",
  "state": "active",
  "activated_at": "2026-12-21T10:00:00Z",
  "audit": [...]
}
```

Activation gates checked:

- All launch steps completed.
- Latest smoke pack passed.
- Previous capability active (for order >1).
- Review queue within reviewer capacity.
- `--confirm` and matching `--confirm-instance-id` supplied.

## Rollback a capability

Rollback disables the selected capability and every later capability that
depends on it.

```bash
uv run qaas-consultant rollback \
  --instance synthetic-eng-alpha \
  --consultant consultant-alice \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --capability deterministic_generators \
  --confirm \
  --confirm-instance-id synthetic-eng-alpha
```

After rollback, if no capabilities remain active the instance activation state
returns to `SMOKED`.

## Smoke and activation checklist

- [ ] Smoke pack run with `--synthetic-smoke` for local validation, or without it
      to confirm fail-closed behavior.
- [ ] `overall` is `passed` before any activation.
- [ ] Capabilities activated in order: webhooks → schedules → deterministic
      generators → proposal-only agents.
- [ ] Each activation uses `--confirm --confirm-instance-id <id>`.
- [ ] Rollback tested in a rehearsal environment before production use.

## Common smoke and activation failures

| Symptom | Cause | Recovery |
|---|---|---|
| `overall: failed` | One or more smoke cases failed. | Inspect the failing case and re-run. |
| `activation blocked: review queue over capacity` | Too many unassigned review items vs configured reviewer capacity. | Resolve or assign queue items. |
| `--confirm-instance-id does not match` | Typo in the confirmation instance ID. | Re-type the exact `instance_id`. |
| `previous capability not active` | Capabilities activated out of order. | Activate the missing earlier capability first. |
| `proposal_only_agents` rejected in M0/M1 | `agent_authoring` is disabled and inference is fail-closed. | Qualify inference and agent profiles in M3+ first. |

## Next steps

- [Operate runs and evidence](operations.md).
- [Review and accept proposals](review.md) once agentic work is enabled.
