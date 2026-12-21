# Hand over or close an engagement

This guide covers export, restore rehearsal, client handover, and verified
teardown. These are tested lifecycle operations, not deferred documentation
tasks.

## Export engagement artifacts

The lifecycle exporter produces a signed manifest covering tests, knowledge
records, event envelopes, run/proposal metadata, evidence bundles, artifacts,
reports, playbooks, and configuration references.

```bash
uv run python -m qaas.lifecycle.cli export \
  --instance synthetic-eng-alpha \
  --out .qaas/lifecycle/export
```

Expected evidence:

- `LifecycleExportManifest` with `manifest_id`, `instance_id`, object digests,
  dependency graph, and HMAC-SHA256 signature.
- Native artifacts copied to the export directory.
- Redaction reasons for omitted or classified objects.

Secrets are referenced, never included. The manifest fails if required objects
are missing.

## Restore rehearsal

Restore the export into a clean same-engagement rehearsal environment and verify
metadata, relationships, and native evidence references.

```bash
uv run python -m qaas.lifecycle.cli restore \
  --manifest .qaas/lifecycle/export/manifest.json \
  --target-instance synthetic-eng-alpha-rehearsal
```

Discrepancies block closure until resolved. Do not treat a successful restore
command as proof that no discrepancy exists.

## Client handover

For client-operated continuation, build a handover package:

```bash
uv run python -m qaas.lifecycle.cli handover \
  --instance synthetic-eng-alpha \
  --out .qaas/lifecycle/handover
```

The package contains:

- Railway project/workspace ownership matrix.
- Runbooks and backup references.
- Credential ownership map (consultant tokens marked revoked).
- Upgrade and rollback procedures.
- Support boundaries, known limitations, and time-bounded `SupportAccessTerm`
  entries.

Support access is never broad or persistent; each grant has an expiry, scope,
and revocable-by list.

## Verified teardown

Teardown disables activation, stops work, drains or cancels active workflows,
destroys active sandboxes, revokes identities, applies retention/hold policy,
reconciles resources against the desired-empty inventory, and emits a signed
closure report.

```bash
uv run qaas-consultant teardown \
  --instance synthetic-eng-alpha \
  --consultant consultant-alice \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --confirm \
  --confirm-instance-id synthetic-eng-alpha
```

Expected evidence:

- Final signed export manifest.
- Identity revocation timestamps.
- Retention/hold decisions recorded.
- Signed closure report with zero unexplained residuals.

The closure report `can_pass()` returns `False` if `unexplained_residuals` is
non-empty.

## Handover and teardown checklist

- [ ] Final export completed and manifest signature verified.
- [ ] Restore rehearsal passed in a clean same-engagement environment.
- [ ] Client handover package delivered and acknowledged.
- [ ] Active schedules and webhooks disabled.
- [ ] Active runs cancelled or drained.
- [ ] Active sandboxes destroyed.
- [ ] Consultant, source, model, and Railway identities revoked.
- [ ] Retention and legal holds evaluated before deletion.
- [ ] Closure report signed and retained.

## Common lifecycle failures

| Symptom | Cause | Recovery |
|---|---|---|
| `RestoreVerificationError` | Missing or digest-mismatched objects. | Investigate discrepancies and re-export if needed. |
| `unexplained_residuals` in closure report | Resources not owned by the blueprint remain. | Identify owner and reason, or remove the residual. |
| `--confirm-instance-id does not match` | Typo in teardown confirmation. | Re-type the exact `instance_id`. |
| `handover support access too broad` | Support term lacks expiry or scope. | Add expiry, scope, and revocable-by list. |

## Next steps

- Retain the closure report and export manifest per engagement retention policy.
- Revoke the consultant token and master key after teardown completes.
