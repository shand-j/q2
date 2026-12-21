# Engagement Lifecycle Architecture (PRD-014)

## Purpose

This document describes the local implementation of PRD-014: **Export, Restore, Handover, and Verified Teardown**. The goal is to make client artifacts portable and to prove clean continuation, handover, access revocation, data deletion, and infrastructure teardown at engagement closure.

## Scope

The lifecycle module covers:

- Classified, digest-pinned export of all engagement object classes.
- Deterministic signed export manifests.
- Encrypted, access-controlled export envelopes.
- Same-engagement restore rehearsal with discrepancy detection.
- Client-operated Railway handover packages.
- Ordered closure: disable activation, stop work, revoke identities, apply holds.
- Desired-empty reconciliation across blueprint-managed resources.
- Explicit approved residuals with named owner, reason, retention, and follow-up.
- Final signed closure report that cannot pass with unexplained residuals.

## Module Layout

```text
src/qaas/lifecycle/
  __init__.py       # public API
  models.py         # LifecycleExportManifest, ClosureReport, ResidualResource, etc.
  errors.py         # lifecycle-specific exceptions with machine-readable codes
  sign.py           # canonical manifest signing and digest verification
  crypto.py         # key-reference encryption (real Fernet, synthetic HMAC)
  ports.py          # abstract backend ports (deployment, evidence, knowledge, events, orchestration, consultant, ops)
  adapters.py       # SyntheticLifecycleBackend and in-memory adapters for rehearsals
  export.py         # LifecycleExporter
  restore.py        # LifecycleRestorer
  handover.py       # HandoverPackageBuilder
  reconcile.py      # ResourceReconciler
  closure.py        # ClosureExecutor
```

## Design Principles

1. **Ports, not implementations**: All lifecycle services depend on abstract ports. Real adapters must fail closed when not configured; synthetic adapters enable deterministic rehearsals.
2. **Explicit authorization**: Every consequential action requires an approval reference and passes through a fail-closed authorizer.
3. **Secrets never in manifests**: Identities, tokens, and encryption keys are referenced by `secret://`, `vault://`, or `env-ref://`; values live in a vault or key escrow.
4. **Deterministic signatures**: Manifests, handover packages, and closure reports are signed with HMAC-SHA256 over a canonical SHA-256 payload.
5. **Fail-closed discrepancies**: Restore rehearsal and closure report generation block when required objects are missing or unexplained residuals remain.

## Export Manifest

`LifecycleExportManifest` is the top-level signed artifact. It contains:

- `schema_version`, `manifest_id`, `instance_id`, `blueprint_version`, `profile_version`
- `objects`: one `ExportedObject` per exported item with object class, digest, classification, status, retention/hold IDs, and dependencies
- `redactions`: accountable reasons for omitted or redacted objects
- `encryption`: optional `ExportEncryptionEnvelope` with explicit key reference
- `dependency_graph`: verified edges between exported objects
- `manifest_digest` and `signature`

Object classes include test locations, knowledge records and links, event envelopes, run/proposal metadata, evidence bundles, artifacts, reports, playbooks, config references, identities, schedules, checkpoints, holds, and retention decisions.

## Restore Rehearsal

`LifecycleRestorer.verify_and_restore`:

1. Authorizes the actor.
2. Rejects cross-engagement restores.
3. Verifies the manifest signature and digest.
4. Decrypts the envelope if present.
5. Verifies that required objects, links, and native evidence references are present and digest-match in the target instance.
6. Returns a `RestoreVerification` with explicit discrepancy list.

If discrepancies exist, `raise_if_failed` raises `RestoreVerificationError` so closure cannot proceed.

## Handover Package

`HandoverPackageBuilder.build_package` produces a signed package containing:

- Railway project/workspace ownership matrix
- Runbooks and backup references
- Credential ownership map (consultant tokens marked revoked)
- Upgrade and rollback processes
- Support boundaries and known limitations
- Time-bounded, revocable `SupportAccessTerm` entries

Support access is never broad or persistent; each grant has an expiry, scope, and revocable-by list.

## Closure and Teardown

`ClosureExecutor.close` performs ordered closure:

1. Disable webhooks and schedules.
2. Cancel active runs and drain workflows.
3. Destroy active sandboxes.
4. Revoke consultant, source, model, and Railway identities independently.
5. Record active holds and retention decisions before deletion.
6. Reconcile resources against the desired-empty `ResourceInventory`.
7. Discover unexplained residuals.
8. Build and sign a `ClosureReport`.

The closure report `can_pass()` returns `False` if `unexplained_residuals` is non-empty.

## Resource Reconciliation

`ResourceReconciler.reconcile` walks all blueprint-managed resource kinds:

- services, databases, buckets, volumes, variables, domains, tokens, deployments, schedules
- sandboxes, workflows

Resources covered by approved `ResidualResource` entries are retained with audit attribution. All others are deleted. Unexplained residuals that cannot be deleted block closure.

## Integration Seams

The lifecycle layer reuses existing ports and patterns:

- Existing `evidence/export_restore.py` and `knowledge/export.py` provide native evidence and knowledge export formats. The lifecycle exporter references them through the `EvidencePort` and `KnowledgePort` boundaries rather than coupling to storage internals.
- `orchestration/ports.py` defines the provider-effect pattern for sandboxes, workflows, and credentials; lifecycle closure orchestrates these effects.
- `consultant/models.py` supplies playbook, config, and identity shapes used in exports and handover packages.

No inference, consultant, or shared migration files were modified.

## Synthetic Rehearsal

`SyntheticLifecycleBackend` provides in-memory adapters for all ports. It supports:

- Programmable orphan resources
- Deletion refusals to simulate stuck resources
- Audit logging
- Sync or async authorizers

This enables end-to-end rehearsal without Railway, live providers, commits, or pushes.

## Remaining Live Rehearsal Gaps

- Real Railway project/workspace ownership transfer is out of scope for local unit tests; the handover package documents the process and API constraints.
- Real key escrow integration (HashiCorp Vault, AWS KMS, etc.) is abstracted behind `ExportEncryptionService` key references.
- Actual Temporal workflow drain semantics and Railway control API idempotency are exercised through the port contract, not against live services.
- Cross-region backup restore smoke tests are documented in the handover package but not executed locally.
