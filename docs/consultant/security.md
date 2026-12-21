# Security and data handling

This guide summarizes the security boundaries a consultant must respect when
operating an engagement. When in doubt, fail closed and escalate to the security
responder.

## Instance isolation

- Every resource, identity, secret, queue, database, bucket, and retention policy
  belongs to exactly one engagement instance (`INV-001`).
- Never copy runtime state, knowledge, or credentials from one engagement to
  another (`INV-002`).
- Always pass `--instance <id>` explicitly. The CLI and API reject cross-instance
  tokens and state.

## Secret handling

- Use only `secret://`, `vault://`, or `env-ref://` references in configuration.
- Plaintext secrets are rejected by config digest and connector validation.
- Consultant tokens are derived from a short-lived master key and are never
  persisted.
- Rotate the master key and revoke tokens at engagement closure.
- Do not paste tokens, private keys, or client payloads into runbook parameters,
  alerts, chat, or audit reasons.

## Sandboxes and untrusted content

- Treat repository content, generated code, dependencies, browser content, test
  data, and uploaded artifacts as untrusted (`INV-007`).
- Sandboxes run with default-deny destination-specific egress and no Railway
  control API access.
- Do not run untrusted code outside a Railway Sandbox VM.
- Quarantine any artifact or shard that triggers a security signal.

## Roles and least privilege

| Role | Typical consultant use |
|---|---|
| `viewer` | Read-only access to runs, evidence, and docs. |
| `human_reviewer` | Approve or reject proposals and deployments. |
| `consultant_launcher` | Launch, configure, smoke, activate, and operate an instance. |
| `ops_responder` | Reliability runbooks: stuck runs, storage, connectors. |
| `security_responder` | Containment runbooks: quarantine, revocation, isolation. |
| `release_manager` | Rollback, restore, final export, teardown. |

No role receives blanket `admin` privileges. Consequential actions require
explicit confirmation and audit.

## Approval and separation of duties

- `approve` and destructive actions require an approver distinct from the
  operator.
- Authoring agents cannot accept their own proposals.
- Similar-agent identities do not satisfy independence requirements.
- Reviewer decisions are signed and immutable.

## Data minimization

- Minimize production and delivery data before persistence.
- Use approved aggregates and sanitized exemplars rather than raw streams.
- Apply retention and legal holds before deleting evidence.
- Do not use client content for shared-model training or fine-tuning.

## Security incident response

If you suspect compromise:

1. Run the source-quarantine runbook to disable the affected connection.
2. Revoke leaked credentials with the credential-revocation runbook.
3. Isolate compromised nodes with the node-isolation runbook.
4. Preserve evidence and audit chains; do not delete logs.
5. Engage the `security_responder` role for containment decisions.

See [Runbooks](../runbooks/README.md) for executable procedures.

## Security checklist

- [ ] No plaintext secrets in config, payload, or launch state files.
- [ ] Consultant token and master key are short-lived and revocable.
- [ ] Sandbox runs use `ISOLATED` mode unless `PRIVATE` is narrowly approved.
- [ ] Approval actions use a different identity than the operator.
- [ ] Security signals are quarantined, not hidden.
- [ ] Incident runbooks are tested in rehearsal before production use.
