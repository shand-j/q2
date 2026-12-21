# Configure identities and integrations

This guide covers the four configuration areas a consultant sets up before
activation: identity/secrets, webhooks, read-only connectors, and QE profiles.
All values must use secret references; plaintext credentials are rejected.

## Secret references

Q2 accepts three reference formats and rejects literal secrets in configuration
digests and connector configs:

- `secret://<store>/<path>` — named secret in an approved store.
- `vault://<engine>/<path>` — HashiCorp Vault path.
- `env-ref://<VAR>` — environment variable reference rendered at runtime.

Never put tokens, passwords, or private keys in JSON payload files that you
commit or share.

## Configure identity and secrets

This step marks that the four shared variables required by `.railway/railway.ts`
have been seeded in the target Railway environment.

```bash
uv run qaas-consultant configure --area identity \
  --instance synthetic-eng-alpha \
  --consultant consultant-alice \
  --token "$QAAS_CONSULTANT_TOKEN"
```

Required shared variables:

| Variable | Service env var | Purpose |
|---|---|---|
| `RAILWAY_BROKER_TOKEN` | `sandbox-broker` `RAILWAY_TOKEN` | Sole project/env-scoped Railway API token |
| `QAAS_BROKER_SERVICE_TOKEN` | `BROKER_SERVICE_TOKEN` | Inter-service authentication |
| `QAAS_INSTANCE_HMAC_KEY` | `control-api` `QAAS_INVENTORY_HMAC_KEY` | 64-hex inventory/signing key |
| `QAAS_CONTROL_API_TOKEN` | `control-api` `CONTROL_API_TOKEN` | Control-plane bearer token |

The CLI does not read or validate these values; it records that the consultant
has confirmed their presence.

## Configure webhooks

Webhooks turn provider events into deduplicated, policy-checked factory intents.
The CLI stores the config and returns provider-specific setup instructions.

```bash
uv run qaas-consultant configure --area webhooks \
  --instance synthetic-eng-alpha \
  --consultant consultant-alice \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --payload '{
    "provider": "github",
    "endpoint": "https://api.qaas.example/v1/events/webhooks/github-alpha",
    "secret_ref": "secret://qaas/synthetic-eng-alpha/github-webhook",
    "event_types": ["pull_request", "push", "deployment_status"]
  }'
```

Expected evidence:

- `webhooks` launch step completed.
- Provider and endpoint recorded in launch state.
- Instructions for setting the provider webhook URL and HMAC secret.
- The secret value is never displayed or persisted.

### Testing webhook delivery

Use the provider's built-in test delivery or the control API event endpoints
(`POST /v1/events/webhooks/{connection_id}`). The gateway verifies HMAC in
constant time and records the event/outbox state before returning `202`.

## Configure connectors

Connectors ingest narrow, read-only source data into instance-local knowledge.
They are read-only by default and scoped to approved repositories or projects.

```bash
uv run qaas-consultant configure --area connectors \
  --instance synthetic-eng-alpha \
  --consultant consultant-alice \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --payload '{
    "connection_id": "github-issues-alpha",
    "source_kind": "github_issues",
    "read_only": true,
    "filters": {
      "repositories": ["synthetic-org/synthetic-repo"],
      "labels": ["qe-candidate"]
    },
    "minimized_fields": ["author_email", "body"],
    "rejected_records_limit": 100
  }'
```

Expected evidence:

- `connectors` launch step completed.
- `connection_id` and source kind recorded.
- Setup guidance displayed (e.g., required credentials, polling interval).

## Configure QE profiles

QE profiles bind runner images, authoring settings, reviewer identities, and
budgets to playbooks.

```bash
uv run qaas-consultant configure --area profiles \
  --instance synthetic-eng-alpha \
  --consultant consultant-alice \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --payload '{
    "profile_id": "alpha-sprint",
    "runner_profile_ref": "runner://synthetic-eng-alpha/python-311-unit@v1",
    "reviewer_identities": ["reviewer-bob", "client-lead-carol"],
    "budget_usd": 500.0
  }'
```

Expected evidence:

- `profiles` launch step completed.
- `profile_id` recorded in launch state.

## Configuration checklist

- [ ] `RAILWAY_BROKER_TOKEN`, `QAAS_BROKER_SERVICE_TOKEN`,
      `QAAS_INSTANCE_HMAC_KEY`, and `QAAS_CONTROL_API_TOKEN` are seeded in the
      target Railway environment.
- [ ] Every `secret_ref` uses `secret://`, `vault://`, or `env-ref://`.
- [ ] Webhook `event_types` are allowlisted in `InstanceConfig.sources`.
- [ ] Connector filters are narrow and `read_only` is `true`.
- [ ] QE profiles reference digest-pinned runner profiles and known reviewers.

## Common configuration failures

| Symptom | Cause | Recovery |
|---|---|---|
| `plaintext secret rejected` | A payload contains a literal token/password. | Replace with a `secret://` or `env-ref://` reference. |
| `unknown area: ...` | `--area` is not one of `identity`, `webhooks`, `connectors`, `profiles`. | Use a supported area. |
| `event type not in InstanceConfig` | Webhook event type is not allowlisted. | Update `InstanceConfig.sources` and re-render. |
| `connector validation failed` | Missing required filter or unsupported source kind. | Check the connector schema and fix the payload. |

## Next steps

- [Run smoke tests and activate capabilities](smoke-activation.md).
