# Launch an engagement

This guide walks through the first five steps of the nine-step launch flow:
frame, deploy, identity/secrets, webhooks, and connectors. Each step validates
its inputs and refuses synthetic PASS results for deployment and preflight.

## Prerequisites

- Local environment set up per [Development guide](../development.md).
- Engagement `instance_id`, `consultant_id`, and a short-lived token.
- A framing `InstanceConfig` JSON file with no plaintext credentials.
- A full `InstanceConfig` JSON file for real render/preflight.

All examples use synthetic values. Replace them with engagement-specific values.

## Step 1 — Frame the instance

Create the explicit launch context and compute a stable configuration digest.

```bash
export QAAS_CONSULTANT_ID="consultant-alice"
export QAAS_CONSULTANT_MASTER_KEY="synthetic-master-key-64-hex-characters-long-00"

uv run qaas-consultant init \
  --instance synthetic-eng-alpha \
  --consultant "$QAAS_CONSULTANT_ID" \
  --token "$(uv run python -c 'from qaas.consultant.credentials import default_credential_provider; print(default_credential_provider().expected_token(\"synthetic-eng-alpha\"))')" \
  --config tests/fixtures/deployment/instance-consultancy-hosted.json
```

Expected output:

```json
{
  "activation_state": "framed",
  "blueprint_version": "1.0.0",
  "config_digest": "sha256:...",
  "consultant_id": "consultant-alice",
  "environment": "validation",
  "hosting": "railway",
  "instance_id": "synthetic-eng-alpha",
  "project": "synthetic-engagement-alpha",
  "region": "sjc",
  "workspace_owner": "consultancy"
}
```

What happens:

- The CLI authenticates you to the explicit instance.
- It validates the config against the canonical `InstanceConfig` schema and
  rejects plaintext secrets.
- It computes a stable SHA-256 digest over the redacted config.
- It writes launch state to `.qaas/consultant/state.json`.

## Step 2 — Deploy and preflight

Render the full `InstanceConfig` and run read-only preflight checks. The default
`fake` backend exercises real rendering and policy checks without live Railway
mutations.

```bash
uv run qaas-consultant deploy \
  --instance synthetic-eng-alpha \
  --consultant "$QAAS_CONSULTANT_ID" \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --instance-config tests/fixtures/deployment/instance-consultancy-hosted.json \
  --railway-backend fake
```

Expected evidence:

- `config_digest` matches the rendered digest.
- Preflight checks list workspace ownership, project/environment, region,
  sandbox capacity, token scope, cross-engagement destination rejection, and
  inference fail-closed status.
- All checks pass with `reachable=True` in fake mode.

To run preflight again without mutating state:

```bash
uv run qaas-consultant preflight \
  --instance synthetic-eng-alpha \
  --consultant "$QAAS_CONSULTANT_ID" \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --instance-config tests/fixtures/deployment/instance-consultancy-hosted.json \
  --railway-backend fake
```

### Live mode (not qualified by default)

Pass `--railway-backend live` **only** when a project/environment-scoped Railway
token is configured via `--token-ref env-ref://QAAS_RAILWAY_TOKEN`. Without a
valid scoped token, live operations fail closed with `MissingScopedTokenError`.
Live managed Railway qualification is pending; do not claim a live pass from an
offline run.

## Step 3 — Configure identity and secrets

Mark identity/secrets as configured after the engagement key escrow is seeded.

```bash
uv run qaas-consultant configure --area identity \
  --instance synthetic-eng-alpha \
  --consultant "$QAAS_CONSULTANT_ID" \
  --token "$QAAS_CONSULTANT_TOKEN"
```

Required seed variables (set in Railway shared variables, never in config files):

| Shared variable | Receiving service | Requirement |
|---|---|---|
| `RAILWAY_BROKER_TOKEN` | `sandbox-broker` `RAILWAY_TOKEN` | Project/environment-scoped Railway token |
| `QAAS_BROKER_SERVICE_TOKEN` | `BROKER_SERVICE_TOKEN` | 24–512 non-whitespace characters |
| `QAAS_INSTANCE_HMAC_KEY` | `control-api` `QAAS_INVENTORY_HMAC_KEY` | Exactly 64 hex chars |
| `QAAS_CONTROL_API_TOKEN` | `control-api` `CONTROL_API_TOKEN` | Operator-generated token |

## Step 4 — Configure webhooks

Store a webhook config and display provider-specific setup instructions.

```bash
uv run qaas-consultant configure --area webhooks \
  --instance synthetic-eng-alpha \
  --consultant "$QAAS_CONSULTANT_ID" \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --payload '{
    "provider": "github",
    "endpoint": "https://api.qaas.example/v1/events/webhooks/github-alpha",
    "secret_ref": "secret://qaas/synthetic-eng-alpha/github-webhook",
    "event_types": ["pull_request", "push"]
  }'
```

Expected output includes provider-specific instructions for HMAC verification,
without exposing the secret value.

## Step 5 — Configure connectors

Add a read-only connector with filters and minimization.

```bash
uv run qaas-consultant configure --area connectors \
  --instance synthetic-eng-alpha \
  --consultant "$QAAS_CONSULTANT_ID" \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --payload '{
    "connection_id": "github-issues-alpha",
    "source_kind": "github_issues",
    "read_only": true,
    "filters": {"repositories": ["synthetic-org/synthetic-repo"]},
    "minimized_fields": ["author_email", "body"]
  }'
```

## Launch checklist

- [ ] `init` completed with matching `instance_id` and config digest.
- [ ] `deploy`/`preflight` passed against the full `InstanceConfig`.
- [ ] Identity/secrets, webhooks, and connectors are configured.
- [ ] No plaintext secrets are present in any config or state file.
- [ ] Launch state is backed up or version-controlled per engagement policy.

## Common launch failures

| Symptom | Cause | Recovery |
|---|---|---|
| `config instance_id does not match --instance` | Framing config has a different instance ID. | Fix the config or the `--instance` argument. |
| `token verification failed` | Wrong master key or token derivation. | Re-derive the token from the engagement master key. |
| `launch state already exists` | `init` was already run for this state file. | Use `status` or remove state after audit approval. |
| `deployment refuses synthetic PASS results` | `deploy` or `preflight` ran without `--instance-config`. | Pass the full `InstanceConfig` path. |
| `LiveRailwayBackend ... MissingScopedTokenError` | Live backend chosen without a scoped token. | Stay on `fake` for offline validation or supply a scoped token. |

## Next steps

- [Configure QE profiles and run smoke tests](smoke-activation.md).
- Read [Security and data handling](security.md) before handling real credentials.
