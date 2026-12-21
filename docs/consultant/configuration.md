# Configure identities and integrations

Use this guide after framing and validating a client engagement with
[Launch a client engagement](launch.md). The commands below use the
`INSTANCE_ID`, `LAUNCH_STATE`, `QAAS_CONSULTANT_ID`, and
`QAAS_CONSULTANT_TOKEN` variables established there.

These `configure` commands update the instance-local consultant launch state.
They do not seed Railway variables, create provider webhooks, or verify live
connector access.

## Secret references

Q2 accepts three reference formats and rejects literal credentials in client
configuration and connector secrets:

- `secret://<store>/<path>` — named secret in an approved store.
- `vault://<engine>/<path>` — HashiCorp Vault path.
- `env-ref://<VAR>` — environment variable reference resolved at runtime.

Never put tokens, passwords, or private keys in JSON files, shell history, chat,
or audit reasons. See [Security and data handling](security.md).

## 1. Confirm identity and secrets

Seed these Railway shared variables in the target project environment before
recording this step:

| Shared variable | Service variable | Purpose |
|---|---|---|
| `RAILWAY_BROKER_TOKEN` | `sandbox-broker` `RAILWAY_TOKEN` | Sole project/environment-scoped Railway API token |
| `QAAS_BROKER_SERVICE_TOKEN` | `BROKER_SERVICE_TOKEN` | Inter-service authentication |
| `QAAS_INSTANCE_HMAC_KEY` | `control-api` `QAAS_INVENTORY_HMAC_KEY` | 64-hex inventory/signing key |
| `QAAS_CONTROL_API_TOKEN` | `control-api` `CONTROL_API_TOKEN` | Control-plane bearer token |

```bash
uv run qaas-consultant configure --area identity \
  --instance "$INSTANCE_ID" \
  --consultant "$QAAS_CONSULTANT_ID" \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --state "$LAUNCH_STATE"
```

The CLI records your confirmation; it does not read or validate the variable
values.

## 2. Configure webhooks

Set `CONTROL_API_URL` to the approved, provider-reachable control API base URL
without a trailing slash. Set the webhook secret in your approved secret store,
then reference it without exposing its value:

```bash
export CONTROL_API_URL="https://your-approved-control-domain"

uv run qaas-consultant configure --area webhooks \
  --instance "$INSTANCE_ID" \
  --consultant "$QAAS_CONSULTANT_ID" \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --state "$LAUNCH_STATE" \
  --payload "{
    \"provider\": \"github\",
    \"endpoint\": \"${CONTROL_API_URL}/v1/events/webhooks/github\",
    \"secret_ref\": \"secret://railway/${INSTANCE_ID}/github-webhook\",
    \"event_types\": [\"pull_request\", \"push\", \"deployment_status\"]
  }"
```

Use the returned provider instructions to create or update the actual webhook.
Every requested event type must also appear in the client
`InstanceConfig.sources` allowlist. Use the provider's test delivery to verify
HMAC delivery before activation.

## 3. Configure read-only connectors

Set the repository or project approved in the client configuration. Keep filters
narrow and minimization explicit:

```bash
export CLIENT_REPOSITORY="client-org/client-repository"

uv run qaas-consultant configure --area connectors \
  --instance "$INSTANCE_ID" \
  --consultant "$QAAS_CONSULTANT_ID" \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --state "$LAUNCH_STATE" \
  --payload "{
    \"connection_id\": \"github-issues-main\",
    \"source_kind\": \"github_issues\",
    \"read_only\": true,
    \"filters\": {\"repositories\": [\"${CLIENT_REPOSITORY}\"]},
    \"minimized_fields\": [\"author_email\", \"body\"],
    \"rejected_records_limit\": 100
  }"
```

Confirm that the corresponding connector in `$CLIENT_CONFIG` has the real
`source_id`, scope, checkpoint policy, and secret reference. Launch-state
configuration alone does not modify that JSON file.

## 4. Configure QE profiles

Bind each playbook profile to a runner declared in the client `runner_profiles`
and to a reviewer declared in `reviewers`:

```bash
export QE_PROFILE_ID="client-deterministic"
export RUNNER_PROFILE_ID="unit-python"
export RUNNER_PROFILE_VERSION="1.0.0"
export REVIEWER_IDENTITY="client-reviewer-id"
export QE_BUDGET_USD="500"

uv run qaas-consultant configure --area profiles \
  --instance "$INSTANCE_ID" \
  --consultant "$QAAS_CONSULTANT_ID" \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --state "$LAUNCH_STATE" \
  --payload "{
    \"profile_id\": \"${QE_PROFILE_ID}\",
    \"runner_profile_ref\": \"runner://${INSTANCE_ID}/${RUNNER_PROFILE_ID}@${RUNNER_PROFILE_VERSION}\",
    \"reviewer_identities\": [\"${REVIEWER_IDENTITY}\"],
    \"budget_usd\": ${QE_BUDGET_USD}
  }"
```

Use the client-approved budget. Agent authoring remains disabled for the beta.

## Configuration checklist

- [ ] The four required shared variables are seeded in the target Railway
      environment, with the Railway token present only on `sandbox-broker`.
- [ ] Every credential is represented by `secret://`, `vault://`, or
      `env-ref://`; no plaintext credential appears in config or launch state.
- [ ] Webhook event types match the `InstanceConfig.sources` allowlist and a real
      provider test delivery has succeeded.
- [ ] Connector repository/project, filters, minimization, and read-only scope
      match the approved client configuration.
- [ ] QE profile runner IDs, versions, reviewers, and budgets match the validated
      `InstanceConfig`.
- [ ] Live smoke tests have passed before progressive activation.

## Common configuration failures

| Symptom | Cause | Recovery |
|---|---|---|
| `plaintext secret rejected` | A payload contains a literal credential. | Replace it with an approved secret reference. |
| `unknown area: ...` | The area is not `identity`, `webhooks`, `connectors`, or `profiles`. | Use a supported area. |
| `event type not in InstanceConfig` | The webhook event is not allowlisted. | Obtain approval, update `$CLIENT_CONFIG`, and rerun validation/preflight. |
| Connector/profile references differ | Launch-state payloads drifted from the client JSON. | Correct the payload or JSON, then validate and repeat preflight. |
| `no launch state found` | `--state` points at another instance or a new path. | Reuse the `LAUNCH_STATE` path established during `init`. |

## Next steps

- [Run smoke tests and activate capabilities](smoke-activation.md).
