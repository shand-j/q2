# Launch a client engagement

Use this runbook to create and validate the configuration for one real client
engagement. It uses repository templates only as starting points; your edited
configuration stays in the git-ignored `.qaas/client/` directory.

**Deployment status:** `qaas-consultant deploy` is a render/preflight command.
It does not create Railway infrastructure in either backend mode. Live client
provisioning remains blocked until the live apply path passes its isolated
Railway rehearsal. The commands below are ready for configuration and offline
validation; they are not a live deployment qualification.

## Interactive launch wizard (recommended)

See the [wizard field reference](launch-wizard-reference.md) for every prompt,
default, mandatory value, supported integration, credential requirement, and
current beta limit.

Run the wizard from the repository root:

```bash
uv run qaas-consultant launch
```

It prompts for the client identity, Railway workspace/project/environment, source
and connector scopes, approved destinations, digest-pinned runner, reviewer,
retention, quotas, and reviewed source commit. It generates a fresh UUID, copies
and rewrites the appropriate hosting template, validates the result, and writes:

- `instance-config.json` and secret-safe `launch-inputs.json`;
- `blueprint-config.json`, `rendered-instance.json`, and `railway-graph.json`;
- `offline-preflight.json` and `offline-plan.json`;
- `ai-handoff.txt`, containing the exact live-preflight/apply commands and safety
  checks for an AI deployment agent.

The beta wizard creates one deterministic runner profile and one combined
default-deny egress policy. Add further approved runners or policies through the
manual configuration steps below.

The default output is `.qaas/client/<client>-<instance-prefix>/`. Resume without
repeating the prompts:

```bash
uv run qaas-consultant launch \
  --answers .qaas/client/<client-instance>/launch-inputs.json \
  --output-dir .qaas/client/<client-instance>
```

Live launch uses separate read-only planning and exact-plan apply stages:

```bash
uv run qaas-consultant launch \
  --answers .qaas/client/<client-instance>/launch-inputs.json \
  --output-dir .qaas/client/<client-instance> \
  --live-preflight --yes
```

Review `live-preflight.json`, `saved-plan.json`, and `native-plan.json`, then use
the reviewed digest for the authorized apply:

```bash
uv run qaas-consultant launch \
  --answers .qaas/client/<client-instance>/launch-inputs.json \
  --output-dir .qaas/client/<client-instance> \
  --apply --yes --confirm-instance-id <exact-instance-uuid> \
  --confirm-plan-digest <reviewed-plan-digest>
```

The `--apply` path remains unavailable until the live-deployment gate in section
5 is satisfied. The manual steps below are available when a consultant needs to
inspect or edit each configuration field individually.

## Prerequisites

- Complete the local setup in the [Development guide](../development.md).
- Use one dedicated Railway project per client engagement. Railway environments
  separate stages within that engagement, never different clients.
- Obtain the client-approved source repositories, read-only connector scopes,
  test targets, egress destinations, retention policy, and reviewer identities.
- Use approved, digest-pinned runner images and their real signature references.
- Set `QAAS_CONSULTANT_MASTER_KEY` through your secret manager or current shell
  environment. It must contain at least 16 bytes and must not appear in files or
  command history.

## 1. Create the client configuration

For a consultancy-hosted engagement:

```bash
export CLIENT_SLUG="client-short-name"
export CLIENT_CONFIG=".qaas/client/${CLIENT_SLUG}.json"
mkdir -p "$(dirname "$CLIENT_CONFIG")"
cp templates/deployment/instance-consultancy-hosted.json "$CLIENT_CONFIG"
```

For a client-hosted engagement, copy
`templates/deployment/instance-client-hosted.json` instead. The source templates
contain synthetic values and are safe to commit; your copied client configuration
is excluded by `.gitignore`.

Edit every applicable value in `$CLIENT_CONFIG`:

| Area | Required changes |
|---|---|
| `instance_id` | Generate a new UUID or canonical uppercase ULID. Replace the template UUID everywhere, including nested sources, connectors, destinations, and inventory entries. |
| `hosting` | Set the real Railway workspace and dedicated project names, environment, stage, region, and `workspace_owner`. Supported preflight regions are `sjc`, `iad`, `ams`, and `sin`. |
| `sources` and `connectors` | Set real read-only repositories/projects, endpoints, scopes, allowed events/actions, filters, and matching `source_id` values. |
| `network_policy` | Keep default-deny enabled. Replace all synthetic hosts with approved client/package destinations and ensure each runner references the intended policy. |
| `runner_profiles` | Replace every synthetic image, digest, signature reference, command, and evidence requirement with an approved runner definition. |
| `reviewers` | Add the actual reviewer IDs and identities. At least one deployment approver needs `deployment:approve`. |
| `data_policy` and `retention` | Apply the client-approved classifications, minimization rules, and retention periods. |
| `resource_inventory` | Rename synthetic projects, resources, and instance references to match this engagement. This declared inventory is not evidence that resources exist. |
| `feature_flags` and `inference_profile` | Keep agent authoring, event activation, and ingestion disabled for the beta. Keep inference disabled and `fail_closed` unless a client route has been separately approved. |

Use only `secret://`, `vault://`, or `env-ref://` for credentials. Do not put
plaintext tokens, passwords, or private keys in the JSON file.

The canonical field definitions are in
[`contracts/v1/instance-config.json`](../../contracts/v1/instance-config.json).
See [Security and data handling](security.md) before entering client details.

## 2. Validate the configuration

```bash
uv run qaas-consultant validate --config "$CLIENT_CONFIG"
```

A valid result contains `"valid": true`, an empty `errors` array, and a
`config_digest`. Validation checks the canonical schema, cross-field policy, and
plaintext-secret rejection. A nonzero exit means the configuration must be
corrected before continuing.

Derive the shell variables from the validated file so `--instance` cannot drift
from the configuration:

```bash
export INSTANCE_ID="$(
  uv run python -c 'import json, os; print(json.load(open(os.environ["CLIENT_CONFIG"]))["instance_id"])'
)"
export LAUNCH_STATE=".qaas/consultant/${INSTANCE_ID}/state.json"
```

## 3. Frame the engagement

Set your consultant identity and derive a short-lived, instance-scoped token from
the master key already present in the environment:

```bash
export QAAS_CONSULTANT_ID="your-consultant-id"
export QAAS_CONSULTANT_TOKEN="$(
  uv run python -c 'import os; from qaas.consultant.credentials import default_credential_provider; print(default_credential_provider().expected_token(os.environ["INSTANCE_ID"]))'
)"

uv run qaas-consultant init \
  --instance "$INSTANCE_ID" \
  --consultant "$QAAS_CONSULTANT_ID" \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --config "$CLIENT_CONFIG" \
  --state "$LAUNCH_STATE"
```

Check that the returned `instance_id`, `project`, `environment`, `region`, and
`workspace_owner` identify the intended client before continuing. Launch state is
stored separately per instance at `$LAUNCH_STATE`.

## 4. Render and run offline preflight

```bash
uv run qaas-consultant deploy \
  --instance "$INSTANCE_ID" \
  --consultant "$QAAS_CONSULTANT_ID" \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --state "$LAUNCH_STATE" \
  --instance-config "$CLIENT_CONFIG" \
  --railway-backend fake
```

This performs real configuration rendering and policy checks against an
in-memory Railway backend. It creates no services, databases, buckets, volumes,
or sandboxes. Its successful checks do not prove that Railway resources, image
digests, hosts, credentials, or client endpoints exist or are reachable.

Repeat the read-only checks without advancing launch state:

```bash
uv run qaas-consultant preflight \
  --instance "$INSTANCE_ID" \
  --consultant "$QAAS_CONSULTANT_ID" \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --state "$LAUNCH_STATE" \
  --instance-config "$CLIENT_CONFIG" \
  --railway-backend fake
```

## 5. Live Railway deployment gate

A real-client apply requires all of the following:

- The qualified live provisioning command in the checked-out release.
- Real Railway project and environment IDs for this engagement.
- A project/environment-scoped Railway token supplied through
  `env-ref://QAAS_RAILWAY_TOKEN`.
- An authorized reviewer ID from `reviewers` and an instance plan-signing key
  supplied through an environment secret reference.
- A reviewed saved plan and an isolated Railway rehearsal proving deployment
  health, migrations, private connectivity, evidence, sandbox isolation,
  rollback, and orphan-free teardown.

The current `main` release has not completed that rehearsal. Do not treat a
scoped token, successful schema validation, or fake preflight as authorization
to apply against a client project.

## 6. Configure the deployed engagement

The wizard seeds these variables after successful live preflight and before the
service apply, then removes wizard-created values if that apply fails. For a
manual qualified launch, seed them before the first service deployment:

| Shared variable | Receiving service variable | Requirement |
|---|---|---|
| `RAILWAY_BROKER_TOKEN` | `sandbox-broker` `RAILWAY_TOKEN` | Project/environment-scoped Railway token |
| `QAAS_BROKER_SERVICE_TOKEN` | `BROKER_SERVICE_TOKEN` | 24–512 non-whitespace characters |
| `QAAS_INSTANCE_HMAC_KEY` | `control-api` `QAAS_INVENTORY_HMAC_KEY` | Exactly 64 hex characters |
| `QAAS_CONTROL_API_TOKEN` | `control-api` `CONTROL_API_TOKEN` | Operator-generated high-entropy token |

Then record the identity/secrets confirmation:

```bash
uv run qaas-consultant configure --area identity \
  --instance "$INSTANCE_ID" \
  --consultant "$QAAS_CONSULTANT_ID" \
  --token "$QAAS_CONSULTANT_TOKEN" \
  --state "$LAUNCH_STATE"
```

This command records your confirmation; it does not inspect Railway variable
values. Continue with [Configure identities and integrations](configuration.md)
for webhooks, connectors, and QE profiles, then use
[Smoke tests and progressive activation](smoke-activation.md).

## Common setup failures

| Symptom | Cause | Recovery |
|---|---|---|
| `missing required field: hosting` | The file is not a full canonical `InstanceConfig`. | Copy a deployment template and complete every required section. |
| `config instance_id does not match --instance` | The shell ID and config ID differ. | Re-derive `INSTANCE_ID` from `$CLIENT_CONFIG` using step 2. |
| `InstanceConfig validation failed` | A schema or cross-field policy check failed. | Fix the JSON paths reported in `errors`, then rerun `validate`. |
| `plaintext secret` error | A literal credential was entered. | Replace it with an approved secret reference. |
| `QAAS_CONSULTANT_MASTER_KEY is not configured` | The master key is absent from the command environment. | Inject the short-lived key through your secret manager or shell environment. |
| `launch state already exists` | This instance already has state at `$LAUNCH_STATE`. | Use `status` with the same state path; preserve the existing audit history. |
| Live backend reports an unsupported operation | Live Railway reads/apply are not qualified in this release. | Stop before client mutations and use the qualified release procedure when available. |
