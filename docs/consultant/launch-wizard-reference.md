# Client launch wizard reference

Use this reference before running:

```bash
uv run qaas-consultant launch
```

The wizard creates one client `InstanceConfig`, a pinned Railway source-build
graph, offline preflight evidence, and an AI handoff. It does not ask for plaintext
credentials during normal configuration. Live preflight and apply request their
credentials separately.

## How to read this reference

- **Mandatory** — no default is available; enter a non-empty value.
- **Default** — press Enter to accept the displayed default. The field is still
  written to the generated configuration.
- **Conditional** — requested only for live preflight/apply, or only at the apply
  credential stage.
- Comma-separated entries trim surrounding whitespace. Do not include spaces in
  `host:port` entries.
- Examples below are synthetic. Replace them with client-approved values.

## 1. Client and Railway hosting

| Prompt | Requirement | Default | Expected value |
|---|---|---|---|
| Client short name | Mandatory | None | Lowercase letters, numbers, and hyphens; used for the artifact directory and default project name. Example: `client-alpha`. |
| Engagement instance UUID | Default | Newly generated UUID v4 | A unique UUID. The canonical schema also accepts an uppercase ULID. Reuse the generated ID in every later command for this engagement. |
| Railway workspace owner | Default | `consultancy` | `consultancy` when the consultancy owns the workspace, or `client` when the client owns it. This selects the corresponding template. |
| Dedicated Railway project name | Default | `q2-<client-short-name>` | The exact name of the dedicated Railway project for this engagement. Use one project per client, never one project shared by clients. |
| Railway workspace name | Mandatory | None | Exact Railway workspace name containing the target project. |
| Railway environment name | Default | `production` | Environment name within the client project, such as `validation`, `staging`, or `production`. Environments separate stages, not clients. |
| Stage | Default | Environment name | One of `validation`, `development`, `staging`, or `production`. Change the default if the environment name is not itself a valid stage. |
| Railway region | Default | `sjc` | Wizard-supported values: `sjc`, `iad`, `ams`, or `sin`. Live workspace support and residency are checked again during live preflight. |

For live launch, the named project and environment must already exist and be
empty. The wizard does not create the target project or environment.

## 2. Source repository

The wizard creates one provider-neutral `source_control` record.

| Prompt | Requirement | Default | Expected value |
|---|---|---|---|
| Source ID | Default | `client-repository` | Non-empty local identifier used to bind the connector to this source. Example: `payments-repo`. |
| Client repository or project | Mandatory | None | Repository or project identifier, normally `owner/repository`. Example: `client-org/payments`. |
| Read-only repository HTTPS endpoint | Mandatory | None | HTTPS Git endpoint for the client repository. Do not embed usernames, passwords, or tokens in the URL. |
| Source credential secret reference | Default | `secret://railway/<instance-id>/source-read-token` | Reference to a narrow read-only credential. Supported schemes are `secret://`, `vault://`, and `env-ref://`; plaintext credentials are rejected. |
| Allowed source events | Default | `pull_request.opened,pull_request.synchronize` | Comma-separated normalized event identifiers allowed to create factory intents. Keep this list limited to events the client approved. |
| Allowed source actions | Default | `run_deterministic_tests` | Comma-separated actions the source may request. The beta wizard is intended for deterministic test execution. |

The event/action allowlists are policy records. Provider webhooks are configured
separately after launch.

## 3. Read-only connector

The wizard creates one `git_readonly` connector linked to the source ID.

| Prompt | Requirement | Default | Expected value |
|---|---|---|---|
| Read-only connector ID | Default | `client-repository-read` | Non-empty connector identifier. |
| Connector file scopes | Default | `src/**,tests/**` | Comma-separated repository glob scopes. Narrow these to files QE may read. |
| Connector credential secret reference | Default | `secret://railway/<instance-id>/connector-read-token` | Reference to the connector's read-only token. Do not enter the token value. |

The wizard always excludes `**/*.pem` and `**/.env*` and uses `commit_sha`
checkpoints. Additional provider-specific connector setup is performed with
`qaas-consultant configure --area connectors` after launch.

## 4. Network egress

The wizard creates one default-deny policy named `egress-runner`. All destinations
not explicitly listed are denied.

| Prompt | Requirement | Default | Expected value |
|---|---|---|---|
| Approved package registry destinations | Default | `pypi.org:443,files.pythonhosted.org:443` | Comma-separated `host:port` entries for package downloads. Include only registries required by the runner. |
| Approved client test destinations | Mandatory | None | Comma-separated `host:port` entries for systems under test. Example: `tests.client.example:443,api.client.example:8443`. |

Use hostnames without `https://`, paths, or wildcards. Ports must be integers from
1 to 65535. Cloud metadata endpoints, provider control APIs, and unapproved
foreign-project destinations are rejected.

## 5. Deterministic runner

The beta wizard creates one runner profile.

| Prompt | Requirement | Default | Expected value |
|---|---|---|---|
| Runner profile ID | Default | `client-unit` | Non-empty profile identifier referenced by QE profiles and playbooks. |
| Runner profile version | Default | `1.0.0` | Semantic version: `major.minor.patch`, with an optional prerelease/build suffix. |
| Runner workload | Default | `unit` | Advertised choices: `unit`, `integration`, `api_contract`, `browser_e2e`, `performance`, `security`. The contract also accepts `exploratory`. |
| Approved runner image with @sha256: digest | Mandatory | None | OCI image pinned with `@sha256:` followed by 64 lowercase hex characters. Mutable tags are insufficient. |
| Runner signature reference | Mandatory | None | `sigstore://`, `cosign://`, or `hmac://` provenance/signature reference. `placeholder` and `todo` values are rejected. |
| Runner command template | Default | `pytest --junitxml=/qaas/out/junit.xml` | Command executed inside the sandbox. Use the selected runner's expected paths and shard variables. |
| Runner resource size | Default | `small` | `small`, `medium`, or `large`; the canonical schema also accepts `xlarge`. |
| Runner timeout seconds | Default | `600` | Positive integer timeout for one runner execution. |
| Required runner evidence | Default | `junit_xml,stdout_log,environment_provenance` | Comma-separated evidence requirements. Match the artifacts the runner actually produces, such as `junit_xml`, `stdout_log`, `playwright-report`, or `traces`. |

For client deployments, use an approved QE runner repository, normally
`ghcr.io/shand-j/q2/<runner>@sha256:<digest>`. The current provenance policy also
allows the official Python image and platform Temporal/OTel images; arbitrary
client registries are rejected. Offline validation checks the reference and
policy, not registry existence or cryptographic signature validity.

Example synthetic runner image:

```text
ghcr.io/shand-j/q2/unit-runner@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

## 6. Reviewer and data policy

| Prompt | Requirement | Default | Expected value |
|---|---|---|---|
| Deployment reviewer ID | Mandatory | None | Stable identifier for the reviewer who will sign the saved plan. Example: `reviewer-client-1`. |
| Deployment reviewer identity | Mandatory | None | Human-readable identity, commonly an email address. This is recorded as an identity string; email delivery is not configured by the wizard. |
| Reviewer scopes | Default | `deployment:approve,proposal:review,run:cancel` | Comma-separated permissions. Keep `deployment:approve` for the reviewer used by this launch. |
| Allowed data classifications | Default | `internal` | Comma-separated values from `synthetic`, `public`, `internal`, `confidential`, `restricted`. Current deterministic sandbox runs admit only `synthetic` and `internal` payloads. |
| Forbidden payload classes | Default | `production_pii,production_credentials` | Comma-separated payload classes that must not enter the engagement. Add client-specific prohibited classes where required. |

The wizard creates one reviewer. Add further reviewers through the manual config
when separation-of-duties requirements need them.

## 7. Retention

All retention entries are mandatory configuration values with defaults; each must
be a positive integer number of days.

| Prompt | Default | What it covers |
|---|---:|---|
| Metadata retention days | `365` | Run and engagement metadata. |
| Artifact retention days | `90` | Original test artifacts and evidence objects. |
| Knowledge retention days | `365` | Instance-local knowledge records. |
| Quarantine retention days | `730` | Quarantined evidence and security holds. |
| Audit retention days | `730` | Audit and approval history. |

Use the client-approved retention schedule. Legal holds and deletion approval are
handled by the lifecycle/runbook flow, not by these prompts.

## 8. Capacity and source release

| Prompt | Requirement | Default | Expected value |
|---|---:|---|---|
| Maximum concurrent sandboxes | Default | `8` | Positive integer. Offline capacity uses a cap of 50 with headroom of 2, so values above 48 fail offline preflight; live capacity must also pass. |
| Maximum concurrent browsers | Default | `4` | Positive integer browser quota. |
| Maximum concurrent load generators | Default | `2` | Positive integer load-generator quota. |
| Overall execution timeout seconds | Default | `3600` | Positive integer upper bound for the overall execution. |
| Reviewed GitHub source commit SHA | Default | Current repository `HEAD` | Full 40-character lowercase commit SHA for the Q2 platform source build. The commit must exist on GitHub before Railway can build it. |

The client repository described earlier is the system under test. This commit is
for the Q2 platform services built from `shand-j/q2`.

## 9. Conditional live-target prompts

These appear when the wizard collects inputs for `--live-preflight` or `--apply`.
They are stored as IDs or environment references in `launch-inputs.json`, never as
secret values.

| Prompt | Requirement | Default | Expected value |
|---|---|---|---|
| Railway project ID | Conditional mandatory | `RAILWAY_PROJECT_ID` if set | ID of the existing, empty, dedicated target project. It must belong to the configured workspace and match the project name. |
| Railway environment ID | Conditional mandatory | `RAILWAY_ENVIRONMENT_ID` if set | ID of the target environment within that project. |
| Railway token environment reference | Default | `env-ref://QAAS_RAILWAY_TOKEN` | Environment variable reference in the form `env-ref://VARIABLE_NAME`. The variable must contain a project/environment-scoped token. |
| Plan signing-key environment reference | Default | `env-ref://QAAS_INSTANCE_SIGNING_KEY` | Environment variable reference to a 64-hex-character HMAC signing key. |

Environment references accept letters, digits, and underscores and must start
with a letter or underscore. They are not places to paste the actual token or key.

## 10. Live credential entries

Interactive mode reads existing environment variables first and securely prompts
for missing secrets. With `--yes`, every required value must already be present in
the environment.

### Live preflight

| Environment entry | Requirement |
|---|---|
| `QAAS_CONSULTANT_ID` | Non-secret consultant identity used for launch authentication and audit. |
| `QAAS_CONSULTANT_MASTER_KEY` | Secret with at least 16 bytes; used to derive the instance-scoped consultant token. |
| Railway token variable | Variable named by the token reference; non-empty project/environment-scoped Railway token. Default variable: `QAAS_RAILWAY_TOKEN`. |
| Signing-key variable | Variable named by the signing reference; exactly 64 hex characters. Default variable: `QAAS_INSTANCE_SIGNING_KEY`. Required to sign the saved plan produced by preflight. |

### Apply-only shared secrets

| Environment entry | Requirement |
|---|---|
| `RAILWAY_BROKER_TOKEN` | Non-empty project/environment-scoped token used only by `sandbox-broker`. |
| `QAAS_BROKER_SERVICE_TOKEN` | 24–512 non-whitespace characters for inter-service authentication. |
| `QAAS_INSTANCE_HMAC_KEY` | Exactly 64 hex characters for instance inventory/HMAC operations. |
| `QAAS_CONTROL_API_TOKEN` | Non-empty control API bearer token; use a high-entropy generated value. |

The apply stage refuses to overwrite existing shared variables. If apply fails,
it attempts to remove only the four variables created by the wizard and verifies
their removal.

## 11. Command-line options

| Option | Mandatory? | Default / behavior |
|---|---|---|
| `--answers <path>` | Optional | Load a secret-safe `launch-inputs.json` instead of repeating standard prompts. Live credentials still come from the environment or secure prompts. |
| `--output-dir <path>` | Optional | Defaults to `.qaas/client/<client>-<instance-prefix>/`. |
| `--live-preflight` | Optional | Generate live readiness, saved plan, approval, and native Railway plan without applying them. Mutually exclusive with `--apply`. |
| `--apply` | Optional | Seed approved shared variables and apply only the reviewed plan after all checks pass. |
| `--yes` | Optional | Noninteractive mode. Required secrets must be in the environment; no secure prompts or final typed confirmations are available. |
| `--confirm-instance-id <uuid>` | Required with `--apply --yes` | Must exactly match the generated instance ID. |
| `--confirm-plan-digest <digest>` | Required with `--apply --yes` | Must exactly match the `plan_digest` produced by live preflight. A mismatch stops before service apply. |

Without `--live-preflight` or `--apply`, the wizard performs configuration and
offline rendering only.

## 12. Supported integrations and current limits

| Area | Wizard support | Additional setup / limitation |
|---|---|---|
| Hosting | Railway only | Consultancy-hosted or client-hosted workspace. |
| Source repository | One provider-neutral `source_control` Git repository | Provider-specific webhooks are configured after launch. |
| Read-only connectors | One `git_readonly` connector | Later connector configuration supports GitHub, GitLab, Bitbucket, Azure DevOps, and generic HTTP source kinds. |
| Webhooks | Not configured by the wizard | Later setup provides GitHub, GitLab, and generic HMAC instructions. |
| QE runner | One OCI runner profile | Add more runner profiles through manual configuration. |
| Egress | One combined default-deny policy | Add narrowly scoped policies manually when different runners need different destinations. |
| Reviewers | One reviewer | Add more reviewers manually for the engagement approval model. |
| Platform source build | GitHub `shand-j/q2` at a pinned commit | The platform repository is fixed in the beta blueprint. |
| Project creation | Not supported | Create an empty dedicated Railway project/environment before live preflight. |
| Upgrade of a nonempty engagement | Not supported by the clean wizard | Use the reviewed upgrade/rollback procedures instead. |
| Public control domain | Not requested | Disabled by default; requires separate explicit approval and configuration. |
| Agents and inference | Not requested | Agent authoring, event activation, ingestion, and inference remain disabled in the beta. |

## 13. Fixed beta policies

The wizard writes these without prompting:

- `ISOLATED` Railway VM sandboxes, default-deny egress, metadata denial, and
  provider-control-API denial.
- Temporal as the outer retry owner and destruction of the sandbox VM on cancel.
- Deterministic execution enabled; agent authoring and inference disabled.
- Fail-closed inference with zero token/spend budgets and no fallback route.
- Public control domains disabled.
- One declared instance-local resource inventory, rebound to the generated UUID
  and project.
- Source-build services use Dockerfiles from the pinned Q2 commit.

## 14. Generated artifacts and validation

The default output directory contains:

| Artifact | Purpose |
|---|---|
| `instance-config.json` | Validated engagement policy and integration configuration. |
| `launch-inputs.json` | Secret-safe answers for repeatable/noninteractive resume. |
| `blueprint-config.json` | Inputs supplied to `.railway/railway.ts`. |
| `rendered-instance.json` | Complete deterministic render and digests. |
| `railway-graph.json` | Railway resources and pinned source-build definitions. |
| `offline-preflight.json` | Synthetic policy/capacity evidence; not live proof. |
| `offline-plan.json` | Offline desired-state plan; not the live apply artifact. |
| `ai-handoff.txt` | Exact live-preflight/apply procedure for an AI agent. |
| `live-preflight.json` | Sanitized live plan digest and readiness summary after live preflight. |
| `saved-plan.json`, `plan-approval.json`, `native-plan.json` | Reviewed live plan, signed approval, and exact native Railway artifact. |
| `live-result.json` | Sanitized deployment and health evidence after apply. |

Common failures to check before continuing:

- **Invalid destination** — use `host:port`, not a URL or wildcard.
- **Image repository outside approved provenance** — choose an approved QE runner
  repository and pin its full digest.
- **Invalid secret reference** — use a reference URI, never a literal credential.
- **Unsupported region/capacity** — choose a supported region and reduce quotas.
- **Clean install target is not empty** — select a genuinely empty dedicated
  project/environment or use the upgrade procedure.
- **Plan digest mismatch** — stop and review a newly generated plan; do not apply
  the old approval.
- **Source commit unavailable** — push the exact reviewed commit to GitHub before
  live apply.

Successful offline validation does not prove registry existence, live Railway
reachability, provider credentials, deployment health, or client qualification.
Complete the isolated Railway rehearsal before real-client apply.
