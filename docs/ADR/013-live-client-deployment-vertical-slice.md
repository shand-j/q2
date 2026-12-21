# ADR-013: Live-Client Railway Deployment Vertical Slice (Beta)

## Status

**Proposed** (2026-12-21) — requires independent QA/security review
(`needs-independent-qa`). Implements a real-client deployment seam on top of
[ADR-007](007-railway-instance-deployment.md). No live Railway mutations are
performed by local unit tests; gated live qualification is required before the
`install` command is used against a real client workspace.

## Context

PRD-002 defines one independent Railway project per client engagement, reviewed
saved plans, and a fail-closed live boundary. The M1 implementation provided an
offline/fake backend and a read-only `deploy` preflight command, but did not ship
a code path that could genuinely apply a reviewed plan to Railway. This ADR
records the narrow beta vertical slice that adds that capability without
broadening the trust boundary or reintroducing legacy patterns.

The slice must satisfy the reviewer findings from agent-17 and agent-17's
integration block after inspecting real Railway CLI 5.57.9 behaviour:

1. Replace invalid `railway deployment --id` with deployment listing/filtering by
   exact ID.
2. Use noninteractive `--yes` for `railway config apply`; never pass `--yes` to
   `railway config plan` (CLI 5.57.9 rejects it).
3. Carry project/environment scope through `RAILWAY_PROJECT_ID` and
   `RAILWAY_ENVIRONMENT_ID` in the subprocess environment. Only add explicit
   `--project`/`--environment` flags on commands that support them
   (`service list`, `deployment list`, `volume list`). `railway config plan` and
   `railway config apply` do **not** accept these flags.
4. Parse only actual observed CLI JSON shapes and fail closed on unknown shapes.
5. Replace fabricated `PreflightReport(passed=True, checks=[])` with genuine
   checks or a hard failure.
6. Ensure source-build mode works with installed Railway SDK normalization;
   set `builder: "DOCKERFILE"` and verify the effective deployed commit from
   deployment `meta` if the CLI exposes it.
7. Add all nonterminal live deployment states, including `QUEUED`,
   `INITIALIZING`, `WAITING`, `REMOVING`, and others Railway actually returns.
8. Health evidence must come from actual deployment/health data, never plan or
   signature presence.
9. Remove retired `QAAS_BROKER_SIGNING_KEYS` from required shared-variable
   readiness.
10. Any blocked readiness/safety check must prevent apply.
11. Bind q2 `SavedPlan` to the native Railway `config plan --out` pinned
    artifact. CLI 5.57.9 artifacts have no `planId`; use the deterministic
    `changeSetHash` as `native_plan_id` and bind `configEtag` as
    `native_plan_etag`. Apply exactly that artifact with `config apply --plan`.
12. Implement genuine live drift/resource reads for upgrades/nonempty projects
    via `railway environment config --json`, `railway service list --json`,
    `railway volume list --json`, and `railway bucket list --json`. For clean
    install, verify the target is genuinely empty (no services, volumes,
    buckets, or shared variables); never bypass drift for nonempty targets.
13. Validate Railway token scope through a real Railway read (`railway
    environment config --json`), with token redaction. `railway deployment list`
    cannot be used for token verification because it requires a service selector.

## Decision

### 1. Source-build mode in `.railway/railway.ts`

`BlueprintConfig` gains `sourceBuildMode` and `sourceBuildCommitSha`. When
enabled, the TypeScript blueprint emits `github()` sources for `control-api`,
`workflow-worker`, and `sandbox-broker` with a pinned `commitSha` and
`build: { builder: "DOCKERFILE", dockerfilePath: ... }` instead of digest-pinned
`image()` references.

- Source build is opt-in per service group and fails closed if `sourceBuildMode`
  is `github` but `sourceBuildCommitSha` is missing or not a 40-character hex SHA.
- The offline shim `.railway/testing/iac-shim.mjs` validates the GitHub source
  shape and commit SHA format so local qualification exercises the same paths.
- Digest-pinned image mode remains the default and is unchanged; source build is
  only a fallback for engagements that cannot use pre-built GHCR images.
- After apply, the driver verifies the effective deployed commit from the
  deployment `meta` field exposed by `railway deployment list --json`. If the CLI
  cannot expose a commit SHA, the check is `blocked` rather than claiming
  success.

### 2. `LiveIacDriver` — thin, fail-closed Railway CLI backend

`src/qaas/deployment/live_iac.py` introduces `LiveIacDriver`, a beta
implementation of the `RailwayBackend` protocol driven entirely by the official
`railway` CLI.

Scope handling:

- The driver requires explicit `RAILWAY_PROJECT_ID` and `RAILWAY_ENVIRONMENT_ID`
  (constructor args or environment variables). It sets both in the subprocess
  environment so `config plan`/`apply` are scoped without unsupported flags.
- Explicit `--project <id> --environment <id>` flags are only passed to commands
  that accept them (`service list`, `deployment list`). Volume listing uses the
  required project/environment variables without unsupported flags.
- `railway config plan` is invoked as `railway config plan --file <blueprint>
  --json --out <artifact>` (no `--project`, `--environment`, or `--yes`).
- `railway config apply` is invoked as `railway config apply --plan <artifact>
  --json --yes` (no `--project` or `--environment`). `--confirm-destructive` is
  added only when the saved plan is destructive.

Supported operations:

- `verify_token` — performs a real `railway environment config --environment <id>
  --json` read to prove project/environment scope without mutating state.
- `is_target_empty` — returns True only when `railway environment config --json`
  reports no active services, volumes, or buckets. Standalone installs reject all
  shared variables; the wizard's explicit seeded-variable option permits only
  its four required shared variables and rejects every other key.
- `list_resources` — returns `ResourceRecord`s built from `railway environment
  config`, `service list`, `volume list`, and `bucket list`. Only resources the
  CLI can actually expose are included; domains, per-service variables, tokens,
  schedules, and identities are omitted rather than invented.
- `list_deployments` — because `railway deployment list` requires a service
  selector, the driver enumerates services and lists deployments per service.
- `get_deployment` — looks up the owning service (cached from apply) and filters
  that service's deployment list to the exact ID.
- `generate_native_plan` — runs `railway config plan --out <artifact>`, parses
  `configEtag` and the deterministic `changeSetHash`, and binds them to the q2
  `SavedPlan`. The temp artifact path is returned to the caller.
- `apply_plan` — applies the already-bound native artifact, parses the strict
  apply result shape, and reconciles exact new deployment IDs by comparing
  before/after per-service deployment lists. The bound temp artifact is deleted
  after apply or on error.

All other operations fail closed (`get_workspace`, `get_project`, `get_capacity`,
`probe_destination`, `snapshot_history`, `ensure_project`, `delete_resource`,
`delete_project`). The driver never invents live state, never performs
unreviewed mutations, and redacts the Railway token from logs and error messages.

Subprocess calls use bounded timeouts (`timeout_seconds` default 120 s,
`apply_timeout_seconds` default 300 s) and raise `DeploymentError` on timeout or
non-zero exit.

### 3. Native Railway plan artifact binding

The q2 `SavedPlan` is bound to the native Railway plan artifact produced by
`railway config plan --out`:

- `SavedPlan.native_plan_id` captures the artifact's deterministic identity. CLI
  5.57.9 artifacts do not contain `planId`; the driver uses `changeSetHash`,
  falling back to a SHA-256 digest of the artifact content if that field is
  absent.
- `SavedPlan.native_plan_etag` captures the artifact's `configEtag`.
- `SavedPlan.native_plan_path` records the temp artifact path.
- `apply_plan` applies exactly that pinned artifact and verifies that the on-disk
  artifact's identity/etag still match the bound values before invoking the CLI.

If the native artifact is missing `configEtag`, has an unrecognised JSON shape,
or does not match the bound plan, the driver fails closed.

### 4. `qaas-consultant install` command

`src/qaas/consultant/cli.py` adds `install`, leaving the existing `deploy`
command unchanged as a read-only preflight path.

`install` requires:

- `--railway-backend live`
- `--reviewer <reviewer-id>`
- `--signing-key-ref env-ref://QAAS_INSTANCE_SIGNING_KEY`
- `--confirm` and `--confirm-instance-id <exact-instance-id>`

It performs:

1. Render the full `InstanceConfig` into a `RenderedInstance`, optionally
   overriding `sourceBuildMode`/`sourceBuildCommitSha` via
   `--source-build-mode`/`--source-build-commit-sha`.
2. Load the signing context.
3. Run `check_client_readiness` and convert the result into a genuine
   `PreflightReport`. Blocked readiness checks (CLI limitations) become
   `WARN` in the preflight report; failures become `FAIL`.
4. Create a `SavedPlan` with genuine live resource listing (no drift bypass).
5. Generate and bind the native Railway plan artifact **before** approval.
6. Sign the plan approval with the reviewer and HMAC key.
7. Re-run readiness with the plan/approval/signing.
8. Optionally write `saved-plan.json`, `plan-approval.json`, and the native
   Railway plan artifact when `--plan-out` is given.
9. Refuse to apply if readiness has any `fail` or `blocked` issue.
10. Refuse to apply if the plan is destructive (install is clean-install only).
11. For clean install, verify the target is genuinely empty using
    `backend.is_target_empty`; fail if any live service, volume, bucket, or
    shared variable exists.
12. Verify the signed approval.
13. Apply the already-bound native artifact through `LiveIacDriver.apply_plan`.
14. Poll each reconciled deployment ID to `SUCCESS` via
    `wait_for_deployments_success`.
15. Build health evidence from actual deployment data, including source-build
    commit verification from deployment metadata.
16. Record deployment IDs, mark the `DEPLOY` step completed, and set activation
    state to `DEPLOYED`.

`--preflight-only` stops after step 8 and emits a JSON readiness/preflight
report. It does not mark the instance as deployed.

### 5. Client readiness report

`src/qaas/deployment/readiness.py` provides `check_client_readiness`, an explicit
fail-closed report that checks:

- `images.digest_pinned` / `images.no_placeholder.*` — every service image is
  pinned and not a placeholder string.
- `source_build.commit_sha` — when source-build mode is used, a 40-character
  commit SHA is present.
- `shared_variables.present` — required shared-variable references are defined
  (`RAILWAY_BROKER_TOKEN`, `QAAS_BROKER_SERVICE_TOKEN`, `QAAS_CONTROL_API_TOKEN`,
  `QAAS_INSTANCE_HMAC_KEY`; `QAAS_BROKER_SIGNING_KEYS` is retired).
- `token.scoped` — the Railway token is project/environment-scoped, verified by
  a real `railway environment config` read.
- `plan.approval` — the saved plan is signed by an authorized reviewer.
- `signing_key.present` — the instance signing key is present and valid.
- `live_reads.supported` — all reads required for install
  (`verify_token`, `apply_plan`, `get_deployment`, `list_deployments`,
  `list_resources`) are supported by the driver.

`deployment_ready` is `True` only when every check is `pass`. Any `fail` or
`blocked` issue prevents apply.

### 6. Deployment status model

`DeploymentStatus` includes all documented Railway deployment states:
`PENDING`, `QUEUED`, `INITIALIZING`, `BUILDING`, `DEPLOYING`, `WAITING`,
`REMOVING`, `SUCCESS`, `FAILED`, `CRASHED`, `REMOVED`, `CANCELLED`, `SKIPPED`.
The polling loop treats `SUCCESS` as the only terminal success state and the
failure/removed/cancelled/skipped states as terminal failures.

### 7. Live-only caveats and gated qualification

The following remain live-only and are not simulated by unit tests:

- Real `railway config plan` and `railway config apply` execution against a live
  Railway project/environment.
- Actual deployment status transitions through nonterminal states to `SUCCESS`
  or a terminal failure.
- Verification that PostgreSQL logical databases, buckets, and volumes survive
  apply and retain history (CLI reads for these are unsupported in beta).
- Full live inventory and drift detection for upgrades (only services, volumes,
  buckets, and shared variables can be observed via the CLI).
- Real GitHub commit existence and Railway source-build success.
- Network egress and sandbox-broker profile behavior inside the provisioned VM.

These caveats are surfaced in the readiness report, CLI output, and this ADR.

## Consequences

### Positive

- A real-client provisioning path exists behind explicit gates
  (`--railway-backend live`, confirmation, reviewer, signing key).
- The existing read-only `deploy` command is unchanged; offline qualification and
  M1 smoke tests continue to pass.
- The driver never invents live state; unsupported reads/mutations fail closed.
- Native Railway plan/apply binds the q2 saved plan to an actual Railway plan
  artifact identity.
- Source-build mode unblocks engagements that cannot consume pre-built GHCR
  images while keeping digest-pinning the default.
- Unit tests cover the new Python and TypeScript surfaces without live Railway
  calls.

### Trade-offs

- Beta scope is intentionally narrow: history preservation verification, full
  inventory drift detection, and automated teardown require live reads not
  available through the CLI.
- `install` requires manual gated qualification against a real Railway project
  before it can be used for client engagements.
- Source build trades the reproducibility of a digest-pinned image for the
  auditability of a pinned Git commit; engagements must choose explicitly.

## References

- [ADR-007: Railway Instance Deployment Blueprint and Reviewed-Plan Lifecycle](007-railway-instance-deployment.md)
- `docs/architecture/deployment.md`
- `src/qaas/deployment/live_iac.py`
- `src/qaas/deployment/readiness.py`
- `src/qaas/consultant/cli.py`
- `.railway/railway.ts`
- `docs/release/at-011-report.json`
