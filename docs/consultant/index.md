# Consultant start here

These guides are for QE consultants launching, configuring, operating, and
closing one explicit client engagement instance. Q2 is instance-local by
design: every command, token, and document belongs to exactly one engagement.

## Before you start

- You need a local environment with Python 3.11+, `uv`, Node.js 22+, and this
  repository checked out at the release commit your engagement uses.
- You need an engagement `instance_id`, your `consultant_id`, and an
  instance-scoped token. Tokens are derived from a short-lived master key; they
  are never persisted.
- All examples use synthetic values. Replace them with your engagement-specific
  values and secret references (`secret://`, `vault://`, `env-ref://`).

## Documentation map

| Task | Guide |
|---|---|
| Prepare and launch a client engagement | [Launch a client engagement](launch.md) |
| Configure identities, webhooks, connectors, and profiles | [Configure identities and integrations](configuration.md) |
| Run smoke tests and activate capabilities | [Smoke tests and progressive activation](smoke-activation.md) |
| Operate runs, evidence, dead letters, and budgets | [Operate runs and evidence](operations.md) |
| Review proposals and record decisions | [Review and accept proposals](review.md) |
| Use and export playbooks | [Use and export QE playbooks](playbooks.md) |
| Export, hand over, or tear down an engagement | [Hand over or close an engagement](handover-teardown.md) |
| Handle secrets and untrusted content safely | [Security and data handling](security.md) |
| Diagnose common failures and recovery paths | [Troubleshooting and recovery](troubleshooting.md) |
| API authentication and documentation endpoints | [Consultant API and documentation access](api.md) |

## Core principles

1. **One explicit instance per context.** Every `qaas-consultant` command requires
   `--instance <id>`. Loading state for a different instance raises an error.
2. **Fail closed by default.** Live-only seams report `unconfigured` or raise an
   error until you supply valid credentials and explicitly enable live mode.
3. **Synthetic smoke != live qualification.** Passing `--synthetic-smoke` proves
   local wiring; it does not prove live Railway, provider, or sandbox behavior.
4. **Consequential actions need confirmation.** `activate`, `rollback`, and
   `teardown` require `--confirm` and a matching `--confirm-instance-id`.
5. **Evidence first.** Every launch step, activation, and review action records
   evidence in the local launch state.

## First-engagement checklist

- [ ] Copy the appropriate template from `templates/deployment/` to
      `.qaas/client/<client-name>.json` and replace every synthetic value.
- [ ] Run `qaas-consultant validate --config <client-config>` and resolve every
      schema, policy, and secret-reference error.
- [ ] Derive `INSTANCE_ID` from the validated config and use a per-instance
      `--state .qaas/consultant/<instance-id>/state.json` path.
- [ ] Run `qaas-consultant init` and verify the returned client, project,
      environment, region, and workspace ownership.
- [ ] Run `qaas-consultant deploy --railway-backend fake` to validate rendering
      and offline policy preflight; this creates no infrastructure.
- [ ] Confirm that the checked-out release includes a qualified live provisioning
      path before applying anything to the client Railway project.
- [ ] After live deployment, configure identity/secrets, webhooks, connectors,
      and QE profiles, then run live-qualified smoke tests.
- [ ] Activate capabilities progressively (`deterministic_webhooks` first) and
      open the operations and review views to confirm queue health.

Follow [Launch a client engagement](launch.md) for the exact commands and the
current live-deployment gate.

## Getting help

- Read the architecture overview: [Technical architecture](../architecture/README.md).
- See the PRD bundle for acceptance-test boundaries: `prd/Agentic-QE-PRDs.yaml`.
- Check the runbook index for incident procedures: [Runbooks](../runbooks/README.md).
