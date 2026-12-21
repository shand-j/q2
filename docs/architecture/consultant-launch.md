# Consultant Launch Console, Review Queue, and QE Playbooks

This document describes the PRD-011 implementation in `src/qaas/consultant`.

## Goals

Give a QE consultant a repeatable, instance-local launch and operations workflow
without requiring core-engineering changes or a shared control plane:

- Authenticate to one explicit instance.
- Walk through the nine-step launch flow.
- Run a fail-closed smoke pack before progressive activation.
- View runs, evidence gaps, dead letters, checkpoints, knowledge candidates,
  proposals, and budgets.
- Operate a capped, prioritized review queue with reviewer-capacity enforcement.
- Configure and export versioned, engagement-specific playbooks.

## Package layout

```
src/qaas/consultant/
├── __init__.py      # exports the Typer CLI app
├── adapters.py      # fail-closed deployment/render/preflight adapters
├── api.py           # optional FastAPI router (not wired into api/main.py)
├── auth.py          # consultant authentication and explicit confirmation
├── capabilities.py  # progressive capability gates and rollback
├── cli.py           # qaas-consultant Typer commands
├── connectors.py    # read-only connector guidance and health
├── credentials.py   # instance-scoped credential provider
├── digest.py        # stable, redacted configuration digest
├── models.py        # Pydantic domain models
├── playbooks.py     # versioned portable playbooks
├── queue.py         # capped/prioritized review queue
├── smoke.py         # fail-closed smoke pack
├── state.py         # instance-local JSON persistence
├── views.py         # actionable operational views
└── webhooks.py      # secret-safe webhook instructions and test delivery
```

## Authentication and instance context

Every CLI command requires `--instance`, `--consultant`, and `--token`. The
token is derived per-instance from a short-lived master key held in the
`QAAS_CONSULTANT_MASTER_KEY` environment variable. `auth.authenticate` validates
the token in constant time using the instance-scoped credential provider and
asserts the explicit instance. Tokens are never persisted.

Before teardown or activation, `auth.require_confirmation` requires `--confirm`
and a matching `--confirm-instance-id` for the current instance. Activation and
teardown both require the instance ID to be re-typed explicitly.

`state.StateManager` loads and persists `LaunchState` as JSON under
`.qaas/consultant/state.json`. The state is scoped to a single instance; loading
a different instance raises `ConsultantStateError`.

## Nine-step launch flow

The CLI maps the flow to these commands:

| Step | Command | Purpose |
|---|---|---|
| Frame | `init` | Create instance context and config digest |
| Deploy | `deploy --instance-config <path>` | Render InstanceConfig and run preflight |
| Identity/Secrets | `configure --area identity` | Mark secrets configured |
| Webhooks | `configure --area webhooks` | Store webhook config and show instructions |
| Connectors | `configure --area connectors` | Store read-only connector config |
| QE Profiles | `configure --area profiles` | Store QE runner/reviewer/budget profiles |
| Smoke | `smoke` | Run the fail-closed smoke pack |
| Activate | `activate --confirm --confirm-instance-id <id>` | Enable progressive capabilities |
| Operate/Handover/Teardown | `teardown` | Execute or rehearse teardown |

## Instance configuration and digest

`init` accepts a minimal engagement framing config, but `deploy` and
`preflight` require a full `InstanceConfig` via `--instance-config`. This keeps
framing lightweight while refusing synthetic PASS results for deployment.

`digest.config_digest` rejects any config containing plaintext credential fields
and redacts secret references before computing a stable SHA-256 digest.

## Deployment adapter

`adapters.render_and_preflight` wraps `qaas.deployment.render.render_instance`
and `qaas.deployment.preflight.run_preflight` with an `InMemoryRailwayBackend`
by default. The default `fake` backend exercises real rendering and policy
checks without live Railway mutations. Pass `--railway-backend live` only when a
project/environment-scoped Railway token is configured; the live backend fails
closed without that token.

## Smoke pack

`smoke.run_smoke_pack` exercises eight cases:

1. Signed event verification (HMAC-SHA256 via `qaas.events.verify`).
2. Canonical duplicate replay detection.
3. Deterministic unit sample (synthetic only).
4. Deterministic API sample (synthetic only).
5. Synthetic browser sample (synthetic only).
6. Cancellation acknowledgement (synthetic only).
7. Evidence export manifest (synthetic only).
8. Teardown rehearsal (synthetic only).

By default the pack is fail-closed: cases 3-8 report `unconfigured` rather than
`passed`. Pass `--synthetic-smoke` to enable in-memory test doubles for local
verification. Any failed case sets `overall == "failed"` and blocks `activate`.

## Progressive capabilities

Capabilities are ordered:

1. `deterministic_webhooks`
2. `schedules`
3. `deterministic_generators`
4. `proposal_only_agents`

Activation gates require every launch step to be completed, the smoke pack to
pass, the previous capability to be active, and the review queue to be within
reviewer capacity. `rollback` disables the selected capability and every later
capability that depends on it. After rollback, if no capabilities remain active
the instance activation state returns to `SMOKED`.

Capability audit entries capture the real `from_state` before the transition.

## Review queue

`queue.ReviewQueueState` enforces:

- A configurable maximum queue size.
- A configurable reviewer capacity measured by unique reviewer IDs assigned to
  open items. A reviewer who is already active may receive additional items.
- Priority ordering (critical > high > normal > low) then age (oldest first).
- `activation_blocked` returns true when pending items exceed reviewer capacity
  or the oldest pending item is too old.

## Playbooks

`playbooks.built_in_library` provides seven versioned playbooks covering
discovery, planning, sprint testing, exploratory testing, regression,
triage/release risk, and coaching. Playbook ids are restricted to
`[a-z0-9_-]+`. `export_playbooks` writes only explicitly selected playbooks to a
confinement-checked directory, rejecting `..` traversal and symlinks.

## Integration seams

- The CLI operates on `LaunchState` persisted as local JSON. A future control
  plane can replace `StateManager` with a small REST/DB backend without changing
  the domain models.
- `api.py` provides an optional FastAPI router that mirrors the CLI. Every
  endpoint is authenticated via the instance-scoped credential provider. It is
  not imported by `qaas.api.main`; wiring it is a future integration decision.
- The control API mounts a read-only documentation library at `/v1/docs`
  (`GET /v1/docs`, `GET /v1/docs/{slug}`, `GET /v1/docs/{slug}/source`) using
  the instance-scoped bearer authenticator. See `src/qaas/documentation/` and
  [Consultant API reference](../consultant/api.md).
- Webhook test delivery calls `qaas.events.verify.verify_hmac_signature` for a
  real signature verification seam while keeping the secret redacted. It never
  mutates the supplied `WebhookConfig`.
- Deployment and preflight call `qaas.deployment.render` and
  `qaas.deployment.preflight` through `adapters.py`.

## Security notes

- Plaintext secrets are rejected in configuration digests and connector
  configuration; callers must use `secret://`, `vault://`, or `env-ref://`
  references.
- Webhook instructions and test results never include the secret value.
- Consequential actions require `--confirm` and activation requires a matching
  `--confirm-instance-id`.
- All operations are instance-local; production behavior does not report PASS
  from hardcoded results.
