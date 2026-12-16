# q2-team-orchestrator Recovery and Rollback

This document covers recovery, rollback, and operational runbook procedures for the durable Railway `q2-team-orchestrator` service.

## Approved infrastructure

| Resource | Identifier |
| --- | --- |
| Railway project | `802fca7b-64fb-4582-8f76-b8fb15181cfb` |
| Railway environment | `e6c19dd5-6ba7-443a-8caf-507a81937c57` |
| Service | `q2-team-orchestrator` (`363ce8d6-9585-432c-abaf-9770c188307e`) |
| Persistent volume | `79d4aa9a-fc7a-4b0e-899d-685e07213183` mounted at `/var/lib/q2` |

## Required sealed variables

The service stays healthy in `waiting-for-credentials` until all of these are set. Missing names are reported on `/status`; values are never logged or exposed.

- `GITHUB_APP_ID`
- `GITHUB_APP_INSTALLATION_ID`
- `GITHUB_APP_PRIVATE_KEY`
- `LARK_APP_SECRET`

Kimi authentication does **not** use `KIMI_MODEL_API_KEY` or direct Moonshot metered billing. It uses managed subscription OAuth persisted under `/var/lib/q2/kimi`.

Non-secret defaults are already provided: `HOME=/var/lib/q2`,
`Q2_STATE_DIR=/var/lib/q2`, `Q2_REPOSITORY=shand-j/q2`,
`KIMI_CODE_HOME=/var/lib/q2/kimi`, `XDG_CONFIG_HOME=/var/lib/q2/config`,
`KIMI_DISABLE_TELEMETRY=1`, `KIMI_CODE_AGENT_SWARM_MAX_CONCURRENCY=12`.
`LARK_APP_ID` is runtime-only; set it in the Railway dashboard if the Lark
listener is required.

## Kimi managed OAuth setup

1. Deploy the service with the non-Kimi credentials above.
2. `/status` will report `waiting-for-kimi-oauth`.
3. Open a shell in the running service (e.g., Railway shell).
4. Run the Kimi CLI `/login` device-code flow and complete cloud OAuth.
5. The credential is written under `/var/lib/q2/kimi`, which is on the persistent volume and restricted to the service user (`0700`).
6. The service detects the credential, transitions to `ready`, and boots the Lead/TDM.

Never copy an OAuth file from another machine or from a dispatcher session. The credential must be created fresh inside this service.

## Single-writer locking

The orchestrator acquires an advisory lock on
`/var/lib/q2/orchestrator/orchestrator.lock` at startup. A second instance will
retry for ~2 seconds and then exit, preventing split-brain state writes during
rolling deploys or restarts.

## Graceful shutdown

On `SIGTERM`/`SIGINT`:

1. Health endpoint returns `shutting-down`.
2. Each child role process receives `SIGTERM` and has 10 seconds to exit.
3. Health and Lark webhook servers close.
4. The state lock is released.

## Recovery procedures

### Credentials missing

If `/status` reports `waiting-for-credentials`, set the missing sealed variables
in the Railway dashboard and redeploy. The service remains running; no agents
are launched until all credentials are present.

### Kimi OAuth missing or expired

If `/status` reports `waiting-for-kimi-oauth`, open a shell in the service and
complete a fresh `/login` flow. The new credential persists on the volume. Do
not copy OAuth files from outside the service.

### Persistent state corruption

1. Scale the service to zero replicas.
2. Snapshot or back up `/var/lib/q2`.
3. Remove `/var/lib/q2/orchestrator/state.json` if it is unreadable.
4. Restart the service; a fresh empty state is initialized on first boot.

### Rollback

1. Revert the merge commit on `main` or open a PR that restores the previous
   `services/q2-team-orchestrator/` tree.
2. Railway will rebuild from `main` using the `railway.json` watch patterns.
3. The volume is preserved across rollbacks; Kimi OAuth credentials and session
   state remain intact.

### Quota pause

When Kimi quota is exhausted the orchestrator records `quotaPaused: true` in
state and enters `degraded`. No automatic paid overage is enabled; recovery is
advisory-only in M0/M1. An operator must confirm quota reset before clearing the
flag or redeploying. The service checkpoints state before pausing.
