# Q2 Lark collaboration

## Workspace and groups

Use the Cognition Laboratories Ltd workspace with two dedicated groups:

- `Q2 Delivery`: Technical Lead, Technical Delivery Manager, and CTO coordination. Use for decisions, blockers, scope changes, release readiness, and approvals.
- `Q2 Dev Updates`: developer and QA updates, including commits, branches, PRs, checks, acceptance evidence, and review findings.

Do not add unrelated users or reuse existing groups containing sensitive material.

## Roles and authority

- Technical Lead: technical decisions, assignment, integration, QA resolution, and release status.
- Technical Delivery Manager: PRD mapping, dependency order, priorities, milestones, and backlog changes.
- Developer/QA agents: concise updates with evidence; no duplicated status noise.
- CTO: priorities, scope decisions, and approvals. Agents cannot accept their own work.

## Interaction and safety

- Address the CTO through mentions in `Q2 Delivery`; use threads for related replies.
- Each engineering update includes repository, branch/commit or PR, checks, acceptance IDs, and unresolved findings where applicable.
- Never post secrets, private keys, source dumps, client data, or unrestricted evidence content.
- Use bot identity for routine updates. Restrict all actions by allowlisted group IDs, user IDs, scopes, and action class; raw provider API access is not exposed to agents.
- An approval is valid only from the allowlisted CTO identity and must identify the exact plan/change digest. Interactive cards should link to the authoritative GitHub/Railway record.
- Deduplicate by event/update identity and bound retries. Lark is a collaboration surface, not the system of record; GitHub and signed release evidence remain authoritative.
- Slack setup is superseded; do not install or authenticate the Slack app.

## Agentic workflow opportunities

1. **PRD delivery control:** publish PRD ticket cards, dependency changes, milestone progress, and review-queue capacity from Project 5.
2. **Engineering execution:** route developer assignments, push/PR notifications, failing checks, and independent QA findings to the correct group.
3. **Bounded human approval:** request exact-digest approval for infrastructure plans, destructive actions, proposal publication, and release promotion.
4. **QE evidence and release review:** create Lark Docs summaries linking to signed evidence, defect outcomes, flake rates, cost, and rollback status; original evidence remains outside Lark.
5. **Incident coordination:** open bounded incident threads for sandbox, credential, evidence, or cost anomalies and record the associated runbook and recovery evidence.
6. **Knowledge stewardship:** maintain approved QE playbooks in Lark Wiki/Docs while treating agent-generated knowledge as candidate-only until a steward promotes it.
7. **Delivery analytics:** use Lark Base for engagement milestones, task state, reviewer capacity, and cost/outcome projections without storing secrets or cross-client memory.
8. **Standups and meetings:** use Lark's workflow skills for standup and meeting summaries, converting accepted actions into Project 5 tickets rather than creating untracked work.
9. **Client handover:** optionally generate client-specific handover instructions and lifecycle checklists, with no shared client state and no client access by default.

## Implementation direction

Use the official `larksuite/cli` and its bundled skills, including `lark-im`, `lark-event`, `lark-doc`, `lark-base`, `lark-task`, `lark-approval`, and `lark-workflow-standup-report`. Pin the CLI version and review permissions before activation. Start with read-only/dry-run operations, then enable routine messages, then interactive events and approval actions after dedicated tests pass.

## Incoming-message router

The Q2 Lark incoming-message router (`qaas.lark_router`) listens to `im.message.receive_v1` events for the registered bot and dispatches authorized CTO messages to role-specific correspondents. The workspace, CTO `open_id`, bot `open_id`, and group `chat_id` allowlists are declared in `ops/lark/q2-routing.json` (introduced by PR #18) and validated at startup by the typed `LarkRoutingConfig` Pydantic model.

### Prerequisites and starting the router

1. Install dependencies (`uv sync --frozen --extra dev`) and authenticate `lark-cli` for the configured bot profile (`cli_abab0ccd05b8de27`).
2. Ensure `ops/lark/q2-routing.json` is present from the merged collaboration contract. The router validates this file at startup and refuses to start on missing keys or malformed IDs.
3. Start the supervised daemon:

```bash
ops/lark/start-router.sh
```

The script validates configuration and `exec`s the daemon in the foreground under a supervisor (`/usr/bin/tini -- ops/lark/start-router.sh` as PID 1, never `nohup ... &`), writing structured logs to `${HOME}/.local/log/qaas/lark-router.log` (or stdout with `Q2_LARK_ROUTER_LOG_TO_STDOUT=1`); see `ops/lark/README.md`. After merging changes to the router, restart the supervised service so the new code takes effect.

### Supported syntax and security controls

Messages are accepted only from the configured CTO `open_id` and only in the `Q2 Delivery` or `Q2 Dev Updates` group chats (or a CTO p2p chat). Bot/self messages, unauthorized senders/chats, non-`text` content (including interactive card JSON, images, and empty messages), stale/replayed events outside the freshness window, and duplicate `message_id`s are ignored.

Route messages explicitly with a prefix:

- `TL: <question>` — route to the Technical Lead correspondent.
- `DM: <question>` — route to the Delivery Manager correspondent.
- `BOTH: <question>` — route to both Technical Lead and Delivery Manager correspondents.

Default routing when no prefix is given:

- `Q2 Delivery` → Technical Lead.
- `Q2 Dev Updates` → Developer/QA status correspondent.

**Action-class deny gate:** approval, merge, deployment, infrastructure mutation, destructive, and product-agent activation requests are blocked in Python before any correspondent runs, regardless of phrasing (including `approve <digest>`, `TL: approve plan ...`, `merge PR`, `deploy to Railway`, `teardown`, `delete`). Lark replies with the deterministic policy explanation: approvals require the exact CTO digest flow outside LLM execution, and merge/deploy remain gated by independent QA, Technical Lead review, and required GitHub checks.

**Read-only correspondent isolation:** correspondents never run with ambient root write/auto permissions. When enabled, Kimi runs as an unprivileged non-root UID (`setpriv --no-new-privs`) in an isolated workspace with a scrubbed environment and a read-only tool profile (`Read`, `Grep`, `Glob` only; no shell/write/delegation tools). If unprivileged isolation and model credentials are unavailable in the sandbox, the router fails closed and returns a deterministic status answer from local state instead of executing an LLM shell.

**Delivery guarantees and state:** inbound `message_id`s are marked in-flight during processing and persisted to `seen_message_ids` only after the reply is successfully sent (using `+messages-reply` with `--reply-in-thread` and an idempotency key) or a terminal non-reply action is recorded. Transient failures release the in-flight marker so bus redelivery retries (up to `QAAS_LARK_ROUTER_MAX_DELIVERY_ATTEMPTS`); poison/permanent failures are recorded in a bounded `dead_letters` list in `state.json` with an opaque correlation ID. Corrupted `state.json` files are quarantined to `state.json.corrupt-<timestamp>` and cause startup to fail closed rather than silently wiping dedup/session history. To recover from quarantine, inspect the quarantined file locally, restore a valid `state.json` (or deliberately remove it only after checking for in-flight redeliveries), and re-run `ops/lark/start-router.sh`.

**Outbound reply-target validation:** every outbound reply is validated by `LarkMessenger` before `lark-cli` is invoked. The target `chat_id` must match the `^oc_[a-f0-9]{32}$` schema and be registered in `ops/lark/q2-routing.json` (the `Q2 Delivery` and `Q2 Dev Updates` group chats, plus the CTO p2p chat when `cto.p2p_chat_id` is declared there); reply `message_id`s must match `^om_[A-Za-z0-9_-]{1,64}$`. Malformed or unregistered targets fail closed (the message is not sent and, after retry exhaustion, lands in the dead-letter list) with redacted local logs. Registering the CTO p2p chat is required for p2p replies to be delivered; until it is registered, p2p replies fail closed to the dead-letter list rather than silently dropping or posting to an unknown chat.

To enable LLM correspondents instead of fail-closed local status, provision a dedicated non-root UID (`QAAS_LARK_ROUTER_CORRESPONDENT_UID`/`_GID`), an isolated `QAAS_LARK_ROUTER_CORRESPONDENT_HOME` outside `/root`, and a `kimi` binary plus model credentials readable only by that UID. Without these, `auto` mode stays fail-closed.

### Operational checks

```bash
lark-cli event status --json
ps aux | grep qaas.lark_router.cli
tail -f ~/.local/log/qaas/lark-router.log
```

### Operational follow-ups (require Lark developer console access)

- **Group-message scope and app version publish (blocking live qualification):** the current Lark app subscription declares `im:message.p2p_msg:readonly` only. Receiving group messages requires granting a group scope (`im:message.group_at_msg:readonly` for @-mentions, or `im:message.group_msg:readonly` for all group messages) in the Lark developer console **and publishing a new app version**, then redeploying the router and completing the live CTO group round-trip qualification recorded on issue #21. Until both the scope grant and the version publish are done, the daemon stays "ready" while Lark silently filters out group events.
- **Register the CTO p2p chat:** add the real CTO↔bot p2p `chat_id` as `cto.p2p_chat_id` in `ops/lark/q2-routing.json` so outbound p2p replies pass reply-target validation.

### Rollback

```bash
kill $(cat ~/.local/state/qaas/lark-router/router.pid)
```

The consumer runs in its own process group and exits cleanly on SIGTERM (terminating both the Node shim and native `lark-cli` child), and persists deduplication state, dead letters, and role session IDs to `~/.local/state/qaas/lark-router/state.json`.
