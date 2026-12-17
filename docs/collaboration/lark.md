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
