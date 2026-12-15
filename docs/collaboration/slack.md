# Q2 Slack collaboration

## Channels

- `#q2-delivery`: Technical Lead, Technical Delivery Manager, and CTO coordination. Use for decisions, blockers, scope changes, release readiness, and explicit approvals.
- `#q2-dev-updates`: Developer and QA updates. Use for commits, pushed branches, PRs, checks, acceptance evidence, and review findings.

## Roles

- Technical Lead: technical decisions, assignment, integration, QA resolution, and release status.
- Technical Delivery Manager: PRD ticket mapping, dependencies, priorities, milestone status, and backlog changes.
- Developer/QA agents: concise evidence-bearing updates only; no duplicated status noise.
- CTO: priorities, scope decisions, and approvals. Agent access does not grant authority to accept its own work.

## Interaction rules

- Address the CTO through mentions in `#q2-delivery`; respond in the existing thread when possible.
- Each update includes repository, branch/commit or PR, checks, acceptance IDs, and unresolved findings where applicable.
- Never post secrets, credentials, private keys, source dumps, client data, or unrestricted artifact content.
- Do not treat a Slack message as approval unless it comes from an explicitly allowlisted CTO Slack user ID and identifies the exact plan/change digest.
- Failed Slack delivery does not block local evidence collection, but consequential work still waits for the required approval.
- Deduplicate messages by event/update identity and bound retries. Slack is a collaboration surface, not the system of record; GitHub and signed release evidence remain authoritative.
