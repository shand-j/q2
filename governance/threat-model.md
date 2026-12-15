# Threat Model — Railway-First Agentic QE (M0/M1)

**Version:** 1.1.0  
**Review date:** 2026-12-14  
**Scope:** PRD-001 through PRD-005 (M0 contracts and M1 deterministic Railway MVP), with forward boundaries for M2–M4.  
**Posture:** Repository content, generated code, dependencies, browser content, test data, events, tool descriptions, and uploaded artifacts are **untrusted input** (INV-007). All agent and model features remain disabled (`agent_authoring: false`).

## 1. System and Trust Boundaries

```
[Consultant CLI / CI / Signed Webhooks]
        |  (TB-1: OIDC / HMAC-SHA256 verification)
        v
[Railway Service: FastAPI Control API + Policy PDP]
        |  (TB-2: authenticated internal API, idempotency key)
        v
[Railway Service: Self-hosted Temporal + Python Workers]
        |  (TB-3: policy-checked activities + PostgreSQL side-effect ledger)
        +--------------------> [Railway PostgreSQL: app/evidence DB & Temporal DB]
        |  (TB-4: scoped internal RPC; Railway token stays in broker)
        v
[Railway Service: Node.js 22/TS Sandbox Broker]
        |  (TB-5: Railway control API, project/env-scoped token)
        v
[Railway Sandbox VM: fresh pinned image per attempt/shard]
   - VM bootstrap: default-deny egress firewall, drop to non-root runner
   - Untrusted test code, browser, k6, API fuzzer
        |  (TB-6: destination-scoped short-lived upload URL)
        v
[Railway S3-compatible Bucket] <--> [Artifact Safety / Completeness Evaluator]
        |
        v
[Allure projection / Client Export]
```

| Boundary | Crosses | Primary risks | Enforced controls |
|---|---|---|---|
| TB-1 Intake | External provider -> Control API | Forged webhook, replay, oversized payload, event text treated as authorization | TLS, HMAC/token verification, timestamp window, allowlists, EventEnvelope schema validation, transactional outbox |
| TB-2 Run submission | Caller -> Control API / Temporal | Duplicate submission, cross-engagement intent, plaintext secrets | OIDC instance role, `instance_id + intent_id + idempotency_key` dedupe, `validate_contract` redaction |
| TB-3 Side effects | Temporal worker -> Adapters | Duplicate VM/PR/model spend after restart, blind retry on unknown outcome | Single Temporal retry owner, transactional side-effect ledger, 8-class error taxonomy, `reconcile` by original identity |
| TB-4 Broker | Control plane -> Sandbox broker | Broad Railway account token exposure, arbitrary image/command submission | Project/env-scoped Railway token held only in broker; accepts only policy-checked RunSpecs and signed runner profiles |
| TB-5 Sandbox VM | Broker -> Untrusted execution | VM escape, root privilege, metadata theft, Railway control API access, NAT exfiltration, fork/resource bomb | Fresh pinned VM per shard, `ISOLATED` default (`PRIVATE` narrowly approved), VM-level default-deny destination firewall, non-root runner, CPU/mem/pid/time ceilings, explicit destroy |
| TB-6 Evidence | Sandbox -> Bucket -> Reviewer | Hostile HTML/archive/executable, credential leakage in traces, missing shard marked pass, bucket enumeration | Destination-scoped short-lived upload URL, SHA-256 check, size/media/archive limits, secret redaction/quarantine, separate artifact origin, completeness gate |

## 2. Railway-Specific Threats and Mitigations

| Threat | Scenario | Preventive controls | Detective / responsive controls | Residual risk / gate |
|---|---|---|---|---|
| NAT egress mistaken for isolation | `ISOLATED` sandbox still has outbound internet via NAT and exfiltrates source or synthetic-canary data | VM-level egress firewall installed before dropping privileges; default-deny with explicit host/port allowlist; redirect reauthorization | Denied-connection telemetry, canary destination alerts, sandbox quarantine | **Qualification gate:** must be demonstrated adversarially or unreviewed execution is blocked |
| Railway control API compromise | Test reads environment or probes Railway API to enumerate/destroy project resources | No Railway token in sandbox; `deny_provider_control_apis` blocks Railway control endpoints; project/env-scoped broker token | Egress denial logs, Railway audit review, immediate token revocation runbook | Blocked if broker token cannot be scoped or control APIs cannot be denied |
| Cloud metadata / private network access | Payload requests `169.254.169.254` or `PRIVATE` sandbox reaches another service | Firewall denies link-local/metadata ranges and RFC1918 except explicitly approved instance-local destination | Security signal -> `QUARANTINED`, VM destroyed | `PRIVATE` requires narrow approval and instance-owned destination tags |
| Cross-engagement destination | `InstanceConfig`, RunSpec, or egress rule points at another client's Railway project, bucket, or database | Cross-field `instance_id`/`project` ownership validation before render; separate Railway project per engagement | Preflight failure before resource creation | Zero tolerance at promotion |
| Mutable runner image / supply chain | `:latest` tag or compromised base image changes behavior mid-run | OCI `@sha256:` pinning, signature/provenance verification, lockfile pinning, `x-qaas` profile binding | SBOM/provenance audit, image revocation | Mutable or undigested images rejected at validation |
| Credential leak via artifacts/logs | Test prints `secret_ref` value into JUnit XML, trace, or screenshot | Synthetic data only; destination-scoped upload URLs; secret-pattern redaction and hostile-artifact quarantine | Evidence-defect audit event, restricted ACL, retention hold | Redaction does not replace credential absence in VM |
| Duplicate side effect on retry | Worker restart or Railway timeout creates two VMs or two PRs | Temporal sole retry owner; idempotency keys; `reconcile` by original identity before new creation | Side-effect ledger audit, duplicate-effect metric (target 0) | Unknown outcomes never blind-retried |
| Resource/cost runaway | Browser/load shards exceed Railway workspace concurrency or VM spend cap | Temporal `WAITING_CAPACITY` queue below workspace cap; per-source/instance/workload ceilings; run deadlines | Spend/cap alerts, circuit breaker, forced VM destroy | Measured per-run cost required |
| Agent self-acceptance (M3+) | Authoring agent approves its own patch or edits production | `agent_authoring: false` in M0/M1; independent acceptance service and reviewer roles; `x-qaas` `agentsEnabled: false`, `outerRetryOwner: "temporal"` | Immutable reviewer/gate audit | PRD-010 mandatory before any proposal publication |

## 3. OWASP Agentic Top 10 (2026) Mapping

- **Goal hijack / prompt injection:** Repository and browser text treated as data; policy enforced in deterministic services outside prompts (INV-008).
- **Tool misuse:** Typed, schema-validated adapter operations; arbitrary shell, host mounts, and arbitrary images rejected.
- **Identity / privilege abuse:** Short-lived, audience-restricted, task-scoped credentials revoked at termination (INV-009); no service-account token automount.
- **Agentic supply-chain risk:** Digest-pinned signed images, lockfiles, license register with feature and managed-service boundaries.
- **Unexpected code execution:** Fresh Railway VM per shard, non-root runner, resource limits, no privileged Docker socket.
- **Memory / context poisoning:** Instance-local KnowledgeRecords; candidate-only until steward promotion (INV-012).
- **Inter-agent communication / cascading failures:** Disabled in M0/M1; later bounded by Temporal budgets and repeated-signature stops.
- **Human-agent trust exploitation:** Review UI surfaces raw evidence, missing gates, and uncertainty rather than persuasive summaries.
- **Rogue agents:** No self-granted tools, no Railway control API access, hard fan-out caps, global kill switch.

## 4. Blocked Conditions

Unreviewed execution on Railway must be marked **blocked** (never silently waived) if any of the following cannot be independently demonstrated: VM isolation, non-root execution, credential exclusion, default-deny destination-specific egress, blocked cloud metadata and Railway control API access, timeout/cancellation/reconnect reconciliation, bounded output, concurrency cap enforcement, or complete VM cleanup.
