# QaaS Adapter SPI v1

**Contract version:** `1.1.0` (major `1`)  
**Specification style:** Language-neutral JSON Schema Draft 2020-12 + OpenAPI 3.1 HTTP binding (`openapi.json`)

Every platform adapter is a trust boundary, not a transparent vendor pass-through. Adapters translate platform semantics without leaking arbitrary vendor options (pod specs, arbitrary images, arbitrary URLs, shell commands, or provider credentials) into core workflows.

## Adapters

| Adapter | Schema | Default implementation | Owned responsibility |
|---|---|---|---|
| `OrchestrationAdapter` | `orchestration-adapter.json` | Self-hosted Temporal on Railway | Outer durable run state machine, waits, budgets, retries, cancellation, compensation |
| `ExecutionAdapter` | `execution-adapter.json` | Node.js 22/TypeScript Railway Sandbox broker | Deterministic shard expansion, fresh VM per attempt/shard, log/result collection |
| `SandboxAdapter` | `sandbox-adapter.json` | Railway Sandboxes (`ISOLATED` default) | VM lifecycle, non-root runner bootstrap, default-deny egress firewall, TERM/KILL, destroy |
| `InferenceAdapter` | `inference-adapter.json` | Per-instance provider adapter (disabled in M0/M1) | Fail-closed chat/embedding routes, data-class checks, budgets, usage lineage |
| `ArtifactStorageAdapter` | `artifact-storage-adapter.json` | Railway S3-compatible bucket + PostgreSQL | Destination-scoped upload, resumable transfer, SHA-256 verification, idempotent finalize |
| `SourceControlAdapter` | `source-control-adapter.json` | Git provider app / scoped token | Idempotent PR/issue/report publication within `write_scope`; never merges or deploys |
| `ReportingAdapter` | `reporting-adapter.json` | Allure (optional ReportPortal) | Asynchronous replaceable projection over immutable `EvidenceBundle` objects |

## Common Operations

Every adapter implements the same five operations, defined in `common.json`:

1. **`start(StartRequest) -> OperationResult`**
   - Requires `identity` (`instance_id`, `run_id`, `attempt`, optional `shard_id`, `idempotency_key`, optional `request_sha256`) and `deadline` (`timeout_seconds`, optional `deadline_at`).
   - **Idempotency rule:** Submitting `start` twice with the same `idempotency_key` and identical `request_sha256` MUST return the original `OperationResult` (same `provider_handle`, no duplicate external side effect). Submitting the same `idempotency_key` with a different `request_sha256` MUST fail with `security_signal` / `idempotency_conflict`.
2. **`status(StatusRequest) -> OperationResult`**
   - Queries current state (`accepted|running|waiting|succeeded|failed|cancelled|unknown`) using `identity` or the returned `provider_handle`. Read-only; never mutates external state.
3. **`cancel(CancelRequest) -> OperationResult`**
   - Stops new work, sends TERM followed by KILL after `term_grace_seconds` where applicable, revokes temporary credentials, and (for sandboxes) destroys the VM. Cancellation is idempotent.
4. **`reconcile(ReconcileRequest) -> OperationResult`**
   - Resolves `unknown` outcomes by querying the provider using the **original idempotency identity** (`instance_id`, `run_id`, `attempt`, `shard_id`, `idempotency_key`) before any new `start` may be issued. Must never create a duplicate resource.
5. **`health(contract_version) -> HealthResult`**
   - Reports readiness and supported capabilities without exposing secret values or performing billable mutations.

## Timeout and Cancellation Semantics

- Adapters enforce the smaller of `deadline.timeout_seconds` and the workflow's remaining budget.
- On timeout or worker disconnect after a request may have reached the provider, the adapter returns `state: "unknown"` with `error.outcome_unknown: true` and `error.error_class: "unknown"`. Temporal then invokes `reconcile` by the original identity.
- On `cancel`, sandbox commands receive SIGTERM, then SIGKILL after the grace period, followed by explicit sandbox VM destruction. Uncertain termination remains `unknown` until reconciled against Railway by sandbox/session identity.
- Durable waits (`WAITING_APPROVAL`, `WAITING_CAPACITY`) hold no worker threads, model sessions, or sandbox VMs.

## Error Taxonomy

All adapter errors use the eight classes in `error-taxonomy.json` and `../../v1/common.json#/$defs/ErrorClass`:

| Class | Temporal retry | Reconcile first | Consumes repair budget |
|---|---|---|---|
| `provider_throttle` | Yes (jittered, bounded) | No | No |
| `malformed_response` | At most 1 structured retry | No | No |
| `infrastructure_failure` | Yes (linked attempt) | Yes | No |
| `product_failure` | No | No | No |
| `test_failure` | No | No | Yes (M3+ only) |
| `missing_context` | No | No | No |
| `security_signal` | No (quarantine) | No | No |
| `unknown` | No (until reconciled) | Yes | No |

## Contract-Version Rules

- Every request and response carries `contract_version` matching `^1\.[0-9]+\.[0-9]+$`.
- Unknown major versions MUST be rejected before side effects with `unsupported_schema_major`.
- Additive optional fields are allowed within major `1`. Removing/renaming fields, adding required fields, narrowing enums, or changing types requires a new major version (`/v2/`) and a recorded migration in `prd/CHANGELOG.md`.
- Error messages and diagnostic details MUST redact credentials; adapters never log literal tokens, private keys, or full prompts.
