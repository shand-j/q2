# Railway Sandbox Broker (`services/sandbox-broker`)

**Status:** M1 contract-backed implementation and security remediation complete on
branch `feat/prd-004-sandbox-broker` (PRD-004 / issue #5). Live unreviewed
execution on Railway remains hard-gated on PRD-003 integration, spike #16, and
independent QA/security review of [ADR-009](../ADR/009-sandbox-broker-trust-and-state.md).

## 1. Purpose and Ownership Boundary

The sandbox broker is a thin Node.js 22/TypeScript service (`@qaas/sandbox-broker`)
that compiles **only** canonical, policy-checked `RunSpec` documents and signed
runner profiles into **one fresh, digest-pinned Railway Sandbox VM per
attempt/shard**.

- **Sole provider-token holder:** the broker is the only runtime component that
  reads `RAILWAY_TOKEN` (project-scoped, recommended) or `RAILWAY_API_TOKEN`
  (bearer, requires `RAILWAY_ENVIRONMENT_ID`). Provider tokens are never placed
  in RunSpecs, sandbox environment variables, command lines, logs, or artifacts.
- **Temporal owns outer orchestration:** self-hosted Temporal (PRD-003) owns
  outer retries, approval waits, capacity waits across broker restarts, and the
  transactional side-effect ledger. The broker owns single-writer idempotency,
  in-process concurrency ceilings, per-shard execution, cancellation, and
  unknown-outcome reconciliation.
- **No model or agent authoring in M0/M1:** `agent_authoring = false`. RunSpecs
  carrying `authoring_profile`, `model_budget_usd > 0`, or
  `max_repair_iterations > 0` are rejected with `POLICY_REJECTED`.

## 2. Module Map

| Module | Responsibility |
|---|---|
| `src/canonical.ts` | ECMAScript canonical JSON (UTF-16 key sort, shortest round-trip numbers, `-0 -> 0`), SHA-256, HMAC-SHA256, `computeShardKey`, `computeShardIdempotencyKey` |
| `src/contracts.ts` | AJV Draft 2020-12 validators compiled directly from `contracts/v1/run-spec.json` and `contracts/adapter-spi/v1/*.json`; durable record types |
| `src/keyring.ts` | Keyring loading, explicit `test_only` enforcement, known synthetic secret/key-ID blocklist, degenerate-key rejection |
| `src/profiles.ts` | Signed runner profile schema/semantic validation, constant-time HMAC verification, typed parameter slots, argv rendering |
| `src/egress.ts` | Cloud metadata and provider control API denial (INV-010), destination-tuple egress plan, nftables ruleset rendering |
| `src/bootstrap.ts` | Root-only VM firewall bootstrap with DNS-rebinding guard, `/etc/hosts` control-plane sinkhole, `setpriv` non-root launcher, atomic `result.json` writer |
| `src/policy.ts` | Pre-creation forbidden-field/secret scanner, cross-engagement and policy checks, deterministic unit/Playwright/k6 shard planning, target authorization |
| `src/capacity.ts` | Global (< Railway workspace cap), per-instance, per-source, browser, load-generator, fuzzer, VU, RPS, and target concurrency ceilings |
| `src/credentials.ts` | Short-lived, destination-scoped task credential mint/revoke boundary (INV-009) |
| `src/store.ts` | Copy-on-write `StateStore` and durable `FileStateStore` with `fsync` + atomic rename, atomic `mkdir` lock, heartbeat, PID-start-time verification, and mount checks |
| `src/railway/types.ts` | `SandboxClient` / `SandboxHandleLike` boundary and classified Railway errors |
| `src/railway/fake-client.ts` | Deterministic offline fake Railway client with paginated `list()`, adversarial scenarios, real ZIP blob reports, and crash injection |
| `src/railway/real-client.ts` | Dependency-free Railway Backboard GraphQL + tcp-proxy `/ws/exec` and `/ws/files` client over Node 22 `fetch`, `WebSocket`, and `diagnostics_channel` |
| `src/service.ts` | Execution lifecycle, write-ahead provision intents, orphan adoption/destruction, durable log sinks, TERM/KILL cancellation, linked retries, outcome aggregation |
| `src/server.ts` | Authenticated HTTP server exposing REST `/v1/*` and canonical Adapter SPI v1 `/execution/*`, `/sandbox/*`, `/health` |

Runtime dependencies are limited to Node 22 built-ins plus the repository's
existing `ajv` and `ajv-formats`. No `zod`, `railway` SDK, `ws`, or `graphql`
package is required.

## 3. Canonical RunSpec and Profile Binding

1. Every incoming request is scanned recursively before side effects for
   forbidden fields (`command`, `shell`, `argv`, `host_mounts`, `volumes`,
   `docker_socket`, `privileged`, `cap_add`, `public_domains`,
   `registry_credentials`, etc.) and plaintext credentials. Only `secret://`,
   `vault://`, or `env-ref://` references are accepted for secret-bearing fields;
   error diagnostics redact credential patterns and 64-hex strings.
2. `run_spec` is validated against `contracts/v1/run-spec.json` (AJV) and
   normalized to the same wire mapping as Pydantic `RunSpec.canonical_wire_dict()`:
   `event_id`, `context_manifest`, and `authoring_profile` default to `null`;
   `dependencies`, `approved_targets`, and `allowed_paths` default to `[]`;
   `network_isolation` defaults to `"ISOLATED"`; `external_target_approved`
   defaults to `false`.
3. `run_spec_sha256 = "sha256:" + SHA256(canonicalJson(normalizedRunSpec))`.
   Cross-language parity with `qaas.contracts.canonical` is verified against
   `contracts/v1/test-vectors/runspec-v1-vector.json` and by Python SPI tests.
4. The embedded `policy.decision` must be `"allow"`. When `policy_ref` is
   present, it must end in immutable `@v<semver>` equal to `policy.policy_version`
   (unversioned refs such as `@latest` are rejected). `source.instance_id` (if
   set) and `identity` (if set) must match the RunSpec and the broker's
   `BROKER_INSTANCE_ID`.
5. On REST `/v1/executions`, an optional top-level `policy` is validated against
   `PolicyDecision` and must be canonically identical to `run_spec.policy` when
   both are present (`POLICY_REJECTED` otherwise). Supplying top-level `policy`
   without `run_spec.policy` requires `identity.request_sha256` matching the
   canonical RunSpec digest.
6. The signed runner profile's canonical digest and HMAC-SHA256 are verified in
   constant time. `RunSpec.runner_image_digest` must equal the `@sha256:` digest
   of the profile image. Ephemeral dependency images are validated by canonical
   `run-spec.json` (`pinnedImage`).

### PolicyDecision Channel Trust (ADR-009 §7, Issue #35 / F2)

`contracts/v1/common.json#/$defs/PolicyDecision` and Adapter SPI v1
`execution-adapter.json` have `additionalProperties: false` and define **no
signature field** on `PolicyDecision` (unknown fields such as `policy.signature`
or `payload.policy` are rejected with `422`). Until `contracts/**` adds a policy
attestation, the broker enforces a channel-trust boundary:

- **Sole caller:** PRD-003's Temporal worker (`temporal_activities.py`, ADR-008)
  is the only authenticated caller of the broker execution SPI.
- **Authenticated channel:** every route except `GET /healthz` requires
  `Authorization: Bearer <BROKER_SERVICE_TOKEN>` verified in constant time.
  Deployment must bind the broker exclusively to the internal Railway private
  network (no public domain) with mTLS/audience-scoped service identity, and
  scope `BROKER_SERVICE_TOKEN` via `secret://` solely to the Temporal worker and
  broker — never to sandbox VMs or unrelated services.
- **Digest binding:** `run_spec_sha256` (ECMAScript canonical JSON + SHA-256,
  verified against the shared HMAC-SHA256 vector) covers the embedded `policy`
  and `policy_ref`; Temporal always supplies `identity.request_sha256 =
  run_spec_sha256(run_spec)`, which the broker verifies on admission.

### Deterministic Shard Identity

- `shard_key = sha256_digest(canonical_json([run_id, profile_digest, suite_digest, ordinal, total]))`
- `idempotency_key = "idem:" + sha256_hex(canonical_json([instance_id, run_id, attempt, shard_key]))`
- Playwright shards inject `shard_index = ordinal`, `shard_total = total`, and
  `workers` (`--shard=i/N`), and collect both blob ZIP and JSON reports.
- k6 instances split total VUs deterministically (`base + (ordinal <= remainder)`)
  and inject `--segment (i-1)/N:i/N`, collecting `--summary-export` JSON.
- `GET /v1/executions/:id/report` merges Playwright shard stats (missing shards
  force `complete: false, passed: false`) and k6 metrics (summed counts/rates,
  request-weighted `avg`/failure/check rates, worst-case percentiles, threshold
  evaluation) from persisted per-shard `report_data` even after VM destruction.

## 4. VM Hardening and Network Boundary (INV-007, INV-009, INV-010)

1. **Fresh pinned VM:** every shard attempt calls `client.create()` with a
   digest-pinned image, `ISOLATED` by default, bounded CPU/memory, idle timeout,
   and no public domains or registry credentials.
2. **`PRIVATE` narrow approval:** `PRIVATE` requires all of: signed `PRIVATE`
   profile with `allow_private_network: true`, broker `BROKER_ALLOW_PRIVATE_NETWORK=true`,
   non-empty `authorization_ref`, and every `approved_targets` host explicitly
   flagged `allow_private_network: true` in `BROKER_APPROVED_TARGETS_JSON`.
3. **Default-deny destination firewall:** bootstrap resolves each approved DNS
   hostname, refuses to run if any resolved IPv4 falls inside blocked ranges
   (RFC1918, loopback, link-local/metadata, `0.0.0.0/8`, CGNAT `100.64.0.0/10` in
   `ISOLATED` mode), and installs an `nftables` (or `iptables` fallback) `output`
   and `forward` chain with `policy drop`. Only loopback, established/related
   traffic, DNS to the configured public resolver, and exact `(IP, TCP port)`
   tuples are accepted. Denials are logged with prefix `QAAS_EGRESS_DENY:` and
   recorded as `egress_denials` telemetry.
4. **Metadata and provider control APIs (INV-010):** AWS/GCP/Azure/Alibaba
   metadata IPs and hostnames, Railway control hosts (`*.railway.app`,
   `*.railway.com`, `*.rlwy.net`, `backboard.*`, `api.railway.app`, `ssh.*`),
   Kubernetes API defaults, and Docker host gateways are rejected at policy
   admission, sinkholed in `/etc/hosts`, and dropped at the packet filter.
5. **Non-root runner:** `setpriv --reuid=10001 --regid=10001 --clear-groups
   --no-new-privs --bounding-set=-all` executes `env -i` with only allowlisted
   variables (never `RAILWAY_*`, `AWS_*`, `DOCKER_*`, `KUBERNETES_*`). The
   launcher writes `runner-identity`; the wrapper writes `runner-started.json`
   before the command and atomically renames `.result.json.tmp` to
   `/qaas/out/result.json` containing `exit_code`, `uid`, `gid`, `session_name`,
   `started_at`, and `ended_at`. Missing or root (`uid=0`/`gid=0`) identity proof
   classifies the shard `quarantined` (`security_signal`).
6. **Ephemeral credentials (INV-009):** task credentials minted through
   `TaskCredentialBroker` are destination-scoped, expire within 30–3600s, are
   referenced only by `secret://broker/task-credentials/<id>`, and are revoked on
   completion, cancellation, or teardown. No Docker socket or host mount is ever
   attached.
7. **Explicit destruction:** every terminal path attempts `sandbox.destroy()`;
   failures leave `provenance.destroyed = false` so `reconcile()` retries
   destruction and records the orphan metric.

## 5. Execution, Cancellation, and Failure Semantics

- **Idempotent start:** `(instance_id, run_id, idempotency_key, attempt)` maps to
  one `execution_id`. Replaying the same request returns the existing record
  without creating VMs; reusing the key with a different `run_spec_sha256` or
  profile digest returns `409 IDEMPOTENCY_CONFLICT`.
- **Bounded logs:** JSON (`GET /v1/executions/:id/logs`, `POST /execution/logs`)
  and SSE (`Accept: text/event-stream`) support `shard_key`, `after_sequence`,
  and `limit` (1..2000). Streaming callbacks feed a per-shard `LogSink` whose
  promise chain is awaited before terminal classification; any persistence
  failure aborts the command and fails the shard closed (`infrastructure_failed`,
  `STATE_UNAVAILABLE`).
- **Cancellation:** `cancel` persists the request, removes queued shards, aborts
  active execs, sends `TERM`, escalates to `KILL` after `term_grace_seconds`
  (default `BROKER_KILL_GRACE_MS`), revokes task credentials, and destroys the VM.
- **Terminal outcomes:** `passed`, `failed`, `infrastructure_failed`, `cancelled`,
  `quarantined`, `incomplete`. Run precedence is `quarantined` >
  `infrastructure_failed` > `cancelled` > `incomplete` > `failed` > `passed`.
  Missing `result.json` or required artifacts always yield `incomplete`, never
  `passed`.
- **Linked retries (FR-004-11):** `attempt > 1` requires a prior terminal,
  retryable `infrastructure_failed` or `incomplete` execution with identical
  `run_id` and `run_spec_sha256`. When `previous_execution_id` is omitted (as in
  canonical SPI v1), the broker resolves `(instance_id, run_id, idempotency_key,
  attempt - 1)`. Retries create a new `execution_id` and fresh VMs; prior attempt
  logs, artifacts, outcomes, and provenance are immutable.

## 6. HTTP and Adapter SPI v1 Surface

All routes except `GET /healthz` require `Authorization: Bearer <BROKER_SERVICE_TOKEN>`
verified in constant time. Request bodies are capped at 256 KiB.

| Route | Schema / behavior |
|---|---|
| `GET /healthz` | Unauthenticated liveness/readiness summary |
| `GET /health?contract_version=1.1.0` | `healthResult` (`2.x` rejected with 422) |
| `POST /execution/start` | `execution-adapter.json#/properties/start` (`payload`: `run_spec`, `shard_keys` only) -> `operationResult` |
| `POST /execution/status` | `statusRequest` -> `operationResult` |
| `POST /execution/cancel` | `cancelRequest` -> `operationResult` |
| `POST /execution/reconcile` | `reconcileRequest` -> `operationResult` |
| `POST /execution/shards` | `statusRequest` -> `{ execution_id, shards }` |
| `POST /execution/logs?limit=&after_sequence=&shard_key=` | `statusRequest` -> `{ execution_id, logs }` |
| `POST /sandbox/start` | `sandbox-adapter.json#/properties/start`; admitted only when matching an existing policy-checked execution |
| `POST /sandbox/status`, `/sandbox/cancel`, `/sandbox/reconcile` | Sandbox SPI lifecycle bound to the same identity |
| `POST /v1/executions` | Broker REST start (supports explicit `shards[]` parameters and `runner_profile` selector) |
| `POST /v1/compile` | Dry-run compile; returns digests, shard keys, argv, and egress hash without side effects |
| `GET /v1/executions/:id`, `/shards`, `/logs`, `/report` | Rich execution, shard lineage, bounded logs, merged workload report |
| `POST /v1/executions/:id/cancel` | Broker REST cancel (`instance_id`, `reason`, `term_grace_seconds`) |
| `POST /v1/reconcile` | Instance-wide or single-execution reconciliation + orphan sweep |
| `GET /v1/profiles`, `/v1/metrics` | Public profile metadata (no secrets) and execution/orphan/quota metrics |
| `GET /v1/debug/sandboxes` | Fake-mode only (`404` in Railway/production mode) |

## 7. Configuration and Fail-Closed Startup

| Variable | Railway / production (`NODE_ENV=production`) | Fake / local test (`BROKER_RAILWAY_MODE=fake`, non-production) |
|---|---|---|
| `BROKER_INSTANCE_ID` | Required UUID or ULID | Required UUID or ULID |
| `BROKER_SERVICE_TOKEN` | Required (24..512 chars) | Required (24..512 chars) |
| `BROKER_RAILWAY_MODE` | `railway` (default); `fake` forbidden | `fake` |
| `RAILWAY_TOKEN` / `RAILWAY_API_TOKEN` | Required scoped token | Unused |
| `RAILWAY_ENVIRONMENT_ID` | Required with bearer `RAILWAY_API_TOKEN` | Unused |
| `BROKER_SIGNING_KEYS_PATH` | **Required**; missing, unreadable, empty, `test_only`, or synthetic keys/IDs fail startup | Defaults to `test/fixtures/signing-keys.synthetic.json` |
| `BROKER_ALLOW_SYNTHETIC_TEST_KEYS` | `true` is **forbidden** | Defaults `true` in fake mode only |
| `BROKER_PROFILE_DIR` | Defaults to `profiles/runners/v1` (provision signed profiles at deploy) | Defaults to `test/fixtures/profiles` |
| `BROKER_STATE_PATH` | **Required**; must be on a dedicated persistent block mount, no symlinks | Optional; `FileStateStore` when set |
| `BROKER_STATE_REQUIRE_MOUNT` | `false` is **forbidden** (always enforced) | Default `false`; `true` enables strict mount checks |
| `BROKER_APPROVED_TARGETS_JSON` | **Required**; must parse to a non-empty array of 1..64 targets (unset, blank, or `[]` fails startup with `VALIDATION_FAILED`) | Optional; defaults to `[]` when unset or `[]` |
| `RAILWAY_SANDBOX_CAP`, `BROKER_CAP_HEADROOM` | Headroom `>= 1`; effective limit `< cap` | Defaults `50` / `2` |
| `BROKER_MAX_CONCURRENCY`, `BROKER_MAX_INSTANCE_CONCURRENCY`, `BROKER_MAX_SOURCE_CONCURRENCY` | Defaults `8` / `8` / `4` | Defaults `8` / `8` / `4` |
| `BROKER_MAX_BROWSERS`, `BROKER_MAX_LOAD_GENERATORS`, `BROKER_MAX_FUZZERS`, `BROKER_MAX_TARGET_CONCURRENCY` | Defaults `8` / `4` / `2` / `16` | Same |
| `BROKER_DNS_RESOLVER` | Public IPv4 resolver (default `1.1.1.1`) | Same |
| `BROKER_AGENT_AUTHORING` | `true` is **forbidden** in M0/M1 | `true` is **forbidden** |
| `BROKER_FAKE_SCENARIOS_JSON` | Ignored | Optional deterministic scenario queue |

The `Dockerfile` pins `node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070`
for both stages, runs the TypeScript test suite and `verify_runspec_vector.mjs`
in the build stage, installs production dependencies only in the runtime stage,
and asserts at build time that no `*synthetic*` or `*test-only*` file exists in
`/app`.

## 8. Verification and Remaining Gates

- `npm run --workspace services/sandbox-broker typecheck`
- `npm run --workspace services/sandbox-broker test` (33 offline tests)
- `TOKIO_WORKER_THREADS=2 uv run pytest tests/unit/execution --no-cov --at-report=docs/release/at-004-report.json`
  (27 Python SPI/startup/interop tests; `at-004-report.json` contains only
  AT-004-01..05)
- Local Docker build verified: runtime image contains zero synthetic keys or
  profiles and exits `1` at startup in `railway` mode without a production keyring.

**Not yet performed (hard-gated):** no live Railway API calls or `coglabs`
resource operations were executed. Live VM qualification (spike #16), Temporal
activity wiring (PRD-003), PRD-002 IaC env/volume wiring (`BROKER_SIGNING_KEYS_PATH`,
`BROKER_STATE_PATH`, production profile provisioning), and independent
QA/security review remain required before unreviewed execution is enabled.
