# QaaS Shared Contracts v1

**Contract release:** `1.1.0` (major `1`, Railway-first)  
**Dialect:** JSON Schema Draft 2020-12

## Contracts

| Contract | File | Purpose |
|---|---|---|
| `InstanceConfig` | `instance-config.json` | Versioned deployment values and policy for one independent Railway-first engagement instance |
| `EventEnvelope` | `event-envelope.json` | Accepted source event and normalized factory intent |
| `ContextBundle` | `context-bundle.json` | Bounded, revision-pinned source and curated knowledge supplied to a worker |
| `RunSpec` | `run-spec.json` | Immutable execution request and resource/security envelope |
| `EvidenceBundle` | `evidence-bundle.json` | Integrity-protected index of execution results and sandbox provenance |
| `Proposal` | `proposal.json` | Reviewable patch, finding, or recommendation linked to evidence and uncertainty |
| `KnowledgeRecord` | `knowledge-record.json` | Internal instance-local knowledge schema used by ContextBundles |

Shared scalar and enum definitions live in `common.json`. The OFS `x-qaas` extension schema lives at `../x-qaas/v1/extension.json`, and adapter specifications live at `../adapter-spi/v1/`.

## Railway-First Semantics (v1.1.0)

- `InstanceConfig.hosting` uses `provider: "railway"` with `workspace`, `project`, `environment`, `region`, and `stage`. Legacy `cluster_or_namespace` and `node_pools` remain optional/deprecated solely so v1.0.0 payloads remain wire-readable; cross-field validation requires the Railway fields whenever `provider == "railway"`.
- `InstanceConfig.resource_inventory` covers `service`, `database`, `bucket`, `volume`, `variable`, `domain`, `token`, `schedule`, `sandbox`, `checkpoint`, `deployment`, and `identity` resources.
- `RunSpec` is the **single canonical v1 contract** shared by Python and the Node.js 22 sandbox broker (see `../../docs/architecture/runspec-v1.md`):
  - `environment.class`: `ephemeral-nonprod`, `instance-local-integration`, `ephemeral`, `staging`, `synthetic` (`production` rejected per INV-014).
  - `environment.data_class`: restricted to `synthetic` or `internal` in M0/M1 in both JSON Schema (`RunDataClassification`) and Pydantic.
  - `environment.egress_policy_ref` is canonical; `egress_policy` is a deprecated alias that must match when both are present.
  - `source.suite_digest` optionally pins the test suite digest; `environment.dependencies` must use pinned `{name, image}` objects.
  - `resources` accepts canonical keys (`deadline_seconds`, `max_repair_iterations`, `model_budget_usd`, `max_concurrent_shards`) and PRD-004 aliases (`deadline`, `repair_limit`, `model_budget`, `shard_limit`) with equality checks when both keys are explicitly supplied.
  - `environment.approved_targets` entries must be valid URIs; non-empty `approved_targets` requires `authorization_ref`. Cloud metadata and provider control API hosts are rejected in egress destinations and approved targets.
  - Numbers in `run_spec_sha256` use ECMAScript `JSON.stringify` shortest round-trip formatting, verified by fractional-float vectors in `test-vectors/runspec-v1-vector.json`.
  - `policy_ref` + embedded `policy` (`PolicyDecision`) carry deterministic policy authorization; `policy_ref` `@v<semver>` must equal `policy.policy_version`, and an `allow` snapshot is required before broker execution.
  - `write_scope.type` supports `none`, `report_only`, `issue_only`, `pull_request_only`, `test_paths`, and `branch` (proposal-only, never direct production deploys).
- Shared golden RunSpec: `examples/run-spec.json` (byte-identical to `tests/fixtures/contracts/valid/run-spec.json`), bound to signed `unit-python@1.0.0` and `netpol-unit-python-v1`.
- Shared canonicalization / SHA-256 / HMAC-SHA256 / shard-key vector: `test-vectors/runspec-v1-vector.json`, verified in Python (`qaas.contracts.canonical`) and Node 22 (`scripts/contracts/verify_runspec_vector.mjs`).
- `EvidenceBundle.environment` records `sandbox_vm_id`, `image_digest`, `region`, `resource_size`, and `network_mode`.
- `feature_flags.agent_authoring` defaults to `false`; `inference_profile.fallback_policy` is `fail_closed`; `network_policy.default_deny`, `deny_metadata`, and `deny_provider_control_apis` are `true`.
- Runner images must be pinned as `name@sha256:<64 lowercase hex>`; mutable tags such as `:latest` are rejected.

## Evolution Rules

Additive optional fields and enum widening are permitted within major `1`. Removing or renaming properties, adding required properties, narrowing enums, or changing types requires a new major directory (`contracts/v2/`) and a migration record in `prd/CHANGELOG.md`.

Run `uv run python scripts/contracts/check_contract_compat.py` to verify compatibility against `tests/fixtures/contracts/previous-bundle/`, and `uv run python scripts/contracts/generate_contract_types.py --check` to verify deterministic Python/TypeScript codegen.
