# Canonical RunSpec v1 and Cross-Language Binding

**Status:** Accepted in PRD-001 (bundle v1.1.0)  
**Schema:** `contracts/v1/run-spec.json`  
**Pydantic:** `qaas.contracts.models.RunSpec`  
**Golden fixture:** `contracts/v1/examples/run-spec.json` (byte-identical to `tests/fixtures/contracts/valid/run-spec.json`)  
**Shared vector:** `contracts/v1/test-vectors/runspec-v1-vector.json`

## Why Unification Was Required

PRD-001 (`/root/q-agent@52581ff`) and PRD-004 (`/root/worktrees/prd-004-sandbox-broker`)
had diverged on RunSpec:

| Concern | PRD-001 candidate | PRD-004 broker | Canonical RunSpec v1 decision |
|---|---|---|---|
| Policy authorization | No `policy` field | Optional `policy` in Zod, **required** by `policy.ts` (`POLICY_REJECTED` if absent) | Optional `policy_ref` + embedded `policy` snapshot (`decision: "allow"`, `policy_version`, `checked_by`, `checked_at`). Required before broker admission; `policy_ref` `@v<semver>` must equal `policy.policy_version`. |
| `environment.class` | `ephemeral-nonprod`, `instance-local-integration` | Adds `ephemeral`, `staging`, `synthetic`, `production`; rejects `production` in `policy.ts` | `ephemeral-nonprod`, `instance-local-integration`, `ephemeral`, `staging`, `synthetic`. `production` excluded (INV-014 + broker policy). |
| `environment.data_class` | JSON Schema allowed all 5; Pydantic allowed only `synthetic`/`internal` | Zod allowed all 5 | **M0/M1 restricted to `synthetic` and `internal`** in both JSON Schema (`RunDataClassification`) and Pydantic. No M0/M1 PRD requires broader classes in RunSpecs. |
| Egress reference | `egress_policy_ref` required | `egress_policy` or `egress_policy_ref` | `egress_policy_ref` canonical (matches `InstanceConfig` and OFS `x-qaas`). `egress_policy` accepted as deprecated alias; must be equal if both set. |
| Source | 40-hex `revision`; no `suite_digest` | 40- or 64-hex `revision`; optional `suite_digest` | 40-hex Git commit `revision` (matches `ContextBundle` and OFS `pinnedCommitSha`); optional `suite_digest` (`sha256:`) for deterministic shard keys. |
| Dependencies | Pinned `{name, image}` | `string` or `{name, image}` (unpinned string allowed by Zod) | Pinned `{name, image}` (`@sha256:...`) only, per `FR-004-03`. |
| Targets | Not modeled | `approved_targets`, `external_target_approved`, `authorization_ref` | Explicit fields; entries must be valid URIs (enforced by JSON Schema `format: "uri"` + Pydantic `UriString`); non-empty `approved_targets` or `external_target_approved: true` requires non-empty `authorization_ref`; cloud metadata and provider control API hosts are forbidden. |
| Resources | 4 canonical keys required | Canonical or alias keys (`deadline`, `repair_limit`, `model_budget`, `shard_limit`) | Canonical keys plus optional aliases; at least one deadline and one shard limit required; alias must equal canonical value **only when both keys are explicitly provided** (`model_fields_set`). Strict JSON integers (booleans/strings rejected). |
| `write_scope.type` | `none`, `report_only`, `issue_only`, `pull_request_only` | Adds `test_paths`, `branch` | All 6 accepted for proposal-only writes; repository-relative `allowed_paths` required for `pull_request_only`, `test_paths`, `branch`. Never production deploys. |
| Golden image/profile | `unit-pytest` + `sha256:aaaa...` | `unit-python` + `sha256:ef56...` | Unified on PRD-004's signed `unit-python@1.0.0` (`sha256:588625cb...`), image digest `sha256:ef56ae98...`, and `netpol-unit-python-v1`. |

## Canonicalization, Digest, and HMAC Rule

Both Python (`qaas.contracts.canonical`) and Node.js 22
(`services/sandbox-broker/src/canonical.ts`, verified by
`scripts/contracts/verify_runspec_vector.mjs`) use the same rules:

1. **Wire normalization:** Apply schema defaults (`event_id: null`,
   `context_manifest: null`, `authoring_profile: null`, `dependencies: []`,
   `network_isolation: "ISOLATED"`, `approved_targets: []`,
   `external_target_approved: false`, `allowed_paths: []`). Omit unset optional
   fields (JavaScript `undefined`). Preserve explicit `null`. Raw dicts passed to
   `run_spec_sha256` are validated and normalized through `RunSpec` first.
2. **Canonical JSON:** Recursively sort object keys by UTF-16 code unit, no
   insignificant whitespace, UTF-8 encoding, non-finite numbers and cycles rejected.
   Numbers use **ECMAScript `Number::toString` shortest round-trip formatting**:
   integers without `.0`, `-0` → `0`, fixed notation for `1e-6 <= |x| < 1e21`
   (`0.000001`, `0.00001`, `100000000000000000000`), exponential notation otherwise
   with no leading zero in the exponent (`1e-7`, `1e+21`).
3. **`run_spec_sha256`:** `"sha256:" + SHA256(canonical_json(run_spec))`. Binds
   `EvidenceBundle.run_spec_sha256` and broker execution identity to the exact RunSpec.
4. **HMAC-SHA256:** `HMAC_SHA256(key=bytes.fromhex(secret_hex), msg=utf8(canonical_json))`
   encoded as lowercase hex, verified in constant time. The committed key in
   `runspec-v1-vector.json` is a **synthetic test-only vector key** (`test_only: true`),
   never valid for production signing.
5. **Shard identity:**
   - `shard_key = sha256_digest(canonical_json([run_id, profile_digest, suite_digest, ordinal, total]))`
   - `idempotency_key = "idem:" + sha256_hex(canonical_json([instance_id, run_id, attempt, shard_key]))`

## Verification

```bash
uv run python scripts/contracts/generate_runspec_vector.py --check
uv run pytest tests/unit/contracts/test_runspec_unification.py tests/unit/contracts/test_qa_review_regressions.py
npm test
```
