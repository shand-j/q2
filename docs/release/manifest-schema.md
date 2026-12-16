# M1 Release Manifest Schema

Schema version: `1.0.0`. Owner: Acceptance Harness & Release Manifest tooling
(`scripts/release/build_release_manifest.py`).

The M1 release manifest is the canonical, machine-readable record of M1 exit
evidence defined in `docs/release/m1-readiness.md` §6. It is emitted at
release time and verified offline with `--check`. The manifest is **canonical
JSON**: UTF-8, sorted keys, 2-space indent, trailing newline, no timestamps.
Byte-identical inputs always produce a byte-identical manifest, so a recorded
SHA-256 of the manifest file itself is meaningful.

## Tools

- `scripts/release/aggregate_at_reports.py` — merges every
  `docs/release/at-*-report.json` (pytest `--at-report` plugin output) into one
  combined `at-all-report.json` and gates on the 24 required M1 ATs.
- `scripts/release/build_release_manifest.py` — builds the manifest
  (`--check` verifies one).

## Build (release-time example)

```bash
# 1. Produce the per-PRD AT reports on the release commit, then aggregate.
uv run pytest --at-report=docs/release/at-001-report.json -q
uv run python scripts/release/aggregate_at_reports.py

# 2. Run the quality gates, capturing each exit code.
uv run ruff check .                                          # rc=$?
uv run ruff format --check .                                 # rc=$?
uv run mypy                                                  # rc=$?
uv run pytest --cov=qaas --cov-fail-under=80 -q              # rc=$?
uv run python -m qaas.contracts.bundle                       # rc=$?
uv run python scripts/contracts/generate_contract_types.py --check  # rc=$?
uv run python scripts/contracts/check_contract_compat.py     # rc=$?
uv run python scripts/contracts/validate_fixtures.py         # rc=$?
uv run python scripts/ofs/validate_ofs.py                    # rc=$?
npm test                                                     # rc=$?
uv run python scripts/delivery/validate_backlog.py --offline # rc=$?

# 3. Build the manifest. Note: the default --output lives inside the repo,
#    which dirties the tree. For pre-commit verification build outside the
#    repo (as here); the final release manifest must be committed before
#    --check is run (see "Tree cleanliness" below).
uv run python scripts/release/build_release_manifest.py \
  --gate ruff-check=0 --gate ruff-format=0 --gate mypy=0 \
  --gate pytest-cov=0 --gate bundle=0 --gate codegen-check=0 \
  --gate contract-compat=0 --gate validate-fixtures=0 \
  --gate validate-ofs=0 --gate npm-test=0 --gate backlog=0 \
  --attest agents_models_disabled=confirmed \
  --attest no_legacy_q_agent_import=confirmed \
  --attest website_unchanged_and_healthy=confirmed \
  --at-all-report docs/release/at-all-report.json \
  --output /tmp/m1-release-manifest.json
```

### Tree cleanliness and verification ordering

The manifest records `source_identity.git.tree_clean` (`git status
--porcelain` empty at build time), and `--check` compares the recorded value
against the tree it runs in. The default `--output
docs/release/m1-release-manifest.json` is untracked, so building with the
default immediately dirties the tree: a build → `--check` sequence against
the same worktree fails with
`[FAIL] source_identity.git.tree_clean: recorded True != actual False`.
Two supported flows:

- **Pre-commit verification:** build to a path outside the repository (e.g.
  `--output /tmp/m1-release-manifest.json`) and `--check` that file against
  the clean tree.
- **Release artifact:** build with the default in-repo output, `git add
  docs/release/m1-release-manifest.json && git commit` so the tree is clean,
  then run `--check` against the committed manifest.

## Manifest fields

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | string | Manifest schema version (`1.0.0`). |
| `generated_by` | string | Builder script path. |
| `release` | string | Release name (`M1`). |
| `status` | string | `unsigned` until a detached signature is attached at release time. |
| `source_identity.git.commit` | string | `git rev-parse HEAD` at build time. |
| `source_identity.git.tree` | string | `git rev-parse HEAD^{tree}` (digest of the committed tree). |
| `source_identity.git.tree_clean` | bool | `git status --porcelain` empty at build time. |
| `source_identity.prd_bundle.yaml_sha256` | string | SHA-256 of `prd/Agentic-QE-PRDs.yaml`. |
| `source_identity.prd_bundle.json_sha256` | string | SHA-256 of `prd/Agentic-QE-PRDs.json`. |
| `source_identity.prd_bundle.version` | string \| null | PRD bundle version (e.g. `1.1.0`). |
| `source_identity.contracts.schemas_sha256` | object | SHA-256 of every top-level `contracts/v1/*.json` schema, keyed by repo-relative path. |
| `source_identity.contracts.runspec_vector_sha256` | string | SHA-256 of `contracts/v1/test-vectors/runspec-v1-vector.json` (RunSpec canonicalization/HMAC vector). |
| `source_identity.ofs.provenance_path` / `provenance_sha256` | string | OFS v0.2.0 upstream provenance file and digest. |
| `acceptance_evidence` | object | See below. |
| `quality_gates` | object | Map of gate name → `{exit_code, status}` from `--gate name=exitcode`. |
| `live_qualification` | object | See below. |
| `safety_attestations` | object | Map from `--attest key=value`, plus the signature attestation below. |
| `review_provenance` | object | See below. |
| `signature` | object | Detached signature block; see below. |

### `acceptance_evidence`

- `--at-all-report PATH` attached: `{"status": "attached",
  "aggregated_report": {"path", "sha256"}}`.
- Not attached: `{"status": "blocked", "aggregated_report": null, "reason": ...}`.
  Blocked means the input does not exist yet; it is never fabricated.

### `live_qualification`

- `--live-evidence name=path` (repeatable) attaches digested live reports
  (SPIKE-01..12 live report, export/restore rehearsal, lifecycle report,
  zero-orphan inventory reconciliation, cost summary).
- Without flags: `{"status": "blocked", "reports": {}, "reason": ...}`.
  Live qualification is currently blocked and is recorded as blocked.

### `safety_attestations`

Key/value pairs supplied via `--attest`. The builder always adds
`release_signature: "blocked: no release key provisioned"` (see below).
Release owners also attest, per m1-readiness §6.5: `agents_models_disabled`,
`no_legacy_q_agent_import`, `website_unchanged_and_healthy`.

### `review_provenance`

- `--review-provenance PATH` attaches parsed provenance JSON plus its digest.
- Without the flag: `{"status": "blocked", "pull_requests": null, "reason": ...}`
  — the release owner assembles per-PR provenance (head SHA, independent
  QA/security approval, Lead review of head + `main` integration, green
  required CI, complete Copilot review disposition) at release time.

### `signature`

```json
{"algorithm": null, "detached_signature": null,
 "public_key_ref": null, "transparency_log_entry": null}
```

Signing key material is not provisioned. The manifest is emitted unsigned with
a `blocked: no release key provisioned` attestation in `safety_attestations`.
The signature hook for release time (choose one and record it in
`governance/` before signing):

- **Sigstore/cosign (recommended):** `cosign sign-blob
  docs/release/m1-release-manifest.json --bundle m1-release-manifest.cosign.bundle`,
  then record the bundle path and Rekor log index in `signature` and verify
  with `cosign verify-blob ... --bundle ... --certificate-identity ...`.
- **Project release key:** generate a dedicated offline key pair, record the
  public key or its fingerprint in `governance/` (e.g. a new
  `governance/release-keys.yaml` entry), sign with `openssl dgst -sha256 -sign`,
  and store the detached signature next to the manifest. Set `algorithm` to
  the signature scheme (e.g. `ed25519`, `rsa-pss-sha256`) and `public_key_ref`
  to the governance path.

## AT aggregation and partial-run behavior

`aggregate_at_reports.py` reads every `at-*-report.json` in `docs/release/`
(excluding the combined `at-all-report.json`), validates the plugin report
shape, and merges all `cases` keyed by nodeid across reports in sorted
filename order. When the same nodeid appears with different outcomes, the
lexicographically later source wins and the conflict is recorded in
`conflicts` (both outcomes kept). Per-AT status is recomputed from merged
cases: `failed` if any case failed, else `passed` if any passed, else
`skipped`; a required AT with no cases is `missing`.

The required M1 IDs are derived at runtime from
`prd/Agentic-QE-PRDs.yaml` — every `acceptance_tests[].id` of the PRDs in
milestones M0 and M1 (currently `AT-001-01..AT-001-05`,
`AT-002-01..AT-002-04`, `AT-003-01..AT-003-05`, `AT-004-01..AT-004-05`,
`AT-005-01..AT-005-05`, 24 total) — and are always listed in
`acceptance_tests`; AT IDs outside the derived set are reported under
`extra_acceptance_tests`.

Exit codes:

- `0` — every required AT is present and passed.
- `1` — at least one required AT is `missing` or `failed` (the combined
  report is still written). **Partial runs** (e.g. only the at-001 and at-002
  reports present while at-003..at-005 reports are produced by other
  workstreams) exit `1` with the absent ATs recorded as `missing` in
  `missing_required_at_ids`. Use `--allow-partial` to write the same report
  and exit `0` for release-prep scripting; the recorded `status` stays
  `failed`/`partial` so unmet acceptance is visible in the artifact itself.
- `2` — input error: unreadable/missing/malformed PRD bundle (required IDs
  are derived from it and fail closed), no reports found, unreadable JSON, or
  malformed report structure.

## Offline verification (`--check`)

```bash
uv run python scripts/release/build_release_manifest.py \
  --check docs/release/m1-release-manifest.json
```

Recomputes every recorded SHA-256 (PRD bundle, contracts schemas, RunSpec
vector, OFS provenance, attached AT report, live evidence, review provenance)
against the current worktree, verifies `git commit` / `tree` /
`tree_clean` match the current repository state, requires canonical JSON form
and schema version, and fails if any recorded gate has `exit_code != 0`.
A null signature is accepted only when the blocked attestation is present.
Because `tree_clean` is verified, `--check` only passes when the manifest
lives in a tree as clean as the one it was built in — build outside the repo
for pre-commit verification, or commit the in-repo default output before
checking (see "Tree cleanliness and verification ordering" above).
Exit `0` = verified; `1` = one or more problems printed to stderr.
