# M1 Release Manifest Schema

Schema version: `1.0.0`. Owner: Acceptance Harness & Release Manifest tooling
(`scripts/release/build_release_manifest.py`).

The M1 release manifest is the canonical, machine-readable record of M1 exit
evidence defined in `docs/release/m1-readiness.md` §6. It is emitted at
release time and verified offline with `--check`. The manifest is **canonical
JSON**: UTF-8, sorted keys, 2-space indent, LF (`\n`) newlines, trailing
newline, no timestamps, and strict RFC 8259 values (no `NaN`, `Infinity`,
`-Infinity`, float overflows such as `1e400`, or duplicate object keys).
`--check` compares raw file bytes against the canonical rendering without
universal-newline translation, so CRLF-converted files are rejected.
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
# 1. Produce the per-PRD AT reports on the release commit (scoped to each
#    PRD's tests so foreign AT IDs do not leak into at-NNN-report.json), then
#    aggregate. An unscoped full-suite run into at-001-report.json sweeps in
#    AT-002-* and later IDs; aggregate_at_reports.py still merges them but
#    emits stderr WARNINGs and records them in scope_warnings.
#    Pass --no-cov on these subset runs: pyproject.toml enforces a repo-wide
#    80% coverage floor by default, which a single-PRD subset cannot meet
#    (coverage is gated on the full suite in step 2).
uv run pytest tests/unit/contracts tests/unit/ofs --no-cov --at-report=docs/release/at-001-report.json -q
uv run pytest tests/unit/deployment --no-cov --at-report=docs/release/at-002-report.json -q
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

- **Pre-commit verification:** build to an output path outside the repository
  (e.g. `--output /tmp/m1-release-manifest.json`) and `--check` that file
  against the clean tree.
- **Release artifact:** build with the default in-repo output, `git add
  docs/release/m1-release-manifest.json && git commit` so the tree is clean,
  then run `--check` against the committed manifest.

**Evidence inputs are repo-confined:** `--at-all-report`, `--live-evidence`,
and `--review-provenance` must resolve inside `--repo-root` (absolute paths
inside the root are accepted and recorded relative to it; `../` escapes and
symlinks pointing outside the root are rejected with exit `2`). The manifest
records repo-relative POSIX paths, and `--check` rejects any recorded path
that is absolute, contains `..`, uses backslashes, or resolves (via symlink)
outside `--repo-root` (exit `1`). Only operator CLI output/check paths
(`--output`, `--check`, `--reports-dir`, `--bundle`) may point outside the
repository.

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
| `source_identity.ofs.provenance_path` / `provenance_sha256` | string | OFS v0.2.0 upstream provenance file and digest. `provenance_path` is pinned to `templates/ofs/v0.2.0/upstream/PROVENANCE.json`; `--check` rejects any other path and always hashes that pinned file. |
| `acceptance_evidence` | object | See below. |
| `quality_gates` | object | Non-empty map of gate name → `{exit_code, status}` from `--gate name=exitcode`. `--check` requires at least one gate, an integer `exit_code` of `0` (booleans such as `false` are rejected), and `status: "passed"` on every gate. |
| `live_qualification` | object | See below. |
| `safety_attestations` | object | Map from `--attest key=value`, plus the signature attestation below. |
| `review_provenance` | object | See below. |
| `signature` | object | Detached signature block; see below. |

### `acceptance_evidence`

`status` must be `"attached"` or `"blocked"`; any other or missing status fails
`--check` (exit `1`).

- `--at-all-report PATH` attached: `{"status": "attached",
  "aggregated_report": {"path", "sha256"}}`. Both build and `--check` require
  the repo-confined file to be a strict-JSON aggregated report with
  `status == "passed"`, `missing_required_at_ids == []`, `unhealthy_sources
  == []`, and `summary` counts `required_total > 0`, `passed == required_total`,
  and `failed == skipped == missing == unhealthy_sources == 0` (strict
  integers). Reports emitted by `aggregate_at_reports.py` also record
  `summary.incomplete` and `incomplete_required_at_ids`; when present, both
  must be empty/zero (`summary.incomplete` strict integer `0` — already implied
  by `passed == required_total`). A partial/failed report written via
  `--allow-partial` cannot be attached as passing release acceptance evidence
  (build exits `2`; a manifest pointing at one fails `--check` with exit `1`).
- Not attached: `{"status": "blocked", "aggregated_report": null, "reason": ...}`.
  Blocked means the input does not exist yet; it is never fabricated, and
  `--check` requires `aggregated_report` to be `null`.

### `live_qualification`

`status` must be `"attached"` or `"blocked"`.

- `--live-evidence name=path` (repeatable) attaches digested repo-confined live
  reports (SPIKE-01..12 live report, export/restore rehearsal, lifecycle
  report, zero-orphan inventory reconciliation, cost summary). `--check`
  requires a non-empty `reports` map when `status` is `"attached"`.
- Without flags: `{"status": "blocked", "reports": {}, "reason": ...}`.
  Live qualification is currently blocked and is recorded as blocked;
  `--check` requires `reports` to be empty when `status` is `"blocked"`.

### `safety_attestations`

Key/value pairs supplied via `--attest`. The builder always adds
`release_signature: "blocked: no release key provisioned"` (see below).
Release owners also attest, per m1-readiness §6.5: `agents_models_disabled`,
`no_legacy_q_agent_import`, `website_unchanged_and_healthy`.

### `review_provenance`

`status` must be `"attached"` or `"blocked"`.

- `--review-provenance PATH` attaches a parsed provenance JSON object
  (`{"pull_requests": [{...}, ...]}` with a non-empty list of non-empty PR
  entry objects) plus its repo-relative path and digest. Non-object,
  non-finite, duplicate-key, or empty/hollow (`{}`, `{"pull_requests": []}`)
  inputs are rejected at build time with exit `2`. When `status` is
  `"attached"`, `--check` re-verifies the repo-confined file digest, requires
  the embedded `pull_requests` object to equal the parsed file content, and
  re-validates non-empty PR entries (exit `1` on any mismatch).
- Without the flag: `{"status": "blocked", "pull_requests": null, "reason": ...}`
  — `--check` requires `pull_requests` to be `null` and `path`/`sha256` to be
  absent when `status` is `"blocked"`. The release owner assembles per-PR
  provenance on each PR's exact head SHA
  at release time, per issue #40: independent developer peer review,
  independent QA review (including security review where applicable),
  Technical Lead review of head + `main` integration, all required checks
  green, every finding fixed or explicitly rebutted and dispositioned, and
  fresh re-review after any material head change. Copilot is retired under #40
  and is never requested or required for merge or release-manifest provenance.

### `signature`

```json
{"algorithm": null, "detached_signature": null,
 "public_key_ref": null, "transparency_log_entry": null}
```

Signing key material is not provisioned. The manifest is emitted with
`status: "unsigned"` and a `blocked: no release key provisioned` attestation in
`safety_attestations`. `--check` requires `status` to be `"unsigned"` and the
`signature` object to contain **exactly** those four keys (missing or extra
keys fail with exit `1`) while offline signature verification is unimplemented.

**Fail-closed until offline verification exists:** offline signature
verification is not yet implemented in `build_release_manifest.py`. Until it
is, `--check` fails closed (exit `1`) if **any** of `algorithm`,
`detached_signature`, `public_key_ref`, or `transparency_log_entry` is
non-null (`[FAIL] non-null signature block present (...) but no release
verification key is provisioned`). The `Signature:` line printed by `--check`
is derived from the manifest itself: `unsigned (blocked: no release key
provisioned)` only when all four fields are present and null **and**
`safety_attestations.release_signature` equals `blocked: no release key
provisioned`; `invalid (unattested: ...)` when the four fields are null but
that blocked attestation is missing or invalid (which also fails `--check`
without printing a misleading `Signature: unsigned` label above `CHECK FAILED`);
`unverified (non-null ...)` when any signature field is populated; and
`invalid (missing required fields: ...)` / `invalid (unrecognized fields: ...)`
/ `invalid (signature block is not a JSON object)` when the block is
structurally invalid. Never treat a manifest carrying unverified signature
fields as signed.

The signature hook for release time (choose one, implement offline
verification in `--check`, and record it in `governance/` before signing):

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
highest-severity outcome wins regardless of filename order (`failed` >
`passed` > `skipped`), so a later `passed` can never mask an earlier `failed`;
every conflict is recorded in `conflicts` (`kept` and `discarded` outcomes and
sources). Per-AT status is recomputed deterministically from merged cases:
`missing` if no cases are present (absent or `cases: []`, listed in
`missing_required_at_ids`), `failed` if any case failed, `incomplete` if at
least one case passed and at least one was skipped with no failures (listed in
`incomplete_required_at_ids` and counted in `summary.incomplete`), `passed` if
every case passed, and `skipped` if every case was skipped. Partial skips fail
closed: an `incomplete` required AT never aggregates as `passed`. Entry `at_id`
values must full-match `\AAT-[0-9]{3}-[0-9]{2}\Z` (a trailing newline such as
`"AT-001-01\n"` is rejected) and be unique within a report; case `nodeid` values must be
non-empty strings and case `outcome` values must be strings in
`{passed, failed, skipped}`. Reports are parsed as strict RFC 8259 JSON:
`NaN`/`Infinity`/float overflows and duplicate JSON object keys are rejected
with exit `2` rather than silently last-winning.

`pytest --at-report` records every `@pytest.mark.at` marker executed in the
session regardless of the output filename. Each numbered `at-NNN-report.json`
should therefore be generated from that PRD's scoped test selection. The
aggregator still merges cross-report nodeids, but prints `WARNING:` lines to
stderr and records them in the combined report's `scope_warnings` array when:

- a numbered `at-NNN-report.json` contains AT IDs outside `AT-NNN-*` (e.g.
  `AT-002-01` inside `at-001-report.json`);
- a report uses a non-standard filename (anything matching `at-*-report.json`
  other than `at-NNN-report.json`, such as `at-1-report.json`,
  `at-001-copy-report.json`, or `at-full-report.json`); or
- required `AT-NNN-*` IDs are supplied by other files while
  `at-NNN-report.json` itself is absent.

These warnings do not change the merge or exit status, but keep polluted or
non-standard per-PRD evidence visible.

Source session health is gated in addition to per-case outcomes. A source
report is recorded in `unhealthy_sources` (with `exit_status`, `status`,
`invalid_ids`, and `issues`) and forces `status: "failed"` (exit `1` unless
`--allow-partial`) when `exit_status != 0`, `status != "passed"`, or
`summary.invalid_ids` is non-empty — even if all 24 required ATs have passed
cases.

The required M1 IDs are derived at runtime from
`prd/Agentic-QE-PRDs.yaml` — every `acceptance_tests[].id` of the PRDs in
milestones M0 and M1 (currently `AT-001-01..AT-001-05`,
`AT-002-01..AT-002-04`, `AT-003-01..AT-003-05`, `AT-004-01..AT-004-05`,
`AT-005-01..AT-005-05`, 24 total). Both `M0` and `M1` must be present in
`milestones` with non-empty `prds` lists; a bundle missing either milestone or
declaring duplicate AT IDs across the release scope fails closed. Required IDs
are always listed in `acceptance_tests`; well-formed AT IDs outside the derived
set are reported under `extra_acceptance_tests`.

Exit codes:

- `0` — every required AT is present and passed, and every source session is
  healthy.
- `1` — at least one required AT is `missing`, `failed`, `skipped`, or
  `incomplete` (partially skipped), or at least one source session is
  unhealthy (`exit_status != 0`, `status != "passed"`, or non-empty
  `summary.invalid_ids`); the combined report is still written. **Partial
  runs** (e.g. only the at-001 and at-002 reports present while at-003..at-005
  reports are produced by other workstreams) exit `1` with the absent ATs
  recorded as `missing` in `missing_required_at_ids`. Use `--allow-partial` to
  write the same report and exit `0` for release-prep scripting; the recorded
  `status` stays `failed` (any `failed`/`missing` required AT or unhealthy
  source) or `partial` (only `skipped`/`incomplete` required ATs) so unmet
  acceptance is visible in the artifact itself.
- `2` — input error: unreadable/missing/malformed PRD bundle (required IDs
  are derived from it and fail closed, including missing/empty M0 or M1
  milestones or duplicate release-scope AT IDs), no reports found, unreadable
  or excessively nested JSON, non-finite numbers or duplicate JSON keys, an
  unwritable/directory `--output` path, or malformed report structure
  (including malformed or duplicate `at_id`, non-integer `exit_status`,
  non-string-list `summary.invalid_ids`, empty `nodeid`, or
  unknown/non-string `outcome`).

## Offline verification (`--check`)

```bash
uv run python scripts/release/build_release_manifest.py \
  --check docs/release/m1-release-manifest.json
```

Reads raw manifest bytes (no universal-newline normalization) and verifies:

- **Canonical bytes & strict JSON:** byte-identical to `render()` (sorted keys,
  2-space indent, LF newlines, trailing newline), strict RFC 8259 values (no
  `NaN`/`Infinity`/`1e400` or duplicate keys), matching `schema_version`, and
  top-level `status == "unsigned"`.
- **Source identity & confined paths:** recomputes every recorded SHA-256 (PRD
  bundle, contracts schemas, RunSpec vector, pinned OFS v0.2.0 provenance,
  attached AT report, live evidence, review provenance) against the current
  worktree, verifies `git commit` / `tree` / `tree_clean` match the current
  repository state, and requires every recorded evidence path to be a
  repo-relative POSIX path resolving inside `--repo-root` (no absolute paths,
  `..`, or symlink escapes).
- **Section invariants & payloads:** `acceptance_evidence`,
  `live_qualification`, and `review_provenance` `status` values must be
  `"attached"` or `"blocked"` with matching null/empty vs non-empty payloads;
  attached AT reports must prove full passing acceptance; attached review
  provenance must carry non-empty PR entries and match the digested file's
  parsed JSON.
- **Gates & signature:** at least one quality gate, each with integer
  `exit_code == 0` and `status == "passed"`; `signature` must hold exactly the
  four known keys. A null signature is accepted only when the blocked
  attestation is present; any non-null signature field fails closed until
  offline signature verification is implemented (see
  [`signature`](#signature) above).

All type/structure violations produce clean `[FAIL]` diagnostics instead of
tracebacks — including non-string/unhashable `status` values (`[]`, `{}`),
embedded NUL (`\x00`) bytes in recorded paths or raw manifest bytes,
non-encodable escaped lone surrogates, over-long path components
(`ENAMETOOLONG`), symlink loops (`ELOOP` / `RuntimeError` from `Path.resolve()`),
and unreadable evidence files (`OSError`). An invalid or NUL-containing
`--repo-root` (reachable from in-process callers) fails with `FATAL:` and exit
`2` before any verification or build work. `source_identity.ofs.provenance_path`
must equal `templates/ofs/v0.2.0/upstream/PROVENANCE.json`.
Because `tree_clean` is verified, `--check` only passes when the manifest
lives in a tree as clean as the one it was built in — build outside the repo
for pre-commit verification, or commit the in-repo default output before
checking (see "Tree cleanliness and verification ordering" above).
Exit `0` = verified; `1` = one or more problems printed to stderr.
