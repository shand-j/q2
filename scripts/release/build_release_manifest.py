#!/usr/bin/env python3
"""Build and offline-verify the canonical M1 release manifest.

The manifest records source identity (git HEAD + tree digest, PRD bundle
SHA-256 digests, contracts/v1 schema digests, RunSpec vector digest, OFS
provenance digest), acceptance evidence, quality gate results, live
qualification evidence, safety attestations, review/merge provenance, and a
detached signature block.

Signing key material does not exist yet, so the signature block is emitted
with null fields plus a ``blocked: no release key provisioned`` attestation.
Until offline signature verification is implemented, ``--check`` fails closed
on any non-null signature field. Missing inputs (aggregated AT report, live
qualification reports, review provenance) are recorded as blocked, never
fabricated.

Output is canonical RFC 8259 JSON (sorted keys, 2-space indent, LF newlines,
trailing newline, no non-finite numbers). ``--check`` re-verifies a manifest's
digest chain offline against the current worktree and git state. Attached
evidence inputs (``--at-all-report``, ``--live-evidence``,
``--review-provenance``) must live inside ``--repo-root`` and are recorded as
repo-relative POSIX paths so ``--check`` stays bound to the verified tree;
operator output paths (``--output``, ``--check``) may live outside it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT = REPO_ROOT / "docs" / "release" / "m1-release-manifest.json"
RELEASE = "M1"
MANIFEST_SCHEMA_VERSION = "1.0.0"

PRD_YAML = Path("prd/Agentic-QE-PRDs.yaml")
PRD_JSON = Path("prd/Agentic-QE-PRDs.json")
CONTRACTS_DIR = Path("contracts/v1")
RUNSPEC_VECTOR = Path("contracts/v1/test-vectors/runspec-v1-vector.json")
OFS_PROVENANCE = Path("templates/ofs/v0.2.0/upstream/PROVENANCE.json")
SIGNATURE_FIELDS = (
    "algorithm",
    "detached_signature",
    "public_key_ref",
    "transparency_log_entry",
)
SECTION_STATUSES = {"attached", "blocked"}

BLOCKED_SIGNATURE_ATTESTATION = "blocked: no release key provisioned"
BLOCKED_LIVE_QUALIFICATION = (
    "blocked: live qualification evidence (SPIKE-01..12 live report, "
    "export/restore rehearsal, lifecycle report, zero-orphan inventory, "
    "cost summary) not yet produced; never fabricated"
)
BLOCKED_REVIEW_PROVENANCE = (
    "blocked: review/merge provenance is assembled by the release owner at "
    "release time from merged PRs (exact-head SHA, independent developer peer "
    "review, independent QA/security review, Technical Lead review, green "
    "required checks, every finding fixed or explicitly rebutted and "
    "dispositioned, fresh re-review after any material head change)"
)

EXIT_OK = 0
EXIT_CHECK_FAILED = 1
EXIT_INPUT_ERROR = 2


def display_path(path: Path) -> str:
    """Return a repository-relative path when inside REPO_ROOT."""
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def sha256_file(path: Path) -> str:
    """Compute the SHA-256 hex digest of a file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _reject_constant(token: str) -> Any:
    """Reject NaN/Infinity tokens, which are not valid RFC 8259 JSON."""
    raise ValueError(f"non-standard JSON constant {token!r} is not allowed")


def _reject_non_finite(value: Any) -> Any:
    """Reject floats overflowed to inf (e.g. 1e400) anywhere in the tree."""
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("non-finite JSON number is not allowed")
    if isinstance(value, dict):
        for item in value.values():
            _reject_non_finite(item)
    elif isinstance(value, list):
        for item in value:
            _reject_non_finite(item)
    return value


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build an object dict, rejecting duplicate JSON keys instead of last-win."""
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON object key {key!r}")
        obj[key] = val
    return obj


def load_strict_json(text: str) -> Any:
    """Parse strict RFC 8259 JSON (no NaN/Infinity/overflow, no duplicate keys)."""
    return _reject_non_finite(
        json.loads(
            text,
            parse_constant=_reject_constant,
            object_pairs_hook=_reject_duplicate_pairs,
        )
    )


def load_json_file(path: Path, label: str | None = None) -> Any:
    """Read and strictly parse a UTF-8 JSON file."""
    prefix = f"{label} ({path})" if label else str(path)
    try:
        return load_strict_json(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"{prefix}: invalid JSON: {exc}") from exc


def resolve_evidence_input(raw: Path, flag: str, repo_root: Path) -> tuple[Path, str]:
    """Resolve a build-time evidence input confined to repo_root.

    Returns ``(resolved_path, repo_relative_posix_path)`` and raises
    ``ValueError`` if the input (or its symlink target) escapes ``repo_root``.
    """
    if "\x00" in str(raw):
        raise ValueError(
            f"{flag} evidence path must not contain embedded NUL bytes, "
            f"got {str(raw)!r}"
        )
    root = repo_root.resolve()
    candidate = raw if raw.is_absolute() else root / raw
    resolved = candidate.resolve()
    if resolved == root or not resolved.is_relative_to(root):
        raise ValueError(
            f"{flag} evidence path must be inside the repository root "
            f"({root}), got {str(raw)!r}"
        )
    if not resolved.is_file():
        raise ValueError(f"{flag} file not found: {resolved}")
    return resolved, resolved.relative_to(root).as_posix()


def run_git(repo_root: Path, args: list[str]) -> str:
    """Run a git command and return stripped stdout."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), *args],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"unable to run git {' '.join(args)}: {exc}") from exc
    if proc.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed ({proc.returncode}): {proc.stderr.strip()}"
        )
    return proc.stdout.strip()


def git_identity(repo_root: Path) -> dict[str, Any]:
    """Capture git HEAD SHA, tree digest, and cleanliness."""
    return {
        "commit": run_git(repo_root, ["rev-parse", "HEAD"]),
        "tree": run_git(repo_root, ["rev-parse", "HEAD^{tree}"]),
        "tree_clean": not run_git(repo_root, ["status", "--porcelain"]),
    }


def contract_schema_digests(repo_root: Path) -> dict[str, str]:
    """Digest every top-level contracts/v1 JSON schema, keyed by relpath."""
    contracts_dir = repo_root / CONTRACTS_DIR
    digests: dict[str, str] = {}
    for path in sorted(contracts_dir.glob("*.json")):
        rel = path.relative_to(repo_root)
        digests[str(rel)] = sha256_file(path)
    if not digests:
        raise ValueError(f"no contracts/v1 schemas found under {contracts_dir}")
    return digests


def source_identity(repo_root: Path) -> dict[str, Any]:
    """Compute the full source identity digest section."""
    prd_yaml = repo_root / PRD_YAML
    prd_json = repo_root / PRD_JSON
    vector = repo_root / RUNSPEC_VECTOR
    provenance = repo_root / OFS_PROVENANCE
    for path in (prd_yaml, prd_json, vector, provenance):
        if not path.is_file():
            raise ValueError(f"required source file missing: {display_path(path)}")
    bundle_version: str | None = None
    try:
        bundle = load_json_file(prd_json)
        bundle_version = str(bundle.get("bundle", {}).get("version"))
    except (ValueError, AttributeError):
        bundle_version = None
    return {
        "git": git_identity(repo_root),
        "prd_bundle": {
            "yaml_sha256": sha256_file(prd_yaml),
            "json_sha256": sha256_file(prd_json),
            "version": bundle_version,
        },
        "contracts": {
            "schemas_sha256": contract_schema_digests(repo_root),
            "runspec_vector_sha256": sha256_file(vector),
        },
        "ofs": {
            "provenance_path": str(OFS_PROVENANCE),
            "provenance_sha256": sha256_file(provenance),
        },
    }


def parse_key_value(raw: str, flag: str) -> tuple[str, str]:
    """Parse a name=value / key=value flag into a pair."""
    key, sep, value = raw.partition("=")
    if not sep or not key or not value:
        raise ValueError(f"{flag} expects KEY=VALUE, got {raw!r}")
    return key, value


def collect_gates(gate_flags: list[str]) -> dict[str, Any]:
    """Collect repeatable --gate name=exitcode flags into a gates section."""
    gates: dict[str, Any] = {}
    for raw in gate_flags:
        name, value = parse_key_value(raw, "--gate")
        try:
            exit_code = int(value)
        except ValueError as exc:
            raise ValueError(f"--gate exit code must be an integer: {raw!r}") from exc
        if name in gates:
            raise ValueError(f"duplicate --gate name {name!r}")
        gates[name] = {
            "exit_code": exit_code,
            "status": "passed" if exit_code == 0 else "failed",
        }
    return gates


def collect_attestations(attest_flags: list[str]) -> dict[str, str]:
    """Collect repeatable --attest key=value flags into an attestations map."""
    attestations: dict[str, str] = {}
    for raw in attest_flags:
        key, value = parse_key_value(raw, "--attest")
        if key in attestations:
            raise ValueError(f"duplicate --attest key {key!r}")
        attestations[key] = value
    return attestations


def aggregated_at_report_problems(data: Any, label: str) -> list[str]:
    """Validate that an attached aggregated AT report proves full acceptance."""
    if not isinstance(data, dict):
        return [f"{label} must be a JSON object"]
    problems: list[str] = []
    if data.get("status") != "passed":
        problems.append(f"{label} status must be 'passed', got {data.get('status')!r}")
    if data.get("missing_required_at_ids") != []:
        problems.append(f"{label} missing_required_at_ids must be []")
    if data.get("incomplete_required_at_ids", []) != []:
        problems.append(f"{label} incomplete_required_at_ids must be []")
    if data.get("unhealthy_sources") != []:
        problems.append(f"{label} unhealthy_sources must be []")
    summary = data.get("summary")
    if not isinstance(summary, dict):
        problems.append(f"{label}.summary must be a JSON object")
    else:
        required_total = summary.get("required_total")
        passed = summary.get("passed")
        if not (type(required_total) is int and required_total > 0):
            problems.append(
                f"{label}.summary.required_total must be a positive integer"
            )
        elif not (type(passed) is int and passed == required_total):
            problems.append(f"{label}.summary.passed must equal required_total")
        for key in ("failed", "skipped", "missing", "unhealthy_sources"):
            count = summary.get(key)
            if not (type(count) is int and count == 0):
                problems.append(
                    f"{label}.summary.{key} must be integer 0, got {count!r}"
                )
        incomplete = summary.get("incomplete", 0)
        if not (type(incomplete) is int and incomplete == 0):
            problems.append(
                f"{label}.summary.incomplete must be integer 0, got {incomplete!r}"
            )
    return problems


def review_provenance_problems(data: Any, label: str) -> list[str]:
    """Validate attached review provenance carries non-empty PR entry objects."""
    if not isinstance(data, dict):
        return [f"{label} must be a JSON object"]
    entries = data.get("pull_requests")
    if not isinstance(entries, list) or not entries:
        return [f"{label}.pull_requests must be a non-empty list of PR objects"]
    if any(not isinstance(entry, dict) or not entry for entry in entries):
        return [f"{label}.pull_requests entries must be non-empty JSON objects"]
    return []


def acceptance_section(at_all_report: Path | None, repo_root: Path) -> dict[str, Any]:
    """Attach the aggregated AT report digest, or record blocked."""
    if at_all_report is None:
        return {
            "status": "blocked",
            "aggregated_report": None,
            "reason": "blocked: no aggregated AT report provided "
            "(run scripts/release/aggregate_at_reports.py first)",
        }
    full, rel = resolve_evidence_input(at_all_report, "--at-all-report", repo_root)
    issues = aggregated_at_report_problems(
        load_json_file(full, "--at-all-report"), "--at-all-report"
    )
    if issues:
        raise ValueError("; ".join(issues))
    return {
        "status": "attached",
        "aggregated_report": {
            "path": rel,
            "sha256": sha256_file(full),
        },
    }


def live_qualification_section(
    evidence_flags: list[str], repo_root: Path
) -> dict[str, Any]:
    """Attach digested live qualification reports, or record blocked."""
    reports: dict[str, Any] = {}
    for raw in evidence_flags:
        name, value = parse_key_value(raw, "--live-evidence")
        if name in reports:
            raise ValueError(f"duplicate --live-evidence name {name!r}")
        full, rel = resolve_evidence_input(
            Path(value), f"--live-evidence {name!r}", repo_root
        )
        reports[name] = {
            "path": rel,
            "sha256": sha256_file(full),
        }
    if not reports:
        return {
            "status": "blocked",
            "reports": {},
            "reason": BLOCKED_LIVE_QUALIFICATION,
        }
    return {"status": "attached", "reports": reports}


def review_provenance_section(path: Path | None, repo_root: Path) -> dict[str, Any]:
    """Attach review/merge provenance JSON, or record blocked."""
    if path is None:
        return {
            "status": "blocked",
            "pull_requests": None,
            "reason": BLOCKED_REVIEW_PROVENANCE,
        }
    full, rel = resolve_evidence_input(path, "--review-provenance", repo_root)
    data = load_json_file(full, "--review-provenance")
    issues = review_provenance_problems(data, "--review-provenance")
    if issues:
        raise ValueError("; ".join(issues))
    return {
        "status": "attached",
        "path": rel,
        "sha256": sha256_file(full),
        "pull_requests": data,
    }


def build_manifest(args: argparse.Namespace) -> dict[str, Any]:
    """Assemble the manifest mapping from CLI inputs."""
    attestations = collect_attestations(args.attest)
    attestations["release_signature"] = BLOCKED_SIGNATURE_ATTESTATION
    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "generated_by": "scripts/release/build_release_manifest.py",
        "release": RELEASE,
        "status": "unsigned",
        "source_identity": source_identity(args.repo_root),
        "acceptance_evidence": acceptance_section(args.at_all_report, args.repo_root),
        "quality_gates": collect_gates(args.gate),
        "live_qualification": live_qualification_section(
            args.live_evidence, args.repo_root
        ),
        "safety_attestations": attestations,
        "review_provenance": review_provenance_section(
            args.review_provenance, args.repo_root
        ),
        "signature": {
            "algorithm": None,
            "detached_signature": None,
            "public_key_ref": None,
            "transparency_log_entry": None,
        },
    }


def render(manifest: dict[str, Any]) -> str:
    """Render the manifest deterministically with a trailing newline."""
    return (
        json.dumps(
            manifest, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False
        )
        + "\n"
    )


def _expect_dict(value: Any, path: str, problems: list[str]) -> dict[str, Any] | None:
    """Return value if it is a dict, else record a problem and return None."""
    if isinstance(value, dict):
        return value
    problems.append(f"{path} must be a JSON object")
    return None


def _resolve_recorded_path(
    raw_path: Any, label: str, repo_root: Path, problems: list[str]
) -> Path | None:
    """Validate a manifest-recorded path is repo-relative and confined to root."""
    if not isinstance(raw_path, str) or not raw_path:
        problems.append(f"{label}: expected a non-empty string path, got {raw_path!r}")
        return None
    if "\x00" in raw_path:
        problems.append(
            f"{label}: expected a path without embedded NUL bytes, got {raw_path!r}"
        )
        return None
    rel = Path(raw_path)
    if rel.is_absolute() or ".." in rel.parts or "\\" in raw_path:
        problems.append(
            f"{label}: expected a repository-relative POSIX path without '..', "
            f"got {raw_path!r}"
        )
        return None
    try:
        root = repo_root.resolve()
        resolved = (root / rel).resolve()
    except (OSError, RuntimeError) as exc:
        problems.append(f"{label}: unable to resolve recorded path: {exc}")
        return None
    if resolved == root or not resolved.is_relative_to(root):
        problems.append(f"{label}: path escapes repository root: {raw_path!r}")
        return None
    return resolved


def verify_source_identity(
    manifest: dict[str, Any], repo_root: Path, problems: list[str]
) -> None:
    """Recompute every recorded digest and compare it to the worktree."""
    identity = _expect_dict(
        manifest.get("source_identity", {}), "source_identity", problems
    )
    if identity is None:
        return
    git = _expect_dict(identity.get("git", {}), "source_identity.git", problems)
    if git is None:
        return
    try:
        actual_git = git_identity(repo_root)
        for key in ("commit", "tree", "tree_clean"):
            if git.get(key) != actual_git[key]:
                problems.append(
                    f"source_identity.git.{key}: recorded {git.get(key)!r} != "
                    f"actual {actual_git[key]!r}"
                )
    except RuntimeError as exc:
        problems.append(f"source_identity.git: unable to read git state: {exc}")

    prd_bundle = _expect_dict(
        identity.get("prd_bundle", {}), "source_identity.prd_bundle", problems
    )
    if prd_bundle is not None:
        for key, rel in (("yaml_sha256", PRD_YAML), ("json_sha256", PRD_JSON)):
            expected = prd_bundle.get(key)
            path = repo_root / rel
            if not path.is_file():
                problems.append(f"{rel}: file missing during check")
            else:
                actual = sha256_file(path)
                if expected != actual:
                    problems.append(f"{rel}: recorded {expected} != actual {actual}")

    contracts = _expect_dict(
        identity.get("contracts", {}), "source_identity.contracts", problems
    )
    if contracts is not None:
        recorded_schemas = _expect_dict(
            contracts.get("schemas_sha256", {}),
            "source_identity.contracts.schemas_sha256",
            problems,
        )
        try:
            actual_schemas = contract_schema_digests(repo_root)
            if recorded_schemas is not None and recorded_schemas != actual_schemas:
                changed = sorted(
                    k
                    for k in set(recorded_schemas) | set(actual_schemas)
                    if recorded_schemas.get(k) != actual_schemas.get(k)
                )
                problems.append(f"contracts/v1 schema digests differ: {changed}")
        except ValueError as exc:
            problems.append(str(exc))
        vector_expected = contracts.get("runspec_vector_sha256")
        vector = repo_root / RUNSPEC_VECTOR
        if vector.is_file() and vector_expected != sha256_file(vector):
            problems.append(f"{RUNSPEC_VECTOR}: digest mismatch")
        elif not vector.is_file():
            problems.append(f"{RUNSPEC_VECTOR}: file missing during check")

    ofs = _expect_dict(identity.get("ofs", {}), "source_identity.ofs", problems)
    if ofs is not None:
        recorded_path = ofs.get("provenance_path")
        if recorded_path != str(OFS_PROVENANCE):
            problems.append(
                f"source_identity.ofs.provenance_path: recorded {recorded_path!r} "
                f"!= expected {str(OFS_PROVENANCE)!r}"
            )
        provenance = repo_root / OFS_PROVENANCE
        if provenance.is_file() and ofs.get("provenance_sha256") != sha256_file(
            provenance
        ):
            problems.append(f"{OFS_PROVENANCE}: digest mismatch")
        elif not provenance.is_file():
            problems.append(f"{OFS_PROVENANCE}: file missing during check")


def _verify_confined_file_digest(
    path: Path | None, expected_sha: Any, label: str, problems: list[str]
) -> bool:
    """Check existence and SHA-256 of a confined evidence file."""
    if path is None:
        return False
    try:
        if not path.is_file():
            problems.append(f"{label} missing during check: {path}")
            return False
        actual_sha = sha256_file(path)
    except OSError as exc:
        problems.append(
            f"{label} path error during check ({exc.strerror or type(exc).__name__})"
        )
        return False
    if expected_sha != actual_sha:
        problems.append(f"{label} digest mismatch: {path}")
        return False
    return True


def verify_attached_digests(
    manifest: dict[str, Any], repo_root: Path, problems: list[str]
) -> None:
    """Verify section status invariants, confined digests, and payload contents."""
    acceptance = _expect_dict(
        manifest.get("acceptance_evidence", {}), "acceptance_evidence", problems
    )
    if acceptance is not None:
        acc_status = acceptance.get("status")
        attached = acceptance.get("aggregated_report")
        if not isinstance(acc_status, str) or acc_status not in SECTION_STATUSES:
            problems.append(
                "acceptance_evidence.status must be 'attached' or 'blocked', "
                f"got {acc_status!r}"
            )
        elif acc_status == "blocked" and attached is not None:
            problems.append(
                "acceptance_evidence.aggregated_report must be null when "
                "acceptance_evidence.status is 'blocked'"
            )
        elif acc_status == "attached":
            attached_obj = _expect_dict(
                attached, "acceptance_evidence.aggregated_report", problems
            )
            if attached_obj is not None:
                path = _resolve_recorded_path(
                    attached_obj.get("path"),
                    "acceptance_evidence.aggregated_report.path",
                    repo_root,
                    problems,
                )
                if _verify_confined_file_digest(
                    path,
                    attached_obj.get("sha256"),
                    "aggregated AT report",
                    problems,
                ):
                    assert path is not None
                    try:
                        report_data = load_json_file(path)
                    except ValueError as exc:
                        problems.append(str(exc))
                    else:
                        problems.extend(
                            aggregated_at_report_problems(
                                report_data, "aggregated AT report"
                            )
                        )

    live = _expect_dict(
        manifest.get("live_qualification", {}), "live_qualification", problems
    )
    if live is not None:
        live_status = live.get("status")
        reports = live.get("reports", {})
        if not isinstance(live_status, str) or live_status not in SECTION_STATUSES:
            problems.append(
                "live_qualification.status must be 'attached' or 'blocked', "
                f"got {live_status!r}"
            )
        if not isinstance(reports, dict):
            problems.append("live_qualification.reports must be a JSON object")
        else:
            if live_status == "attached" and not reports:
                problems.append(
                    "live_qualification.reports must be non-empty when "
                    "live_qualification.status is 'attached'"
                )
            elif live_status == "blocked" and reports:
                problems.append(
                    "live_qualification.reports must be empty when "
                    "live_qualification.status is 'blocked'"
                )
            for name, report in reports.items():
                report_obj = _expect_dict(report, f"live evidence {name!r}", problems)
                if report_obj is None:
                    continue
                path = _resolve_recorded_path(
                    report_obj.get("path"),
                    f"live evidence {name!r} path",
                    repo_root,
                    problems,
                )
                _verify_confined_file_digest(
                    path,
                    report_obj.get("sha256"),
                    f"live evidence {name!r}",
                    problems,
                )

    provenance = _expect_dict(
        manifest.get("review_provenance", {}), "review_provenance", problems
    )
    if provenance is not None:
        prov_status = provenance.get("status")
        embedded = provenance.get("pull_requests")
        if not isinstance(prov_status, str) or prov_status not in SECTION_STATUSES:
            problems.append(
                "review_provenance.status must be 'attached' or 'blocked', "
                f"got {prov_status!r}"
            )
        elif prov_status == "blocked":
            if embedded is not None:
                problems.append(
                    "review_provenance.pull_requests must be null when "
                    "review_provenance.status is 'blocked'"
                )
            if (
                provenance.get("path") is not None
                or provenance.get("sha256") is not None
            ):
                problems.append(
                    "review_provenance.path and sha256 must be absent when "
                    "review_provenance.status is 'blocked'"
                )
        elif prov_status == "attached":
            problems.extend(
                review_provenance_problems(embedded, "review_provenance.pull_requests")
            )
            path = _resolve_recorded_path(
                provenance.get("path"),
                "review_provenance.path",
                repo_root,
                problems,
            )
            if _verify_confined_file_digest(
                path, provenance.get("sha256"), "review provenance", problems
            ):
                assert path is not None
                try:
                    file_data = load_json_file(path)
                except ValueError as exc:
                    problems.append(str(exc))
                else:
                    if file_data != embedded:
                        problems.append(
                            "review_provenance.pull_requests does not match the "
                            "digested file content"
                        )
                    problems.extend(
                        review_provenance_problems(file_data, "review provenance file")
                    )


def non_null_signature_fields(manifest: Any) -> list[str]:
    """Return signature field names holding a non-null value."""
    if not isinstance(manifest, dict):
        return []
    signature = manifest.get("signature")
    if not isinstance(signature, dict):
        return []
    return [key for key in SIGNATURE_FIELDS if signature.get(key) is not None]


def describe_signature(manifest: Any) -> str:
    """Derive the printed Signature status from the manifest itself."""
    if manifest is None:
        return "unknown (manifest unreadable)"
    if not isinstance(manifest, dict) or not isinstance(
        manifest.get("signature"), dict
    ):
        return "invalid (signature block is not a JSON object)"
    signature = manifest["signature"]
    missing = [key for key in SIGNATURE_FIELDS if key not in signature]
    if missing:
        return f"invalid (missing required fields: {', '.join(missing)})"
    extra = sorted(set(signature) - set(SIGNATURE_FIELDS))
    if extra:
        return f"invalid (unrecognized fields: {', '.join(extra)})"
    non_null = non_null_signature_fields(manifest)
    if non_null:
        return (
            f"unverified (non-null {', '.join(non_null)}; "
            "no release verification key is provisioned)"
        )
    attestations = manifest.get("safety_attestations")
    if (
        not isinstance(attestations, dict)
        or attestations.get("release_signature") != BLOCKED_SIGNATURE_ATTESTATION
    ):
        return (
            "invalid (unattested: safety_attestations.release_signature must be "
            f"{BLOCKED_SIGNATURE_ATTESTATION!r})"
        )
    return "unsigned (blocked: no release key provisioned)"


def check_manifest(path: Path, repo_root: Path) -> list[str]:
    """Verify a manifest offline; return a list of problems (empty = OK)."""
    problems: list[str] = []
    try:
        raw_bytes = path.read_bytes()
        manifest = load_strict_json(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        return [f"unable to load manifest: {exc}"]
    if not isinstance(manifest, dict):
        return ["manifest must be a JSON object"]

    try:
        canonical_bytes = render(manifest).encode("utf-8")
    except (ValueError, RecursionError) as exc:
        return [f"manifest contains non-encodable JSON strings: {exc}"]
    if raw_bytes != canonical_bytes:
        problems.append(
            "manifest is not in canonical form (sorted keys, indent=2, LF newlines)"
        )
    if manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        problems.append(
            f"schema_version: expected {MANIFEST_SCHEMA_VERSION}, "
            f"got {manifest.get('schema_version')!r}"
        )
    if manifest.get("status") != "unsigned":
        problems.append(
            f"status: expected 'unsigned' until offline signature verification "
            f"exists, got {manifest.get('status')!r}"
        )

    verify_source_identity(manifest, repo_root, problems)
    verify_attached_digests(manifest, repo_root, problems)

    gates = _expect_dict(manifest.get("quality_gates", {}), "quality_gates", problems)
    if gates is not None:
        if not gates:
            problems.append("quality_gates must record at least one gate")
        for name, gate in sorted(gates.items()):
            gate_obj = _expect_dict(gate, f"quality gate {name!r}", problems)
            if gate_obj is None:
                continue
            code = gate_obj.get("exit_code")
            if not (type(code) is int and code == 0):
                problems.append(
                    f"quality gate {name!r} recorded exit_code != 0 "
                    f"(expected integer 0, got {code!r})"
                )
            elif gate_obj.get("status") != "passed":
                problems.append(
                    f"quality gate {name!r} status must be 'passed' when "
                    f"exit_code is 0, got {gate_obj.get('status')!r}"
                )

    signature = _expect_dict(manifest.get("signature", {}), "signature", problems)
    if signature is not None:
        missing_keys = [key for key in SIGNATURE_FIELDS if key not in signature]
        if missing_keys:
            problems.append(f"signature block missing required fields: {missing_keys}")
        extra_keys = sorted(set(signature) - set(SIGNATURE_FIELDS))
        if extra_keys:
            problems.append(f"signature block has unrecognized fields: {extra_keys}")
    non_null = non_null_signature_fields(manifest)
    if non_null:
        problems.append(
            f"non-null signature block present ({', '.join(non_null)}) but "
            "no release verification key is provisioned"
        )
    attestations = _expect_dict(
        manifest.get("safety_attestations", {}), "safety_attestations", problems
    )
    if (
        signature is not None
        and not non_null
        and attestations is not None
        and attestations.get("release_signature") != BLOCKED_SIGNATURE_ATTESTATION
    ):
        problems.append(
            "safety_attestations.release_signature attestation is missing or "
            f"invalid (expected {BLOCKED_SIGNATURE_ATTESTATION!r})"
        )
    return problems


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root used for digest and git resolution",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"Manifest output path (default: {display_path(DEFAULT_OUTPUT)})",
    )
    parser.add_argument(
        "--gate",
        action="append",
        default=[],
        metavar="NAME=EXITCODE",
        help="Quality gate result; repeatable",
    )
    parser.add_argument(
        "--attest",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Safety attestation; repeatable",
    )
    parser.add_argument(
        "--at-all-report",
        type=Path,
        default=None,
        help="Aggregated AT report (from aggregate_at_reports.py) to attach",
    )
    parser.add_argument(
        "--live-evidence",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help="Live qualification report to digest; repeatable",
    )
    parser.add_argument(
        "--review-provenance",
        type=Path,
        default=None,
        help="JSON file with review/merge provenance to attach",
    )
    parser.add_argument(
        "--check",
        type=Path,
        default=None,
        metavar="MANIFEST",
        help="Verify a manifest's digest chain offline instead of building",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Build the manifest, or verify one with --check, and return the exit code."""
    args = parse_args(argv)
    try:
        args.repo_root = args.repo_root.resolve()
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"FATAL: unable to resolve --repo-root: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    if args.check is not None:
        try:
            problems = check_manifest(args.check, args.repo_root)
        except (ValueError, RuntimeError, OSError) as exc:
            problems = [f"unable to verify manifest: {exc}"]
        for problem in problems:
            print(f"[FAIL] {problem}", file=sys.stderr)
        try:
            checked_manifest: Any = load_json_file(args.check)
        except ValueError:
            checked_manifest = None
        print(f"Manifest: {args.check}")
        print(f"Signature: {describe_signature(checked_manifest)}")
        if problems:
            print(f"CHECK FAILED ({len(problems)} problem(s))")
            return EXIT_CHECK_FAILED
        print("CHECK OK: digest chain, git identity, gates, canonical form verified")
        return EXIT_OK

    try:
        manifest = build_manifest(args)
        rendered = render(manifest)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    identity = manifest["source_identity"]["git"]
    print(f"Manifest: {display_path(args.output)}")
    print(f"Release: {manifest['release']} (status={manifest['status']})")
    print(f"Git: {identity['commit']} tree={identity['tree']}")
    print(f"Quality gates recorded: {len(manifest['quality_gates'])}")
    print("Signature: null (blocked: no release key provisioned)")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
