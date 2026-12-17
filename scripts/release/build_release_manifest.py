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

Output is canonical JSON (sorted keys, 2-space indent, trailing newline).
``--check`` re-verifies a manifest's digest chain offline against the current
worktree and git state.
"""

from __future__ import annotations

import argparse
import hashlib
import json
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
        bundle = json.loads(prd_json.read_text(encoding="utf-8"))
        bundle_version = str(bundle.get("bundle", {}).get("version"))
    except (OSError, json.JSONDecodeError, AttributeError, RecursionError):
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


def acceptance_section(at_all_report: Path | None, repo_root: Path) -> dict[str, Any]:
    """Attach the aggregated AT report digest, or record blocked."""
    if at_all_report is None:
        return {
            "status": "blocked",
            "aggregated_report": None,
            "reason": "blocked: no aggregated AT report provided "
            "(run scripts/release/aggregate_at_reports.py first)",
        }
    path = at_all_report if at_all_report.is_absolute() else repo_root / at_all_report
    if not path.is_file():
        raise ValueError(f"--at-all-report file not found: {path}")
    return {
        "status": "attached",
        "aggregated_report": {
            "path": display_path(path),
            "sha256": sha256_file(path),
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
        path = Path(value)
        full = path if path.is_absolute() else repo_root / path
        if not full.is_file():
            raise ValueError(f"--live-evidence file not found: {full}")
        reports[name] = {
            "path": display_path(full),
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
    full = path if path.is_absolute() else repo_root / path
    if not full.is_file():
        raise ValueError(f"--review-provenance file not found: {full}")
    try:
        data = json.loads(full.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"--review-provenance file is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("--review-provenance file must contain a JSON object")
    return {
        "status": "attached",
        "path": display_path(full),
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
    return json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _expect_dict(value: Any, path: str, problems: list[str]) -> dict[str, Any] | None:
    """Return value if it is a dict, else record a problem and return None."""
    if isinstance(value, dict):
        return value
    problems.append(f"{path} must be a JSON object")
    return None


def _resolve_recorded_path(
    raw_path: Any, label: str, repo_root: Path, problems: list[str]
) -> Path | None:
    """Validate a manifest-recorded path before joining it to repo_root."""
    if not isinstance(raw_path, str) or not raw_path:
        problems.append(f"{label}: expected a non-empty string path, got {raw_path!r}")
        return None
    return repo_root / raw_path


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


def verify_attached_digests(
    manifest: dict[str, Any], repo_root: Path, problems: list[str]
) -> None:
    """Re-verify digests of attached evidence files (AT report, live reports)."""
    acceptance = _expect_dict(
        manifest.get("acceptance_evidence", {}), "acceptance_evidence", problems
    )
    if acceptance is not None:
        attached = acceptance.get("aggregated_report")
        if acceptance.get("status") == "attached" and attached is None:
            problems.append(
                "acceptance_evidence.aggregated_report must be non-null when "
                "acceptance_evidence.status is 'attached'"
            )
        if attached is not None:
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
                if path is not None:
                    if not path.is_file():
                        problems.append(
                            f"aggregated AT report missing during check: {path}"
                        )
                    elif attached_obj.get("sha256") != sha256_file(path):
                        problems.append(f"aggregated AT report digest mismatch: {path}")

    live = _expect_dict(
        manifest.get("live_qualification", {}), "live_qualification", problems
    )
    if live is not None:
        reports = live.get("reports", {})
        if not isinstance(reports, dict):
            problems.append("live_qualification.reports must be a JSON object")
        else:
            if live.get("status") == "attached" and not reports:
                problems.append(
                    "live_qualification.reports must be non-empty when "
                    "live_qualification.status is 'attached'"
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
                if path is not None:
                    if not path.is_file():
                        problems.append(
                            f"live evidence {name!r} missing during check: {path}"
                        )
                    elif report_obj.get("sha256") != sha256_file(path):
                        problems.append(f"live evidence {name!r} digest mismatch")

    provenance = _expect_dict(
        manifest.get("review_provenance", {}), "review_provenance", problems
    )
    if provenance is not None and provenance.get("status") == "attached":
        if not isinstance(provenance.get("pull_requests"), dict):
            problems.append(
                "review_provenance.pull_requests must be a JSON object when "
                "review_provenance.status is 'attached'"
            )
        path = _resolve_recorded_path(
            provenance.get("path"),
            "review_provenance.path",
            repo_root,
            problems,
        )
        if path is not None:
            if not path.is_file():
                problems.append(f"review provenance missing during check: {path}")
            elif provenance.get("sha256") != sha256_file(path):
                problems.append("review provenance digest mismatch")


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
    non_null = non_null_signature_fields(manifest)
    if non_null:
        return (
            f"unverified (non-null {', '.join(non_null)}; "
            "no release verification key is provisioned)"
        )
    return "unsigned (blocked: no release key provisioned)"


def check_manifest(path: Path, repo_root: Path) -> list[str]:
    """Verify a manifest offline; return a list of problems (empty = OK)."""
    problems: list[str] = []
    try:
        raw = path.read_text(encoding="utf-8")
        manifest = json.loads(raw)
    except (OSError, json.JSONDecodeError, RecursionError) as exc:
        return [f"unable to load manifest: {exc}"]
    if not isinstance(manifest, dict):
        return ["manifest must be a JSON object"]

    if raw != render(manifest):
        problems.append("manifest is not in canonical form (sorted keys, indent=2)")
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

    signature = _expect_dict(manifest.get("signature", {}), "signature", problems)
    if signature is not None:
        missing_keys = [key for key in SIGNATURE_FIELDS if key not in signature]
        if missing_keys:
            problems.append(f"signature block missing required fields: {missing_keys}")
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
            "signature is null but the 'blocked: no release key provisioned' "
            "attestation is missing or invalid"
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
    if args.check is not None:
        problems = check_manifest(args.check, args.repo_root)
        for problem in problems:
            print(f"[FAIL] {problem}", file=sys.stderr)
        try:
            checked_manifest: Any = json.loads(args.check.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, RecursionError):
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
    except (ValueError, RuntimeError) as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(render(manifest), encoding="utf-8")
    identity = manifest["source_identity"]["git"]
    print(f"Manifest: {display_path(args.output)}")
    print(f"Release: {manifest['release']} (status={manifest['status']})")
    print(f"Git: {identity['commit']} tree={identity['tree']}")
    print(f"Quality gates recorded: {len(manifest['quality_gates'])}")
    print("Signature: null (blocked: no release key provisioned)")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
