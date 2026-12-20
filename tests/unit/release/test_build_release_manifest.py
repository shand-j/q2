"""Unit tests for scripts/release/build_release_manifest.py (synthetic inputs)."""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path("scripts/release/build_release_manifest.py")
REPO_ROOT_FROM_FILE = Path(__file__).resolve().parents[3]


def run_manifest(
    repo_root: Path, *args: str, script_root: Path | None = None
) -> subprocess.CompletedProcess[str]:
    """Run the manifest builder script."""
    root = script_root if script_root is not None else repo_root
    extra = list(args)
    if script_root is not None and "--repo-root" not in extra:
        extra = ["--repo-root", str(repo_root), *extra]
    return subprocess.run(
        [sys.executable, str(root / SCRIPT), *extra],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def passing_at_report() -> dict[str, Any]:
    """Return a minimal passing aggregated AT report payload."""
    return {
        "schema_version": "1.0.0",
        "status": "passed",
        "required_at_ids": ["AT-001-01"],
        "missing_required_at_ids": [],
        "unhealthy_sources": [],
        "summary": {
            "required_total": 1,
            "passed": 1,
            "failed": 0,
            "skipped": 0,
            "missing": 0,
            "unhealthy_sources": 0,
        },
        "acceptance_tests": [
            {
                "at_id": "AT-001-01",
                "status": "passed",
                "cases": [
                    {
                        "nodeid": "tests/synthetic/test_a.py::test_a",
                        "outcome": "passed",
                    }
                ],
            }
        ],
    }


def valid_provenance() -> dict[str, Any]:
    """Return a non-empty synthetic review provenance payload."""
    return {
        "pull_requests": [
            {
                "number": 38,
                "head_sha": "a" * 40,
                "peer_review": "approved",
                "qa_security_review": "approved",
                "lead_review": "approved",
                "required_checks": "passed",
            }
        ]
    }


def make_synthetic_repo(tmp_path: Path, repo_root: Path) -> Path:
    """Create a committed synthetic git repo holding the digest-pinned inputs."""
    synth = tmp_path / "synthetic-repo"
    synth.mkdir()
    for rel in (
        Path("prd/Agentic-QE-PRDs.yaml"),
        Path("prd/Agentic-QE-PRDs.json"),
        Path("contracts/v1/test-vectors/runspec-v1-vector.json"),
        Path("templates/ofs/v0.2.0/upstream/PROVENANCE.json"),
    ):
        dest = synth / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(repo_root / rel, dest)
    schemas_dest = synth / "contracts/v1"
    schemas_dest.mkdir(parents=True, exist_ok=True)
    for schema in (repo_root / "contracts/v1").glob("*.json"):
        shutil.copyfile(schema, schemas_dest / schema.name)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=synth, check=True)
    subprocess.run(["git", "add", "."], cwd=synth, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Synthetic",
            "-c",
            "user.email=synthetic@example.invalid",
            "commit",
            "-qm",
            "init",
        ],
        cwd=synth,
        check=True,
    )
    return synth


def sha256(path: Path) -> str:
    """Digest a file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_manifest(path: Path) -> dict[str, Any]:
    """Load a manifest JSON document."""
    return json.loads(path.read_text(encoding="utf-8"))


def write_canonical(path: Path, manifest: dict[str, Any]) -> None:
    """Write a manifest back in the builder's canonical form."""
    path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def build(tmp_path: Path, repo_root: Path, *extra: str) -> Path:
    """Build a manifest into tmp_path with a deterministic gate set."""
    out = tmp_path / "m1-release-manifest.json"
    proc = run_manifest(
        repo_root,
        "--gate",
        "ruff-check=0",
        "--gate",
        "pytest-cov=0",
        "--attest",
        "agents_models_disabled=confirmed",
        "--output",
        str(out),
        *extra,
    )
    assert proc.returncode == 0, proc.stderr
    return out


def test_build_records_digest_chain_and_null_signature(
    repo_root: Path, tmp_path: Path
) -> None:
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)

    assert manifest["schema_version"] == "1.0.0"
    assert manifest["release"] == "M1"
    assert manifest["status"] == "unsigned"

    identity = manifest["source_identity"]
    head = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    tree = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD^{tree}"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert identity["git"]["commit"] == head
    assert identity["git"]["tree"] == tree

    assert identity["prd_bundle"]["yaml_sha256"] == sha256(
        repo_root / "prd/Agentic-QE-PRDs.yaml"
    )
    assert identity["prd_bundle"]["json_sha256"] == sha256(
        repo_root / "prd/Agentic-QE-PRDs.json"
    )
    assert identity["prd_bundle"]["version"] == "1.1.0"
    schemas = identity["contracts"]["schemas_sha256"]
    assert schemas, "expected contracts/v1 schema digests"
    for rel, digest in schemas.items():
        assert digest == sha256(repo_root / rel)
    assert identity["contracts"]["runspec_vector_sha256"] == sha256(
        repo_root / "contracts/v1/test-vectors/runspec-v1-vector.json"
    )
    assert identity["ofs"]["provenance_sha256"] == sha256(
        repo_root / identity["ofs"]["provenance_path"]
    )

    assert manifest["quality_gates"] == {
        "pytest-cov": {"exit_code": 0, "status": "passed"},
        "ruff-check": {"exit_code": 0, "status": "passed"},
    }
    assert manifest["safety_attestations"]["agents_models_disabled"] == "confirmed"
    assert (
        manifest["safety_attestations"]["release_signature"]
        == "blocked: no release key provisioned"
    )
    assert manifest["signature"] == {
        "algorithm": None,
        "detached_signature": None,
        "public_key_ref": None,
        "transparency_log_entry": None,
    }
    # Canonical form: re-dump equals file bytes.
    assert out.read_text(encoding="utf-8") == write_canonical_text(manifest)


def write_canonical_text(manifest: dict[str, Any]) -> str:
    """Render canonical JSON exactly like the builder."""
    return json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def test_acceptance_and_live_qualification_blocked_by_default(
    repo_root: Path, tmp_path: Path
) -> None:
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    assert manifest["acceptance_evidence"]["status"] == "blocked"
    assert manifest["acceptance_evidence"]["aggregated_report"] is None
    assert manifest["live_qualification"]["status"] == "blocked"
    assert manifest["live_qualification"]["reports"] == {}
    assert manifest["review_provenance"]["status"] == "blocked"
    assert manifest["review_provenance"]["pull_requests"] is None
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 0, proc.stderr
    assert "Signature: unsigned (blocked: no release key provisioned)" in proc.stdout


def test_blocked_review_provenance_matches_issue_40_policy(
    repo_root: Path, tmp_path: Path
) -> None:
    """Blocked review provenance tracks #40 gates and never requires Copilot."""
    out = build(tmp_path, repo_root)
    provenance = load_manifest(out)["review_provenance"]
    assert provenance["status"] == "blocked"
    assert provenance["pull_requests"] is None
    reason = provenance["reason"]
    assert "copilot" not in reason.lower()
    for required in (
        "exact-head SHA",
        "independent developer peer review",
        "independent QA/security review",
        "Technical Lead review",
        "green required checks",
        "dispositioned",
        "fresh re-review",
    ):
        assert required in reason


def test_attach_at_report_live_evidence_and_provenance_then_check(
    repo_root: Path, tmp_path: Path
) -> None:
    synth = make_synthetic_repo(tmp_path, repo_root)
    at_report = synth / "docs/release/at-all-report.json"
    at_report.parent.mkdir(parents=True)
    at_report.write_text(json.dumps(passing_at_report()) + "\n", encoding="utf-8")
    live = synth / "docs/release/spike-live.json"
    live.write_text('{"spike": "synthetic"}\n', encoding="utf-8")
    provenance = synth / "docs/release/provenance.json"
    provenance.write_text(json.dumps(valid_provenance()) + "\n", encoding="utf-8")

    out = build(
        tmp_path,
        repo_root,
        "--repo-root",
        str(synth),
        "--at-all-report",
        "docs/release/at-all-report.json",
        "--live-evidence",
        "spike-live=docs/release/spike-live.json",
        "--review-provenance",
        "docs/release/provenance.json",
    )
    manifest = load_manifest(out)
    assert manifest["acceptance_evidence"]["status"] == "attached"
    assert manifest["acceptance_evidence"]["aggregated_report"] == {
        "path": "docs/release/at-all-report.json",
        "sha256": sha256(at_report),
    }
    assert manifest["live_qualification"]["status"] == "attached"
    assert manifest["live_qualification"]["reports"]["spike-live"] == {
        "path": "docs/release/spike-live.json",
        "sha256": sha256(live),
    }
    assert manifest["review_provenance"]["status"] == "attached"
    assert manifest["review_provenance"]["path"] == "docs/release/provenance.json"
    assert manifest["review_provenance"]["pull_requests"] == valid_provenance()

    proc = run_manifest(
        synth,
        "--check",
        str(out),
        script_root=repo_root,
    )
    assert proc.returncode == 0, proc.stderr


def test_check_fails_on_tampered_schema_digest(repo_root: Path, tmp_path: Path) -> None:
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    some_schema = sorted(manifest["source_identity"]["contracts"]["schemas_sha256"])[0]
    manifest["source_identity"]["contracts"]["schemas_sha256"][some_schema] = "0" * 64
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "schema digests differ" in proc.stderr


def test_check_fails_on_noncanonical_form(repo_root: Path, tmp_path: Path) -> None:
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    out.write_text(json.dumps(manifest, indent=4) + "\n", encoding="utf-8")
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "canonical form" in proc.stderr


def test_check_fails_when_git_identity_mismatches(
    repo_root: Path, tmp_path: Path
) -> None:
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    manifest["source_identity"]["git"]["commit"] = "f" * 40
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "source_identity.git.commit" in proc.stderr


def test_check_fails_on_failed_gate(repo_root: Path, tmp_path: Path) -> None:
    out = tmp_path / "m1-release-manifest.json"
    proc = run_manifest(
        repo_root,
        "--gate",
        "mypy=1",
        "--output",
        str(out),
    )
    assert proc.returncode == 0, proc.stderr
    manifest = load_manifest(out)
    assert manifest["quality_gates"]["mypy"]["status"] == "failed"
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "quality gate 'mypy' recorded exit_code != 0" in proc.stderr


def test_check_fails_without_blocked_signature_attestation(
    repo_root: Path, tmp_path: Path
) -> None:
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    del manifest["safety_attestations"]["release_signature"]
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "attestation is missing" in proc.stderr


def test_flag_validation_errors_exit_nonzero(repo_root: Path, tmp_path: Path) -> None:
    out = tmp_path / "m.json"
    bad_gate = run_manifest(
        repo_root, "--gate", "not-an-exit-code", "--output", str(out)
    )
    assert bad_gate.returncode == 2
    bad_gate_int = run_manifest(repo_root, "--gate", "mypy=zero", "--output", str(out))
    assert bad_gate_int.returncode == 2
    dup_gate = run_manifest(
        repo_root, "--gate", "mypy=0", "--gate", "mypy=0", "--output", str(out)
    )
    assert dup_gate.returncode == 2
    bad_attest = run_manifest(repo_root, "--attest", "novalue", "--output", str(out))
    assert bad_attest.returncode == 2
    missing_report = run_manifest(
        repo_root,
        "--at-all-report",
        str(tmp_path / "absent.json"),
        "--output",
        str(out),
    )
    assert missing_report.returncode == 2
    (tmp_path / "not-json.json").write_text("{nope", encoding="utf-8")
    bad_provenance = run_manifest(
        repo_root,
        "--review-provenance",
        str(tmp_path / "not-json.json"),
        "--output",
        str(out),
    )
    assert bad_provenance.returncode == 2


@pytest.mark.parametrize(
    "section",
    [
        pytest.param("source_identity", id="source-identity-list"),
        pytest.param("acceptance_evidence", id="acceptance-evidence-list"),
    ],
)
def test_check_reports_clean_problem_for_non_object_section(
    repo_root: Path, tmp_path: Path, section: str
) -> None:
    """Regression: non-object manifest sections crashed --check with AttributeError."""
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    manifest[section] = []
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1, proc.stderr
    assert "must be a JSON object" in proc.stderr
    assert "AttributeError" not in proc.stderr


def test_check_fails_when_ofs_provenance_path_is_repinned(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (B4): --check must pin ofs.provenance_path to OFS_PROVENANCE,
    not trust whatever path (and matching digest) the manifest records."""
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    manifest["source_identity"]["ofs"]["provenance_path"] = "README.md"
    manifest["source_identity"]["ofs"]["provenance_sha256"] = sha256(
        repo_root / "README.md"
    )
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "provenance_path" in proc.stderr
    assert "CHECK OK" not in proc.stdout


@pytest.mark.parametrize(
    "field",
    [
        pytest.param("algorithm", id="non-null-algorithm"),
        pytest.param("detached_signature", id="non-null-detached-signature"),
        pytest.param("public_key_ref", id="non-null-public-key-ref"),
        pytest.param("transparency_log_entry", id="non-null-transparency-log-entry"),
    ],
)
def test_check_fails_closed_on_non_null_signature_field(
    repo_root: Path, tmp_path: Path, field: str
) -> None:
    """Regression (B5): any non-null signature field fails --check (no offline
    signature verification exists yet), and the printed Signature status is
    derived from the verified manifest."""
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    manifest["signature"][field] = "none" if field == "algorithm" else "Zm9yZ2Vk"
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "no release verification key is provisioned" in proc.stderr
    assert "CHECK OK" not in proc.stdout
    assert "Signature: unsigned" not in proc.stdout


def test_check_rejects_boolean_gate_exit_code(repo_root: Path, tmp_path: Path) -> None:
    """Regression (L2): JSON false must not satisfy the exit_code == 0 gate."""
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    for gate in manifest["quality_gates"].values():
        gate["exit_code"] = False
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "exit_code" in proc.stderr


def test_check_requires_aggregated_report_when_status_attached(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (L2): status "attached" requires a non-null aggregated_report."""
    synth = make_synthetic_repo(tmp_path, repo_root)
    at_report = synth / "docs/release/at-all-report.json"
    at_report.parent.mkdir(parents=True)
    at_report.write_text(json.dumps(passing_at_report()) + "\n", encoding="utf-8")
    out = build(
        tmp_path,
        repo_root,
        "--repo-root",
        str(synth),
        "--at-all-report",
        "docs/release/at-all-report.json",
    )
    manifest = load_manifest(out)
    manifest["acceptance_evidence"]["aggregated_report"] = None
    write_canonical(out, manifest)
    proc = run_manifest(synth, "--check", str(out), script_root=repo_root)
    assert proc.returncode == 1
    assert "aggregated_report" in proc.stderr


def test_check_requires_at_least_one_quality_gate(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (L2): a manifest recording zero quality gates fails --check."""
    out = tmp_path / "m1-release-manifest.json"
    proc = run_manifest(repo_root, "--output", str(out))
    assert proc.returncode == 0, proc.stderr
    proc2 = run_manifest(repo_root, "--check", str(out))
    assert proc2.returncode == 1
    assert "at least one gate" in proc2.stderr


@pytest.mark.parametrize(
    "bad_value",
    [
        pytest.param(None, id="null-schemas-sha256"),
        pytest.param([], id="list-schemas-sha256"),
    ],
)
def test_check_reports_clean_problem_for_bad_schemas_map(
    repo_root: Path, tmp_path: Path, bad_value: Any
) -> None:
    """Regression (L1): schemas_sha256 null/[] must be a clean [FAIL], no traceback."""
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    manifest["source_identity"]["contracts"]["schemas_sha256"] = bad_value
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "must be a JSON object" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_check_reports_clean_problem_for_non_string_evidence_paths(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (L1): non-string/null evidence paths must be a clean [FAIL]."""
    synth = make_synthetic_repo(tmp_path, repo_root)
    at_report = synth / "docs/release/at-all-report.json"
    at_report.parent.mkdir(parents=True)
    at_report.write_text(json.dumps(passing_at_report()) + "\n", encoding="utf-8")
    live = synth / "docs/release/spike-live.json"
    live.write_text('{"spike": "synthetic"}\n', encoding="utf-8")
    provenance = synth / "docs/release/provenance.json"
    provenance.write_text(json.dumps(valid_provenance()) + "\n", encoding="utf-8")
    base = load_manifest(
        build(
            tmp_path,
            repo_root,
            "--repo-root",
            str(synth),
            "--at-all-report",
            "docs/release/at-all-report.json",
            "--live-evidence",
            "spike-live=docs/release/spike-live.json",
            "--review-provenance",
            "docs/release/provenance.json",
        )
    )

    variants: list[tuple[dict[str, Any], str]] = []
    corrupted = json.loads(json.dumps(base))
    corrupted["acceptance_evidence"]["aggregated_report"]["path"] = 123
    variants.append((corrupted, "acceptance_evidence.aggregated_report.path"))
    corrupted = json.loads(json.dumps(base))
    corrupted["live_qualification"]["reports"]["spike-live"]["path"] = []
    variants.append((corrupted, "live evidence path"))
    corrupted = json.loads(json.dumps(base))
    corrupted["review_provenance"]["path"] = None
    variants.append((corrupted, "review_provenance.path"))

    for index, (manifest, label) in enumerate(variants):
        target = tmp_path / f"variant-{index}.json"
        write_canonical(target, manifest)
        proc = run_manifest(synth, "--check", str(target), script_root=repo_root)
        assert proc.returncode == 1, label
        assert "non-empty string path" in proc.stderr, label
        assert "Traceback" not in proc.stderr, label


def test_check_fails_clean_on_deeply_nested_manifest_json(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (L1): RecursionError on hostile JSON must be a clean [FAIL]."""
    target = tmp_path / "nested.json"
    target.write_text("[" * 2000 + "]" * 2000, encoding="utf-8")
    proc = run_manifest(repo_root, "--check", str(target))
    assert proc.returncode == 1
    assert "unable to load manifest" in proc.stderr
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param("null", id="null"),
        pytest.param("[]", id="list"),
        pytest.param('"text"', id="string"),
        pytest.param("123", id="number"),
        pytest.param("[" * 2000 + "]" * 2000, id="deeply-nested"),
    ],
)
def test_review_provenance_rejects_non_object_json(
    repo_root: Path, tmp_path: Path, payload: str
) -> None:
    """Review provenance must be a JSON object (exit 2, never attached null/list)."""
    synth = make_synthetic_repo(tmp_path, repo_root)
    bad = synth / "docs/release/bad-provenance.json"
    bad.parent.mkdir(parents=True)
    bad.write_text(payload, encoding="utf-8")
    proc = run_manifest(
        synth,
        "--review-provenance",
        "docs/release/bad-provenance.json",
        "--output",
        str(tmp_path / "m.json"),
        script_root=repo_root,
    )
    assert proc.returncode == 2
    assert "review-provenance" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_check_rejects_attached_empty_live_reports(
    repo_root: Path, tmp_path: Path
) -> None:
    """live_qualification.status 'attached' requires a non-empty reports map."""
    synth = make_synthetic_repo(tmp_path, repo_root)
    live = synth / "docs/release/spike-live.json"
    live.parent.mkdir(parents=True)
    live.write_text('{"spike": "synthetic"}\n', encoding="utf-8")
    out = build(
        tmp_path,
        repo_root,
        "--repo-root",
        str(synth),
        "--live-evidence",
        "spike-live=docs/release/spike-live.json",
    )
    manifest = load_manifest(out)
    manifest["live_qualification"] = {"status": "attached", "reports": {}}
    write_canonical(out, manifest)
    proc = run_manifest(synth, "--check", str(out), script_root=repo_root)
    assert proc.returncode == 1
    assert "live_qualification.reports must be non-empty" in proc.stderr
    assert "CHECK OK" not in proc.stdout


def test_check_rejects_attached_non_object_pull_requests(
    repo_root: Path, tmp_path: Path
) -> None:
    """review_provenance.status 'attached' requires object pull_requests."""
    synth = make_synthetic_repo(tmp_path, repo_root)
    provenance = synth / "docs/release/provenance.json"
    provenance.parent.mkdir(parents=True)
    provenance.write_text(json.dumps(valid_provenance()) + "\n", encoding="utf-8")
    out = build(
        tmp_path,
        repo_root,
        "--repo-root",
        str(synth),
        "--review-provenance",
        "docs/release/provenance.json",
    )
    manifest = load_manifest(out)
    manifest["review_provenance"]["pull_requests"] = None
    write_canonical(out, manifest)
    proc = run_manifest(synth, "--check", str(out), script_root=repo_root)
    assert proc.returncode == 1
    assert "review_provenance.pull_requests must be a JSON object" in proc.stderr
    assert "CHECK OK" not in proc.stdout


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda sig: sig.clear(), id="empty-signature-object"),
        pytest.param(lambda sig: sig.pop("algorithm"), id="missing-algorithm-key"),
        pytest.param(
            lambda sig: sig.pop("transparency_log_entry"),
            id="missing-transparency-key",
        ),
    ],
)
def test_check_requires_all_signature_keys(
    repo_root: Path, tmp_path: Path, mutate: Any
) -> None:
    """An unsigned signature block must still carry all four null fields."""
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    mutate(manifest["signature"])
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "signature block missing required fields" in proc.stderr
    assert "CHECK OK" not in proc.stdout


def test_check_rejects_non_unsigned_top_level_status(
    repo_root: Path, tmp_path: Path
) -> None:
    """Top-level status cannot claim 'signed' while signatures are unverified."""
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    manifest["status"] = "signed"
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "status: expected 'unsigned'" in proc.stderr
    assert "CHECK OK" not in proc.stdout


def test_non_git_repo_root_fails_cleanly(repo_root: Path, tmp_path: Path) -> None:
    """Build exits 2 and --check reports [FAIL] (no traceback) outside a git repo."""
    not_repo = tmp_path / "not-a-repo"
    not_repo.mkdir()
    out = tmp_path / "m.json"
    build_proc = run_manifest(
        repo_root, "--repo-root", str(not_repo), "--output", str(out)
    )
    assert build_proc.returncode == 2
    assert "FATAL:" in build_proc.stderr
    assert "Traceback" not in build_proc.stderr

    valid = build(tmp_path, repo_root)
    check_proc = run_manifest(
        repo_root, "--repo-root", str(not_repo), "--check", str(valid)
    )
    assert check_proc.returncode == 1
    assert "source_identity.git: unable to read git state" in check_proc.stderr
    assert "Traceback" not in check_proc.stderr


def test_run_git_wraps_spawn_and_timeout_errors(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """Missing git binary or git timeout must surface as RuntimeError, not crash."""
    spec = importlib.util.spec_from_file_location(
        "build_release_manifest_under_test",
        REPO_ROOT_FROM_FILE / SCRIPT,
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    def raise_missing(*args: Any, **kwargs: Any) -> Any:
        raise FileNotFoundError("git not found")

    monkeypatch.setattr(module.subprocess, "run", raise_missing)
    with pytest.raises(RuntimeError, match="unable to run git"):
        module.run_git(tmp_path, ["rev-parse", "HEAD"])

    def raise_timeout(*args: Any, **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd=["git"], timeout=30)

    monkeypatch.setattr(module.subprocess, "run", raise_timeout)
    with pytest.raises(RuntimeError, match="unable to run git"):
        module.run_git(tmp_path, ["rev-parse", "HEAD"])


def test_check_rejects_crlf_manifest_bytes(repo_root: Path, tmp_path: Path) -> None:
    """Regression (N1): universal-newline translation must not mask CRLF bytes."""
    out = build(tmp_path, repo_root)
    raw = out.read_bytes()
    assert b"\r\n" not in raw
    out.write_bytes(raw.replace(b"\n", b"\r\n"))
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "canonical form" in proc.stderr
    assert "CHECK OK" not in proc.stdout


@pytest.mark.parametrize(
    "token",
    [
        pytest.param("NaN", id="nan"),
        pytest.param("Infinity", id="infinity"),
        pytest.param("-Infinity", id="negative-infinity"),
        pytest.param("1e400", id="float-overflow"),
    ],
)
def test_review_provenance_rejects_non_finite_numbers(
    repo_root: Path, tmp_path: Path, token: str
) -> None:
    """Regression (N2): NaN/Infinity/1e400 must be rejected at build (exit 2)."""
    synth = make_synthetic_repo(tmp_path, repo_root)
    provenance = synth / "docs/release/provenance.json"
    provenance.parent.mkdir(parents=True)
    provenance.write_text(
        '{"pull_requests": [{"number": 38, "metric": ' + token + "}]}\n",
        encoding="utf-8",
    )
    out = tmp_path / "m.json"
    proc = run_manifest(
        synth,
        "--repo-root",
        str(synth),
        "--review-provenance",
        "docs/release/provenance.json",
        "--output",
        str(out),
        script_root=repo_root,
    )
    assert proc.returncode == 2
    assert "FATAL:" in proc.stderr
    assert "Traceback" not in proc.stderr
    assert not out.exists()


@pytest.mark.parametrize(
    "token",
    [
        pytest.param("NaN", id="nan"),
        pytest.param("Infinity", id="infinity"),
        pytest.param("-Infinity", id="negative-infinity"),
        pytest.param("1e400", id="float-overflow"),
    ],
)
def test_check_rejects_non_finite_manifest_json(
    repo_root: Path, tmp_path: Path, token: str
) -> None:
    """Regression (N2): --check must reject non-RFC 8259 numbers (exit 1)."""
    out = build(tmp_path, repo_root)
    raw = out.read_text(encoding="utf-8")
    out.write_text(raw.replace('"M1"', token), encoding="utf-8")
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "CHECK OK" not in proc.stdout
    assert "Traceback" not in proc.stderr


def test_check_rejects_duplicate_json_keys_in_manifest(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (N6c): duplicate JSON keys in a manifest fail cleanly (exit 1)."""
    out = build(tmp_path, repo_root)
    raw = out.read_text(encoding="utf-8")
    out.write_text(
        raw.replace('"release": "M1"', '"release": "M1", "release": "M1"'),
        encoding="utf-8",
    )
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "CHECK OK" not in proc.stdout
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "section",
    [
        pytest.param("acceptance_evidence", id="acceptance-evidence"),
        pytest.param("live_qualification", id="live-qualification"),
        pytest.param("review_provenance", id="review-provenance"),
    ],
)
@pytest.mark.parametrize(
    "bad_status",
    [
        pytest.param("bogus", id="bogus-status"),
        pytest.param(None, id="missing-status"),
    ],
)
def test_check_rejects_unknown_or_missing_section_status(
    repo_root: Path, tmp_path: Path, section: str, bad_status: Any
) -> None:
    """Regression (N3/NB-3): section status must be 'attached' or 'blocked'."""
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    if bad_status is None:
        manifest[section].pop("status", None)
    else:
        manifest[section]["status"] = bad_status
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "status" in proc.stderr
    assert "CHECK OK" not in proc.stdout


@pytest.mark.parametrize(
    "section,mutation",
    [
        pytest.param(
            "review_provenance",
            lambda m: m.update(
                {
                    "status": "blocked",
                    "pull_requests": {"approved": True},
                    "path": "does-not-exist.json",
                    "sha256": "0" * 64,
                }
            ),
            id="blocked-provenance-with-claims",
        ),
        pytest.param(
            "acceptance_evidence",
            lambda m: m.update(
                {
                    "status": "blocked",
                    "aggregated_report": {
                        "path": "does-not-exist.json",
                        "sha256": "0" * 64,
                    },
                }
            ),
            id="blocked-acceptance-with-report",
        ),
        pytest.param(
            "live_qualification",
            lambda m: m.update(
                {
                    "status": "blocked",
                    "reports": {
                        "spike": {"path": "does-not-exist.json", "sha256": "0" * 64}
                    },
                }
            ),
            id="blocked-live-with-reports",
        ),
    ],
)
def test_check_rejects_blocked_sections_with_attached_payloads(
    repo_root: Path, tmp_path: Path, section: str, mutation: Any
) -> None:
    """Regression (N3): 'blocked' sections must carry null/empty attachments."""
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    mutation(manifest[section])
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "CHECK OK" not in proc.stdout


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({}, id="empty-object"),
        pytest.param(
            {
                "schema_version": "1.0.0",
                "status": "failed",
                "required_at_ids": ["AT-001-01"],
                "missing_required_at_ids": ["AT-001-01"],
                "unhealthy_sources": [],
                "summary": {
                    "required_total": 1,
                    "passed": 0,
                    "failed": 1,
                    "skipped": 0,
                    "missing": 1,
                    "unhealthy_sources": 0,
                },
                "acceptance_tests": [],
            },
            id="failed-status",
        ),
    ],
)
def test_attach_rejects_failed_or_hollow_at_report_at_build_and_check(
    repo_root: Path, tmp_path: Path, payload: dict[str, Any]
) -> None:
    """Regression (N3): attached AT reports must have passing acceptance status."""
    synth = make_synthetic_repo(tmp_path, repo_root)
    at_report = synth / "docs/release/at-all-report.json"
    at_report.parent.mkdir(parents=True)
    at_report.write_text(json.dumps(payload) + "\n", encoding="utf-8")

    build_proc = run_manifest(
        synth,
        "--repo-root",
        str(synth),
        "--at-all-report",
        "docs/release/at-all-report.json",
        "--output",
        str(tmp_path / "m.json"),
        script_root=repo_root,
    )
    assert build_proc.returncode == 2
    assert "FATAL:" in build_proc.stderr
    assert "Traceback" not in build_proc.stderr

    at_report.write_text(json.dumps(passing_at_report()) + "\n", encoding="utf-8")
    out = build(
        tmp_path,
        repo_root,
        "--repo-root",
        str(synth),
        "--at-all-report",
        "docs/release/at-all-report.json",
    )
    manifest = load_manifest(out)
    at_report.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    manifest["acceptance_evidence"]["aggregated_report"]["sha256"] = sha256(at_report)
    write_canonical(out, manifest)
    check_proc = run_manifest(synth, "--check", str(out), script_root=repo_root)
    assert check_proc.returncode == 1
    assert "CHECK OK" not in check_proc.stdout


def test_check_rejects_tampered_embedded_pull_requests(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (N3/NB-2): embedded pull_requests must equal the digested file."""
    synth = make_synthetic_repo(tmp_path, repo_root)
    provenance = synth / "docs/release/provenance.json"
    provenance.parent.mkdir(parents=True)
    provenance.write_text(json.dumps(valid_provenance()) + "\n", encoding="utf-8")
    out = build(
        tmp_path,
        repo_root,
        "--repo-root",
        str(synth),
        "--review-provenance",
        "docs/release/provenance.json",
    )
    manifest = load_manifest(out)
    manifest["review_provenance"]["pull_requests"]["pull_requests"][0][
        "peer_review"
    ] = "TAMPERED"
    write_canonical(out, manifest)
    proc = run_manifest(synth, "--check", str(out), script_root=repo_root)
    assert proc.returncode == 1
    assert "pull_requests" in proc.stderr
    assert "CHECK OK" not in proc.stdout


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({}, id="empty-object"),
        pytest.param({"pull_requests": []}, id="empty-pr-list"),
        pytest.param({"pull_requests": ["not-an-object"]}, id="non-object-entry"),
    ],
)
def test_review_provenance_requires_non_empty_pr_entries(
    repo_root: Path, tmp_path: Path, payload: dict[str, Any]
) -> None:
    """Regression (N3): attached provenance must carry non-empty PR entries."""
    synth = make_synthetic_repo(tmp_path, repo_root)
    provenance = synth / "docs/release/provenance.json"
    provenance.parent.mkdir(parents=True)
    provenance.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    build_proc = run_manifest(
        synth,
        "--repo-root",
        str(synth),
        "--review-provenance",
        "docs/release/provenance.json",
        "--output",
        str(tmp_path / "m.json"),
        script_root=repo_root,
    )
    assert build_proc.returncode == 2
    assert "FATAL:" in build_proc.stderr

    provenance.write_text(json.dumps(valid_provenance()) + "\n", encoding="utf-8")
    out = build(
        tmp_path,
        repo_root,
        "--repo-root",
        str(synth),
        "--review-provenance",
        "docs/release/provenance.json",
    )
    manifest = load_manifest(out)
    provenance.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    manifest["review_provenance"]["pull_requests"] = payload
    manifest["review_provenance"]["sha256"] = sha256(provenance)
    write_canonical(out, manifest)
    check_proc = run_manifest(synth, "--check", str(out), script_root=repo_root)
    assert check_proc.returncode == 1
    assert "CHECK OK" not in check_proc.stdout


def test_check_rejects_inconsistent_gate_status(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (NB-3): exit_code 0 with status 'failed' is inconsistent."""
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    manifest["quality_gates"]["ruff-check"]["status"] = "failed"
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "ruff-check" in proc.stderr
    assert "CHECK OK" not in proc.stdout


@pytest.mark.parametrize(
    "section",
    [
        pytest.param("acceptance_evidence", id="acceptance-evidence"),
        pytest.param("live_qualification", id="live-qualification"),
        pytest.param("review_provenance", id="review-provenance"),
    ],
)
@pytest.mark.parametrize(
    "escape_kind",
    [
        pytest.param("absolute", id="absolute-path"),
        pytest.param("traversal", id="dot-dot-traversal"),
        pytest.param("symlink", id="symlink-escape"),
    ],
)
def test_evidence_paths_confined_to_repo_root(
    repo_root: Path, tmp_path: Path, section: str, escape_kind: str
) -> None:
    """Regression (N4): build and --check reject out-of-repo recorded paths."""
    synth = _make_nested_synth(tmp_path, repo_root)
    outside = tmp_path / "outside-evidence.json"
    if section == "acceptance_evidence":
        outside.write_text(json.dumps(passing_at_report()) + "\n", encoding="utf-8")
    elif section == "live_qualification":
        outside.write_text('{"spike": "synthetic"}\n', encoding="utf-8")
    else:
        outside.write_text(json.dumps(valid_provenance()) + "\n", encoding="utf-8")

    in_repo = synth / "docs/release/evidence.json"
    in_repo.parent.mkdir(parents=True)
    shutil.copyfile(outside, in_repo)

    if escape_kind == "absolute":
        recorded = str(outside)
    elif escape_kind == "traversal":
        recorded = os.path.relpath(outside, synth)
    else:
        link = synth / "docs/release/link.json"
        link.symlink_to(outside)
        recorded = "docs/release/link.json"

    flag = {
        "acceptance_evidence": ["--at-all-report", recorded],
        "live_qualification": ["--live-evidence", f"spike={recorded}"],
        "review_provenance": ["--review-provenance", recorded],
    }[section]
    build_proc = run_manifest(
        synth,
        "--repo-root",
        str(synth),
        *flag,
        "--output",
        str(tmp_path / "m.json"),
        script_root=repo_root,
    )
    assert build_proc.returncode == 2, (section, escape_kind, build_proc.stderr)
    assert "FATAL:" in build_proc.stderr
    assert "Traceback" not in build_proc.stderr

    valid_flag = {
        "acceptance_evidence": [
            "--at-all-report",
            "docs/release/evidence.json",
        ],
        "live_qualification": [
            "--live-evidence",
            "spike=docs/release/evidence.json",
        ],
        "review_provenance": ["--review-provenance", "docs/release/evidence.json"],
    }[section]
    out = build(tmp_path, repo_root, "--repo-root", str(synth), *valid_flag)
    manifest = load_manifest(out)
    if section == "acceptance_evidence":
        manifest["acceptance_evidence"]["aggregated_report"]["path"] = recorded
    elif section == "live_qualification":
        manifest["live_qualification"]["reports"]["spike"]["path"] = recorded
    else:
        manifest["review_provenance"]["path"] = recorded
    write_canonical(out, manifest)
    check_proc = run_manifest(synth, "--check", str(out), script_root=repo_root)
    assert check_proc.returncode == 1, (section, escape_kind, check_proc.stdout)
    assert "CHECK OK" not in check_proc.stdout
    assert "Traceback" not in check_proc.stderr


def _make_nested_synth(tmp_path: Path, repo_root: Path) -> Path:
    """Create synth one level below tmp_path so ../ traversal can reach outside."""
    nested_parent = tmp_path / "nested"
    nested_parent.mkdir()
    return make_synthetic_repo(nested_parent, repo_root)


def test_check_rejects_extra_signature_keys(repo_root: Path, tmp_path: Path) -> None:
    """Regression (N5): unknown signature keys must not print 'Signature: unsigned'."""
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    manifest["signature"]["key_id"] = "attacker-key"
    manifest["signature"]["signature"] = "Zm9yZ2Vk"
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "signature" in proc.stderr
    assert "Signature: unsigned" not in proc.stdout
    assert "CHECK OK" not in proc.stdout


def test_unwritable_output_is_clean_input_error(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (NB-4): directory --output exits 2 with FATAL:, no traceback."""
    target_dir = tmp_path / "already-a-directory"
    target_dir.mkdir()
    proc = run_manifest(repo_root, "--gate", "ruff=0", "--output", str(target_dir))
    assert proc.returncode == 2
    assert "FATAL:" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_describe_signature_invalid_when_keys_missing(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (NB-5): incomplete signature block prints 'Signature: invalid'."""
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    manifest["signature"] = {}
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "Signature: invalid" in proc.stdout
    assert "Signature: unsigned" not in proc.stdout


@pytest.mark.parametrize(
    "section",
    [
        pytest.param("acceptance_evidence", id="acceptance-evidence"),
        pytest.param("live_qualification", id="live-qualification"),
        pytest.param("review_provenance", id="review-provenance"),
    ],
)
@pytest.mark.parametrize(
    "bad_status",
    [
        pytest.param([], id="list-status"),
        pytest.param({}, id="dict-status"),
        pytest.param(["attached"], id="list-of-attached-status"),
    ],
)
def test_check_rejects_unhashable_section_status_without_traceback(
    repo_root: Path, tmp_path: Path, section: str, bad_status: Any
) -> None:
    """Regression (R1): status []/{} in a manifest section must be a clean [FAIL]."""
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    manifest[section]["status"] = bad_status
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1, proc.stderr
    assert "[FAIL]" in proc.stderr
    assert f"{section}.status must be 'attached' or 'blocked'" in proc.stderr
    assert "TypeError" not in proc.stderr
    assert "Traceback" not in proc.stderr
    assert "CHECK OK" not in proc.stdout


@pytest.mark.parametrize(
    "bad_status",
    [
        pytest.param([], id="list-status"),
        pytest.param({}, id="dict-status"),
    ],
)
def test_check_rejects_unhashable_gate_and_attached_report_status(
    repo_root: Path, tmp_path: Path, bad_status: Any
) -> None:
    """Regression (R1): unhashable gate or attached AT report status -> [FAIL]."""
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    manifest["quality_gates"]["ruff-check"]["status"] = bad_status
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1, proc.stderr
    assert "[FAIL]" in proc.stderr
    assert "ruff-check" in proc.stderr
    assert "TypeError" not in proc.stderr
    assert "Traceback" not in proc.stderr

    synth = make_synthetic_repo(tmp_path, repo_root)
    at_report = synth / "docs/release/at-all-report.json"
    at_report.parent.mkdir(parents=True)
    at_report.write_text(json.dumps(passing_at_report()) + "\n", encoding="utf-8")
    out2 = build(
        tmp_path,
        repo_root,
        "--repo-root",
        str(synth),
        "--at-all-report",
        "docs/release/at-all-report.json",
    )
    manifest2 = load_manifest(out2)
    payload = passing_at_report()
    payload["status"] = bad_status
    at_report.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    manifest2["acceptance_evidence"]["aggregated_report"]["sha256"] = sha256(at_report)
    write_canonical(out2, manifest2)
    proc2 = run_manifest(synth, "--check", str(out2), script_root=repo_root)
    assert proc2.returncode == 1, proc2.stderr
    assert "[FAIL]" in proc2.stderr
    assert "aggregated AT report status must be 'passed'" in proc2.stderr
    assert "TypeError" not in proc2.stderr
    assert "Traceback" not in proc2.stderr


@pytest.mark.parametrize(
    "section",
    [
        pytest.param("acceptance_evidence", id="acceptance-evidence"),
        pytest.param("live_qualification", id="live-qualification"),
        pytest.param("review_provenance", id="review-provenance"),
    ],
)
@pytest.mark.parametrize(
    "nul_path",
    [
        pytest.param("docs/release/evidence.json\x00", id="trailing-nul"),
        pytest.param("docs/\x00/evidence.json", id="middle-nul"),
        pytest.param("\x00", id="only-nul"),
    ],
)
def test_check_rejects_nul_byte_in_recorded_evidence_paths(
    repo_root: Path, tmp_path: Path, section: str, nul_path: str
) -> None:
    """Regression (R2): embedded NUL in a recorded path must be a clean [FAIL]."""
    synth = make_synthetic_repo(tmp_path, repo_root)
    evidence = synth / "docs/release/evidence.json"
    evidence.parent.mkdir(parents=True)
    if section == "acceptance_evidence":
        evidence.write_text(json.dumps(passing_at_report()) + "\n", encoding="utf-8")
        flag = ["--at-all-report", "docs/release/evidence.json"]
    elif section == "live_qualification":
        evidence.write_text('{"spike": "synthetic"}\n', encoding="utf-8")
        flag = ["--live-evidence", "spike=docs/release/evidence.json"]
    else:
        evidence.write_text(json.dumps(valid_provenance()) + "\n", encoding="utf-8")
        flag = ["--review-provenance", "docs/release/evidence.json"]

    out = build(tmp_path, repo_root, "--repo-root", str(synth), *flag)
    manifest = load_manifest(out)
    if section == "acceptance_evidence":
        manifest["acceptance_evidence"]["aggregated_report"]["path"] = nul_path
    elif section == "live_qualification":
        manifest["live_qualification"]["reports"]["spike"]["path"] = nul_path
    else:
        manifest["review_provenance"]["path"] = nul_path
    write_canonical(out, manifest)

    proc = run_manifest(synth, "--check", str(out), script_root=repo_root)
    assert proc.returncode == 1, proc.stderr
    assert "[FAIL]" in proc.stderr
    assert "NUL" in proc.stderr
    assert "embedded null byte" not in proc.stderr
    assert "ValueError" not in proc.stderr
    assert "Traceback" not in proc.stderr
    assert "CHECK OK" not in proc.stdout


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(b'{"release": "M1\x00"}\n', id="nul-inside-string"),
        pytest.param(b'{"release": "M1"}\x00\n', id="nul-after-document"),
        pytest.param(b"\x00", id="nul-only"),
    ],
)
def test_check_rejects_raw_nul_bytes_in_manifest(
    repo_root: Path, tmp_path: Path, raw: bytes
) -> None:
    """Regression (R2): raw NUL bytes in the manifest file fail cleanly (exit 1)."""
    target = tmp_path / "nul-manifest.json"
    target.write_bytes(raw)
    proc = run_manifest(repo_root, "--check", str(target))
    assert proc.returncode == 1, proc.stderr
    assert "[FAIL] unable to load manifest" in proc.stderr
    assert "Traceback" not in proc.stderr
    assert "CHECK OK" not in proc.stdout


def test_check_rejects_lone_surrogate_escape_without_traceback(
    repo_root: Path, tmp_path: Path
) -> None:
    """Escaped lone surrogates must not crash canonical UTF-8 re-encoding."""
    target = tmp_path / "surrogate-manifest.json"
    target.write_bytes(b'{"release": "\\ud800"}\n')
    proc = run_manifest(repo_root, "--check", str(target))
    assert proc.returncode == 1, proc.stderr
    assert "[FAIL]" in proc.stderr
    assert "Traceback" not in proc.stderr
    assert "CHECK OK" not in proc.stdout


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param(
            lambda m: m["safety_attestations"].pop("release_signature"),
            id="missing-release-signature-attestation",
        ),
        pytest.param(
            lambda m: m["safety_attestations"].update(release_signature="signed"),
            id="wrong-release-signature-attestation",
        ),
        pytest.param(
            lambda m: m["safety_attestations"].update(release_signature=None),
            id="null-release-signature-attestation",
        ),
        pytest.param(
            lambda m: m["safety_attestations"].update(release_signature="unsigned"),
            id="unsigned-release-signature-attestation",
        ),
        pytest.param(
            lambda m: m["safety_attestations"].update(release_signature=[]),
            id="list-release-signature-attestation",
        ),
        pytest.param(
            lambda m: m["safety_attestations"].update(release_signature={}),
            id="dict-release-signature-attestation",
        ),
        pytest.param(
            lambda m: m.update(safety_attestations={}),
            id="empty-safety-attestations",
        ),
        pytest.param(
            lambda m: m.update(safety_attestations=[]),
            id="list-safety-attestations",
        ),
        pytest.param(
            lambda m: m.pop("safety_attestations"),
            id="absent-safety-attestations",
        ),
    ],
)
def test_check_failed_without_blocked_attestation_does_not_print_bare_unsigned(
    repo_root: Path, tmp_path: Path, mutation: Any
) -> None:
    """Regression (R3): CHECK FAILED without a valid release_signature attestation
    must print 'Signature: invalid (...)', never 'Signature: unsigned'."""
    out = build(tmp_path, repo_root)
    manifest = load_manifest(out)
    mutation(manifest)
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1, proc.stderr
    assert "CHECK FAILED" in proc.stdout
    assert "Signature: unsigned" not in proc.stdout
    assert "Signature: invalid (unattested:" in proc.stdout
    assert "safety_attestations" in proc.stderr
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "flag",
    [
        pytest.param("--at-all-report", id="at-all-report-nul"),
        pytest.param("--live-evidence", id="live-evidence-nul"),
        pytest.param("--review-provenance", id="review-provenance-nul"),
    ],
)
def test_build_rejects_embedded_nul_evidence_path_without_traceback(
    repo_root: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], flag: str
) -> None:
    """Regression (R2): in-process build with NUL evidence path exits 2 cleanly."""
    spec = importlib.util.spec_from_file_location(
        "build_release_manifest_nul_under_test",
        REPO_ROOT_FROM_FILE / SCRIPT,
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    out = tmp_path / "nul-build-manifest.json"
    value = (
        "spike=docs/release/live.json\x00"
        if flag == "--live-evidence"
        else "docs/release/evidence.json\x00"
    )
    rc = module.main(
        [
            "--repo-root",
            str(repo_root),
            flag,
            value,
            "--gate",
            "ruff-check=0",
            "--output",
            str(out),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "FATAL:" in captured.err
    assert "NUL" in captured.err
    assert "Traceback" not in captured.err
    assert not out.exists()


def test_attach_rejects_incomplete_summary_count_at_build_and_check(
    repo_root: Path, tmp_path: Path
) -> None:
    """An aggregated report recording incomplete > 0 cannot pass acceptance."""
    synth = make_synthetic_repo(tmp_path, repo_root)
    at_report = synth / "docs/release/at-all-report.json"
    at_report.parent.mkdir(parents=True)
    payload = passing_at_report()
    payload["summary"]["incomplete"] = 1
    at_report.write_text(json.dumps(payload) + "\n", encoding="utf-8")

    build_proc = run_manifest(
        synth,
        "--repo-root",
        str(synth),
        "--at-all-report",
        "docs/release/at-all-report.json",
        "--output",
        str(tmp_path / "m.json"),
        script_root=repo_root,
    )
    assert build_proc.returncode == 2
    assert "incomplete" in build_proc.stderr
    assert "Traceback" not in build_proc.stderr

    payload["summary"]["incomplete"] = 0
    at_report.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    out = build(
        tmp_path,
        repo_root,
        "--repo-root",
        str(synth),
        "--at-all-report",
        "docs/release/at-all-report.json",
    )
    manifest = load_manifest(out)
    payload["summary"]["incomplete"] = 1
    at_report.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    manifest["acceptance_evidence"]["aggregated_report"]["sha256"] = sha256(at_report)
    write_canonical(out, manifest)
    check_proc = run_manifest(synth, "--check", str(out), script_root=repo_root)
    assert check_proc.returncode == 1
    assert "incomplete" in check_proc.stderr
    assert "CHECK OK" not in check_proc.stdout


def test_no_pytest_skip_guards_for_locked_aiosqlite() -> None:
    """Regression (B1): aiosqlite is locked in dev; no test may silently skip."""
    guard_name = "import" + "orskip"
    offenders: list[str] = []
    for path in sorted((REPO_ROOT_FROM_FILE / "tests").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = (
                func.attr
                if isinstance(func, ast.Attribute)
                else func.id
                if isinstance(func, ast.Name)
                else None
            )
            if name == guard_name:
                offenders.append(
                    f"{path.relative_to(REPO_ROOT_FROM_FILE)}:{node.lineno}"
                )
    assert offenders == []


def _build_attached_synth_manifest(
    tmp_path: Path, repo_root: Path, section: str
) -> tuple[Path, Path, Path]:
    synth = make_synthetic_repo(tmp_path, repo_root)
    evidence = synth / "docs/release/evidence.json"
    evidence.parent.mkdir(parents=True, exist_ok=True)
    if section == "acceptance_evidence":
        evidence.write_text(json.dumps(passing_at_report()) + "\n", encoding="utf-8")
        flag = ["--at-all-report", "docs/release/evidence.json"]
    elif section == "live_qualification":
        evidence.write_text('{"spike": "synthetic"}\n', encoding="utf-8")
        flag = ["--live-evidence", "spike=docs/release/evidence.json"]
    else:
        evidence.write_text(json.dumps(valid_provenance()) + "\n", encoding="utf-8")
        flag = ["--review-provenance", "docs/release/evidence.json"]
    out = build(tmp_path, repo_root, "--repo-root", str(synth), *flag)
    return synth, out, evidence


def _set_recorded_path(manifest: dict[str, Any], section: str, value: str) -> None:
    if section == "acceptance_evidence":
        manifest["acceptance_evidence"]["aggregated_report"]["path"] = value
    elif section == "live_qualification":
        manifest["live_qualification"]["reports"]["spike"]["path"] = value
    else:
        manifest["review_provenance"]["path"] = value


@pytest.mark.parametrize(
    "section",
    [
        pytest.param("acceptance_evidence", id="acceptance-evidence"),
        pytest.param("live_qualification", id="live-qualification"),
        pytest.param("review_provenance", id="review-provenance"),
    ],
)
def test_check_rejects_enametoolong_recorded_path_without_traceback(
    repo_root: Path, tmp_path: Path, section: str
) -> None:
    """Regression (NB-1): >255-byte path component -> clean [FAIL] exit 1."""
    synth, out, _ = _build_attached_synth_manifest(tmp_path, repo_root, section)
    manifest = load_manifest(out)
    _set_recorded_path(manifest, section, "docs/release/" + "a" * 5000 + ".json")
    write_canonical(out, manifest)

    proc = run_manifest(synth, "--check", str(out), script_root=repo_root)
    assert proc.returncode == 1, proc.stderr
    assert "[FAIL]" in proc.stderr
    assert "Traceback" not in proc.stderr
    assert "OSError" not in proc.stderr
    assert "CHECK OK" not in proc.stdout


@pytest.mark.parametrize(
    "section",
    [
        pytest.param("acceptance_evidence", id="acceptance-evidence"),
        pytest.param("live_qualification", id="live-qualification"),
        pytest.param("review_provenance", id="review-provenance"),
    ],
)
@pytest.mark.parametrize(
    "loop_kind",
    [pytest.param("self", id="self-loop"), pytest.param("mutual", id="mutual-loop")],
)
def test_check_rejects_symlink_loop_recorded_path_without_traceback(
    repo_root: Path, tmp_path: Path, section: str, loop_kind: str
) -> None:
    """Regression (NB-1): symlink loop in recorded path -> clean [FAIL] exit 1."""
    synth, out, _ = _build_attached_synth_manifest(tmp_path, repo_root, section)
    release_dir = synth / "docs/release"
    if loop_kind == "self":
        (release_dir / "loop.json").symlink_to("loop.json")
        recorded = "docs/release/loop.json"
    else:
        (release_dir / "loop-a.json").symlink_to("loop-b.json")
        (release_dir / "loop-b.json").symlink_to("loop-a.json")
        recorded = "docs/release/loop-a.json"

    manifest = load_manifest(out)
    _set_recorded_path(manifest, section, recorded)
    write_canonical(out, manifest)

    proc = run_manifest(synth, "--check", str(out), script_root=repo_root)
    assert proc.returncode == 1, proc.stderr
    assert "[FAIL]" in proc.stderr
    assert "Traceback" not in proc.stderr
    assert "RuntimeError" not in proc.stderr
    assert "CHECK OK" not in proc.stdout


@pytest.mark.parametrize(
    "mode",
    [pytest.param("build", id="build"), pytest.param("check", id="check")],
)
def test_main_rejects_nul_repo_root_without_traceback(
    repo_root: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    mode: str,
) -> None:
    """Regression (NB-2): in-process NUL --repo-root -> FATAL: exit 2, no traceback."""
    spec = importlib.util.spec_from_file_location(
        "build_release_manifest_repo_root_nul_under_test",
        REPO_ROOT_FROM_FILE / SCRIPT,
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    valid = build(tmp_path, repo_root)
    out = tmp_path / "nul-repo-root-manifest.json"
    argv = ["--repo-root", str(repo_root) + "\x00"]
    if mode == "check":
        argv += ["--check", str(valid)]
    else:
        argv += ["--gate", "ruff-check=0", "--output", str(out)]

    rc = module.main(argv)
    captured = capsys.readouterr()
    assert rc == 2
    assert "FATAL:" in captured.err
    assert "Traceback" not in captured.err
    assert not out.exists()
