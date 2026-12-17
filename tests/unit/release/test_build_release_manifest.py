"""Unit tests for scripts/release/build_release_manifest.py (synthetic inputs)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path("scripts/release/build_release_manifest.py")
REPO_ROOT_FROM_FILE = Path(__file__).resolve().parents[3]


def run_manifest(repo_root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run the manifest builder script."""
    return subprocess.run(
        [sys.executable, str(repo_root / SCRIPT), *args],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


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
    at_report = tmp_path / "at-all-report.json"
    at_report.write_text('{"schema_version": "1.0.0"}\n', encoding="utf-8")
    live = tmp_path / "spike-live.json"
    live.write_text('{"spike": "synthetic"}\n', encoding="utf-8")
    provenance = tmp_path / "provenance.json"
    provenance.write_text('{"pull_requests": []}\n', encoding="utf-8")

    out = build(
        tmp_path,
        repo_root,
        "--at-all-report",
        str(at_report),
        "--live-evidence",
        f"spike-live={live}",
        "--review-provenance",
        str(provenance),
    )
    manifest = load_manifest(out)
    assert manifest["acceptance_evidence"]["status"] == "attached"
    assert manifest["acceptance_evidence"]["aggregated_report"]["sha256"] == sha256(
        at_report
    )
    assert manifest["live_qualification"]["status"] == "attached"
    assert manifest["live_qualification"]["reports"]["spike-live"]["sha256"] == (
        sha256(live)
    )
    assert manifest["review_provenance"]["status"] == "attached"
    assert manifest["review_provenance"]["pull_requests"] == {"pull_requests": []}

    proc = run_manifest(repo_root, "--check", str(out))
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
    at_report = tmp_path / "at-all-report.json"
    at_report.write_text('{"schema_version": "1.0.0"}\n', encoding="utf-8")
    out = build(tmp_path, repo_root, "--at-all-report", str(at_report))
    manifest = load_manifest(out)
    manifest["acceptance_evidence"]["aggregated_report"] = None
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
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
    at_report = tmp_path / "at-all-report.json"
    at_report.write_text('{"schema_version": "1.0.0"}\n', encoding="utf-8")
    live = tmp_path / "spike-live.json"
    live.write_text('{"spike": "synthetic"}\n', encoding="utf-8")
    provenance = tmp_path / "provenance.json"
    provenance.write_text('{"pull_requests": []}\n', encoding="utf-8")
    base = load_manifest(
        build(
            tmp_path,
            repo_root,
            "--at-all-report",
            str(at_report),
            "--live-evidence",
            f"spike-live={live}",
            "--review-provenance",
            str(provenance),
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
        proc = run_manifest(repo_root, "--check", str(target))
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
    bad = tmp_path / "bad-provenance.json"
    bad.write_text(payload, encoding="utf-8")
    proc = run_manifest(
        repo_root,
        "--review-provenance",
        str(bad),
        "--output",
        str(tmp_path / "m.json"),
    )
    assert proc.returncode == 2
    assert "review-provenance" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_check_rejects_attached_empty_live_reports(
    repo_root: Path, tmp_path: Path
) -> None:
    """live_qualification.status 'attached' requires a non-empty reports map."""
    live = tmp_path / "spike-live.json"
    live.write_text('{"spike": "synthetic"}\n', encoding="utf-8")
    out = build(tmp_path, repo_root, "--live-evidence", f"spike-live={live}")
    manifest = load_manifest(out)
    manifest["live_qualification"] = {"status": "attached", "reports": {}}
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
    assert proc.returncode == 1
    assert "live_qualification.reports must be non-empty" in proc.stderr
    assert "CHECK OK" not in proc.stdout


def test_check_rejects_attached_non_object_pull_requests(
    repo_root: Path, tmp_path: Path
) -> None:
    """review_provenance.status 'attached' requires object pull_requests."""
    provenance = tmp_path / "provenance.json"
    provenance.write_text('{"pull_requests": []}\n', encoding="utf-8")
    out = build(tmp_path, repo_root, "--review-provenance", str(provenance))
    manifest = load_manifest(out)
    manifest["review_provenance"]["pull_requests"] = None
    write_canonical(out, manifest)
    proc = run_manifest(repo_root, "--check", str(out))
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
