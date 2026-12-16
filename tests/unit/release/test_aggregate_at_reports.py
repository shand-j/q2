"""Unit tests for scripts/release/aggregate_at_reports.py (synthetic inputs only)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT = Path("scripts/release/aggregate_at_reports.py")
FIXTURE_REPORTS = Path("tests/fixtures/release/reports")

REQUIRED_IDS = [
    f"AT-{prd:03d}-{seq:02d}"
    for prd, count in ((1, 5), (2, 4), (3, 5), (4, 5), (5, 5))
    for seq in range(1, count + 1)
]


def run_aggregator(
    repo_root: Path,
    reports_dir: Path,
    output: Path,
    *extra: str,
) -> subprocess.CompletedProcess[str]:
    """Run the aggregator script against a synthetic reports directory."""
    return subprocess.run(
        [
            sys.executable,
            str(repo_root / SCRIPT),
            "--reports-dir",
            str(reports_dir),
            "--output",
            str(output),
            *extra,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def write_report(
    path: Path,
    entries: dict[str, dict[str, str]],
    *,
    suite: str = "synthetic-full",
    status: str = "passed",
    exit_status: int = 0,
) -> None:
    """Write a minimal synthetic plugin report mapping AT IDs to node outcomes."""
    acceptance = []
    for at_id in sorted(entries):
        cases = [
            {"nodeid": nodeid, "outcome": outcome}
            for nodeid, outcome in sorted(entries[at_id].items())
        ]
        outcomes = [c["outcome"] for c in cases]
        acceptance.append(
            {
                "at_id": at_id,
                "cases": cases,
                "failed": outcomes.count("failed"),
                "passed": outcomes.count("passed"),
                "skipped": outcomes.count("skipped"),
                "status": "failed"
                if "failed" in outcomes
                else ("passed" if "passed" in outcomes else "skipped"),
                "tests": sorted(entries[at_id]),
            }
        )
    path.write_text(
        json.dumps(
            {
                "schema_version": "1.1.0",
                "suite": suite,
                "status": status,
                "exit_status": exit_status,
                "summary": {
                    "total": len(acceptance),
                    "passed": sum(1 for e in acceptance if e["status"] == "passed"),
                    "failed": sum(1 for e in acceptance if e["status"] == "failed"),
                    "skipped": sum(1 for e in acceptance if e["status"] == "skipped"),
                    "invalid_ids": [],
                },
                "acceptance_tests": acceptance,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def test_partial_run_records_missing_and_exits_nonzero(
    repo_root: Path, tmp_path: Path
) -> None:
    proc = run_aggregator(
        repo_root, repo_root / FIXTURE_REPORTS, tmp_path / "at-all-report.json"
    )
    assert proc.returncode == 1
    combined = json.loads((tmp_path / "at-all-report.json").read_text(encoding="utf-8"))
    assert combined["schema_version"] == "1.0.0"
    assert combined["required_at_ids"] == REQUIRED_IDS
    assert combined["summary"]["missing"] == len(REQUIRED_IDS) - 4
    assert combined["summary"]["failed"] == 2  # AT-001-01 (merged) + AT-001-02
    assert set(combined["missing_required_at_ids"]) == set(REQUIRED_IDS) - {
        "AT-001-01",
        "AT-001-02",
        "AT-002-01",
        "AT-003-01",
    }
    by_id = {e["at_id"]: e for e in combined["acceptance_tests"]}
    assert by_id["AT-001-01"]["status"] == "failed"
    assert by_id["AT-001-01"]["failed"] == 1
    assert by_id["AT-001-01"]["passed"] == 1
    assert by_id["AT-001-02"]["status"] == "failed"
    assert by_id["AT-002-01"]["status"] == "passed"
    assert by_id["AT-003-01"]["status"] == "passed"
    missing = [e for e in combined["acceptance_tests"] if e["status"] == "missing"]
    assert len(missing) == len(REQUIRED_IDS) - 4
    assert all(e["cases"] == [] for e in missing)
    assert len(combined["sources"]) == 2


def test_allow_partial_exits_zero_but_status_stays_failed(
    repo_root: Path, tmp_path: Path
) -> None:
    proc = run_aggregator(
        repo_root,
        repo_root / FIXTURE_REPORTS,
        tmp_path / "at-all-report.json",
        "--allow-partial",
    )
    assert proc.returncode == 0
    combined = json.loads((tmp_path / "at-all-report.json").read_text(encoding="utf-8"))
    assert combined["status"] == "failed"
    assert combined["summary"]["missing"] > 0


def test_merge_conflict_prefers_later_sorted_source(
    repo_root: Path, tmp_path: Path
) -> None:
    proc = run_aggregator(
        repo_root, repo_root / FIXTURE_REPORTS, tmp_path / "at-all-report.json"
    )
    assert proc.returncode == 1
    combined = json.loads((tmp_path / "at-all-report.json").read_text(encoding="utf-8"))
    assert len(combined["conflicts"]) == 1
    conflict = combined["conflicts"][0]
    assert conflict["at_id"] == "AT-001-01"
    assert conflict["nodeid"] == "tests/synthetic/test_beta.py::test_beta_contract"
    assert conflict["kept"]["outcome"] == "failed"
    assert conflict["kept"]["source"].endswith("at-002-report.json")
    assert conflict["discarded"]["outcome"] == "passed"
    by_id = {e["at_id"]: e for e in combined["acceptance_tests"]}
    beta = next(
        c
        for c in by_id["AT-001-01"]["cases"]
        if c["nodeid"] == "tests/synthetic/test_beta.py::test_beta_contract"
    )
    assert beta["outcome"] == "failed"
    assert by_id["AT-001-01"]["status"] == "failed"


def test_all_required_passed_exits_zero_with_extra_reported(
    repo_root: Path, tmp_path: Path
) -> None:
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    write_report(
        reports_dir / "at-001-report.json",
        {
            at_id: {f"tests/synthetic/test_{at_id.lower()}.py::test_ok": "passed"}
            for at_id in REQUIRED_IDS[:9]
        },
    )
    write_report(
        reports_dir / "at-002-report.json",
        {
            **{
                at_id: {f"tests/synthetic/test_{at_id.lower()}.py::test_ok": "passed"}
                for at_id in REQUIRED_IDS[9:]
            },
            "AT-009-04": {"tests/synthetic/test_extra.py::test_ok": "passed"},
        },
    )
    # The combined output lands inside the reports dir and must be excluded
    # from subsequent aggregation runs.
    out = reports_dir / "at-all-report.json"
    proc = run_aggregator(repo_root, reports_dir, out)
    assert proc.returncode == 0, proc.stderr
    combined = json.loads(out.read_text(encoding="utf-8"))
    assert combined["status"] == "passed"
    assert combined["summary"]["passed"] == len(REQUIRED_IDS)
    assert combined["summary"]["missing"] == 0
    assert [e["at_id"] for e in combined["extra_acceptance_tests"]] == ["AT-009-04"]
    proc2 = run_aggregator(repo_root, reports_dir, tmp_path / "again.json")
    assert proc2.returncode == 0
    again = json.loads((tmp_path / "again.json").read_text(encoding="utf-8"))
    assert again["summary"]["passed"] == len(REQUIRED_IDS)


def test_no_reports_found_is_input_error(repo_root: Path, tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    proc = run_aggregator(repo_root, empty, tmp_path / "out.json")
    assert proc.returncode == 2
    assert "no at-*-report.json" in proc.stderr


def test_malformed_report_is_input_error(repo_root: Path, tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "at-001-report.json").write_text("{not json", encoding="utf-8")
    proc = run_aggregator(repo_root, reports, tmp_path / "out.json")
    assert proc.returncode == 2
    assert "invalid JSON" in proc.stderr


def test_report_without_acceptance_tests_is_input_error(
    repo_root: Path, tmp_path: Path
) -> None:
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "at-001-report.json").write_text(
        json.dumps({"schema_version": "1.1.0"}), encoding="utf-8"
    )
    proc = run_aggregator(repo_root, reports, tmp_path / "out.json")
    assert proc.returncode == 2
    assert "acceptance_tests" in proc.stderr


def test_aggregate_function_merges_skipped_status(repo_root: Path) -> None:
    sys.path.insert(0, str(repo_root / "scripts"))
    try:
        from release.aggregate_at_reports import aggregate
    finally:
        sys.path.pop(0)
    reports_dir = repo_root / FIXTURE_REPORTS
    combined: dict[str, Any] = aggregate(reports_dir)
    assert combined["status"] == "failed"
    assert combined["summary"]["conflicts"] == 1
