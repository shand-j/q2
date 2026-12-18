"""Unit tests for scripts/release/aggregate_at_reports.py (synthetic inputs only)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

SCRIPT = Path("scripts/release/aggregate_at_reports.py")
FIXTURE_REPORTS = Path("tests/fixtures/release/reports")
BUNDLE = Path("prd/Agentic-QE-PRDs.yaml")
REPO_ROOT_FROM_FILE = Path(__file__).resolve().parents[3]


def _load_aggregator_module() -> Any:
    """Load the aggregator module by path without mutating sys.path."""
    spec = importlib.util.spec_from_file_location(
        "aggregate_at_reports_under_test",
        REPO_ROOT_FROM_FILE / SCRIPT,
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


AGG = _load_aggregator_module()

# Derived from the real PRD bundle at collection time — never hardcoded here.
REQUIRED_IDS = AGG.load_required_at_ids(REPO_ROOT_FROM_FILE / BUNDLE)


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
    entries: dict[str, dict[str, Any]],
    *,
    suite: str = "synthetic-full",
    status: str = "passed",
    exit_status: int = 0,
    invalid_ids: list[str] | None = None,
) -> None:
    """Write a minimal synthetic plugin report mapping AT IDs to node outcomes."""
    acceptance = []
    for at_id in sorted(entries):
        cases = [
            {"nodeid": nodeid, "outcome": outcome}
            for nodeid, outcome in sorted(entries[at_id].items())
        ]
        outcomes = [c["outcome"] for c in cases if isinstance(c["outcome"], str)]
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
                    "invalid_ids": sorted(invalid_ids or []),
                },
                "acceptance_tests": acceptance,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def all_passed_entries() -> tuple[dict[str, dict[str, str]], dict[str, dict[str, str]]]:
    """Split the required IDs into two all-passed report entry maps."""
    half = len(REQUIRED_IDS) // 2
    first = {
        at_id: {f"tests/synthetic/test_{at_id.lower()}.py::test_ok": "passed"}
        for at_id in REQUIRED_IDS[:half]
    }
    second = {
        at_id: {f"tests/synthetic/test_{at_id.lower()}.py::test_ok": "passed"}
        for at_id in REQUIRED_IDS[half:]
    }
    return first, second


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
    combined: dict[str, Any] = AGG.aggregate(
        repo_root / FIXTURE_REPORTS, required_ids=REQUIRED_IDS
    )
    assert combined["status"] == "failed"
    assert combined["summary"]["conflicts"] == 1


def test_required_at_ids_match_bundle_milestones(repo_root: Path) -> None:
    """Derived required set must equal an independent parse of the bundle."""
    bundle = yaml.safe_load((repo_root / BUNDLE).read_text(encoding="utf-8"))
    expected = sorted(
        test["id"]
        for milestone in bundle["milestones"]
        if milestone["id"] in AGG.RELEASE_MILESTONES
        for prd_id in milestone["prds"]
        for test in next(p for p in bundle["prds"] if p["id"] == prd_id)[
            "acceptance_tests"
        ]
    )
    derived = AGG.load_required_at_ids(repo_root / BUNDLE)
    assert derived == expected
    assert derived == REQUIRED_IDS
    assert len(derived) == 24
    assert all(AGG.AT_ID_PATTERN.match(at_id) for at_id in derived)
    assert {at_id[:6] for at_id in derived} == {
        "AT-001",
        "AT-002",
        "AT-003",
        "AT-004",
        "AT-005",
    }


@pytest.mark.parametrize(
    "bundle_data",
    [
        pytest.param(
            {
                "prds": [],
                "milestones": [
                    {"id": "M0", "prds": []},
                    {"id": "M1", "prds": []},
                ],
            },
            id="no-acceptance-tests-in-scope",
        ),
        pytest.param(
            {
                "prds": [{"id": "PRD-001", "acceptance_tests": []}],
                "milestones": [{"id": "M1", "prds": ["PRD-404"]}],
            },
            id="milestone-references-unknown-prd",
        ),
        pytest.param(
            {"prds": [], "milestones": "not-a-list"},
            id="malformed-milestones",
        ),
        pytest.param(
            {
                "prds": [{"id": "PRD-001", "acceptance_tests": [{"id": "bad"}]}],
                "milestones": [{"id": "M1", "prds": ["PRD-001"]}],
            },
            id="malformed-acceptance-test-id",
        ),
    ],
)
def test_required_at_ids_fail_closed_on_bad_bundle(
    tmp_path: Path, bundle_data: dict[str, Any]
) -> None:
    bundle = tmp_path / "bundle.yaml"
    bundle.write_text(yaml.safe_dump(bundle_data), encoding="utf-8")
    with pytest.raises(ValueError):
        AGG.load_required_at_ids(bundle)


def test_missing_bundle_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        AGG.load_required_at_ids(tmp_path / "absent.yaml")


def test_cli_missing_bundle_is_input_error(repo_root: Path, tmp_path: Path) -> None:
    proc = run_aggregator(
        repo_root,
        repo_root / FIXTURE_REPORTS,
        tmp_path / "out.json",
        "--bundle",
        str(tmp_path / "absent.yaml"),
    )
    assert proc.returncode == 2
    assert "unable to load PRD bundle" in proc.stderr


@pytest.mark.parametrize(
    "bad_outcome",
    [
        pytest.param("error", id="error-outcome"),
        pytest.param(None, id="null-outcome"),
        pytest.param(["passed"], id="list-outcome"),
        pytest.param({"outcome": "passed"}, id="dict-outcome"),
    ],
)
def test_invalid_case_outcome_is_input_error(
    repo_root: Path, tmp_path: Path, bad_outcome: Any
) -> None:
    """Unknown, null, or non-string case outcomes must fail closed (exit 2)."""
    reports = tmp_path / "reports"
    reports.mkdir()
    write_report(
        reports / "at-001-report.json",
        {"AT-001-01": {"tests/synthetic/test_bad.py::test_bad": bad_outcome}},
    )
    proc = run_aggregator(repo_root, reports, tmp_path / "out.json")
    assert proc.returncode == 2
    assert "invalid outcome" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_mixed_passed_unknown_outcome_fails_closed(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression: passed + unknown used to aggregate as passed and exit 0."""
    reports = tmp_path / "reports"
    reports.mkdir()
    write_report(
        reports / "at-001-report.json",
        {
            "AT-001-01": {
                "tests/synthetic/test_ok.py::test_ok": "passed",
                "tests/synthetic/test_bad.py::test_bad": "error",
            }
        },
    )
    proc = run_aggregator(repo_root, reports, tmp_path / "out.json")
    assert proc.returncode == 2, proc.stderr
    assert "invalid outcome" in proc.stderr


def test_all_required_skipped_exits_nonzero_without_allow_partial(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression: all present but one skipped used to exit 0 (treated as partial)."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    skipped_id = REQUIRED_IDS[0]
    other_ids = REQUIRED_IDS[1:]
    half = len(other_ids) // 2
    entries1 = {
        at_id: {"tests/synthetic/test_ok.py::test_ok": "passed"}
        for at_id in other_ids[:half]
    }
    entries1[skipped_id] = {"tests/synthetic/test_skip.py::test_skip": "skipped"}
    entries2 = {
        at_id: {"tests/synthetic/test_ok.py::test_ok": "passed"}
        for at_id in other_ids[half:]
    }
    write_report(reports_dir / "at-001-report.json", entries1)
    write_report(reports_dir / "at-002-report.json", entries2)

    out = tmp_path / "at-all-report.json"
    proc = run_aggregator(repo_root, reports_dir, out)
    assert proc.returncode == 1, proc.stderr
    combined = json.loads(out.read_text(encoding="utf-8"))
    assert combined["status"] == "partial"
    assert combined["summary"]["skipped"] == 1
    assert combined["summary"]["missing"] == 0

    partial = tmp_path / "partial.json"
    proc2 = run_aggregator(repo_root, reports_dir, partial, "--allow-partial")
    assert proc2.returncode == 0, proc2.stderr
    combined_partial = json.loads(partial.read_text(encoding="utf-8"))
    assert combined_partial["status"] == "partial"


def test_failed_source_session_fails_gate_even_when_all_required_pass(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (B3): an unhealthy source session fails the gate despite all
    required ATs having passed cases."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    first, second = all_passed_entries()
    write_report(
        reports_dir / "at-001-report.json",
        first,
        status="failed",
        exit_status=1,
        invalid_ids=["AT-001"],
    )
    write_report(reports_dir / "at-002-report.json", second)

    out = tmp_path / "at-all-report.json"
    proc = run_aggregator(repo_root, reports_dir, out)
    assert proc.returncode == 1, proc.stderr
    combined = json.loads(out.read_text(encoding="utf-8"))
    assert combined["status"] == "failed"
    assert combined["summary"]["passed"] == len(REQUIRED_IDS)
    assert len(combined["unhealthy_sources"]) == 1
    unhealthy = combined["unhealthy_sources"][0]
    assert unhealthy["file"].endswith("at-001-report.json")
    assert unhealthy["exit_status"] == 1
    assert unhealthy["invalid_ids"] == ["AT-001"]
    assert any("exit_status" in issue for issue in unhealthy["issues"])
    assert any("invalid_ids" in issue for issue in unhealthy["issues"])
    assert "Unhealthy source reports" in proc.stderr

    partial = tmp_path / "partial.json"
    proc2 = run_aggregator(repo_root, reports_dir, partial, "--allow-partial")
    assert proc2.returncode == 0, proc2.stderr
    combined_partial = json.loads(partial.read_text(encoding="utf-8"))
    assert combined_partial["status"] == "failed"
    assert len(combined_partial["unhealthy_sources"]) == 1


def test_failed_source_status_field_alone_fails_gate(
    repo_root: Path, tmp_path: Path
) -> None:
    """A source with status != "passed" (even with exit_status 0) is unhealthy."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    first, second = all_passed_entries()
    write_report(
        reports_dir / "at-001-report.json", first, status="failed", exit_status=0
    )
    write_report(reports_dir / "at-002-report.json", second)

    proc = run_aggregator(repo_root, reports_dir, tmp_path / "out.json")
    assert proc.returncode == 1, proc.stderr
    combined = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert [s["file"] for s in combined["unhealthy_sources"]] == [
        str(reports_dir / "at-001-report.json")
    ]


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda doc: doc.pop("exit_status"), id="missing-exit-status"),
        pytest.param(lambda doc: doc.update(exit_status="1"), id="string-exit-status"),
        pytest.param(lambda doc: doc.update(exit_status=None), id="null-exit-status"),
        pytest.param(
            lambda doc: doc.update(exit_status=True), id="boolean-exit-status"
        ),
        pytest.param(
            lambda doc: doc["summary"].update(invalid_ids="AT-001-01"),
            id="string-invalid-ids",
        ),
        pytest.param(
            lambda doc: doc["summary"].update(invalid_ids=[123]),
            id="non-string-invalid-ids",
        ),
        pytest.param(
            lambda doc: doc.update(summary=["not-a-mapping"]),
            id="list-summary",
        ),
    ],
)
def test_structurally_invalid_source_health_fields_are_input_error(
    repo_root: Path, tmp_path: Path, mutate: Any
) -> None:
    """exit_status/summary.invalid_ids must be well-typed; anything else is exit 2."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    first, second = all_passed_entries()
    write_report(reports_dir / "at-001-report.json", first)
    write_report(reports_dir / "at-002-report.json", second)
    extra = reports_dir / "at-003-report.json"
    write_report(extra, {})
    doc = json.loads(extra.read_text(encoding="utf-8"))
    mutate(doc)
    extra.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    proc = run_aggregator(repo_root, reports_dir, tmp_path / "out.json")
    assert proc.returncode == 2, proc.stderr


def test_deeply_nested_report_json_is_input_error(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (L1): RecursionError on hostile JSON must be a clean exit 2."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    (reports_dir / "at-001-report.json").write_text(
        "[" * 2000 + "]" * 2000, encoding="utf-8"
    )
    proc = run_aggregator(repo_root, reports_dir, tmp_path / "out.json")
    assert proc.returncode == 2
    assert "invalid JSON" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_failed_outcome_dominates_later_passed_conflict(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (L3): an earlier failed nodeid must not be overwritten by a
    later passed one on the same nodeid."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    first, second = all_passed_entries()
    dup_node = "tests/synthetic/test_shared.py::test_shared"
    first[REQUIRED_IDS[0]] = {dup_node: "failed"}
    second[REQUIRED_IDS[0]] = {dup_node: "passed"}
    write_report(reports_dir / "at-001-report.json", first)
    write_report(reports_dir / "at-002-report.json", second)

    out = tmp_path / "at-all-report.json"
    proc = run_aggregator(repo_root, reports_dir, out)
    assert proc.returncode == 1, proc.stderr
    combined = json.loads(out.read_text(encoding="utf-8"))
    by_id = {e["at_id"]: e for e in combined["acceptance_tests"]}
    entry = by_id[REQUIRED_IDS[0]]
    assert entry["status"] == "failed"
    assert entry["cases"] == [
        {
            "nodeid": dup_node,
            "outcome": "failed",
            "source": str(reports_dir / "at-001-report.json"),
        }
    ]
    assert len(combined["conflicts"]) == 1
    conflict = combined["conflicts"][0]
    assert conflict["nodeid"] == dup_node
    assert conflict["kept"]["outcome"] == "failed"
    assert conflict["kept"]["source"].endswith("at-001-report.json")
    assert conflict["discarded"]["outcome"] == "passed"


@pytest.mark.parametrize(
    "bundle_data",
    [
        pytest.param(
            {
                "prds": [{"id": "PRD-001", "acceptance_tests": [{"id": "AT-001-01"}]}],
                "milestones": [{"id": "M1", "prds": ["PRD-001"]}],
            },
            id="missing-M0-milestone",
        ),
        pytest.param(
            {
                "prds": [{"id": "PRD-001", "acceptance_tests": [{"id": "AT-001-01"}]}],
                "milestones": [
                    {"id": "M0", "prds": []},
                    {"id": "M1", "prds": ["PRD-001"]},
                ],
            },
            id="empty-M0-prds",
        ),
        pytest.param(
            {
                "prds": [{"id": "PRD-001", "acceptance_tests": [{"id": "AT-001-01"}]}],
                "milestones": [
                    {"id": "M0", "prds": ["PRD-001"]},
                    {"id": "M1", "prds": []},
                ],
            },
            id="empty-M1-prds",
        ),
    ],
)
def test_required_at_ids_require_all_release_milestones(
    tmp_path: Path, bundle_data: dict[str, Any]
) -> None:
    """Regression (L4): every RELEASE_MILESTONES entry must exist with prds."""
    bundle = tmp_path / "bundle.yaml"
    bundle.write_text(yaml.safe_dump(bundle_data), encoding="utf-8")
    with pytest.raises(ValueError, match="milestone"):
        AGG.load_required_at_ids(bundle)


def test_empty_cases_entry_is_missing_and_listed(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (L5): a required AT with cases: [] counts as missing and is
    listed in missing_required_at_ids."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    write_report(reports_dir / "at-001-report.json", {"AT-001-01": {}})

    out = tmp_path / "at-all-report.json"
    proc = run_aggregator(repo_root, reports_dir, out)
    assert proc.returncode == 1
    combined = json.loads(out.read_text(encoding="utf-8"))
    assert combined["missing_required_at_ids"] == REQUIRED_IDS
    assert combined["summary"]["missing"] == len(REQUIRED_IDS)
    assert "AT-001-01" in proc.stderr


def test_empty_nodeid_is_input_error(repo_root: Path, tmp_path: Path) -> None:
    """Regression (L5): an empty case nodeid is structurally invalid (exit 2)."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    write_report(reports_dir / "at-001-report.json", {"AT-001-01": {"": "passed"}})
    proc = run_aggregator(repo_root, reports_dir, tmp_path / "out.json")
    assert proc.returncode == 2
    assert "empty nodeid" in proc.stderr


def test_out_of_scope_at_ids_warn_without_breaking_merge(
    repo_root: Path, tmp_path: Path
) -> None:
    """An unscoped full-suite run into at-001-report.json warns on AT-002-* IDs
    while still merging cross-report nodeids and passing when all ATs pass."""
    by_prd: dict[str, dict[str, dict[str, str]]] = {}
    for at_id in REQUIRED_IDS:
        by_prd.setdefault(at_id[3:6], {})[at_id] = {
            f"tests/synthetic/test_{at_id.lower()}.py::test_ok": "passed"
        }
    at002_id = next(at_id for at_id in REQUIRED_IDS if at_id.startswith("AT-002-"))

    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    for prd_num, entries in by_prd.items():
        polluted = dict(entries)
        if prd_num == "001":
            polluted[at002_id] = by_prd["002"][at002_id]
        write_report(reports_dir / f"at-{prd_num}-report.json", polluted)

    out = tmp_path / "at-all-report.json"
    proc = run_aggregator(repo_root, reports_dir, out)
    assert proc.returncode == 0, proc.stderr
    combined = json.loads(out.read_text(encoding="utf-8"))
    assert combined["status"] == "passed"
    assert combined["summary"]["passed"] == len(REQUIRED_IDS)
    assert len(combined["scope_warnings"]) == 1
    warning = combined["scope_warnings"][0]
    assert "at-001-report.json" in warning
    assert "outside AT-001-*" in warning
    assert at002_id in warning
    assert f"WARNING: {warning}" in proc.stderr

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    for prd_num, entries in by_prd.items():
        write_report(clean_dir / f"at-{prd_num}-report.json", entries)
    clean_proc = run_aggregator(repo_root, clean_dir, tmp_path / "clean.json")
    assert clean_proc.returncode == 0, clean_proc.stderr
    assert clean_proc.stderr == ""
    clean_combined = json.loads((tmp_path / "clean.json").read_text(encoding="utf-8"))
    assert clean_combined["scope_warnings"] == []


@pytest.mark.parametrize(
    "filename",
    [
        pytest.param("at-1-report.json", id="one-digit"),
        pytest.param("at-01-report.json", id="two-digits"),
        pytest.param("at-0001-report.json", id="four-digits"),
        pytest.param("at-001-copy-report.json", id="copy-suffix"),
        pytest.param("at-full-report.json", id="full-suite"),
        pytest.param("at-synthetic-report.json", id="unnumbered"),
    ],
)
def test_non_standard_report_filename_warns_without_breaking_merge(
    repo_root: Path, tmp_path: Path, filename: str
) -> None:
    """Regression (N6a): non-standard report names warn while still merging."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    first, second = all_passed_entries()
    write_report(reports_dir / filename, {**first, **second})
    proc = run_aggregator(repo_root, reports_dir, tmp_path / "out.json")
    assert proc.returncode == 0, proc.stderr
    combined = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert combined["status"] == "passed"
    warnings = combined["scope_warnings"]
    assert any("non-standard report filename" in w and filename in w for w in warnings)
    assert any("missing at-001-report.json" in w for w in warnings)
    assert any("WARNING:" in line for line in proc.stderr.splitlines())


@pytest.mark.parametrize(
    "bad_at_id",
    [
        pytest.param("AT-001", id="missing-case-index"),
        pytest.param("AT-1-01", id="short-prd-number"),
        pytest.param("AT-001-1", id="short-case-index"),
        pytest.param("AT-001-01-extra", id="trailing-suffix"),
        pytest.param("bad-id", id="non-at-prefix"),
        pytest.param("", id="empty-at-id"),
    ],
)
def test_malformed_at_id_in_source_is_input_error(
    repo_root: Path, tmp_path: Path, bad_at_id: str
) -> None:
    """Source at_id values must match AT-NNN-NN rather than silently becoming extras."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    write_report(
        reports_dir / "at-001-report.json",
        {bad_at_id: {"tests/synthetic/test_bad.py::test_bad": "passed"}},
    )
    proc = run_aggregator(repo_root, reports_dir, tmp_path / "out.json")
    assert proc.returncode == 2
    assert "malformed at_id" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_duplicate_at_id_in_source_is_input_error(
    repo_root: Path, tmp_path: Path
) -> None:
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    target = reports_dir / "at-001-report.json"
    write_report(target, {"AT-001-01": {"tests/synthetic/test_a.py::test_a": "passed"}})
    doc = json.loads(target.read_text(encoding="utf-8"))
    doc["acceptance_tests"].append(
        {
            "at_id": "AT-001-01",
            "cases": [
                {"nodeid": "tests/synthetic/test_b.py::test_b", "outcome": "passed"}
            ],
        }
    )
    target.write_text(
        json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    proc = run_aggregator(repo_root, reports_dir, tmp_path / "out.json")
    assert proc.returncode == 2
    assert "duplicate at_id" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_duplicate_required_at_ids_in_bundle_fail_closed(
    repo_root: Path, tmp_path: Path
) -> None:
    bundle_data = {
        "prds": [
            {"id": "PRD-001", "acceptance_tests": [{"id": "AT-001-01"}]},
            {"id": "PRD-002", "acceptance_tests": [{"id": "AT-001-01"}]},
        ],
        "milestones": [
            {"id": "M0", "prds": ["PRD-001"]},
            {"id": "M1", "prds": ["PRD-002"]},
        ],
    }
    bundle = tmp_path / "bundle.yaml"
    bundle.write_text(yaml.safe_dump(bundle_data), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate acceptance test ids"):
        AGG.load_required_at_ids(bundle)

    proc = run_aggregator(
        repo_root,
        repo_root / FIXTURE_REPORTS,
        tmp_path / "out.json",
        "--bundle",
        str(bundle),
    )
    assert proc.returncode == 2
    assert "duplicate acceptance test ids" in proc.stderr


def test_committed_at_001_report_contains_only_at_001_ids(repo_root: Path) -> None:
    """Committed AT-001 evidence must hold AT-001-01..05 only (no AT-002-* leak)."""
    report = json.loads(
        (repo_root / "docs/release/at-001-report.json").read_text(encoding="utf-8")
    )
    assert [e["at_id"] for e in report["acceptance_tests"]] == [
        f"AT-001-0{i}" for i in range(1, 6)
    ]
    assert report["status"] == "passed"
    assert report["exit_status"] == 0
    assert report["summary"]["invalid_ids"] == []
    assert (
        AGG.source_scope_warnings(repo_root / "docs/release/at-001-report.json", report)
        == []
    )


def test_trailing_newline_at_id_rejected_in_report_and_bundle(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (N6b): '$' must not accept a trailing newline in AT IDs."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    write_report(
        reports_dir / "at-009-report.json",
        {"AT-009-99\n": {"tests/synthetic/test_extra.py::test_ok": "passed"}},
    )
    proc = run_aggregator(repo_root, reports_dir, tmp_path / "out.json")
    assert proc.returncode == 2
    assert "malformed at_id" in proc.stderr

    bundle_data = {
        "prds": [
            {"id": "PRD-000", "acceptance_tests": [{"id": "AT-001-01\n"}]},
            {"id": "PRD-001", "acceptance_tests": [{"id": "AT-001-01"}]},
        ],
        "milestones": [
            {"id": "M0", "prds": ["PRD-000"]},
            {"id": "M1", "prds": ["PRD-001"]},
        ],
    }
    bundle = tmp_path / "bundle.yaml"
    bundle.write_text(yaml.safe_dump(bundle_data), encoding="utf-8")
    with pytest.raises(ValueError, match="malformed acceptance test"):
        AGG.load_required_at_ids(bundle)


def test_duplicate_json_keys_in_source_report_is_input_error(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (N6c): duplicate JSON keys in a source report exit 2."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    (reports_dir / "at-001-report.json").write_text(
        '{"schema_version": "1.1.0", "status": "failed", "status": "passed", '
        '"exit_status": 0, "summary": {"invalid_ids": []}, "acceptance_tests": []}\n',
        encoding="utf-8",
    )
    proc = run_aggregator(repo_root, reports_dir, tmp_path / "out.json")
    assert proc.returncode == 2
    assert "duplicate JSON object key" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_unwritable_output_is_clean_input_error(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (NB-4): directory --output exits 2 with FATAL:, no traceback."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    first, second = all_passed_entries()
    write_report(reports_dir / "at-001-report.json", {**first, **second})
    target_dir = tmp_path / "already-a-directory"
    target_dir.mkdir()
    proc = run_aggregator(repo_root, reports_dir, target_dir)
    assert proc.returncode == 2
    assert "FATAL:" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_manifest_schema_scoped_pytest_examples_use_no_cov(repo_root: Path) -> None:
    """Regression (NB-1): documented per-PRD pytest commands must pass --no-cov."""
    doc = (repo_root / "docs/release/manifest-schema.md").read_text(encoding="utf-8")
    scoped = [
        line
        for line in doc.splitlines()
        if "pytest " in line and "--at-report=docs/release/at-00" in line
    ]
    assert len(scoped) >= 2
    for line in scoped:
        assert "--no-cov" in line, line


@pytest.mark.parametrize(
    "outcomes,expected",
    [
        pytest.param({}, "missing", id="no-cases"),
        pytest.param({"a": "passed"}, "passed", id="single-passed"),
        pytest.param({"a": "skipped"}, "skipped", id="single-skipped"),
        pytest.param({"a": "skipped", "b": "skipped"}, "skipped", id="all-skipped"),
        pytest.param({"a": "passed", "b": "passed"}, "passed", id="all-passed"),
        pytest.param(
            {"a": "passed", "b": "skipped"}, "incomplete", id="pass-plus-skip"
        ),
        pytest.param(
            {"a": "skipped", "b": "passed"}, "incomplete", id="skip-plus-pass"
        ),
        pytest.param({"a": "failed", "b": "skipped"}, "failed", id="fail-plus-skip"),
        pytest.param(
            {"a": "failed", "b": "passed", "c": "skipped"},
            "failed",
            id="fail-plus-pass-plus-skip",
        ),
    ],
)
def test_derive_status_outcome_combinations(
    outcomes: dict[str, str], expected: str
) -> None:
    """Partial skips are 'incomplete'; failures dominate; only all-pass passes."""
    cases = {node: {"outcome": outcome} for node, outcome in outcomes.items()}
    assert AGG.derive_status(cases) == expected


def test_mixed_passed_and_skipped_required_at_is_incomplete_and_exits_nonzero(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (TDM N7): passed + skipped cases in a required AT must not
    aggregate as 'passed' with exit 0."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    first, second = all_passed_entries()
    partial_id = REQUIRED_IDS[0]
    first[partial_id] = {
        "tests/synthetic/test_ok.py::test_ok": "passed",
        "tests/synthetic/test_skip.py::test_skip": "skipped",
    }
    write_report(reports_dir / "at-001-report.json", first)
    write_report(reports_dir / "at-002-report.json", second)

    out = tmp_path / "at-all-report.json"
    proc = run_aggregator(repo_root, reports_dir, out)
    assert proc.returncode == 1, proc.stdout
    assert "Traceback" not in proc.stderr
    assert "1 incomplete" in proc.stdout
    assert "Incomplete required ATs" in proc.stderr
    assert partial_id in proc.stderr

    combined = json.loads(out.read_text(encoding="utf-8"))
    assert combined["status"] == "partial"
    assert combined["summary"]["incomplete"] == 1
    assert combined["summary"]["passed"] == len(REQUIRED_IDS) - 1
    assert combined["summary"]["failed"] == 0
    assert combined["summary"]["skipped"] == 0
    assert combined["summary"]["missing"] == 0
    assert combined["incomplete_required_at_ids"] == [partial_id]
    assert combined["missing_required_at_ids"] == []
    by_id = {e["at_id"]: e for e in combined["acceptance_tests"]}
    entry = by_id[partial_id]
    assert entry["status"] == "incomplete"
    assert entry["passed"] == 1
    assert entry["skipped"] == 1
    assert entry["failed"] == 0

    partial_out = tmp_path / "partial.json"
    proc2 = run_aggregator(repo_root, reports_dir, partial_out, "--allow-partial")
    assert proc2.returncode == 0, proc2.stderr
    combined2 = json.loads(partial_out.read_text(encoding="utf-8"))
    assert combined2["status"] == "partial"
    assert combined2["summary"]["incomplete"] == 1


def test_cross_report_mixed_passed_and_skipped_is_incomplete(
    repo_root: Path, tmp_path: Path
) -> None:
    """A node passed in one report and a sibling skipped in another is incomplete."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    first, second = all_passed_entries()
    target_id = REQUIRED_IDS[0]
    first[target_id] = {"tests/synthetic/test_a.py::test_a": "passed"}
    second[target_id] = {"tests/synthetic/test_b.py::test_b": "skipped"}
    write_report(reports_dir / "at-001-report.json", first)
    write_report(reports_dir / "at-002-report.json", second)

    out = tmp_path / "at-all-report.json"
    proc = run_aggregator(repo_root, reports_dir, out)
    assert proc.returncode == 1, proc.stdout
    combined = json.loads(out.read_text(encoding="utf-8"))
    by_id = {e["at_id"]: e for e in combined["acceptance_tests"]}
    assert by_id[target_id]["status"] == "incomplete"
    assert combined["summary"]["incomplete"] == 1
    assert combined["incomplete_required_at_ids"] == [target_id]


@pytest.mark.parametrize(
    "bad_status",
    [
        pytest.param([], id="list-status"),
        pytest.param({}, id="dict-status"),
        pytest.param(["passed"], id="list-of-passed-status"),
    ],
)
def test_unhashable_source_status_fails_closed_without_traceback(
    repo_root: Path, tmp_path: Path, bad_status: Any
) -> None:
    """Regression (R1): non-string/unhashable source status must exit 1 cleanly."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    first, second = all_passed_entries()
    write_report(reports_dir / "at-001-report.json", first)
    target = reports_dir / "at-002-report.json"
    write_report(target, second)
    doc = json.loads(target.read_text(encoding="utf-8"))
    doc["status"] = bad_status
    target.write_text(
        json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    out = tmp_path / "at-all-report.json"
    proc = run_aggregator(repo_root, reports_dir, out)
    assert proc.returncode == 1, proc.stderr
    assert "Unhealthy source reports" in proc.stderr
    assert "TypeError" not in proc.stderr
    assert "Traceback" not in proc.stderr
    combined = json.loads(out.read_text(encoding="utf-8"))
    assert combined["status"] == "failed"
    assert len(combined["unhealthy_sources"]) == 1


def test_embedded_nul_bytes_in_report_and_bundle_fail_cleanly(
    repo_root: Path, tmp_path: Path
) -> None:
    """Regression (R2): raw NUL bytes in reports or bundle YAML exit 2 cleanly."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    first, second = all_passed_entries()
    write_report(reports_dir / "at-001-report.json", first)
    target = reports_dir / "at-002-report.json"
    write_report(target, second)
    target.write_bytes(target.read_bytes().replace(b'"passed"', b'"pass\x00ed"', 1))
    proc = run_aggregator(repo_root, reports_dir, tmp_path / "out.json")
    assert proc.returncode == 2
    assert "invalid JSON" in proc.stderr
    assert "Traceback" not in proc.stderr

    bundle = tmp_path / "bundle.yaml"
    bundle.write_bytes((repo_root / BUNDLE).read_bytes() + b"\n# bad\x00comment\n")
    proc2 = run_aggregator(
        repo_root,
        repo_root / FIXTURE_REPORTS,
        tmp_path / "out2.json",
        "--bundle",
        str(bundle),
    )
    assert proc2.returncode == 2
    assert "unable to load PRD bundle" in proc2.stderr
    assert "Traceback" not in proc2.stderr
