"""Deterministic AT report plugin unit tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from qaas.testing.at_report import (
    AtTestResult,
    _record_outcome,
    build_at_report,
    pytest_sessionfinish,
    render_at_report,
)


@pytest.mark.at("AT-001-04")
def test_at_report_aggregates_sorts_and_handles_failures_and_invalid_ids(
    tmp_path: Path,
) -> None:
    results: dict[str, AtTestResult] = {}
    invalid: list[str] = []
    _record_outcome(results, invalid, "AT-001-02", "tests/test_b.py::test_2", "passed")
    _record_outcome(results, invalid, "AT-001-01", "tests/test_a.py::test_1", "passed")
    _record_outcome(results, invalid, "AT-001-01", "tests/test_a.py::test_1", "passed")
    _record_outcome(results, invalid, "AT-001-03", "tests/test_c.py::test_3", "skipped")
    _record_outcome(results, invalid, "AT-001-04", "tests/test_d.py::test_4", "failed")
    _record_outcome(results, invalid, "AT-001-04", "tests/test_d.py::test_5", "passed")
    _record_outcome(results, invalid, "bad-id", "tests/test_x.py::test_x", "passed")

    report = build_at_report(results, exit_status=1, invalid_ids=invalid)
    assert report["status"] == "failed"
    assert report["summary"] == {
        "total": 4,
        "passed": 2,
        "failed": 1,
        "skipped": 1,
        "invalid_ids": ["bad-id"],
    }
    by_id = {entry["at_id"]: entry for entry in report["acceptance_tests"]}
    assert list(by_id) == ["AT-001-01", "AT-001-02", "AT-001-03", "AT-001-04"]
    assert by_id["AT-001-01"]["tests"] == ["tests/test_a.py::test_1"]
    assert by_id["AT-001-03"]["status"] == "skipped"
    assert by_id["AT-001-04"]["status"] == "failed"
    assert by_id["AT-001-04"]["failed"] == 1
    assert by_id["AT-001-04"]["passed"] == 1

    rendered = render_at_report(report)
    assert rendered.endswith("\n")
    assert json.loads(rendered) == report

    out = tmp_path / "nested" / "at-report.json"

    class _Config:
        def __init__(self) -> None:
            self.stash: dict[Any, Any] = {}

        def getoption(self, name: str) -> Any:
            return str(out) if name == "--at-report" else "qaas-unit"

    config = _Config()
    from qaas.testing import at_report as plugin

    passing: dict[str, AtTestResult] = {}
    _record_outcome(passing, [], "AT-001-01", "tests/test_a.py::test_1", "passed")
    config.stash[plugin.AT_RESULTS_KEY] = passing
    config.stash[plugin.AT_INVALID_KEY] = []
    session = type("Session", (), {"config": config, "exitstatus": 0})()
    pytest_sessionfinish(session, 0)  # type: ignore[arg-type]
    assert session.exitstatus == 0
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["status"] == "passed"
    assert written["summary"]["invalid_ids"] == []

    config.stash[plugin.AT_INVALID_KEY] = ["AT-BAD"]
    pytest_sessionfinish(session, 0)  # type: ignore[arg-type]
    assert session.exitstatus == pytest.ExitCode.TESTS_FAILED


@pytest.mark.at("AT-001-04")
def test_at_report_clean_run_is_byte_deterministic() -> None:
    r1: dict[str, AtTestResult] = {}
    r2: dict[str, AtTestResult] = {}
    inv: list[str] = []
    for store in (r1, r2):
        _record_outcome(
            store, inv, "AT-001-05", "tests/test_gov.py::test_inv", "passed"
        )
        _record_outcome(
            store, inv, "AT-001-01", "tests/test_schema.py::test_valid", "passed"
        )
    first = render_at_report(build_at_report(r1, exit_status=0))
    second = render_at_report(build_at_report(r2, exit_status=0))
    assert first == second
