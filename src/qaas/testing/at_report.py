"""Pytest plugin emitting deterministic machine-readable ``AT-xxx-yy`` results.

Tests opt in with ``@pytest.mark.at("AT-001-01")`` (multiple markers per test are
supported). Running ``pytest --at-report=<path>`` writes a stable JSON document
keyed by acceptance test ID. Wall-clock timestamps and durations are omitted so
repeated clean runs over the same outcomes produce byte-identical reports.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, Field

AT_ID_PATTERN = re.compile(r"^AT-[0-9]{3}-[0-9]{2}$")
AT_RESULTS_KEY: pytest.StashKey[dict[str, AtTestResult]] = pytest.StashKey()
AT_INVALID_KEY: pytest.StashKey[list[str]] = pytest.StashKey()


class AtCaseOutcome(BaseModel):
    """Outcome of one pytest node contributing to an acceptance test ID."""

    nodeid: str
    outcome: str


class AtTestResult(BaseModel):
    """Aggregated result for one stable ``AT-xxx-yy`` identifier."""

    at_id: str
    status: str = "passed"
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    tests: list[str] = Field(default_factory=list)
    cases: list[AtCaseOutcome] = Field(default_factory=list)


def _record_outcome(
    results: dict[str, AtTestResult],
    invalid_ids: list[str],
    at_id: str,
    nodeid: str,
    outcome: str,
) -> None:
    if not AT_ID_PATTERN.match(at_id):
        if at_id not in invalid_ids:
            invalid_ids.append(at_id)
        return
    entry = results.setdefault(at_id, AtTestResult(at_id=at_id))
    entry.tests.append(nodeid)
    entry.cases.append(AtCaseOutcome(nodeid=nodeid, outcome=outcome))
    if outcome == "passed":
        entry.passed += 1
    elif outcome == "failed":
        entry.failed += 1
        entry.status = "failed"
    else:
        entry.skipped += 1
        if entry.passed == 0 and entry.failed == 0:
            entry.status = "skipped"


def build_at_report(
    results: dict[str, AtTestResult],
    *,
    exit_status: int,
    suite: str = "qaas",
    invalid_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Build a deterministic JSON-serializable acceptance report mapping.

    Args:
        results: Aggregated per-AT results collected during the session.
        exit_status: Pytest session exit status.
        suite: Logical suite name recorded in the report.
        invalid_ids: Malformed AT identifiers encountered during collection/run.

    Returns:
        Sorted report dictionary with per-AT and overall summary counts.
    """
    ordered: list[dict[str, Any]] = []
    for key in sorted(results):
        entry = results[key]
        entry.tests = sorted(set(entry.tests))
        entry.cases = sorted(
            {c.nodeid: c for c in entry.cases}.values(), key=lambda c: c.nodeid
        )
        ordered.append(entry.model_dump(mode="json"))
    invalid = sorted(set(invalid_ids or []))
    failed = sum(1 for e in ordered if e["status"] == "failed")
    passed = sum(1 for e in ordered if e["status"] == "passed")
    skipped = sum(1 for e in ordered if e["status"] == "skipped")
    ok = exit_status == 0 and failed == 0 and not invalid
    return {
        "schema_version": "1.1.0",
        "suite": suite,
        "status": "passed" if ok else "failed",
        "exit_status": int(exit_status),
        "summary": {
            "total": len(ordered),
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "invalid_ids": invalid,
        },
        "acceptance_tests": ordered,
    }


def render_at_report(report: dict[str, Any]) -> str:
    """Render an acceptance report deterministically with a trailing newline."""
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register the machine-readable acceptance report CLI options."""
    group = parser.getgroup("qaas-at-report")
    group.addoption(
        "--at-report",
        action="store",
        default=None,
        metavar="PATH",
        help="Write machine-readable AT results keyed by AT-xxx-yy ID to PATH",
    )
    group.addoption(
        "--at-report-suite",
        action="store",
        default="qaas",
        metavar="NAME",
        help="Suite name recorded in the AT report (default: qaas)",
    )


def pytest_configure(config: pytest.Config) -> None:
    """Register the ``at`` marker and initialize per-session result storage."""
    config.addinivalue_line(
        "markers",
        "at(at_id): stable PRD acceptance test identifier (e.g. AT-001-01)",
    )
    config.stash[AT_RESULTS_KEY] = {}
    config.stash[AT_INVALID_KEY] = []


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[Any]) -> Any:
    """Record call-phase outcomes (and setup/teardown failures) per AT ID."""
    outcome = yield
    report = outcome.get_result()
    markers = list(item.iter_markers("at"))
    if not markers:
        return
    if report.when == "call":
        phase_outcome = report.outcome
    elif report.failed:
        phase_outcome = "failed"
    else:
        return
    results = item.config.stash[AT_RESULTS_KEY]
    invalid = item.config.stash[AT_INVALID_KEY]
    for marker in markers:
        for raw_id in marker.args:
            _record_outcome(results, invalid, str(raw_id), item.nodeid, phase_outcome)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Write the sorted AT report when ``--at-report`` is requested."""
    target = session.config.getoption("--at-report")
    if not target:
        return
    report = build_at_report(
        session.config.stash[AT_RESULTS_KEY],
        exit_status=int(exitstatus),
        suite=str(session.config.getoption("--at-report-suite")),
        invalid_ids=session.config.stash[AT_INVALID_KEY],
    )
    if report["summary"]["invalid_ids"]:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
        report["exit_status"] = int(session.exitstatus)
        report["status"] = "failed"
    path = Path(str(target))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_at_report(report), encoding="utf-8")
