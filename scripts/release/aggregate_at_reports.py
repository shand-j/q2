#!/usr/bin/env python3
"""Aggregate per-PRD AT reports into one combined acceptance evidence report.

Reads every ``docs/release/at-*-report.json`` file produced by the pytest
``--at-report`` plugin (``qaas.testing.at_report``), maps every
``@pytest.mark.at("AT-xxx-yy")`` nodeid to its outcome, and emits a combined
``at-all-report.json``. All 24 required M1 acceptance IDs
(``AT-001-01..AT-005-05``) must be present and passed for a passing exit
status; missing or failed required IDs are recorded in the report (never
fabricated) and cause a nonzero exit unless ``--allow-partial`` is given.

The combined report is deterministic: sources are processed in sorted
filename order, cases are keyed by nodeid, and the lexicographically later
source wins nodeid-level conflicts (each conflict is recorded).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REPORTS_DIR = REPO_ROOT / "docs" / "release"
DEFAULT_OUTPUT = DEFAULT_REPORTS_DIR / "at-all-report.json"
COMBINED_NAME = "at-all-report.json"

# Canonical 24 M1 acceptance test IDs from prd/Agentic-QE-PRDs.yaml
# (PRD-001 has 5, PRD-002 has 4, PRD-003/004/005 have 5 each).
REQUIRED_AT_IDS: tuple[str, ...] = tuple(
    f"AT-{prd:03d}-{seq:02d}"
    for prd, count in ((1, 5), (2, 4), (3, 5), (4, 5), (5, 5))
    for seq in range(1, count + 1)
)

REPORT_NAME_RE = re.compile(r"^at-.+-report\.json$")
AT_ID_PATTERN = re.compile(r"^AT-[0-9]{3}-[0-9]{2}$")

EXIT_OK = 0
EXIT_ACCEPTANCE_UNMET = 1
EXIT_INPUT_ERROR = 2


def display_path(path: Path) -> str:
    """Return a repository-relative path when inside REPO_ROOT."""
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def find_report_files(reports_dir: Path) -> list[Path]:
    """Return sorted per-PRD report files, excluding the combined output."""
    if not reports_dir.is_dir():
        return []
    return sorted(
        p
        for p in reports_dir.iterdir()
        if p.is_file() and REPORT_NAME_RE.match(p.name) and p.name != COMBINED_NAME
    )


def load_report(path: Path) -> dict[str, Any]:
    """Load and structurally validate one AT report file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path.name}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path.name}: report must be a JSON object")
    tests = data.get("acceptance_tests")
    if not isinstance(tests, list):
        raise ValueError(f"{path.name}: acceptance_tests must be a list")
    for entry in tests:
        if not isinstance(entry, dict) or not isinstance(entry.get("at_id"), str):
            raise ValueError(f"{path.name}: acceptance_tests entries need at_id")
        cases = entry.get("cases", [])
        if not isinstance(cases, list) or any(
            not isinstance(c, dict) or not isinstance(c.get("nodeid"), str)
            for c in cases
        ):
            raise ValueError(f"{path.name}: {entry['at_id']} has malformed cases")
    return data


def merge_cases(
    sources: list[Path], reports: list[dict[str, Any]]
) -> tuple[dict[str, dict[str, dict[str, str]]], list[dict[str, Any]]]:
    """Merge cases across reports.

    Returns ``(cases_by_at, conflicts)`` where ``cases_by_at`` maps an AT ID to
    ``{nodeid: {"outcome": ..., "source": ...}}``. Sources are applied in the
    given (sorted) order, so the lexicographically later source overwrites a
    nodeid-level conflict; every conflict is recorded with both outcomes.
    """
    cases_by_at: dict[str, dict[str, dict[str, str]]] = {}
    conflicts: list[dict[str, Any]] = []
    for path, report in zip(sources, reports, strict=True):
        source = display_path(path)
        for entry in report["acceptance_tests"]:
            at_id = str(entry["at_id"])
            bucket = cases_by_at.setdefault(at_id, {})
            for case in entry["cases"]:
                nodeid = str(case["nodeid"])
                outcome = str(case["outcome"])
                previous = bucket.get(nodeid)
                if previous is not None and previous["outcome"] != outcome:
                    conflicts.append(
                        {
                            "at_id": at_id,
                            "nodeid": nodeid,
                            "kept": {"outcome": outcome, "source": source},
                            "discarded": previous,
                        }
                    )
                bucket[nodeid] = {"outcome": outcome, "source": source}
    conflicts.sort(key=lambda c: (c["at_id"], c["nodeid"]))
    return cases_by_at, conflicts


def derive_status(cases: dict[str, dict[str, str]]) -> str:
    """Derive an AT status from merged nodeid outcomes."""
    outcomes = [c["outcome"] for c in cases.values()]
    if not outcomes:
        return "missing"
    if "failed" in outcomes:
        return "failed"
    if "passed" in outcomes:
        return "passed"
    return "skipped"


def build_entry(at_id: str, cases: dict[str, dict[str, str]]) -> dict[str, Any]:
    """Build one deterministic acceptance_tests entry."""
    ordered_cases = [
        {
            "nodeid": nodeid,
            "outcome": cases[nodeid]["outcome"],
            "source": cases[nodeid]["source"],
        }
        for nodeid in sorted(cases)
    ]
    outcomes = [c["outcome"] for c in ordered_cases]
    return {
        "at_id": at_id,
        "status": derive_status(cases),
        "passed": outcomes.count("passed"),
        "failed": outcomes.count("failed"),
        "skipped": outcomes.count("skipped"),
        "cases": ordered_cases,
    }


def aggregate(
    reports_dir: Path,
    *,
    required_ids: Iterable[str] = REQUIRED_AT_IDS,
) -> dict[str, Any]:
    """Build the combined acceptance report from every report in reports_dir."""
    sources = find_report_files(reports_dir)
    if not sources:
        raise ValueError(f"no at-*-report.json files found in {reports_dir}")
    reports = [load_report(path) for path in sources]
    cases_by_at, conflicts = merge_cases(sources, reports)

    required = list(required_ids)
    missing_required = [at_id for at_id in required if at_id not in cases_by_at]

    acceptance_tests = [
        build_entry(at_id, cases_by_at.get(at_id, {})) for at_id in required
    ]
    extra_ids = sorted(at for at in cases_by_at if at not in set(required))
    extra_tests = [build_entry(at_id, cases_by_at[at_id]) for at_id in extra_ids]

    status_counts = {"passed": 0, "failed": 0, "skipped": 0, "missing": 0}
    for entry in acceptance_tests:
        status_counts[entry["status"]] += 1

    source_entries = [
        {
            "file": display_path(path),
            "suite": str(report.get("suite", "")),
            "status": str(report.get("status", "")),
            "at_ids": sorted(
                str(entry["at_id"]) for entry in report["acceptance_tests"]
            ),
        }
        for path, report in zip(sources, reports, strict=True)
    ]

    if status_counts["failed"] or status_counts["missing"]:
        overall = "failed"
    elif status_counts["skipped"]:
        overall = "partial"
    else:
        overall = "passed"

    return {
        "schema_version": "1.0.0",
        "generated_by": "scripts/release/aggregate_at_reports.py",
        "status": overall,
        "sources": source_entries,
        "required_at_ids": required,
        "missing_required_at_ids": missing_required,
        "summary": {
            "required_total": len(required),
            "passed": status_counts["passed"],
            "failed": status_counts["failed"],
            "skipped": status_counts["skipped"],
            "missing": status_counts["missing"],
            "extra": len(extra_tests),
            "conflicts": len(conflicts),
        },
        "acceptance_tests": acceptance_tests,
        "extra_acceptance_tests": extra_tests,
        "conflicts": conflicts,
    }


def render(report: dict[str, Any]) -> str:
    """Render the combined report deterministically with a trailing newline."""
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--reports-dir",
        type=Path,
        default=DEFAULT_REPORTS_DIR,
        help=(
            "Directory holding at-*-report.json files "
            f"(default: {display_path(DEFAULT_REPORTS_DIR)})"
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"Combined report output path (default: {display_path(DEFAULT_OUTPUT)})",
    )
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help=(
            "Exit 0 with status 'partial'/'failed' recorded when required "
            "ATs are missing or failed"
        ),
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Aggregate reports, write the combined report, and return the exit code."""
    args = parse_args(argv)
    try:
        combined = aggregate(args.reports_dir)
    except ValueError as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(render(combined), encoding="utf-8")

    summary = combined["summary"]
    print(f"Sources: {len(combined['sources'])} report(s)")
    for source in combined["sources"]:
        print(f"  - {source['file']} (status={source['status']})")
    print(
        "Required ATs: {passed} passed, {failed} failed, {skipped} skipped, "
        "{missing} missing of {required_total}".format(**summary)
    )
    if combined["conflicts"]:
        print(f"Conflicts (later source won): {len(combined['conflicts'])}")
    print(f"Overall status: {combined['status']}")

    unmet = summary["failed"] > 0 or summary["missing"] > 0
    if unmet and args.allow_partial:
        print("Acceptance unmet but --allow-partial given; exiting 0")
        return EXIT_OK
    if unmet:
        if summary["missing"]:
            missing = ", ".join(combined["missing_required_at_ids"])
            print(f"Missing required ATs: {missing}", file=sys.stderr)
        return EXIT_ACCEPTANCE_UNMET
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
