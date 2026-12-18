#!/usr/bin/env python3
"""Aggregate per-PRD AT reports into one combined acceptance evidence report.

Reads every ``docs/release/at-*-report.json`` file produced by the pytest
``--at-report`` plugin (``qaas.testing.at_report``), maps every
``@pytest.mark.at("AT-xxx-yy")`` nodeid to its outcome, and emits a combined
``at-all-report.json``. The required M1 acceptance IDs are derived at runtime
from the PRD bundle (``prd/Agentic-QE-PRDs.yaml`` — the single source of
truth): every ``acceptance_tests[].id`` of the PRDs in milestones M0 and M1.
All required IDs must be present and passed, and every contributing pytest
session must be healthy (``exit_status == 0``, ``status == "passed"``, and no
``summary.invalid_ids``), for a passing exit status. Missing, failed, skipped,
or partially skipped (``incomplete``: both passed and skipped cases) required
IDs and unhealthy source sessions are recorded in the report (never fabricated)
and cause a nonzero exit unless ``--allow-partial`` is given.

The combined report is deterministic: sources are processed in sorted
filename order, cases are keyed by nodeid, and nodeid-level conflicts keep
the highest-severity outcome (``failed`` > ``passed`` > ``skipped``) so a
later ``passed`` can never overwrite an earlier ``failed`` (each conflict is
recorded). Cross-report merging is preserved, but non-standard report
filenames, required PRD prefixes supplied without a matching
``at-NNN-report.json``, and AT IDs outside a numbered report's ``AT-NNN-*``
prefix are reported as warnings on stderr and in ``scope_warnings``.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BUNDLE = REPO_ROOT / "prd" / "Agentic-QE-PRDs.yaml"
DEFAULT_REPORTS_DIR = REPO_ROOT / "docs" / "release"
DEFAULT_OUTPUT = DEFAULT_REPORTS_DIR / "at-all-report.json"
COMBINED_NAME = "at-all-report.json"

# M1 release scope: the M0 blueprint PRD plus the M1 PRDs, per the bundle's
# milestones section (m1-readiness §6 requires AT-001-01..AT-005-05).
RELEASE_MILESTONES = ("M0", "M1")

REPORT_NAME_RE = re.compile(r"\Aat-.+-report\.json\Z")
NUMBERED_REPORT_NAME_RE = re.compile(r"\Aat-([0-9]{3})-report\.json\Z")
AT_ID_PATTERN = re.compile(r"\AAT-[0-9]{3}-[0-9]{2}\Z")
VALID_OUTCOMES = {"passed", "failed", "skipped"}
OUTCOME_PRIORITY = {"skipped": 0, "passed": 1, "failed": 2}

EXIT_OK = 0
EXIT_ACCEPTANCE_UNMET = 1
EXIT_INPUT_ERROR = 2


def load_required_at_ids(bundle_path: Path) -> list[str]:
    """Derive required M1 AT IDs from the PRD bundle.

    Reads ``milestones`` to find the PRDs in the M0/M1 release scope and
    returns their ``acceptance_tests[].id`` values sorted. Fails closed with
    ``ValueError`` when the bundle is missing, unreadable, or malformed, so a
    stale or derived-from-nothing gate can never pass silently.
    """
    try:
        data = yaml.safe_load(bundle_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError, RecursionError) as exc:
        raise ValueError(f"unable to load PRD bundle {bundle_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{bundle_path}: PRD bundle must be a mapping")
    prds = data.get("prds")
    milestones = data.get("milestones")
    if not isinstance(prds, list) or not isinstance(milestones, list):
        raise ValueError(f"{bundle_path}: PRD bundle lacks prds/milestones lists")

    prd_by_id: dict[str, dict[str, Any]] = {}
    for prd in prds:
        if isinstance(prd, dict) and isinstance(prd.get("id"), str):
            prd_by_id[prd["id"]] = prd

    milestone_by_id: dict[str, dict[str, Any]] = {}
    for milestone in milestones:
        if not isinstance(milestone, dict):
            raise ValueError(f"{bundle_path}: malformed milestone entry")
        if milestone.get("id") in RELEASE_MILESTONES:
            milestone_by_id[milestone["id"]] = milestone

    release_prd_ids: list[str] = []
    for milestone_id in RELEASE_MILESTONES:
        milestone = milestone_by_id.get(milestone_id)
        if milestone is None:
            raise ValueError(
                f"{bundle_path}: missing required release milestone {milestone_id!r}"
            )
        members = milestone.get("prds")
        if (
            not isinstance(members, list)
            or not members
            or any(not isinstance(pid, str) or not pid for pid in members)
        ):
            raise ValueError(
                f"{bundle_path}: milestone {milestone_id!r} must declare a "
                "non-empty prds list of PRD IDs"
            )
        release_prd_ids.extend(members)

    at_ids: list[str] = []
    for prd_id in release_prd_ids:
        prd = prd_by_id.get(prd_id)
        if prd is None:
            raise ValueError(f"{bundle_path}: milestone references unknown {prd_id}")
        tests = prd.get("acceptance_tests")
        if not isinstance(tests, list):
            raise ValueError(f"{bundle_path}: {prd_id} lacks acceptance_tests list")
        for test in tests:
            at_id = test.get("id") if isinstance(test, dict) else None
            if not isinstance(at_id, str) or not AT_ID_PATTERN.match(at_id):
                raise ValueError(
                    f"{bundle_path}: {prd_id} has malformed acceptance test "
                    f"id {at_id!r}"
                )
            at_ids.append(at_id)

    if not at_ids:
        raise ValueError(
            f"{bundle_path}: no acceptance tests declared for {RELEASE_MILESTONES}"
        )
    duplicates = sorted({at_id for at_id in at_ids if at_ids.count(at_id) > 1})
    if duplicates:
        raise ValueError(
            f"{bundle_path}: duplicate acceptance test ids in release scope: "
            f"{duplicates}"
        )
    return sorted(at_ids)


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


def load_report(path: Path) -> dict[str, Any]:
    """Load and structurally validate one AT report file."""
    try:
        data = load_strict_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(f"{path.name}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path.name}: report must be a JSON object")
    tests = data.get("acceptance_tests")
    if not isinstance(tests, list):
        raise ValueError(f"{path.name}: acceptance_tests must be a list")
    seen_ids: set[str] = set()
    for entry in tests:
        if not isinstance(entry, dict) or not isinstance(entry.get("at_id"), str):
            raise ValueError(f"{path.name}: acceptance_tests entries need at_id")
        at_id = entry["at_id"]
        if not AT_ID_PATTERN.match(at_id):
            raise ValueError(f"{path.name}: malformed at_id {at_id!r}")
        if at_id in seen_ids:
            raise ValueError(f"{path.name}: duplicate at_id {at_id!r}")
        seen_ids.add(at_id)
        cases = entry.get("cases", [])
        if not isinstance(cases, list):
            raise ValueError(f"{path.name}: {entry['at_id']} cases must be a list")
        for case in cases:
            if not isinstance(case, dict) or not isinstance(case.get("nodeid"), str):
                raise ValueError(f"{path.name}: {entry['at_id']} has malformed cases")
            if not case["nodeid"]:
                raise ValueError(f"{path.name}: {entry['at_id']} has empty nodeid")
            outcome = case.get("outcome")
            if not isinstance(outcome, str) or outcome not in VALID_OUTCOMES:
                raise ValueError(
                    f"{path.name}: {entry['at_id']} case has invalid outcome "
                    f"{outcome!r}"
                )
    if type(data.get("exit_status")) is not int:
        raise ValueError(
            f"{path.name}: exit_status must be an integer, got "
            f"{data.get('exit_status')!r}"
        )
    summary = data.get("summary", {})
    if not isinstance(summary, dict):
        raise ValueError(f"{path.name}: summary must be a JSON object")
    invalid_ids = summary.get("invalid_ids", [])
    if not isinstance(invalid_ids, list) or any(
        not isinstance(item, str) for item in invalid_ids
    ):
        raise ValueError(f"{path.name}: summary.invalid_ids must be a list of strings")
    return data


def source_health_issues(report: dict[str, Any]) -> list[str]:
    """Return session-health problems for a validated source report."""
    issues: list[str] = []
    exit_status = report["exit_status"]
    status = report.get("status")
    invalid_ids = report.get("summary", {}).get("invalid_ids", [])
    if exit_status != 0:
        issues.append(f"exit_status={exit_status} (expected 0)")
    if status != "passed":
        issues.append(f"status={status!r} (expected 'passed')")
    if invalid_ids:
        issues.append(f"invalid_ids={invalid_ids!r} (malformed AT markers)")
    return issues


def source_scope_warnings(path: Path, report: dict[str, Any]) -> list[str]:
    """Warn on non-standard report filenames or out-of-prefix AT IDs.

    ``pytest --at-report`` records every ``at`` marker in the session
    regardless of output filename, so an unscoped full-suite run into
    ``at-001-report.json`` (or ``at-full-report.json``) sweeps in ``AT-002-*``
    and later IDs. Cross-report nodeid merging remains supported, so scope
    mismatches are surfaced as warnings without changing the exit status.
    """
    match = NUMBERED_REPORT_NAME_RE.match(path.name)
    if match is None:
        return [
            f"{display_path(path)}: non-standard report filename "
            "(expected at-NNN-report.json)"
        ]
    prefix = f"AT-{match.group(1)}-"
    foreign = sorted(
        {
            str(entry["at_id"])
            for entry in report["acceptance_tests"]
            if not entry["at_id"].startswith(prefix)
        }
    )
    if not foreign:
        return []
    return [
        f"{display_path(path)} contains AT IDs outside {prefix}*: " + ", ".join(foreign)
    ]


def merge_cases(
    sources: list[Path], reports: list[dict[str, Any]]
) -> tuple[dict[str, dict[str, dict[str, str]]], list[dict[str, Any]]]:
    """Merge cases across reports.

    Returns ``(cases_by_at, conflicts)`` where ``cases_by_at`` maps an AT ID to
    ``{nodeid: {"outcome": ..., "source": ...}}``. Sources are applied in the
    given (sorted) order, and on a nodeid-level conflict the higher-severity
    outcome (``failed`` > ``passed`` > ``skipped``) wins regardless of filename
    order; every conflict is recorded with both outcomes.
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
                    candidate = {"outcome": outcome, "source": source}
                    if (
                        OUTCOME_PRIORITY[outcome]
                        > OUTCOME_PRIORITY[previous["outcome"]]
                    ):
                        kept, discarded = candidate, previous
                        bucket[nodeid] = candidate
                    else:
                        kept, discarded = previous, candidate
                    conflicts.append(
                        {
                            "at_id": at_id,
                            "nodeid": nodeid,
                            "kept": kept,
                            "discarded": discarded,
                        }
                    )
                else:
                    bucket[nodeid] = {"outcome": outcome, "source": source}
    conflicts.sort(key=lambda c: (c["at_id"], c["nodeid"]))
    return cases_by_at, conflicts


def derive_status(cases: dict[str, dict[str, str]]) -> str:
    """Derive an AT status from merged nodeid outcomes.

    Returns ``missing`` (no cases), ``failed`` (any failure), ``incomplete``
    (at least one passed and one skipped case, no failures), ``passed`` (all
    cases passed), or ``skipped`` (all cases skipped).
    """
    outcomes = [c["outcome"] for c in cases.values()]
    if not outcomes:
        return "missing"
    if "failed" in outcomes:
        return "failed"
    if "passed" in outcomes and "skipped" in outcomes:
        return "incomplete"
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
    required_ids: Iterable[str],
) -> dict[str, Any]:
    """Build the combined acceptance report from every report in reports_dir."""
    sources = find_report_files(reports_dir)
    if not sources:
        raise ValueError(f"no at-*-report.json files found in {reports_dir}")
    reports = [load_report(path) for path in sources]
    cases_by_at, conflicts = merge_cases(sources, reports)
    scope_warnings = [
        warning
        for path, report in zip(sources, reports, strict=True)
        for warning in source_scope_warnings(path, report)
    ]
    present_prd_nums = {
        match.group(1)
        for path in sources
        if (match := NUMBERED_REPORT_NAME_RE.match(path.name)) is not None
    }
    for prd_num in sorted({at_id[3:6] for at_id in required_ids}):
        if prd_num not in present_prd_nums and any(
            at_id.startswith(f"AT-{prd_num}-") for at_id in cases_by_at
        ):
            scope_warnings.append(
                f"missing at-{prd_num}-report.json for required AT-{prd_num}-* "
                "IDs (supplied by other report files)"
            )

    required = list(required_ids)
    acceptance_tests = [
        build_entry(at_id, cases_by_at.get(at_id, {})) for at_id in required
    ]
    missing_required = [
        e["at_id"] for e in acceptance_tests if e["status"] == "missing"
    ]
    incomplete_required = [
        e["at_id"] for e in acceptance_tests if e["status"] == "incomplete"
    ]
    extra_ids = sorted(at for at in cases_by_at if at not in set(required))
    extra_tests = [build_entry(at_id, cases_by_at[at_id]) for at_id in extra_ids]

    status_counts = {
        "passed": 0,
        "failed": 0,
        "skipped": 0,
        "missing": 0,
        "incomplete": 0,
    }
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
    unhealthy_sources = [
        {
            "file": display_path(path),
            "status": report.get("status"),
            "exit_status": report["exit_status"],
            "invalid_ids": list(report.get("summary", {}).get("invalid_ids", [])),
            "issues": issues,
        }
        for path, report in zip(sources, reports, strict=True)
        if (issues := source_health_issues(report))
    ]

    if status_counts["failed"] or status_counts["missing"] or unhealthy_sources:
        overall = "failed"
    elif status_counts["skipped"] or status_counts["incomplete"]:
        overall = "partial"
    else:
        overall = "passed"

    return {
        "schema_version": "1.0.0",
        "generated_by": "scripts/release/aggregate_at_reports.py",
        "status": overall,
        "sources": source_entries,
        "unhealthy_sources": unhealthy_sources,
        "scope_warnings": scope_warnings,
        "required_at_ids": required,
        "missing_required_at_ids": missing_required,
        "incomplete_required_at_ids": incomplete_required,
        "summary": {
            "required_total": len(required),
            "passed": status_counts["passed"],
            "failed": status_counts["failed"],
            "skipped": status_counts["skipped"],
            "missing": status_counts["missing"],
            "incomplete": status_counts["incomplete"],
            "extra": len(extra_tests),
            "conflicts": len(conflicts),
            "unhealthy_sources": len(unhealthy_sources),
        },
        "acceptance_tests": acceptance_tests,
        "extra_acceptance_tests": extra_tests,
        "conflicts": conflicts,
    }


def render(report: dict[str, Any]) -> str:
    """Render the combined report deterministically with a trailing newline."""
    return (
        json.dumps(
            report, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False
        )
        + "\n"
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--bundle",
        type=Path,
        default=DEFAULT_BUNDLE,
        help=(
            "PRD bundle YAML used to derive the required M1 AT IDs "
            f"(default: {display_path(DEFAULT_BUNDLE)})"
        ),
    )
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
            "Exit 0 while recording 'partial'/'failed' status when required "
            "ATs are missing, failed, skipped, or incomplete (partially "
            "skipped), or a source session is unhealthy"
        ),
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Aggregate reports, write the combined report, and return the exit code."""
    args = parse_args(argv)
    try:
        required_ids = load_required_at_ids(args.bundle)
        combined = aggregate(args.reports_dir, required_ids=required_ids)
    except ValueError as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    try:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(render(combined), encoding="utf-8")
    except (OSError, ValueError) as exc:
        print(f"FATAL: unable to write output {args.output}: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    summary = combined["summary"]
    print(f"Sources: {len(combined['sources'])} report(s)")
    for source in combined["sources"]:
        print(f"  - {source['file']} (status={source['status']})")
    print(
        "Required ATs: {passed} passed, {failed} failed, {skipped} skipped, "
        "{missing} missing, {incomplete} incomplete of {required_total}".format(
            **summary
        )
    )
    if combined["conflicts"]:
        print(
            f"Conflicts (highest-severity outcome kept): {len(combined['conflicts'])}"
        )
    print(f"Overall status: {combined['status']}")
    for warning in combined["scope_warnings"]:
        print(f"WARNING: {warning}", file=sys.stderr)

    unmet = (
        summary["failed"] > 0
        or summary["missing"] > 0
        or summary["skipped"] > 0
        or summary["incomplete"] > 0
        or bool(combined["unhealthy_sources"])
    )
    if unmet:
        for unhealthy in combined["unhealthy_sources"]:
            print(
                f"Unhealthy source reports: {unhealthy['file']}: "
                + "; ".join(unhealthy["issues"]),
                file=sys.stderr,
            )
        if combined["missing_required_at_ids"]:
            missing = ", ".join(combined["missing_required_at_ids"])
            print(f"Missing required ATs: {missing}", file=sys.stderr)
        if combined["incomplete_required_at_ids"]:
            incomplete = ", ".join(combined["incomplete_required_at_ids"])
            print(
                f"Incomplete required ATs (passed + skipped cases): {incomplete}",
                file=sys.stderr,
            )
    if unmet and args.allow_partial:
        print("Acceptance unmet but --allow-partial given; exiting 0")
        return EXIT_OK
    if unmet:
        return EXIT_ACCEPTANCE_UNMET
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
