"""Unit tests for scripts/delivery/validate_backlog.py."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest


def _load_validator(repo_root: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "validate_backlog", repo_root / "scripts" / "delivery" / "validate_backlog.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def validator(repo_root: Path) -> ModuleType:
    return _load_validator(repo_root)


@pytest.fixture
def mapping(repo_root: Path) -> dict[str, Any]:
    return json.loads(
        (repo_root / "delivery" / "prd-issue-map.json").read_text(encoding="utf-8")
    )


def _fake_live_run_gh(
    mapping: dict[str, Any],
    *,
    project_error: Exception | None = None,
    pr_overrides: dict[int, dict[str, Any]] | None = None,
) -> Any:
    entries = [*mapping["prds"], *mapping["tracking_items"]]
    overrides = pr_overrides or {}

    def fake_run_gh(args: list[str]) -> Any:
        if args[0] == "api" and "milestones" in args[1]:
            return [{"title": t} for t in validator_titles()]
        if args[0] == "api" and "labels" in args[1]:
            labels = set(REQUIRED_LABEL_NAMES)
            for entry in entries:
                labels.update(entry.get("labels", []))
            return [{"name": name} for name in sorted(labels)]
        if args[0] == "issue" and args[1] == "view":
            num = int(args[2])
            entry = next(e for e in entries if e["issue_number"] == num)
            if "fr_ids" in entry:
                needles = [
                    entry["prd_id"],
                    *entry["fr_ids"],
                    *entry["nfr_ids"],
                    *entry["at_ids"],
                    entry["owner_role"],
                    *entry["depends_on"],
                ]
            else:
                needles = [entry["id"], "PRD-001", "PRD-004"]
            body = " ".join(needles) + " " + ("x" * 1600)
            return {
                "number": num,
                "state": "CLOSED" if entry["project_status"] == "Done" else "OPEN",
                "url": entry["issue_url"],
                "milestone": {"title": entry["milestone_title"]},
                "labels": [{"name": lbl} for lbl in entry["labels"]],
                "assignees": [],
                "body": body,
            }
        if args[0] == "pr" and args[1] == "view":
            num = int(args[2])
            pr = next(
                pr
                for e in entries
                for pr in (e.get("development") or {}).get("pull_requests", [])
                if pr["number"] == num
            )
            live = {
                "number": num,
                "state": pr["state"],
                "url": pr["url"],
                "headRefName": pr["head_ref"],
            }
            live.update(overrides.get(num, {}))
            return live
        if args[:2] in (["project", "field-list"], ["project", "item-list"]):
            if project_error is not None:
                raise project_error
            if args[1] == "field-list":
                return {
                    "fields": [
                        {
                            "name": "Status",
                            "options": [
                                {"name": s}
                                for s in ("Todo", "Ready", "In progress", "Done")
                            ],
                        },
                        {
                            "name": "Priority",
                            "options": [{"name": p} for p in ("P0", "P1", "P2")],
                        },
                        {
                            "name": "Size",
                            "options": [
                                {"name": s} for s in ("XS", "S", "M", "L", "XL")
                            ],
                        },
                    ]
                }
            return {
                "items": [
                    {
                        "content": {
                            "type": "Issue",
                            "number": e["issue_number"],
                            "repository": "https://github.com/shand-j/q2",
                        },
                        "status": e["project_status"],
                        "priority": e["project_priority"],
                        "size": e["project_size"],
                    }
                    for e in entries
                ]
            }
        raise AssertionError(f"Unexpected gh args: {args}")

    return fake_run_gh


def validator_titles() -> list[str]:
    return [
        "M0 — Blueprint and contracts",
        "M1 — Deterministic instance MVP",
        "M2 — Event activation and knowledge",
        "M3 — Proposal-only agent factories",
        "M4 — Engagement qualification and lifecycle",
    ]


REQUIRED_LABEL_NAMES = {
    "prd",
    "m0",
    "m1",
    "m2",
    "m3",
    "m4",
    "priority:p0",
    "priority:p1",
    "priority:p2",
    "security",
    "railway-spike",
    "needs-independent-qa",
}


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("GraphQL: missing required scopes [read:project]", True),
        ("insufficient_scopes: token lacks project scope", True),
        ("Your token has not been granted the required scopes", True),
        ('unknown command "project" for "gh"', False),
        ("HTTP 404: Not Found", False),
        ("Resource not accessible by integration", False),
        ("gh api timed out after 60s", False),
    ],
)
def test_is_missing_scope_error(
    validator: ModuleType, message: str, expected: bool
) -> None:
    assert validator.is_missing_scope_error(RuntimeError(message)) is expected


def _context(validator: ModuleType, mapping: dict[str, Any]) -> dict[str, Any]:
    bundle_path = validator.DEFAULT_JSON_BUNDLE
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    v = validator.Validator()
    context = validator.check_map_against_bundle(v, mapping, bundle)
    assert all(c["status"] == "pass" for c in v.checks)
    return context


@pytest.mark.parametrize(
    "scope_message",
    [
        "GraphQL: missing required scopes [read:project]",
        "insufficient_scopes",
        "Your token has not been granted the required scopes to execute this query",
    ],
)
def test_project_scope_denials_skip_project_checks(
    validator: ModuleType,
    mapping: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    scope_message: str,
) -> None:
    monkeypatch.setattr(
        validator,
        "run_gh",
        _fake_live_run_gh(mapping, project_error=RuntimeError(scope_message)),
    )
    v = validator.Validator()
    validator.check_live_github(
        v, "shand-j/q2", 5, "shand-j", mapping, _context(validator, mapping)
    )
    by_name = {c["name"]: c for c in v.checks}
    assert by_name["github_milestones"]["status"] == "pass"
    assert by_name["github_labels"]["status"] == "pass"
    assert by_name["github_issues_live"]["status"] == "pass"
    assert by_name["github_project_fields"]["status"] == "skip"
    assert by_name["github_project_items"]["status"] == "skip"


@pytest.mark.parametrize(
    "non_scope_message",
    [
        'gh project field-list 5 failed (1): unknown command "project" for "gh"',
        "gh api graphql failed (1): HTTP 404: Not Found",
        "gh api graphql failed (1): Resource not accessible by integration",
    ],
)
def test_non_scope_project_errors_fail_closed(
    validator: ModuleType,
    mapping: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    non_scope_message: str,
) -> None:
    monkeypatch.setattr(
        validator,
        "run_gh",
        _fake_live_run_gh(mapping, project_error=RuntimeError(non_scope_message)),
    )
    monkeypatch.setattr(sys, "argv", ["validate_backlog.py", "--no-write"])
    exit_code = validator.main()
    assert exit_code == 1
    out = capsys.readouterr().out
    assert "[FAIL] github_project_fields" in out
    assert "[FAIL] github_project_items" in out
    assert "Overall: FAIL (12 passed, 2 failed, 0 skipped)" in out


def test_live_main_records_live_mode_and_scope_skips(
    validator: ModuleType,
    mapping: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(
        validator,
        "run_gh",
        _fake_live_run_gh(
            mapping,
            project_error=RuntimeError("missing required scopes [read:project]"),
        ),
    )
    out_path = tmp_path / "report.json"
    monkeypatch.setattr(sys, "argv", ["validate_backlog.py", "--output", str(out_path)])
    assert validator.main() == 0
    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert report["mode"] == "live"
    assert report["summary"] == {
        "total_checks": 14,
        "passed": 12,
        "failed": 0,
        "skipped": 2,
        "status": "PASS",
    }


def test_offline_main_records_offline_mode(
    validator: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    def forbidden_run_gh(args: list[str]) -> Any:
        raise AssertionError(f"run_gh must not be called in --offline mode: {args}")

    monkeypatch.setattr(validator, "run_gh", forbidden_run_gh)
    out_path = tmp_path / "report.json"
    monkeypatch.setattr(
        sys, "argv", ["validate_backlog.py", "--offline", "--output", str(out_path)]
    )
    assert validator.main() == 0
    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert report["mode"] == "offline"
    assert report["summary"] == {
        "total_checks": 14,
        "passed": 9,
        "failed": 0,
        "skipped": 5,
        "status": "PASS",
    }


def test_live_verifies_prd004_and_prd005_pull_requests(
    validator: ModuleType,
    mapping: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prs_by_prd = {
        e["prd_id"]: [pr["number"] for pr in e["development"]["pull_requests"]]
        for e in mapping["prds"]
        if e["prd_id"] in ("PRD-004", "PRD-005")
    }
    assert prs_by_prd == {"PRD-004": [29, 51, 52], "PRD-005": [28, 49, 52]}

    seen_prs: list[int] = []
    base_fake = _fake_live_run_gh(mapping)

    def tracking_fake(args: list[str]) -> Any:
        if args[0] == "pr" and args[1] == "view":
            seen_prs.append(int(args[2]))
        return base_fake(args)

    monkeypatch.setattr(validator, "run_gh", tracking_fake)
    v = validator.Validator()
    validator.check_live_github(
        v, "shand-j/q2", 5, "shand-j", mapping, _context(validator, mapping)
    )
    by_name = {c["name"]: c for c in v.checks}
    assert by_name["github_issues_live"]["status"] == "pass"
    expected_seen = [
        pr["number"]
        for e in [*mapping["prds"], *mapping["tracking_items"]]
        for pr in (e.get("development") or {}).get("pull_requests", [])
    ]
    assert seen_prs == expected_seen
    assert 29 in seen_prs and 28 in seen_prs

    for pr_num in (29, 28):
        monkeypatch.setattr(
            validator,
            "run_gh",
            _fake_live_run_gh(
                mapping, pr_overrides={pr_num: {"headRefName": "wrong-branch"}}
            ),
        )
        v_drift = validator.Validator()
        validator.check_live_github(
            v_drift, "shand-j/q2", 5, "shand-j", mapping, _context(validator, mapping)
        )
        issues_check = next(
            c for c in v_drift.checks if c["name"] == "github_issues_live"
        )
        assert issues_check["status"] == "fail"
        assert any(
            f"PR #{pr_num} head wrong-branch" in err for err in issues_check["errors"]
        )
