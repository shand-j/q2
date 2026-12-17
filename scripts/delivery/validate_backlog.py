#!/usr/bin/env python3
"""Validate delivery/prd-issue-map.json against the PRD bundle and Project 5."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MAP = REPO_ROOT / "delivery" / "prd-issue-map.json"
DEFAULT_JSON_BUNDLE = REPO_ROOT / "prd" / "Agentic-QE-PRDs.json"
DEFAULT_YAML_BUNDLE = REPO_ROOT / "prd" / "Agentic-QE-PRDs.yaml"
DEFAULT_OUTPUT = REPO_ROOT / "delivery" / "backlog-validation.json"

MILESTONE_RANK = {"M0": 0, "M1": 1, "M2": 2, "M3": 3, "M4": 4}
REQUIRED_LABELS = {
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
EXPECTED_MILESTONE_TITLES = {
    "M0": "M0 — Blueprint and contracts",
    "M1": "M1 — Deterministic instance MVP",
    "M2": "M2 — Event activation and knowledge",
    "M3": "M3 — Proposal-only agent factories",
    "M4": "M4 — Engagement qualification and lifecycle",
}
ISSUE_URL_RE = re.compile(r"^https://github\.com/shand-j/q2/issues/([1-9][0-9]*)$")
PR_URL_RE = re.compile(r"^https://github\.com/shand-j/q2/pull/([1-9][0-9]*)$")
PROJECT_FIELD_MAP = {"status": "Status", "priority": "Priority", "size": "Size"}


def display_path(path: Path) -> str:
    """Return a repository-relative path when inside REPO_ROOT."""
    return (
        str(path.relative_to(REPO_ROOT))
        if path.is_relative_to(REPO_ROOT)
        else str(path)
    )


def run_gh(args: list[str]) -> Any:
    """Run a GitHub CLI command and decode its JSON stdout."""
    proc = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(
            f"gh {' '.join(args)} failed ({proc.returncode}): {proc.stderr.strip()}"
        )
    return json.loads(proc.stdout) if proc.stdout.strip() else None


def is_missing_scope_error(exc: Exception) -> bool:
    """Detect OAuth/GraphQL scope denials (auth capability, not data drift)."""
    text = str(exc).lower()
    return (
        "missing required scopes" in text
        or "insufficient_scopes" in text
        or "not been granted the required scopes" in text
    )


def topo_sort(
    nodes: list[str], edges: dict[str, list[str]]
) -> tuple[list[str], list[str]]:
    """Return (topological_order, errors) using deterministic Kahn's algorithm."""
    errors: list[str] = []
    node_set = set(nodes)
    indegree = dict.fromkeys(nodes, 0)
    dependents: dict[str, list[str]] = {n: [] for n in nodes}

    for node in nodes:
        for dep in edges.get(node, []):
            if dep == node:
                errors.append(f"Self-dependency: {node} depends on itself")
                continue
            if dep not in node_set:
                errors.append(f"Unknown dependency: {node} depends on {dep}")
                continue
            indegree[node] += 1
            dependents[dep].append(node)

    if errors:
        return [], errors

    queue = deque(sorted(n for n, deg in indegree.items() if deg == 0))
    order: list[str] = []
    while queue:
        current = queue.popleft()
        order.append(current)
        for nxt in sorted(dependents[current]):
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                queue.append(nxt)

    if len(order) != len(nodes):
        cyclic = sorted(n for n, deg in indegree.items() if deg > 0)
        errors.append(f"Dependency cycle detected among: {', '.join(cyclic)}")
    return order, errors


class Validator:
    """Collect named pass/fail/skip check results."""

    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []

    def record(
        self, name: str, errors: list[str], details: dict[str, Any] | None = None
    ) -> None:
        """Record a check as passing when errors is empty, failing otherwise."""
        self.checks.append(
            {
                "name": name,
                "status": "fail" if errors else "pass",
                "errors": errors,
                "details": details or {},
            }
        )

    def skip(self, name: str, reason: str) -> None:
        """Record a check as skipped with a reason."""
        self.checks.append(
            {
                "name": name,
                "status": "skip",
                "errors": [],
                "details": {"reason": reason},
            }
        )


def check_source_equivalence(v: Validator, yaml_path: Path, json_path: Path) -> None:
    """Verify the YAML and JSON PRD bundles are semantically identical."""
    errors: list[str] = []
    details: dict[str, Any] = {
        "yaml": display_path(yaml_path),
        "json": display_path(json_path),
    }
    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:
        v.skip(
            "source_yaml_json_equivalence",
            "PyYAML not installed; using canonical JSON bundle (stdlib-only mode)",
        )
        return
    try:
        yaml_data = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
        json_data = json.loads(json_path.read_text(encoding="utf-8"))
        if yaml_data != json_data:
            errors.append(f"{yaml_path.name} and {json_path.name} differ")
        else:
            details["equivalent"] = True
    except Exception as exc:
        errors.append(f"Failed to compare YAML and JSON bundles: {exc}")
    v.record("source_yaml_json_equivalence", errors, details)


def check_map_against_bundle(
    v: Validator, mapping: dict[str, Any], bundle: dict[str, Any]
) -> dict[str, Any]:
    """Validate map completeness, traceability, DAG order, waves, and spike."""
    bundle_prds = bundle["prds"]
    bundle_by_id = {p["id"]: p for p in bundle_prds}
    expected_ids = [p["id"] for p in bundle_prds]

    entries = mapping.get("prds", [])
    map_ids = [e.get("prd_id", "") for e in entries]
    map_by_id = {e["prd_id"]: e for e in entries}

    errors: list[str] = []
    if len(map_ids) != len(set(map_ids)):
        errors.append("Duplicate prd_id entries in map")
    missing = sorted(set(expected_ids) - set(map_ids))
    extra = sorted(set(map_ids) - set(expected_ids))
    if missing:
        errors.append(f"Missing PRDs: {missing}")
    if extra:
        errors.append(f"Unknown PRDs: {extra}")

    issue_numbers: dict[int, str] = {}
    for entry in entries:
        pid = entry.get("prd_id", "")
        num = entry.get("issue_number")
        url = entry.get("issue_url", "")
        match = ISSUE_URL_RE.match(url)
        if not isinstance(num, int) or num <= 0:
            errors.append(f"{pid}: invalid issue_number {num!r}")
        elif num in issue_numbers:
            errors.append(f"{pid}: issue #{num} already used by {issue_numbers[num]}")
        else:
            issue_numbers[num] = pid
        if not match or int(match.group(1)) != num:
            errors.append(
                f"{pid}: issue_url {url!r} does not match issue_number {num!r}"
            )

        spec = bundle_by_id.get(pid)
        if not spec:
            continue
        if entry.get("title") != spec["title"]:
            errors.append(f"{pid}: title mismatch")
        if entry.get("milestone") != spec["milestone"]:
            errors.append(
                f"{pid}: milestone {entry.get('milestone')} != {spec['milestone']}"
            )
        if entry.get("milestone_title") != EXPECTED_MILESTONE_TITLES[spec["milestone"]]:
            errors.append(f"{pid}: milestone_title mismatch")
        if entry.get("owner_role") != spec["owner_persona"]:
            errors.append(f"{pid}: owner_role mismatch")
        if entry.get("depends_on") != spec["depends_on"]:
            errors.append(
                f"{pid}: depends_on {entry.get('depends_on')} != {spec['depends_on']}"
            )
        if (
            not isinstance(entry.get("delivery_wave"), int)
            or entry["delivery_wave"] < 1
        ):
            errors.append(
                f"{pid}: invalid delivery_wave {entry.get('delivery_wave')!r}"
            )

    declared_fields = mapping.get("project", {}).get("fields", {})
    for _, field_name in PROJECT_FIELD_MAP.items():
        options = declared_fields.get(field_name, {}).get("options")
        if not isinstance(options, list) or not options:
            errors.append(f"project.fields.{field_name}.options missing or empty")
    for entry in [*entries, *mapping.get("tracking_items", [])]:
        label = entry.get("prd_id") or entry.get("id")
        for field_key, field_name in PROJECT_FIELD_MAP.items():
            value = entry.get(f"project_{field_key}")
            options = declared_fields.get(field_name, {}).get("options", [])
            if not isinstance(value, str) or not value:
                errors.append(f"{label}: missing project_{field_key}")
            elif options and value not in options:
                errors.append(
                    f"{label}: project_{field_key}={value!r} not in declared "
                    f"{field_name} options {options}"
                )

    v.record(
        "prd_and_issue_mapping_completeness",
        errors,
        {
            "expected_prds": len(expected_ids),
            "mapped_prds": len(map_ids),
            "unique_issue_numbers": len(issue_numbers),
        },
    )

    fr_errors: list[str] = []
    all_frs: list[str] = []
    all_nfrs: list[str] = []
    all_ats: list[str] = []
    for spec in bundle_prds:
        pid = spec["id"]
        exp_frs = [r["id"] for r in spec["requirements"]]
        exp_nfrs = [r["id"] for r in spec["nonfunctional_requirements"]]
        exp_ats = [t["id"] for t in spec["acceptance_tests"]]
        all_frs.extend(exp_frs)
        all_nfrs.extend(exp_nfrs)
        all_ats.extend(exp_ats)
        entry = map_by_id.get(pid, {})
        for label, got, exp in [
            ("fr_ids", entry.get("fr_ids", []), exp_frs),
            ("nfr_ids", entry.get("nfr_ids", []), exp_nfrs),
            ("at_ids", entry.get("at_ids", []), exp_ats),
        ]:
            if len(got) != len(set(got)):
                fr_errors.append(f"{pid}: duplicate IDs in {label}")
            if set(got) != set(exp) or len(got) != len(exp):
                fr_errors.append(
                    f"{pid}: {label} mismatch "
                    f"(missing={sorted(set(exp) - set(got))}, "
                    f"extra={sorted(set(got) - set(exp))})"
                )
            counts = entry.get("counts", {})
            count_key = {
                "fr_ids": "functional_requirements",
                "nfr_ids": "nonfunctional_requirements",
                "at_ids": "acceptance_tests",
            }[label]
            if counts.get(count_key) != len(exp):
                fr_errors.append(f"{pid}: counts.{count_key} != {len(exp)}")

    for label, ids in [("FR", all_frs), ("NFR", all_nfrs), ("AT", all_ats)]:
        if len(ids) != len(set(ids)):
            fr_errors.append(f"Duplicate {label} IDs in canonical bundle")

    expected_counts = {
        "prds": len(bundle_prds),
        "functional_requirements": len(all_frs),
        "nonfunctional_requirements": len(all_nfrs),
        "acceptance_tests": len(all_ats),
    }
    map_counts = mapping.get("source_bundle", {}).get("counts", {})
    for key, val in expected_counts.items():
        if map_counts.get(key) != val:
            fr_errors.append(
                f"source_bundle.counts.{key}={map_counts.get(key)} != {val}"
            )

    v.record("fr_nfr_at_completeness", fr_errors, expected_counts)

    link_errors: list[str] = []
    for spec in bundle_prds:
        valid_ats = {t["id"] for t in spec["acceptance_tests"]}
        for req in [*spec["requirements"], *spec["nonfunctional_requirements"]]:
            for at in req["verified_by"]:
                if at not in valid_ats:
                    link_errors.append(f"{req['id']}: verified_by unknown AT {at}")
    v.record(
        "requirement_to_at_traceability",
        link_errors,
        {"checked_requirements": len(all_frs) + len(all_nfrs)},
    )

    inv_errors: list[str] = []
    bundle_invs = {i["id"]: i["rule"] for i in bundle["global_invariants"]}
    trace_by_inv = {t["invariant"]: t for t in bundle["invariant_traceability"]}
    map_invs = {i["id"]: i for i in mapping.get("invariants", [])}
    if set(map_invs) != set(bundle_invs) or len(mapping.get("invariants", [])) != len(
        bundle_invs
    ):
        inv_errors.append(
            f"Invariant set mismatch: expected {sorted(bundle_invs)}, "
            f"got {sorted(map_invs)}"
        )

    for inv_id, rule in bundle_invs.items():
        trace = trace_by_inv.get(inv_id, {})
        m_inv = map_invs.get(inv_id, {})
        if m_inv.get("rule") != rule:
            inv_errors.append(f"{inv_id}: rule text mismatch")
        if m_inv.get("implementing_prds") != trace.get("implementing_prds"):
            inv_errors.append(f"{inv_id}: implementing_prds mismatch")
        if m_inv.get("acceptance_tests") != trace.get("acceptance_tests"):
            inv_errors.append(f"{inv_id}: acceptance_tests mismatch")
        impl_prd_ats = {
            at
            for pid in trace.get("implementing_prds", [])
            for at in map_by_id.get(pid, {}).get("at_ids", [])
        }
        for at in trace.get("acceptance_tests", []):
            if at not in impl_prd_ats:
                inv_errors.append(
                    f"{inv_id}: acceptance test {at} not owned by an implementing PRD"
                )

    for pid in bundle_by_id:
        expected_for_prd = sorted(
            iid for iid, t in trace_by_inv.items() if pid in t["implementing_prds"]
        )
        if sorted(map_by_id.get(pid, {}).get("invariants", [])) != expected_for_prd:
            inv_errors.append(f"{pid}: invariants list mismatch")

    v.record("invariant_traceability", inv_errors, {"invariants": len(bundle_invs)})

    edges = {
        e["prd_id"]: e.get("depends_on", [])
        for e in entries
        if e.get("prd_id") in bundle_by_id
    }
    topo, dag_errors = topo_sort(list(bundle_by_id), edges)
    v.record(
        "dependency_acyclicity",
        dag_errors,
        {"topological_order": topo, "edges": sum(len(v) for v in edges.values())},
    )

    ms_errors: list[str] = []
    map_milestones = {m["id"]: m for m in mapping.get("milestones", [])}
    if set(map_milestones) != set(MILESTONE_RANK):
        ms_errors.append(f"Milestone definitions mismatch: {sorted(map_milestones)}")
    for m_id, title in EXPECTED_MILESTONE_TITLES.items():
        if map_milestones.get(m_id, {}).get("title") != title:
            ms_errors.append(f"Milestone {m_id} title mismatch")
        bundle_ms = next((m for m in bundle["milestones"] if m["id"] == m_id), None)
        if bundle_ms and sorted(map_milestones.get(m_id, {}).get("prds", [])) != sorted(
            bundle_ms["prds"]
        ):
            ms_errors.append(f"Milestone {m_id} PRD membership mismatch")

    for entry in entries:
        pid = entry["prd_id"]
        if pid not in bundle_by_id:
            continue
        prd_rank = MILESTONE_RANK[bundle_by_id[pid]["milestone"]]
        for dep in entry.get("depends_on", []):
            if dep not in bundle_by_id:
                continue
            dep_rank = MILESTONE_RANK[bundle_by_id[dep]["milestone"]]
            if dep_rank > prd_rank:
                ms_errors.append(
                    f"{pid} ({bundle_by_id[pid]['milestone']}) depends on "
                    f"later-milestone {dep} ({bundle_by_id[dep]['milestone']})"
                )
    v.record("no_later_milestone_dependencies", ms_errors)

    wave_errors: list[str] = []
    declared_topo = mapping.get("topological_order", [])
    if set(declared_topo) != set(bundle_by_id) or len(declared_topo) != len(
        bundle_by_id
    ):
        wave_errors.append(
            f"topological_order is not a permutation of all {len(bundle_by_id)} PRDs"
        )
    else:
        pos = {pid: idx for idx, pid in enumerate(declared_topo)}
        for pid, deps in edges.items():
            for dep in deps:
                if pos[dep] >= pos[pid]:
                    wave_errors.append(f"topological_order places {dep} after {pid}")

    wave_defs = {w["wave"]: w for w in mapping.get("waves", [])}
    for entry in entries:
        pid = entry["prd_id"]
        wave = entry.get("delivery_wave")
        if wave not in wave_defs:
            wave_errors.append(f"{pid}: delivery_wave {wave} not defined in waves")
        elif pid not in wave_defs[wave].get("prds", []):
            wave_errors.append(f"{pid}: not listed in waves[{wave}].prds")
        for dep in entry.get("depends_on", []):
            if dep in map_by_id and map_by_id[dep].get("delivery_wave", 0) > wave:
                wave_errors.append(
                    f"{pid} (wave {wave}) depends on later-wave {dep} "
                    f"(wave {map_by_id[dep].get('delivery_wave')})"
                )
        if (
            declared_topo
            and pid in declared_topo
            and entry.get("sequence") != declared_topo.index(pid) + 1
        ):
            wave_errors.append(
                f"{pid}: sequence does not match topological_order position"
            )
    v.record("delivery_wave_ordering", wave_errors, {"waves": sorted(wave_defs)})

    spike_errors: list[str] = []
    spikes = [
        t for t in mapping.get("tracking_items", []) if t.get("id") == "RAILWAY-SPIKE"
    ]
    if len(spikes) != 1:
        spike_errors.append("Expected exactly one RAILWAY-SPIKE tracking item")
    else:
        spike = spikes[0]
        if spike.get("related_prds") != ["PRD-001", "PRD-004"] or spike.get(
            "gates"
        ) != ["PRD-004"]:
            spike_errors.append(
                "RAILWAY-SPIKE must map to PRD-001/PRD-004 and gate PRD-004"
            )
        if spike.get("delivery_wave") != 1 or spike.get("milestone") != "M0":
            spike_errors.append("RAILWAY-SPIKE must be Wave 1 / M0")
    v.record("railway_spike_tracking", spike_errors)

    return {"map_by_id": map_by_id, "bundle_by_id": bundle_by_id}


def check_live_github(
    v: Validator,
    repo: str,
    project_number: int,
    project_owner: str,
    mapping: dict[str, Any],
    context: dict[str, Any],
) -> None:
    """Verify live GitHub milestones, labels, issues, PRs, and Project 5 items."""
    map_by_id: dict[str, Any] = context["map_by_id"]
    bundle_by_id: dict[str, Any] = context["bundle_by_id"]

    try:
        milestones = run_gh(["api", f"repos/{repo}/milestones?state=all&per_page=100"])
        live_titles = {m["title"] for m in milestones}
        missing = [
            t for t in EXPECTED_MILESTONE_TITLES.values() if t not in live_titles
        ]
        v.record(
            "github_milestones",
            [f"Missing milestone: {t}" for t in missing],
            {"live_titles": sorted(live_titles)},
        )
    except Exception as exc:
        v.record("github_milestones", [str(exc)])

    try:
        labels = run_gh(["api", f"repos/{repo}/labels?per_page=100"])
        live_labels = {lbl["name"] for lbl in labels}
        missing = sorted(REQUIRED_LABELS - live_labels)
        v.record(
            "github_labels",
            [f"Missing label: {lbl}" for lbl in missing],
            {"required_labels": sorted(REQUIRED_LABELS)},
        )
    except Exception as exc:
        v.record("github_labels", [str(exc)])

    targets: list[tuple[str, dict[str, Any], list[str]]] = []
    for pid, entry in map_by_id.items():
        spec = bundle_by_id.get(pid, {})
        frs = [r["id"] for r in spec.get("requirements", [])]
        nfrs = [r["id"] for r in spec.get("nonfunctional_requirements", [])]
        ats = [t["id"] for t in spec.get("acceptance_tests", [])]
        needles = [
            pid,
            *frs,
            *nfrs,
            *ats,
            entry.get("owner_role", ""),
            *entry.get("depends_on", []),
        ]
        targets.append((pid, entry, needles))
    for spike in mapping.get("tracking_items", []):
        targets.append((spike["id"], spike, [spike["id"], "PRD-001", "PRD-004"]))

    issue_errors: list[str] = []
    project_candidates: dict[int, dict[str, Any]] = {}
    for label, entry, needles in targets:
        num = entry.get("issue_number")
        if not isinstance(num, int):
            issue_errors.append(f"{label}: invalid issue number {num!r}")
            continue
        try:
            issue = run_gh(
                [
                    "issue",
                    "view",
                    str(num),
                    "--repo",
                    repo,
                    "--json",
                    "number,title,state,url,milestone,labels,body,assignees",
                ]
            )
        except Exception as exc:
            issue_errors.append(f"{label} (#{num}): {exc}")
            continue

        expected_state = "CLOSED" if entry.get("project_status") == "Done" else "OPEN"
        if issue.get("state") != expected_state:
            issue_errors.append(
                f"{label} (#{num}): state is {issue.get('state')}, "
                f"expected {expected_state} for project_status "
                f"{entry.get('project_status')!r}"
            )
        if issue.get("url") != entry.get("issue_url"):
            issue_errors.append(
                f"{label} (#{num}): URL {issue.get('url')} != {entry.get('issue_url')}"
            )
        live_ms = (issue.get("milestone") or {}).get("title")
        if live_ms != entry.get("milestone_title"):
            issue_errors.append(
                f"{label} (#{num}): milestone {live_ms!r} != "
                f"{entry.get('milestone_title')!r}"
            )
        live_labels = {lbl["name"] for lbl in issue.get("labels", [])}
        missing_labels = set(entry.get("labels", [])) - live_labels
        if missing_labels:
            issue_errors.append(
                f"{label} (#{num}): missing labels {sorted(missing_labels)}"
            )
        body = issue.get("body") or ""
        if len(body) < 1500:
            issue_errors.append(f"{label} (#{num}): body too short ({len(body)} chars)")
        missing_needles = [n for n in needles if n and n not in body]
        if missing_needles:
            issue_errors.append(
                f"{label} (#{num}): body missing references {missing_needles}"
            )
        if "github_assignees" in entry:
            live_assignees = sorted(a["login"] for a in issue.get("assignees", []))
            if live_assignees != sorted(entry["github_assignees"]):
                issue_errors.append(
                    f"{label} (#{num}): assignees {live_assignees} != "
                    f"mapped {entry['github_assignees']}"
                )
        for pr in (entry.get("development") or {}).get("pull_requests", []):
            pr_num = pr.get("number")
            match = PR_URL_RE.match(pr.get("url", ""))
            if (
                not isinstance(pr_num, int)
                or not match
                or int(match.group(1)) != pr_num
            ):
                issue_errors.append(
                    f"{label} (#{num}): malformed pull request reference {pr!r}"
                )
                continue
            try:
                live_pr = run_gh(
                    [
                        "pr",
                        "view",
                        str(pr_num),
                        "--repo",
                        repo,
                        "--json",
                        "number,state,url,headRefName",
                    ]
                )
                if live_pr.get("state") != pr.get("state"):
                    issue_errors.append(
                        f"{label}: PR #{pr_num} state {live_pr.get('state')} != "
                        f"mapped {pr.get('state')}"
                    )
                if live_pr.get("headRefName") != pr.get("head_ref"):
                    issue_errors.append(
                        f"{label}: PR #{pr_num} head {live_pr.get('headRefName')} != "
                        f"mapped {pr.get('head_ref')}"
                    )
                if live_pr.get("url") != pr.get("url"):
                    issue_errors.append(f"{label}: PR #{pr_num} URL mismatch")
            except Exception as exc:
                issue_errors.append(f"{label}: PR #{pr_num}: {exc}")
        project_candidates[num] = entry

    v.record(
        "github_issues_live", issue_errors, {"verified_issues": len(project_candidates)}
    )

    live_options: dict[str, set[str]] = {}
    try:
        fields = run_gh(
            [
                "project",
                "field-list",
                str(project_number),
                "--owner",
                project_owner,
                "--format",
                "json",
            ]
        )["fields"]
        field_errors: list[str] = []
        by_name = {f["name"]: f for f in fields}
        for required in PROJECT_FIELD_MAP.values():
            if required not in by_name:
                field_errors.append(
                    f"Project {project_number} missing {required} field"
                )
            else:
                opts = {o["name"] for o in by_name[required].get("options", [])}
                if not opts:
                    field_errors.append(
                        f"Project {project_number} {required} field has no options"
                    )
                live_options[required] = opts
        if "Status" in by_name:
            status_opts = {o["name"] for o in by_name["Status"].get("options", [])}
            if not {"Todo", "Ready", "In progress", "Done"}.issubset(status_opts):
                field_errors.append(
                    f"Status options {sorted(status_opts)} missing "
                    "Todo/Ready/In progress/Done"
                )
        if "Priority" in by_name:
            prio_opts = {o["name"] for o in by_name["Priority"].get("options", [])}
            if not {"P0", "P1", "P2"}.issubset(prio_opts):
                field_errors.append(
                    f"Priority options {sorted(prio_opts)} missing P0/P1/P2"
                )
        v.record(
            "github_project_fields",
            field_errors,
            {
                name: sorted(o["name"] for o in f.get("options", []))
                for name, f in by_name.items()
                if "options" in f
            },
        )
    except Exception as exc:
        if is_missing_scope_error(exc):
            v.skip(
                "github_project_fields",
                f"GitHub token lacks project scope: {exc}",
            )
        else:
            v.record("github_project_fields", [str(exc)])

    try:
        items = run_gh(
            [
                "project",
                "item-list",
                str(project_number),
                "--owner",
                project_owner,
                "--format",
                "json",
                "--limit",
                "200",
            ]
        )["items"]
        item_by_issue: dict[int, dict[str, Any]] = {}
        for item in items:
            content = item.get("content") or {}
            if (
                content.get("type") == "Issue" or content.get("number")
            ) and content.get("repository", f"https://github.com/{repo}").endswith(
                repo
            ):
                item_by_issue[content["number"]] = item

        item_errors: list[str] = []
        status_counts: dict[str, int] = {}
        for label, entry, _ in targets:
            num = entry.get("issue_number")
            item = item_by_issue.get(num)
            if not item:
                item_errors.append(
                    f"{label} (#{num}): not present in Project {project_number}"
                )
                continue
            live_status = item.get("status")
            status_counts[str(live_status)] = status_counts.get(str(live_status), 0) + 1
            for field_key, field_name in PROJECT_FIELD_MAP.items():
                live_val = item.get(field_key)
                expected = entry.get(f"project_{field_key}")
                allowed = live_options.get(field_name)
                if not live_val:
                    item_errors.append(
                        f"{label} (#{num}): missing live Project {field_name}"
                    )
                elif allowed and live_val not in allowed:
                    item_errors.append(
                        f"{label} (#{num}): live {field_name}={live_val!r} "
                        f"not in {sorted(allowed)}"
                    )
                if not expected:
                    item_errors.append(
                        f"{label} (#{num}): missing mapped project_{field_key}"
                    )
                elif live_val != expected:
                    item_errors.append(
                        f"{label} (#{num}): Project {field_name}={live_val!r} "
                        f"!= mapped {expected!r}"
                    )
        v.record(
            "github_project_items",
            item_errors,
            {
                "project_items_total": len(items),
                "expected_items": len(targets),
                "status_counts": status_counts,
            },
        )
    except Exception as exc:
        if is_missing_scope_error(exc):
            v.skip(
                "github_project_items",
                f"GitHub token lacks project scope: {exc}",
            )
        else:
            v.record("github_project_items", [str(exc)])


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--map", type=Path, default=DEFAULT_MAP, help="Path to prd-issue-map.json"
    )
    parser.add_argument(
        "--bundle",
        type=Path,
        default=DEFAULT_JSON_BUNDLE,
        help="Canonical JSON rendering of prd/Agentic-QE-PRDs.yaml",
    )
    parser.add_argument(
        "--yaml-bundle",
        type=Path,
        default=DEFAULT_YAML_BUNDLE,
        help="Canonical YAML bundle (optional equivalence check)",
    )
    parser.add_argument(
        "--repo", default="shand-j/q2", help="GitHub repository (owner/name)"
    )
    parser.add_argument(
        "--project-number", type=int, default=5, help="GitHub Project number"
    )
    parser.add_argument(
        "--project-owner", default="shand-j", help="GitHub Project owner"
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Validation report output path",
    )
    parser.add_argument(
        "--offline", action="store_true", help="Skip live GitHub and Project 5 checks"
    )
    parser.add_argument(
        "--no-write", action="store_true", help="Do not write the JSON report file"
    )
    return parser.parse_args()


def main() -> int:
    """Run all enabled checks, write the JSON report, and return the exit code."""
    args = parse_args()
    v = Validator()

    try:
        mapping = json.loads(args.map.read_text(encoding="utf-8"))
        bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"FATAL: unable to load inputs: {exc}", file=sys.stderr)
        return 1

    check_source_equivalence(v, args.yaml_bundle, args.bundle)
    context = check_map_against_bundle(v, mapping, bundle)

    if args.offline:
        for name in (
            "github_milestones",
            "github_labels",
            "github_issues_live",
            "github_project_fields",
            "github_project_items",
        ):
            v.skip(name, "--offline specified")
    else:
        check_live_github(
            v, args.repo, args.project_number, args.project_owner, mapping, context
        )

    passed = sum(1 for c in v.checks if c["status"] == "pass")
    failed = sum(1 for c in v.checks if c["status"] == "fail")
    skipped = sum(1 for c in v.checks if c["status"] == "skip")

    report = {
        "validated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "validator": "scripts/delivery/validate_backlog.py",
        "mode": "offline" if args.offline else "live",
        "python_version": sys.version.split()[0],
        "repository": args.repo,
        "project": {
            "owner": args.project_owner,
            "number": args.project_number,
            "url": f"https://github.com/users/{args.project_owner}/projects/{args.project_number}",
        },
        "inputs": {
            "map": display_path(args.map),
            "bundle": display_path(args.bundle),
            "bundle_version": bundle.get("bundle", {}).get("version"),
        },
        "summary": {
            "total_checks": len(v.checks),
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "status": "PASS" if failed == 0 else "FAIL",
        },
        "checks": v.checks,
    }

    if not args.no_write:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    for check in v.checks:
        marker = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP"}[check["status"]]
        print(f"[{marker}] {check['name']}")
        for err in check["errors"]:
            print(f"       - {err}")
    print(
        f"\nOverall: {report['summary']['status']} "
        f"({passed} passed, {failed} failed, {skipped} skipped)"
    )
    if not args.no_write:
        print(f"Report: {args.output}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
