"""Validation and deterministic JSON rendering for the canonical PRD bundle."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

from qaas.contracts.validation import REPO_ROOT

DEFAULT_BUNDLE_YAML = REPO_ROOT / "prd" / "Agentic-QE-PRDs.yaml"
DEFAULT_BUNDLE_JSON = REPO_ROOT / "prd" / "Agentic-QE-PRDs.json"
DEFAULT_BUNDLE_SCHEMA = REPO_ROOT / "prd" / "Agentic-QE-PRD-Schema.json"
EXPECTED_PRD_COUNT = 14
PLACEHOLDER_RE = re.compile(r"\b(?:TODO|TBD|FIXME|XXX)\b|<placeholder>", re.IGNORECASE)


def render_bundle_json(
    yaml_path: Path = DEFAULT_BUNDLE_YAML,
    json_path: Path = DEFAULT_BUNDLE_JSON,
) -> str:
    """Render canonical YAML into deterministic sorted, 2-space-indented JSON.

    Args:
        yaml_path: Canonical YAML bundle path.
        json_path: Destination JSON path.

    Returns:
        The rendered JSON text (ending with a trailing newline).
    """
    data = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    rendered = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    json_path.write_text(rendered, encoding="utf-8")
    return rendered


def validate_prd_bundle(
    bundle_path: Path = DEFAULT_BUNDLE_YAML,
    schema_path: Path = DEFAULT_BUNDLE_SCHEMA,
) -> list[str]:
    """Validate the canonical PRD bundle structurally and semantically.

    Checks Draft 2020-12 schema conformance, exact PRD/milestone/contract/invariant
    counts, dependency DAG acyclicity, milestone ordering, FR/NFR/INV traceability,
    and absence of placeholders.

    Args:
        bundle_path: Canonical YAML bundle path.
        schema_path: Bundle JSON Schema Draft 2020-12 path.

    Returns:
        A list of error strings (empty when valid).
    """
    errors: list[str] = []
    bundle: dict[str, Any] = yaml.safe_load(bundle_path.read_text(encoding="utf-8"))
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(bundle), key=lambda e: list(e.path)):
        errors.append(f"schema {list(err.path)}: {err.message}")

    if PLACEHOLDER_RE.search(bundle_path.read_text(encoding="utf-8")):
        errors.append("bundle contains a TODO/TBD/FIXME/placeholder marker")

    prds = {p["id"]: p for p in bundle.get("prds", [])}
    if len(prds) != EXPECTED_PRD_COUNT:
        errors.append(f"expected {EXPECTED_PRD_COUNT} PRDs, found {len(prds)}")
    _check_dependency_dag(prds, errors)
    _check_traceability(bundle, prds, errors)
    return errors


def _check_dependency_dag(prds: dict[str, Any], errors: list[str]) -> None:
    visited: set[str] = set()

    def visit(pid: str, stack: tuple[str, ...]) -> None:
        if pid in stack:
            errors.append(f"dependency cycle: {' -> '.join((*stack, pid))}")
            return
        if pid in visited or pid not in prds:
            return
        for dep in prds[pid]["depends_on"]:
            if dep not in prds:
                errors.append(f"{pid} depends on unknown {dep}")
                continue
            if prds[dep]["milestone"] > prds[pid]["milestone"]:
                errors.append(f"{pid} depends on later-milestone {dep}")
            visit(dep, (*stack, pid))
        visited.add(pid)

    for pid in sorted(prds):
        visit(pid, ())


def _check_traceability(
    bundle: dict[str, Any], prds: dict[str, Any], errors: list[str]
) -> None:
    milestone_prds = [pid for m in bundle.get("milestones", []) for pid in m["prds"]]
    if sorted(milestone_prds) != sorted(prds):
        errors.append("milestone membership does not match PRD set")
    for milestone in bundle.get("milestones", []):
        for pid in milestone["prds"]:
            if pid in prds and prds[pid]["milestone"] != milestone["id"]:
                errors.append(f"{pid} milestone mismatch with {milestone['id']}")

    all_ats = {t["id"] for p in prds.values() for t in p["acceptance_tests"]}
    for prd in prds.values():
        for req in prd["requirements"] + prd["nonfunctional_requirements"]:
            unknown = set(req["verified_by"]) - all_ats
            if unknown:
                errors.append(f"{req['id']} references unknown ATs: {sorted(unknown)}")
    for trace in bundle.get("invariant_traceability", []):
        unknown_prds = set(trace["implementing_prds"]) - set(prds)
        unknown_ats = set(trace["acceptance_tests"]) - all_ats
        if unknown_prds or unknown_ats:
            errors.append(
                f"{trace['invariant']} has dangling refs: {unknown_prds} {unknown_ats}"
            )


def main() -> int:
    """CLI entry point for bundle validation and deterministic JSON generation."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write", action="store_true", help="Regenerate JSON from YAML"
    )
    args = parser.parse_args()
    errors = validate_prd_bundle()
    if errors:
        for err in errors:
            print(err)
        return 1
    if args.write:
        render_bundle_json()
    if DEFAULT_BUNDLE_JSON.is_file():
        yaml_data = yaml.safe_load(DEFAULT_BUNDLE_YAML.read_text(encoding="utf-8"))
        json_data = json.loads(DEFAULT_BUNDLE_JSON.read_text(encoding="utf-8"))
        if yaml_data != json_data:
            print("YAML and JSON bundles are not semantically equivalent")
            return 1
    print("PRD bundle v1.1.0 valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
