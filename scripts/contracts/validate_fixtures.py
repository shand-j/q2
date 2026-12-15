#!/usr/bin/env python3
"""Validate all golden contract fixtures, scenarios, and schema/Pydantic parity."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from qaas.contracts import CONTRACT_MODELS, validate_contract  # noqa: E402
from qaas.contracts.bundle import validate_prd_bundle  # noqa: E402

DEFAULT_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "contracts"


def _build_registry(contracts_dir: Path) -> Registry[Any]:
    registry: Registry[Any] = Registry()
    for sub in ("v1", "x-qaas/v1", "adapter-spi/v1"):
        directory = contracts_dir / sub
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.json")):
            doc = json.loads(path.read_text(encoding="utf-8"))
            if "$id" in doc and "$schema" in doc:
                registry = registry.with_resource(
                    doc["$id"], Resource.from_contents(doc, DRAFT202012)
                )
                registry = registry.with_resource(
                    path.name, Resource.from_contents(doc, DRAFT202012)
                )
    return registry


def validate_corpus(fixtures_root: Path = DEFAULT_FIXTURES) -> list[str]:
    """Validate golden fixtures, PRD bundle, and governance traceability."""
    errors: list[str] = []
    contracts_dir = REPO_ROOT / "contracts"
    registry = _build_registry(contracts_dir)
    manifest = json.loads((fixtures_root / "manifest.json").read_text(encoding="utf-8"))

    for path in sorted((contracts_dir / "v1").glob("*.json")):
        Draft202012Validator.check_schema(json.loads(path.read_text(encoding="utf-8")))

    for group, expected_valid in (("valid", True), ("invalid", False)):
        for item in manifest[group]:
            payload = json.loads(
                (fixtures_root / item["file"]).read_text(encoding="utf-8")
            )
            result = validate_contract(item["contract"], payload)
            if result.valid is not expected_valid:
                errors.append(
                    f"{item['file']}: expected valid={expected_valid}, "
                    f"got errors={[e.model_dump() for e in result.errors]}"
                )
            if not expected_valid:
                codes = {e.code for e in result.errors}
                if not codes & set(item["expected_codes"]):
                    errors.append(
                        f"{item['file']}: expected {item['expected_codes']}, "
                        f"got {sorted(codes)}"
                    )
            if (
                "sk-synthetic-" in result.model_dump_json()
                and "REDACTED" not in result.model_dump_json()
            ):
                errors.append(
                    f"{item['file']}: unredacted synthetic token in diagnostics"
                )

    ic_schema = json.loads((contracts_dir / "v1/instance-config.json").read_text())
    ic_validator = Draft202012Validator(ic_schema, registry=registry)
    ic_path = fixtures_root / "invalid/instance-config-railway-missing-stage.json"
    ic_payload = json.loads(ic_path.read_text(encoding="utf-8"))
    if not list(ic_validator.iter_errors(ic_payload)):
        errors.append("Railway hosting if/then parity missing in instance-config.json")
    try:
        CONTRACT_MODELS["InstanceConfig"].model_validate(ic_payload)
        errors.append("Railway hosting Pydantic parity missing in InstanceConfig")
    except Exception:
        pass

    errors.extend(validate_prd_bundle())

    bundle = yaml.safe_load(
        (REPO_ROOT / "prd/Agentic-QE-PRDs.yaml").read_text(encoding="utf-8")
    )
    gov = yaml.safe_load(
        (REPO_ROOT / "governance/invariant-traceability.yaml").read_text(
            encoding="utf-8"
        )
    )
    bundle_inv = {t["invariant"]: t for t in bundle["invariant_traceability"]}
    gov_inv = {t["invariant"]: t for t in gov["invariants"]}
    if set(bundle_inv) != set(gov_inv) or len(bundle_inv) != 15:
        errors.append(
            "governance invariant traceability does not cover all 15 invariants"
        )
    for inv_id, trace in bundle_inv.items():
        if inv_id in gov_inv and (
            set(trace["implementing_prds"]) != set(gov_inv[inv_id]["implementing_prds"])
            or set(trace["acceptance_tests"])
            != set(gov_inv[inv_id]["acceptance_tests"])
        ):
            errors.append(f"{inv_id} governance/bundle traceability mismatch")

    licenses = yaml.safe_load(
        (REPO_ROOT / "governance/license-register.yaml").read_text(encoding="utf-8")
    )
    railway = next(
        (e for e in licenses["entries"] if e["component"] == "railway-npm-sdk"), None
    )
    if (
        not railway
        or railway["repository"] != "https://github.com/railwayapp/railway-ts-sdk"
    ):
        errors.append("railway-npm-sdk repository must be railwayapp/railway-ts-sdk")
    return errors


def main() -> int:
    """CLI entry point for golden fixture and governance validation."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", type=Path, default=DEFAULT_FIXTURES)
    args = parser.parse_args()
    errors = validate_corpus(args.fixtures.resolve())
    if errors:
        for err in errors:
            print(err)
        return 1
    print("golden contract fixtures, PRD bundle, and governance valid")
    return 0


if __name__ == "__main__":
    sys.exit(main())
