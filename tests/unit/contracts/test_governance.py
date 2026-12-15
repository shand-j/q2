"""AT-001-05 invariant traceability, license register, and action matrix checks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

EXPECTED_INVARIANT_COUNT = 15


@pytest.fixture
def bundle(repo_root: Path) -> dict[str, Any]:
    return yaml.safe_load((repo_root / "prd/Agentic-QE-PRDs.yaml").read_text())


@pytest.mark.at("AT-001-05")
def test_all_fifteen_invariants_traced_in_bundle_and_governance(
    repo_root: Path, bundle: dict[str, Any]
) -> None:
    gov = yaml.safe_load(
        (repo_root / "governance/invariant-traceability.yaml").read_text()
    )
    prds = {p["id"]: p for p in bundle["prds"]}
    all_ats = {t["id"] for p in prds.values() for t in p["acceptance_tests"]}
    inv_ids = {i["id"] for i in bundle["global_invariants"]}

    gov_map = {i["invariant"]: i for i in gov["invariants"]}
    bundle_map = {i["invariant"]: i for i in bundle["invariant_traceability"]}
    assert len(inv_ids) == EXPECTED_INVARIANT_COUNT
    assert set(gov_map) == inv_ids
    assert set(bundle_map) == inv_ids

    for inv_id in sorted(inv_ids):
        assert set(gov_map[inv_id]["implementing_prds"]) == set(
            bundle_map[inv_id]["implementing_prds"]
        )
        assert set(gov_map[inv_id]["acceptance_tests"]) == set(
            bundle_map[inv_id]["acceptance_tests"]
        )
        assert set(gov_map[inv_id]["implementing_prds"]) <= set(prds)
        assert set(gov_map[inv_id]["acceptance_tests"]) <= all_ats
        assert gov_map[inv_id]["enforcing_contracts"]
        assert gov_map[inv_id]["enforcement_mechanism"]


@pytest.mark.at("AT-001-05")
def test_license_register_has_exact_records_and_boundaries(repo_root: Path) -> None:
    register = yaml.safe_load(
        (repo_root / "governance/license-register.yaml").read_text()
    )
    entries = {e["component"]: e for e in register["entries"]}
    required_fields = {
        "repository",
        "release",
        "license_spdx",
        "feature_boundary",
        "image_digest_boundary",
        "commercial_boundary",
        "managed_service_boundary",
        "review_date",
    }
    for name, entry in entries.items():
        missing = required_fields - set(entry)
        assert not missing, f"{name} missing {missing}"
        assert str(entry["review_date"]) == "2026-12-14"

    railway_sdk = entries["railway-npm-sdk"]
    assert railway_sdk["license_spdx"] == "MIT"
    assert railway_sdk["version_constraint"] == ">=3.22.1"

    ofs = entries["open-factory-spec"]
    assert ofs["release"] == "v0.2.0"
    assert ofs["license_spdx"] == "MIT"
    assert ofs["version_constraint"] == (
        "commit cc7327b088b68f45a84b41153f2b9d6882b5b4cd"
    )

    temporal = entries["temporal-server"]
    assert temporal["license_spdx"] == "MIT"
    pg = entries["postgresql"]
    assert pg["license_spdx"] == "PostgreSQL"

    for component in ("fastapi", "pydantic", "sqlalchemy", "alembic"):
        assert entries[component]["license_spdx"] == "MIT"
    for component in ("opentelemetry", "playwright", "allure-report", "nodejs"):
        assert (
            entries[component]["license_spdx"] == "Apache-2.0" or component == "nodejs"
        )
    assert entries["nodejs"]["license_spdx"] == "MIT"

    k6 = entries["k6"]
    assert k6["license_spdx"] == "AGPL-3.0"
    assert "isolated" in k6["feature_boundary"]

    minio = entries["minio-s3-boundary"]
    assert "AGPL-3.0" in minio["license_spdx"]

    testkube = entries["testkube"]
    assert "MIT" in testkube["license_spdx"]
    assert "Testkube-Community-License" in testkube["license_spdx"]
    assert "CONDITIONAL" in testkube["feature_boundary"]
    assert testkube["disposition"] == "conditional_optional_backend_only"

    for component in ("railway-cli", "langgraph"):
        assert entries[component]["license_spdx"] == "MIT"


@pytest.mark.at("AT-001-05")
def test_component_inventory_references_valid_licenses_and_exclusions(
    repo_root: Path, bundle: dict[str, Any]
) -> None:
    inventory = yaml.safe_load(
        (repo_root / "governance/component-inventory.yaml").read_text()
    )
    register = yaml.safe_load(
        (repo_root / "governance/license-register.yaml").read_text()
    )
    known_licenses = {e["component"] for e in register["entries"]}
    for component in inventory["components"]:
        assert component["license_ref"] in known_licenses
    assert set(inventory["excluded_components"]) == set(
        bundle["architecture"]["excluded_default_components"]
    )
    brokers = [c for c in inventory["components"] if c["id"] == "sandbox-broker"]
    assert brokers[0]["holds_provider_token"] is True
    for component in inventory["components"]:
        if component["kind"] == "railway_sandbox":
            assert component["holds_provider_token"] is False


@pytest.mark.at("AT-001-05")
def test_action_matrix_forbids_self_acceptance_and_provider_access(
    repo_root: Path,
) -> None:
    matrix = yaml.safe_load((repo_root / "governance/action-matrix.yaml").read_text())
    posture = matrix["default_posture"]
    assert posture["agent_authoring"] is False
    assert posture["inference_enabled"] is False
    assert posture["inference_fallback_policy"] == "fail_closed"
    assert posture["outer_retry_owner"] == "temporal"
    assert posture["forbid_provider_control_access"] is True

    actions = {a["action_id"]: a for a in matrix["actions"]}
    assert actions["production.deploy_or_access"]["default_decision"] == "deny"
    assert actions["provider.control_api_from_sandbox"]["default_decision"] == "deny"
    assert (
        "proposal_agent" not in actions["proposal.accept_or_promote"]["allowed_roles"]
    )
    assert "proposal_agent" not in actions["knowledge.promote"]["allowed_roles"]
    assert "sandbox_runner" not in actions["sandbox.create"]["allowed_roles"]


@pytest.mark.at("AT-001-05")
def test_threat_model_documents_railway_boundaries_and_blocked_conditions(
    repo_root: Path,
) -> None:
    text = (repo_root / "governance/threat-model.md").read_text(encoding="utf-8")
    for marker in ("TB-1", "TB-5", "TB-6", "ISOLATED", "default-deny", "blocked"):
        assert marker in text
