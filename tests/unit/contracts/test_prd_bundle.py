"""Canonical PRD bundle v1.1.0 Railway-first validation tests."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from qaas.contracts.bundle import (
    DEFAULT_BUNDLE_JSON,
    DEFAULT_BUNDLE_SCHEMA,
    DEFAULT_BUNDLE_YAML,
    render_bundle_json,
    validate_prd_bundle,
)

EXPECTED_PRD_COUNT = 14
EXPECTED_MILESTONE_COUNT = 5
EXPECTED_INVARIANT_COUNT = 15


@pytest.mark.at("AT-001-01")
def test_bundle_validates_against_v1_1_schema() -> None:
    assert validate_prd_bundle() == []


@pytest.mark.at("AT-001-04")
def test_bundle_json_is_semantically_equal_and_byte_deterministic(
    tmp_path: Path,
) -> None:
    yaml_data = yaml.safe_load(DEFAULT_BUNDLE_YAML.read_text(encoding="utf-8"))
    json_text = DEFAULT_BUNDLE_JSON.read_text(encoding="utf-8")
    assert json.loads(json_text) == yaml_data
    assert json_text.endswith("\n")
    out = tmp_path / "Agentic-QE-PRDs.json"
    rendered = render_bundle_json(DEFAULT_BUNDLE_YAML, out)
    assert rendered == json_text
    assert out.read_bytes() == DEFAULT_BUNDLE_JSON.read_bytes()


@pytest.mark.at("AT-001-01")
def test_bundle_counts_and_railway_defaults() -> None:
    bundle = yaml.safe_load(DEFAULT_BUNDLE_YAML.read_text(encoding="utf-8"))
    schema = json.loads(DEFAULT_BUNDLE_SCHEMA.read_text(encoding="utf-8"))
    assert bundle["schema_version"] == "1.1.0"
    assert bundle["bundle"]["version"] == "1.1.0"
    assert bundle["bundle"]["status"] == "approved"
    assert bundle["bundle"]["architecture_revision"] == "2026-12-14"
    assert schema["$id"].endswith("agentic-qe-prd-bundle-1.1.0.schema.json")
    assert schema["properties"]["schema_version"]["const"] == "1.1.0"

    assert len(bundle["prds"]) == EXPECTED_PRD_COUNT
    assert len(bundle["milestones"]) == EXPECTED_MILESTONE_COUNT
    contracts = set(bundle["shared_contracts"]) - {"common_rules"}
    assert contracts == {
        "InstanceConfig",
        "EventEnvelope",
        "ContextBundle",
        "RunSpec",
        "EvidenceBundle",
        "Proposal",
        "KnowledgeRecord",
    }
    assert len(bundle["global_invariants"]) == EXPECTED_INVARIANT_COUNT

    comps = bundle["architecture"]["default_components"]
    assert comps["deployment"] == (
        "Railway TypeScript IaC (.railway/railway.ts) with one Railway project "
        "per client engagement"
    )
    assert comps["orchestration"] == (
        "Self-hosted Temporal on Railway with instance-local PostgreSQL"
    )
    assert comps["execution"] == (
        "Thin Node.js 22/TypeScript Railway Sandbox broker with one fresh pinned "
        "sandbox VM per attempt/shard"
    )
    assert "ISOLATED default" in comps["sandbox"]
    assert comps["metadata"] == (
        "Railway PostgreSQL (separate logical databases for app/evidence and Temporal)"
    )
    assert comps["artifacts"] == (
        "Railway S3-compatible bucket with PostgreSQL metadata"
    )
    assert comps["telemetry"] == "OpenTelemetry"
    for forbidden in ("Kubernetes", "Helm", "Testkube", "Celery", "Redis"):
        assert forbidden not in json.dumps(comps)
        assert forbidden in bundle["architecture"]["excluded_default_components"]


@pytest.mark.at("AT-001-01")
def test_bundle_inv010_and_shared_contract_revisions() -> None:
    bundle = yaml.safe_load(DEFAULT_BUNDLE_YAML.read_text(encoding="utf-8"))
    inv010 = next(
        i["rule"] for i in bundle["global_invariants"] if i["id"] == "INV-010"
    )
    assert inv010 == (
        "Network egress is default-deny with explicit destination policies; "
        "cloud metadata and provider control APIs (including Railway control "
        "APIs and Kubernetes APIs where present) are denied unless separately "
        "approved."
    )
    ic_fields = bundle["shared_contracts"]["InstanceConfig"]["required_fields"]
    assert "workspace" in ic_fields["hosting"]
    assert "project" in ic_fields["hosting"]
    assert "environment" in ic_fields["hosting"]
    assert "stage" in ic_fields["hosting"]
    assert 'cluster_or_namespace, node_pools"' not in ic_fields["hosting"]
    for kind in (
        "services",
        "databases",
        "buckets",
        "volumes",
        "variables",
        "domains",
        "tokens",
        "schedules",
        "sandboxes",
        "checkpoints",
        "deployments",
    ):
        assert kind in ic_fields["resource_inventory"]
    rs_env = bundle["shared_contracts"]["RunSpec"]["required_fields"]["environment"]
    for field in ("region", "network_isolation", "resource_size", "sandbox_profile"):
        assert field in rs_env
    eb_env = bundle["shared_contracts"]["EvidenceBundle"]["required_fields"][
        "environment"
    ]
    for field in ("VM", "image", "region", "resource size", "network mode"):
        assert field in eb_env


@pytest.mark.at("AT-001-01")
def test_revised_prds_reference_railway_not_legacy_defaults() -> None:
    bundle = yaml.safe_load(DEFAULT_BUNDLE_YAML.read_text(encoding="utf-8"))
    prds = {p["id"]: p for p in bundle["prds"]}
    for pid in (
        "PRD-001",
        "PRD-002",
        "PRD-003",
        "PRD-004",
        "PRD-009",
        "PRD-012",
        "PRD-013",
        "PRD-014",
    ):
        assert prds[pid]["version"] == "1.1.0"

    p4_text = json.dumps(prds["PRD-004"])
    assert "Testkube" not in p4_text
    assert "Kubernetes Job" not in p4_text
    assert "gVisor" not in p4_text
    assert "Railway Sandbox" in p4_text

    p9_text = json.dumps(prds["PRD-009"])
    assert "Railway" in p9_text
    assert "provider control APIs" in p9_text or "provider/Railway API" in p9_text


def _contains_const(node: object) -> bool:
    if isinstance(node, dict):
        return "const" in node or any(_contains_const(v) for v in node.values())
    if isinstance(node, list):
        return any(_contains_const(item) for item in node)
    return False


@pytest.fixture
def prd_bundle() -> dict[str, Any]:
    return yaml.safe_load(DEFAULT_BUNDLE_YAML.read_text(encoding="utf-8"))


@pytest.mark.at("AT-001-01")
def test_audit_caveat_1_bundle_schema_has_no_railway_const_lockin(
    prd_bundle: dict[str, Any],
) -> None:
    from jsonschema import Draft202012Validator

    schema = json.loads(DEFAULT_BUNDLE_SCHEMA.read_text(encoding="utf-8"))
    default_components = schema["properties"]["architecture"]["properties"][
        "default_components"
    ]
    assert not _contains_const(default_components)
    for name, prop in default_components["properties"].items():
        assert prop["type"] == "string"
        assert prop["minLength"] == 1, name

    portable = copy.deepcopy(prd_bundle)
    portable["architecture"]["default_components"] = {
        "deployment": "Portable IaC blueprint per engagement",
        "orchestration": "Durable workflow service with instance-local database",
        "execution": "Isolated execution adapter with one fresh VM per shard",
        "sandbox": "Default-deny network sandbox with non-root runner",
        "metadata": "Instance-local PostgreSQL",
        "artifacts": "S3-compatible object storage",
        "retrieval": portable["architecture"]["default_components"]["retrieval"],
        "inference": portable["architecture"]["default_components"]["inference"],
        "telemetry": "OpenTelemetry",
    }
    assert not list(Draft202012Validator(schema).iter_errors(portable))


@pytest.mark.at("AT-001-01")
def test_audit_caveat_2_prd_shared_contracts_match_canonical_schemas(
    repo_root: Path, prd_bundle: dict[str, Any]
) -> None:
    rs_doc = prd_bundle["shared_contracts"]["RunSpec"]
    rs_fields = rs_doc["required_fields"]
    schema = json.loads((repo_root / "contracts/v1/run-spec.json").read_text())
    common = json.loads((repo_root / "contracts/v1/common.json").read_text())

    for key in schema["properties"]:
        if key in {"policy", "policy_ref"}:
            assert key in rs_fields
    assert "policy_ref" in rs_fields and "policy" in rs_fields
    assert "suite_digest" in rs_fields["source"]
    assert "egress_policy_ref" in rs_fields["environment"]
    assert "synthetic or internal" in rs_fields["environment"]
    assert (
        "test_paths" in rs_fields["write_scope"]
        and "branch" in rs_fields["write_scope"]
    )
    assert set(common["$defs"]["WriteScope"]["properties"]["type"]["enum"]) == {
        "none",
        "report_only",
        "issue_only",
        "pull_request_only",
        "test_paths",
        "branch",
    }
    assert set(common["$defs"]["EnvironmentClass"]["enum"]) == {
        "ephemeral-nonprod",
        "instance-local-integration",
        "ephemeral",
        "staging",
        "synthetic",
    }
    ic_validations = " ".join(
        prd_bundle["shared_contracts"]["InstanceConfig"]["validations"]
    )
    assert "hosting.workspace" in ic_validations and "if/then" in ic_validations


@pytest.mark.at("AT-001-05")
def test_audit_caveat_3_inv010_includes_prd009_at_009_04(
    repo_root: Path, prd_bundle: dict[str, Any]
) -> None:
    inv010 = next(
        t for t in prd_bundle["invariant_traceability"] if t["invariant"] == "INV-010"
    )
    assert "PRD-009" in inv010["implementing_prds"]
    assert "AT-009-04" in inv010["acceptance_tests"]
    gov = yaml.safe_load(
        (repo_root / "governance/invariant-traceability.yaml").read_text()
    )
    gov_inv010 = next(i for i in gov["invariants"] if i["invariant"] == "INV-010")
    assert set(gov_inv010["implementing_prds"]) == set(inv010["implementing_prds"])
    assert set(gov_inv010["acceptance_tests"]) == set(inv010["acceptance_tests"])


@pytest.mark.at("AT-001-01")
def test_audit_caveat_4_changelog_covers_all_prd004_requirements(
    repo_root: Path, prd_bundle: dict[str, Any]
) -> None:
    changelog = (repo_root / "prd/CHANGELOG.md").read_text(encoding="utf-8")
    prd4 = next(p for p in prd_bundle["prds"] if p["id"] == "PRD-004")
    req_ids = [r["id"] for r in prd4["requirements"]]
    assert {"FR-004-01", "FR-004-08", "FR-004-12"} <= set(req_ids)
    for req_id in req_ids:
        assert req_id in changelog, f"{req_id} missing from prd/CHANGELOG.md"
    assert "RunSpec v1 Unification" in changelog
