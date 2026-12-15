"""OFS x-qaas reference validation against canonical InstanceConfig contracts."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from qaas.contracts import (
    validate_ofs_factory_references,
    validate_x_qaas_references,
)
from qaas.ofs import load_factory, render_factory


def read_yaml(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def write_yaml(path: Path, data: dict[str, Any]) -> None:
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def _is_readable_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


@pytest.fixture
def consultancy_ic(fixtures_dir: Path) -> dict[str, Any]:
    return json.loads(
        (fixtures_dir / "consultancy-hosted-instance-config.json").read_text()
    )


@pytest.mark.at("AT-001-01")
def test_x_qaas_references_resolve_against_canonical_instance_config(
    templates_dir: Path, consultancy_ic: dict[str, Any]
) -> None:
    rendered = render_factory(
        load_factory(templates_dir / "consultancy-hosted"), templates_dir=templates_dir
    )
    assert validate_ofs_factory_references(rendered.config, consultancy_ic) == []

    flat = {
        "contractVersion": "1.1.0",
        "runnerProfileRef": "railway-sandbox-qe@1.0.0",
        "acceptanceProfileRef": "independent-qe-gate@1.0.0",
        "egressPolicyRef": "default-deny-qe",
        "budgetRef": "budget-m1-deterministic",
        "evidenceProfileRef": "complete-bundle@1.0.0",
        "outerRetryOwner": "temporal",
        "agentsEnabled": False,
        "forbidProviderControlAccess": True,
    }
    assert validate_x_qaas_references(flat, consultancy_ic) == []

    unknown_runner = {**flat, "runnerProfileRef": "missing-runner@1.0.0"}
    assert "xqaas.unknown_runner_profile" in {
        i.code for i in validate_x_qaas_references(unknown_runner, consultancy_ic)
    }
    wrong_version = {**flat, "runnerProfileRef": "railway-sandbox-qe@2.0.0"}
    assert "xqaas.unknown_runner_profile" in {
        i.code for i in validate_x_qaas_references(wrong_version, consultancy_ic)
    }
    wrong_egress = {**flat, "egressPolicyRef": "missing-egress"}
    assert "xqaas.unknown_egress_policy" in {
        i.code for i in validate_x_qaas_references(wrong_egress, consultancy_ic)
    }
    wrong_major = {**flat, "contractVersion": "1.1.0"}
    bad_ic = copy.deepcopy(consultancy_ic)
    bad_ic["schema_version"] = "1.0.0"
    assert validate_x_qaas_references(wrong_major, bad_ic) == []
    bad_ic["schema_version"] = "2.0.0"
    codes = {i.code for i in validate_x_qaas_references(wrong_major, bad_ic)}
    assert (
        "xqaas.invalid_instance_config" in codes
        or "xqaas.contract_major_mismatch" in codes
    )


@pytest.mark.at("AT-001-02")
def test_ofs_factory_binding_rejects_digest_and_authority_escalation(
    templates_dir: Path, consultancy_ic: dict[str, Any]
) -> None:
    rendered = render_factory(
        load_factory(templates_dir / "consultancy-hosted"), templates_dir=templates_dir
    )
    tampered = copy.deepcopy(rendered.config)
    tampered["runners"]["railway-sandbox"]["image_digest"] = "sha256:" + "0" * 64
    codes = {i.code for i in validate_ofs_factory_references(tampered, consultancy_ic)}
    assert "ofs.runner_digest_mismatch" in codes

    for key, value in (
        ("outer_retry_owner", "blueprint"),
        ("agents_enabled", True),
        ("scorers_enabled", True),
    ):
        broken = copy.deepcopy(rendered.config)
        broken[key] = value
        assert "ofs.authority_violation" in {
            i.code for i in validate_ofs_factory_references(broken, consultancy_ic)
        }

    scorer_broken = copy.deepcopy(rendered.config)
    scorer_broken["scorers"]["evidence-quality"]["grants_acceptance"] = True
    assert "ofs.scorer_escalation" in {
        i.code for i in validate_ofs_factory_references(scorer_broken, consultancy_ic)
    }
    bp_broken = copy.deepcopy(rendered.config)
    bp_broken["blueprint"]["authorizes_external_effects"] = True
    assert "ofs.blueprint_escalation" in {
        i.code for i in validate_ofs_factory_references(bp_broken, consultancy_ic)
    }


@pytest.mark.at("AT-001-02")
def test_runner_and_automation_x_qaas_must_match_factory(
    minimal_tree: Path,
) -> None:
    from qaas.ofs import OFSValidationError, validate_factory

    runner_path = minimal_tree / "runners/railway-sandbox.yaml"
    runner = read_yaml(runner_path)
    runner["x-qaas"]["runnerProfileRef"] = "qaas://runner-profiles/other@v1.0.0"
    write_yaml(runner_path, runner)
    with pytest.raises(OFSValidationError) as exc:
        validate_factory(load_factory(minimal_tree))
    assert "xqaas.profile_ref_mismatch" in exc.value.codes()

    runner = read_yaml(runner_path)
    runner["x-qaas"]["runnerProfileRef"] = (
        "qaas://runner-profiles/railway-sandbox-qe@v1.0.0"
    )
    runner["x-qaas"]["engagementRef"] = "syn-eng-other-99"
    write_yaml(runner_path, runner)
    with pytest.raises(OFSValidationError) as exc:
        validate_factory(load_factory(minimal_tree))
    assert "xqaas.cross_engagement" in exc.value.codes()


@pytest.mark.at("AT-001-04")
def test_validate_ofs_cli_and_upstream_reference(
    repo_root: Path, tmp_path: Path
) -> None:
    script = repo_root / "scripts/ofs/validate_ofs.py"
    proc = subprocess.run(
        [sys.executable, str(script)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"{proc.stdout}\n{proc.stderr}"
    assert "valid" in proc.stdout

    upstream_copy = tmp_path / "upstream"
    upstream_copy.mkdir()
    real_upstream = Path("/root/upstream-ref/ofs-v0.2.0")
    if _is_readable_dir(real_upstream):
        ok = subprocess.run(
            [sys.executable, str(script), "--upstream-ref", str(real_upstream)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert ok.returncode == 0, f"{ok.stdout}\n{ok.stderr}"

        for rel in ("LICENSE", "SPEC.md"):
            (upstream_copy / rel).write_bytes((real_upstream / rel).read_bytes())
        (upstream_copy / "schemas").mkdir()
        for schema in (real_upstream / "schemas").glob("*.json"):
            (upstream_copy / "schemas" / schema.name).write_bytes(schema.read_bytes())
        (upstream_copy / "SPEC.md").write_text("tampered\n")
        failed = subprocess.run(
            [sys.executable, str(script), "--upstream-ref", str(upstream_copy)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert failed.returncode == 1
        assert "SHA-256 mismatch" in failed.stdout
