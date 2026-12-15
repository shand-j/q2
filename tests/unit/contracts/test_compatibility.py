"""AT-001-04 backward-compatibility and deterministic codegen checks."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from qaas.contracts import bundle as bundle_mod
from qaas.contracts import common, generated_types
from qaas.contracts.compatibility import compare_bundles


def _copy_schemas(src: Path, dst: Path) -> Path:
    target = dst / src.name
    shutil.copytree(src, target)
    return target


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.at("AT-001-04")
def test_previous_bundle_is_compatible_with_v1_1(
    fixtures_root: Path, repo_root: Path
) -> None:
    report = compare_bundles(
        fixtures_root / "previous-bundle", repo_root / "contracts/v1"
    )
    assert report.compatible is True
    assert report.old_major == 1
    assert report.new_major == 1
    assert not [f for f in report.findings if f.breaking]


@pytest.mark.at("AT-001-04")
def test_removed_and_added_required_fields_fail(
    fixtures_root: Path, repo_root: Path, tmp_path: Path
) -> None:
    old_dir = fixtures_root / "previous-bundle"
    new_dir = _copy_schemas(repo_root / "contracts/v1", tmp_path)

    ic_path = new_dir / "instance-config.json"
    ic = json.loads(ic_path.read_text())
    ic["properties"]["hosting"]["properties"].pop("cluster_or_namespace")
    ic_path.write_text(json.dumps(ic))
    report = compare_bundles(old_dir, new_dir)
    assert report.compatible is False
    assert "removed_field" in {f.kind for f in report.findings}

    ic = json.loads((repo_root / "contracts/v1/instance-config.json").read_text())
    ic["properties"]["hosting"]["properties"].pop("workspace")
    ic_path.write_text(json.dumps(ic))
    report_v11 = compare_bundles(repo_root / "contracts/v1", new_dir)
    assert report_v11.compatible is False
    assert "removed_field" in {f.kind for f in report_v11.findings}

    shutil.copyfile(repo_root / "contracts/v1/instance-config.json", ic_path)
    ic = json.loads(ic_path.read_text())
    ic["properties"]["hosting"]["required"].append("workspace")
    ic_path.write_text(json.dumps(ic))
    report = compare_bundles(old_dir, new_dir)
    assert report.compatible is False
    assert "added_required_field" in {f.kind for f in report.findings}


@pytest.mark.at("AT-001-04")
def test_narrowed_enum_and_type_change_fail(
    fixtures_root: Path, repo_root: Path, tmp_path: Path
) -> None:
    old_dir = fixtures_root / "previous-bundle"
    new_dir = _copy_schemas(repo_root / "contracts/v1", tmp_path)

    common_path = new_dir / "common.json"
    common = json.loads(common_path.read_text())
    common["$defs"]["RunStatus"]["enum"].remove("passed")
    common_path.write_text(json.dumps(common))
    report = compare_bundles(old_dir, new_dir)
    assert report.compatible is False
    assert "narrowed_enum" in {f.kind for f in report.findings}

    shutil.copyfile(repo_root / "contracts/v1/common.json", common_path)
    ctx_path = new_dir / "context-bundle.json"
    ctx = json.loads(ctx_path.read_text())
    ctx["properties"]["token_budget"]["type"] = "string"
    ctx_path.write_text(json.dumps(ctx))
    report = compare_bundles(old_dir, new_dir)
    assert report.compatible is False
    assert "type_changed" in {f.kind for f in report.findings}


@pytest.mark.at("AT-001-04")
def test_major_bump_requires_migration_record(
    fixtures_root: Path, repo_root: Path, tmp_path: Path
) -> None:
    old_dir = fixtures_root / "previous-bundle"
    new_dir = _copy_schemas(repo_root / "contracts/v1", tmp_path)
    common_path = new_dir / "common.json"
    common = json.loads(common_path.read_text())
    common["$defs"]["schemaVersion"]["pattern"] = r"^2\.[0-9]+\.[0-9]+$"
    common_path.write_text(json.dumps(common))
    ic_path = new_dir / "instance-config.json"
    ic = json.loads(ic_path.read_text())
    ic["required"].append("new_v2_field")
    ic_path.write_text(json.dumps(ic))

    without_record = compare_bundles(old_dir, new_dir)
    assert without_record.old_major == 1
    assert without_record.compatible is False
    assert "missing_migration_record" in {f.kind for f in without_record.findings}

    with_record = compare_bundles(
        old_dir, new_dir, migration_record="prd/CHANGELOG.md#200--migration"
    )
    assert with_record.compatible is True


@pytest.mark.at("AT-001-04")
def test_codegen_is_byte_identical_across_clean_double_runs(
    repo_root: Path, tmp_path: Path
) -> None:
    script = repo_root / "scripts/contracts/generate_contract_types.py"
    schema_dir = repo_root / "contracts/v1"
    digests: list[dict[str, str]] = []
    for run in ("run1", "run2"):
        out_dir = tmp_path / run
        proc = subprocess.run(
            [
                sys.executable,
                str(script),
                "--schema-dir",
                str(schema_dir),
                "--py-out",
                str(out_dir / "generated_types.py"),
                "--ts-out",
                str(out_dir / "types.ts"),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        digests.append(json.loads(proc.stdout))

    assert digests[0] == digests[1]
    assert (tmp_path / "run1/generated_types.py").read_bytes() == (
        tmp_path / "run2/generated_types.py"
    ).read_bytes()
    assert (tmp_path / "run1/types.ts").read_bytes() == (
        tmp_path / "run2/types.ts"
    ).read_bytes()
    assert _sha256(repo_root / "src/qaas/contracts/generated_types.py") == digests[0][
        "python"
    ].removeprefix("sha256:")
    assert _sha256(repo_root / "contracts/v1/generated/types.ts") == digests[0][
        "typescript"
    ].removeprefix("sha256:")

    ts_text = (repo_root / "contracts/v1/generated/types.ts").read_text()
    for title in (
        "InstanceConfig",
        "EventEnvelope",
        "ContextBundle",
        "RunSpec",
        "EvidenceBundle",
        "Proposal",
        "KnowledgeRecord",
    ):
        assert f"export interface {title} {{" in ts_text
    assert '"synthetic" | "internal"' in ts_text

    check = subprocess.run(
        [sys.executable, str(script), "--check"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "up to date" in check.stdout


@pytest.mark.at("AT-001-04")
def test_local_ref_and_allof_enum_resolution(repo_root: Path, tmp_path: Path) -> None:
    new_dir = _copy_schemas(repo_root / "contracts/v1", tmp_path)
    common_path = new_dir / "common.json"
    common = json.loads(common_path.read_text())
    branch = common["$defs"]["RunDataClassification"]["allOf"][0]
    assert "$ref" in branch
    common["$defs"]["NarrowedRunClass"] = {"type": "string", "enum": ["synthetic"]}
    branch["$ref"] = "#/$defs/NarrowedRunClass"
    common_path.write_text(json.dumps(common))

    report = compare_bundles(repo_root / "contracts/v1", new_dir)
    assert report.compatible is False
    narrowed = [f for f in report.findings if f.kind == "narrowed_enum"]
    assert narrowed
    assert all("public" in f.detail for f in narrowed)


@pytest.mark.at("AT-001-04")
def test_compat_cli_double_run_is_deterministic(repo_root: Path) -> None:
    script = repo_root / "scripts/contracts/check_contract_compat.py"
    outputs = [
        subprocess.run(
            [sys.executable, str(script)], capture_output=True, text=True, check=True
        ).stdout
        for _ in range(2)
    ]
    assert outputs[0] == outputs[1]
    report = json.loads(outputs[0])
    assert report["compatible"] is True


@pytest.mark.at("AT-001-04")
def test_generated_enums_and_digests_match_runtime_definitions() -> None:
    assert generated_types.CONTRACT_SCHEMA_VERSION == common.CONTRACT_VERSION
    assert set(generated_types.CONTRACT_SCHEMA_SHA256) >= {
        "common.json",
        "instance-config.json",
        "run-spec.json",
        "evidence-bundle.json",
        "x-qaas/extension.json",
    }
    for enum_name in (
        "RunStatus",
        "ShardStatus",
        "TerminalClassification",
        "ErrorClass",
        "RunState",
        "NetworkIsolation",
        "ResourceSize",
        "DataClassification",
        "EnvironmentClass",
    ):
        gen_enum = getattr(generated_types, enum_name)
        src_enum = getattr(common, enum_name)
        assert {m.value for m in gen_enum} == {m.value for m in src_enum}
    assert generated_types.RunState.REQUESTED.value == "REQUESTED"
    assert generated_types.RunState.POLICY_CHECKED.value == "POLICY_CHECKED"
    assert generated_types.NetworkIsolation.ISOLATED.value == "ISOLATED"


@pytest.mark.at("AT-001-04")
def test_bundle_cli_validates_and_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "argv", ["qaas.contracts.bundle"])
    assert bundle_mod.main() == 0
    out_yaml = tmp_path / "bundle.yaml"
    out_json = tmp_path / "bundle.json"
    shutil.copyfile(bundle_mod.DEFAULT_BUNDLE_YAML, out_yaml)
    rendered = bundle_mod.render_bundle_json(out_yaml, out_json)
    assert json.loads(rendered) == json.loads(
        bundle_mod.DEFAULT_BUNDLE_JSON.read_text(encoding="utf-8")
    )
