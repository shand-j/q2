"""Tests for deterministic OFS-to-QaaS mapping and authority invariants."""

import copy
import os
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import read_md, read_yaml, write_md, write_yaml
from qaas.ofs import (
    OFSMappingError,
    OFSValidationError,
    load_factory,
    render_factory,
    render_factory_tree,
)

SHA256_HEX_LENGTH = 64


class TestDeterministicRendering:
    @pytest.mark.parametrize("profile", ["consultancy-hosted", "client-hosted"])
    def test_double_render_equality(self, templates_dir: Path, profile: str) -> None:
        root = templates_dir / profile
        first = render_factory_tree(root)
        second = render_factory_tree(root)
        assert first == second
        assert first.canonical_json == second.canonical_json
        assert first.sha256 == second.sha256
        assert len(first.sha256) == SHA256_HEX_LENGTH

    def test_render_loaded_tree_matches_render_tree(self, minimal_tree: Path) -> None:
        tree = load_factory(minimal_tree)
        assert render_factory(tree) == render_factory_tree(minimal_tree)

    @pytest.mark.parametrize("profile", ["consultancy-hosted", "client-hosted"])
    def test_hash_seed_independent_across_processes(
        self, templates_dir: Path, profile: str
    ) -> None:
        root = templates_dir / profile
        expected = render_factory_tree(root).sha256
        src_dir = Path(__file__).resolve().parents[3] / "src"
        code = (
            "import sys; from qaas.ofs import render_factory_tree; "
            f"print(render_factory_tree({str(root)!r}).sha256)"
        )
        for seed in ("0", "1", "424242"):
            env = dict(os.environ)
            env["PYTHONHASHSEED"] = seed
            env["PYTHONPATH"] = str(src_dir)
            proc = subprocess.run(
                [sys.executable, "-c", code],
                check=True,
                capture_output=True,
                text=True,
                env=env,
            )
            assert proc.stdout.strip() == expected

    def test_crlf_inputs_render_identically(
        self, minimal_tree: Path, tmp_path: Path
    ) -> None:
        baseline = render_factory_tree(minimal_tree).sha256
        for path in minimal_tree.rglob("*"):
            if path.is_file():
                text = path.read_text(encoding="utf-8")
                path.write_bytes(text.replace("\n", "\r\n").encode("utf-8"))
        assert render_factory_tree(minimal_tree).sha256 == baseline

    def test_secret_order_does_not_change_digest(self, minimal_tree: Path) -> None:
        baseline = render_factory_tree(minimal_tree).sha256
        path = minimal_tree / "factory.yaml"
        doc = read_yaml(path)
        doc["secrets"] = list(reversed(doc["secrets"]))
        write_yaml(path, doc)
        assert render_factory_tree(minimal_tree).sha256 == baseline

    def test_prompt_file_content_changes_digest(self, nested_tree: Path) -> None:
        baseline = render_factory_tree(nested_tree).sha256
        prompt = nested_tree / "stages/propose-fix.md"
        prompt.write_text(
            prompt.read_text(encoding="utf-8") + "\nExtra step.\n", encoding="utf-8"
        )
        assert render_factory_tree(nested_tree).sha256 != baseline


class TestMappedConfig:
    @pytest.mark.parametrize("profile", ["consultancy-hosted", "client-hosted"])
    def test_m0_m1_contract_fields(self, templates_dir: Path, profile: str) -> None:
        rendered = render_factory_tree(templates_dir / profile)
        config = rendered.config
        assert config["contract_version"] == "1.1.0"
        assert config["outer_retry_owner"] == "temporal"
        assert config["side_effect_owner"] == "temporal"
        assert config["agents_enabled"] is False
        assert config["scorers_enabled"] is False
        assert config["deterministic_execution"] is True
        assert config["forbid_provider_control_access"] is True
        assert config["egress_policy"]["default_deny"] is True
        assert config["egress_policy"]["factory_network_policy"] == {}
        assert set(config["runners"]) == {"railway-sandbox"}
        sandbox = config["runners"]["railway-sandbox"]["railway_sandbox"]
        assert sandbox["network_isolation"] == "ISOLATED"
        assert sandbox["default_deny_egress"] is True
        assert sandbox["non_root_user"] is True
        assert sandbox["fresh_vm_per_shard"] is True
        assert sandbox["checkpoint_credentials"] is False
        assert config["workers"]["foreman"]["execution_mode"] == "routing_only"
        assert config["workers"]["foreman"]["direct_side_effects_allowed"] is False
        assert config["workers"]["foreman"]["secrets"] == []
        assert config["blueprint"]["outer_retry_owner"] == "temporal"
        assert config["blueprint"]["authorizes_external_effects"] is False
        for scorer in config["scorers"].values():
            assert scorer["sampling_rate"] == 0
            assert scorer["grants_acceptance"] is False
            assert scorer["authorizes_external_effects"] is False
            assert scorer["advisory_only"] is True

    def test_client_hosted_differs_only_in_explicit_bindings(
        self, templates_dir: Path
    ) -> None:
        consultancy = render_factory_tree(templates_dir / "consultancy-hosted").config
        client = render_factory_tree(templates_dir / "client-hosted").config
        assert consultancy["profile"] == "consultancy_hosted"
        assert client["profile"] == "client_hosted"
        assert client["engagement"]["ownership"] == "client"
        assert consultancy["engagement"]["ownership"] == "consultancy"
        assert (
            client["engagement"]["workspace_ref"]
            != consultancy["engagement"]["workspace_ref"]
        )
        assert client["inference"]["mode"] == "fail_closed"
        assert consultancy["inference"]["mode"] == "disabled"
        assert client["inference"]["allow_consultancy_fallback"] is False
        assert client["inference"]["allow_public_fallback"] is False
        assert client["state_isolation"] == {
            "shared_runtime_state": False,
            "shared_memory": False,
            "share_checkpoints_across_engagements": False,
        }
        for key in (
            "outer_retry_owner",
            "agents_enabled",
            "scorers_enabled",
            "deterministic_execution",
            "forbid_provider_control_access",
            "egress_policy",
            "runners",
            "acceptance",
        ):
            if key == "egress_policy":
                assert (
                    client[key]["egress_policy_ref"]
                    == consultancy[key]["egress_policy_ref"]
                )
            elif key == "runners":
                client_runner = copy.deepcopy(client[key])
                consultancy_runner = copy.deepcopy(consultancy[key])
                client_runner["railway-sandbox"]["railway_sandbox"][
                    "engagement_ref"
                ] = None
                consultancy_runner["railway-sandbox"]["railway_sandbox"][
                    "engagement_ref"
                ] = None
                assert client_runner == consultancy_runner
            else:
                assert client[key] == consultancy[key]

    def test_worker_skill_precedence(self, minimal_tree: Path) -> None:
        config = render_factory_tree(minimal_tree).config
        assert config["workers"]["qe-runner"]["skills"] == ["shared-skill"]
        assert config["workers"]["foreman"]["skills"] == ["shared-skill"]
        assert "workers/qe-runner/skills/shared-skill/SKILL.md" in config["skills"]


class TestAuthorityProofs:
    @pytest.mark.parametrize("profile", ["consultancy-hosted", "client-hosted"])
    def test_render_rejects_blueprint_retry_ownership(
        self, templates_dir: Path, profile: str
    ) -> None:
        tree = load_factory(templates_dir / profile)
        tree.factory["blueprint"]["x-qaas"]["outerRetryOwner"] = "blueprint"
        with pytest.raises(OFSValidationError, match=r"blueprint\.retry_ownership"):
            render_factory(tree)
        with pytest.raises(OFSMappingError, match="Blueprints must never own"):
            render_factory(tree, validate=False)

    def test_render_rejects_blueprint_external_effects(
        self, minimal_tree: Path
    ) -> None:
        path = minimal_tree / "factory.yaml"
        doc = read_yaml(path)
        doc["blueprint"] = {
            "worker": "foreman",
            "start": {"to": "run"},
            "stages": {
                "run": {
                    "worker": "qe-runner",
                    "prompt": "Run.",
                    "to": "end",
                    "x-qaas": {"directProductionDeployAllowed": True},
                }
            },
        }
        write_yaml(path, doc)
        tree = load_factory(minimal_tree)
        with pytest.raises(OFSValidationError, match=r"blueprint\.external_effects"):
            render_factory(tree)
        with pytest.raises(OFSMappingError, match="production ownership"):
            render_factory(tree, validate=False)

    @pytest.mark.parametrize("profile", ["consultancy-hosted", "client-hosted"])
    def test_render_rejects_scorer_acceptance_escalation(
        self, templates_dir: Path, profile: str
    ) -> None:
        tree = load_factory(templates_dir / profile)
        tree.scorers["evidence-quality"].frontmatter["x-qaas"]["grantsAcceptance"] = (
            True
        )
        with pytest.raises(OFSValidationError, match=r"scorer\.acceptance_escalation"):
            render_factory(tree)
        with pytest.raises(OFSMappingError, match="acceptance or effect escalation"):
            render_factory(tree, validate=False)

    def test_render_rejects_scorer_effect_escalation(self, minimal_tree: Path) -> None:
        tree = load_factory(minimal_tree)
        write_md(
            minimal_tree / "scorers/escalate/scorer.md",
            {
                "name": "escalate",
                "workers": ["qe-runner"],
                "passingScore": 0.5,
                "samplingRate": 0,
                "labels": [{"value": "y", "score": 1.0}, {"value": "n", "score": 0.0}],
                "x-qaas": {
                    "llmJudgeEnabled": False,
                    "grantsAcceptance": False,
                    "authorizesExternalEffects": True,
                    "advisoryOnly": True,
                },
            },
            "Rubric.",
        )
        tree = load_factory(minimal_tree)
        with pytest.raises(OFSValidationError, match=r"scorer\.acceptance_escalation"):
            render_factory(tree)
        with pytest.raises(OFSMappingError, match="acceptance or effect escalation"):
            render_factory(tree, validate=False)

    def test_render_rejects_worker_retry_ownership(self, minimal_tree: Path) -> None:
        path = minimal_tree / "workers/qe-runner/worker.md"
        fm, body = read_md(path)
        fm["x-qaas"]["outerRetryOwner"] = "worker"
        write_md(path, fm, body)
        tree = load_factory(minimal_tree)
        with pytest.raises(OFSValidationError):
            render_factory(tree)
        with pytest.raises(OFSMappingError, match="authority bounds"):
            render_factory(tree, validate=False)

    def test_render_rejects_agents_enabled(self, minimal_tree: Path) -> None:
        tree = load_factory(minimal_tree)
        tree.factory["x-qaas"]["agentsEnabled"] = True
        with pytest.raises(OFSValidationError, match=r"xqaas\.agents_enabled"):
            render_factory(tree)
        with pytest.raises(OFSMappingError, match="must remain disabled"):
            render_factory(tree, validate=False)
