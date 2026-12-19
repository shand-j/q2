"""AT-002-01: independent consultancy/client rendering and blueprint safety."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from qaas.deployment.errors import (
    BlueprintEvaluationError,
    ConfigValidationError,
    ImageVerificationError,
)
from qaas.deployment.models import LOGICAL_DATABASES, ResourceKind
from qaas.deployment.render import (
    DEFAULT_BLUEPRINT_PATH,
    RenderOptions,
    render_instance,
    validate_blueprint_source,
)


@pytest.mark.at("AT-002-01")
def test_consultancy_and_client_profiles_render_independently(
    consultancy_config: dict[str, Any], client_config: dict[str, Any]
) -> None:
    consultancy = render_instance(consultancy_config)
    client = render_instance(client_config)

    assert consultancy.workspace == "synthetic-consultancy-ws"
    assert consultancy.project == "synthetic-engagement-alpha"
    assert client.workspace == "synthetic-client-ws"
    assert client.project == "synthetic-engagement-beta"
    assert consultancy.instance_id != client.instance_id
    assert consultancy.config_digest != client.config_digest

    for rendered in (consultancy, client):
        assert rendered.config.agent_authoring is False
        assert rendered.config.deterministic_execution is True
        assert rendered.config.inference_enabled is False
        assert rendered.config.inference_fallback_policy == "fail_closed"
        assert rendered.service_env["control-api"]["AGENT_AUTHORING"] == "false"
        assert rendered.service_env["workflow-worker"]["AGENT_AUTHORING"] == "false"
        assert rendered.service_env["sandbox-broker"]["AGENT_AUTHORING"] == "false"

        services = [
            node for node in rendered.graph["resources"] if node["kind"] == "service"
        ]
        assert len(services) == 6

        image_sources = [
            node["config"]["source"]["image"]
            for node in services
            if node["config"].get("source", {}).get("type") == "image"
        ]
        assert len(image_sources) == 6
        assert all("@sha256:" in img for img in image_sources)

        github_sources = [
            node["config"]["source"]
            for node in services
            if node["config"].get("source", {}).get("type") == "github"
        ]
        assert github_sources == []

        assert "RAILWAY_TOKEN" in rendered.service_env["sandbox-broker"]
        for svc, env in rendered.service_env.items():
            if svc != "sandbox-broker":
                assert "RAILWAY_TOKEN" not in env
        assert "BROKER_SIGNING_KEYS_JSON" not in rendered.service_env["sandbox-broker"]
        broker_env = rendered.service_env["sandbox-broker"]
        assert broker_env["BROKER_SIGNING_KEYS_PATH"] == "/data/keyring.json"


@pytest.mark.at("AT-002-01")
def test_internal_orchestrator_and_platform_credentials_absent_from_engagements(
    consultancy_config: dict[str, Any], client_config: dict[str, Any]
) -> None:
    """B2: per-engagement blueprints never carry the internal control plane.

    The consultancy's q2-team-orchestrator is an internal control-plane service
    deployed in its own Railway project. Neither consultancy-hosted nor
    client-hosted engagement renders may include the service, its q2-state
    volume, or the platform GitHub App / Lark credentials.
    """
    orchestrator_secrets = {
        "GITHUB_APP_ID",
        "GITHUB_APP_INSTALLATION_ID",
        "GITHUB_APP_PRIVATE_KEY",
        "LARK_APP_SECRET",
    }
    for config in (consultancy_config, client_config):
        rendered = render_instance(config)
        service_names = {
            node["name"]
            for node in rendered.graph["resources"]
            if node["kind"] == "service"
        }
        assert "q2-team-orchestrator" not in service_names
        assert rendered.service_env.keys() == service_names

        addresses = {r.address for r in rendered.resources}
        assert "volume.q2-state" not in addresses
        assert not any(
            address.startswith("variable.q2-team-orchestrator/")
            for address in addresses
        )
        for env in rendered.service_env.values():
            assert orchestrator_secrets.isdisjoint(env.keys())


@pytest.mark.at("AT-002-01")
def test_blueprint_predeploy_runs_alembic_migrations_and_logical_dbs(
    consultancy_config: dict[str, Any],
) -> None:
    rendered = render_instance(consultancy_config)
    control = next(n for n in rendered.graph["resources"] if n["name"] == "control-api")
    assert control["config"]["preDeploy"] == ["python -m qaas.deployment.migrations"]
    for db in LOGICAL_DATABASES:
        assert f"database.postgres/{db}" in {r.address for r in rendered.resources}
    assert rendered.service_env["control-api"]["QAAS_INVENTORY_HMAC_KEY"].startswith(
        "shared-ref://"
    )
    assert "RAILWAY_TOKEN" not in rendered.service_env["control-api"]


@pytest.mark.at("AT-002-01")
def test_render_is_deterministic_and_validates_ofs_template(
    repo_root: Path, consultancy_config: dict[str, Any], client_config: dict[str, Any]
) -> None:
    opts = RenderOptions(ofs_template_dir=repo_root / "templates" / "ofs" / "v0.2.0")
    first = render_instance(consultancy_config, opts)
    second = render_instance(consultancy_config, opts)
    assert first.config_digest == second.config_digest
    assert first.model_dump(mode="json") == second.model_dump(mode="json")

    client_rendered = render_instance(client_config, opts)
    assert client_rendered.config.workspace_owner == "client"

    with pytest.raises(ConfigValidationError, match="OFS template binding failed"):
        tampered = json.loads(json.dumps(consultancy_config))
        ofs_runner = next(
            p
            for p in tampered["runner_profiles"]
            if p["profile_id"] == "railway-sandbox-qe"
        )
        ofs_runner["image_digest"] = "sha256:" + "0" * 64
        ofs_runner["image"] = (
            "ghcr.io/synthetic-qe/railway-qe-runner@sha256:" + "0" * 64
        )
        render_instance(tampered, opts)


@pytest.mark.at("AT-002-01")
def test_typescript_blueprint_typechecks_with_local_ambient_types(
    repo_root: Path,
) -> None:
    tsc = repo_root / "node_modules" / ".bin" / "tsc"
    assert tsc.is_file(), "npm ci must install the root TypeScript compiler"
    proc = subprocess.run(
        [str(tsc), "--noEmit", "-p", str(repo_root / ".railway" / "tsconfig.json")],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


@pytest.mark.at("AT-002-01")
def test_blueprint_source_rejects_uuids_generated_domains_and_unpinned_images() -> None:
    source = DEFAULT_BLUEPRINT_PATH.read_text(encoding="utf-8")
    with pytest.raises(BlueprintEvaluationError, match="UUID"):
        validate_blueprint_source(
            source + '\nconst bad = "123e4567-e89b-42d3-a456-426614174000";\n',
            path=DEFAULT_BLUEPRINT_PATH,
        )
    with pytest.raises(BlueprintEvaluationError, match=r"up\.railway\.app"):
        validate_blueprint_source(
            source + '\nconst bad = "control.up.railway.app";\n',
            path=DEFAULT_BLUEPRINT_PATH,
        )
    unpinned = source.replace(
        "ghcr.io/shand-j/q2/control-api@sha256:"
        "14d8f7c0cde020cca9cf252635c1dbfb9fdf69eebb961be6b8055efc6db15c00",
        "ghcr.io/shand-j/q2/control-api:latest",
    )
    with pytest.raises(BlueprintEvaluationError, match="not digest-pinned"):
        validate_blueprint_source(unpinned, path=DEFAULT_BLUEPRINT_PATH)


@pytest.mark.at("AT-002-01")
def test_render_rejects_unpinned_or_unapproved_service_images(
    consultancy_config: dict[str, Any],
) -> None:
    with pytest.raises(ImageVerificationError, match="digest"):
        render_instance(
            consultancy_config,
            RenderOptions(
                image_overrides={"controlApiImage": "ghcr.io/shand-j/q2/control-api:v1"}
            ),
        )
    with pytest.raises(ImageVerificationError, match="provenance"):
        render_instance(
            consultancy_config,
            RenderOptions(
                image_overrides={
                    "controlApiImage": "docker.io/untrusted/control-api@sha256:"
                    + "1" * 64
                }
            ),
        )


@pytest.mark.at("AT-002-01")
def test_python_fallback_evaluation_preserves_stateful_manifest(
    monkeypatch: pytest.MonkeyPatch, consultancy_config: dict[str, Any]
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    rendered = render_instance(consultancy_config)
    stateful = {r.address for r in rendered.resources if r.stateful}
    assert "database.postgres" in stateful
    assert "bucket.artifacts" in stateful
    assert any(r.kind == ResourceKind.SERVICE for r in rendered.resources)


@pytest.mark.at("AT-002-01")
def test_render_rejects_non_railway_provider(
    consultancy_config: dict[str, Any],
) -> None:
    consultancy_config["hosting"]["provider"] = "kubernetes"
    consultancy_config["hosting"]["cluster_or_namespace"] = "qaas-ns"
    with pytest.raises(ConfigValidationError, match="provider"):
        render_instance(consultancy_config)


def test_invalid_fixtures_fail_before_render(fixture_loader: Any) -> None:
    for name in ("cross-project-source.json", "cross-engagement-secret.json"):
        with pytest.raises(ConfigValidationError):
            render_instance(fixture_loader(f"invalid/{name}"))
