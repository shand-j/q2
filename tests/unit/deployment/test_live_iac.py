"""Unit tests for the beta live Railway IaC CLI driver."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from qaas.contracts.models import Reviewer
from qaas.deployment.errors import (
    DeploymentError,
    DeploymentVerificationError,
    MissingScopedTokenError,
    PlanApprovalError,
)
from qaas.deployment.live_iac import LiveIacDriver, write_saved_plan_artifacts
from qaas.deployment.models import (
    DeploymentStatus,
    SavedPlan,
)
from qaas.deployment.plan import approve_plan, create_plan
from qaas.deployment.render import render_instance
from qaas.deployment.secrets import SigningContext


@pytest.fixture
def live_env() -> dict[str, str]:
    """Environment with a synthetic scoped Railway token and explicit scope IDs."""
    return {
        "QAAS_RAILWAY_TOKEN": "railway-test-token-1234567890",
        "QAAS_RAILWAY_TOKEN_SCOPE": "project_environment",
        "RAILWAY_PROJECT_ID": "proj-uuid-1234",
        "RAILWAY_ENVIRONMENT_ID": "env-uuid-5678",
    }


@pytest.fixture
def driver(live_env: dict[str, str]) -> LiveIacDriver:
    """Configured live IaC driver with mocked token environment."""
    return LiveIacDriver(
        token_ref="env-ref://QAAS_RAILWAY_TOKEN",
        env=live_env,
        cli_binary="railway",
        timeout_seconds=5.0,
        apply_timeout_seconds=10.0,
    )


@pytest.fixture
def rendered(client_config: dict[str, Any]) -> Any:
    """Rendered synthetic client instance."""
    return render_instance(client_config)


@pytest.fixture
def signed_plan(
    rendered: Any, backend: Any, signing: SigningContext
) -> tuple[SavedPlan, Any]:
    """Saved plan and approval for the rendered instance."""
    from qaas.deployment.preflight import run_preflight

    preflight = run_preflight(
        rendered, backend, token_ref="env-ref://QAAS_RAILWAY_TOKEN"
    )
    plan = create_plan(rendered, backend, preflight, live_mode=True)
    approval = approve_plan(
        plan,
        reviewer_id="reviewer-1",
        reviewers=[
            Reviewer(
                reviewer_id="reviewer-1",
                identity="Reviewer One",
                scopes=["deployment:approve"],
            )
        ],
        signing=signing,
    )
    return plan, approval


def _env_config_proc(empty: bool = True) -> MagicMock:
    """Return a mocked environment config subprocess result."""
    proc = MagicMock()
    proc.returncode = 0
    if empty:
        proc.stdout = json.dumps(
            {"services": {}, "volumes": {}, "buckets": {}, "sharedVariables": {}}
        )
    else:
        proc.stdout = json.dumps(
            {
                "services": {
                    "svc-1": {
                        "source": {"image": "img@sha256:abc"},
                        "isDeleted": False,
                    }
                },
                "volumes": {},
                "buckets": {},
                "sharedVariables": {},
            }
        )
    proc.stderr = ""
    return proc


def _service_list_proc(services: list[dict[str, Any]] | None = None) -> MagicMock:
    """Return a mocked service list subprocess result."""
    proc = MagicMock()
    proc.returncode = 0
    proc.stdout = json.dumps(services or [])
    proc.stderr = ""
    return proc


def _deployment_list_proc(
    deployments: list[dict[str, Any]] | None = None,
) -> MagicMock:
    """Return a mocked deployment list subprocess result."""
    proc = MagicMock()
    proc.returncode = 0
    proc.stdout = json.dumps(deployments or [])
    proc.stderr = ""
    return proc


def test_require_scoped_token_rejects_missing_env() -> None:
    driver = LiveIacDriver(env={})
    with pytest.raises(MissingScopedTokenError):
        driver.require_scoped_token()


def test_require_scope_rejects_missing_project_or_environment(
    live_env: dict[str, str],
) -> None:
    driver = LiveIacDriver(
        env={k: live_env[k] for k in live_env if k != "RAILWAY_PROJECT_ID"}
    )
    with pytest.raises(MissingScopedTokenError):
        driver._require_scope()


def test_require_scoped_token_rejects_wrong_scope(live_env: dict[str, str]) -> None:
    env = {**live_env, "QAAS_RAILWAY_TOKEN_SCOPE": "account"}
    driver = LiveIacDriver(env=env)
    with pytest.raises(MissingScopedTokenError):
        driver.require_scoped_token()


def test_require_scoped_token_rejects_short_token(live_env: dict[str, str]) -> None:
    env = {**live_env, "QAAS_RAILWAY_TOKEN": "short"}
    driver = LiveIacDriver(env=env)
    with pytest.raises(MissingScopedTokenError):
        driver.require_scoped_token()


def test_redact_masks_token_in_logs(driver: LiveIacDriver) -> None:
    raw = "railway config apply --token railway-test-token-1234567890"
    redacted = driver._redact(raw)
    assert "railway-test-token-1234567890" not in redacted
    assert "[REDACTED]" in redacted


def test_run_subprocess_timeout(driver: LiveIacDriver) -> None:
    with (
        patch("subprocess.run", side_effect=subprocess.TimeoutExpired("railway", 5)),
        pytest.raises(DeploymentError, match="timed out"),
    ):
        driver._run(["config", "apply"])


def test_run_subprocess_failure_redacts_token(driver: LiveIacDriver) -> None:
    proc = MagicMock()
    proc.returncode = 1
    proc.stdout = "railway-test-token-1234567890"
    proc.stderr = "error with railway-test-token-1234567890"
    with (
        patch("subprocess.run", return_value=proc),
        pytest.raises(DeploymentError) as exc,
    ):
        driver._run(["config", "apply"])
    assert "railway-test-token-1234567890" not in str(exc.value)


def test_verify_token_makes_real_read(driver: LiveIacDriver) -> None:
    with patch("subprocess.run", return_value=_env_config_proc()) as mock_run:
        scope = driver.verify_token(
            "env-ref://QAAS_RAILWAY_TOKEN", workspace="ws", project="proj"
        )
    assert scope.valid is True
    assert scope.scope == "project_environment"
    cmd = mock_run.call_args[0][0]
    assert cmd[:2] == ["railway", "environment"]
    assert "--environment" in cmd


def test_verify_token_fails_on_bad_read(driver: LiveIacDriver) -> None:
    proc = MagicMock()
    proc.returncode = 1
    proc.stdout = ""
    proc.stderr = "unauthorized"
    with patch("subprocess.run", return_value=proc):
        scope = driver.verify_token(
            "env-ref://QAAS_RAILWAY_TOKEN", workspace="ws", project="proj"
        )
    assert scope.valid is False


def test_verify_token_mismatch_returns_missing(driver: LiveIacDriver) -> None:
    scope = driver.verify_token("env-ref://OTHER_TOKEN", workspace="ws", project="proj")
    assert scope.valid is False


def test_is_target_empty_true(driver: LiveIacDriver) -> None:
    with patch("subprocess.run", return_value=_env_config_proc(empty=True)):
        assert driver.is_target_empty("ws", "proj", "validation") is True


def test_is_target_empty_false(driver: LiveIacDriver) -> None:
    with patch("subprocess.run", return_value=_env_config_proc(empty=False)):
        assert driver.is_target_empty("ws", "proj", "validation") is False


def test_list_resources_returns_service_records(driver: LiveIacDriver) -> None:
    proc = MagicMock()
    proc.returncode = 0
    proc.stdout = json.dumps(
        {
            "services": {
                "svc-1": {
                    "source": {"image": "img@sha256:abc"},
                    "deploy": {"startCommand": "start", "numReplicas": 1},
                    "isDeleted": False,
                }
            },
            "volumes": {},
            "buckets": {},
            "sharedVariables": {},
        }
    )
    proc.stderr = ""

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        if cmd[1] == "environment":
            return proc
        if cmd[1] == "service":
            return _service_list_proc([{"id": "svc-1", "name": "control-api"}])
        if cmd[1] == "volume":
            assert cmd == ["railway", "volume", "list", "--json"]
            return MagicMock(
                returncode=0, stdout=json.dumps({"volumes": []}), stderr=""
            )
        if cmd[1] == "bucket":
            return MagicMock(returncode=0, stdout="[]", stderr="")
        return MagicMock(returncode=0, stdout="[]", stderr="")

    with patch("subprocess.run", side_effect=fake_run):
        records = driver.list_resources("ws", "proj", "validation")
    assert len(records) == 1
    assert records[0].address == "service.control-api"
    assert records[0].kind.value == "service"


def test_list_resources_fails_closed_on_bad_shape(driver: LiveIacDriver) -> None:
    proc = MagicMock()
    proc.returncode = 0
    proc.stdout = json.dumps(["not", "an", "object"])
    proc.stderr = ""
    with (
        patch("subprocess.run", return_value=proc),
        pytest.raises(DeploymentVerificationError, match="JSON object"),
    ):
        driver.list_resources("ws", "proj", "validation")


def test_list_deployments_parses_per_service(driver: LiveIacDriver) -> None:
    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        if cmd[1] == "service":
            return _service_list_proc(
                [
                    {"id": "svc-1", "name": "control-api"},
                    {"id": "svc-2", "name": "workflow-worker"},
                ]
            )
        if cmd[1] == "deployment":
            service = cmd[cmd.index("--service") + 1]
            if service == "control-api":
                return _deployment_list_proc([{"id": "dep-1", "status": "SUCCESS"}])
            return _deployment_list_proc([{"id": "dep-2", "status": "PENDING"}])
        return MagicMock(returncode=0, stdout="[]", stderr="")

    with patch("subprocess.run", side_effect=fake_run):
        records = driver.list_deployments("ws", "proj", "validation")
    assert len(records) == 2
    ids = {r.deployment_id for r in records}
    assert ids == {"dep-1", "dep-2"}


def test_get_deployment_uses_internal_map(driver: LiveIacDriver) -> None:
    driver._deployment_service_map["dep-2"] = "workflow-worker"

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        if cmd[1] == "deployment":
            return _deployment_list_proc(
                [
                    {"id": "dep-1", "status": "SUCCESS"},
                    {"id": "dep-2", "status": "BUILDING"},
                ]
            )
        return MagicMock(returncode=0, stdout="[]", stderr="")

    with patch("subprocess.run", side_effect=fake_run):
        record = driver.get_deployment("dep-2")
    assert record.deployment_id == "dep-2"
    assert record.service == "workflow-worker"
    assert record.status == DeploymentStatus.BUILDING


def test_get_deployment_fails_when_id_missing(driver: LiveIacDriver) -> None:
    driver._deployment_service_map["dep-1"] = "control-api"

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        if cmd[1] == "deployment":
            return _deployment_list_proc([{"id": "dep-1", "status": "SUCCESS"}])
        return MagicMock(returncode=0, stdout="[]", stderr="")

    with (
        patch("subprocess.run", side_effect=fake_run),
        pytest.raises(DeploymentVerificationError, match="not found"),
    ):
        driver.get_deployment("dep-missing")


def test_apply_plan_rejects_unbound_plan(
    driver: LiveIacDriver, rendered: Any, signing: SigningContext
) -> None:
    preflight = MagicMock()
    preflight.passed = True
    preflight.config_digest = rendered.config_digest
    backend = MagicMock()
    backend.list_resources.return_value = []
    plan = create_plan(rendered, backend, preflight, live_mode=True)
    with pytest.raises(PlanApprovalError, match="no bound native"):
        driver.apply_plan(plan, rendered)


def _artifact_content(
    native_id: str = "sha256:abc123", etag: str = "etag-abc"
) -> dict[str, Any]:
    return {
        "kind": "railway.config.plan",
        "version": 1,
        "cliVersion": "5.57.9",
        "sourceTree": "tree-abc",
        "environmentId": "env-uuid-5678",
        "configEtag": etag,
        "changeSetHash": native_id,
        "changeSet": {"version": 1, "changes": []},
        "destructive": False,
    }


def _write_artifact(path: Path, **kwargs: Any) -> None:
    path.write_text(json.dumps(_artifact_content(**kwargs)), encoding="utf-8")


def test_generate_native_plan_binds_artifact_identity(
    driver: LiveIacDriver, rendered: Any, signing: SigningContext
) -> None:
    preflight = MagicMock()
    preflight.passed = True
    preflight.config_digest = rendered.config_digest
    backend = MagicMock()
    backend.list_resources.return_value = []
    plan = create_plan(rendered, backend, preflight, live_mode=True)

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        if cmd[1] == "config" and cmd[2] == "plan":
            out_path = Path(cmd[cmd.index("--out") + 1])
            _write_artifact(out_path, native_id="sha256:plan-id", etag="etag-xyz")
            return MagicMock(returncode=0, stdout="", stderr="")
        return MagicMock(returncode=0, stdout="[]", stderr="")

    with patch("subprocess.run", side_effect=fake_run):
        path = driver.generate_native_plan(plan, rendered)

    assert path.exists()
    assert plan.native_plan_id == "sha256:plan-id"
    assert plan.native_plan_etag == "etag-xyz"
    assert plan.native_plan_path == str(path)


def test_generate_native_plan_cleans_up_on_error(
    driver: LiveIacDriver, rendered: Any, signing: SigningContext
) -> None:
    preflight = MagicMock()
    preflight.passed = True
    preflight.config_digest = rendered.config_digest
    backend = MagicMock()
    backend.list_resources.return_value = []
    plan = create_plan(rendered, backend, preflight, live_mode=True)
    written_path: Path | None = None

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        nonlocal written_path
        if cmd[1] == "config" and cmd[2] == "plan":
            written_path = Path(cmd[cmd.index("--out") + 1])
            written_path.write_text("not json", encoding="utf-8")
            return MagicMock(returncode=0, stdout="", stderr="")
        return MagicMock(returncode=0, stdout="[]", stderr="")

    with (
        patch("subprocess.run", side_effect=fake_run),
        pytest.raises(DeploymentVerificationError),
    ):
        driver.generate_native_plan(plan, rendered)
    assert written_path is not None
    assert not written_path.exists()


def test_apply_plan_uses_bound_artifact_and_reconciles_ids(
    driver: LiveIacDriver, rendered: Any, signing: SigningContext
) -> None:
    preflight = MagicMock()
    preflight.passed = True
    preflight.config_digest = rendered.config_digest
    backend = MagicMock()
    backend.list_resources.return_value = []
    plan = create_plan(rendered, backend, preflight, live_mode=True)

    services = [
        {"id": "svc-1", "name": "control-api"},
        {"id": "svc-2", "name": "workflow-worker"},
    ]
    applied = False

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        nonlocal applied
        if cmd[1] == "config" and cmd[2] == "plan":
            out_path = Path(cmd[cmd.index("--out") + 1])
            _write_artifact(out_path, native_id="sha256:abc", etag="etag-1")
            return MagicMock(returncode=0, stdout="", stderr="")
        if cmd[1] == "config" and cmd[2] == "apply":
            applied = True
            assert "--project" not in cmd
            assert "--environment" not in cmd
            assert "--yes" in cmd
            return MagicMock(
                returncode=0,
                stdout=json.dumps(
                    {
                        "id": "cs-1",
                        "status": "applied",
                        "changes": [
                            {
                                "kind": "service.create",
                                "path": "service.control-api",
                                "status": "applied",
                                "outputs": {"deploymentId": "dep-1"},
                            },
                            {
                                "kind": "service.create",
                                "path": "service.workflow-worker",
                                "status": "applied",
                                "outputs": {"deploymentId": "dep-2"},
                            },
                        ],
                    }
                ),
                stderr="",
            )
        if cmd[1] == "service":
            return _service_list_proc(services)
        if cmd[1] == "deployment":
            if not applied:
                return _deployment_list_proc([])
            service = cmd[cmd.index("--service") + 1]
            if service == "control-api":
                return _deployment_list_proc([{"id": "dep-1", "status": "PENDING"}])
            return _deployment_list_proc([{"id": "dep-2", "status": "PENDING"}])
        return MagicMock(returncode=0, stdout="[]", stderr="")

    with patch("subprocess.run", side_effect=fake_run):
        driver.generate_native_plan(plan, rendered)
        records = driver.apply_plan(plan, rendered)

    assert len(records) == 2
    ids = {r.deployment_id for r in records}
    assert ids == {"dep-1", "dep-2"}
    assert not Path(plan.native_plan_path or "").exists()


def test_apply_plan_adds_confirm_destructive_for_destructive_plan(
    driver: LiveIacDriver, rendered: Any, signing: SigningContext
) -> None:
    preflight = MagicMock()
    preflight.passed = True
    preflight.config_digest = rendered.config_digest
    backend = MagicMock()
    backend.list_resources.return_value = []
    plan = create_plan(rendered, backend, preflight, live_mode=True)
    plan.destructive = True

    services = [{"id": "svc-1", "name": "control-api"}]
    applied = False

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        nonlocal applied
        if cmd[1] == "config" and cmd[2] == "plan":
            out_path = Path(cmd[cmd.index("--out") + 1])
            _write_artifact(out_path)
            return MagicMock(returncode=0, stdout="", stderr="")
        if cmd[1] == "config" and cmd[2] == "apply":
            applied = True
            assert "--confirm-destructive" in cmd
            return MagicMock(
                returncode=0,
                stdout=json.dumps(
                    {
                        "id": "cs-1",
                        "status": "applied",
                        "changes": [
                            {
                                "kind": "service.delete",
                                "path": "service.old",
                                "status": "applied",
                            }
                        ],
                    }
                ),
                stderr="",
            )
        if cmd[1] == "service":
            return _service_list_proc(services)
        if cmd[1] == "deployment":
            if not applied:
                return _deployment_list_proc([])
            return _deployment_list_proc([{"id": "dep-1", "status": "PENDING"}])
        return MagicMock(returncode=0, stdout="[]", stderr="")

    with patch("subprocess.run", side_effect=fake_run):
        driver.generate_native_plan(plan, rendered)
        driver.apply_plan(plan, rendered)


def test_apply_plan_fails_when_no_new_deployments_observed(
    driver: LiveIacDriver, rendered: Any
) -> None:
    preflight = MagicMock()
    preflight.passed = True
    preflight.config_digest = rendered.config_digest
    backend = MagicMock()
    backend.list_resources.return_value = []
    plan = create_plan(rendered, backend, preflight, live_mode=True)

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        if cmd[1] == "config" and cmd[2] == "plan":
            out_path = Path(cmd[cmd.index("--out") + 1])
            _write_artifact(out_path)
            return MagicMock(returncode=0, stdout="", stderr="")
        if cmd[1] == "config" and cmd[2] == "apply":
            return MagicMock(
                returncode=0,
                stdout=json.dumps({"id": "cs-1", "status": "applied", "changes": []}),
                stderr="",
            )
        if cmd[1] == "service":
            return _service_list_proc([{"id": "svc-1", "name": "control-api"}])
        if cmd[1] == "deployment":
            return _deployment_list_proc([])
        return MagicMock(returncode=0, stdout="[]", stderr="")

    with patch("subprocess.run", side_effect=fake_run):
        driver.generate_native_plan(plan, rendered)
        with pytest.raises(DeploymentVerificationError, match="no new deployments"):
            driver.apply_plan(plan, rendered)


def test_apply_plan_fails_on_apply_status(driver: LiveIacDriver, rendered: Any) -> None:
    preflight = MagicMock()
    preflight.passed = True
    preflight.config_digest = rendered.config_digest
    backend = MagicMock()
    backend.list_resources.return_value = []
    plan = create_plan(rendered, backend, preflight, live_mode=True)

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        if cmd[1] == "config" and cmd[2] == "plan":
            out_path = Path(cmd[cmd.index("--out") + 1])
            _write_artifact(out_path)
            return MagicMock(returncode=0, stdout="", stderr="")
        if cmd[1] == "config" and cmd[2] == "apply":
            return MagicMock(
                returncode=0,
                stdout=json.dumps(
                    {
                        "id": "cs-1",
                        "status": "failed",
                        "diagnostics": [
                            {"severity": "error", "message": "apply exploded"}
                        ],
                    }
                ),
                stderr="",
            )
        return MagicMock(returncode=0, stdout="[]", stderr="")

    with patch("subprocess.run", side_effect=fake_run):
        driver.generate_native_plan(plan, rendered)
        with pytest.raises(DeploymentVerificationError, match="apply exploded"):
            driver.apply_plan(plan, rendered)


def test_apply_plan_fails_on_stale_etag(driver: LiveIacDriver, rendered: Any) -> None:
    preflight = MagicMock()
    preflight.passed = True
    preflight.config_digest = rendered.config_digest
    backend = MagicMock()
    backend.list_resources.return_value = []
    plan = create_plan(rendered, backend, preflight, live_mode=True)

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        if cmd[1] == "config" and cmd[2] == "plan":
            out_path = Path(cmd[cmd.index("--out") + 1])
            _write_artifact(out_path, native_id="sha256:abc", etag="etag-1")
            return MagicMock(returncode=0, stdout="", stderr="")
        return MagicMock(returncode=0, stdout="[]", stderr="")

    with patch("subprocess.run", side_effect=fake_run):
        driver.generate_native_plan(plan, rendered)

    plan.native_plan_etag = "etag-2"
    with pytest.raises(PlanApprovalError, match="drifted"):
        driver.apply_plan(plan, rendered)


def test_unsupported_reads_fail_closed(driver: LiveIacDriver) -> None:
    with pytest.raises(DeploymentError, match="not supported"):
        driver.get_workspace("ws")
    with pytest.raises(DeploymentError, match="not supported"):
        driver.get_project("ws", "proj")
    with pytest.raises(DeploymentError, match="not supported"):
        driver.get_capacity("ws")
    with pytest.raises(DeploymentError, match="not supported"):
        driver.probe_destination("example.com", 443, instance_id="inst")
    with pytest.raises(DeploymentError, match="not supported"):
        driver.snapshot_history("ws", "proj", "validation")


def test_unsupported_mutations_fail_closed(driver: LiveIacDriver) -> None:
    with pytest.raises(DeploymentError, match="not supported"):
        driver.ensure_project("ws", "proj", instance_id="inst", environments=[])
    with pytest.raises(DeploymentError, match="not supported"):
        driver.delete_resource("ws", "proj", "validation", "service.x")
    with pytest.raises(DeploymentError, match="not supported"):
        driver.delete_project("ws", "proj")


def test_write_saved_plan_artifacts(
    tmp_path: Path, signed_plan: tuple[SavedPlan, Any]
) -> None:
    plan, approval = signed_plan
    paths = write_saved_plan_artifacts(plan, approval, tmp_path)
    assert paths["plan"].exists()
    assert paths["approval"].exists()
    loaded_plan = json.loads(paths["plan"].read_text(encoding="utf-8"))
    assert loaded_plan["plan_digest"] == plan.plan_digest
    loaded_approval = json.loads(paths["approval"].read_text(encoding="utf-8"))
    assert loaded_approval["plan_digest"] == approval.plan_digest


def test_railway_subprocess_env_excludes_consultant_secrets(
    driver: LiveIacDriver, live_env: dict[str, str]
) -> None:
    live_env.update(
        {
            "PATH": "/usr/bin",
            "QAAS_CONSULTANT_MASTER_KEY": "master-secret",
            "QAAS_CONSULTANT_TOKEN": "consultant-secret",
            "QAAS_INSTANCE_SIGNING_KEY": "signing-secret",
            "RAILWAY_API_TOKEN": "account-secret",
        }
    )
    env = driver._subprocess_env()
    assert env["PATH"] == "/usr/bin"
    assert env["RAILWAY_TOKEN"] == live_env["QAAS_RAILWAY_TOKEN"]
    assert env["RAILWAY_PROJECT_ID"] == "proj-uuid-1234"
    assert env["RAILWAY_ENVIRONMENT_ID"] == "env-uuid-5678"
    for name in (
        "QAAS_RAILWAY_TOKEN",
        "QAAS_CONSULTANT_MASTER_KEY",
        "QAAS_CONSULTANT_TOKEN",
        "QAAS_INSTANCE_SIGNING_KEY",
        "RAILWAY_API_TOKEN",
    ):
        assert name not in env


def test_empty_target_allows_only_explicitly_seeded_shared_variables(
    driver: LiveIacDriver,
) -> None:
    allowed = ("RAILWAY_BROKER_TOKEN", "QAAS_CONTROL_API_TOKEN")
    proc = _env_config_proc(empty=True)
    proc.stdout = json.dumps(
        {
            "services": {},
            "volumes": {},
            "buckets": {},
            "sharedVariables": {name: {"value": "sealed"} for name in allowed},
        }
    )
    with patch("subprocess.run", return_value=proc):
        assert driver.is_target_empty("ws", "proj", "validation") is False
        assert (
            driver.is_target_empty(
                "ws", "proj", "validation", allowed_shared_variables=allowed
            )
            is True
        )

    proc.stdout = json.dumps(
        {
            "services": {},
            "volumes": {},
            "buckets": {},
            "sharedVariables": {"UNRELATED_SECRET": {"value": "sealed"}},
        }
    )
    with patch("subprocess.run", return_value=proc):
        assert (
            driver.is_target_empty(
                "ws", "proj", "validation", allowed_shared_variables=allowed
            )
            is False
        )
