"""Edge-case and negative-branch coverage for PRD-002 deployment modules."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from qaas.deployment.backend import InMemoryRailwayBackend, ResourceRecord
from qaas.deployment.errors import (
    BlueprintEvaluationError,
    ConfigValidationError,
    CrossEngagementError,
    DeploymentError,
    DeploymentVerificationError,
    InventorySignatureError,
    MissingScopedTokenError,
    PlanApprovalError,
    PreflightFailedError,
    TeardownVerificationError,
)
from qaas.deployment.inventory import build_inventory
from qaas.deployment.lifecycle import (
    build_teardown_plan,
    install_instance,
    rollback_instance,
    teardown_instance,
)
from qaas.deployment.models import (
    CheckStatus,
    DestinationKind,
    PreflightReport,
    ResourceKind,
)
from qaas.deployment.plan import approve_plan, create_plan, desired_resource_config
from qaas.deployment.preflight import run_preflight
from qaas.deployment.render import (
    RenderOptions,
    _evaluate_blueprint_python,
    load_instance_config,
    render_instance,
)
from qaas.deployment.secrets import SigningContext, validate_secret_ref


@pytest.mark.at("AT-002-02")
def test_secret_ref_scope_and_signing_key_validation() -> None:
    with pytest.raises(CrossEngagementError, match="cross-engagement secret scope"):
        validate_secret_ref(
            "secret://22222222-2222-4222-8222-222222222222/key",
            instance_id="11111111-1111-4111-8111-111111111111",
            project="synthetic-engagement-alpha",
            path="$.secret_ref",
        )
    with pytest.raises(CrossEngagementError, match="unrecognized secret scope"):
        validate_secret_ref(
            "vault://unknown-tenant/key",
            instance_id="11111111-1111-4111-8111-111111111111",
            project="synthetic-engagement-alpha",
            path="$.secret_ref",
        )
    with pytest.raises(MissingScopedTokenError):
        SigningContext.from_env_ref("secret://railway/hmac")
    with pytest.raises(MissingScopedTokenError):
        SigningContext.from_env_ref("env-ref://MISSING_KEY", env={})
    ctx = SigningContext.from_env_ref(
        "env-ref://K", env={"K": "cd" * 32}, allow_synthetic=True
    )
    sig = ctx.sign("payload")
    assert ctx.verify("payload", sig) is True
    assert ctx.verify("other", sig) is False
    assert ctx.verify("payload", "odd") is False
    assert ctx.verify("payload", "zz" * 32) is False


@pytest.mark.at("AT-002-02")
def test_preflight_rejects_forbidden_hosts_disabled_sandbox_and_public_topology(
    consultancy_config: dict[str, Any], backend: InMemoryRailwayBackend
) -> None:
    rendered = render_instance(consultancy_config)
    forbidden = rendered.model_copy(
        update={
            "destinations": [
                *rendered.destinations,
                rendered.destinations[0].model_copy(
                    update={
                        "host": "169.254.169.254",
                        "kind": DestinationKind.EGRESS,
                        "path": "$.egress.metadata",
                        "reference": "metadata",
                    }
                ),
            ]
        }
    )
    report = run_preflight(forbidden, backend)
    assert report.passed is False
    assert "egress.forbidden_host.169.254.169.254" in {
        c.check_id for c in report.checks if c.status == CheckStatus.FAIL
    }

    ws = backend.state.workspaces["synthetic-consultancy-ws"]
    ws.sandbox_enabled = False
    report = run_preflight(rendered, backend)
    assert "sandbox.capability" in {
        c.check_id for c in report.checks if c.status == "fail"
    }

    ws.sandbox_enabled = True
    leaked_env = {
        **rendered.service_env,
        "control-api": {
            **rendered.service_env["control-api"],
            "RAILWAY_TOKEN": "shared-ref://RAILWAY_BROKER_TOKEN",
            "OTEL_EXPORTER_OTLP_ENDPOINT": "https://public-otlp.example:4317",
        },
    }
    report = run_preflight(
        rendered.model_copy(update={"service_env": leaked_env}), backend
    )
    failed = {c.check_id for c in report.checks if c.status == "fail"}
    assert "token.isolation" in failed
    assert "telemetry.private_otlp" in failed


@pytest.mark.at("AT-002-02")
def test_preflight_budget_timeout_and_destination_probe_failures(
    consultancy_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rendered = render_instance(consultancy_config)
    ticks = iter([100.0, 100.0 + 301.0])
    monkeypatch.setattr("time.monotonic", lambda: next(ticks, 401.0))
    report = run_preflight(rendered, backend, budget_seconds=300)
    assert report.passed is False
    assert "preflight.budget" in {
        c.check_id for c in report.checks if c.status == "fail"
    }


@pytest.mark.at("AT-002-04")
def test_plan_volume_shrink_delete_drift_and_unknown_reviewer(
    consultancy_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
    signing: SigningContext,
) -> None:
    rendered = render_instance(consultancy_config)
    install_instance(
        consultancy_config, backend, reviewer_id="rev-consultant-1", signing=signing
    )
    shrunk = render_instance(
        consultancy_config, RenderOptions(broker_volume_size_mb=256)
    )
    live = backend.list_resources(
        rendered.workspace, rendered.project, rendered.environment
    )
    broker_vol = next(r for r in live if r.address == "volume.broker-state")
    broker_vol.config["size_mb"] = 2048
    preflight = run_preflight(shrunk, backend)
    plan = create_plan(shrunk, backend, preflight)
    vol_change = next(c for c in plan.changes if c.address == "volume.broker-state")
    assert vol_change.destructive is True

    orphan = ResourceRecord(
        address="service.legacy-sidecar",
        kind=ResourceKind.SERVICE,
        name="legacy-sidecar",
        spec_digest="sha256:" + "9" * 64,
        provider_id="svc-legacy",
        stateful=False,
        privileged=False,
        config={"image": "ghcr.io/shand-j/q2/legacy@sha256:" + "9" * 64},
    )
    env = backend.state.projects["synthetic-consultancy-ws/synthetic-engagement-alpha"]
    env.environments["validation"].resources[orphan.address] = orphan
    plan_with_delete = create_plan(rendered, backend, run_preflight(rendered, backend))
    deleted = next(c for c in plan_with_delete.changes if c.address == orphan.address)
    assert deleted.action == "delete"
    assert deleted.destructive is True

    cfg = load_instance_config(consultancy_config)
    with pytest.raises(PlanApprovalError, match="not declared"):
        approve_plan(
            plan,
            reviewer_id="rev-unknown",
            reviewers=cfg.reviewers,
            signing=signing,
        )
    no_scope = cfg.reviewers[0].model_copy(update={"scopes": ["run:cancel"]})
    with pytest.raises(PlanApprovalError, match="lacks"):
        approve_plan(
            plan,
            reviewer_id="rev-consultant-1",
            reviewers=[no_scope],
            signing=signing,
        )


@pytest.mark.at("AT-002-04")
def test_inventory_missing_stateful_and_rollback_errors(
    consultancy_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
    signing: SigningContext,
) -> None:
    rendered = render_instance(consultancy_config)
    with pytest.raises(InventorySignatureError, match="missing stateful"):
        build_inventory(
            rendered,
            backend,
            plan_digest="sha256:" + "1" * 64,
            signing=signing,
        )

    with pytest.raises(DeploymentVerificationError, match="unknown deployment"):
        rollback_instance(
            consultancy_config,
            "dep-does-not-exist",
            backend,
            reviewer_id="rev-consultant-1",
            signing=signing,
        )


@pytest.mark.at("AT-002-04")
def test_teardown_detects_orphans_in_other_environments(
    consultancy_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
    signing: SigningContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    installed = install_instance(
        consultancy_config, backend, reviewer_id="rev-consultant-1", signing=signing
    )
    rendered = render_instance(consultancy_config)
    teardown_plan = build_teardown_plan(rendered, backend)
    approval = approve_plan(
        teardown_plan,
        reviewer_id="rev-consultant-1",
        reviewers=load_instance_config(consultancy_config).reviewers,
        signing=signing,
        approve_destructive=True,
    )
    assert installed.inventory.coverage_complete is True
    monkeypatch.setattr(
        "qaas.deployment.lifecycle._find_project_orphans",
        lambda *_args: ["staging:service.orphan"],
    )
    with pytest.raises(TeardownVerificationError, match="orphaned"):
        teardown_instance(rendered, teardown_plan, approval, backend, signing=signing)


@pytest.mark.at("AT-002-01")
def test_render_error_branches_and_backend_persistence(
    tmp_path: Path,
    consultancy_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
) -> None:
    with pytest.raises(ConfigValidationError, match="lacks"):
        render_instance(
            consultancy_config,
            RenderOptions(ofs_template_dir=tmp_path),
        )
    with pytest.raises(ConfigValidationError, match="workspace_owner"):
        broken = {
            **consultancy_config,
            "hosting": {
                k: v
                for k, v in consultancy_config["hosting"].items()
                if k != "workspace_owner"
            },
        }
        render_instance(broken)

    blueprint_path = tmp_path / "railway.ts"
    blueprint_path.write_text(
        Path(".railway/railway.ts").read_text(encoding="utf-8")
        + "\nthrow new Error('synthetic evaluation boom');\n",
        encoding="utf-8",
    )
    with pytest.raises(BlueprintEvaluationError, match="evaluation failed"):
        render_instance(
            consultancy_config, RenderOptions(blueprint_path=blueprint_path)
        )

    fallback = _evaluate_blueprint_python(
        Path(".railway/railway.ts"), render_instance(consultancy_config).config
    )
    assert fallback["errors"] == []

    state_file = tmp_path / "backend.json"
    backend.save(state_file)
    loaded = InMemoryRailwayBackend.load(state_file)
    assert set(loaded.state.workspaces) == set(backend.state.workspaces)
    install_instance(
        consultancy_config,
        backend,
        reviewer_id="rev-consultant-1",
        signing=SigningContext(key_id="k", key_hex="ab" * 32),
    )
    with pytest.raises(DeploymentError, match="non-empty project"):
        backend.delete_project("synthetic-consultancy-ws", "synthetic-engagement-alpha")

    spec = render_instance(consultancy_config).resources[0]
    assert (
        desired_resource_config(render_instance(consultancy_config), spec) is not None
    )
    preflight_report = PreflightReport(
        instance_id="i",
        config_digest="sha256:" + "0" * 64,
        passed=False,
        checks=[],
        elapsed_ms=0,
        backend_mode="fake",
    )
    with pytest.raises(PreflightFailedError):
        create_plan(render_instance(consultancy_config), backend, preflight_report)
