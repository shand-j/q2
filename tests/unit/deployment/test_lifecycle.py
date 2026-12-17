"""AT-002-04: reviewed plan apply, signed inventory, upgrade, rollback, teardown."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from qaas.deployment.backend import InMemoryRailwayBackend
from qaas.deployment.errors import (
    ConfigValidationError,
    DeploymentVerificationError,
    DestructiveChangeError,
    FeatureFlagEscalationError,
    PlanApprovalError,
)
from qaas.deployment.inventory import (
    ALL_INVENTORY_KINDS,
    verify_inventory,
)
from qaas.deployment.lifecycle import (
    apply_reviewed_plan,
    assert_no_feature_broadening,
    build_teardown_plan,
    install_instance,
    rollback_instance,
    teardown_instance,
    upgrade_instance,
    wait_for_deployments_success,
)
from qaas.deployment.models import (
    DeploymentStatus,
    PlanApproval,
    ResourceKind,
)
from qaas.deployment.plan import approve_plan, create_plan
from qaas.deployment.preflight import run_preflight
from qaas.deployment.render import RenderOptions, load_instance_config, render_instance
from qaas.deployment.secrets import SigningContext

NEW_WORKER_IMAGE = (
    "ghcr.io/shand-j/q2/workflow-worker@sha256:"
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
)
DISABLED_ENV_FLAGS = {
    "AGENT_AUTHORING": "false",
    "EVENT_ACTIVATION": "false",
    "INGESTION": "false",
}


def _environment_state(backend: InMemoryRailwayBackend, rendered: Any) -> Any:
    state = backend.state.projects[f"{rendered.workspace}/{rendered.project}"]
    return state.environments[rendered.environment]


@pytest.mark.at("AT-002-04")
def test_full_lifecycle_preserves_history_and_leaves_zero_orphans(
    consultancy_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
    signing: SigningContext,
) -> None:
    installed = install_instance(
        consultancy_config, backend, reviewer_id="rev-consultant-1", signing=signing
    )
    assert installed.history_preserved is True
    assert len(installed.deployments) == 6
    assert all(d.status == DeploymentStatus.SUCCESS for d in installed.deployments)
    for dep in installed.deployments:
        assert (
            backend.get_deployment(dep.deployment_id).status == DeploymentStatus.SUCCESS
        )

    inventory = installed.inventory
    assert verify_inventory(inventory, signing) is True
    assert inventory.coverage_complete is True
    assert inventory.stateful_privileged_covered == inventory.stateful_privileged_total
    assert inventory.stateful_privileged_total > 0
    present_kinds = {r.kind for r in inventory.resources}
    expected_kinds = ALL_INVENTORY_KINDS - {
        ResourceKind.SANDBOX,
        ResourceKind.CHECKPOINT,
    }
    assert expected_kinds.issubset(present_kinds)

    tampered_inv = inventory.model_copy(update={"project": "other-project"})
    assert verify_inventory(tampered_inv, signing) is False

    rendered = render_instance(consultancy_config)
    for run_id in ("run-001", "run-002"):
        backend.seed_run_history(
            rendered.workspace, rendered.project, rendered.environment, run_id
        )
    history_before = backend.snapshot_history(
        rendered.workspace, rendered.project, rendered.environment
    )

    upgraded = upgrade_instance(
        consultancy_config,
        consultancy_config,
        backend,
        reviewer_id="rev-consultant-1",
        signing=signing,
        options=RenderOptions(
            image_overrides={"workflowWorkerImage": NEW_WORKER_IMAGE}
        ),
    )
    assert upgraded.history_preserved is True
    worker_deps = [d for d in upgraded.deployments if d.service == "workflow-worker"]
    assert len(worker_deps) == 1
    assert worker_deps[0].image == NEW_WORKER_IMAGE
    assert worker_deps[0].status == DeploymentStatus.SUCCESS

    history_after_upgrade = backend.snapshot_history(
        rendered.workspace, rendered.project, rendered.environment
    )
    assert set(history_before.postgres_runs).issubset(
        history_after_upgrade.postgres_runs
    )
    for key, digest in history_before.bucket_objects.items():
        assert history_after_upgrade.bucket_objects[key] == digest

    broadened = copy.deepcopy(consultancy_config)
    broadened["feature_flags"]["event_activation"] = True
    with pytest.raises(FeatureFlagEscalationError, match="event_activation"):
        upgrade_instance(
            consultancy_config,
            broadened,
            backend,
            reviewer_id="rev-consultant-1",
            signing=signing,
        )

    agent_enabled = copy.deepcopy(consultancy_config)
    agent_enabled["feature_flags"]["agent_authoring"] = True
    with pytest.raises(ConfigValidationError, match="agent_authoring"):
        upgrade_instance(
            consultancy_config,
            agent_enabled,
            backend,
            reviewer_id="rev-consultant-1",
            signing=signing,
        )

    original_worker_dep = next(
        d for d in installed.deployments if d.service == "workflow-worker"
    )
    rolled_back = rollback_instance(
        consultancy_config,
        original_worker_dep.deployment_id,
        backend,
        reviewer_id="rev-consultant-1",
        signing=signing,
    )
    assert rolled_back.operation == "rollback"
    assert rolled_back.history_preserved is True
    rb_worker = next(
        d for d in rolled_back.deployments if d.service == "workflow-worker"
    )
    assert rb_worker.image == original_worker_dep.image
    assert rb_worker.status == DeploymentStatus.SUCCESS
    history_after_rollback = backend.snapshot_history(
        rendered.workspace, rendered.project, rendered.environment
    )
    assert history_after_rollback.postgres_runs == history_after_upgrade.postgres_runs
    assert history_after_rollback.bucket_objects == history_after_upgrade.bucket_objects

    teardown_plan = build_teardown_plan(rendered, backend)
    parsed = load_instance_config(consultancy_config)
    with pytest.raises(DestructiveChangeError):
        approve_plan(
            teardown_plan,
            reviewer_id="rev-consultant-1",
            reviewers=parsed.reviewers,
            signing=signing,
            approve_destructive=False,
        )

    teardown_approval = approve_plan(
        teardown_plan,
        reviewer_id="rev-consultant-1",
        reviewers=parsed.reviewers,
        signing=signing,
        approve_destructive=True,
    )
    live_before_teardown = {
        r.address
        for r in backend.list_resources(
            rendered.workspace, rendered.project, rendered.environment
        )
    }
    report = teardown_instance(
        rendered, teardown_plan, teardown_approval, backend, signing=signing
    )
    assert report.verified_clean is True
    assert report.orphans == []
    assert set(report.deleted) == live_before_teardown
    assert (
        backend.list_resources(
            rendered.workspace, rendered.project, rendered.environment
        )
        == []
    )
    assert backend.get_project(rendered.workspace, rendered.project) is None


@pytest.mark.at("AT-002-04")
def test_apply_rejects_tampered_plan_or_approval_without_mutation(
    consultancy_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
    signing: SigningContext,
) -> None:
    rendered = render_instance(consultancy_config)
    preflight = run_preflight(rendered, backend)
    plan = create_plan(rendered, backend, preflight)
    parsed = load_instance_config(consultancy_config)
    approval = approve_plan(
        plan,
        reviewer_id="rev-consultant-1",
        reviewers=parsed.reviewers,
        signing=signing,
    )

    tampered_plan = plan.model_copy(update={"plan_digest": "sha256:" + "0" * 64})
    with pytest.raises(PlanApprovalError, match="plan_digest"):
        apply_reviewed_plan(rendered, tampered_plan, approval, backend, signing=signing)

    tampered_approval = PlanApproval.model_copy(
        approval, update={"signature": "00" * 32}
    )
    with pytest.raises(PlanApprovalError, match="signature"):
        apply_reviewed_plan(rendered, plan, tampered_approval, backend, signing=signing)

    unknown_reviewer = approve_plan(
        plan,
        reviewer_id="rev-consultant-1",
        reviewers=parsed.reviewers,
        signing=SigningContext(key_id="other", key_hex="cd" * 32),
    )
    with pytest.raises(PlanApprovalError, match="signature"):
        apply_reviewed_plan(rendered, plan, unknown_reviewer, backend, signing=signing)
    assert backend.mutation_log == []


@pytest.mark.at("AT-002-04")
def test_state_drift_and_deployment_failure_fail_closed(
    consultancy_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
    signing: SigningContext,
) -> None:
    rendered = render_instance(consultancy_config)
    preflight = run_preflight(rendered, backend)
    plan = create_plan(rendered, backend, preflight)
    parsed = load_instance_config(consultancy_config)
    approval = approve_plan(
        plan,
        reviewer_id="rev-consultant-1",
        reviewers=parsed.reviewers,
        signing=signing,
    )

    backend.ensure_project(
        rendered.workspace,
        rendered.project,
        instance_id=rendered.instance_id,
        environments=["validation"],
    )
    backend.apply_plan(plan, rendered)
    with pytest.raises(PlanApprovalError, match="drifted"):
        apply_reviewed_plan(rendered, plan, approval, backend, signing=signing)

    changed_rendered = render_instance(
        consultancy_config,
        RenderOptions(
            image_overrides={
                "controlApiImage": "ghcr.io/shand-j/q2/control-api@sha256:" + "3" * 64
            }
        ),
    )
    fresh_preflight = run_preflight(changed_rendered, backend)
    fresh_plan = create_plan(changed_rendered, backend, fresh_preflight)
    fresh_approval = approve_plan(
        fresh_plan,
        reviewer_id="rev-consultant-1",
        reviewers=parsed.reviewers,
        signing=signing,
    )
    backend.state.fail_next_deployment = True
    with pytest.raises(DeploymentVerificationError, match="FAILED"):
        apply_reviewed_plan(
            changed_rendered, fresh_plan, fresh_approval, backend, signing=signing
        )


@pytest.mark.at("AT-002-04")
def test_destructive_bucket_region_change_requires_explicit_approval(
    consultancy_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
    signing: SigningContext,
) -> None:
    install_instance(
        consultancy_config, backend, reviewer_id="rev-consultant-1", signing=signing
    )
    rendered = render_instance(consultancy_config)
    moved = rendered.model_copy(
        update={"config": rendered.config.model_copy(update={"bucket_region": "ams"})}
    )
    preflight = run_preflight(moved, backend)
    assert preflight.passed is True
    plan = create_plan(moved, backend, preflight)
    assert plan.destructive is True
    bucket_change = next(c for c in plan.changes if c.address == "bucket.artifacts")
    assert bucket_change.action == "replace"
    assert bucket_change.destructive is True

    parsed = load_instance_config(consultancy_config)
    with pytest.raises(DestructiveChangeError):
        approve_plan(
            plan,
            reviewer_id="rev-consultant-1",
            reviewers=parsed.reviewers,
            signing=signing,
        )


@pytest.mark.at("AT-002-04")
def test_deployment_polling_timeout_and_flag_guard(
    consultancy_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
) -> None:
    from qaas.deployment.models import DeploymentRecord

    stuck = DeploymentRecord(
        deployment_id="dep-stuck-1",
        service="control-api",
        status=DeploymentStatus.BUILDING,
        image="ghcr.io/shand-j/q2/control-api@sha256:" + "1" * 64,
        plan_digest="sha256:" + "2" * 64,
    )
    env = backend.ensure_project(
        "synthetic-consultancy-ws",
        "synthetic-engagement-alpha",
        instance_id="11111111-1111-4111-8111-111111111111",
        environments=["validation"],
    )
    assert env.name == "synthetic-engagement-alpha"
    state = backend.state.projects[
        "synthetic-consultancy-ws/synthetic-engagement-alpha"
    ]
    state.environments["validation"].deployments[stuck.deployment_id] = stuck
    with pytest.raises(DeploymentVerificationError, match="did not reach SUCCESS"):
        wait_for_deployments_success(backend, [stuck], timeout_seconds=0.01)

    current = load_instance_config(consultancy_config)
    weakened = current.model_copy(
        update={
            "feature_flags": current.feature_flags.model_copy(
                update={"deterministic_execution": False}
            )
        }
    )
    with pytest.raises(FeatureFlagEscalationError, match="deterministic_execution"):
        assert_no_feature_broadening(None, weakened)


@pytest.mark.at("AT-002-04")
def test_rollback_allows_target_with_equal_or_narrower_recorded_flags(
    consultancy_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
    signing: SigningContext,
) -> None:
    installed = install_instance(
        consultancy_config, backend, reviewer_id="rev-consultant-1", signing=signing
    )
    for dep in installed.deployments:
        assert dep.env_flags == DISABLED_ENV_FLAGS

    upgraded = upgrade_instance(
        consultancy_config,
        consultancy_config,
        backend,
        reviewer_id="rev-consultant-1",
        signing=signing,
        options=RenderOptions(
            image_overrides={"workflowWorkerImage": NEW_WORKER_IMAGE}
        ),
    )
    worker_v1 = next(d for d in installed.deployments if d.service == "workflow-worker")
    worker_v2 = next(d for d in upgraded.deployments if d.service == "workflow-worker")
    assert worker_v1.env_flags == DISABLED_ENV_FLAGS
    assert worker_v2.env_flags == DISABLED_ENV_FLAGS

    rolled_back = rollback_instance(
        consultancy_config,
        worker_v1.deployment_id,
        backend,
        reviewer_id="rev-consultant-1",
        signing=signing,
    )
    assert rolled_back.operation == "rollback"
    assert rolled_back.history_preserved is True

    # A target record created before env-flag recording (empty env_flags)
    # defaults every flag to "false" and must not block rollback.
    rendered = render_instance(consultancy_config)
    env_state = _environment_state(backend, rendered)
    legacy_target = worker_v2.model_copy(
        update={"deployment_id": "dep-legacy-no-flags", "env_flags": {}}
    )
    env_state.deployments[legacy_target.deployment_id] = legacy_target
    legacy_rollback = rollback_instance(
        consultancy_config,
        legacy_target.deployment_id,
        backend,
        reviewer_id="rev-consultant-1",
        signing=signing,
    )
    assert legacy_rollback.operation == "rollback"


@pytest.mark.at("AT-002-04")
@pytest.mark.parametrize(
    "broadened_flag", ["AGENT_AUTHORING", "EVENT_ACTIVATION", "INGESTION"]
)
def test_rollback_blocks_target_with_broadened_recorded_flags(
    consultancy_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
    signing: SigningContext,
    broadened_flag: str,
) -> None:
    installed = install_instance(
        consultancy_config, backend, reviewer_id="rev-consultant-1", signing=signing
    )
    worker_dep = next(
        d for d in installed.deployments if d.service == "workflow-worker"
    )
    rendered = render_instance(consultancy_config)
    env_state = _environment_state(backend, rendered)
    broadened_target = worker_dep.model_copy(
        update={
            "deployment_id": f"dep-broadened-{broadened_flag.lower()}",
            "env_flags": {**DISABLED_ENV_FLAGS, broadened_flag: "true"},
        }
    )
    env_state.deployments[broadened_target.deployment_id] = broadened_target

    with pytest.raises(
        FeatureFlagEscalationError,
        match=f"rollback cannot broaden disabled flag {broadened_flag}",
    ):
        rollback_instance(
            consultancy_config,
            broadened_target.deployment_id,
            backend,
            reviewer_id="rev-consultant-1",
            signing=signing,
        )


@pytest.mark.at("AT-002-04")
def test_rollback_guard_uses_target_recorded_flags_not_current(
    consultancy_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
    signing: SigningContext,
) -> None:
    installed = install_instance(
        consultancy_config, backend, reviewer_id="rev-consultant-1", signing=signing
    )
    rendered = render_instance(consultancy_config)
    env_state = _environment_state(backend, rendered)

    # Drift the live service env so the CURRENT flags look broadened; the
    # guard must decide from the TARGET record's flags, not the current env.
    svc = env_state.resources["service.workflow-worker"]
    drifted_env = {**svc.config["env"], "EVENT_ACTIVATION": "true"}
    env_state.resources["service.workflow-worker"] = svc.model_copy(
        update={"config": {**svc.config, "env": drifted_env}}
    )
    worker_dep = next(
        d for d in installed.deployments if d.service == "workflow-worker"
    )
    narrow_target = worker_dep.model_copy(update={"deployment_id": "dep-narrow-flags"})
    env_state.deployments[narrow_target.deployment_id] = narrow_target

    rolled_back = rollback_instance(
        consultancy_config,
        narrow_target.deployment_id,
        backend,
        reviewer_id="rev-consultant-1",
        signing=signing,
    )
    assert rolled_back.operation == "rollback"
    assert rolled_back.history_preserved is True
