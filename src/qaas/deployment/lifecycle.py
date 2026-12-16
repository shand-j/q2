"""Install, upgrade, rollback, and verified teardown lifecycle (FR-002-06..09)."""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Any

from qaas.contracts import InstanceConfig, canonical_sha256
from qaas.deployment.backend import (
    ENVIRONMENT_STAGES,
    HistorySnapshot,
    RailwayBackend,
    backend_state_digest,
)
from qaas.deployment.errors import (
    DeploymentVerificationError,
    DestructiveChangeError,
    FeatureFlagEscalationError,
    PlanApprovalError,
    TeardownVerificationError,
)
from qaas.deployment.inventory import build_inventory
from qaas.deployment.models import (
    M0_M1_DISABLED_FLAG_ENVS,
    DeploymentRecord,
    DeploymentStatus,
    LifecycleResult,
    PlanAction,
    PlanApproval,
    PlanChange,
    RenderedInstance,
    SavedPlan,
    TeardownReport,
)
from qaas.deployment.plan import (
    approve_plan,
    create_plan,
    utc_now_iso,
    verify_plan_approval,
)
from qaas.deployment.preflight import run_preflight
from qaas.deployment.render import RenderOptions, load_instance_config, render_instance
from qaas.deployment.secrets import SigningContext

TERMINAL_FAILURE_STATUSES = frozenset(
    {
        DeploymentStatus.FAILED,
        DeploymentStatus.CRASHED,
        DeploymentStatus.REMOVED,
    }
)
TEARDOWN_KIND_ORDER: dict[str, int] = {
    "sandbox": 0,
    "schedule": 1,
    "token": 2,
    "domain": 3,
    "variable": 4,
    "deployment": 5,
    "service": 6,
    "checkpoint": 7,
    "identity": 8,
    "volume": 9,
    "bucket": 10,
    "database": 11,
}


def assert_no_feature_broadening(
    previous: InstanceConfig | None, current: InstanceConfig
) -> None:
    """Reject enabling previously disabled flags or weakening deterministic execution.

    Args:
        previous: Previously deployed InstanceConfig (None on clean install).
        current: Candidate InstanceConfig for upgrade or rollback.

    Raises:
        FeatureFlagEscalationError: If any disabled flag would be enabled or
            deterministic execution would be disabled.
    """
    if current.feature_flags.agent_authoring:
        msg = "agent_authoring cannot be enabled in M0/M1"
        raise FeatureFlagEscalationError(msg)
    if not current.feature_flags.deterministic_execution:
        msg = "deterministic_execution must remain enabled"
        raise FeatureFlagEscalationError(msg)
    if previous is None:
        return
    prev_flags = previous.feature_flags.model_dump()
    curr_flags = current.feature_flags.model_dump()
    for name, prev_value in prev_flags.items():
        if prev_value is False and curr_flags[name] is True:
            msg = f"upgrade/rollback cannot enable previously disabled flag {name}"
            raise FeatureFlagEscalationError(msg)
    if not previous.inference_profile.enabled and current.inference_profile.enabled:
        msg = "upgrade/rollback cannot broaden disabled inference_profile.enabled"
        raise FeatureFlagEscalationError(msg)


def wait_for_deployments_success(
    backend: RailwayBackend,
    deployments: list[DeploymentRecord],
    *,
    timeout_seconds: float = 120.0,
    poll_interval_seconds: float = 0.0,
) -> list[DeploymentRecord]:
    """Poll submitted deployments by ID until every one reaches ``SUCCESS``.

    Args:
        backend: Railway backend to poll.
        deployments: Submitted deployment handles.
        timeout_seconds: Maximum wait per deployment.
        poll_interval_seconds: Sleep between status polls.

    Returns:
        Terminal ``SUCCESS`` deployment records.

    Raises:
        DeploymentVerificationError: On terminal failure or timeout.
    """
    verified: list[DeploymentRecord] = []
    for handle in deployments:
        deadline = time.monotonic() + timeout_seconds
        current = backend.get_deployment(handle.deployment_id)
        while current.status not in {
            DeploymentStatus.SUCCESS,
            *TERMINAL_FAILURE_STATUSES,
        }:
            if time.monotonic() >= deadline:
                msg = (
                    f"deployment {handle.deployment_id} ({handle.service}) "
                    f"did not reach SUCCESS within {timeout_seconds}s"
                )
                raise DeploymentVerificationError(msg)
            if poll_interval_seconds > 0:
                time.sleep(poll_interval_seconds)
            current = backend.get_deployment(handle.deployment_id)
        if current.status in TERMINAL_FAILURE_STATUSES:
            msg = (
                f"deployment {current.deployment_id} "
                f"({current.service}) entered {current.status}"
            )
            raise DeploymentVerificationError(msg)
        verified.append(current)
    return verified


def apply_reviewed_plan(
    rendered: RenderedInstance,
    plan: SavedPlan,
    approval: PlanApproval,
    backend: RailwayBackend,
    *,
    signing: SigningContext,
    operation: str = "install",
    timeout_seconds: float = 120.0,
) -> LifecycleResult:
    """Apply only the exact approved saved plan and verify SUCCESS by ID.

    Args:
        rendered: Rendered instance matching ``plan.rendered_config_digest``.
        plan: Reviewed saved plan.
        approval: Reviewer-signed approval for ``plan.plan_digest``.
        backend: Railway backend executing the apply.
        signing: Instance-scoped HMAC signing context.
        operation: Lifecycle operation label (``install``, ``upgrade``, ``rollback``).
        timeout_seconds: Deployment verification timeout.

    Returns:
        Lifecycle result with verified deployments, preserved-history flag, and
        signed resource inventory.
    """
    if plan.rendered_config_digest != rendered.config_digest:
        msg = "saved plan rendered_config_digest does not match rendered instance"
        raise PlanApprovalError(msg)
    verify_plan_approval(plan, approval, signing)

    live = backend.list_resources(
        rendered.workspace, rendered.project, rendered.environment
    )
    live_digest = backend_state_digest(live)
    if live_digest != plan.base_state_digest:
        msg = "live Railway state drifted since plan was saved; re-run plan and review"
        raise PlanApprovalError(msg)

    before_history = backend.snapshot_history(
        rendered.workspace, rendered.project, rendered.environment
    )
    submitted = backend.apply_plan(plan, rendered)
    verified = wait_for_deployments_success(
        backend, submitted, timeout_seconds=timeout_seconds
    )
    after_history = backend.snapshot_history(
        rendered.workspace, rendered.project, rendered.environment
    )
    preserved = _history_preserved(before_history, after_history)
    if not preserved:
        msg = "apply mutated or deleted existing PostgreSQL/bucket run history"
        raise DeploymentVerificationError(msg)

    inventory = build_inventory(
        rendered, backend, plan_digest=plan.plan_digest, signing=signing
    )
    return LifecycleResult(
        operation=operation,  # type: ignore[arg-type]
        instance_id=rendered.instance_id,
        plan_digest=plan.plan_digest,
        deployments=verified,
        inventory=inventory,
        history_preserved=preserved,
    )


def install_instance(
    raw_config: InstanceConfig | Mapping[str, Any],
    backend: RailwayBackend,
    *,
    reviewer_id: str,
    signing: SigningContext,
    options: RenderOptions | None = None,
    token_ref: str | None = None,
) -> LifecycleResult:
    """Render, preflight, plan, approve, and apply a clean engagement instance."""
    config = load_instance_config(raw_config)
    rendered = render_instance(config, options)
    preflight = run_preflight(rendered, backend, token_ref=token_ref)
    plan = create_plan(rendered, backend, preflight)
    approval = approve_plan(
        plan,
        reviewer_id=reviewer_id,
        reviewers=config.reviewers,
        signing=signing,
    )
    return apply_reviewed_plan(
        rendered, plan, approval, backend, signing=signing, operation="install"
    )


def upgrade_instance(
    previous_config: InstanceConfig | Mapping[str, Any],
    next_config: InstanceConfig | Mapping[str, Any],
    backend: RailwayBackend,
    *,
    reviewer_id: str,
    signing: SigningContext,
    options: RenderOptions | None = None,
    approve_destructive: bool = False,
    token_ref: str | None = None,
) -> LifecycleResult:
    """Upgrade an instance without deleting history or broadening disabled flags."""
    prev = load_instance_config(previous_config)
    nxt = load_instance_config(next_config)
    if prev.instance_id != nxt.instance_id:
        msg = "upgrade cannot change instance_id"
        raise FeatureFlagEscalationError(msg)
    assert_no_feature_broadening(prev, nxt)
    rendered = render_instance(nxt, options)
    preflight = run_preflight(rendered, backend, token_ref=token_ref)
    plan = create_plan(rendered, backend, preflight)
    approval = approve_plan(
        plan,
        reviewer_id=reviewer_id,
        reviewers=nxt.reviewers,
        signing=signing,
        approve_destructive=approve_destructive,
    )
    return apply_reviewed_plan(
        rendered, plan, approval, backend, signing=signing, operation="upgrade"
    )


def rollback_instance(
    current_raw_config: InstanceConfig | Mapping[str, Any],
    target_deployment_id: str,
    backend: RailwayBackend,
    *,
    reviewer_id: str,
    signing: SigningContext,
    options: RenderOptions | None = None,
) -> LifecycleResult:
    """Roll back a service to a prior SUCCESS deployment ID, preserving data.

    Only the target service's container image is reverted; PostgreSQL databases,
    volumes, buckets, and run history are never deleted or restored over.
    """
    config = load_instance_config(current_raw_config)
    rendered = render_instance(config, options)
    target = backend.get_deployment(target_deployment_id)
    if target.status != DeploymentStatus.SUCCESS:
        msg = f"rollback target {target_deployment_id} is not in SUCCESS state"
        raise DeploymentVerificationError(msg)

    live = backend.list_resources(
        rendered.workspace, rendered.project, rendered.environment
    )
    svc_address = f"service.{target.service}"
    svc_record = next((r for r in live if r.address == svc_address), None)
    if svc_record is None:
        msg = f"service {target.service} not found in instance environment"
        raise DeploymentVerificationError(msg)
    current_flags = svc_record.config.get("env", {})
    for flag in M0_M1_DISABLED_FLAG_ENVS:
        if current_flags.get(flag, "false") == "false":
            target_flag = target.env_flags.get(flag, "false")
            if target_flag == "true":
                msg = f"rollback cannot broaden disabled flag {flag}"
                raise FeatureFlagEscalationError(msg)

    desired = dict(svc_record.config)
    desired["image"] = target.image
    after_digest = canonical_sha256(desired)
    changes = [
        PlanChange(
            address=svc_address,
            kind=svc_record.kind,
            action=(
                PlanAction.NO_OP
                if svc_record.spec_digest == after_digest
                else PlanAction.UPDATE
            ),
            destructive=False,
            reason=f"rollback to reviewed deployment {target_deployment_id}",
            before_digest=svc_record.spec_digest,
            after_digest=after_digest,
        )
    ]
    base_digest = backend_state_digest(live)
    redacted_diff = [
        {
            "address": svc_address,
            "action": PlanAction.UPDATE.value,
            "before": {"image": svc_record.config.get("image")},
            "after": {"image": target.image},
        }
    ]
    plan_digest = canonical_sha256(
        {
            "instance_id": rendered.instance_id,
            "rendered_config_digest": rendered.config_digest,
            "base_state_digest": base_digest,
            "changes": [c.model_dump(mode="json") for c in changes],
            "desired": {svc_address: desired},
            "rollback_target": target_deployment_id,
        }
    )
    plan = SavedPlan(
        plan_id=f"plan-{plan_digest.removeprefix('sha256:')[:16]}",
        plan_digest=plan_digest,
        instance_id=rendered.instance_id,
        rendered_config_digest=rendered.config_digest,
        blueprint_digest=rendered.blueprint_digest,
        base_state_digest=base_digest,
        changes=changes,
        destructive=False,
        desired={svc_address: desired},
        redacted_diff=redacted_diff,
        created_at=utc_now_iso(),
    )
    approval = approve_plan(
        plan,
        reviewer_id=reviewer_id,
        reviewers=config.reviewers,
        signing=signing,
    )
    return apply_reviewed_plan(
        rendered, plan, approval, backend, signing=signing, operation="rollback"
    )


def teardown_instance(
    rendered: RenderedInstance,
    plan: SavedPlan,
    approval: PlanApproval,
    backend: RailwayBackend,
    *,
    signing: SigningContext,
) -> TeardownReport:
    """Tear down all inventoried resources after destructive plan approval.

    Deletes in dependency-safe order and verifies zero orphaned resources,
    deployments, tokens, or project state remain.

    Raises:
        DestructiveChangeError: If teardown plan lacks destructive approval.
        TeardownVerificationError: If any inventoried resource remains orphaned.
    """
    verify_plan_approval(plan, approval, signing)
    if not plan.destructive or not approval.approved_destructive:
        msg = "teardown requires an explicitly approved destructive plan"
        raise DestructiveChangeError(msg)

    cfg = rendered.config
    resources = backend.list_resources(cfg.workspace, cfg.project_name, cfg.environment)
    ordered = sorted(
        resources,
        key=lambda r: (
            TEARDOWN_KIND_ORDER.get(r.kind.value, 99),
            0 if r.address.count("/") else 1,
            r.address,
        ),
    )
    deleted: list[str] = []
    for record in ordered:
        backend.delete_resource(
            cfg.workspace, cfg.project_name, cfg.environment, record.address
        )
        deleted.append(record.address)

    orphans = _find_project_orphans(backend, cfg.workspace, cfg.project_name)
    if not orphans:
        backend.delete_project(cfg.workspace, cfg.project_name)
        remaining_project = backend.get_project(cfg.workspace, cfg.project_name)
        if remaining_project is not None:
            orphans.append(f"project:{cfg.workspace}/{cfg.project_name}")

    if orphans:
        msg = f"teardown left orphaned resources: {', '.join(orphans)}"
        raise TeardownVerificationError(msg)

    return TeardownReport(
        instance_id=rendered.instance_id,
        plan_digest=plan.plan_digest,
        deleted=deleted,
        orphans=[],
        verified_clean=True,
    )


def build_teardown_plan(
    rendered: RenderedInstance, backend: RailwayBackend
) -> SavedPlan:
    """Build a destructive plan deleting every live resource in the environment."""
    live = backend.list_resources(
        rendered.workspace, rendered.project, rendered.environment
    )
    changes = [
        PlanChange(
            address=r.address,
            kind=r.kind,
            action=PlanAction.DELETE,
            destructive=True,
            reason="verified teardown of instance-owned resource",
            before_digest=r.spec_digest,
        )
        for r in sorted(live, key=lambda r: r.address)
    ]
    base_digest = backend_state_digest(live)
    plan_digest = canonical_sha256(
        {
            "instance_id": rendered.instance_id,
            "rendered_config_digest": rendered.config_digest,
            "base_state_digest": base_digest,
            "changes": [c.model_dump(mode="json") for c in changes],
            "teardown": True,
        }
    )
    return SavedPlan(
        plan_id=f"plan-{plan_digest.removeprefix('sha256:')[:16]}",
        plan_digest=plan_digest,
        instance_id=rendered.instance_id,
        rendered_config_digest=rendered.config_digest,
        blueprint_digest=rendered.blueprint_digest,
        base_state_digest=base_digest,
        changes=changes,
        destructive=True,
        desired={},
        redacted_diff=[
            {
                "address": c.address,
                "action": "delete",
                "before": c.before_digest,
                "after": None,
            }
            for c in changes
        ],
        created_at=utc_now_iso(),
    )


def _history_preserved(before: HistorySnapshot, after: HistorySnapshot) -> bool:
    if not set(before.postgres_runs).issubset(set(after.postgres_runs)):
        return False
    for key, digest in before.bucket_objects.items():
        if after.bucket_objects.get(key) != digest:
            return False
    return bool(after.volume_bytes >= before.volume_bytes)


def _find_project_orphans(
    backend: RailwayBackend, workspace: str, project: str
) -> list[str]:
    orphans: list[str] = []
    for env_name in ENVIRONMENT_STAGES:
        for record in backend.list_resources(workspace, project, env_name):
            orphans.append(f"{env_name}:{record.address}")
        for dep in backend.list_deployments(workspace, project, env_name):
            if dep.status != DeploymentStatus.REMOVED:
                orphans.append(f"{env_name}:deployment/{dep.deployment_id}")
    return orphans
