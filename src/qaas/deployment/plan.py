"""Reviewed saved-plan rendering, redaction, and approval binding (FR-002-06)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.models import Reviewer
from qaas.contracts.redaction import redact_payload
from qaas.deployment.backend import RailwayBackend, ResourceRecord, backend_state_digest
from qaas.deployment.errors import (
    DestructiveChangeError,
    PlanApprovalError,
    PreflightFailedError,
)
from qaas.deployment.models import (
    OwnedResourceSpec,
    PlanAction,
    PlanApproval,
    PlanChange,
    PreflightReport,
    RenderedInstance,
    ResourceKind,
    SavedPlan,
)
from qaas.deployment.secrets import SigningContext

APPROVER_SCOPES = frozenset(
    {"deployment:approve", "instance:approve", "proposal:review"}
)
IMMUTABLE_BUCKET_FIELDS = frozenset({"region"})


def utc_now_iso() -> str:
    """Return current UTC timestamp in RFC 3339 ``Z`` format."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def desired_resource_config(
    rendered: RenderedInstance, spec: OwnedResourceSpec
) -> dict[str, Any] | None:
    """Build the deterministic desired configuration for one owned resource."""
    address = spec.address
    kind, _, name = address.partition(".")
    cfg = rendered.config
    if kind == "service":
        image_key = {
            "control-api": "control_api_image",
            "workflow-worker": "workflow_worker_image",
            "sandbox-broker": "sandbox_broker_image",
            "temporal-server": "temporal_server_image",
            "temporal-ui": "temporal_ui_image",
            "otel-collector": "otel_collector_image",
        }.get(name)
        if image_key is None:
            return None
        service_cfg: dict[str, Any] = {
            "image": getattr(cfg, image_key),
            "env": rendered.service_env.get(name, {}),
            "preDeploy": (
                ["python -m qaas.deployment.migrations"]
                if name == "control-api"
                else []
            ),
        }
        if name not in {"workflow-worker", "temporal-server"}:
            service_cfg["healthcheck"] = "/healthz"
        return service_cfg
    if address == "database.postgres":
        return {
            "region": cfg.region,
            "volume_size_mb": cfg.postgres_volume_size_mb,
            "databases": [
                "qaas_app",
                "qaas_evidence",
                "temporal",
                "temporal_visibility",
            ],
        }
    if kind == "database":
        return {"parent": "database.postgres", "database": name}
    if address == "bucket.artifacts":
        return {"region": cfg.bucket_region}
    if kind == "volume":
        size = {
            "broker-state": cfg.broker_volume_size_mb,
            "control-evidence-export": cfg.export_volume_size_mb,
        }.get(name, cfg.postgres_volume_size_mb)
        return {"region": cfg.region, "size_mb": size}
    if kind in {"domain", "variable", "token", "schedule", "identity"}:
        return {"name": spec.name, "parent": spec.parent, "public": spec.public}
    return None


def is_destructive_change(
    spec: OwnedResourceSpec,
    live: ResourceRecord | None,
    desired: dict[str, Any] | None,
) -> tuple[bool, PlanAction, str]:
    """Classify a resource transition and whether it risks stateful data loss."""
    if desired is None:
        return False, PlanAction.NO_OP, "no desired configuration"
    if live is None:
        return False, PlanAction.CREATE, "create missing resource"
    after_digest = canonical_sha256(desired)
    if live.spec_digest == after_digest:
        return False, PlanAction.NO_OP, "live resource matches desired digest"
    if spec.stateful:
        if spec.kind == ResourceKind.BUCKET and live.config.get(
            "region"
        ) != desired.get("region"):
            return (
                True,
                PlanAction.REPLACE,
                "bucket region is immutable; replacement destroys evidence history",
            )
        if spec.kind == ResourceKind.VOLUME and int(desired.get("size_mb", 0)) < int(
            live.config.get("size_mb", 0)
        ):
            return (
                True,
                PlanAction.REPLACE,
                "volume shrink requires replacement and risks stateful history",
            )
        if spec.kind == ResourceKind.DATABASE and live.config.get(
            "region"
        ) != desired.get("region", live.config.get("region")):
            return (
                True,
                PlanAction.REPLACE,
                "PostgreSQL region change replaces the database instance",
            )
    return False, PlanAction.UPDATE, "in-place configuration or image update"


def create_plan(
    rendered: RenderedInstance,
    backend: RailwayBackend,
    preflight: PreflightReport,
    *,
    now: str | None = None,
    live_mode: bool = False,
) -> SavedPlan:
    """Create a redacted, digest-pinned saved plan after passing preflight.

    Args:
        rendered: Rendered instance specification.
        backend: Railway backend used for read-only live state inspection.
        preflight: Passing preflight report bound to ``rendered.config_digest``.
        now: Optional deterministic RFC 3339 timestamp override.
        live_mode: Deprecated. The driver always performs genuine live resource
            listing so drift is never bypassed for nonempty targets.

    Returns:
        Saved plan whose ``plan_digest`` pins the exact reviewed changes.

    Raises:
        PreflightFailedError: If preflight failed or targets another config digest.
    """
    if not preflight.passed or preflight.config_digest != rendered.config_digest:
        msg = "cannot plan without a passing read-only preflight for this config digest"
        raise PreflightFailedError(msg)

    live_records = backend.list_resources(
        rendered.workspace, rendered.project, rendered.environment
    )
    live_by_address = {r.address: r for r in live_records}
    base_digest = backend_state_digest(live_records)

    desired: dict[str, dict[str, Any]] = {}
    changes: list[PlanChange] = []
    redacted_diff: list[dict[str, Any]] = []

    desired_addresses: set[str] = set()
    for spec in rendered.resources:
        cfg = desired_resource_config(rendered, spec)
        if cfg is None:
            continue
        desired_addresses.add(spec.address)
        desired[spec.address] = cfg
        live = live_by_address.get(spec.address)
        destructive, action, reason = is_destructive_change(spec, live, cfg)
        after_digest = canonical_sha256(cfg)
        changes.append(
            PlanChange(
                address=spec.address,
                kind=spec.kind,
                action=action,
                destructive=destructive,
                reason=reason,
                before_digest=live.spec_digest if live else None,
                after_digest=after_digest if action != PlanAction.NO_OP else None,
            )
        )
        if action != PlanAction.NO_OP:
            redacted_diff.append(
                {
                    "address": spec.address,
                    "action": action.value,
                    "before": redact_payload(live.config) if live else None,
                    "after": redact_payload(cfg),
                }
            )

    for live in live_records:
        if live.address not in desired_addresses:
            changes.append(
                PlanChange(
                    address=live.address,
                    kind=live.kind,
                    action=PlanAction.DELETE,
                    destructive=True,
                    reason="resource absent from blueprint; removal is destructive",
                    before_digest=live.spec_digest,
                    after_digest=None,
                )
            )
            redacted_diff.append(
                {
                    "address": live.address,
                    "action": PlanAction.DELETE.value,
                    "before": redact_payload(live.config),
                    "after": None,
                }
            )

    changes.sort(key=lambda c: c.address)
    redacted_diff.sort(key=lambda d: str(d["address"]))
    destructive = any(c.destructive for c in changes)
    digest_payload = {
        "instance_id": rendered.instance_id,
        "rendered_config_digest": rendered.config_digest,
        "blueprint_digest": rendered.blueprint_digest,
        "base_state_digest": base_digest,
        "changes": [c.model_dump(mode="json") for c in changes],
        "desired": desired,
        "redacted_diff": redacted_diff,
    }
    plan_digest = canonical_sha256(digest_payload)
    return SavedPlan(
        plan_id=f"plan-{plan_digest.removeprefix('sha256:')[:16]}",
        plan_digest=plan_digest,
        instance_id=rendered.instance_id,
        rendered_config_digest=rendered.config_digest,
        blueprint_digest=rendered.blueprint_digest,
        base_state_digest=base_digest,
        changes=changes,
        destructive=destructive,
        desired=desired,
        redacted_diff=redacted_diff,
        created_at=now or utc_now_iso(),
    )


def approve_plan(
    plan: SavedPlan,
    *,
    reviewer_id: str,
    reviewers: list[Reviewer],
    signing: SigningContext,
    approve_destructive: bool = False,
    now: str | None = None,
) -> PlanApproval:
    """Bind an authorized human reviewer's HMAC approval to one exact plan digest.

    Args:
        plan: Saved plan under review.
        reviewer_id: Identifier of a reviewer declared in ``InstanceConfig``.
        reviewers: Authorized reviewer list from ``InstanceConfig``.
        signing: Instance-scoped HMAC signing context.
        approve_destructive: Explicit approval for destructive replacements/deletes.
        now: Optional deterministic timestamp override.

    Returns:
        Signed :class:`PlanApproval` bound to ``plan.plan_digest``.

    Raises:
        PlanApprovalError: If reviewer is unknown or lacks approval scope.
        DestructiveChangeError: If plan is destructive without explicit approval.
    """
    reviewer = next((r for r in reviewers if r.reviewer_id == reviewer_id), None)
    if reviewer is None:
        msg = f"reviewer {reviewer_id!r} is not declared in InstanceConfig.reviewers"
        raise PlanApprovalError(msg)
    if not APPROVER_SCOPES.intersection(reviewer.scopes):
        msg = f"reviewer {reviewer_id!r} lacks an instance/deployment approval scope"
        raise PlanApprovalError(msg)
    if plan.destructive and not approve_destructive:
        msg = f"plan {plan.plan_id} has destructive changes requiring explicit approval"
        raise DestructiveChangeError(msg)

    signed_at = now or utc_now_iso()
    payload = _approval_payload(
        plan.plan_digest, reviewer_id, approve_destructive, signed_at
    )
    return PlanApproval(
        plan_digest=plan.plan_digest,
        reviewer_id=reviewer_id,
        reviewer_identity=reviewer.identity,
        approved_destructive=approve_destructive,
        signature=signing.sign(payload),
        signed_at=signed_at,
    )


def verify_plan_approval(
    plan: SavedPlan, approval: PlanApproval, signing: SigningContext
) -> None:
    """Verify that ``approval`` authorizes this exact unmodified saved plan.

    Raises:
        PlanApprovalError: If the digest or signature does not match.
        DestructiveChangeError: If destructive changes lack explicit approval.
    """
    if approval.plan_digest != plan.plan_digest:
        msg = "approval plan_digest does not match saved plan; refusing to apply"
        raise PlanApprovalError(msg)
    payload = _approval_payload(
        plan.plan_digest,
        approval.reviewer_id,
        approval.approved_destructive,
        approval.signed_at,
    )
    if not signing.verify(payload, approval.signature):
        msg = "plan approval signature is invalid"
        raise PlanApprovalError(msg)
    if plan.destructive and not approval.approved_destructive:
        msg = "saved plan is destructive and was not approved for destructive apply"
        raise DestructiveChangeError(msg)


def _approval_payload(
    plan_digest: str, reviewer_id: str, approved_destructive: bool, signed_at: str
) -> str:
    return canonical_sha256(
        {
            "plan_digest": plan_digest,
            "reviewer_id": reviewer_id,
            "approved_destructive": approved_destructive,
            "signed_at": signed_at,
        }
    )
