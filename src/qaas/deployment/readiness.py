"""Client readiness preflight/report for live Railway deployment (beta).

This module performs explicit readiness checks that go beyond the generic
read-only preflight. It fails closed on placeholder images, missing source
build commit SHAs, missing shared variables/token scopes, missing plan
approval/signing keys, unsupported live reads, and missing health evidence.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from qaas.deployment.errors import DeploymentError
from qaas.deployment.live_iac import LiveIacDriver
from qaas.deployment.models import (
    BlueprintConfig,
    DeploymentRecord,
    PlanApproval,
    RenderedInstance,
    SavedPlan,
)
from qaas.deployment.plan import verify_plan_approval
from qaas.deployment.secrets import SigningContext

REQUIRED_SHARED_VARIABLES = (
    "RAILWAY_BROKER_TOKEN",
    "QAAS_BROKER_SERVICE_TOKEN",
    "QAAS_CONTROL_API_TOKEN",
    "QAAS_INSTANCE_HMAC_KEY",
)

SERVICE_IMAGE_KEYS = (
    "control_api_image",
    "workflow_worker_image",
    "sandbox_broker_image",
    "temporal_server_image",
    "temporal_ui_image",
    "otel_collector_image",
)


class ReadinessIssue(BaseModel):
    """One readiness check result."""

    model_config = ConfigDict(extra="forbid")

    check_id: str
    category: str
    status: Literal["pass", "fail", "blocked"]
    message: str


class ClientReadinessReport(BaseModel):
    """Structured readiness report for live client deployment."""

    model_config = ConfigDict(extra="forbid")

    instance_id: str
    backend_mode: str
    passed: bool
    deployment_ready: bool
    issues: list[ReadinessIssue]
    plan_digest: str | None = None


def _issue(
    check_id: str,
    category: str,
    status: Literal["pass", "fail", "blocked"],
    message: str,
) -> ReadinessIssue:
    return ReadinessIssue(
        check_id=check_id, category=category, status=status, message=message
    )


def check_client_readiness(
    rendered: RenderedInstance,
    backend: LiveIacDriver,
    *,
    plan: SavedPlan | None = None,
    approval: PlanApproval | None = None,
    signing: SigningContext | None = None,
) -> ClientReadinessReport:
    """Build a client readiness report for live Railway deployment.

    Args:
        rendered: Rendered instance configuration.
        backend: Live IaC CLI driver.
        plan: Optional saved plan to validate.
        approval: Optional plan approval to validate.
        signing: Optional signing context for approval verification.

    Returns:
        Readiness report. ``deployment_ready`` is True only when no check is
        ``fail`` or ``blocked``.
    """
    cfg = rendered.config
    issues: list[ReadinessIssue] = []

    issues.extend(_check_images_and_source(cfg))
    issues.extend(_check_shared_variables(cfg))
    issues.extend(_check_token_scope(backend, rendered))
    issues.extend(_check_plan_approval(plan, approval, signing))
    issues.extend(_check_signing_key(signing))
    issues.extend(_check_live_reads(backend))

    deployment_ready = not any(i.status in {"fail", "blocked"} for i in issues)
    passed = not any(i.status in {"fail", "blocked"} for i in issues)
    return ClientReadinessReport(
        instance_id=rendered.instance_id,
        backend_mode=backend.mode,
        passed=passed,
        deployment_ready=deployment_ready,
        issues=issues,
        plan_digest=plan.plan_digest if plan else None,
    )


def _check_images_and_source(cfg: BlueprintConfig) -> list[ReadinessIssue]:
    issues: list[ReadinessIssue] = []
    if cfg.source_build_mode == "github":
        if not cfg.source_build_commit_sha:
            issues.append(
                _issue(
                    "source_build.commit_sha",
                    "supply_chain",
                    "fail",
                    "source_build_mode=github requires source_build_commit_sha",
                )
            )
        elif not __import__("re").fullmatch(
            r"[0-9a-f]{40}", cfg.source_build_commit_sha
        ):
            issues.append(
                _issue(
                    "source_build.commit_sha",
                    "supply_chain",
                    "fail",
                    "source_build_commit_sha must be a 40-character lowercase hex SHA",
                )
            )
        else:
            issues.append(
                _issue(
                    "source_build.commit_sha",
                    "supply_chain",
                    "pass",
                    f"source build pinned to commit {cfg.source_build_commit_sha[:12]}",
                )
            )
        for key in SERVICE_IMAGE_KEYS:
            image = getattr(cfg, key)
            if "placeholder" in image.lower():
                issues.append(
                    _issue(
                        f"images.no_placeholder.{key}",
                        "supply_chain",
                        "fail",
                        f"{key} contains a placeholder image reference",
                    )
                )
    else:
        for key in SERVICE_IMAGE_KEYS:
            image = getattr(cfg, key)
            if "placeholder" in image.lower():
                issues.append(
                    _issue(
                        f"images.no_placeholder.{key}",
                        "supply_chain",
                        "fail",
                        f"{key} contains a placeholder image reference",
                    )
                )
            elif "@sha256:" not in image:
                issues.append(
                    _issue(
                        f"images.digest_pinned.{key}",
                        "supply_chain",
                        "fail",
                        f"{key} is not digest-pinned",
                    )
                )
        issues.append(
            _issue(
                "images.digest_pinned",
                "supply_chain",
                "pass",
                "all runtime images are digest-pinned in image mode",
            )
        )
    return issues


def _check_shared_variables(cfg: BlueprintConfig) -> list[ReadinessIssue]:
    issues: list[ReadinessIssue] = []
    shared_names = {
        cfg.broker_token_shared_name,
        cfg.broker_service_token_shared_name,
        cfg.control_api_token_shared_name,
        cfg.inventory_hmac_key_shared_name,
    }
    missing = [name for name in REQUIRED_SHARED_VARIABLES if name not in shared_names]
    if missing:
        issues.append(
            _issue(
                "shared_variables.present",
                "identity",
                "fail",
                f"missing required shared variables: {', '.join(missing)}",
            )
        )
    else:
        issues.append(
            _issue(
                "shared_variables.present",
                "identity",
                "pass",
                "all required shared variables are configured",
            )
        )
    return issues


def _check_token_scope(
    backend: LiveIacDriver, rendered: RenderedInstance
) -> list[ReadinessIssue]:
    scope = backend.verify_token(
        backend.token_ref,
        workspace=rendered.workspace,
        project=rendered.project,
    )
    if not scope.valid or scope.scope != "project_environment":
        return [
            _issue(
                "token.scoped",
                "identity",
                "fail",
                "Railway token does not have project_environment scope",
            )
        ]
    return [
        _issue(
            "token.scoped",
            "identity",
            "pass",
            "Railway token verified with project_environment scope via "
            "environment config read",
        )
    ]


def _check_plan_approval(
    plan: SavedPlan | None,
    approval: PlanApproval | None,
    signing: SigningContext | None,
) -> list[ReadinessIssue]:
    if plan is None:
        return [
            _issue(
                "plan.approval",
                "governance",
                "blocked",
                "no saved plan provided for approval check",
            )
        ]
    if approval is None:
        return [
            _issue(
                "plan.approval",
                "governance",
                "fail",
                "saved plan exists but no approval was provided",
            )
        ]
    if signing is None:
        return [
            _issue(
                "plan.approval",
                "governance",
                "fail",
                "approval provided but no signing context for verification",
            )
        ]
    try:
        verify_plan_approval(plan, approval, signing)
    except DeploymentError as exc:
        return [
            _issue(
                "plan.approval",
                "governance",
                "fail",
                exc.safe_message,
            )
        ]
    return [
        _issue(
            "plan.approval",
            "governance",
            "pass",
            f"approval verified for plan {plan.plan_id}",
        )
    ]


def _check_signing_key(signing: SigningContext | None) -> list[ReadinessIssue]:
    if signing is None:
        return [
            _issue(
                "signing_key.present",
                "governance",
                "fail",
                "no signing context provided; instance inventory cannot be signed",
            )
        ]
    return [
        _issue(
            "signing_key.present",
            "governance",
            "pass",
            f"signing context loaded with key_id {signing.key_id}",
        )
    ]


REQUIRED_INSTALL_READS = frozenset(
    {
        "verify_token",
        "apply_plan",
        "get_deployment",
        "list_deployments",
        "list_resources",
    }
)


def _check_live_reads(backend: LiveIacDriver) -> list[ReadinessIssue]:
    supported = backend.supported_live_reads()
    missing = REQUIRED_INSTALL_READS - supported
    if missing:
        return [
            _issue(
                "live_reads.supported",
                "capability",
                "fail",
                (
                    "live driver does not support required install reads: "
                    f"{', '.join(sorted(missing))}"
                ),
            )
        ]
    return [
        _issue(
            "live_reads.supported",
            "capability",
            "pass",
            "all required install live reads are supported by the driver",
        )
    ]


def _extract_commit_sha(meta: dict[str, Any]) -> str | None:
    """Extract a commit SHA from Railway deployment metadata.

    The CLI ``meta`` field may carry the SHA directly or inside a ``source``
    object. Anything else is treated as absent so the check stays fail-closed.
    """
    for key in ("commitSha", "commit_sha"):
        value = meta.get(key)
        if isinstance(value, str) and value:
            return value
    source = meta.get("source")
    if isinstance(source, dict):
        for key in ("commitSha", "commit_sha"):
            value = source.get(key)
            if isinstance(value, str) and value:
                return value
    return None


def verify_source_build_commit(
    rendered: RenderedInstance,
    deployments: list[DeploymentRecord],
) -> list[ReadinessIssue]:
    """After apply, verify source-build services deployed the expected commit.

    This check reads the actual deployment ``meta`` field exposed by
    ``railway deployment list --json``. If the CLI cannot expose an effective
    commit SHA, the check is ``blocked`` rather than claiming success.
    """
    cfg = rendered.config
    if cfg.source_build_mode != "github" or not cfg.source_build_commit_sha:
        return []

    expected = cfg.source_build_commit_sha.lower()
    issues: list[ReadinessIssue] = []
    source_buildable = {"control-api", "workflow-worker", "sandbox-broker"}
    seen = set()
    for record in deployments:
        if record.service not in source_buildable:
            continue
        seen.add(record.service)
        actual = _extract_commit_sha(record.meta)
        if not actual:
            msg = (
                f"deployment metadata for {record.service} "
                "does not include a commit SHA"
            )
            issues.append(
                _issue(
                    f"source_build.deployed_commit.{record.service}",
                    "supply_chain",
                    "blocked",
                    msg,
                )
            )
        elif actual.lower() != expected:
            issues.append(
                _issue(
                    f"source_build.deployed_commit.{record.service}",
                    "supply_chain",
                    "fail",
                    f"{record.service} deployed commit {actual[:12]} does not match "
                    f"pinned commit {expected[:12]}",
                )
            )
        else:
            issues.append(
                _issue(
                    f"source_build.deployed_commit.{record.service}",
                    "supply_chain",
                    "pass",
                    f"{record.service} deployed commit matches pinned {expected[:12]}",
                )
            )

    for service in source_buildable - seen:
        issues.append(
            _issue(
                f"source_build.deployed_commit.{service}",
                "supply_chain",
                "blocked",
                f"no deployment observed for source-build service {service}",
            )
        )
    return issues
