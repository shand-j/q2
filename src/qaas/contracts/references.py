"""Cross-contract reference validation for ``x-qaas`` and OFS factory bindings."""

from __future__ import annotations

import re
from typing import Any

from qaas.contracts.models import InstanceConfig, RunnerProfile
from qaas.contracts.validation import ValidationIssue, validate_x_qaas

_RUNNER_URI_RE = re.compile(
    r"^qaas://runner-profiles/(?P<id>[a-z0-9][a-z0-9-]*)@v(?P<ver>[0-9]+\.[0-9]+\.[0-9]+)$"
)
_SHORT_REF_RE = re.compile(
    r"^(?P<id>[A-Za-z0-9][A-Za-z0-9_.-]*)@v?(?P<ver>[0-9]+\.[0-9]+\.[0-9]+)$"
)
_EGRESS_URI_RE = re.compile(
    r"^qaas://egress-policies/(?P<id>[a-z0-9][a-z0-9-]*)@v[0-9]+\.[0-9]+\.[0-9]+$"
)


def parse_profile_ref(ref: str) -> tuple[str, str | None]:
    """Parse ``qaas://runner-profiles/<id>@v<ver>`` or ``<id>@<ver>`` references."""
    for pattern in (_RUNNER_URI_RE, _SHORT_REF_RE):
        match = pattern.match(ref)
        if match:
            return match.group("id"), match.group("ver")
    return ref, None


def parse_egress_ref(ref: str) -> str:
    """Extract the egress policy identifier from a plain or ``qaas://`` reference."""
    match = _EGRESS_URI_RE.match(ref)
    return match.group("id") if match else ref


def _find_runner(
    config: InstanceConfig, profile_id: str, version: str | None
) -> RunnerProfile | None:
    for profile in config.runner_profiles:
        if profile.profile_id == profile_id and (
            version is None or profile.version == version
        ):
            return profile
    return None


def validate_x_qaas_references(
    x_qaas: dict[str, Any], instance_config: InstanceConfig | dict[str, Any]
) -> list[ValidationIssue]:
    """Validate an ``x-qaas`` block and resolve its references against InstanceConfig.

    Checks canonical ``x-qaas`` schema invariants, contract major compatibility,
    runner profile existence/version/digest pinning, and egress policy resolution.
    """
    issues: list[ValidationIssue] = []
    ext_result = validate_x_qaas(x_qaas)
    for err in ext_result.errors:
        issues.append(
            ValidationIssue(
                code=f"xqaas.{err.code}", path=err.path, message=err.message
            )
        )
    try:
        config = (
            instance_config
            if isinstance(instance_config, InstanceConfig)
            else InstanceConfig.model_validate(instance_config)
        )
    except Exception as exc:
        issues.append(
            ValidationIssue(
                code="xqaas.invalid_instance_config",
                path="$.instance_config",
                message=f"InstanceConfig failed validation: {type(exc).__name__}",
            )
        )
        return issues

    if issues:
        return issues

    contract_version = str(x_qaas.get("contractVersion", ""))
    if contract_version.split(".", 1)[0] != config.schema_version.split(".", 1)[0]:
        issues.append(
            ValidationIssue(
                code="xqaas.contract_major_mismatch",
                path="$.contractVersion",
                message="x-qaas contractVersion major must match InstanceConfig",
            )
        )

    runner_ref = str(x_qaas.get("runnerProfileRef", ""))
    profile_id, version = parse_profile_ref(runner_ref)
    runner = _find_runner(config, profile_id, version)
    if runner is None:
        issues.append(
            ValidationIssue(
                code="xqaas.unknown_runner_profile",
                path="$.runnerProfileRef",
                message=f"runner profile {runner_ref!r} not found in InstanceConfig",
            )
        )
    else:
        egress_ref = parse_egress_ref(str(x_qaas.get("egressPolicyRef", "")))
        policy_ids = {p.policy_id for p in config.network_policy.egress_policies}
        if egress_ref not in policy_ids:
            issues.append(
                ValidationIssue(
                    code="xqaas.unknown_egress_policy",
                    path="$.egressPolicyRef",
                    message=f"egress policy {egress_ref!r} not found in InstanceConfig",
                )
            )
        elif runner.egress_policy_ref != egress_ref:
            issues.append(
                ValidationIssue(
                    code="xqaas.runner_egress_mismatch",
                    path="$.egressPolicyRef",
                    message=(
                        f"runner profile {runner.profile_id!r} requires egress policy "
                        f"{runner.egress_policy_ref!r}"
                    ),
                )
            )

    acceptance_ref = str(x_qaas.get("acceptanceProfileRef", ""))
    if not acceptance_ref.strip():
        issues.append(
            ValidationIssue(
                code="xqaas.missing_acceptance_profile",
                path="$.acceptanceProfileRef",
                message=(
                    "acceptanceProfileRef must name an independent acceptance profile"
                ),
            )
        )
    return sorted(issues, key=lambda i: (i.path, i.code))


def validate_ofs_factory_references(
    factory_config: dict[str, Any], instance_config: InstanceConfig | dict[str, Any]
) -> list[ValidationIssue]:
    """Validate rendered OFS factory ``x-qaas`` bindings against InstanceConfig.

    Ensures Temporal retry/effect ownership, disabled agents/scorers, runner image
    digest parity, egress resolution, and absence of cross-engagement references.
    """
    issues: list[ValidationIssue] = []
    if (
        factory_config.get("outer_retry_owner") != "temporal"
        or factory_config.get("side_effect_owner") != "temporal"
        or factory_config.get("agents_enabled") is not False
        or factory_config.get("scorers_enabled") is not False
    ):
        issues.append(
            ValidationIssue(
                code="ofs.authority_violation",
                path="$.factory",
                message=(
                    "OFS factory must keep Temporal ownership and disabled "
                    "agents/scorers"
                ),
            )
        )
    for slug, scorer in factory_config.get("scorers", {}).items():
        if (
            scorer.get("grants_acceptance") is not False
            or scorer.get("authorizes_external_effects") is not False
            or scorer.get("advisory_only") is not True
        ):
            issues.append(
                ValidationIssue(
                    code="ofs.scorer_escalation",
                    path=f"$.scorers.{slug}",
                    message="OFS scorers are advisory-only and never authorize effects",
                )
            )
    blueprint = factory_config.get("blueprint")
    if isinstance(blueprint, dict) and (
        blueprint.get("outer_retry_owner") != "temporal"
        or blueprint.get("side_effect_owner") != "temporal"
        or blueprint.get("authorizes_external_effects") is not False
    ):
        issues.append(
            ValidationIssue(
                code="ofs.blueprint_escalation",
                path="$.blueprint",
                message="OFS blueprints never own outer retries or external effects",
            )
        )

    flat_ext = {
        "contractVersion": factory_config.get("contract_version"),
        "runnerProfileRef": factory_config.get("runners", {})
        .get("railway-sandbox", {})
        .get("railway_sandbox", {})
        .get("runner_profile_ref")
        or _first_runner_profile_ref(factory_config),
        "acceptanceProfileRef": factory_config.get("acceptance", {}).get(
            "acceptance_profile_ref"
        ),
        "egressPolicyRef": factory_config.get("egress_policy", {}).get(
            "egress_policy_ref"
        ),
        "budgetRef": "budget-m1-deterministic",
        "evidenceProfileRef": _first_worker_ref(factory_config, "evidence_profile_ref"),
        "outerRetryOwner": factory_config.get("outer_retry_owner"),
        "agentsEnabled": factory_config.get("agents_enabled"),
        "forbidProviderControlAccess": factory_config.get(
            "forbid_provider_control_access"
        ),
    }
    issues.extend(validate_x_qaas_references(flat_ext, instance_config))

    try:
        config = (
            instance_config
            if isinstance(instance_config, InstanceConfig)
            else InstanceConfig.model_validate(instance_config)
        )
    except Exception:
        return sorted(issues, key=lambda i: (i.path, i.code))

    for name, runner in factory_config.get("runners", {}).items():
        sandbox = runner.get("railway_sandbox", {})
        if sandbox.get("egress_policy_ref"):
            egress_id = parse_egress_ref(str(sandbox["egress_policy_ref"]))
            if egress_id not in {
                p.policy_id for p in config.network_policy.egress_policies
            }:
                issues.append(
                    ValidationIssue(
                        code="xqaas.unknown_egress_policy",
                        path=f"$.runners.{name}.egressPolicyRef",
                        message=(
                            f"egress policy {egress_id!r} not found in InstanceConfig"
                        ),
                    )
                )
        profile_id, version = parse_profile_ref(
            str(sandbox.get("runner_profile_ref", ""))
        )
        matched = _find_runner(config, profile_id, version)
        if matched is not None and runner.get("image_digest") != matched.image_digest:
            issues.append(
                ValidationIssue(
                    code="ofs.runner_digest_mismatch",
                    path=f"$.runners.{name}.image_digest",
                    message=(
                        "OFS runner image digest does not match InstanceConfig profile"
                    ),
                )
            )
    unique = {(i.path, i.code, i.message): i for i in issues}
    return sorted(unique.values(), key=lambda i: (i.path, i.code))


def _first_runner_profile_ref(factory_config: dict[str, Any]) -> str | None:
    for worker in factory_config.get("workers", {}).values():
        if worker.get("runner_profile_ref"):
            return str(worker["runner_profile_ref"])
    return None


def _first_worker_ref(factory_config: dict[str, Any], key: str) -> str | None:
    for worker in factory_config.get("workers", {}).values():
        if worker.get(key):
            return str(worker[key])
    return None


__all__ = [
    "parse_egress_ref",
    "parse_profile_ref",
    "validate_ofs_factory_references",
    "validate_x_qaas_references",
]
