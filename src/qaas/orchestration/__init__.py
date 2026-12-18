"""PRD-003 durable orchestration and side-effect ownership on Temporal.

Self-hosted Temporal with instance-local PostgreSQL is the sole outer durable
workflow, retry, and side-effect owner. Agents and inference remain disabled
and fail closed in M0/M1.

Exports are resolved lazily (PEP 562) so importing
``qaas.orchestration.temporal_workflows`` inside Temporal's deterministic
workflow sandbox never executes database, filesystem, or telemetry setup.
"""

from __future__ import annotations

from typing import Any

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "BrokerProviderConfig": (
        "qaas.orchestration.broker_provider",
        "BrokerProviderConfig",
    ),
    "EFFECT_POLICIES": ("qaas.orchestration.ledger", "EFFECT_POLICIES"),
    "HttpBrokerEffectProvider": (
        "qaas.orchestration.broker_provider",
        "HttpBrokerEffectProvider",
    ),
    "BudgetDecision": ("qaas.orchestration.models", "BudgetDecision"),
    "BudgetEnforcer": ("qaas.orchestration.budgets", "BudgetEnforcer"),
    "BudgetLimits": ("qaas.orchestration.models", "BudgetLimits"),
    "BudgetUsage": ("qaas.orchestration.models", "BudgetUsage"),
    "CancellationSummary": ("qaas.orchestration.models", "CancellationSummary"),
    "FailureSignatureGuard": ("qaas.orchestration.retry", "FailureSignatureGuard"),
    "InMemoryOrchestrationStore": (
        "qaas.orchestration.db",
        "InMemoryOrchestrationStore",
    ),
    "LocalWorkflowStarter": ("qaas.orchestration.service", "LocalWorkflowStarter"),
    "OrchestrationReconciler": (
        "qaas.orchestration.reconcile",
        "OrchestrationReconciler",
    ),
    "OrchestrationStore": ("qaas.orchestration.db", "OrchestrationStore"),
    "OrchestrationTelemetry": (
        "qaas.orchestration.telemetry",
        "OrchestrationTelemetry",
    ),
    "ReconcileReport": ("qaas.orchestration.models", "ReconcileReport"),
    "RetryClassifier": ("qaas.orchestration.retry", "RetryClassifier"),
    "RetryDecision": ("qaas.orchestration.models", "RetryDecision"),
    "RunExecutionOptions": ("qaas.orchestration.models", "RunExecutionOptions"),
    "RunRecord": ("qaas.orchestration.models", "RunRecord"),
    "RunStateService": ("qaas.orchestration.state", "RunStateService"),
    "RunSubmissionRecord": ("qaas.orchestration.models", "RunSubmissionRecord"),
    "RunTransitionRecord": ("qaas.orchestration.models", "RunTransitionRecord"),
    "ShardState": ("qaas.orchestration.models", "ShardState"),
    "SideEffectKind": ("qaas.orchestration.models", "SideEffectKind"),
    "SideEffectLedger": ("qaas.orchestration.ledger", "SideEffectLedger"),
    "SideEffectRecord": ("qaas.orchestration.models", "SideEffectRecord"),
    "SideEffectState": ("qaas.orchestration.models", "SideEffectState"),
    "SqlAlchemyOrchestrationStore": (
        "qaas.orchestration.db",
        "SqlAlchemyOrchestrationStore",
    ),
    "TemporalClientWorkflowStarter": (
        "qaas.orchestration.service",
        "TemporalClientWorkflowStarter",
    ),
    "TemporalOrchestrationService": (
        "qaas.orchestration.service",
        "TemporalOrchestrationService",
    ),
    "build_async_engine": ("qaas.orchestration.db", "build_async_engine"),
    "build_session_factory": ("qaas.orchestration.db", "build_session_factory"),
    "validate_start_request": (
        "qaas.orchestration.service",
        "validate_start_request",
    ),
    "verify_audit_chain": ("qaas.orchestration.db", "verify_audit_chain"),
}

__all__ = sorted(_LAZY_EXPORTS)


def __getattr__(name: str) -> Any:
    """Resolve public orchestration exports on first access."""
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        msg = f"module {__name__!r} has no attribute {name!r}"
        raise AttributeError(msg)
    from importlib import import_module

    module_path, attr = target
    value = getattr(import_module(module_path), attr)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    """Return sorted module attributes including lazy exports."""
    return sorted(set(globals()) | set(_LAZY_EXPORTS))
