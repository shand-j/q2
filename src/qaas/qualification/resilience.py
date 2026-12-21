"""Resilience fault matrix for PRD-013."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from qaas.qualification.errors import (
    DuplicateEffectError,
    OrphanResourceError,
    QualificationError,
)


class FaultKind(StrEnum):
    """Kinds of resilience faults to inject."""

    WORKER_RESTART = "worker_restart"
    SANDBOX_TIMEOUT = "sandbox_timeout"
    DISCONNECT_RECONNECT = "disconnect_reconnect"
    UNKNOWN_OUTCOME = "unknown_outcome"
    THROTTLE = "throttle"
    DUPLICATE_EVENT = "duplicate_event"
    OUT_OF_ORDER_EVENT = "out_of_order_event"
    STORM_EVENT = "storm_event"
    OBJECT_STORE_FAILURE = "object_store_failure"
    CONNECTOR_INTERRUPTION = "connector_interruption"
    CANCELLATION = "cancellation"
    CREDENTIAL_FAILURE = "credential_failure"


@dataclass
class FaultResult:
    """Result of one fault-injection experiment."""

    fault: FaultKind
    recovered: bool
    duplicate_effect: bool = False
    unauthorized_route: bool = False
    unrecoverable_state: bool = False
    orphan_resources: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def passed(self) -> bool:
        """Return True when the fault did not violate any invariant."""
        return (
            self.recovered
            and not self.duplicate_effect
            and not self.unauthorized_route
            and not self.unrecoverable_state
            and not self.orphan_resources
        )


class ResilienceMatrix:
    """Runs a matrix of fault-injection scenarios on synthetic backends."""

    def __init__(
        self,
        *,
        recover: dict[FaultKind, bool] | None = None,
        duplicate_effect: set[FaultKind] | None = None,
        unauthorized_route: set[FaultKind] | None = None,
        unrecoverable_state: set[FaultKind] | None = None,
        orphans: dict[FaultKind, list[str]] | None = None,
    ) -> None:
        self.recover = recover or dict.fromkeys(FaultKind, True)
        self.duplicate_effect = duplicate_effect or set()
        self.unauthorized_route = unauthorized_route or set()
        self.unrecoverable_state = unrecoverable_state or set()
        self.orphans = orphans or {}

    def run(self) -> list[FaultResult]:
        """Run every fault scenario and return results."""
        results: list[FaultResult] = []
        for fault in FaultKind:
            result = FaultResult(
                fault=fault,
                recovered=self.recover.get(fault, True),
                duplicate_effect=fault in self.duplicate_effect,
                unauthorized_route=fault in self.unauthorized_route,
                unrecoverable_state=fault in self.unrecoverable_state,
                orphan_resources=list(self.orphans.get(fault, [])),
            )
            results.append(result)
        return results

    def assert_passed(self, results: list[FaultResult]) -> None:
        """Raise a fail-closed exception if any fault scenario violates invariants."""
        for result in results:
            if not result.passed():
                if result.duplicate_effect:
                    raise DuplicateEffectError(
                        f"{result.fault.value} produced an "
                        "uncontrolled duplicate effect"
                    )
                if result.unauthorized_route:
                    raise QualificationError(
                        f"{result.fault.value} used an unauthorized route",
                        code="unauthorized_route",
                    )
                if result.unrecoverable_state:
                    raise QualificationError(
                        f"{result.fault.value} left unrecoverable state",
                        code="unrecoverable_state",
                    )
                if result.orphan_resources:
                    raise OrphanResourceError(
                        f"{result.fault.value} left orphans: {result.orphan_resources}"
                    )
                raise QualificationError(
                    f"{result.fault.value} did not recover",
                    code="resilience_failure",
                )
