"""Progressive capability gates and rollback for PRD-011."""

from __future__ import annotations

from qaas.consultant.models import (
    ActivationState,
    Capability,
    CapabilityRecord,
    CapabilityState,
    LaunchState,
    LaunchStep,
    StepStatus,
)
from qaas.consultant.state import StateManager


class CapabilityGateError(Exception):
    """Raised when a capability activation gate is not satisfied."""


# Ordered dependency chain: each capability requires the previous one.
_CAPABILITY_ORDER = [
    Capability.DETERMINISTIC_WEBHOOKS,
    Capability.SCHEDULES,
    Capability.DETERMINISTIC_GENERATORS,
    Capability.PROPOSAL_ONLY_AGENTS,
]

_REQUIRED_STEPS = [
    LaunchStep.FRAME,
    LaunchStep.DEPLOY,
    LaunchStep.IDENTITY_SECRETS,
    LaunchStep.WEBHOOKS,
    LaunchStep.CONNECTORS,
    LaunchStep.PROFILES,
    LaunchStep.SMOKE,
]


def can_activate(state: LaunchState, capability: Capability) -> tuple[bool, list[str]]:
    """Check whether a capability can be activated and return blockers."""
    blockers: list[str] = []
    for step in _REQUIRED_STEPS:
        if state.steps[step.value].status != StepStatus.COMPLETED:
            blockers.append(f"launch step {step.value} is not completed")

    smoke = state.smoke_history[-1] if state.smoke_history else None
    if smoke is None or smoke.overall != "passed":
        blockers.append("smoke pack has not passed")

    previous_index = _CAPABILITY_ORDER.index(capability) - 1
    if previous_index >= 0:
        prev = _CAPABILITY_ORDER[previous_index]
        if state.capabilities[prev.value].state != CapabilityState.ACTIVE:
            blockers.append(f"capability {prev.value} is not active")

    pending = [i for i in state.queue.items if i.reviewer_id is None]
    if len(pending) > state.queue.reviewer_capacity:
        blockers.append("review queue exceeds reviewer capacity")

    return (len(blockers) == 0, blockers)


def activate(
    manager: StateManager,
    capability: Capability,
    *,
    actor: str,
    reason: str,
) -> CapabilityRecord:
    """Activate a capability after checking gates."""
    ok, blockers = can_activate(manager.state, capability)
    if not ok:
        msg = "; ".join(blockers)
        raise CapabilityGateError(msg)
    record = manager.set_capability_state(
        capability, CapabilityState.ACTIVE, actor=actor, reason=reason
    )
    _sync_activation_state(manager)
    return record


def rollback(
    manager: StateManager,
    capability: Capability,
    *,
    actor: str,
    reason: str,
) -> CapabilityRecord:
    """Rollback a single capability and any later capabilities that depend on it."""
    target_index = _CAPABILITY_ORDER.index(capability)
    for later in _CAPABILITY_ORDER[target_index + 1 :]:
        later_state = manager.state.capabilities[later.value].state
        if later_state == CapabilityState.ACTIVE:
            manager.set_capability_state(
                later, CapabilityState.ROLLED_BACK, actor=actor, reason=reason
            )
    record = manager.set_capability_state(
        capability, CapabilityState.ROLLED_BACK, actor=actor, reason=reason
    )
    manager.rollback_step(LaunchStep.ACTIVATE)
    _sync_activation_state(manager)
    return record


def _sync_activation_state(manager: StateManager) -> None:
    """Update the overall activation state from capability records."""
    states = {c.capability.value: c.state for c in manager.state.capabilities.values()}
    active = [c for c in _CAPABILITY_ORDER if states[c.value] == CapabilityState.ACTIVE]
    rolled_back = any(s == CapabilityState.ROLLED_BACK for s in states.values())
    if active and rolled_back:
        manager.set_activation_state(ActivationState.ROLLING_BACK)
        return
    if len(active) == len(_CAPABILITY_ORDER):
        manager.set_activation_state(ActivationState.OPERATIONAL)
    elif active:
        manager.set_activation_state(ActivationState.ACTIVATING)
    else:
        manager.set_activation_state(ActivationState.SMOKED)
