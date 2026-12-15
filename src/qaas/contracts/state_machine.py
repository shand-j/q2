"""Thirteen-state durable run state machine loaded from the Adapter SPI v1 spec."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from qaas.contracts.common import RunState
from qaas.contracts.validation import REPO_ROOT

DEFAULT_STATE_MACHINE_PATH = (
    REPO_ROOT / "contracts" / "adapter-spi" / "v1" / "run-state-machine.json"
)


class TransitionDecision(BaseModel):
    """Result of evaluating a requested run-state transition."""

    allowed: bool
    from_state: RunState
    to_state: RunState
    reason: str


class RunStateMachine:
    """Explicit transition table owned exclusively by Temporal."""

    def __init__(self, definition: dict[str, Any]) -> None:
        """Initialize from a parsed ``x-qaas-definition`` mapping.

        Args:
            definition: Mapping with ``initial_state``, ``terminal_states``,
                and ``transitions``.
        """
        self.initial_state = RunState(str(definition["initial_state"]))
        self.terminal_states = frozenset(
            RunState(str(s)) for s in definition["terminal_states"]
        )
        self._transitions: dict[RunState, dict[RunState, tuple[str, str]]] = {}
        for item in definition["transitions"]:
            src = RunState(str(item["from"]))
            dst = RunState(str(item["to"]))
            self._transitions.setdefault(src, {})[dst] = (
                str(item["guard"]),
                str(item["actor"]),
            )

    @classmethod
    def load(cls, path: Path | None = None) -> RunStateMachine:
        """Load the state machine from ``run-state-machine.json``.

        Args:
            path: Optional override path to the state machine specification.

        Returns:
            Initialized :class:`RunStateMachine`.
        """
        target = path or DEFAULT_STATE_MACHINE_PATH
        doc = json.loads(target.read_text(encoding="utf-8"))
        return cls(doc["x-qaas-definition"])

    def states(self) -> tuple[RunState, ...]:
        """Return all thirteen run states in canonical order."""
        return tuple(RunState)

    def is_terminal(self, state: RunState) -> bool:
        """Return True if ``state`` has no outbound transitions."""
        return state in self.terminal_states

    def allowed_targets(self, state: RunState) -> tuple[RunState, ...]:
        """Return all states reachable from ``state``."""
        return tuple(self._transitions.get(state, {}).keys())

    def evaluate(
        self, from_state: RunState, to_state: RunState, actor: str
    ) -> TransitionDecision:
        """Evaluate a requested transition from ``from_state`` to ``to_state``.

        Args:
            from_state: Current durable run state.
            to_state: Requested target state.
            actor: Identity requesting the transition.

        Returns:
            A :class:`TransitionDecision` with an explanatory reason.
        """
        if self.is_terminal(from_state):
            return TransitionDecision(
                allowed=False,
                from_state=from_state,
                to_state=to_state,
                reason=f"terminal state {from_state.value} has no outbound transitions",
            )
        rule = self._transitions.get(from_state, {}).get(to_state)
        if rule is None:
            return TransitionDecision(
                allowed=False,
                from_state=from_state,
                to_state=to_state,
                reason=(
                    f"transition {from_state.value} -> {to_state.value} "
                    "is not permitted"
                ),
            )
        guard, allowed_actor = rule
        if actor != allowed_actor:
            return TransitionDecision(
                allowed=False,
                from_state=from_state,
                to_state=to_state,
                reason=f"actor {actor} is not authorized; requires {allowed_actor}",
            )
        return TransitionDecision(
            allowed=True,
            from_state=from_state,
            to_state=to_state,
            reason=f"permitted under guard {guard}",
        )


@lru_cache(maxsize=1)
def default_state_machine() -> RunStateMachine:
    """Return the cached default v1 run state machine."""
    return RunStateMachine.load()
