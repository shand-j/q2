"""Instance-local persistence for consultant launch state."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from qaas.consultant.digest import ConfigDigestError, config_digest
from qaas.consultant.models import (
    ActivationState,
    Capability,
    CapabilityRecord,
    CapabilityState,
    ConfigValidationResult,
    ConsultantSession,
    InstanceContext,
    LaunchState,
    LaunchStep,
    LaunchStepRecord,
    StepStatus,
)
from qaas.deployment.errors import ConfigValidationError
from qaas.deployment.render import load_instance_config
from qaas.evidence.specs import utc_now

DEFAULT_STATE_PATH = Path(".qaas/consultant/state.json")


class ConsultantStateError(Exception):
    """Raised when launch state is missing, corrupt, or cross-instance."""


class StateManager:
    """Load, mutate, and persist launch state for a single explicit instance."""

    def __init__(
        self,
        state_path: Path | None = None,
        *,
        read_only: bool = False,
    ) -> None:
        self.state_path = state_path or DEFAULT_STATE_PATH
        self.read_only = read_only
        self._state: LaunchState | None = None

    @property
    def state(self) -> LaunchState:
        """Return loaded state or raise."""
        if self._state is None:
            msg = "launch state has not been loaded"
            raise ConsultantStateError(msg)
        return self._state

    def exists(self) -> bool:
        """Check whether a persisted state file exists."""
        return self.state_path.is_file()

    def load(self, instance_id: str) -> LaunchState:
        """Load state and assert it belongs to the requested instance."""
        if not self.exists():
            msg = f"no launch state found at {self.state_path}"
            raise ConsultantStateError(msg)
        raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        try:
            self._state = LaunchState.model_validate(raw)
        except ValidationError as exc:
            msg = f"corrupt launch state at {self.state_path}: {exc}"
            raise ConsultantStateError(msg) from exc
        if self._state.context.instance_id != instance_id:
            msg = (
                f"state instance {self._state.context.instance_id} "
                f"does not match {instance_id}"
            )
            raise ConsultantStateError(msg)
        return self._state

    def create(
        self,
        consultant: ConsultantSession,
        config: dict[str, Any],
        project: str | None = None,
        environment: str | None = None,
        region: str | None = None,
    ) -> LaunchState:
        """Create a new launch state from a consultant session and raw config."""
        digest = config_digest(config)
        hosting = config.get("hosting")
        if not isinstance(hosting, dict):
            hosting = {}
        context = InstanceContext(
            instance_id=consultant.instance_id,
            config_digest=digest,
            consultant_id=consultant.consultant_id,
            project=project or hosting.get("project") or config.get("project"),
            environment=environment
            or hosting.get("environment")
            or config.get("environment"),
            region=region or hosting.get("region") or config.get("region"),
            workspace_owner=hosting.get(
                "workspace_owner", config.get("workspace_owner", "consultancy")
            ),
            blueprint_version=config.get("blueprint_version", "1.0.0"),
        )
        self._state = LaunchState(context=context, consultant=consultant)
        self.persist()
        return self._state

    def persist(self) -> None:
        """Persist the current state to disk."""
        if self.read_only or self._state is None:
            return
        self._state.updated_at = utc_now().isoformat()
        data = self._state.model_dump(mode="json")
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(
            json.dumps(data, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def validate_config(self, config: dict[str, Any]) -> ConfigValidationResult:
        """Validate a raw instance configuration without persisting it."""
        errors: list[str] = []
        if not config.get("instance_id"):
            errors.append("missing required field: instance_id")
        if "hosting" in config:
            try:
                load_instance_config(config)
            except ConfigValidationError as exc:
                errors.append(str(exc))
        else:
            required = ("project", "environment")
            for key in required:
                if not config.get(key):
                    errors.append(f"missing required field: {key}")
        if "inference_owner" in config and config["inference_owner"] not in (
            "consultancy",
            "client",
        ):
            errors.append("inference_owner must be 'consultancy' or 'client'")
        digest = ""
        if not errors:
            try:
                digest = config_digest(config)
            except ConfigDigestError as exc:
                errors.append(str(exc))
        return ConfigValidationResult(
            valid=len(errors) == 0,
            config_digest=digest,
            errors=errors,
        )

    def begin_step(self, step: LaunchStep) -> LaunchStepRecord:
        """Mark a launch step in_progress with a timestamp."""
        record = self.state.steps[step.value]
        record.status = StepStatus.IN_PROGRESS
        record.started_at = utc_now().isoformat()
        self.persist()
        return record

    def complete_step(
        self,
        step: LaunchStep,
        *,
        evidence: list[str] | None = None,
        notes: list[str] | None = None,
    ) -> LaunchStepRecord:
        """Mark a launch step completed and append optional evidence/notes."""
        record = self.state.steps[step.value]
        record.status = StepStatus.COMPLETED
        record.completed_at = utc_now().isoformat()
        if evidence:
            record.evidence.extend(evidence)
        if notes:
            record.notes.extend(notes)
        self.persist()
        return record

    def fail_step(self, step: LaunchStep, reason: str) -> LaunchStepRecord:
        """Mark a launch step failed."""
        record = self.state.steps[step.value]
        record.status = StepStatus.FAILED
        record.completed_at = utc_now().isoformat()
        record.notes.append(reason)
        self.persist()
        return record

    def rollback_step(self, step: LaunchStep) -> LaunchStepRecord:
        """Mark a launch step rolled_back."""
        record = self.state.steps[step.value]
        record.status = StepStatus.ROLLED_BACK
        record.completed_at = utc_now().isoformat()
        self.persist()
        return record

    def set_activation_state(self, state: ActivationState) -> None:
        """Update the instance activation state."""
        self.state.context.activation_state = state
        self.persist()

    def set_capability_state(
        self,
        capability: Capability,
        new_state: CapabilityState,
        *,
        actor: str,
        reason: str,
    ) -> CapabilityRecord:
        """Transition a capability and append an audit entry."""
        record = self.state.capabilities[capability.value]
        old_state = record.state
        record.state = new_state
        now = utc_now().isoformat()
        if new_state == CapabilityState.ACTIVE:
            record.activated_at = now
        elif new_state == CapabilityState.ROLLED_BACK:
            record.rolled_back_at = now
        record.audit.append(
            {
                "actor": actor,
                "reason": reason,
                "from_state": old_state,
                "to_state": new_state,
                "at": now,
            }
        )
        self.persist()
        return record
