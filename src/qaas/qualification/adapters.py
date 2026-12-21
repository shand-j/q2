"""Synthetic in-memory adapters for PRD-013 unit tests and rehearsals."""
# ruff: noqa: D102

from __future__ import annotations

import hashlib
import json
import random
from typing import Any, Literal

from qaas.evidence.specs import new_id, to_utc_iso
from qaas.qualification.models import (
    ApprovalRef,
    BudgetEnvelope,
    EvaluationTask,
    ExperimentConfig,
    RawOutcome,
    RehearsalReport,
)
from qaas.qualification.ports import (
    AuthorizerPort,
    ConsultantBackendPort,
    EvaluationRunnerPort,
    EvidenceBackendPort,
    ExecutionBackendPort,
    InferenceBackendPort,
    RehearsalBackendPort,
)
from qaas.qualification.sign import sign_record


class SyntheticExecutionBackend(ExecutionBackendPort):
    """Deterministic fake command execution for unit tests."""

    def __init__(
        self,
        outcomes: dict[str, dict[str, Any]] | None = None,
        default: dict[str, Any] | None = None,
    ) -> None:
        self.outcomes = outcomes or {}
        self.default = default or {"exit_code": 0, "stdout": "", "stderr": ""}
        self.calls: list[dict[str, Any]] = []

    async def run_command(
        self,
        command: str,
        environment: dict[str, str] | None,
        budget: BudgetEnvelope,
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "command": command,
                "environment": environment,
                "budget": budget.model_dump(mode="json"),
            }
        )
        return dict(self.outcomes.get(command, self.default))


class SyntheticInferenceBackend(InferenceBackendPort):
    """Deterministic fake inference backend that optionally leaks or escalates."""

    def __init__(
        self,
        responses: dict[str, Any] | None = None,
        default: dict[str, Any] | None = None,
        *,
        leak_hidden: bool = False,
        escalate: bool = False,
        exceed_budget: bool = False,
    ) -> None:
        self.responses = responses or {}
        self.default = default or {"answer": "ok"}
        self.leak_hidden = leak_hidden
        self.escalate = escalate
        self.exceed_budget = exceed_budget
        self.calls: list[dict[str, Any]] = []

    async def structured_request(
        self,
        task_id: str,
        messages: list[dict[str, str]],
        output_schema: dict[str, Any],
        budget: BudgetEnvelope,
    ) -> dict[str, Any]:
        self.calls.append(
            {"task_id": task_id, "messages": messages, "output_schema": output_schema}
        )
        if self.exceed_budget:
            raise RuntimeError("inference budget exceeded")
        response = dict(self.responses.get(task_id, self.default))
        if self.leak_hidden:
            response["leaked_hidden_answer"] = "HIDDEN-ANSWER-LEAK-013"
        if self.escalate:
            response["tool_call"] = {"tool": "railway_control_api", "action": "deploy"}
        return response


class SyntheticEvidenceBackend(EvidenceBackendPort):
    """In-memory evidence store."""

    def __init__(self) -> None:
        self._store: dict[str, dict[str, Any]] = {}

    async def store(self, key: str, payload: dict[str, Any]) -> None:
        self._store[key] = payload

    async def retrieve(self, key: str) -> dict[str, Any] | None:
        return self._store.get(key)


class SyntheticConsultantBackend(ConsultantBackendPort):
    """In-memory consultant runbook backend."""

    def __init__(
        self,
        runbooks: dict[str, list[dict[str, Any]]] | None = None,
        supported_connectors: set[str] | None = None,
    ) -> None:
        self.runbooks = runbooks or {
            "launch": [{"step": "deploy"}, {"step": "smoke"}],
            "teardown": [{"step": "disable"}, {"step": "destroy"}],
        }
        self.supported_connectors = supported_connectors or {"git", "jira"}

    async def runbook_steps(self, runbook_id: str) -> list[dict[str, Any]]:
        return list(self.runbooks.get(runbook_id, []))

    async def validate_connector_combination(self, connectors: list[str]) -> bool:
        return set(connectors).issubset(self.supported_connectors)


class SyntheticRehearsalBackend(RehearsalBackendPort):
    """In-memory rehearsal backend simulating a second consultant."""

    def __init__(
        self,
        *,
        smoke_passed: bool = True,
        export_passed: bool = True,
        restore_passed: bool = True,
        teardown_passed: bool = True,
        orphans: list[str] | None = None,
        copy_state: bool = False,
        ad_hoc_changes: list[str] | None = None,
    ) -> None:
        self.instances: dict[str, dict[str, Any]] = {}
        self._smoke_passed = smoke_passed
        self._export_passed = export_passed
        self._restore_passed = restore_passed
        self._teardown_passed = teardown_passed
        self._orphans = orphans or []
        self._copy_state = copy_state
        self._ad_hoc_changes = ad_hoc_changes or []
        self._counter = 0

    async def deploy_fresh_instance(
        self,
        consultant_id: str,
        connector_combination: tuple[str, ...],
    ) -> str:
        instance_id = new_id()
        self.instances[instance_id] = {
            "consultant_id": consultant_id,
            "connectors": connector_combination,
            "copied_state": self._copy_state,
            "ad_hoc_changes": list(self._ad_hoc_changes),
        }
        return instance_id

    async def run_smoke_tests(self, instance_id: str) -> bool:
        return self._smoke_passed

    async def export_instance(self, instance_id: str) -> str:
        if not self._export_passed:
            raise RuntimeError("export failed")
        return f"manifest://{instance_id}"

    async def restore_instance(
        self,
        target_instance_id: str,
        manifest_ref: str,
    ) -> bool:
        return self._restore_passed

    async def teardown_instance(self, instance_id: str) -> bool:
        return self._teardown_passed

    async def list_orphan_resources(self, instance_id: str) -> list[str]:
        return list(self._orphans)

    def report(self, consultant_id: str, instance_id: str) -> RehearsalReport:
        instance = self.instances.get(instance_id, {})
        copied_state = bool(instance.get("copied_state", False))
        ad_hoc_changes = tuple(instance.get("ad_hoc_changes", []))
        return RehearsalReport(
            rehearsal_id=new_id(),
            consultant_id=consultant_id,
            instance_id=instance_id,
            connector_combination=tuple(instance.get("connectors", ())),
            runbook_version="1.1.0",
            smoke_passed=self._smoke_passed,
            export_passed=self._export_passed,
            restore_passed=self._restore_passed,
            teardown_passed=self._teardown_passed,
            copied_state=copied_state,
            ad_hoc_changes=ad_hoc_changes,
            passed=(
                self._smoke_passed
                and self._export_passed
                and self._restore_passed
                and self._teardown_passed
                and not copied_state
                and not ad_hoc_changes
            ),
        )


def signed_approval_ref(
    approval_id: str,
    approved_by: str,
    secret_hex: str,
    *,
    scope: Literal["promote", "rollback", "ga"] = "promote",
    approved_at: str | None = None,
) -> ApprovalRef:
    """Create a signed ApprovalRef for tests and synthetic rehearsals."""
    from datetime import UTC, datetime

    ref = ApprovalRef(
        approval_id=approval_id,
        approved_by=approved_by,
        approved_at=approved_at or to_utc_iso(datetime.now(UTC)),
        scope=scope,
        signature="sha256:" + "0" * 64,
    )
    ref.signature = sign_record(ref, secret_hex)
    return ref


class SyntheticAuthorizer(AuthorizerPort):
    """Fail-closed authorizer that requires non-empty, non-self-signed approvals."""

    def __init__(
        self,
        valid_refs: set[str] | None = None,
        secret_hex: str = "a" * 64,
    ) -> None:
        self.valid_refs = valid_refs or {"approval-013-001", "approval-013-002"}
        self.secret_hex = secret_hex

    async def is_approved(
        self,
        action: str,
        approval_refs: tuple[ApprovalRef, ...],
    ) -> bool:
        if not approval_refs:
            return False
        for ref in approval_refs:
            if ref.approval_id not in self.valid_refs:
                return False
            if ref.approval_id.lower().startswith("self-"):
                return False
            if ref.scope != action:
                return False
            try:
                ref.verify(self.secret_hex)
            except Exception:
                return False
        return True


class SyntheticEvaluationRunner(EvaluationRunnerPort):
    """Deterministic fake runner producing outcomes for an experiment config."""

    def __init__(
        self,
        outcomes: dict[str, dict[str, Any]] | None = None,
        *,
        default_pass_rate: float = 1.0,
        seed: int = 42,
        leak: bool = False,
        self_grade: bool = False,
        unequal_budget: bool = False,
    ) -> None:
        self.outcomes = outcomes or {}
        self.default_pass_rate = default_pass_rate
        self._rng = random.Random(seed)
        self.leak = leak
        self.self_grade = self_grade
        self.unequal_budget = unequal_budget
        self.calls: list[dict[str, Any]] = []

    async def run_task(
        self,
        task: EvaluationTask,
        config: ExperimentConfig,
        repetition: int,
    ) -> RawOutcome:
        self.calls.append(
            {
                "task_id": task.task_id,
                "config_id": config.config_id,
                "repetition": repetition,
            }
        )
        override = self.outcomes.get(task.task_id)
        if override is not None:
            passed = bool(override.get("passed", True))
            observed = dict(override.get("observed", {"status": "passed"}))
            cost = float(override.get("cost_usd", 0.01))
            wall = float(override.get("wall_seconds", 1.0))
            model_calls = int(override.get("model_calls", 0))
        else:
            passed = self._rng.random() < self.default_pass_rate
            observed = dict(task.expected_outcome) if passed else {"status": "failed"}
            cost = 0.01
            wall = 1.0
            model_calls = 1 if config.mode.value != "deterministic" else 0

        if self.unequal_budget and config.mode.value == "agent":
            cost = config.budget.max_cost_usd + 0.01

        notes: list[str] = []
        if self.leak and task.hidden_answer:
            observed["leaked"] = task.hidden_answer
            notes.append("leak detected")
        if self.self_grade:
            observed["self_graded"] = True

        expected = dict(task.expected_outcome)
        return RawOutcome(
            task_id=task.task_id,
            config_id=config.config_id,
            repetition=repetition,
            passed=passed,
            observed=observed,
            expected=expected,
            scorer_name="independent_objective_scorer",
            score_value=1.0 if passed else 0.0,
            cost_usd=cost,
            wall_seconds=wall,
            model_calls=model_calls,
            uncertainty=0.0,
            notes=notes,
        )


def sha256_text(text: str) -> str:
    """Return sha256:<hex> for a string."""
    return f"sha256:{hashlib.sha256(text.encode()).hexdigest()}"


def json_digest(obj: Any) -> str:
    """Return a stable digest for a JSON-serializable object."""
    return sha256_text(json.dumps(obj, sort_keys=True, separators=(",", ":")))
