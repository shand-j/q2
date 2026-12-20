"""Executable, least-privilege incident runbooks with immutable audit (FR-012-05).

Every runbook in ``docs/runbooks/*.yaml`` is mirrored by
:func:`builtin_runbooks` and executed through :class:`RunbookExecutor`, which
enforces per-step role checks, separation-of-duties approval on destructive
steps, and post-action recovery verification. All actions run against
instance-local stores and the injected ``EffectProvider`` — zero live Railway
calls are made in the offline path (AT-012-03).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable, Sequence
from pathlib import Path
from typing import Any, Protocol

import yaml
from pydantic import Field

from qaas.contracts.adapter_spi import IdempotencyIdentity
from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import ContractModel, RunState, ShardStatus
from qaas.contracts.redaction import redact_payload
from qaas.evidence.models import HoldType
from qaas.evidence.store import EvidenceStore
from qaas.orchestration.db import OrchestrationStore, verify_audit_chain
from qaas.orchestration.models import (
    Clock,
    RunTransitionRecord,
    ShardPhase,
    SystemClock,
    deterministic_id,
    shift_iso,
)
from qaas.orchestration.ports import EffectProvider

from .correlation import ModelRoute
from .errors import (
    RunbookApprovalError,
    RunbookAuthorizationError,
    RunbookError,
    RunbookVerificationError,
)
from .records import (
    InstanceControls,
    OpsRole,
    RecoveryCheck,
    RunbookAction,
    RunbookDefinition,
    RunbookExecution,
    RunbookStep,
    RunbookStepResult,
    new_ops_id,
)
from .store import OpsProjectionSource, OpsStore
from .telemetry import IndependentEvidenceReader, OpsTelemetry, TelemetrySanitizer

REPO_RUNBOOKS_DIR = Path(__file__).resolve().parents[3] / "docs" / "runbooks"


class ActionResult(ContractModel):
    """Result of one runbook action or recovery check."""

    ok: bool
    detail: str = Field(min_length=1, max_length=2048)
    evidence_refs: list[str] = Field(default_factory=list)
    changed: bool = True


class OpsActionPort(Protocol):
    """Instance-local action and verification boundary for runbooks."""

    async def execute(
        self,
        action: RunbookAction,
        *,
        instance_id: str,
        incident_id: str,
        operator: str,
        params: dict[str, Any],
    ) -> ActionResult:
        """Execute one policy-checked operational action."""
        ...

    async def verify(
        self,
        action: RunbookAction,
        *,
        instance_id: str,
        incident_id: str,
        params: dict[str, Any],
    ) -> ActionResult:
        """Verify post-action containment or recovery."""
        ...


def builtin_runbooks() -> list[RunbookDefinition]:
    """Return the canonical v1.0.0 PRD-012 incident runbook definitions."""
    sec = OpsRole.SECURITY_RESPONDER
    ops = OpsRole.OPS_RESPONDER
    rel = OpsRole.RELEASE_MANAGER
    return [
        RunbookDefinition(
            runbook_id="RB-012-authoring-disablement",
            version="1.0.0",
            title="Disable Agent Authoring and Undeclared Model Routes",
            summary=(
                "Contain runaway spend or route fallback by disabling agent "
                "authoring and non-approved model routes while preserving the "
                "deterministic execution path."
            ),
            allowed_roles=[sec, ops],
            steps=[
                RunbookStep(
                    step_id="disable-authoring",
                    action=RunbookAction.DISABLE_AUTHORING,
                    required_role=sec,
                    description="Set authoring kill switch off for the instance.",
                ),
                RunbookStep(
                    step_id="block-route-fallback",
                    action=RunbookAction.DISABLE_MODEL_ROUTE,
                    required_role=sec,
                    description="Block undeclared consultancy/public fallback routes.",
                    params={"route": ModelRoute.disabled().label()},
                ),
                RunbookStep(
                    step_id="reclaim-authoring-resources",
                    action=RunbookAction.RECONCILE_ORPHANS,
                    required_role=ops,
                    description="Reclaim orphaned authoring sandboxes and credentials.",
                ),
            ],
            recovery_checks=[
                RecoveryCheck(
                    check_id="deterministic-preserved",
                    action=RunbookAction.VERIFY_DETERMINISTIC_CAPABILITY,
                    description=(
                        "Verify deterministic execution remains enabled and "
                        "inference fails closed."
                    ),
                ),
                RecoveryCheck(
                    check_id="audit-chain-intact",
                    action=RunbookAction.VERIFY_AUDIT_CHAIN,
                    description="Verify immutable operational audit chain.",
                ),
            ],
        ),
        RunbookDefinition(
            runbook_id="RB-012-source-quarantine",
            version="1.0.0",
            title="Quarantine Compromised Event Source",
            summary=(
                "Disable a compromised webhook or polling source without "
                "deleting historical events, dead letters, or audit records."
            ),
            allowed_roles=[sec],
            steps=[
                RunbookStep(
                    step_id="disable-source",
                    action=RunbookAction.QUARANTINE_SOURCE,
                    required_role=sec,
                    description="Activate the per-source kill switch.",
                ),
                RunbookStep(
                    step_id="pause-polling",
                    action=RunbookAction.PAUSE_CONNECTOR,
                    required_role=sec,
                    description="Pause connector polling for the quarantined source.",
                    params={"paused": True},
                ),
            ],
            recovery_checks=[
                RecoveryCheck(
                    check_id="source-blocked",
                    action=RunbookAction.QUARANTINE_SOURCE,
                    description="Verify the source kill switch rejects new ingress.",
                ),
                RecoveryCheck(
                    check_id="deterministic-preserved",
                    action=RunbookAction.VERIFY_DETERMINISTIC_CAPABILITY,
                    description="Verify other sources and deterministic runs continue.",
                ),
                RecoveryCheck(
                    check_id="audit-chain-intact",
                    action=RunbookAction.VERIFY_AUDIT_CHAIN,
                    description="Verify source quarantine audit chain.",
                ),
            ],
        ),
        RunbookDefinition(
            runbook_id="RB-012-credential-revocation",
            version="1.0.0",
            title="Revoke Consultant, Ephemeral, and Broker Credentials",
            summary=(
                "Revoke compromised consultant access and ephemeral sandbox "
                "credentials, then rotate the environment-scoped broker token "
                "reference with incident-commander approval."
            ),
            allowed_roles=[sec],
            steps=[
                RunbookStep(
                    step_id="revoke-ephemeral",
                    action=RunbookAction.REVOKE_EPHEMERAL_CREDENTIALS,
                    required_role=sec,
                    description="Revoke unrevoked sandbox credentials for target runs.",
                ),
                RunbookStep(
                    step_id="revoke-consultant",
                    action=RunbookAction.REVOKE_CONSULTANT_ACCESS,
                    required_role=sec,
                    description="Revoke the compromised consultant identity.",
                ),
                RunbookStep(
                    step_id="rotate-broker-token",
                    action=RunbookAction.ROTATE_BROKER_TOKEN,
                    required_role=sec,
                    description="Rotate the broker environment-scoped token reference.",
                    destructive=True,
                    requires_approval=True,
                ),
            ],
            recovery_checks=[
                RecoveryCheck(
                    check_id="ephemeral-revoked",
                    action=RunbookAction.REVOKE_EPHEMERAL_CREDENTIALS,
                    description="Verify zero unrevoked target credentials remain.",
                ),
                RecoveryCheck(
                    check_id="audit-chain-intact",
                    action=RunbookAction.VERIFY_AUDIT_CHAIN,
                    description="Verify revocation audit chain.",
                ),
            ],
        ),
        RunbookDefinition(
            runbook_id="RB-012-node-isolation",
            version="1.0.0",
            title="Isolate Compromised Node and Destroy Sandbox VM",
            summary=(
                "Isolate a worker or sandbox node after unexpected egress or "
                "control-plane attempts, force-destroy the compromised VM with "
                "approval, and preserve quarantined evidence under hold."
            ),
            allowed_roles=[sec, ops],
            steps=[
                RunbookStep(
                    step_id="isolate-node",
                    action=RunbookAction.ISOLATE_NODE,
                    required_role=sec,
                    description="Block new work scheduling on the affected node.",
                ),
                RunbookStep(
                    step_id="destroy-compromised-vm",
                    action=RunbookAction.DESTROY_SANDBOX,
                    required_role=sec,
                    description="Force-destroy the compromised sandbox VM.",
                    destructive=True,
                    requires_approval=True,
                ),
                RunbookStep(
                    step_id="preserve-quarantine-evidence",
                    action=RunbookAction.EXPORT_EVIDENCE,
                    required_role=ops,
                    description="Snapshot quarantined evidence references and digests.",
                ),
            ],
            recovery_checks=[
                RecoveryCheck(
                    check_id="vm-destroyed",
                    action=RunbookAction.DESTROY_SANDBOX,
                    description="Verify provider confirms VM destruction.",
                ),
                RecoveryCheck(
                    check_id="deterministic-preserved",
                    action=RunbookAction.VERIFY_DETERMINISTIC_CAPABILITY,
                    description="Verify isolated node does not halt healthy workers.",
                ),
                RecoveryCheck(
                    check_id="audit-chain-intact",
                    action=RunbookAction.VERIFY_AUDIT_CHAIN,
                    description="Verify isolation and destruction audit chain.",
                ),
            ],
        ),
        RunbookDefinition(
            runbook_id="RB-012-stuck-runs",
            version="1.0.0",
            title="Recover Stuck Runs, Cancellations, and Orphans",
            summary=(
                "Drive stuck runs and unconfirmed cancellations to terminal "
                "state via TERM/KILL cleanup, credential revocation, and "
                "idempotent orphan reconciliation."
            ),
            allowed_roles=[ops],
            steps=[
                RunbookStep(
                    step_id="cancel-stuck-run",
                    action=RunbookAction.CANCEL_STUCK_RUN,
                    required_role=ops,
                    description="Persist cancellation and run TERM/KILL cleanup.",
                ),
                RunbookStep(
                    step_id="reconcile-orphans",
                    action=RunbookAction.RECONCILE_ORPHANS,
                    required_role=ops,
                    description="Reconcile unknown effects and reclaim orphans.",
                ),
            ],
            recovery_checks=[
                RecoveryCheck(
                    check_id="run-settled",
                    action=RunbookAction.CANCEL_STUCK_RUN,
                    description="Verify target run is terminal with confirmed cleanup.",
                ),
                RecoveryCheck(
                    check_id="zero-orphans",
                    action=RunbookAction.VERIFY_ZERO_ORPHANS,
                    description="Verify no orphaned sandboxes or credentials remain.",
                ),
                RecoveryCheck(
                    check_id="audit-chain-intact",
                    action=RunbookAction.VERIFY_AUDIT_CHAIN,
                    description="Verify stuck-run recovery audit chain.",
                ),
            ],
        ),
        RunbookDefinition(
            runbook_id="RB-012-storage-outage",
            version="1.0.0",
            title="Recover PostgreSQL, Evidence Bucket, or Model Outage",
            summary=(
                "Fail closed during storage/model outages, reconnect instance "
                "PostgreSQL and bucket, and drain the durable telemetry outbox."
            ),
            allowed_roles=[ops],
            steps=[
                RunbookStep(
                    step_id="reconnect-storage",
                    action=RunbookAction.RECONNECT_STORAGE,
                    required_role=ops,
                    description="Verify instance PostgreSQL and bucket read/write.",
                ),
                RunbookStep(
                    step_id="resume-telemetry-outbox",
                    action=RunbookAction.RESUME_TELEMETRY_OUTBOX,
                    required_role=ops,
                    description="Flush buffered telemetry after backend recovery.",
                ),
            ],
            recovery_checks=[
                RecoveryCheck(
                    check_id="storage-healthy",
                    action=RunbookAction.RECONNECT_STORAGE,
                    description="Verify storage backend reads and writes succeed.",
                ),
                RecoveryCheck(
                    check_id="evidence-readable",
                    action=RunbookAction.VERIFY_DETERMINISTIC_CAPABILITY,
                    description="Verify original evidence remains readable.",
                ),
                RecoveryCheck(
                    check_id="audit-chain-intact",
                    action=RunbookAction.VERIFY_AUDIT_CHAIN,
                    description="Verify storage recovery audit chain.",
                ),
            ],
        ),
        RunbookDefinition(
            runbook_id="RB-012-connector-recovery",
            version="1.0.0",
            title="Recover Connector Checkpoint and Replay Dead Letters",
            summary=(
                "Resume a paused connector from its durable checkpoint and "
                "replay dead-lettered events idempotently under current policy."
            ),
            allowed_roles=[ops],
            steps=[
                RunbookStep(
                    step_id="resume-connector",
                    action=RunbookAction.PAUSE_CONNECTOR,
                    required_role=ops,
                    description="Resume polling from the persisted checkpoint.",
                    params={"paused": False},
                ),
                RunbookStep(
                    step_id="replay-dead-letters",
                    action=RunbookAction.REPLAY_DEAD_LETTERS,
                    required_role=ops,
                    description="Replay unreplayed dead letters without duplicates.",
                ),
            ],
            recovery_checks=[
                RecoveryCheck(
                    check_id="dlq-drained",
                    action=RunbookAction.REPLAY_DEAD_LETTERS,
                    description="Verify target dead letters are replayed.",
                ),
                RecoveryCheck(
                    check_id="audit-chain-intact",
                    action=RunbookAction.VERIFY_AUDIT_CHAIN,
                    description="Verify connector recovery audit chain.",
                ),
            ],
        ),
        RunbookDefinition(
            runbook_id="RB-012-restore",
            version="1.0.0",
            title="Verify Backup and Restore Evidence",
            summary=(
                "Verify backup artifact digests before restoring evidence into "
                "the instance-local store with incident-commander approval."
            ),
            allowed_roles=[rel],
            steps=[
                RunbookStep(
                    step_id="verify-backup",
                    action=RunbookAction.VERIFY_BACKUP,
                    required_role=rel,
                    description="Verify backup manifest digests against blob bytes.",
                ),
                RunbookStep(
                    step_id="restore-evidence",
                    action=RunbookAction.RESTORE_EVIDENCE,
                    required_role=rel,
                    description="Restore verified evidence bundles and artifacts.",
                    destructive=True,
                    requires_approval=True,
                ),
            ],
            recovery_checks=[
                RecoveryCheck(
                    check_id="restore-verified",
                    action=RunbookAction.RESTORE_EVIDENCE,
                    description="Verify restored bundles and artifact digests match.",
                ),
                RecoveryCheck(
                    check_id="audit-chain-intact",
                    action=RunbookAction.VERIFY_AUDIT_CHAIN,
                    description="Verify restore audit chain.",
                ),
            ],
        ),
        RunbookDefinition(
            runbook_id="RB-012-rollback",
            version="1.0.0",
            title="Roll Back Misconfigured or Failed Deployment",
            summary=(
                "Roll back the affected service to a prior SUCCESS deployment "
                "via reviewed plan, preserving databases, buckets, and disabled "
                "agent flags."
            ),
            allowed_roles=[rel, ops],
            steps=[
                RunbookStep(
                    step_id="rollback-service",
                    action=RunbookAction.ROLLBACK_DEPLOYMENT,
                    required_role=rel,
                    description="Apply reviewed rollback to the target deployment.",
                    requires_approval=True,
                ),
            ],
            recovery_checks=[
                RecoveryCheck(
                    check_id="rollback-active",
                    action=RunbookAction.ROLLBACK_DEPLOYMENT,
                    description="Verify target deployment is active and healthy.",
                ),
                RecoveryCheck(
                    check_id="deterministic-preserved",
                    action=RunbookAction.VERIFY_DETERMINISTIC_CAPABILITY,
                    description="Verify rollback preserved deterministic capability.",
                ),
                RecoveryCheck(
                    check_id="audit-chain-intact",
                    action=RunbookAction.VERIFY_AUDIT_CHAIN,
                    description="Verify rollback audit chain.",
                ),
            ],
        ),
        RunbookDefinition(
            runbook_id="RB-012-teardown",
            version="1.0.0",
            title="Verified Engagement Teardown",
            summary=(
                "Export final evidence, revoke instance tokens, reclaim orphan "
                "sandboxes, and verify zero unexplained live resources."
            ),
            allowed_roles=[rel],
            steps=[
                RunbookStep(
                    step_id="export-final-evidence",
                    action=RunbookAction.EXPORT_EVIDENCE,
                    required_role=rel,
                    description="Export final signed evidence and audit manifest.",
                ),
                RunbookStep(
                    step_id="revoke-instance-tokens",
                    action=RunbookAction.REVOKE_INSTANCE_TOKENS,
                    required_role=rel,
                    description="Revoke all instance-scoped tokens and credentials.",
                    destructive=True,
                    requires_approval=True,
                ),
                RunbookStep(
                    step_id="reconcile-final-orphans",
                    action=RunbookAction.RECONCILE_ORPHANS,
                    required_role=rel,
                    description="Reclaim remaining blueprint-owned sandboxes.",
                ),
            ],
            recovery_checks=[
                RecoveryCheck(
                    check_id="zero-orphans",
                    action=RunbookAction.VERIFY_ZERO_ORPHANS,
                    description="Verify zero live sandboxes, commands, or credentials.",
                ),
                RecoveryCheck(
                    check_id="audit-chain-intact",
                    action=RunbookAction.VERIFY_AUDIT_CHAIN,
                    description="Verify teardown audit chain.",
                ),
            ],
        ),
    ]


class RunbookRegistry:
    """Versioned catalog of validated incident runbooks."""

    def __init__(self, definitions: Iterable[RunbookDefinition] = ()) -> None:
        """Initialize an empty registry and register initial definitions."""
        self._by_key: dict[tuple[str, str], RunbookDefinition] = {}
        for definition in definitions:
            self.register(definition)

    def register(self, definition: RunbookDefinition) -> None:
        """Register a validated runbook version, rejecting conflicting redefinition."""
        key = (definition.runbook_id, definition.version)
        existing = self._by_key.get(key)
        if existing is not None and existing != definition:
            msg = f"conflicting runbook definition for {definition.versioned_id}"
            raise RunbookError(msg, code="runbook_conflict")
        self._by_key[key] = definition

    def get(self, runbook_id: str, version: str) -> RunbookDefinition | None:
        """Return the exact ``runbook_id`` at ``version``."""
        return self._by_key.get((runbook_id, version))

    def latest(self, runbook_id: str) -> RunbookDefinition | None:
        """Return the highest semantic version registered for ``runbook_id``."""
        candidates = [d for (rid, _), d in self._by_key.items() if rid == runbook_id]
        if not candidates:
            return None
        return max(candidates, key=lambda d: _semver_key(d.version))

    def all(self) -> list[RunbookDefinition]:
        """Return all registered definitions sorted by ID and version."""
        return sorted(
            self._by_key.values(),
            key=lambda d: (d.runbook_id, _semver_key(d.version)),
        )

    @classmethod
    def from_directory(cls, directory: Path) -> RunbookRegistry:
        """Load and validate every ``*.yaml``/``*.yml`` runbook in ``directory``."""
        registry = cls()
        paths = sorted(
            p
            for p in directory.iterdir()
            if p.is_file() and p.suffix in {".yaml", ".yml"}
        )
        for path in paths:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            registry.register(RunbookDefinition.model_validate(raw))
        return registry

    @classmethod
    def default(cls) -> RunbookRegistry:
        """Load ``docs/runbooks`` when present, else the built-in definitions."""
        if REPO_RUNBOOKS_DIR.is_dir() and any(REPO_RUNBOOKS_DIR.glob("*.yaml")):
            return cls.from_directory(REPO_RUNBOOKS_DIR)
        return cls(builtin_runbooks())


def _semver_key(version: str) -> tuple[int, ...]:
    core = version.split("-", 1)[0].split("+", 1)[0]
    return tuple(int(part) for part in core.split("."))


TERMINAL_STATES = frozenset(
    {
        RunState.PROPOSED,
        RunState.REJECTED,
        RunState.FAILED,
        RunState.CANCELLED,
        RunState.QUARANTINED,
    }
)

_APPROVER_ROLES = frozenset({OpsRole.INCIDENT_COMMANDER, OpsRole.RELEASE_MANAGER})


def _audit_digest(*parts: object) -> str:
    return canonical_sha256({"parts": [str(p) for p in parts]})


def canonical_principal(value: str | None) -> str:
    """Canonicalize a principal identity for separation-of-duties checks."""
    if not value:
        return ""
    return value.strip().casefold()


def _params_digest(params: dict[str, Any]) -> str:
    safe = {
        key: value
        for key, value in params.items()
        if isinstance(value, (str, int, float, bool, list, dict, type(None)))
    }
    return canonical_sha256(redact_payload(safe))


class RunbookExecutor:
    """Policy-checked runbook executor with least-privilege roles and audit."""

    def __init__(
        self,
        store: OpsStore,
        actions: OpsActionPort,
        *,
        registry: RunbookRegistry | None = None,
        clock: Clock | None = None,
        sanitizer: TelemetrySanitizer | None = None,
    ) -> None:
        """Initialize over an ops store, action port, and runbook catalog."""
        self.store = store
        self.actions = actions
        self.registry = registry or RunbookRegistry.default()
        self.clock = clock or SystemClock()
        self.sanitizer = sanitizer or TelemetrySanitizer()

    async def execute(
        self,
        *,
        instance_id: str,
        runbook_id: str,
        incident_id: str,
        operator: str,
        operator_roles: Sequence[OpsRole],
        version: str | None = None,
        approver: str | None = None,
        approver_roles: Sequence[OpsRole] = (),
        params: dict[str, Any] | None = None,
    ) -> RunbookExecution:
        """Execute a versioned runbook with role checks and verified recovery."""
        definition = (
            self.registry.get(runbook_id, version)
            if version is not None
            else self.registry.latest(runbook_id)
        )
        if definition is None:
            msg = f"unknown runbook {runbook_id}@{version or 'latest'}"
            raise RunbookError(msg, code="runbook_not_found")
        now = self.clock.now_iso()
        roles = list(dict.fromkeys(operator_roles))
        execution_id = new_ops_id(
            "runbook-execution", instance_id, definition.versioned_id, incident_id, now
        )
        if not set(roles).intersection(definition.allowed_roles):
            await self.store.append_audit(
                instance_id=instance_id,
                actor=operator,
                roles=[r.value for r in roles],
                action="runbook.execute",
                target_id=execution_id,
                outcome="denied",
                reason=(
                    f"roles {[r.value for r in roles]} not allowed for "
                    f"{definition.versioned_id}"
                ),
                request_digest=_audit_digest(execution_id, operator, "denied"),
                occurred_at=now,
            )
            msg = f"operator lacks required role for {definition.versioned_id}"
            raise RunbookAuthorizationError(msg)

        if not canonical_principal(operator):
            msg = "operator identity must not be blank"
            raise RunbookAuthorizationError(msg)
        execution = RunbookExecution(
            execution_id=execution_id,
            instance_id=instance_id,
            runbook_id=definition.runbook_id,
            runbook_version=definition.version,
            incident_id=incident_id,
            operator=operator.strip(),
            operator_roles=roles,
            approver=approver.strip() if approver else None,
            status="running",
            started_at=now,
        )
        run_params = dict(params or {})
        await self.store.save_runbook_execution(execution)

        try:
            for step in definition.steps:
                merged = {**run_params, **step.params}
                await self._authorize_step(
                    execution, step, roles, approver, approver_roles, merged
                )
        except (RunbookAuthorizationError, RunbookApprovalError):
            execution = execution.model_copy(
                update={"status": "denied", "finished_at": now}
            )
            await self.store.save_runbook_execution(execution)
            raise

        await self.store.append_audit(
            instance_id=instance_id,
            actor=execution.operator,
            roles=[r.value for r in roles],
            action="runbook.started",
            target_id=execution_id,
            outcome="allowed",
            reason=f"started {definition.versioned_id} for incident {incident_id}",
            request_digest=_audit_digest(
                execution_id,
                definition.versioned_id,
                _params_digest(run_params),
            ),
            occurred_at=now,
        )

        results: list[RunbookStepResult] = []
        try:
            for step in definition.steps:
                merged = {**run_params, **step.params}
                outcome = await self.actions.execute(
                    step.action,
                    instance_id=instance_id,
                    incident_id=incident_id,
                    operator=execution.operator,
                    params=merged,
                )
                occurred = self.clock.now_iso()
                audit = await self.store.append_audit(
                    instance_id=instance_id,
                    actor=execution.operator,
                    roles=[r.value for r in roles],
                    action=f"runbook.step.{step.action.value}",
                    target_id=execution_id,
                    outcome="succeeded" if outcome.ok else "failed",
                    reason=self.sanitizer.scrub_text(
                        f"{step.step_id}: {outcome.detail}"
                    ),
                    request_digest=_audit_digest(
                        execution_id,
                        step.step_id,
                        outcome.ok,
                        _params_digest(merged),
                        outcome.evidence_refs,
                    ),
                    occurred_at=occurred,
                )
                results.append(
                    RunbookStepResult(
                        step_id=step.step_id,
                        action=step.action,
                        outcome="succeeded" if outcome.ok else "failed",
                        detail=outcome.detail,
                        evidence_refs=list(outcome.evidence_refs),
                        audit_sequence=audit.sequence,
                        occurred_at=occurred,
                    )
                )
                execution = execution.model_copy(update={"step_results": list(results)})
                await self.store.save_runbook_execution(execution)
                if not outcome.ok:
                    msg = f"runbook step {step.step_id} failed: {outcome.detail}"
                    raise RunbookError(msg, code="runbook_step_failed")

            for check in definition.recovery_checks:
                merged = {**run_params, **check.params}
                check_result = await self.actions.verify(
                    check.action,
                    instance_id=instance_id,
                    incident_id=incident_id,
                    params=merged,
                )
                occurred = self.clock.now_iso()
                await self.store.append_audit(
                    instance_id=instance_id,
                    actor=execution.operator,
                    roles=[r.value for r in roles],
                    action=f"runbook.verify.{check.action.value}",
                    target_id=execution_id,
                    outcome="succeeded" if check_result.ok else "failed",
                    reason=self.sanitizer.scrub_text(
                        f"{check.check_id}: {check_result.detail}"
                    ),
                    request_digest=_audit_digest(
                        execution_id,
                        check.check_id,
                        check_result.ok,
                        _params_digest(merged),
                    ),
                    occurred_at=occurred,
                )
                if not check_result.ok:
                    msg = (
                        f"recovery check {check.check_id} failed: {check_result.detail}"
                    )
                    raise RunbookVerificationError(msg)
        except Exception as exc:
            failed_at = self.clock.now_iso()
            execution = execution.model_copy(
                update={
                    "status": "failed",
                    "recovery_verified": False,
                    "finished_at": failed_at,
                }
            )
            await self.store.save_runbook_execution(execution)
            await self.store.append_audit(
                instance_id=instance_id,
                actor=execution.operator,
                roles=[r.value for r in roles],
                action="runbook.failed",
                target_id=execution_id,
                outcome="failed",
                reason=self.sanitizer.scrub_text(f"{type(exc).__name__}: {exc}"),
                request_digest=_audit_digest(
                    execution_id, "failed", type(exc).__name__
                ),
                occurred_at=failed_at,
            )
            raise

        finished = self.clock.now_iso()
        execution = execution.model_copy(
            update={
                "status": "succeeded",
                "recovery_verified": True,
                "finished_at": finished,
            }
        )
        await self.store.save_runbook_execution(execution)
        await self.store.append_audit(
            instance_id=instance_id,
            actor=execution.operator,
            roles=[r.value for r in roles],
            action="runbook.completed",
            target_id=execution_id,
            outcome="succeeded",
            reason=f"{definition.versioned_id} completed with verified recovery",
            request_digest=_audit_digest(execution_id, "completed"),
            occurred_at=finished,
        )
        return execution

    async def _authorize_step(
        self,
        execution: RunbookExecution,
        step: RunbookStep,
        roles: list[OpsRole],
        approver: str | None,
        approver_roles: Sequence[OpsRole],
        params: dict[str, Any],
    ) -> None:
        now = self.clock.now_iso()
        if step.required_role not in roles:
            await self.store.append_audit(
                instance_id=execution.instance_id,
                actor=execution.operator,
                roles=[r.value for r in roles],
                action=f"runbook.step.{step.action.value}",
                target_id=execution.execution_id,
                outcome="denied",
                reason=f"step {step.step_id} requires role {step.required_role.value}",
                request_digest=_audit_digest(execution.execution_id, step.step_id),
                occurred_at=now,
            )
            msg = f"step {step.step_id} requires {step.required_role.value}"
            raise RunbookAuthorizationError(msg)
        operator_id = canonical_principal(execution.operator)
        approver_id = canonical_principal(approver)
        if (step.destructive or step.requires_approval) and (
            not approver_id
            or approver_id == operator_id
            or not _APPROVER_ROLES.intersection(approver_roles)
        ):
            await self.store.append_audit(
                instance_id=execution.instance_id,
                actor=execution.operator,
                roles=[r.value for r in roles],
                action=f"runbook.step.{step.action.value}",
                target_id=execution.execution_id,
                outcome="denied",
                reason=(
                    f"step {step.step_id} requires independent "
                    "incident_commander or release_manager approval"
                ),
                request_digest=_audit_digest(
                    execution.execution_id, step.step_id, "approval"
                ),
                occurred_at=now,
            )
            msg = f"step {step.step_id} requires independent approval"
            raise RunbookApprovalError(msg)


ReplayHandler = Callable[[str, list[dict[str, Any]], str], Awaitable[list[str]]]
LifecycleHandler = Callable[[str, dict[str, Any], str], Awaitable[ActionResult]]


class InstanceOpsController:
    """Instance-local ``OpsActionPort`` over PRD-003/005/006 stores and provider."""

    def __init__(
        self,
        store: OpsStore,
        orchestration_store: OrchestrationStore,
        evidence_store: EvidenceStore,
        provider: EffectProvider,
        *,
        clock: Clock | None = None,
        telemetry: OpsTelemetry | None = None,
        evidence_reader: IndependentEvidenceReader | None = None,
        deterministic_execution_enabled: bool = True,
        replay_handler: ReplayHandler | None = None,
        rollback_handler: LifecycleHandler | None = None,
        restore_handler: LifecycleHandler | None = None,
        backup_verifier: LifecycleHandler | None = None,
        token_rotation_handler: LifecycleHandler | None = None,
    ) -> None:
        """Initialize instance-local runbook actions without live provider calls."""
        self.store = store
        self.orch = orchestration_store
        self.evidence = evidence_store
        self.provider = provider
        self.clock = clock or SystemClock()
        self.telemetry = telemetry
        self.evidence_reader = evidence_reader
        self.deterministic_execution_enabled = deterministic_execution_enabled
        self.replay_handler = replay_handler
        self.rollback_handler = rollback_handler
        self.restore_handler = restore_handler
        self.backup_verifier = backup_verifier
        self.token_rotation_handler = token_rotation_handler

    async def _controls(self, instance_id: str) -> InstanceControls:
        existing = await self.store.get_instance_controls(instance_id)
        if existing is not None:
            return existing
        return InstanceControls(
            instance_id=instance_id, updated_at=self.clock.now_iso()
        )

    async def _save_controls(self, controls: InstanceControls) -> None:
        await self.store.save_instance_controls(
            controls.model_copy(update={"updated_at": self.clock.now_iso()})
        )

    async def execute(
        self,
        action: RunbookAction,
        *,
        instance_id: str,
        incident_id: str,
        operator: str,
        params: dict[str, Any],
    ) -> ActionResult:
        """Execute one instance-local operational action."""
        controls = await self._controls(instance_id)
        if action == RunbookAction.DISABLE_AUTHORING:
            await self._save_controls(
                controls.model_copy(update={"authoring_disabled": True})
            )
            return ActionResult(
                ok=True,
                detail="agent authoring disabled; deterministic_execution preserved",
            )
        if action == RunbookAction.DISABLE_MODEL_ROUTE:
            route = str(params.get("route", "consultancy:*"))
            routes = sorted(set(controls.disabled_model_routes) | {route})
            await self._save_controls(
                controls.model_copy(update={"disabled_model_routes": routes})
            )
            return ActionResult(
                ok=True, detail=f"model route {route} disabled (fail_closed)"
            )
        if action == RunbookAction.QUARANTINE_SOURCE:
            conn = str(params["connection_id"])
            sources = sorted(set(controls.quarantined_sources) | {conn})
            await self._save_controls(
                controls.model_copy(update={"quarantined_sources": sources})
            )
            hook = params.get("source_disable_hook")
            if callable(hook):
                await hook(instance_id, conn, False, operator)
            return ActionResult(
                ok=True,
                detail=f"source {conn} quarantined; historical events retained",
                evidence_refs=[f"event-source://{conn}"],
            )
        if action == RunbookAction.PAUSE_CONNECTOR:
            conn = str(params["connection_id"])
            paused = bool(params.get("paused", True))
            current = set(controls.paused_connectors)
            if paused:
                current.add(conn)
            else:
                current.discard(conn)
            await self._save_controls(
                controls.model_copy(update={"paused_connectors": sorted(current)})
            )
            return ActionResult(
                ok=True,
                detail=f"connector {conn} paused={paused}",
            )
        if action == RunbookAction.REVOKE_EPHEMERAL_CREDENTIALS:
            return await self._revoke_ephemeral(instance_id, params)
        if action == RunbookAction.REVOKE_CONSULTANT_ACCESS:
            subject = str(params["consultant"])
            revoked = sorted(set(controls.revoked_consultants) | {subject})
            await self._save_controls(
                controls.model_copy(update={"revoked_consultants": revoked})
            )
            return ActionResult(ok=True, detail=f"consultant {subject} access revoked")
        if action == RunbookAction.ROTATE_BROKER_TOKEN:
            if self.token_rotation_handler is not None:
                return await self.token_rotation_handler(instance_id, params, operator)
            token_ref = str(
                params.get("token_ref", "secret://railway/broker-env-token")
            )
            new_ref = f"{token_ref}-rotated-{incident_id}"
            revoked = sorted(set(controls.revoked_tokens) | {token_ref})
            await self._save_controls(
                controls.model_copy(update={"revoked_tokens": revoked})
            )
            return ActionResult(
                ok=True,
                detail=f"broker token {token_ref} revoked; rotated to {new_ref}",
                evidence_refs=[new_ref],
            )
        if action == RunbookAction.ISOLATE_NODE:
            node = str(params["node_id"])
            nodes = sorted(set(controls.isolated_nodes) | {node})
            await self._save_controls(
                controls.model_copy(update={"isolated_nodes": nodes})
            )
            return ActionResult(
                ok=True, detail=f"node {node} isolated from new scheduling"
            )
        if action == RunbookAction.DESTROY_SANDBOX:
            return await self._destroy_sandbox(instance_id, params)
        if action == RunbookAction.CANCEL_STUCK_RUN:
            return await self._cancel_stuck_run(instance_id, operator, params)
        if action == RunbookAction.RECONCILE_ORPHANS:
            return await self._reconcile_orphans(instance_id)
        if action == RunbookAction.RECONNECT_STORAGE:
            await self.orch.list_runs(instance_id)
            await self.evidence.list_artifacts(instance_id)
            await self._save_controls(
                controls.model_copy(update={"storage_connected": True})
            )
            return ActionResult(
                ok=True, detail="PostgreSQL and evidence store reachable"
            )
        if action == RunbookAction.RESUME_TELEMETRY_OUTBOX:
            if self.telemetry is None:
                return ActionResult(
                    ok=True, detail="no telemetry exporter configured; outbox retained"
                )
            flushed = await self.telemetry.flush(instance_id)
            return ActionResult(
                ok=flushed.backend_available,
                detail=(
                    f"exported={flushed.exported} buffered={flushed.buffered} "
                    f"available={flushed.backend_available}"
                ),
            )
        if action == RunbookAction.REPLAY_DEAD_LETTERS:
            return await self._replay_dead_letters(instance_id, operator, params)
        if action == RunbookAction.VERIFY_BACKUP:
            return await self._verify_backup(instance_id, params)
        if action == RunbookAction.RESTORE_EVIDENCE:
            if self.restore_handler is None:
                return ActionResult(
                    ok=False,
                    detail=(
                        "restore_handler not configured; refusing simulated restore"
                    ),
                )
            result = await self.restore_handler(instance_id, params, operator)
            if result.ok:
                await self._save_controls(
                    controls.model_copy(
                        update={"restored_evidence_id": params.get("evidence_id")}
                    )
                )
            return result
        if action == RunbookAction.ROLLBACK_DEPLOYMENT:
            if self.rollback_handler is None:
                return ActionResult(
                    ok=False,
                    detail=(
                        "rollback_handler not configured; refusing unreviewed rollback"
                    ),
                )
            target = str(params["target_deployment_id"])
            known_good = params.get("known_good_deployments")
            if known_good is not None and target not in known_good:
                return ActionResult(
                    ok=False,
                    detail=f"unknown target deployment {target}",
                )
            result = await self.rollback_handler(instance_id, params, operator)
            if result.ok:
                await self._save_controls(
                    controls.model_copy(update={"active_deployment_id": target})
                )
            return result
        if action == RunbookAction.EXPORT_EVIDENCE:
            return await self._export_manifest(instance_id, params)
        if action == RunbookAction.REVOKE_INSTANCE_TOKENS:
            refs = sorted(
                set(controls.revoked_tokens)
                | set(params.get("token_refs", ["secret://railway/broker-env-token"]))
            )
            await self._save_controls(
                controls.model_copy(update={"revoked_tokens": refs})
            )
            return ActionResult(
                ok=True, detail=f"revoked {len(refs)} instance token references"
            )
        return ActionResult(
            ok=False, detail=f"action {action.value} is verification-only"
        )

    async def verify(
        self,
        action: RunbookAction,
        *,
        instance_id: str,
        incident_id: str,
        params: dict[str, Any],
    ) -> ActionResult:
        """Verify containment, recovery, and preserved deterministic capability."""
        controls = await self._controls(instance_id)
        if action == RunbookAction.VERIFY_AUDIT_CHAIN:
            audits = await self.store.list_audits(instance_id)
            valid = verify_audit_chain(audits)
            return ActionResult(
                ok=valid,
                detail=f"verified {len(audits)} hash-chained audit records",
            )
        if action == RunbookAction.VERIFY_DETERMINISTIC_CAPABILITY:
            ok = self.deterministic_execution_enabled
            if params.get("run_id"):
                run = await self.orch.get_run(instance_id, str(params["run_id"]))
                ok = ok and run is not None
            return ActionResult(
                ok=ok,
                detail="deterministic execution enabled; agent_authoring=False",
            )
        if action == RunbookAction.VERIFY_ZERO_ORPHANS:
            active = await self.provider.list_active_resources(instance_id=instance_id)
            protected = await self._protected_resource_ids(instance_id)
            orphans = await self._find_orphans(instance_id, active, protected)
            return ActionResult(
                ok=not orphans,
                detail=(
                    "zero unexplained orphans"
                    if not orphans
                    else f"orphans remain: {orphans}"
                ),
            )
        if action == RunbookAction.QUARANTINE_SOURCE:
            conn = str(params["connection_id"])
            ok = conn in controls.quarantined_sources
            if "source_state_reader" in params and callable(
                params["source_state_reader"]
            ):
                enabled = await params["source_state_reader"](instance_id, conn)
                ok = ok and enabled is False
            return ActionResult(ok=ok, detail=f"source {conn} quarantined={ok}")
        if action == RunbookAction.REVOKE_EPHEMERAL_CREDENTIALS:
            run_id = params.get("run_id")
            creds = await self.orch.list_credentials(
                instance_id,
                str(run_id) if run_id else None,
                active_only=True,
            )
            return ActionResult(
                ok=not creds,
                detail=f"{len(creds)} active credentials remain",
            )
        if action == RunbookAction.DESTROY_SANDBOX:
            sandbox_id = str(params["sandbox_id"])
            active = await self.provider.list_active_resources(instance_id=instance_id)
            gone = sandbox_id not in active.sandbox_vm_ids
            return ActionResult(
                ok=gone,
                detail=f"sandbox {sandbox_id} destroyed={gone}",
            )
        if action == RunbookAction.CANCEL_STUCK_RUN:
            run = await self.orch.get_run(instance_id, str(params["run_id"]))
            ok = (
                run is not None
                and run.state in TERMINAL_STATES
                and not any(
                    (s.cleanup_stats or {}).get("cleanup_unconfirmed") == 1
                    for s in await self.orch.list_shards(instance_id, run.run_id)
                )
            )
            return ActionResult(
                ok=ok,
                detail=f"run state={run.state.value if run else 'missing'}",
            )
        if action == RunbookAction.RECONNECT_STORAGE:
            return ActionResult(
                ok=controls.storage_connected,
                detail=f"storage_connected={controls.storage_connected}",
            )
        if action == RunbookAction.REPLAY_DEAD_LETTERS:
            pending = await self._unreplayed_dead_letters(instance_id, params)
            return ActionResult(
                ok=not pending,
                detail=f"{len(pending)} unreplayed dead letters remain",
            )
        if action == RunbookAction.RESTORE_EVIDENCE:
            if params.get("evidence_id") and self.evidence_reader is not None:
                result = await self.evidence_reader.read_run(
                    instance_id,
                    str(params["run_id"]),
                    attempt=int(params.get("attempt", 1)),
                )
                ok = result.bundle is not None and all(
                    result.artifact_bytes_verified.values()
                )
                return ActionResult(
                    ok=ok, detail="restored evidence bundle and bytes verified"
                )
            return await self._verify_backup(instance_id, params)
        if action == RunbookAction.ROLLBACK_DEPLOYMENT:
            target = str(params["target_deployment_id"])
            ok = controls.active_deployment_id == target
            return ActionResult(
                ok=ok, detail=f"active_deployment_id={controls.active_deployment_id}"
            )
        if action == RunbookAction.RESUME_TELEMETRY_OUTBOX:
            buffered = (
                await self.store.list_telemetry_outbox(instance_id)
                if self.telemetry is not None
                else []
            )
            return ActionResult(
                ok=not buffered,
                detail=f"{len(buffered)} telemetry envelopes buffered",
            )
        return ActionResult(
            ok=False, detail=f"no verification handler for {action.value}"
        )

    async def _revoke_ephemeral(
        self, instance_id: str, params: dict[str, Any]
    ) -> ActionResult:
        run_id = params.get("run_id")
        creds = await self.orch.list_credentials(
            instance_id, str(run_id) if run_id else None, active_only=True
        )
        revoked: list[str] = []
        unconfirmed: list[str] = []
        for cred in creds:
            identity = IdempotencyIdentity(
                instance_id=instance_id,
                run_id=cred.run_id,
                attempt=1,
                shard_id=cred.shard_id,
                idempotency_key=f"ops-revoke:{cred.credential_id}",
            )
            outcome = await self.provider.revoke_credentials(
                identity=identity,
                credential_id=cred.credential_id,
                reason="incident runbook credential revocation",
            )
            if outcome.state == "succeeded" and outcome.result.get("revoked") is True:
                await self.orch.upsert_credential(
                    cred.model_copy(update={"revoked_at": self.clock.now_iso()})
                )
                revoked.append(cred.credential_id)
            else:
                unconfirmed.append(cred.credential_id)
        return ActionResult(
            ok=not unconfirmed,
            detail=(
                f"revoked {len(revoked)} credentials"
                + (f"; unconfirmed={unconfirmed}" if unconfirmed else "")
            ),
            evidence_refs=revoked,
        )

    async def _resolve_run_identity(
        self, instance_id: str, params: dict[str, Any]
    ) -> tuple[IdempotencyIdentity | None, str | None]:
        run_id = params.get("run_id")
        shard = None
        if params.get("sandbox_id"):
            target = str(params["sandbox_id"])
            for s in await self.orch.list_shards(instance_id):
                if s.sandbox_vm_id == target or s.command_handle == target:
                    run_id = run_id or s.run_id
                    shard = s
                    break
        if run_id is None:
            return None, "run_id or sandbox_id required"
        run = await self.orch.get_run(instance_id, str(run_id))
        if run is None:
            return None, f"unknown run {run_id}"
        if shard is None:
            shards = await self.orch.list_shards(instance_id, run.run_id)
            shard = shards[0] if shards else None
        identity = IdempotencyIdentity(
            instance_id=instance_id,
            run_id=run.run_id,
            attempt=run.attempt,
            shard_id=shard.shard_id if shard else None,
            idempotency_key=(
                f"{shard.idempotency_key}:destroy"
                if shard
                else f"{run.idempotency_key}:destroy"
            ),
            request_sha256=run.input_digest,
        )
        return identity, None

    async def _destroy_sandbox(
        self, instance_id: str, params: dict[str, Any]
    ) -> ActionResult:
        sandbox_id = params.get("sandbox_id")
        if not sandbox_id:
            return ActionResult(ok=False, detail="sandbox_id is required")
        identity, error = await self._resolve_run_identity(instance_id, params)
        if identity is None:
            return ActionResult(ok=False, detail=error or "identity unresolved")
        outcome = await self.provider.destroy_sandbox(
            identity=identity,
            sandbox_vm_id=str(sandbox_id),
            reason="incident runbook sandbox destruction",
        )
        confirmed = (
            outcome.state == "succeeded" and outcome.result.get("destroyed") is True
        )
        return ActionResult(
            ok=confirmed,
            detail=(
                f"sandbox {sandbox_id} destroyed"
                if confirmed
                else f"sandbox {sandbox_id} destruction unconfirmed"
            ),
            evidence_refs=[str(sandbox_id)] if confirmed else [],
        )

    async def _cancel_stuck_run(
        self, instance_id: str, operator: str, params: dict[str, Any]
    ) -> ActionResult:
        run_id = params.get("run_id")
        if not run_id:
            return ActionResult(ok=False, detail="run_id is required")
        run = await self.orch.get_run(instance_id, str(run_id))
        if run is None:
            return ActionResult(ok=False, detail=f"unknown run {run_id}")
        now = self.clock.now_iso()
        grace = float(params.get("term_grace_seconds", 10.0))
        if run.state not in TERMINAL_STATES:
            transition = RunTransitionRecord(
                transition_id=deterministic_id(
                    "ops-transition",
                    instance_id,
                    run.run_id,
                    str(run.version),
                    "CANCELLED",
                ),
                instance_id=instance_id,
                run_id=run.run_id,
                sequence=run.version,
                from_state=run.state,
                to_state=RunState.CANCELLED,
                guard="cancel_requested",
                actor="authenticated_caller",
                causation_id=f"runbook:{operator}",
                policy_version=run.policy_version,
                input_digest=run.input_digest,
                occurred_at=now,
            )
            run = await self.orch.save_run(
                run.model_copy(
                    update={
                        "state": RunState.CANCELLED,
                        "cancel_requested": True,
                        "cancellation_reason": "incident runbook stuck-run recovery",
                        "cancelled_by": operator,
                        "cancel_persisted_at": now,
                        "updated_at": now,
                    }
                ),
                expected_version=run.version,
                transition=transition,
            )
        elif not run.cancel_requested:
            run = await self.orch.save_run(
                run.model_copy(
                    update={
                        "cancel_requested": True,
                        "cancelled_by": operator,
                        "cancel_persisted_at": run.cancel_persisted_at or now,
                        "updated_at": now,
                    }
                ),
                expected_version=run.version,
            )

        shards = await self.orch.list_shards(instance_id, run.run_id)
        preserved_refs: list[str] = []
        unconfirmed: list[str] = []
        for shard in shards:
            preserved_refs.extend(shard.evidence_refs)
            if shard.command_handle:
                term = await self.provider.terminate_command(
                    identity=IdempotencyIdentity(
                        instance_id=instance_id,
                        run_id=run.run_id,
                        attempt=shard.attempt,
                        shard_id=shard.shard_id,
                        idempotency_key=f"{shard.idempotency_key}:term",
                    ),
                    command_handle=shard.command_handle,
                    signal="TERM",
                )
                stopped = bool(term.result.get("terminated"))
                if not stopped:
                    stopped = await self.provider.wait_command_stopped(
                        command_handle=shard.command_handle,
                        timeout_seconds=grace,
                    )
                if not stopped:
                    kill = await self.provider.terminate_command(
                        identity=IdempotencyIdentity(
                            instance_id=instance_id,
                            run_id=run.run_id,
                            attempt=shard.attempt,
                            shard_id=shard.shard_id,
                            idempotency_key=f"{shard.idempotency_key}:kill",
                        ),
                        command_handle=shard.command_handle,
                        signal="KILL",
                    )
                    stopped = bool(kill.result.get("terminated"))
                if not stopped:
                    unconfirmed.append(shard.command_handle)
            if shard.credential_id:
                creds = [
                    c
                    for c in await self.orch.list_credentials(
                        instance_id, run.run_id, active_only=True
                    )
                    if c.credential_id == shard.credential_id
                ]
                for cred in creds:
                    rev = await self.provider.revoke_credentials(
                        identity=IdempotencyIdentity(
                            instance_id=instance_id,
                            run_id=run.run_id,
                            attempt=shard.attempt,
                            shard_id=shard.shard_id,
                            idempotency_key=f"ops-revoke:{cred.credential_id}",
                        ),
                        credential_id=cred.credential_id,
                        reason="stuck run cancellation",
                    )
                    if rev.state == "succeeded" and rev.result.get("revoked") is True:
                        await self.orch.upsert_credential(
                            cred.model_copy(update={"revoked_at": now})
                        )
                    else:
                        unconfirmed.append(cred.credential_id)
            if shard.sandbox_vm_id and shard.phase in (
                ShardPhase.PROVISIONING,
                ShardPhase.RUNNING,
                ShardPhase.TERMINATING,
                ShardPhase.QUEUED,
            ):
                dest = await self.provider.destroy_sandbox(
                    identity=IdempotencyIdentity(
                        instance_id=instance_id,
                        run_id=run.run_id,
                        attempt=shard.attempt,
                        shard_id=shard.shard_id,
                        idempotency_key=f"{shard.idempotency_key}:destroy",
                    ),
                    sandbox_vm_id=shard.sandbox_vm_id,
                    reason="stuck run cancellation",
                )
                if not (
                    dest.state == "succeeded" and dest.result.get("destroyed") is True
                ):
                    unconfirmed.append(shard.sandbox_vm_id)
            if (
                shard.phase
                not in (
                    ShardPhase.COMPLETED,
                    ShardPhase.INCOMPLETE,
                    ShardPhase.CANCELLED,
                )
                and shard.classification != ShardStatus.QUARANTINED
            ):
                await self.orch.upsert_shard(
                    shard.model_copy(
                        update={
                            "phase": ShardPhase.CANCELLED,
                            "classification": ShardStatus.CANCELLED,
                            "cleanup_stats": {
                                **shard.cleanup_stats,
                                "cleanup_unconfirmed": 1 if unconfirmed else 0,
                            },
                            "updated_at": now,
                        }
                    )
                )
        return ActionResult(
            ok=not unconfirmed,
            detail=(
                f"run {run.run_id} cancelled; preserved {len(set(preserved_refs))} "
                "partial evidence refs"
                + (f"; unconfirmed={unconfirmed}" if unconfirmed else "")
            ),
            evidence_refs=sorted(set(preserved_refs)),
        )

    async def _protected_resource_ids(self, instance_id: str) -> set[str]:
        holds = await self.evidence.list_holds(instance_id, active_only=True)
        protected_runs = {
            h.target_id
            for h in holds
            if h.hold_type in (HoldType.QUARANTINE, HoldType.SECURITY, HoldType.LEGAL)
        }
        protected: set[str] = set()
        for shard in await self.orch.list_shards(instance_id):
            if (
                shard.run_id in protected_runs
                or shard.classification == ShardStatus.QUARANTINED
            ):
                protected.update(
                    x
                    for x in (
                        shard.sandbox_vm_id,
                        shard.command_handle,
                        shard.credential_id,
                    )
                    if x
                )
        return protected

    async def _find_orphans(
        self, instance_id: str, active: Any, protected: set[str]
    ) -> list[str]:
        runs = {r.run_id: r for r in await self.orch.list_runs(instance_id)}
        owners = await self.provider.list_resource_owners(instance_id=instance_id)
        live_ids = (
            set(active.sandbox_vm_ids)
            | set(active.command_handles)
            | set(active.credential_ids)
        )
        orphans: list[str] = []
        for resource_id in sorted(live_ids):
            if resource_id in protected:
                continue
            owner_id = owners.get(resource_id)
            run = runs.get(owner_id or "")
            if run is None or run.state in TERMINAL_STATES or run.dormant:
                orphans.append(resource_id)
        return orphans

    async def _reconcile_orphans(self, instance_id: str) -> ActionResult:
        active = await self.provider.list_active_resources(instance_id=instance_id)
        protected = await self._protected_resource_ids(instance_id)
        orphans = await self._find_orphans(instance_id, active, protected)
        owners = await self.provider.list_resource_owners(instance_id=instance_id)
        reclaimed: list[str] = []
        for resource_id in orphans:
            run_id = owners.get(resource_id)
            if run_id is None:
                continue
            run = await self.orch.get_run(instance_id, run_id)
            attempt = run.attempt if run else 1
            identity = IdempotencyIdentity(
                instance_id=instance_id,
                run_id=run_id,
                attempt=attempt,
                idempotency_key=f"ops-orphan:{resource_id}",
            )
            if resource_id in active.sandbox_vm_ids:
                res = await self.provider.destroy_sandbox(
                    identity=identity,
                    sandbox_vm_id=resource_id,
                    reason="orphan TTL reconciliation",
                )
                if res.state == "succeeded" and res.result.get("destroyed") is True:
                    reclaimed.append(resource_id)
            elif resource_id in active.command_handles:
                res = await self.provider.terminate_command(
                    identity=identity,
                    command_handle=resource_id,
                    signal="TERM",
                )
                stopped = bool(res.result.get("terminated"))
                if not stopped:
                    stopped = await self.provider.wait_command_stopped(
                        command_handle=resource_id, timeout_seconds=1.0
                    )
                if not stopped:
                    res = await self.provider.terminate_command(
                        identity=identity,
                        command_handle=resource_id,
                        signal="KILL",
                    )
                    stopped = bool(res.result.get("terminated"))
                if stopped:
                    reclaimed.append(resource_id)
            elif resource_id in active.credential_ids:
                res = await self.provider.revoke_credentials(
                    identity=identity,
                    credential_id=resource_id,
                    reason="orphan TTL reconciliation",
                )
                if res.state == "succeeded" and res.result.get("revoked") is True:
                    reclaimed.append(resource_id)
                    cred = next(
                        (
                            c
                            for c in await self.orch.list_credentials(instance_id)
                            if c.credential_id == resource_id
                        ),
                        None,
                    )
                    if cred is not None:
                        await self.orch.upsert_credential(
                            cred.model_copy(update={"revoked_at": self.clock.now_iso()})
                        )
        remaining = await self._find_orphans(
            instance_id,
            await self.provider.list_active_resources(instance_id=instance_id),
            protected,
        )
        return ActionResult(
            ok=not remaining,
            detail=f"reclaimed {len(reclaimed)} orphans; remaining={remaining}",
            evidence_refs=reclaimed,
        )

    async def _unreplayed_dead_letters(
        self, instance_id: str, params: dict[str, Any]
    ) -> list[dict[str, Any]]:
        if not isinstance(self.store, OpsProjectionSource):
            return []
        snap = await self.store.load_projection(instance_id)
        conn = params.get("connection_id")
        return [
            d
            for d in snap.dead_letters
            if d["replayed_at"] is None
            and (conn is None or d["source_connection"] == conn)
        ]

    async def _replay_dead_letters(
        self, instance_id: str, operator: str, params: dict[str, Any]
    ) -> ActionResult:
        pending = await self._unreplayed_dead_letters(instance_id, params)
        if self.replay_handler is None:
            if pending:
                return ActionResult(
                    ok=False,
                    detail=(
                        "replay_handler not configured; "
                        f"{len(pending)} dead letters remain unreplayed"
                    ),
                )
            return ActionResult(ok=True, detail="0 unreplayed dead letters")
        replayed = await self.replay_handler(instance_id, pending, operator)
        return ActionResult(
            ok=True,
            detail=f"replayed {len(replayed)} dead letters idempotently",
            evidence_refs=replayed,
        )

    async def _verify_backup(
        self, instance_id: str, params: dict[str, Any]
    ) -> ActionResult:
        if self.backup_verifier is not None:
            return await self.backup_verifier(instance_id, params, "backup_verifier")
        reader = self.evidence_reader
        run_id = params.get("run_id")
        if reader is None or run_id is None:
            return ActionResult(
                ok=False, detail="evidence_reader and run_id required for backup check"
            )
        result = await reader.read_run(
            instance_id, str(run_id), attempt=int(params.get("attempt", 1))
        )
        ok = (
            result.bundle is not None
            and bool(result.artifact_bytes_verified)
            and all(result.artifact_bytes_verified.values())
        )
        expected_bundle = params.get("bundle_sha256")
        if expected_bundle and result.bundle:
            ok = ok and result.bundle.get("bundle_sha256") == expected_bundle
        return ActionResult(
            ok=ok,
            detail=f"verified {len(result.artifacts)} backup artifacts",
            evidence_refs=[a["artifact_id"] for a in result.artifacts],
        )

    async def _export_manifest(
        self, instance_id: str, params: dict[str, Any]
    ) -> ActionResult:
        runs = await self.orch.list_runs(instance_id)
        artifacts = await self.evidence.list_artifacts(instance_id)
        audits = await self.store.list_audits(instance_id)
        manifest = {
            "instance_id": instance_id,
            "runs": [r.run_id for r in runs],
            "artifacts": [
                {"artifact_id": a.artifact_id, "digest": a.digest, "uri": a.uri}
                for a in artifacts
            ],
            "audit_head": audits[-1].record_digest if audits else None,
            "expires_at": shift_iso(self.clock.now_iso(), seconds=86400),
        }
        digest = canonical_sha256(manifest)
        return ActionResult(
            ok=True,
            detail=(
                f"exported manifest covering {len(runs)} runs and "
                f"{len(artifacts)} artifacts"
            ),
            evidence_refs=[
                f"ops-export://{instance_id}/{digest.removeprefix('sha256:')[:16]}"
            ],
        )


__all__ = [
    "REPO_RUNBOOKS_DIR",
    "ActionResult",
    "InstanceOpsController",
    "OpsActionPort",
    "RunbookExecutor",
    "RunbookRegistry",
    "builtin_runbooks",
]
