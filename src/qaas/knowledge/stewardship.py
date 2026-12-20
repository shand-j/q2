"""Fail-closed RBAC and stewardship policy for PRD-007 (``FR-007-05``, ``INV-012``)."""

from __future__ import annotations

from dataclasses import dataclass, field

from qaas.contracts.models import KnowledgeRecord
from qaas.knowledge.errors import (
    CrossInstanceKnowledgeError,
    KnowledgeAuthorizationError,
)
from qaas.knowledge.models import (
    InstructionTrust,
    KnowledgeKind,
    VerificationState,
)
from qaas.orchestration.api import CallerContext

STEWARD_ROLES = frozenset({"knowledge_steward", "client_owner"})
AGENT_WRITER_ROLES = frozenset(
    {"agent", "ingestion_worker", "knowledge_ingester", "sandbox_runner"}
)
CONSULTANT_WRITER_ROLES = frozenset(
    {"consultant", "human_reviewer", "consultant_launcher"}
)
CANDIDATE_WRITER_ROLES = AGENT_WRITER_ROLES | CONSULTANT_WRITER_ROLES | STEWARD_ROLES
READER_ROLES = CANDIDATE_WRITER_ROLES | frozenset({"viewer", "policy_service"})
EXPORT_ROLES = STEWARD_ROLES | frozenset({"consultant", "human_reviewer"})

AGENT_MAX_CONFIDENCE = 0.5
ALLOWED_CANDIDATE_RETENTIONS = frozenset({"30d", "90d", "180d", "365d"})


@dataclass(frozen=True)
class WriteDecision:
    """Authorized write classification and whether the prior version is superseded."""

    action: str
    supersede_previous: bool
    audit_reasons: tuple[str, ...] = field(default_factory=tuple)


def has_any_role(caller: CallerContext, roles: frozenset[str]) -> bool:
    """Return True when the caller holds at least one role in ``roles``."""
    return any(role in roles for role in caller.roles)


def is_steward(caller: CallerContext) -> bool:
    """Return True for an authorized ``knowledge_steward`` or ``client_owner``."""
    return has_any_role(caller, STEWARD_ROLES)


def primary_role(caller: CallerContext) -> str:
    """Return the highest-privilege role held by the caller for audit attribution."""
    for role in (
        "client_owner",
        "knowledge_steward",
        "consultant",
        "human_reviewer",
        "consultant_launcher",
        "ingestion_worker",
        "knowledge_ingester",
        "agent",
        "viewer",
    ):
        if role in caller.roles:
            return role
    return caller.roles[0] if caller.roles else "unknown"


def require_instance(caller: CallerContext, instance_id: str) -> None:
    """Fail closed with 403 when the caller belongs to another engagement instance."""
    if caller.instance_id != instance_id:
        raise CrossInstanceKnowledgeError()


def require_read(caller: CallerContext, instance_id: str) -> None:
    """Require an authenticated instance-scoped reader role."""
    require_instance(caller, instance_id)
    if not has_any_role(caller, READER_ROLES):
        raise KnowledgeAuthorizationError("caller lacks knowledge read role")


def require_candidate_writer(
    caller: CallerContext, instance_id: str, action: str
) -> None:
    """Require a candidate/observation writer role, failing closed with 403."""
    require_instance(caller, instance_id)
    if not has_any_role(caller, CANDIDATE_WRITER_ROLES):
        raise KnowledgeAuthorizationError(
            f"role {primary_role(caller)!r} is not permitted to perform {action!r}"
        )


def require_steward(caller: CallerContext, instance_id: str, action: str) -> None:
    """Require ``knowledge_steward`` or ``client_owner`` for a privileged action."""
    require_instance(caller, instance_id)
    if not is_steward(caller):
        raise KnowledgeAuthorizationError(
            f"action {action!r} requires knowledge_steward or client_owner role"
        )


def require_exporter(caller: CallerContext, instance_id: str) -> None:
    """Require an instance-scoped steward or consultant role for export/restore."""
    require_instance(caller, instance_id)
    if not has_any_role(caller, EXPORT_ROLES):
        raise KnowledgeAuthorizationError("caller lacks knowledge export role")


def authorize_record_write(
    caller: CallerContext,
    record: KnowledgeRecord,
    *,
    existing: KnowledgeRecord | None,
    instruction_trust: InstructionTrust = InstructionTrust.UNTRUSTED_DATA,
    is_replay: bool = False,
) -> WriteDecision:
    """Authorize a new ``KnowledgeRecord`` version and classify privileged changes.

    Agents and ingestion workers may create ``candidate`` records in
    ``unverified`` state (confidence ``<= 0.5``, untrusted instruction label,
    bounded retention) and immutable observations. Verification, promotion,
    correction of verified rules, confidence elevation, retention changes,
    dispute/expiration, and cross-record supersession require
    ``knowledge_steward`` or ``client_owner`` and otherwise fail closed with 403.
    RBAC is enforced even on idempotent replays (``is_replay=True``).
    """
    require_instance(caller, record.instance_id)
    role = primary_role(caller)
    if is_replay:
        if not is_steward(caller):
            require_candidate_writer(caller, record.instance_id, "replay_record")
            _require_candidate_shape(record, instruction_trust)
        return WriteDecision(action="idempotent_replay", supersede_previous=False)
    if is_steward(caller):
        reasons: list[str] = []
        supersede_previous = False
        if existing is None:
            if record.version != 1:
                msg = f"initial version must be 1, got {record.version}"
                raise KnowledgeAuthorizationError(msg)
            action = (
                "create_candidate"
                if record.knowledge_kind == KnowledgeKind.CANDIDATE.value
                else "write_curated"
            )
            if record.verification_state == VerificationState.VERIFIED.value:
                reasons.append("verify")
        else:
            if record.version != existing.version + 1:
                msg = (
                    f"new version must be {existing.version + 1}, got {record.version}"
                )
                raise KnowledgeAuthorizationError(msg)
            supersede_previous = True
            action = "correct"
            if (
                existing.knowledge_kind == KnowledgeKind.CANDIDATE.value
                and record.verification_state == VerificationState.VERIFIED.value
            ):
                action = "promote"
                reasons.append("promote")
            elif record.verification_state == VerificationState.VERIFIED.value:
                reasons.append("verify")
            if record.confidence > existing.confidence:
                reasons.append("elevate_confidence")
            if record.retention != existing.retention:
                reasons.append("change_retention")
            if (
                existing.verification_state == VerificationState.VERIFIED.value
                and record.verification_state == VerificationState.DISPUTED.value
            ):
                reasons.append("mark_disputed")
            if record.verification_state == VerificationState.EXPIRED.value:
                reasons.append("mark_expired")
        if record.supersedes is not None:
            reasons.append("supersede_verified")
        return WriteDecision(
            action=action,
            supersede_previous=supersede_previous,
            audit_reasons=tuple(dict.fromkeys(reasons)),
        )

    if not has_any_role(caller, CANDIDATE_WRITER_ROLES):
        raise KnowledgeAuthorizationError(
            f"role {role!r} is not permitted to write knowledge records"
        )
    _require_candidate_shape(record, instruction_trust)
    if record.supersedes is not None:
        raise KnowledgeAuthorizationError(
            "cross-record supersession requires knowledge_steward or client_owner"
        )
    if existing is None:
        if record.version != 1:
            raise KnowledgeAuthorizationError("initial candidate version must be 1")
        if record.retention not in ALLOWED_CANDIDATE_RETENTIONS:
            raise KnowledgeAuthorizationError(
                "candidate retention must be one of 30d, 90d, 180d, 365d"
            )
        return WriteDecision(action="create_candidate", supersede_previous=False)

    if record.version != existing.version + 1:
        raise KnowledgeAuthorizationError(
            f"new candidate version must be {existing.version + 1}"
        )
    if record.retention != existing.retention:
        raise KnowledgeAuthorizationError(
            "retention changes require knowledge_steward or client_owner"
        )
    if record.confidence > existing.confidence:
        raise KnowledgeAuthorizationError(
            "confidence elevation requires knowledge_steward or client_owner"
        )
    supersede_previous = existing.verification_state != VerificationState.VERIFIED.value
    action = (
        "supersede_candidate" if supersede_previous else "propose_candidate_revision"
    )
    return WriteDecision(action=action, supersede_previous=supersede_previous)


def _require_candidate_shape(
    record: KnowledgeRecord, instruction_trust: InstructionTrust
) -> None:
    if record.knowledge_kind != KnowledgeKind.CANDIDATE.value:
        raise KnowledgeAuthorizationError(
            "agents and ingestion workers may write only candidate records"
        )
    if record.verification_state != VerificationState.UNVERIFIED.value:
        raise KnowledgeAuthorizationError(
            "agents and ingestion workers cannot verify, dispute, or expire records"
        )
    if record.confidence > AGENT_MAX_CONFIDENCE:
        raise KnowledgeAuthorizationError(
            f"candidate confidence exceeds agent ceiling {AGENT_MAX_CONFIDENCE}"
        )
    if instruction_trust != InstructionTrust.UNTRUSTED_DATA:
        raise KnowledgeAuthorizationError(
            "agents and ingestion workers cannot author trusted instructions"
        )


__all__ = [
    "AGENT_MAX_CONFIDENCE",
    "AGENT_WRITER_ROLES",
    "ALLOWED_CANDIDATE_RETENTIONS",
    "CANDIDATE_WRITER_ROLES",
    "EXPORT_ROLES",
    "READER_ROLES",
    "STEWARD_ROLES",
    "WriteDecision",
    "authorize_record_write",
    "has_any_role",
    "is_steward",
    "primary_role",
    "require_candidate_writer",
    "require_exporter",
    "require_instance",
    "require_read",
    "require_steward",
]
