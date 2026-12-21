"""Actionable operational and review views for PRD-011."""

from __future__ import annotations

from qaas.consultant.models import (
    BudgetSnapshot,
    CheckpointEntry,
    DeadLetterEntry,
    EvidenceGap,
    KnowledgeCandidate,
    LaunchState,
    OperationalRun,
    OperationalView,
    QueueItemKind,
)
from qaas.evidence.specs import new_id, utc_now


def build_operational_view(state: LaunchState) -> OperationalView:
    """Build a synthetic but actionable operational view for the instance."""
    return OperationalView(
        instance_id=state.context.instance_id,
        runs=_build_runs(state),
        evidence_gaps=_build_evidence_gaps(state),
        dead_letters=_build_dead_letters(state),
        checkpoints=_build_checkpoints(state),
        knowledge_candidates=_build_knowledge_candidates(state),
        proposals=[i for i in state.queue.items if i.kind == QueueItemKind.PROPOSAL],
        budgets=_build_budgets(state),
    )


def _build_runs(state: LaunchState) -> list[OperationalRun]:
    runs: list[OperationalRun] = []
    for case in state.smoke_history[-1].cases if state.smoke_history else []:
        runs.append(
            OperationalRun(
                run_id=new_id(),
                status="passed" if case.passed else "failed",
                task_type=f"smoke:{case.case_id}",
                evidence_refs=case.evidence,
            )
        )
    return runs


def _build_evidence_gaps(state: LaunchState) -> list[EvidenceGap]:
    gaps: list[EvidenceGap] = []
    if not state.smoke_history or state.smoke_history[-1].overall != "passed":
        gaps.append(
            EvidenceGap(
                gap_id=new_id(),
                run_id="smoke-pack",
                requirement="signed event verification evidence",
                severity="blocking",
            )
        )
    for step in state.steps.values():
        if step.status == "completed" and not step.evidence:
            gaps.append(
                EvidenceGap(
                    gap_id=new_id(),
                    requirement=f"{step.step.value} evidence",
                    severity="warning",
                )
            )
    return gaps


def _build_dead_letters(state: LaunchState) -> list[DeadLetterEntry]:
    letters: list[DeadLetterEntry] = []
    for conn in state.connectors.values():
        if conn.checkpoint_id is None:
            letters.append(
                DeadLetterEntry(
                    dead_letter_id=new_id(),
                    source_connection=conn.connection_id,
                    reason_code="missing_initial_checkpoint",
                    retryable=True,
                )
            )
    return letters


def _build_checkpoints(state: LaunchState) -> list[CheckpointEntry]:
    now = utc_now().isoformat()
    return [
        CheckpointEntry(
            connection_id=conn.connection_id,
            cursor=conn.checkpoint_id or "uninitialised",
            stale=conn.checkpoint_id is None,
            updated_at=now,
        )
        for conn in state.connectors.values()
    ]


def _build_knowledge_candidates(state: LaunchState) -> list[KnowledgeCandidate]:
    return [
        KnowledgeCandidate(
            candidate_id=new_id(),
            source_connection=conn.connection_id,
            summary=f"uncatalogued events from {conn.source_kind}",
            approved=None,
        )
        for conn in state.connectors.values()
    ]


def _build_budgets(state: LaunchState) -> list[BudgetSnapshot]:
    total_budget = sum(p.budget_usd for p in state.profiles.values())
    return [
        BudgetSnapshot(
            category="consultant_review",
            budget_usd=float(state.queue.reviewer_capacity) * 100.0,
            spent_usd=float(state.queue.active_reviewer_count) * 100.0,
        ),
        BudgetSnapshot(
            category="qe_profiles",
            budget_usd=total_budget,
            spent_usd=0.0,
        ),
    ]
