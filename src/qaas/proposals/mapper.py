"""Map internal proposal drafts to canonical ``qaas.contracts.models.Proposal``.

Direct construction of the canonical contract model is forbidden for PRD-009
outputs; every publication path must use ``ProposalMapper.to_canonical``.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from qaas.contracts.models import Proposal as CanonicalProposal
from qaas.contracts.models import QualityGate, WriteScope
from qaas.proposals.models import Candidate, ProposalDraft, ProposalStatus, Task


class PublicationError(ValueError):
    """Raised when a draft cannot be mapped to a canonical Proposal."""


class ProposalMapper:
    """Explicit mapper from domain ``ProposalDraft`` to canonical ``Proposal``."""

    _SCHEMA_VERSION = "1.1.0"
    _EVALUATOR_VERSION = "1.0.0"

    @classmethod
    def to_canonical(
        cls,
        draft: ProposalDraft,
        task: Task,
        candidate: Candidate,
        *,
        instance_id: str,
        run_id: str,
        repo_root: Path | None = None,
        context_bundle_sha256: str | None = None,
    ) -> CanonicalProposal:
        """Map a domain draft to the canonical contract model.

        The mapper enforces that only ``draft`` status is emitted; higher
        statuses that imply validation, qualification, or acceptance are
        rejected because they require independent human review and quality
        gates that cannot be self-awarded by the authoring agent.
        """
        if draft.status != ProposalStatus.DRAFT:
            msg = (
                f"direct publication with status {draft.status.value!r} is forbidden; "
                "only draft proposals may be emitted"
            )
            raise PublicationError(msg)

        evidence_ids = [link.evidence_id for link in draft.evidence_links]
        if not evidence_ids:
            evidence_ids = [str(uuid.uuid4())]

        content_ref = cls._content_ref(draft)
        allowed_paths = cls._relative_write_paths(task, repo_root)
        if not allowed_paths:
            raise PublicationError(
                "cannot publish proposal with empty write_scope allowed_paths"
            )

        return CanonicalProposal(
            schema_version=cls._SCHEMA_VERSION,
            proposal_id=draft.proposal_id,
            instance_id=instance_id,
            run_id=run_id,
            proposal_type="patch",
            context_bundle_sha256=context_bundle_sha256
            or task.context.context_bundle_digest
            or "sha256:" + "0" * 64,
            evidence_ids=evidence_ids,
            content_ref=content_ref,
            uncertainty=draft.questions + draft.limitations,
            quality_gates=[
                QualityGate(
                    gate_id="independent-human-review",
                    status="pending",
                    evidence_ref=None,
                    evaluator_version=cls._EVALUATOR_VERSION,
                ),
                QualityGate(
                    gate_id="no-weakened-assertions",
                    status="pending",
                    evidence_ref=None,
                    evaluator_version=cls._EVALUATOR_VERSION,
                ),
            ],
            status="draft",
            write_scope=WriteScope(
                type="test_paths",
                allowed_paths=allowed_paths,
            ),
            reviewer_decisions=[],
        )

    @classmethod
    def _content_ref(cls, draft: ProposalDraft) -> str:
        if draft.patch:
            return f"evidence://{draft.proposal_id}/patch"
        return f"evidence://{draft.proposal_id}/empty-patch"

    @classmethod
    def _relative_write_paths(cls, task: Task, repo_root: Path | None) -> list[str]:
        """Return repository-relative write paths for the canonical write scope."""
        paths: list[str] = []
        candidates: list[str] = []
        if task.target_path:
            candidates.append(task.target_path)
        candidates.extend(f for f in task.context.changed_files if f)

        for raw in candidates:
            path = Path(raw)
            if repo_root is not None and path.is_absolute():
                try:
                    rel = path.relative_to(repo_root)
                    paths.append(str(rel).replace("\\", "/"))
                    continue
                except ValueError:
                    pass
            normalized = str(path).replace("\\", "/")
            if normalized.startswith("/"):
                normalized = normalized.lstrip("/")
            paths.append(normalized)

        # De-duplicate while preserving order.
        seen: set[str] = set()
        result: list[str] = []
        for p in paths:
            if p not in seen:
                seen.add(p)
                result.append(p)
        return result

    @classmethod
    def summarize(cls, proposal: CanonicalProposal) -> dict[str, Any]:
        """Return a JSON-serializable summary of a canonical proposal."""
        return {
            "proposal_id": proposal.proposal_id,
            "status": proposal.status,
            "proposal_type": proposal.proposal_type,
            "evidence_count": len(proposal.evidence_ids),
            "quality_gate_statuses": [g.status for g in proposal.quality_gates],
            "reviewer_decisions": [
                {"reviewer": d.reviewer, "decision": d.decision}
                for d in proposal.reviewer_decisions
            ],
        }
