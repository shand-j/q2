"""Reproducible environment/image/profile/dataset lineage tracking."""

from __future__ import annotations

from typing import Literal

from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import SemVer, Sha256Digest
from qaas.qualification.models import LineageRecord


class LineageTracker:
    """Collects digest-pinned lineage for every component in an experiment."""

    def __init__(self) -> None:
        self._records: list[LineageRecord] = []

    def record(
        self,
        artifact_type: Literal[
            "blueprint",
            "model",
            "prompt",
            "tool",
            "runner",
            "sandbox",
            "policy",
            "knowledge_retrieval",
            "evaluation_set",
        ],
        artifact_id: str,
        version: SemVer,
        digest: Sha256Digest | None = None,
        *,
        image_ref: str | None = None,
        dataset_ref: str | None = None,
        source_ref: str | None = None,
    ) -> LineageRecord:
        """Add a lineage record, computing a digest if one is not supplied."""
        if digest is None:
            digest = canonical_sha256(
                {
                    "artifact_type": artifact_type,
                    "artifact_id": artifact_id,
                    "version": version,
                    "image_ref": image_ref,
                    "dataset_ref": dataset_ref,
                    "source_ref": source_ref,
                }
            )
        entry = LineageRecord(
            artifact_type=artifact_type,
            artifact_id=artifact_id,
            version=version,
            digest=digest,
            image_ref=image_ref,
            dataset_ref=dataset_ref,
            source_ref=source_ref,
        )
        self._records.append(entry)
        return entry

    def records(self) -> tuple[LineageRecord, ...]:
        """Return all lineage records."""
        return tuple(self._records)

    def digest(self) -> Sha256Digest:
        """Return a single digest over the ordered lineage."""
        return canonical_sha256([r.model_dump(mode="json") for r in self._records])
