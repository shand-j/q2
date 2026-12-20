"""Portable, confined export and restore of instance-local knowledge (FR-007-11).

Format ``q2-knowledge-export/1`` (directory tree under ``QAAS_EXPORT_ROOT``)::

    manifest.json        # canonical index with per-file SHA-256 and counts
    records.json         # every KnowledgeRecord version + minimized content
    links.json           # typed relationships and contradiction resolutions
    observations.json    # immutable observations
    checkpoints.json     # connector checkpoints and health state
    rejections.json      # safe rejected-record reports
    bundles.json         # historical ContextBundles for explainability
    embeddings.json      # optional embedding vectors with index lineage
    audit.json           # hash-chained stewardship audit log
    evidence/            # optional PRD-005 ``q2-evidence-export/1`` native evidence

Exports and restores fail closed when ``QAAS_EXPORT_ROOT`` is unset, reject path
traversal and symlinks, verify every file digest before any database write, and
reject cross-engagement restores.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from qaas.contracts.canonical import canonical_sha256, sha256_digest
from qaas.contracts.common import (
    CONTRACT_VERSION,
    ContractModel,
    Identifier,
    JsonInt,
    Sha256Digest,
    UtcTimestamp,
)
from qaas.evidence.errors import EvidenceError
from qaas.evidence.errors import ExportRootNotConfiguredError as EvidenceExportRootError
from qaas.evidence.export_restore import (
    EvidenceExporter,
    EvidenceRestorer,
    resolve_confined_export_path,
    resolve_export_root,
)
from qaas.evidence.storage import ArtifactBlobStore
from qaas.evidence.store import EvidenceStore
from qaas.knowledge.errors import (
    CrossInstanceKnowledgeError,
    ExportRootNotConfiguredError,
    KnowledgeExportError,
)
from qaas.knowledge.stewardship import require_exporter, require_steward
from qaas.knowledge.store import (
    KnowledgeExportSnapshot,
    KnowledgeStore,
    validate_snapshot_instances,
)
from qaas.knowledge.telemetry import KnowledgeTelemetry
from qaas.orchestration.api import CallerContext
from qaas.orchestration.models import Clock, SystemClock, deterministic_id

EXPORT_FORMAT: Literal["q2-knowledge-export/1"] = "q2-knowledge-export/1"
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_SECTION_BYTES = 256 * 1024 * 1024

_SECTION_FILES = (
    "records.json",
    "links.json",
    "observations.json",
    "checkpoints.json",
    "rejections.json",
    "bundles.json",
    "embeddings.json",
    "audit.json",
    "source_dedupe.json",
)


class ExportFileEntry(ContractModel):
    """Integrity metadata for one file in a knowledge export."""

    sha256: Sha256Digest
    size_bytes: JsonInt = Field(ge=0)
    count: JsonInt = Field(ge=0)


class KnowledgeExportManifest(ContractModel):
    """Signed-by-digest top-level index for ``q2-knowledge-export/1``."""

    format: Literal["q2-knowledge-export/1"] = EXPORT_FORMAT
    schema_version: str = CONTRACT_VERSION
    export_id: Identifier
    instance_id: Identifier
    created_at: UtcTimestamp
    files: dict[str, ExportFileEntry]
    counts: dict[str, int]
    referenced_evidence_ids: tuple[str, ...] = ()
    evidence_export: dict[str, Any] | None = None
    manifest_sha256: Sha256Digest


class KnowledgeRestoreReport(ContractModel):
    """Post-restore verification summary."""

    export_id: Identifier
    source_instance_id: Identifier
    target_instance_id: Identifier
    inserted: dict[str, int]
    counts: dict[str, int]
    evidence_restored: int = Field(default=0, ge=0)
    status: Literal["verified"] = "verified"


def compute_manifest_sha256(manifest: KnowledgeExportManifest) -> str:
    """Compute canonical SHA-256 over a manifest excluding ``manifest_sha256``."""
    unsigned = manifest.model_dump(mode="json", exclude={"manifest_sha256"})
    return canonical_sha256(unsigned)


def _confine(
    path: Path | str, *, export_root: Path | str | None, must_exist: bool
) -> Path:
    try:
        return resolve_confined_export_path(
            path, export_root=export_root, must_exist=must_exist
        )
    except EvidenceExportRootError as exc:
        raise ExportRootNotConfiguredError(str(exc)) from exc
    except EvidenceError as exc:
        raise KnowledgeExportError(str(exc)) from exc


def _write_atomic(target: Path, data: bytes) -> None:
    if target.exists() and target.is_symlink():
        raise KnowledgeExportError("refusing to overwrite symlink in export tree")
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = target.with_name(f".{target.name}.tmp-{os.getpid()}")
    try:
        with tmp.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        tmp.replace(target)
    finally:
        if tmp.exists():
            tmp.unlink()


def _encode_section(items: list[Any]) -> bytes:
    payload = [item.model_dump(mode="json") for item in items]
    text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    return text.encode("utf-8")


def _read_bounded(path: Path, limit: int) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise KnowledgeExportError(f"export member {path.name} is not a regular file")
    size = path.stat().st_size
    if size > limit:
        raise KnowledgeExportError(f"export member {path.name} exceeds size bound")
    return path.read_bytes()


class KnowledgeExporter:
    """Exports an instance's knowledge graph and referenced native evidence."""

    def __init__(
        self,
        store: KnowledgeStore,
        *,
        export_root: Path | str | None = None,
        evidence_store: EvidenceStore | None = None,
        blob_store: ArtifactBlobStore | None = None,
        clock: Clock | None = None,
        telemetry: KnowledgeTelemetry | None = None,
    ) -> None:
        """Bind the exporter to the store, optional evidence stores, and root."""
        self.store = store
        self.export_root = resolve_export_root(export_root)
        self.evidence_store = evidence_store
        self.blob_store = blob_store
        self.clock = clock or SystemClock()
        self.telemetry = telemetry or KnowledgeTelemetry.noop()

    async def export_directory(
        self,
        caller: CallerContext,
        instance_id: str,
        destination: Path | str,
        *,
        include_evidence: bool = True,
    ) -> KnowledgeExportManifest:
        """Write a verified ``q2-knowledge-export/1`` directory inside the root."""
        require_exporter(caller, instance_id)
        confined = _confine(destination, export_root=self.export_root, must_exist=False)
        with self.telemetry.span(
            "qaas.knowledge.export",
            {
                "instance_id": instance_id,
                "destination_digest": sha256_digest(str(destination)),
            },
        ):
            snapshot = await self.store.export_snapshot(caller, instance_id)
            sections: dict[str, bytes] = {
                "records.json": _encode_section(list(snapshot.records)),
                "links.json": _encode_section(list(snapshot.links)),
                "observations.json": _encode_section(list(snapshot.observations)),
                "checkpoints.json": _encode_section(list(snapshot.checkpoints)),
                "rejections.json": _encode_section(list(snapshot.rejections)),
                "bundles.json": _encode_section(list(snapshot.bundles)),
                "embeddings.json": (
                    json.dumps(
                        list(snapshot.embeddings),
                        indent=2,
                        sort_keys=True,
                        ensure_ascii=False,
                    )
                    + "\n"
                ).encode("utf-8"),
                "audit.json": _encode_section(list(snapshot.audit)),
                "source_dedupe.json": (
                    json.dumps(
                        list(snapshot.source_dedupe),
                        indent=2,
                        sort_keys=True,
                        ensure_ascii=False,
                    )
                    + "\n"
                ).encode("utf-8"),
            }
            counts = snapshot.counts()
            files: dict[str, ExportFileEntry] = {}
            confined.mkdir(parents=True, exist_ok=True, mode=0o700)
            for name in _SECTION_FILES:
                raw = sections[name]
                _write_atomic(confined / name, raw)
                files[name] = ExportFileEntry(
                    sha256=sha256_digest(raw),
                    size_bytes=len(raw),
                    count=counts[name.removesuffix(".json")],
                )

            evidence_ids = sorted(self._collect_evidence_ids(snapshot))
            evidence_manifest: dict[str, Any] | None = None
            if (
                include_evidence
                and evidence_ids
                and self.evidence_store is not None
                and self.blob_store is not None
            ):
                ev_exporter = EvidenceExporter(
                    self.evidence_store,
                    self.blob_store,
                    export_root=self.export_root,
                )
                ev_manifest = await ev_exporter.export_directory(
                    instance_id=instance_id,
                    evidence_ids=evidence_ids,
                    destination=Path("evidence"),
                    export_root=confined,
                )
                evidence_manifest = ev_manifest.model_dump(mode="json")

            unsigned = KnowledgeExportManifest(
                export_id=deterministic_id(
                    "qaas-knowledge-export-v1",
                    instance_id,
                    canonical_sha256(
                        {name: entry.sha256 for name, entry in sorted(files.items())}
                    ),
                ),
                instance_id=instance_id,
                created_at=self.clock.now_iso(),
                files=files,
                counts=counts,
                referenced_evidence_ids=tuple(evidence_ids),
                evidence_export=evidence_manifest,
                manifest_sha256="sha256:" + "0" * 64,
            )
            manifest = unsigned.model_copy(
                update={"manifest_sha256": compute_manifest_sha256(unsigned)}
            )
            _write_atomic(
                confined / "manifest.json",
                (
                    json.dumps(
                        manifest.model_dump(mode="json"),
                        indent=2,
                        sort_keys=True,
                        ensure_ascii=False,
                    )
                    + "\n"
                ).encode("utf-8"),
            )
            return manifest

    @staticmethod
    def _collect_evidence_ids(snapshot: KnowledgeExportSnapshot) -> set[str]:
        ids: set[str] = set()
        for stored in snapshot.records:
            for prov in stored.record.provenance:
                if prov.evidence_ref:
                    ids.add(prov.evidence_ref)
        for obs in snapshot.observations:
            if obs.evidence_id:
                ids.add(obs.evidence_id)
        return ids


class KnowledgeRestorer:
    """Restores and verifies a ``q2-knowledge-export/1`` directory for one instance."""

    def __init__(
        self,
        store: KnowledgeStore,
        *,
        export_root: Path | str | None = None,
        evidence_store: EvidenceStore | None = None,
        blob_store: ArtifactBlobStore | None = None,
        telemetry: KnowledgeTelemetry | None = None,
    ) -> None:
        """Bind the restorer to the target store, optional evidence stores, and root."""
        self.store = store
        self.export_root = resolve_export_root(export_root)
        self.evidence_store = evidence_store
        self.blob_store = blob_store
        self.telemetry = telemetry or KnowledgeTelemetry.noop()

    async def restore_directory(
        self,
        caller: CallerContext,
        source: Path | str,
        *,
        target_instance_id: str | None = None,
    ) -> KnowledgeRestoreReport:
        """Verify digests and instance binding, then restore knowledge and evidence."""
        target = target_instance_id or caller.instance_id
        require_steward(caller, target, "restore_knowledge")
        confined = _confine(source, export_root=self.export_root, must_exist=True)
        with self.telemetry.span(
            "qaas.knowledge.restore",
            {"instance_id": target, "source_digest": sha256_digest(str(source))},
        ):
            manifest_raw = _read_bounded(confined / "manifest.json", MAX_MANIFEST_BYTES)
            try:
                manifest = KnowledgeExportManifest.model_validate_json(manifest_raw)
            except ValueError as exc:
                raise KnowledgeExportError("invalid knowledge export manifest") from exc
            if compute_manifest_sha256(manifest) != manifest.manifest_sha256:
                raise KnowledgeExportError("manifest_sha256 verification failed")
            if (
                manifest.instance_id != target
                or caller.instance_id != manifest.instance_id
            ):
                raise CrossInstanceKnowledgeError(
                    "knowledge export belongs to a different engagement instance"
                )

            decoded: dict[str, Any] = {}
            for name in _SECTION_FILES:
                raw = _read_bounded(confined / name, MAX_SECTION_BYTES)
                entry = manifest.files.get(name)
                if entry is None:
                    raise KnowledgeExportError(f"manifest missing entry for {name}")
                if sha256_digest(raw) != entry.sha256 or len(raw) != entry.size_bytes:
                    raise KnowledgeExportError(f"digest mismatch for {name}")
                try:
                    parsed = json.loads(raw)
                except ValueError as exc:
                    raise KnowledgeExportError(f"invalid JSON in {name}") from exc
                if not isinstance(parsed, list) or len(parsed) != entry.count:
                    raise KnowledgeExportError(f"record count mismatch in {name}")
                decoded[name] = parsed

            snapshot = KnowledgeExportSnapshot.model_validate(
                {
                    "instance_id": manifest.instance_id,
                    "records": decoded["records.json"],
                    "links": decoded["links.json"],
                    "observations": decoded["observations.json"],
                    "checkpoints": decoded["checkpoints.json"],
                    "rejections": decoded["rejections.json"],
                    "bundles": decoded["bundles.json"],
                    "embeddings": decoded["embeddings.json"],
                    "audit": decoded["audit.json"],
                    "source_dedupe": decoded["source_dedupe.json"],
                }
            )
            validate_snapshot_instances(snapshot)
            if snapshot.counts() != manifest.counts:
                raise KnowledgeExportError("snapshot counts do not match manifest")

            evidence_restored = 0
            if manifest.evidence_export is not None:
                if self.evidence_store is None or self.blob_store is None:
                    raise KnowledgeExportError(
                        "export references native evidence but no evidence store "
                        "is configured"
                    )
                ev_restorer = EvidenceRestorer(
                    self.evidence_store,
                    self.blob_store,
                    export_root=self.export_root,
                )
                ev_report = await ev_restorer.restore_directory(
                    Path("evidence"),
                    target_instance_id=target,
                    caller_instance_id=caller.instance_id,
                    export_root=confined,
                )
                evidence_restored = ev_report.bundles_restored

            inserted = await self.store.restore_snapshot(caller, snapshot)
            return KnowledgeRestoreReport(
                export_id=manifest.export_id,
                source_instance_id=manifest.instance_id,
                target_instance_id=target,
                inserted=inserted,
                counts=snapshot.counts(),
                evidence_restored=evidence_restored,
            )


__all__ = [
    "EXPORT_FORMAT",
    "ExportFileEntry",
    "KnowledgeExportManifest",
    "KnowledgeExporter",
    "KnowledgeRestoreReport",
    "KnowledgeRestorer",
    "compute_manifest_sha256",
]
