"""Portable, backend-independent evidence export and verified restore (FR-005-07).

Format ``q2-evidence-export/1`` (directory or deterministic uncompressed ``.tar``)::

    manifest.json                 # signed-by-digest export index (canonical SHA-256)
    bundles/<evidence_id>.json    # canonical EvidenceBundle v1 wire documents
    objects/sha256/<hex>          # original immutable bytes addressed by SHA-256
    audit/plans.json              # RunEvidencePlan lineage (RunSpec + requirements)
    audit/artifacts.json          # StoredArtifact metadata (incl. quarantine state)
    audit/defects.json            # redacted hostile-content/missing evidence events
    audit/holds.json              # legal/quarantine/proposal holds
    audit/proposals.json          # proposal-to-bundle references
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from qaas.contracts.canonical import canonical_json, canonical_sha256, run_spec_sha256
from qaas.contracts.common import CONTRACT_VERSION, parse_utc_timestamp
from qaas.contracts.models import EvidenceBundle
from qaas.contracts.validation import validate_contract
from qaas.evidence.errors import (
    CrossInstanceAccessError,
    DigestMismatchError,
    EvidenceNotFoundError,
    ExportIntegrityError,
    ExportRootNotConfiguredError,
)
from qaas.evidence.models import ArtifactStatus
from qaas.evidence.registry import EvidenceRegistry, compute_bundle_sha256
from qaas.evidence.safety import DEFAULT_MAX_ARTIFACT_BYTES, sanitize_filename
from qaas.evidence.specs import (
    BundleRecord,
    EvidenceDefect,
    EvidenceHold,
    ProposalEvidenceRef,
    RetentionDecision,
    RunEvidencePlan,
    ShardExecutionResult,
    StoredArtifact,
    new_id,
    utc_now,
)
from qaas.evidence.storage import ArtifactBlobStore, normalize_storage_key
from qaas.evidence.store import EvidenceStore
from qaas.evidence.telemetry import DEFAULT_METRICS, EvidenceMetrics, trace_operation

EXPORT_FORMAT = "q2-evidence-export/1"
EXPORT_ROOT_ENV = "QAAS_EXPORT_ROOT"
MAX_METADATA_BYTES = 16 * 1024 * 1024
_CHUNK = 64 * 1024


def resolve_export_root(
    export_root: Path | str | None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path | None:
    """Return an explicit export root or fall back to ``QAAS_EXPORT_ROOT``."""
    if export_root is not None and str(export_root).strip():
        return Path(export_root)
    source = os.environ if env is None else env
    raw = source.get(EXPORT_ROOT_ENV, "").strip()
    return Path(raw) if raw else None


def resolve_confined_export_path(
    path: Path | str,
    *,
    export_root: Path | str | None,
    must_exist: bool = False,
) -> Path:
    """Resolve ``path`` inside ``export_root``, rejecting escapes and symlinks.

    Relative paths are anchored at the resolved ``export_root``. Absolute paths,
    ``..`` segments, symlinks (including dangling links and loops), and missing
    restore sources fail closed without leaking server filesystem paths.
    """
    if export_root is None or not str(export_root).strip():
        msg = f"{EXPORT_ROOT_ENV} (export_root) is not configured"
        raise ExportRootNotConfiguredError(msg)
    raw = str(path)
    if not raw.strip() or "\x00" in raw or "\\" in raw:
        msg = "export path must be a non-empty POSIX path without NUL or backslashes"
        raise ExportIntegrityError(msg)

    configured_root = Path(export_root)
    try:
        root = configured_root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        msg = (
            f"configured {EXPORT_ROOT_ENV} directory does not exist or is inaccessible"
        )
        raise ExportRootNotConfiguredError(msg) from exc
    if not root.is_dir():
        msg = f"configured {EXPORT_ROOT_ENV} path is not a directory"
        raise ExportRootNotConfiguredError(msg)

    requested = Path(raw)
    if any(part == ".." for part in requested.parts):
        msg = "export path must not contain '..' traversal segments"
        raise ExportIntegrityError(msg)

    candidate = requested if requested.is_absolute() else root / requested
    relative: Path | None = None
    for base in (root, configured_root):
        try:
            relative = candidate.relative_to(base)
            break
        except ValueError:
            continue
    if requested.is_absolute() and relative is None:
        msg = "absolute export path is outside the configured export root"
        raise ExportIntegrityError(msg)
    if relative is not None:
        current = root
        for part in relative.parts:
            if part in ("", "."):
                continue
            current = current / part
            if current.is_symlink():
                msg = "symlinks are not permitted in export or restore paths"
                raise ExportIntegrityError(msg)

    try:
        resolved = candidate.resolve(strict=must_exist)
    except FileNotFoundError as exc:
        if must_exist:
            msg = "export source does not exist"
            raise EvidenceNotFoundError(msg) from exc
        msg = "export destination could not be resolved"
        raise ExportIntegrityError(msg) from exc
    except (OSError, RuntimeError) as exc:
        msg = "export path could not be resolved safely"
        raise ExportIntegrityError(msg) from exc

    if not resolved.is_relative_to(root):
        msg = "export path escapes the configured export root"
        raise ExportIntegrityError(msg)
    return resolved


class ExportArtifactEntry(BaseModel):
    """One artifact object listed in the portable export manifest."""

    model_config = ConfigDict(extra="forbid")

    artifact_id: str
    evidence_id: str | None
    run_id: str
    attempt: int
    shard_id: str
    artifact_type: str
    media_type: str
    size_bytes: int = Field(ge=0)
    digest: str
    declared_digest: str
    classification: str
    retention: str
    status: str
    object_path: str
    original_uri: str


class ExportBundleEntry(BaseModel):
    """One EvidenceBundle listed in the portable export manifest."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    run_id: str
    attempt: int
    run_spec_sha256: str
    bundle_sha256: str
    status: str
    complete: bool
    path: str
    size_bytes: int = Field(ge=0)
    digest: str


class ExportManifest(BaseModel):
    """Top-level manifest for ``q2-evidence-export/1``."""

    model_config = ConfigDict(extra="forbid")

    format: str
    schema_version: str
    export_id: str
    instance_id: str
    created_at: str
    reporting_backend_independent: bool = True
    bundles: list[ExportBundleEntry]
    artifacts: list[ExportArtifactEntry]
    counts: dict[str, int]
    manifest_sha256: str


class RestoreReport(BaseModel):
    """Post-restore verification summary."""

    model_config = ConfigDict(extra="forbid")

    export_id: str
    source_instance_id: str
    target_instance_id: str
    bundles_restored: int = Field(ge=0)
    artifacts_restored: int = Field(ge=0)
    objects_verified: int = Field(ge=0)
    defects_restored: int = Field(ge=0)
    holds_restored: int = Field(ge=0)
    status: str = "verified"


class _ExportPayload(BaseModel):
    manifest: ExportManifest
    bundles: dict[str, bytes]
    objects: dict[str, bytes]
    metadata: dict[str, bytes]


async def _read_verified_object(
    blobs: ArtifactBlobStore, artifact: StoredArtifact
) -> bytes:
    hasher = hashlib.sha256()
    size = 0
    with tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024) as spool:
        async for chunk in blobs.iter_bytes(artifact.storage_key):
            size += len(chunk)
            if size > DEFAULT_MAX_ARTIFACT_BYTES:
                msg = f"artifact {artifact.artifact_id} exceeds export byte bound"
                raise ExportIntegrityError(msg)
            hasher.update(chunk)
            spool.write(chunk)
        digest = f"sha256:{hasher.hexdigest()}"
        if digest != artifact.digest or size != artifact.size_bytes:
            msg = f"artifact {artifact.artifact_id} failed SHA-256 check before export"
            raise DigestMismatchError(msg)
        spool.seek(0)
        return spool.read()


class EvidenceExporter:
    """Exports original immutable objects and canonical metadata without Allure."""

    def __init__(
        self,
        store: EvidenceStore,
        blobs: ArtifactBlobStore,
        *,
        registry: EvidenceRegistry | None = None,
        export_root: Path | str | None = None,
        metrics: EvidenceMetrics = DEFAULT_METRICS,
    ) -> None:
        """Initialize the exporter."""
        self.store = store
        self.blobs = blobs
        self.registry = registry or EvidenceRegistry(store, blobs)
        self.export_root = export_root
        self.metrics = metrics

    async def build_payload(
        self,
        *,
        instance_id: str,
        evidence_ids: Sequence[str],
        include_quarantined: bool = False,
    ) -> _ExportPayload:
        """Collect and verify all export entries in memory-bounded form."""
        if not evidence_ids:
            msg = "at least one evidence_id is required for export"
            raise ValueError(msg)
        bundles: dict[str, bytes] = {}
        objects: dict[str, bytes] = {}
        bundle_entries: list[ExportBundleEntry] = []
        artifact_entries: list[ExportArtifactEntry] = []
        plans: list[dict[str, Any]] = []
        seen_runs: set[tuple[str, int]] = set()
        all_artifacts: dict[str, StoredArtifact] = {}

        for evidence_id in sorted(set(evidence_ids)):
            bundle = await self.registry.get_bundle(
                instance_id=instance_id, evidence_id=evidence_id
            )
            record = await self.store.get_bundle(instance_id, evidence_id)
            if record is None:
                msg = f"bundle {evidence_id} missing"
                raise ExportIntegrityError(msg)
            doc_bytes = (canonical_json(record.bundle) + "\n").encode("utf-8")
            bundle_path = f"bundles/{evidence_id}.json"
            bundles[bundle_path] = doc_bytes
            bundle_entries.append(
                ExportBundleEntry(
                    evidence_id=evidence_id,
                    run_id=bundle.run_id,
                    attempt=bundle.attempt,
                    run_spec_sha256=bundle.run_spec_sha256,
                    bundle_sha256=bundle.bundle_sha256,
                    status=bundle.status.value,
                    complete=bundle.completeness.complete,
                    path=bundle_path,
                    size_bytes=len(doc_bytes),
                    digest=f"sha256:{hashlib.sha256(doc_bytes).hexdigest()}",
                )
            )
            run_key = (bundle.run_id, bundle.attempt)
            if run_key not in seen_runs:
                seen_runs.add(run_key)
                plan = await self.store.get_plan(
                    instance_id, bundle.run_id, bundle.attempt
                )
                if plan is not None:
                    plans.append(plan.model_dump(mode="json"))
            attempt_artifacts = await self.store.list_artifacts(
                instance_id, run_id=bundle.run_id, attempt=bundle.attempt
            )
            for artifact in attempt_artifacts:
                if artifact.evidence_id not in (None, evidence_id):
                    continue
                if (
                    artifact.status == ArtifactStatus.QUARANTINED
                    and not include_quarantined
                ):
                    continue
                if artifact.status in (
                    ArtifactStatus.DELETED,
                    ArtifactStatus.PENDING_DELETION,
                    ArtifactStatus.UPLOADING,
                ):
                    continue
                all_artifacts[artifact.artifact_id] = artifact

        for artifact in sorted(
            all_artifacts.values(), key=lambda item: item.artifact_id
        ):
            content = await _read_verified_object(self.blobs, artifact)
            hex_digest = artifact.digest.removeprefix("sha256:")
            object_path = f"objects/sha256/{hex_digest}"
            objects[object_path] = content
            artifact_entries.append(
                ExportArtifactEntry(
                    artifact_id=artifact.artifact_id,
                    evidence_id=artifact.evidence_id,
                    run_id=artifact.run_id,
                    attempt=artifact.attempt,
                    shard_id=artifact.shard_id,
                    artifact_type=artifact.artifact_type,
                    media_type=artifact.media_type,
                    size_bytes=artifact.size_bytes,
                    digest=artifact.digest,
                    declared_digest=artifact.declared_digest,
                    classification=artifact.classification.value,
                    retention=artifact.retention,
                    status=artifact.status.value,
                    object_path=object_path,
                    original_uri=artifact.uri,
                )
            )

        defects = await self.store.list_defects(instance_id)
        holds = await self.store.list_holds(instance_id, active_only=False)
        proposals = await self.store.list_proposal_refs(instance_id)
        retention = await self.store.list_retention_decisions(instance_id)
        metadata = {
            "audit/plans.json": _json_bytes(plans),
            "audit/artifacts.json": _json_bytes(
                [
                    all_artifacts[entry.artifact_id].model_dump(mode="json")
                    for entry in artifact_entries
                ]
            ),
            "audit/defects.json": _json_bytes(
                [item.model_dump(mode="json") for item in defects]
            ),
            "audit/holds.json": _json_bytes(
                [item.model_dump(mode="json") for item in holds]
            ),
            "audit/proposals.json": _json_bytes(
                [item.model_dump(mode="json") for item in proposals]
            ),
            "audit/retention.json": _json_bytes(
                [item.model_dump(mode="json") for item in retention]
            ),
        }
        export_id = new_id()
        created_at = utc_now().isoformat().replace("+00:00", "Z")
        counts = {
            "bundles": len(bundle_entries),
            "artifacts": len(artifact_entries),
            "quarantined": sum(
                1 for item in artifact_entries if item.status == "quarantined"
            ),
            "defects": len(defects),
            "holds": len(holds),
            "proposals": len(proposals),
        }
        unsigned = {
            "format": EXPORT_FORMAT,
            "schema_version": CONTRACT_VERSION,
            "export_id": export_id,
            "instance_id": instance_id,
            "created_at": created_at,
            "reporting_backend_independent": True,
            "bundles": [entry.model_dump(mode="json") for entry in bundle_entries],
            "artifacts": [entry.model_dump(mode="json") for entry in artifact_entries],
            "counts": counts,
        }
        manifest = ExportManifest(
            format=EXPORT_FORMAT,
            schema_version=CONTRACT_VERSION,
            export_id=export_id,
            instance_id=instance_id,
            created_at=created_at,
            reporting_backend_independent=True,
            bundles=bundle_entries,
            artifacts=artifact_entries,
            counts=counts,
            manifest_sha256=canonical_sha256(unsigned),
        )
        return _ExportPayload(
            manifest=manifest,
            bundles=bundles,
            objects=objects,
            metadata=metadata,
        )

    async def export_directory(
        self,
        *,
        instance_id: str,
        evidence_ids: Sequence[str],
        destination: Path,
        include_quarantined: bool = False,
        export_root: Path | str | None = None,
    ) -> ExportManifest:
        """Write an export directory tree to ``destination``."""
        confined = self._confine_destination(destination, export_root)
        payload = await self.build_payload(
            instance_id=instance_id,
            evidence_ids=evidence_ids,
            include_quarantined=include_quarantined,
        )
        await self._write_directory(payload, confined)
        return payload.manifest

    async def export_tar(
        self,
        *,
        instance_id: str,
        evidence_ids: Sequence[str],
        destination: Path,
        include_quarantined: bool = False,
        export_root: Path | str | None = None,
    ) -> ExportManifest:
        """Write a deterministic uncompressed ``.tar`` archive to ``destination``."""
        confined = self._confine_destination(destination, export_root)
        payload = await self.build_payload(
            instance_id=instance_id,
            evidence_ids=evidence_ids,
            include_quarantined=include_quarantined,
        )
        confined.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tarfile.open(confined, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name, data in _all_files(payload):
                info = tarfile.TarInfo(name=name)
                info.size = len(data)
                info.mtime = 0
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mode = 0o600
                archive.addfile(info, io.BytesIO(data))
        confined.chmod(0o600)
        return payload.manifest

    def _confine_destination(
        self, destination: Path, export_root: Path | str | None
    ) -> Path:
        effective_root = export_root if export_root is not None else self.export_root
        if effective_root is None:
            return destination
        return resolve_confined_export_path(
            destination, export_root=effective_root, must_exist=False
        )

    @staticmethod
    async def _write_directory(payload: _ExportPayload, destination: Path) -> None:
        root = destination.resolve()
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        for name, data in _all_files(payload):
            relative = _safe_relative_path(name)
            target = (root / relative).resolve()
            if not target.is_relative_to(root):
                msg = f"export path escapes destination: {name}"
                raise ExportIntegrityError(msg)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp = target.with_name(f".{target.name}.tmp-{os.getpid()}")
            try:
                with tmp.open("wb") as handle:
                    handle.write(data)
                tmp.chmod(0o600)
                tmp.replace(target)
            finally:
                if tmp.exists():
                    tmp.unlink()


class EvidenceRestorer:
    """Restores and verifies a ``q2-evidence-export/1`` archive into a fresh store."""

    def __init__(
        self,
        store: EvidenceStore,
        blobs: ArtifactBlobStore,
        *,
        export_root: Path | str | None = None,
        metrics: EvidenceMetrics = DEFAULT_METRICS,
    ) -> None:
        """Initialize the restorer."""
        self.store = store
        self.blobs = blobs
        self.export_root = export_root
        self.metrics = metrics

    def _confine_source(self, source: Path, export_root: Path | str | None) -> Path:
        effective_root = export_root if export_root is not None else self.export_root
        if effective_root is None:
            return source
        return resolve_confined_export_path(
            source, export_root=effective_root, must_exist=True
        )

    async def restore_directory(
        self,
        source: Path,
        *,
        target_instance_id: str | None = None,
        export_root: Path | str | None = None,
    ) -> RestoreReport:
        """Restore from an exported directory and verify digest parity."""
        root = self._confine_source(source, export_root).resolve()
        manifest_bytes = _read_bounded(root / "manifest.json", MAX_METADATA_BYTES)
        files: dict[str, bytes] = {}
        manifest = _parse_manifest(manifest_bytes)
        for bundle_entry in manifest.bundles:
            files[bundle_entry.path] = _read_bounded(
                root / bundle_entry.path, MAX_METADATA_BYTES
            )
        for artifact_entry in manifest.artifacts:
            files[artifact_entry.object_path] = _read_bounded(
                root / artifact_entry.object_path, DEFAULT_MAX_ARTIFACT_BYTES
            )
        for name in _AUDIT_FILES:
            files[name] = _read_bounded(root / name, MAX_METADATA_BYTES)
        return await self._restore_files(
            manifest, files, target_instance_id=target_instance_id
        )

    async def restore_tar(
        self,
        source: Path,
        *,
        target_instance_id: str | None = None,
        export_root: Path | str | None = None,
    ) -> RestoreReport:
        """Restore from a ``.tar`` export, rejecting traversal links and tampering."""
        confined = self._confine_source(source, export_root)
        files: dict[str, bytes] = {}
        try:
            with tarfile.open(confined, mode="r:") as archive:
                for member in archive:
                    _safe_relative_path(member.name)
                    if member.issym() or member.islnk() or member.isdev():
                        msg = f"export archive link rejected: {member.name}"
                        raise ExportIntegrityError(msg)
                    if member.isdir():
                        continue
                    if not member.isfile():
                        msg = f"unsupported export archive member: {member.name}"
                        raise ExportIntegrityError(msg)
                    limit = (
                        DEFAULT_MAX_ARTIFACT_BYTES
                        if member.name.startswith("objects/sha256/")
                        else MAX_METADATA_BYTES
                    )
                    if member.size > limit:
                        msg = f"export member {member.name} exceeds {limit} bytes"
                        raise ExportIntegrityError(msg)
                    extracted = archive.extractfile(member)
                    if extracted is None:
                        msg = f"unreadable export member: {member.name}"
                        raise ExportIntegrityError(msg)
                    data = extracted.read(limit + 1)
                    if len(data) > limit or member.name in files:
                        msg = f"oversized or duplicate export member: {member.name}"
                        raise ExportIntegrityError(msg)
                    files[member.name] = data
        except tarfile.TarError as exc:
            msg = "corrupt export tar archive"
            raise ExportIntegrityError(msg) from exc
        if "manifest.json" not in files:
            msg = "export archive missing manifest.json"
            raise ExportIntegrityError(msg)
        manifest = _parse_manifest(files.pop("manifest.json"))
        return await self._restore_files(
            manifest, files, target_instance_id=target_instance_id
        )

    async def _restore_files(
        self,
        manifest: ExportManifest,
        files: dict[str, bytes],
        *,
        target_instance_id: str | None,
    ) -> RestoreReport:
        target_instance = target_instance_id or manifest.instance_id
        with trace_operation(
            "evidence.export.restore",
            attributes={
                "qaas.instance_id": target_instance,
                "qaas.export_id": manifest.export_id,
            },
        ):
            expected_paths = (
                {entry.path for entry in manifest.bundles}
                | {entry.object_path for entry in manifest.artifacts}
                | set(_AUDIT_FILES)
            )
            if set(files) != expected_paths:
                msg = "export files do not match manifest entries"
                raise ExportIntegrityError(msg)

            plans = [
                RunEvidencePlan.model_validate(item)
                for item in _load_json(files["audit/plans.json"], list)
            ]
            artifacts = [
                StoredArtifact.model_validate(item)
                for item in _load_json(files["audit/artifacts.json"], list)
            ]
            defects = [
                EvidenceDefect.model_validate(item)
                for item in _load_json(files["audit/defects.json"], list)
            ]
            holds = [
                EvidenceHold.model_validate(item)
                for item in _load_json(files["audit/holds.json"], list)
            ]
            proposals = [
                ProposalEvidenceRef.model_validate(item)
                for item in _load_json(files["audit/proposals.json"], list)
            ]

            remapped_spec_digests: dict[tuple[str, int], str] = {}
            for plan in plans:
                if plan.instance_id != manifest.instance_id:
                    raise CrossInstanceAccessError(
                        "export plan crosses instance boundary"
                    )
                if target_instance_id is None:
                    remapped = plan
                else:
                    new_spec = _remap_spec(plan.run_spec, target_instance)
                    new_digest = run_spec_sha256(new_spec)
                    remapped_spec_digests[(plan.run_id, plan.attempt)] = new_digest
                    remapped = plan.model_copy(
                        update={
                            "instance_id": target_instance,
                            "run_spec": new_spec,
                            "run_spec_sha256": new_digest,
                        }
                    )
                await self.store.upsert_plan(remapped)

            for entry in manifest.bundles:
                raw = files[entry.path]
                if len(raw) != entry.size_bytes or (
                    f"sha256:{hashlib.sha256(raw).hexdigest()}" != entry.digest
                ):
                    msg = f"bundle {entry.evidence_id} file digest mismatch"
                    raise ExportIntegrityError(msg)
                doc = _load_json(raw, dict)
                validation = validate_contract("EvidenceBundle", doc)
                if not validation.valid:
                    msg = (
                        f"restored bundle {entry.evidence_id} invalid: "
                        f"{validation.errors}"
                    )
                    raise ExportIntegrityError(msg)
                if (
                    doc["evidence_id"] != entry.evidence_id
                    or doc["bundle_sha256"] != entry.bundle_sha256
                    or compute_bundle_sha256(EvidenceBundle.model_validate(doc))
                    != entry.bundle_sha256
                ):
                    msg = (
                        f"restored bundle {entry.evidence_id} canonical digest mismatch"
                    )
                    raise ExportIntegrityError(msg)
                if doc["instance_id"] != manifest.instance_id:
                    raise CrossInstanceAccessError(
                        "export bundle crosses instance boundary"
                    )
                target_doc = (
                    doc
                    if target_instance_id is None
                    else _remap_bundle(
                        doc,
                        target_instance,
                        remapped_spec_digests.get((doc["run_id"], doc["attempt"])),
                    )
                )
                shards = [
                    ShardExecutionResult(
                        shard_id=item["shard_id"],
                        attempt=item["attempt"],
                        terminal_classification=item["terminal_classification"],
                        previous_attempt_id=item["previous_attempt_id"],
                    )
                    for item in target_doc["shards"]
                ]
                await self.store.save_bundle(
                    BundleRecord(
                        evidence_id=target_doc["evidence_id"],
                        instance_id=target_instance,
                        run_id=target_doc["run_id"],
                        attempt=target_doc["attempt"],
                        bundle=target_doc,
                        finalized_at=parse_utc_timestamp(manifest.created_at),
                    ),
                    shards,
                )

            verified_objects = 0
            for artifact_entry in manifest.artifacts:
                raw = files[artifact_entry.object_path]
                digest = f"sha256:{hashlib.sha256(raw).hexdigest()}"
                if (
                    digest != artifact_entry.digest
                    or len(raw) != artifact_entry.size_bytes
                ):
                    msg = (
                        f"artifact {artifact_entry.artifact_id} object digest mismatch"
                    )
                    raise ExportIntegrityError(msg)
                record = next(
                    item
                    for item in artifacts
                    if item.artifact_id == artifact_entry.artifact_id
                )
                safe_name = sanitize_filename(record.filename)
                folder = (
                    "quarantine"
                    if record.status == ArtifactStatus.QUARANTINED
                    else "originals"
                )
                storage_key = normalize_storage_key(
                    f"{folder}/{target_instance}/{record.run_id}/{record.attempt}/"
                    f"{record.artifact_id}/{safe_name}"
                )
                info = await self.blobs.write_stream(
                    storage_key,
                    _bytes_iter(raw),
                    max_bytes=max(len(raw), 1),
                    expected_digest=artifact_entry.digest,
                    media_type=artifact_entry.media_type,
                )
                restored_artifact = record.model_copy(
                    update={
                        "instance_id": target_instance,
                        "uri": info.uri,
                        "storage_key": storage_key,
                    }
                )
                await self.store.put_artifact(restored_artifact)
                if restored_artifact.evidence_id is not None:
                    await self.store.bind_artifacts_to_bundle(
                        restored_artifact.evidence_id, [restored_artifact.artifact_id]
                    )
                verified_objects += 1

            for defect in defects:
                await self.store.add_defect(
                    defect.model_copy(update={"instance_id": target_instance})
                )
            for hold in holds:
                await self.store.put_hold(
                    hold.model_copy(update={"instance_id": target_instance})
                )
            for proposal in proposals:
                await self.store.link_proposal(
                    proposal.model_copy(update={"instance_id": target_instance})
                )
            for decision in (
                RetentionDecision.model_validate(item)
                for item in _load_json(files["audit/retention.json"], list)
            ):
                await self.store.add_retention_decision(
                    decision.model_copy(update={"instance_id": target_instance})
                )

            registry = EvidenceRegistry(self.store, self.blobs)
            for entry in manifest.bundles:
                restored_bundle = await registry.get_bundle(
                    instance_id=target_instance, evidence_id=entry.evidence_id
                )
                if restored_bundle.bundle_sha256 != entry.bundle_sha256:
                    msg = "post-restore bundle parity check failed"
                    raise ExportIntegrityError(msg)
            self.metrics.restore_operations.add(1, {"status": "verified"})
            return RestoreReport(
                export_id=manifest.export_id,
                source_instance_id=manifest.instance_id,
                target_instance_id=target_instance,
                bundles_restored=len(manifest.bundles),
                artifacts_restored=len(manifest.artifacts),
                objects_verified=verified_objects,
                defects_restored=len(defects),
                holds_restored=len(holds),
            )


_AUDIT_FILES = (
    "audit/plans.json",
    "audit/artifacts.json",
    "audit/defects.json",
    "audit/holds.json",
    "audit/proposals.json",
    "audit/retention.json",
)


def _json_bytes(value: Any) -> bytes:
    return (
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")


def _all_files(payload: _ExportPayload) -> list[tuple[str, bytes]]:
    manifest_bytes = (
        json.dumps(
            payload.manifest.model_dump(mode="json"),
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        )
        + "\n"
    ).encode("utf-8")
    items = {
        "manifest.json": manifest_bytes,
        **payload.bundles,
        **payload.objects,
        **payload.metadata,
    }
    return sorted(items.items())


def _safe_relative_path(name: str) -> str:
    if (
        not name
        or "\x00" in name
        or "\\" in name
        or name.startswith("/")
        or PurePosixPath(name).is_absolute()
        or any(part in ("", ".", "..") for part in PurePosixPath(name).parts)
    ):
        msg = f"unsafe export member path: {name!r}"
        raise ExportIntegrityError(msg)
    return PurePosixPath(name).as_posix()


def _read_bounded(path: Path, limit: int) -> bytes:
    resolved = path.resolve()
    if path.is_symlink() or not resolved.is_file():
        msg = f"missing or non-regular export file: {path}"
        raise ExportIntegrityError(msg)
    if resolved.stat().st_size > limit:
        msg = f"export file {path} exceeds {limit} bytes"
        raise ExportIntegrityError(msg)
    return resolved.read_bytes()


def _parse_manifest(raw: bytes) -> ExportManifest:
    data = _load_json(raw, dict)
    manifest = ExportManifest.model_validate(data)
    if manifest.format != EXPORT_FORMAT:
        msg = f"unsupported export format: {manifest.format!r}"
        raise ExportIntegrityError(msg)
    unsigned = manifest.model_dump(mode="json", exclude={"manifest_sha256"})
    if canonical_sha256(unsigned) != manifest.manifest_sha256:
        msg = "export manifest failed canonical SHA-256 verification"
        raise ExportIntegrityError(msg)
    return manifest


def _load_json(raw: bytes, expected_type: type[Any]) -> Any:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = "malformed JSON in export"
        raise ExportIntegrityError(msg) from exc
    if not isinstance(value, expected_type):
        msg = f"expected {expected_type.__name__} in export JSON"
        raise ExportIntegrityError(msg)
    return value


def _remap_spec(spec: dict[str, Any], target_instance: str) -> dict[str, Any]:
    remapped = dict(spec)
    remapped["instance_id"] = target_instance
    source = dict(remapped.get("source") or {})
    if "instance_id" in source:
        source["instance_id"] = target_instance
    remapped["source"] = source
    return remapped


def _remap_bundle(
    doc: dict[str, Any], target_instance: str, run_digest: str | None
) -> dict[str, Any]:
    remapped = dict(doc)
    remapped["instance_id"] = target_instance
    if run_digest is not None:
        remapped["run_spec_sha256"] = run_digest
    remapped["bundle_sha256"] = compute_bundle_sha256(
        EvidenceBundle.model_validate(remapped)
    )
    return remapped


async def _bytes_iter(data: bytes) -> Any:
    yield data


__all__ = [
    "EXPORT_FORMAT",
    "EXPORT_ROOT_ENV",
    "EvidenceExporter",
    "EvidenceRestorer",
    "ExportArtifactEntry",
    "ExportBundleEntry",
    "ExportManifest",
    "RestoreReport",
    "resolve_confined_export_path",
    "resolve_export_root",
]
