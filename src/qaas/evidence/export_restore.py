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

import asyncio
import hashlib
import io
import json
import logging
import os
import stat
import tarfile
import tempfile
import threading
from collections.abc import AsyncIterator, Callable, Iterator, Mapping, Sequence
from contextlib import asynccontextmanager, contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO
from uuid import uuid4
from weakref import WeakKeyDictionary

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.exc import OperationalError

from qaas.contracts.canonical import canonical_json, canonical_sha256, run_spec_sha256
from qaas.contracts.common import CONTRACT_VERSION, RunStatus, parse_utc_timestamp
from qaas.contracts.models import EvidenceBundle, RunSpec
from qaas.contracts.validation import validate_contract
from qaas.evidence.completeness import (
    CompletenessEvaluator,
    assert_passing_qualification,
)
from qaas.evidence.errors import (
    CrossInstanceAccessError,
    DigestMismatchError,
    EvidenceError,
    EvidenceImmutableError,
    EvidenceNotFoundError,
    ExportIntegrityError,
    ExportRootNotConfiguredError,
    UploadConflictError,
)
from qaas.evidence.models import (
    ACCEPTED_PROPOSAL_STATUSES,
    ACTIVE_PROPOSAL_STATUSES,
    PROTECTED_PROPOSAL_STATUSES,
    ArtifactStatus,
    HoldScope,
)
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
from qaas.evidence.store import (
    EvidenceStore,
    RestoreJournal,
    _check_hold_compatible,
    _records_field_identical,
    use_restore_journal,
)
from qaas.evidence.telemetry import DEFAULT_METRICS, EvidenceMetrics, trace_operation

EXPORT_FORMAT = "q2-evidence-export/1"
EXPORT_ROOT_ENV = "QAAS_EXPORT_ROOT"
MAX_METADATA_BYTES = 16 * 1024 * 1024
_CHUNK = 64 * 1024

_logger = logging.getLogger(__name__)
_RESTORE_LOCKS_GUARD = threading.Lock()
_RESTORE_LOCKS: WeakKeyDictionary[
    asyncio.AbstractEventLoop, dict[str, asyncio.Lock]
] = WeakKeyDictionary()


@asynccontextmanager
async def _null_async_context() -> AsyncIterator[None]:
    yield


@asynccontextmanager
async def _serialized_restore(scope_key: str) -> AsyncIterator[None]:
    loop = asyncio.get_running_loop()
    with _RESTORE_LOCKS_GUARD:
        locks = _RESTORE_LOCKS.get(loop)
        if locks is None:
            locks = {}
            _RESTORE_LOCKS[loop] = locks
        lock = locks.get(scope_key)
        if lock is None:
            lock = asyncio.Lock()
            locks[scope_key] = lock
    async with lock:
        yield


def _restore_scope_key(target_instance: str, manifest: ExportManifest) -> str:
    digest = canonical_sha256(
        {
            "bundles": sorted(
                (entry.evidence_id, entry.bundle_sha256) for entry in manifest.bundles
            ),
            "artifacts": sorted(entry.artifact_id for entry in manifest.artifacts),
        }
    )
    return f"{target_instance}:{digest}"


def _is_concurrent_restore_race(exc: BaseException) -> bool:
    if isinstance(exc, OperationalError):
        text = str(exc).lower()
        return "locked" in text or "busy" in text
    if isinstance(exc, UploadConflictError):
        return exc.code == "upload_conflict" and "concurrent conflicting" in str(exc)
    if isinstance(exc, EvidenceImmutableError):
        text = str(exc)
        return (
            "concurrent bundle" in text
            or "already finalized with a different digest or bundle binding" in text
            or "already bound to another bundle" in text
            or "cannot finalize a new artifact after the attempt bundle is finalized"
            in text
        )
    if isinstance(exc, CrossInstanceAccessError):
        return "foreign or missing artifact" in str(exc)
    return False


@dataclass(frozen=True)
class _TargetState:
    holds: dict[str, EvidenceHold]
    artifacts: dict[str, StoredArtifact]
    plans: dict[tuple[str, int], RunEvidencePlan | None]
    defects: dict[str, EvidenceDefect]
    decisions: dict[str, RetentionDecision]
    proposals: dict[tuple[str, str], ProposalEvidenceRef]
    bundles: dict[str, BundleRecord | None]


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


def _require_export_root(export_root: Path | str | None) -> Path:
    if export_root is None or not str(export_root).strip():
        msg = f"{EXPORT_ROOT_ENV} (export_root) is not configured"
        raise ExportRootNotConfiguredError(msg)
    return Path(export_root)


def _confined_destination_parts(
    destination: Path | str, export_root: Path | str
) -> tuple[Path, tuple[str, ...]]:
    resolve_confined_export_path(destination, export_root=export_root, must_exist=False)
    configured = Path(export_root)
    try:
        root = configured.resolve(strict=True)
    except OSError as exc:
        msg = "configured export root is inaccessible"
        raise ExportRootNotConfiguredError(msg) from exc
    requested = Path(str(destination))
    candidate = requested if requested.is_absolute() else root / requested
    for base in (root, configured):
        try:
            rel = candidate.relative_to(base)
            return root, tuple(part for part in rel.parts if part not in ("", "."))
        except ValueError:
            continue
    msg = "export destination is outside the configured export root"
    raise ExportIntegrityError(msg)


class _AnchoredRoot:
    """Directory-FD anchored walker rejecting symlink swaps during filesystem I/O."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._fd: int | None = None

    def __enter__(self) -> _AnchoredRoot:
        try:
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError as exc:
            msg = "export root could not be opened safely"
            raise ExportIntegrityError(msg) from exc
        self._fd = fd
        self.reverify()
        return self

    def __exit__(self, *args: Any) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    @property
    def fd(self) -> int:
        if self._fd is None:
            raise RuntimeError("anchored root is not open")
        return self._fd

    def reverify(self) -> None:
        try:
            current = self.root.stat(follow_symlinks=False)
            opened = os.fstat(self.fd)
        except OSError as exc:
            msg = "export root changed during filesystem operation"
            raise ExportIntegrityError(msg) from exc
        if not stat.S_ISDIR(current.st_mode) or not os.path.samestat(current, opened):
            msg = "export root changed during filesystem operation"
            raise ExportIntegrityError(msg)

    @contextmanager
    def walk(
        self,
        parts: Sequence[str],
        *,
        base_fd: int | None = None,
        create: bool = False,
        missing_message: str = "export path contains an unsafe directory component",
    ) -> Iterator[int]:
        with _walk_dir_fd(
            self.fd if base_fd is None else base_fd,
            parts,
            create=create,
            missing_message=missing_message,
        ) as current_fd:
            self.reverify()
            yield current_fd


def _atomic_write_at(dir_fd: int, name: str, data: bytes) -> None:
    if not name or name in (".", "..") or "/" in name or "\x00" in name:
        msg = "unsafe export file name"
        raise ExportIntegrityError(msg)
    try:
        existing = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        existing = None
    except OSError as exc:
        msg = "export target could not be inspected safely"
        raise ExportIntegrityError(msg) from exc
    if existing is not None and (
        stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode)
    ):
        msg = "refusing to overwrite non-regular export target"
        raise ExportIntegrityError(msg)
    tmp_name = f".{name}.tmp-{os.getpid()}-{uuid4().hex[:12]}"
    try:
        fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=dir_fd,
        )
    except OSError as exc:
        msg = "export temporary file could not be created"
        raise ExportIntegrityError(msg) from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fchmod(handle.fileno(), 0o600)
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        with suppress(FileNotFoundError):
            os.unlink(tmp_name, dir_fd=dir_fd)
        raise


@contextmanager
def _walk_dir_fd(
    start_fd: int,
    parts: Sequence[str],
    *,
    create: bool = False,
    missing_message: str,
) -> Iterator[int]:
    current_fd = start_fd
    owned: list[int] = []
    try:
        for part in parts:
            if part in ("", ".", ".."):
                msg = "unsafe export path segment"
                raise ExportIntegrityError(msg)
            try:
                child_fd = os.open(
                    part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=current_fd,
                )
            except FileNotFoundError:
                if not create:
                    raise ExportIntegrityError(missing_message) from None
                with suppress(FileExistsError):
                    os.mkdir(part, mode=0o700, dir_fd=current_fd)
                try:
                    child_fd = os.open(
                        part,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                        dir_fd=current_fd,
                    )
                except OSError as exc:
                    raise ExportIntegrityError(missing_message) from exc
            except OSError as exc:
                raise ExportIntegrityError(missing_message) from exc
            owned.append(child_fd)
            try:
                st = os.stat(part, dir_fd=current_fd, follow_symlinks=False)
            except OSError as exc:
                msg = "export directory changed during traversal"
                raise ExportIntegrityError(msg) from exc
            if not stat.S_ISDIR(st.st_mode) or not os.path.samestat(
                st, os.fstat(child_fd)
            ):
                msg = "export directory changed during traversal"
                raise ExportIntegrityError(msg)
            current_fd = child_fd
        yield current_fd
    finally:
        for fd in reversed(owned):
            os.close(fd)


def _open_regular_source(confined: Path) -> BinaryIO:
    try:
        fd = os.open(confined, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        msg = "export source could not be opened safely"
        raise ExportIntegrityError(msg) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            msg = "restore source must be a regular file"
            raise ExportIntegrityError(msg)
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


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


class RestoreCompensationError(ExportIntegrityError):
    """Restore failed and compensating rollback or blob cleanup also failed."""

    def __init__(
        self,
        message: str,
        *,
        original_error: BaseException,
        compensation_errors: list[BaseException],
    ) -> None:
        super().__init__(message)
        self.original_error = original_error
        self.compensation_errors = tuple(compensation_errors)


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
        self.export_root = resolve_export_root(export_root)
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
        bundle_referenced_ids: set[str] = set()
        excluded_quarantined = 0

        for evidence_id in sorted(set(evidence_ids)):
            bundle = await self.registry.get_bundle(
                instance_id=instance_id, evidence_id=evidence_id
            )
            bundle_referenced_ids.update(item.artifact_id for item in bundle.artifacts)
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
                    and artifact.artifact_id not in bundle_referenced_ids
                ):
                    excluded_quarantined += 1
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

        exported_bundle_ids = {entry.evidence_id for entry in bundle_entries}
        exported_artifact_ids = set(all_artifacts)
        exported_run_ids = {entry.run_id for entry in bundle_entries}
        defects = [
            item
            for item in await self.store.list_defects(instance_id)
            if item.evidence_id in exported_bundle_ids
            or (
                item.evidence_id is None
                and item.artifact_id is not None
                and item.artifact_id in exported_artifact_ids
            )
        ]
        holds = [
            item
            for item in await self.store.list_holds(instance_id, active_only=False)
            if (
                item.scope == HoldScope.BUNDLE and item.target_id in exported_bundle_ids
            )
            or (
                item.scope == HoldScope.ARTIFACT
                and item.target_id in exported_artifact_ids
            )
            or (item.scope == HoldScope.RUN and item.target_id in exported_run_ids)
        ]
        proposals = [
            item
            for item in await self.store.list_proposal_refs(instance_id)
            if item.evidence_id in exported_bundle_ids
        ]
        retention = [
            item
            for item in await self.store.list_retention_decisions(instance_id)
            if item.artifact_id in exported_artifact_ids
        ]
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
            "quarantined_bundle_referenced": sum(
                1
                for item in artifact_entries
                if item.status == "quarantined"
                and item.artifact_id in bundle_referenced_ids
            ),
            "quarantined_excluded": excluded_quarantined,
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
        root, parts = self._destination_parts(destination, export_root)
        payload = await self.build_payload(
            instance_id=instance_id,
            evidence_ids=evidence_ids,
            include_quarantined=include_quarantined,
        )
        await self._write_directory(payload, root, parts)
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
        root, parts = self._destination_parts(destination, export_root)
        if not parts:
            msg = "export tar destination must name a file inside the export root"
            raise ExportIntegrityError(msg)
        payload = await self.build_payload(
            instance_id=instance_id,
            evidence_ids=evidence_ids,
            include_quarantined=include_quarantined,
        )
        buffer = io.BytesIO()
        with tarfile.open(
            fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT
        ) as archive:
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
        with (
            _AnchoredRoot(root) as anchored,
            anchored.walk(parts[:-1], create=True) as parent_fd,
        ):
            anchored.reverify()
            _atomic_write_at(parent_fd, parts[-1], buffer.getvalue())
        return payload.manifest

    def _confine_destination(
        self, destination: Path, export_root: Path | str | None
    ) -> Path:
        effective_root = (
            resolve_export_root(export_root)
            if export_root is not None
            else self.export_root
        )
        root = _require_export_root(effective_root)
        return resolve_confined_export_path(
            destination, export_root=root, must_exist=False
        )

    def _destination_parts(
        self, destination: Path, export_root: Path | str | None
    ) -> tuple[Path, tuple[str, ...]]:
        effective_root = (
            resolve_export_root(export_root)
            if export_root is not None
            else self.export_root
        )
        root = _require_export_root(effective_root)
        return _confined_destination_parts(destination, root)

    @staticmethod
    async def _write_directory(
        payload: _ExportPayload, root: Path, parts: Sequence[str]
    ) -> None:
        with (
            _AnchoredRoot(root) as anchored,
            anchored.walk(parts, create=True) as dest_fd,
        ):
            for name, data in _all_files(payload):
                rel_parts = PurePosixPath(_safe_relative_path(name)).parts
                with anchored.walk(
                    rel_parts[:-1], base_fd=dest_fd, create=True
                ) as parent_fd:
                    anchored.reverify()
                    _atomic_write_at(parent_fd, rel_parts[-1], data)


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
        self.export_root = resolve_export_root(export_root)
        self.metrics = metrics
        self._in_process_serialization = True

    def _confine_source(self, source: Path, export_root: Path | str | None) -> Path:
        effective_root = (
            resolve_export_root(export_root)
            if export_root is not None
            else self.export_root
        )
        root = _require_export_root(effective_root)
        return resolve_confined_export_path(source, export_root=root, must_exist=True)

    async def restore_directory(
        self,
        source: Path,
        *,
        target_instance_id: str | None = None,
        caller_instance_id: str | None = None,
        export_root: Path | str | None = None,
    ) -> RestoreReport:
        """Restore from an exported directory and verify digest parity."""
        root = self._confine_source(source, export_root).resolve()
        with _AnchoredRoot(root) as anchored:
            manifest_bytes = _read_bounded_at(
                anchored.fd, ("manifest.json",), MAX_METADATA_BYTES
            )
            manifest = _parse_manifest(manifest_bytes)
            _check_caller_instance(manifest, target_instance_id, caller_instance_id)
            files: dict[str, bytes] = {}
            for bundle_entry in manifest.bundles:
                parts = _manifest_member_parts(bundle_entry.path, prefix="bundles/")
                files[bundle_entry.path] = _read_bounded_at(
                    anchored.fd, parts, MAX_METADATA_BYTES
                )
            for artifact_entry in manifest.artifacts:
                parts = _manifest_member_parts(
                    artifact_entry.object_path, prefix="objects/sha256/"
                )
                files[artifact_entry.object_path] = _read_bounded_at(
                    anchored.fd, parts, DEFAULT_MAX_ARTIFACT_BYTES
                )
            for name in _AUDIT_FILES:
                files[name] = _read_bounded_at(
                    anchored.fd, PurePosixPath(name).parts, MAX_METADATA_BYTES
                )
        return await self._restore_files(
            manifest,
            files,
            target_instance_id=target_instance_id,
            caller_instance_id=caller_instance_id,
        )

    async def restore_tar(
        self,
        source: Path,
        *,
        target_instance_id: str | None = None,
        caller_instance_id: str | None = None,
        export_root: Path | str | None = None,
    ) -> RestoreReport:
        """Restore from a ``.tar`` export, rejecting traversal links and tampering."""
        confined = self._confine_source(source, export_root)
        files: dict[str, bytes] = {}
        try:
            with (
                _open_regular_source(confined) as handle,
                tarfile.open(fileobj=handle, mode="r:") as archive,
            ):
                for member in archive:
                    _safe_relative_path(member.name)
                    if member.issym() or member.islnk() or member.isdev():
                        msg = "export archive link rejected"
                        raise ExportIntegrityError(msg)
                    if member.isdir():
                        continue
                    if not member.isfile():
                        msg = "unsupported export archive member"
                        raise ExportIntegrityError(msg)
                    limit = (
                        DEFAULT_MAX_ARTIFACT_BYTES
                        if member.name.startswith("objects/sha256/")
                        else MAX_METADATA_BYTES
                    )
                    if member.size > limit:
                        msg = "export archive member exceeds size limit"
                        raise ExportIntegrityError(msg)
                    extracted = archive.extractfile(member)
                    if extracted is None:
                        msg = "unreadable export archive member"
                        raise ExportIntegrityError(msg)
                    data = extracted.read(limit + 1)
                    if len(data) > limit or member.name in files:
                        msg = "oversized or duplicate export archive member"
                        raise ExportIntegrityError(msg)
                    files[member.name] = data
        except tarfile.TarError as exc:
            msg = "corrupt export tar archive"
            raise ExportIntegrityError(msg) from exc
        except OSError as exc:
            msg = "export archive could not be read"
            raise ExportIntegrityError(msg) from exc
        if "manifest.json" not in files:
            msg = "export archive missing manifest.json"
            raise ExportIntegrityError(msg)
        manifest = _parse_manifest(files.pop("manifest.json"))
        _check_caller_instance(manifest, target_instance_id, caller_instance_id)
        return await self._restore_files(
            manifest,
            files,
            target_instance_id=target_instance_id,
            caller_instance_id=caller_instance_id,
        )

    async def _restore_files(
        self,
        manifest: ExportManifest,
        files: dict[str, bytes],
        *,
        target_instance_id: str | None,
        caller_instance_id: str | None = None,
    ) -> RestoreReport:
        _check_caller_instance(manifest, target_instance_id, caller_instance_id)
        for bundle_entry in manifest.bundles:
            _manifest_member_parts(bundle_entry.path, prefix="bundles/")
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

            try:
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
                decisions = [
                    RetentionDecision.model_validate(item)
                    for item in _load_json(files["audit/retention.json"], list)
                ]
            except ValidationError as exc:
                msg = "export audit metadata failed schema validation"
                raise ExportIntegrityError(msg) from exc
            for audit_record in (*defects, *holds, *proposals, *decisions):
                if getattr(audit_record, "instance_id", None) != manifest.instance_id:
                    raise CrossInstanceAccessError(
                        "export audit record crosses instance boundary"
                    )

            remapped_plans: list[RunEvidencePlan] = []
            remapped_spec_digests: dict[tuple[str, int], str] = {}
            for plan in plans:
                if plan.instance_id != manifest.instance_id:
                    raise CrossInstanceAccessError(
                        "export plan crosses instance boundary"
                    )
                try:
                    source_spec = RunSpec.model_validate(plan.run_spec)
                except ValidationError as exc:
                    msg = "export plan RunSpec failed schema validation"
                    raise ExportIntegrityError(msg) from exc
                if run_spec_sha256(plan.run_spec) != plan.run_spec_sha256:
                    msg = "export plan run_spec_sha256 does not match RunSpec"
                    raise DigestMismatchError(msg)
                if source_spec.instance_id != plan.instance_id:
                    raise CrossInstanceAccessError(
                        "export plan instance_id differs from RunSpec"
                    )
                if source_spec.run_id != plan.run_id:
                    msg = "export plan run_id differs from RunSpec"
                    raise ExportIntegrityError(msg)
                if target_instance_id is None:
                    remapped = plan
                else:
                    new_spec = _remap_spec(plan.run_spec, target_instance)
                    RunSpec.model_validate(new_spec)
                    new_digest = run_spec_sha256(new_spec)
                    remapped_spec_digests[(plan.run_id, plan.attempt)] = new_digest
                    remapped = plan.model_copy(
                        update={
                            "instance_id": target_instance,
                            "run_spec": new_spec,
                            "run_spec_sha256": new_digest,
                        }
                    )
                remapped_plans.append(remapped)

            prepared_bundles: list[
                tuple[BundleRecord, list[ShardExecutionResult], list[str]]
            ] = []
            for entry in manifest.bundles:
                raw = files[entry.path]
                if len(raw) != entry.size_bytes or (
                    f"sha256:{hashlib.sha256(raw).hexdigest()}" != entry.digest
                ):
                    msg = "restored bundle file digest mismatch"
                    raise ExportIntegrityError(msg)
                doc = _load_json(raw, dict)
                validation = validate_contract("EvidenceBundle", doc)
                if not validation.valid:
                    msg = "restored bundle failed contract validation"
                    raise ExportIntegrityError(msg)
                if (
                    doc["evidence_id"] != entry.evidence_id
                    or doc["run_id"] != entry.run_id
                    or doc["attempt"] != entry.attempt
                    or doc["bundle_sha256"] != entry.bundle_sha256
                    or compute_bundle_sha256(EvidenceBundle.model_validate(doc))
                    != entry.bundle_sha256
                ):
                    msg = "restored bundle canonical digest mismatch"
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
                bound_ids = [item["artifact_id"] for item in target_doc["artifacts"]]
                prepared_bundles.append(
                    (
                        BundleRecord(
                            evidence_id=target_doc["evidence_id"],
                            instance_id=target_instance,
                            run_id=target_doc["run_id"],
                            attempt=target_doc["attempt"],
                            bundle=target_doc,
                            finalized_at=parse_utc_timestamp(manifest.created_at),
                        ),
                        shards,
                        bound_ids,
                    )
                )

            artifacts_by_id = {item.artifact_id: item for item in artifacts}
            manifest_entries_by_id = {
                item.artifact_id: item for item in manifest.artifacts
            }
            if (
                len(artifacts_by_id) != len(artifacts)
                or len(manifest_entries_by_id) != len(manifest.artifacts)
                or set(artifacts_by_id) != set(manifest_entries_by_id)
            ):
                msg = "export artifact manifest and audit records are inconsistent"
                raise ExportIntegrityError(msg)
            if len({b.evidence_id for b in manifest.bundles}) != len(manifest.bundles):
                msg = "export manifest contains duplicate bundle IDs"
                raise ExportIntegrityError(msg)

            remapped_holds = [
                item.model_copy(update={"instance_id": target_instance})
                for item in holds
            ]
            remapped_defects = [
                item.model_copy(update={"instance_id": target_instance})
                for item in defects
            ]
            remapped_proposals = [
                item.model_copy(update={"instance_id": target_instance})
                for item in proposals
            ]
            remapped_decisions = [
                item.model_copy(update={"instance_id": target_instance})
                for item in decisions
            ]

            static_artifacts: list[
                tuple[ExportArtifactEntry, StoredArtifact, bytes]
            ] = []
            for artifact_entry in manifest.artifacts:
                _manifest_member_parts(
                    artifact_entry.object_path, prefix="objects/sha256/"
                )
                raw = files[artifact_entry.object_path]
                digest = f"sha256:{hashlib.sha256(raw).hexdigest()}"
                if (
                    digest != artifact_entry.digest
                    or len(raw) != artifact_entry.size_bytes
                ):
                    msg = "restored artifact object digest mismatch"
                    raise ExportIntegrityError(msg)
                record = artifacts_by_id.get(artifact_entry.artifact_id)
                if record is None:
                    msg = "export manifest references an unknown artifact record"
                    raise ExportIntegrityError(msg)
                if (
                    record.instance_id != manifest.instance_id
                    or record.run_id != artifact_entry.run_id
                    or record.attempt != artifact_entry.attempt
                    or record.shard_id != artifact_entry.shard_id
                    or record.evidence_id != artifact_entry.evidence_id
                    or record.digest != artifact_entry.digest
                    or record.size_bytes != artifact_entry.size_bytes
                ):
                    raise CrossInstanceAccessError(
                        "export artifact metadata does not match manifest"
                    )
                static_artifacts.append((artifact_entry, record, raw))

            _reject_conflicting_duplicates(
                remapped_defects, lambda item: item.defect_id, "defect_id"
            )
            _reject_conflicting_duplicates(
                remapped_decisions, lambda item: item.decision_id, "decision_id"
            )
            _reject_conflicting_duplicates(
                remapped_proposals,
                lambda item: (item.proposal_id, item.evidence_id),
                "proposal link",
            )

            exported_bundle_ids = {
                bundle_record.evidence_id for bundle_record, _, _ in prepared_bundles
            }
            exported_artifact_ids = set(artifacts_by_id)
            exported_run_ids = {p.run_id for p in remapped_plans} | {
                b.run_id for b, _, _ in prepared_bundles
            }
            plan_by_key = {(p.run_id, p.attempt): p for p in remapped_plans}
            evaluator = CompletenessEvaluator()

            for bundle_rec, _shards, _bound_ids in prepared_bundles:
                bundle_plan = plan_by_key.get((bundle_rec.run_id, bundle_rec.attempt))
                if bundle_plan is None:
                    msg = "restore bundle has no matching validated run plan"
                    raise ExportIntegrityError(msg)
                _validate_bundle_semantics(
                    bundle_rec=bundle_rec,
                    plan=bundle_plan,
                    all_records=artifacts,
                    artifacts_by_id=artifacts_by_id,
                    manifest_entries_by_id=manifest_entries_by_id,
                    evaluator=evaluator,
                )

            for hold in remapped_holds:
                hold_in_scope = (
                    (
                        hold.scope == HoldScope.BUNDLE
                        and hold.target_id in exported_bundle_ids
                    )
                    or (
                        hold.scope == HoldScope.ARTIFACT
                        and hold.target_id in exported_artifact_ids
                    )
                    or (
                        hold.scope == HoldScope.RUN
                        and hold.target_id in exported_run_ids
                    )
                )
                if not hold_in_scope:
                    msg = "restore hold target is outside export scope"
                    raise ExportIntegrityError(msg)

            for defect in remapped_defects:
                defect_in_scope = defect.evidence_id in exported_bundle_ids or (
                    defect.evidence_id is None
                    and defect.artifact_id is not None
                    and defect.artifact_id in exported_artifact_ids
                )
                if not defect_in_scope:
                    msg = "restore defect target is outside export scope"
                    raise ExportIntegrityError(msg)

            for proposal in remapped_proposals:
                if proposal.evidence_id not in exported_bundle_ids:
                    msg = "restore proposal link target is outside export scope"
                    raise ExportIntegrityError(msg)

            for decision in remapped_decisions:
                if decision.artifact_id not in exported_artifact_ids:
                    msg = "restore retention decision artifact is outside export scope"
                    raise ExportIntegrityError(msg)

            scope_key = _restore_scope_key(target_instance, manifest)
            lock_context = (
                _serialized_restore(scope_key)
                if self._in_process_serialization
                else _null_async_context()
            )
            async with lock_context:
                for write_attempt in range(3):
                    state = await self._read_target_state(
                        target_instance, remapped_plans, prepared_bundles
                    )
                    prepared_artifacts = self._validate_against_target(
                        target_instance=target_instance,
                        state=state,
                        static_artifacts=static_artifacts,
                        remapped_plans=remapped_plans,
                        prepared_bundles=prepared_bundles,
                        remapped_holds=remapped_holds,
                        remapped_defects=remapped_defects,
                        remapped_proposals=remapped_proposals,
                        remapped_decisions=remapped_decisions,
                    )
                    missing_blobs = await self._collect_missing_blobs(
                        prepared_artifacts
                    )
                    journal = RestoreJournal()
                    created_keys: list[str] = []
                    try:
                        for storage_key, artifact_entry, raw in missing_blobs:
                            created_keys.append(storage_key)
                            await self.blobs.write_stream(
                                storage_key,
                                _bytes_iter(raw),
                                max_bytes=max(len(raw), 1),
                                expected_digest=artifact_entry.digest,
                                media_type=artifact_entry.media_type,
                            )
                            await _verify_stored_object(
                                self.blobs,
                                storage_key,
                                artifact_entry.digest,
                                len(raw),
                            )

                        with use_restore_journal(journal):
                            for plan in remapped_plans:
                                await self.store.upsert_plan(plan)

                            for (
                                _artifact_entry,
                                record,
                                storage_key,
                                _,
                            ) in prepared_artifacts:
                                prior = state.artifacts.get(record.artifact_id)
                                deferred_evidence = (
                                    prior.evidence_id
                                    if prior is not None
                                    else (
                                        None
                                        if record.evidence_id in exported_bundle_ids
                                        else record.evidence_id
                                    )
                                )
                                await self.store.put_artifact(
                                    record.model_copy(
                                        update={
                                            "instance_id": target_instance,
                                            "evidence_id": deferred_evidence,
                                            "uri": self.blobs.uri_for(storage_key),
                                            "storage_key": storage_key,
                                        }
                                    )
                                )

                            for bundle_record, shards, bound_ids in prepared_bundles:
                                await self.store.save_bundle(
                                    bundle_record,
                                    shards,
                                    artifact_ids=bound_ids,
                                    check_verified_snapshot=False,
                                )
                                needs_binding = [
                                    aid
                                    for aid in bound_ids
                                    if not (
                                        aid in state.artifacts
                                        and state.artifacts[aid].evidence_id
                                        == bundle_record.evidence_id
                                    )
                                ]
                                if needs_binding:
                                    await self.store.bind_artifacts_to_bundle(
                                        bundle_record.evidence_id,
                                        needs_binding,
                                    )

                            for defect in remapped_defects:
                                await self.store.add_defect(defect)
                            for hold in remapped_holds:
                                await self.store.put_hold(hold)
                            for proposal in remapped_proposals:
                                pair = (proposal.proposal_id, proposal.evidence_id)
                                if pair not in state.proposals:
                                    await self.store.link_proposal(proposal)
                            for decision in remapped_decisions:
                                await self.store.add_retention_decision(decision)

                        registry = EvidenceRegistry(self.store, self.blobs)
                        for entry in manifest.bundles:
                            restored_bundle = await registry.get_bundle(
                                instance_id=target_instance,
                                evidence_id=entry.evidence_id,
                            )
                            if (
                                target_instance_id is None
                                and restored_bundle.bundle_sha256 != entry.bundle_sha256
                            ) or (
                                target_instance_id is not None
                                and restored_bundle.instance_id != target_instance
                            ):
                                msg = "post-restore bundle parity check failed"
                                raise ExportIntegrityError(msg)
                    except BaseException as exc:
                        await self._compensate_failed_restore(
                            target_instance, journal, created_keys, exc
                        )
                        if write_attempt < 2 and _is_concurrent_restore_race(exc):
                            await asyncio.sleep(0.01 * (write_attempt + 1))
                            continue
                        if isinstance(exc, EvidenceError):
                            raise
                        msg = "restore failed while writing target evidence"
                        raise ExportIntegrityError(msg) from exc
                    break

            self.metrics.restore_operations.add(1, {"status": "verified"})
            return RestoreReport(
                export_id=manifest.export_id,
                source_instance_id=manifest.instance_id,
                target_instance_id=target_instance,
                bundles_restored=len(manifest.bundles),
                artifacts_restored=len(manifest.artifacts),
                objects_verified=len(prepared_artifacts),
                defects_restored=len(defects),
                holds_restored=len(holds),
            )

    async def _read_target_state(
        self,
        target_instance: str,
        remapped_plans: Sequence[RunEvidencePlan],
        prepared_bundles: Sequence[
            tuple[BundleRecord, list[ShardExecutionResult], list[str]]
        ],
    ) -> _TargetState:
        holds = {
            item.hold_id: item
            for item in await self.store.list_holds(target_instance, active_only=False)
        }
        artifacts = {
            item.artifact_id: item
            for item in await self.store.list_artifacts(target_instance)
        }
        plans: dict[tuple[str, int], RunEvidencePlan | None] = {}
        for plan in remapped_plans:
            key = (plan.run_id, plan.attempt)
            if key not in plans:
                plans[key] = await self.store.get_plan(
                    target_instance, plan.run_id, plan.attempt
                )
        defects = {
            item.defect_id: item
            for item in await self.store.list_defects(target_instance)
        }
        decisions = {
            item.decision_id: item
            for item in await self.store.list_retention_decisions(target_instance)
        }
        proposals = {
            (item.proposal_id, item.evidence_id): item
            for item in await self.store.list_proposal_refs(target_instance)
        }
        bundles: dict[str, BundleRecord | None] = {}
        for bundle_rec, _, _ in prepared_bundles:
            bundles[bundle_rec.evidence_id] = await self.store.get_bundle(
                target_instance, bundle_rec.evidence_id
            )
        return _TargetState(
            holds=holds,
            artifacts=artifacts,
            plans=plans,
            defects=defects,
            decisions=decisions,
            proposals=proposals,
            bundles=bundles,
        )

    def _validate_against_target(
        self,
        *,
        target_instance: str,
        state: _TargetState,
        static_artifacts: Sequence[tuple[ExportArtifactEntry, StoredArtifact, bytes]],
        remapped_plans: Sequence[RunEvidencePlan],
        prepared_bundles: Sequence[
            tuple[BundleRecord, list[ShardExecutionResult], list[str]]
        ],
        remapped_holds: Sequence[EvidenceHold],
        remapped_defects: Sequence[EvidenceDefect],
        remapped_proposals: Sequence[ProposalEvidenceRef],
        remapped_decisions: Sequence[RetentionDecision],
    ) -> list[tuple[ExportArtifactEntry, StoredArtifact, str, bytes]]:
        for plan in remapped_plans:
            prior_plan = state.plans[(plan.run_id, plan.attempt)]
            if prior_plan is not None and (
                prior_plan.instance_id != target_instance
                or not _records_field_identical(prior_plan, plan)
            ):
                msg = "restore plan conflicts with existing plan"
                raise ExportIntegrityError(msg)

        prepared: list[tuple[ExportArtifactEntry, StoredArtifact, str, bytes]] = []
        for entry, record, raw in static_artifacts:
            prior = state.artifacts.get(record.artifact_id)
            if prior is not None and (
                prior.run_id != record.run_id
                or prior.attempt != record.attempt
                or prior.shard_id != record.shard_id
                or prior.digest != record.digest
                or prior.declared_digest != record.declared_digest
                or prior.size_bytes != record.size_bytes
                or prior.media_type != record.media_type
                or prior.artifact_type != record.artifact_type
                or prior.filename != sanitize_filename(record.filename)
                or prior.evidence_id not in (None, record.evidence_id)
            ):
                msg = "restore artifact identity conflicts with existing record"
                raise ExportIntegrityError(msg)
            safe_name = sanitize_filename(record.filename)
            folder = (
                "quarantine"
                if record.status == ArtifactStatus.QUARANTINED
                else "originals"
            )
            computed_key = normalize_storage_key(
                f"{folder}/{target_instance}/{record.run_id}/{record.attempt}/"
                f"{record.artifact_id}/{safe_name}"
            )
            storage_key = prior.storage_key if prior is not None else computed_key
            prepared.append((entry, record, storage_key, raw))

        for bundle_rec, _, _ in prepared_bundles:
            prior_bundle = state.bundles[bundle_rec.evidence_id]
            if prior_bundle is not None and (
                prior_bundle.instance_id != target_instance
                or prior_bundle.bundle["bundle_sha256"]
                != bundle_rec.bundle["bundle_sha256"]
            ):
                msg = "restore bundle identity conflicts with existing record"
                raise ExportIntegrityError(msg)

        for hold in remapped_holds:
            existing_hold = state.holds.get(hold.hold_id)
            if existing_hold is not None:
                try:
                    _check_hold_compatible(existing_hold, hold)
                except EvidenceImmutableError as exc:
                    msg = "restore cannot overwrite or release an existing hold"
                    raise ExportIntegrityError(msg) from exc

        for defect in remapped_defects:
            prior_defect = state.defects.get(defect.defect_id)
            if prior_defect is not None and not _records_field_identical(
                prior_defect, defect
            ):
                msg = "restore defect conflicts with existing record"
                raise ExportIntegrityError(msg)

        for decision in remapped_decisions:
            prior_decision = state.decisions.get(decision.decision_id)
            if prior_decision is not None and not _records_field_identical(
                prior_decision, decision
            ):
                msg = "restore retention decision conflicts with existing record"
                raise ExportIntegrityError(msg)

        for proposal in remapped_proposals:
            pair = (proposal.proposal_id, proposal.evidence_id)
            prior_proposal = state.proposals.get(pair)
            if prior_proposal is not None and not _proposal_link_compatible(
                prior_proposal, proposal
            ):
                msg = "restore proposal link conflicts with existing record"
                raise ExportIntegrityError(msg)
        return prepared

    async def _collect_missing_blobs(
        self,
        prepared_artifacts: Sequence[
            tuple[ExportArtifactEntry, StoredArtifact, str, bytes]
        ],
    ) -> list[tuple[str, ExportArtifactEntry, bytes]]:
        missing: list[tuple[str, ExportArtifactEntry, bytes]] = []
        seen_keys: set[str] = set()
        for artifact_entry, _record, storage_key, raw in prepared_artifacts:
            if await self.blobs.exists(storage_key):
                await _verify_stored_object(
                    self.blobs,
                    storage_key,
                    artifact_entry.digest,
                    artifact_entry.size_bytes,
                )
            elif storage_key not in seen_keys:
                seen_keys.add(storage_key)
                missing.append((storage_key, artifact_entry, raw))
        return missing

    async def _compensate_failed_restore(
        self,
        target_instance: str,
        journal: RestoreJournal,
        created_keys: Sequence[str],
        exc: BaseException,
    ) -> None:
        compensation_errors: list[BaseException] = []
        compensation_labels: list[str] = []
        row_rollback_failed = False
        if journal.has_changes():
            try:
                await self.store.rollback_restore(journal.to_rollback(target_instance))
            except BaseException as rollback_exc:
                row_rollback_failed = True
                compensation_errors.append(rollback_exc)
                compensation_labels.append(
                    f"row rollback failed ({type(rollback_exc).__name__})"
                )
                _logger.error(
                    "evidence restore row rollback failed: %s",
                    type(rollback_exc).__name__,
                )
        if not row_rollback_failed and created_keys:
            try:
                in_use = await self.store.storage_keys_in_use(created_keys)
            except BaseException as ref_exc:
                in_use = set(created_keys)
                compensation_errors.append(ref_exc)
                compensation_labels.append(
                    f"blob reference check failed ({type(ref_exc).__name__})"
                )
            for created_key in reversed(created_keys):
                if created_key in in_use:
                    continue
                try:
                    await self.blobs.delete(created_key)
                except BaseException as blob_exc:
                    compensation_errors.append(blob_exc)
                    compensation_labels.append(
                        f"blob cleanup failed ({type(blob_exc).__name__})"
                    )
                    _logger.error(
                        "evidence restore blob cleanup failed: %s",
                        type(blob_exc).__name__,
                    )
        if compensation_errors:
            msg = f"restore failed ({type(exc).__name__}); compensating " + "; ".join(
                compensation_labels
            )
            raise RestoreCompensationError(
                msg,
                original_error=exc,
                compensation_errors=compensation_errors,
            ) from exc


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


def _proposal_link_compatible(
    existing: ProposalEvidenceRef, candidate: ProposalEvidenceRef
) -> bool:
    if existing.instance_id != candidate.instance_id:
        return False
    if existing.proposal_status == candidate.proposal_status:
        return True
    if (
        existing.proposal_status in ACCEPTED_PROPOSAL_STATUSES
        and candidate.proposal_status in PROTECTED_PROPOSAL_STATUSES
    ):
        return True
    return (
        existing.proposal_status in ACTIVE_PROPOSAL_STATUSES
        and candidate.proposal_status in ACTIVE_PROPOSAL_STATUSES
    )


def _reject_conflicting_duplicates(
    items: Sequence[Any], key_fn: Callable[[Any], Any], label: str
) -> None:
    seen: dict[Any, Any] = {}
    for item in items:
        item_key = key_fn(item)
        if item_key in seen and not _records_field_identical(seen[item_key], item):
            msg = f"export contains conflicting duplicate {label} records"
            raise ExportIntegrityError(msg)
        seen[item_key] = item


def _validate_bundle_semantics(
    *,
    bundle_rec: BundleRecord,
    plan: RunEvidencePlan,
    all_records: Sequence[StoredArtifact],
    artifacts_by_id: Mapping[str, StoredArtifact],
    manifest_entries_by_id: Mapping[str, ExportArtifactEntry],
    evaluator: CompletenessEvaluator,
) -> None:
    doc = bundle_rec.bundle
    doc_artifacts = doc["artifacts"]
    doc_ids = [item["artifact_id"] for item in doc_artifacts]
    bundle_ids = set(doc_ids)
    if len(bundle_ids) != len(doc_ids):
        msg = "bundle manifest contains duplicate artifact IDs"
        raise ExportIntegrityError(msg)

    audit_bound_ids = {
        rec.artifact_id
        for rec in all_records
        if rec.evidence_id == bundle_rec.evidence_id
    }
    manifest_bound_ids = {
        entry.artifact_id
        for entry in manifest_entries_by_id.values()
        if entry.evidence_id == bundle_rec.evidence_id
    }
    if not (bundle_ids == audit_bound_ids == manifest_bound_ids):
        msg = "bundle artifact IDs do not match export artifact scope"
        raise ExportIntegrityError(msg)

    for item in doc_artifacts:
        aid = item["artifact_id"]
        record = artifacts_by_id.get(aid)
        entry = manifest_entries_by_id.get(aid)
        if (
            record is None
            or entry is None
            or item["digest"] != record.digest
            or item["digest"] != entry.digest
            or item["size_bytes"] != record.size_bytes
            or item["size_bytes"] != entry.size_bytes
            or item["media_type"] != record.media_type
            or item["media_type"] != entry.media_type
            or record.evidence_id != bundle_rec.evidence_id
            or entry.evidence_id != bundle_rec.evidence_id
        ):
            msg = "bundle artifact manifest metadata mismatch"
            raise ExportIntegrityError(msg)

    results: dict[str, ShardExecutionResult] = {}
    try:
        for shard in doc["shards"]:
            result = ShardExecutionResult(
                shard_id=shard["shard_id"],
                attempt=shard["attempt"],
                terminal_classification=shard["terminal_classification"],
                previous_attempt_id=shard["previous_attempt_id"],
            )
            if result.shard_id in results:
                msg = "bundle contains duplicate shard entries"
                raise ExportIntegrityError(msg)
            results[result.shard_id] = result
    except ValidationError as exc:
        msg = "bundle shard entries failed schema validation"
        raise ExportIntegrityError(msg) from exc

    candidate_artifacts = [
        rec.model_copy(
            update={
                "status": (
                    ArtifactStatus.VERIFIED
                    if rec.artifact_id in bundle_ids
                    else rec.status
                )
            }
        )
        for rec in all_records
        if rec.run_id == bundle_rec.run_id and rec.attempt == bundle_rec.attempt
    ]
    recomputed_shards = evaluator.materialize_shards(plan, results, candidate_artifacts)
    if [s.model_dump(mode="json") for s in recomputed_shards] != doc["shards"]:
        msg = "bundle shard claims do not match plan and restored artifacts"
        raise ExportIntegrityError(msg)
    recomputed_completeness = evaluator.evaluate(plan, results, candidate_artifacts)
    if recomputed_completeness.model_dump(mode="json") != doc["completeness"]:
        msg = "bundle completeness claims do not match re-evaluated completeness"
        raise ExportIntegrityError(msg)
    if doc["status"] == RunStatus.PASSED.value:
        try:
            model = EvidenceBundle.model_validate(doc)
        except ValidationError as exc:
            msg = "passing bundle failed schema validation"
            raise ExportIntegrityError(msg) from exc
        assert_passing_qualification(model)


def _safe_relative_path(name: str) -> str:
    if (
        not name
        or "\x00" in name
        or "\\" in name
        or name.startswith("/")
        or PurePosixPath(name).is_absolute()
        or any(part in ("", ".", "..") for part in name.split("/"))
    ):
        msg = "unsafe export member path"
        raise ExportIntegrityError(msg)
    return PurePosixPath(name).as_posix()


def _manifest_member_parts(name: str, *, prefix: str) -> tuple[str, ...]:
    safe = _safe_relative_path(name)
    if not safe.startswith(prefix) or safe == prefix:
        msg = "export manifest member has an unexpected path prefix"
        raise ExportIntegrityError(msg)
    return PurePosixPath(safe).parts


def _read_bounded_at(root_fd: int, parts: Sequence[str], limit: int) -> bytes:
    with _walk_dir_fd(
        root_fd, parts[:-1], missing_message="missing or non-regular export file"
    ) as parent_fd:
        try:
            st = os.stat(parts[-1], dir_fd=parent_fd, follow_symlinks=False)
        except OSError as exc:
            msg = "missing or non-regular export file"
            raise ExportIntegrityError(msg) from exc
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            msg = "missing or non-regular export file"
            raise ExportIntegrityError(msg)
        if st.st_size > limit:
            msg = "export file exceeds size limit"
            raise ExportIntegrityError(msg)
        try:
            fd = os.open(
                parts[-1],
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=parent_fd,
            )
        except OSError as exc:
            msg = "missing or non-regular export file"
            raise ExportIntegrityError(msg) from exc
        with os.fdopen(fd, "rb") as handle:
            opened = os.fstat(handle.fileno())
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_nlink != 1
                or not os.path.samestat(st, opened)
            ):
                msg = "export file changed during read"
                raise ExportIntegrityError(msg)
            data = handle.read(limit + 1)
    if len(data) > limit:
        msg = "export file exceeds size limit"
        raise ExportIntegrityError(msg)
    return data


def _check_caller_instance(
    manifest: ExportManifest,
    target_instance_id: str | None,
    caller_instance_id: str | None,
) -> None:
    if caller_instance_id is None:
        return
    if target_instance_id is not None and target_instance_id != caller_instance_id:
        raise CrossInstanceAccessError("restore target instance differs from caller")
    if target_instance_id is None and manifest.instance_id != caller_instance_id:
        raise CrossInstanceAccessError("export source instance differs from caller")


async def _verify_stored_object(
    blobs: ArtifactBlobStore, storage_key: str, expected_digest: str, expected_size: int
) -> None:
    hasher = hashlib.sha256()
    size = 0
    async for chunk in blobs.iter_bytes(storage_key):
        size += len(chunk)
        hasher.update(chunk)
    if size != expected_size or f"sha256:{hasher.hexdigest()}" != expected_digest:
        msg = "post-restore artifact digest verification failed"
        raise ExportIntegrityError(msg)


def _parse_manifest(raw: bytes) -> ExportManifest:
    data = _load_json(raw, dict)
    try:
        manifest = ExportManifest.model_validate(data)
    except ValidationError as exc:
        msg = "export manifest failed schema validation"
        raise ExportIntegrityError(msg) from exc
    if manifest.format != EXPORT_FORMAT:
        msg = f"unsupported export format: {manifest.format!r}"
        raise ExportIntegrityError(msg)
    unsigned = manifest.model_dump(mode="json", exclude={"manifest_sha256"})
    if canonical_sha256(unsigned) != manifest.manifest_sha256:
        msg = "export manifest failed canonical SHA-256 verification"
        raise ExportIntegrityError(msg)
    try:
        parse_utc_timestamp(manifest.created_at)
    except (ValueError, ValidationError) as exc:
        msg = "export manifest created_at is not a valid timestamp"
        raise ExportIntegrityError(msg) from exc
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
    "RestoreCompensationError",
    "RestoreReport",
    "resolve_confined_export_path",
    "resolve_export_root",
]
