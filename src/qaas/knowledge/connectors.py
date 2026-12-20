"""Read-only checkpointed connectors with crash-safe resume and health (FR-007-01).

Every connector enforces narrow source scopes (approved repositories, path globs,
issue labels, and non-production environments), minimizes payloads before
persistence, records connector/source provenance on every new version, and
persists crash-safe in-flight checkpoints so restarts produce neither gaps nor
duplicate ``KnowledgeRecord`` versions for unchanged source content (``NFR-007-01``).
Partial, failed, and stale connectors are surfaced explicitly via ``health()``
(``FR-007-10``).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import Any, Literal, Protocol

from pydantic import Field

from qaas.contracts.canonical import canonical_sha256, sha256_digest
from qaas.contracts.common import (
    CONTRACT_VERSION,
    ContractModel,
    DataClassification,
    Identifier,
    JsonInt,
    SemVer,
    Sha256Digest,
    UtcTimestamp,
    parse_utc_timestamp,
)
from qaas.contracts.models import (
    KnowledgeLink,
    KnowledgeProvenance,
    KnowledgeRecord,
)
from qaas.events.redaction import GatewayRedactor
from qaas.knowledge.errors import (
    CrossInstanceKnowledgeError,
    KnowledgeValidationError,
)
from qaas.knowledge.minimize import DataMinimizer, MinimizationPolicy
from qaas.knowledge.models import (
    IngestionHealthStatus,
    InstructionTrust,
    KnowledgeKind,
    RecordGroup,
    RelationshipType,
    VerificationState,
)
from qaas.knowledge.store import (
    KnowledgeCheckpoint,
    KnowledgeStore,
    RecordContent,
)
from qaas.knowledge.telemetry import KnowledgeTelemetry
from qaas.orchestration.api import CallerContext
from qaas.orchestration.models import Clock, SystemClock, deterministic_id

GIT_REVISION_RE = re.compile(r"^[0-9a-f]{40}$")
DEFAULT_NONPROD_ENVIRONMENTS = (
    "staging",
    "ephemeral-nonprod",
    "ephemeral",
    "synthetic",
    "instance-local-integration",
)
SKIPPED_REPO_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", ".tox"})
MAX_SOURCE_FILE_BYTES = 512 * 1024


class ConnectorInterruptedError(RuntimeError):
    """Simulated or real interruption raised after durable per-record commits."""


class SourceObjectRef(ContractModel):
    """Digest-pinned source object referenced by an ingested record."""

    uri: str = Field(min_length=1, max_length=1024)
    digest: Sha256Digest
    media_type: str | None = Field(default=None, min_length=1, max_length=128)
    classification: DataClassification = DataClassification.INTERNAL


class SourceRecord(ContractModel):
    """One read-only source record fetched from an approved connector."""

    record_key: str = Field(min_length=1, max_length=512)
    cursor: str = Field(min_length=1, max_length=1024)
    source_version: str = Field(min_length=1, max_length=256)
    observed_at: UtcTimestamp
    title: str = Field(min_length=1, max_length=1024)
    text: str = Field(min_length=1)
    payload: dict[str, Any] = Field(default_factory=dict)
    source_object: SourceObjectRef | None = None
    record_group: RecordGroup = RecordGroup.TECHNICAL
    repository: str | None = Field(default=None, min_length=1, max_length=512)
    revision: str | None = Field(default=None, min_length=1, max_length=64)
    environment: str | None = Field(default=None, min_length=1, max_length=64)
    task_id: Identifier | None = None
    task_tags: tuple[str, ...] = ()
    labels: tuple[str, ...] = ()
    evidence_ref: str | None = None


class SourcePage(ContractModel):
    """One ordered page of source records and the next page cursor."""

    records: list[SourceRecord] = Field(default_factory=list)
    next_cursor: str | None = None
    high_watermark: str | None = None
    has_more: bool = False


class ConnectorScope(ContractModel):
    """Narrow read-only source allowlist bound to one connector."""

    allowed_repositories: tuple[str, ...] = ()
    allowed_path_globs: tuple[str, ...] = ()
    allowed_issue_labels: tuple[str, ...] = ()
    allowed_environments: tuple[str, ...] = DEFAULT_NONPROD_ENVIRONMENTS
    allowed_classifications: tuple[DataClassification, ...] = (
        DataClassification.SYNTHETIC,
        DataClassification.INTERNAL,
        DataClassification.PUBLIC,
    )
    page_size: JsonInt = Field(default=50, ge=1, le=200)


ConnectorKind = Literal[
    "repository", "issue", "test_history", "deployment", "observability"
]


class ConnectorSpec(ContractModel):
    """Immutable connector identity, version, and scope for one engagement."""

    connector_id: str = Field(min_length=1, max_length=128)
    instance_id: Identifier
    kind: ConnectorKind
    connector_version: SemVer
    scope: ConnectorScope = Field(default_factory=ConnectorScope)
    stale_after_seconds: float = Field(default=3600.0, gt=0.0)

    def caller(self) -> CallerContext:
        """Return the least-privilege ingestion worker identity for this connector."""
        return CallerContext(
            subject=f"connector:{self.connector_id}",
            instance_id=self.instance_id,
            roles=["ingestion_worker"],
        )


class ConnectorHealth(ContractModel):
    """Explicit connector health for preflight checks and ContextBundle metadata."""

    connector_id: str
    instance_id: str
    kind: ConnectorKind
    status: IngestionHealthStatus
    cursor: str | None
    high_watermark: str | None
    checkpoint_version: int
    in_flight_offset: int | None = None
    last_success_at: UtcTimestamp | None
    last_error_code: str | None
    last_error_detail: str | None
    rejected_count: int = 0
    stale: bool = False
    partial: bool = False
    lag_seconds: float = 0.0
    checkpoint_age_seconds: float = 0.0
    detail: str = ""


class IngestionSummary(ContractModel):
    """Outcome of one checkpointed connector run."""

    connector_id: str
    fetched_pages: int = 0
    processed: int = 0
    created: int = 0
    new_versions: int = 0
    duplicates: int = 0
    rejected: int = 0
    minimized: int = 0
    resumed_in_flight: bool = False
    checkpoint_version: int = 0
    cursor: str | None = None
    health: ConnectorHealth | None = None


class ReadOnlySource(Protocol):
    """Read-only source client; exposes no write, delete, or mutation methods."""

    async def fetch_page(self, *, cursor: str | None, limit: int) -> SourcePage:
        """Fetch the ordered page of source records strictly after ``cursor``."""
        ...


class ConnectorAdapter(Protocol):
    """Connector interface: discover, read_batch, checkpoint, resume, health."""

    spec: ConnectorSpec

    async def discover(self, *, cursor: str | None, limit: int) -> SourcePage:
        """Discover a page of source records within the configured scope."""
        ...

    async def read_batch(self, *, cursor: str | None, limit: int) -> SourcePage:
        """Read one batch of source records (alias of ``discover``)."""
        ...

    async def checkpoint(self) -> KnowledgeCheckpoint | None:
        """Return the currently persisted checkpoint."""
        ...

    async def resume(
        self, *, max_pages: int = 20, crash_after: int | None = None
    ) -> IngestionSummary:
        """Resume from the persisted checkpoint and drain approved records."""
        ...

    async def health(self) -> ConnectorHealth:
        """Return explicit ingestion health for preflight and ContextBundles."""
        ...


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a repository path glob supporting ``**`` across path segments."""
    parts = pattern.split("/")
    regex_parts: list[str] = []
    for index, part in enumerate(parts):
        if part == "**":
            regex_parts.append(".*" if index == len(parts) - 1 else "(?:.*/)?")
            continue
        segment = ""
        for ch in part:
            if ch == "*":
                segment += "[^/]*"
            elif ch == "?":
                segment += "[^/]"
            else:
                segment += re.escape(ch)
        regex_parts.append(segment + ("/" if index < len(parts) - 1 else ""))
    return re.compile("^" + "".join(regex_parts) + "$")


def path_matches_globs(path: str, globs: Sequence[str]) -> bool:
    """Return True when repository-relative ``path`` matches any approved glob."""
    return any(glob_to_regex(pattern).match(path) for pattern in globs)


def extract_repo_path(uri: str, repository: str | None = None) -> str | None:
    """Extract a normalized repository-relative path from ``repo://`` or POSIX URI.

    ``repo://`` URIs use the canonical ``repo://<owner>/<repo>/<path>`` layout
    (matching ``contracts/v1/examples/context-bundle.json``). When ``repository``
    is supplied, the URI must match that exact repository prefix.
    """
    if uri.startswith("repo://"):
        remainder = uri[len("repo://") :]
        if repository is not None:
            prefix = repository.strip("/") + "/"
            if not remainder.startswith(prefix):
                return None
            path = remainder[len(prefix) :]
        else:
            parts = remainder.split("/")
            if len(parts) < 3 or not parts[0] or not parts[1]:
                return None
            path = "/".join(parts[2:])
    elif uri.startswith("file://"):
        path = uri[len("file://") :].lstrip("/")
    elif "://" in uri:
        return None
    else:
        path = uri
    if not path or "\\" in path or "\x00" in path:
        return None
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    return path


class BaseConnector:
    """Checkpointed read-only connector with content dedupe and health reporting."""

    def __init__(
        self,
        spec: ConnectorSpec,
        source: ReadOnlySource,
        store: KnowledgeStore,
        *,
        minimizer: DataMinimizer | None = None,
        telemetry: KnowledgeTelemetry | None = None,
        clock: Clock | None = None,
        redactor: GatewayRedactor | None = None,
    ) -> None:
        """Bind a connector spec, read-only source, store, minimizer, and telemetry."""
        if spec.connector_id.strip() == "":
            raise KnowledgeValidationError("connector_id must not be empty")
        if spec.kind == "repository" and not spec.scope.allowed_path_globs:
            raise KnowledgeValidationError(
                "repository connectors require non-empty allowed_path_globs"
            )
        self.spec = spec
        self.source = source
        self.store = store
        self.clock = clock or SystemClock()
        self.redactor = redactor or GatewayRedactor()
        self.minimizer = minimizer or DataMinimizer(
            MinimizationPolicy(mode="redact"), redactor=self.redactor, clock=self.clock
        )
        self.telemetry = telemetry or KnowledgeTelemetry.noop()

    async def discover(self, *, cursor: str | None, limit: int) -> SourcePage:
        """Fetch one page from the read-only source."""
        return await self.source.fetch_page(cursor=cursor, limit=limit)

    async def read_batch(self, *, cursor: str | None, limit: int) -> SourcePage:
        """Fetch one batch from the read-only source."""
        return await self.discover(cursor=cursor, limit=limit)

    async def checkpoint(self) -> KnowledgeCheckpoint | None:
        """Load the persisted checkpoint for ``(instance_id, connector_id)``."""
        return await self.store.get_checkpoint(
            self.spec.instance_id, self.spec.connector_id
        )

    async def _save_checkpoint(self, cp: KnowledgeCheckpoint) -> KnowledgeCheckpoint:
        saved = await self.store.save_checkpoint(cp, expected_version=cp.version)
        self.telemetry.record_checkpoint(
            connector_id=self.spec.connector_id,
            connector_version=self.spec.connector_version,
            checkpoint_version=saved.version,
            age_seconds=0.0,
        )
        return saved

    async def resume(
        self, *, max_pages: int = 20, crash_after: int | None = None
    ) -> IngestionSummary:
        """Resume from the checkpoint, draining any in-flight page before fetching.

        Protocol:
        1. If ``in_flight`` exists from an interrupted run, drain its uncommitted
           suffix (or dedupe records committed just before a crash) first.
        2. Persist each fetched page as ``in_flight`` before ingesting any record.
        3. Advance ``in_flight.offset`` after every durable record/rejection commit.
        4. Commit ``cursor = next_cursor`` only when the page is fully drained.
        """
        cp = await self.checkpoint()
        if cp is None:
            cp = KnowledgeCheckpoint(
                instance_id=self.spec.instance_id,
                connector_id=self.spec.connector_id,
                connector_kind=self.spec.kind,
                connector_version=self.spec.connector_version,
                status=IngestionHealthStatus.NEVER_RUN,
                stale_after_seconds=self.spec.stale_after_seconds,
                last_started_at=self.clock.now_iso(),
                updated_at=self.clock.now_iso(),
            )
        else:
            cp = cp.model_copy(
                update={
                    "connector_version": self.spec.connector_version,
                    "last_started_at": self.clock.now_iso(),
                }
            )
        summary = IngestionSummary(connector_id=self.spec.connector_id)
        with self.telemetry.span(
            "qaas.knowledge.connector.sync",
            {
                "instance_id": self.spec.instance_id,
                "connector_id": self.spec.connector_id,
                "connector_version": self.spec.connector_version,
                "checkpoint_version": cp.version,
            },
        ):
            if cp.in_flight is not None:
                summary.resumed_in_flight = True
                cp = await self._drain_in_flight(cp, summary, crash_after=crash_after)
                if cp.in_flight is not None:
                    summary.checkpoint_version = cp.version
                    summary.cursor = cp.cursor
                    summary.health = await self.health()
                    return summary

            while summary.fetched_pages < max_pages:
                page = await self.discover(
                    cursor=cp.cursor, limit=self.spec.scope.page_size
                )
                summary.fetched_pages += 1
                if not page.records:
                    now = self.clock.now_iso()
                    cp = await self._save_checkpoint(
                        cp.model_copy(
                            update={
                                "cursor": (
                                    page.next_cursor
                                    if page.next_cursor is not None
                                    else cp.cursor
                                ),
                                "high_watermark": (
                                    page.high_watermark or cp.high_watermark
                                ),
                                "in_flight": None,
                                "status": IngestionHealthStatus.HEALTHY,
                                "last_error_code": None,
                                "last_error_detail": None,
                                "last_run_rejected": 0,
                                "last_committed_at": now,
                                "last_success_at": now,
                            }
                        )
                    )
                    break
                in_flight: dict[str, Any] = {
                    "records": [r.model_dump(mode="json") for r in page.records],
                    "next_cursor": page.next_cursor,
                    "high_watermark": page.high_watermark,
                    "offset": 0,
                    "rejected": 0,
                }
                cp = await self._save_checkpoint(
                    cp.model_copy(update={"in_flight": in_flight}),
                )
                cp = await self._drain_in_flight(cp, summary, crash_after=crash_after)
                if cp.in_flight is not None or not page.has_more:
                    break

        summary.checkpoint_version = cp.version
        summary.cursor = cp.cursor
        summary.health = await self.health()
        return summary

    async def _drain_in_flight(
        self,
        cp: KnowledgeCheckpoint,
        summary: IngestionSummary,
        *,
        crash_after: int | None,
    ) -> KnowledgeCheckpoint:
        in_flight = cp.in_flight
        if in_flight is None:
            return cp
        raw_records = list(in_flight.get("records") or [])
        offset = int(in_flight.get("offset") or 0)
        rejected_in_page = int(in_flight.get("rejected") or 0)
        page_created = 0
        for index in range(offset, len(raw_records)):
            record = SourceRecord.model_validate(raw_records[index])
            outcome = await self._ingest_record(record)
            summary.processed += 1
            if outcome == "created":
                summary.created += 1
                page_created += 1
            elif outcome == "new_version":
                summary.new_versions += 1
                page_created += 1
            elif outcome == "duplicate":
                summary.duplicates += 1
            else:
                summary.rejected += 1
                rejected_in_page += 1
            if crash_after is not None and page_created >= crash_after:
                raise ConnectorInterruptedError(
                    f"simulated crash after {page_created} durable writes"
                )
            in_flight = {**in_flight, "offset": index + 1, "rejected": rejected_in_page}
            cp = await self._save_checkpoint(
                cp.model_copy(update={"in_flight": in_flight}),
            )
        now = self.clock.now_iso()
        cp = await self._save_checkpoint(
            cp.model_copy(
                update={
                    "cursor": in_flight.get("next_cursor") or cp.cursor,
                    "high_watermark": (
                        in_flight.get("high_watermark") or cp.high_watermark
                    ),
                    "in_flight": None,
                    "status": (
                        IngestionHealthStatus.PARTIAL
                        if rejected_in_page
                        else IngestionHealthStatus.HEALTHY
                    ),
                    "last_error_code": None,
                    "last_error_detail": None,
                    "last_run_rejected": rejected_in_page,
                    "last_committed_at": now,
                    "last_success_at": now,
                }
            ),
        )
        return cp

    async def _ingest_record(self, record: SourceRecord) -> str:
        in_scope, reason = self._check_scope(record)
        classification = (
            record.source_object.classification
            if record.source_object is not None
            else DataClassification.INTERNAL
        )
        if not in_scope:
            report = self.minimizer.build_rejection(
                caller=self.spec.caller(),
                source=record.record_key,
                record_key=record.record_key,
                payload={"reason": reason, "source_version": record.source_version},
                reason_code=reason,
                reason_detail=f"record outside approved connector scope ({reason})",
                connector_id=self.spec.connector_id,
                source_version=record.source_version,
            )
            await self.store.record_rejection(report)
            self.telemetry.record_rejected_record(
                connector_id=self.spec.connector_id,
                rejection_id=report.rejection_id,
                reason_code=reason,
            )
            return "rejected"

        min_result = self.minimizer.minimize(
            record.payload,
            caller=self.spec.caller(),
            source=record.record_key,
            record_key=record.record_key,
            connector_id=self.spec.connector_id,
            source_version=record.source_version,
            classification=classification,
        )
        if min_result.rejection is not None:
            await self.store.record_rejection(min_result.rejection)
            self.telemetry.record_rejected_record(
                connector_id=self.spec.connector_id,
                rejection_id=min_result.rejection.rejection_id,
                reason_code=min_result.rejection.reason_code,
            )
        if not min_result.accepted or min_result.sanitized_payload is None:
            return "rejected"

        clean_object = (
            record.source_object.model_copy(
                update={
                    "uri": self.minimizer.sanitize_link(record.source_object.uri)[0]
                }
            )
            if record.source_object is not None
            else None
        )
        clean_evidence_ref = (
            self.minimizer.sanitize_link(record.evidence_ref)[0]
            if record.evidence_ref
            else None
        )
        clean_title, title_changed = self.minimizer.sanitize_text(record.title)
        clean_text, text_changed = self.minimizer.sanitize_text(record.text)
        if not clean_text:
            return "rejected"
        if (title_changed or text_changed) and min_result.rejection is None:
            report = self.minimizer.build_rejection(
                caller=self.spec.caller(),
                source=record.record_key,
                record_key=record.record_key,
                payload={"title": clean_title, "text": clean_text},
                reason_code="text_minimized",
                reason_detail="personal data or credentials redacted from source text",
                field_paths=("title", "text"),
                connector_id=self.spec.connector_id,
                source_version=record.source_version,
            )
            await self.store.record_rejection(report)
            self.telemetry.record_rejected_record(
                connector_id=self.spec.connector_id,
                rejection_id=report.rejection_id,
                reason_code="text_minimized",
            )

        material = {
            "record_key": record.record_key,
            "title": clean_title,
            "text": clean_text,
            "payload": min_result.sanitized_payload,
            "source_version": record.source_version,
            "source_object": (
                clean_object.model_dump(mode="json") if clean_object else None
            ),
            "repository": record.repository,
            "revision": record.revision,
            "environment": record.environment,
            "task_tags": sorted(record.task_tags),
        }
        content_sha256 = canonical_sha256(material)
        duplicate = await self.store.find_source_dedupe(
            self.spec.instance_id,
            self.spec.connector_id,
            record.record_key,
            content_sha256,
        )
        if duplicate is not None:
            self.telemetry.record_duplicate_suppression(
                connector_id=self.spec.connector_id,
                source_version=record.source_version,
            )
            return "duplicate"

        prior = await self.store.latest_connector_record(
            self.spec.instance_id, self.spec.connector_id, record.record_key
        )
        knowledge_id = (
            prior.record.knowledge_id
            if prior is not None
            else deterministic_id(
                "qaas-knowledge-source-v1",
                self.spec.instance_id,
                self.spec.connector_id,
                record.record_key,
            )
        )
        version = prior.record.version + 1 if prior is not None else 1
        now = self.clock.now_iso()
        provenance_source = (
            clean_object.uri
            if clean_object is not None
            else f"{self.spec.kind}:{record.repository or self.spec.connector_id}"
        )
        links = (
            [
                KnowledgeLink(
                    relationship=RelationshipType.DERIVED_FROM.value,
                    knowledge_id=prior.record.knowledge_id,
                )
            ]
            if prior is not None
            else []
        )
        kr = KnowledgeRecord(
            schema_version=CONTRACT_VERSION,
            knowledge_id=knowledge_id,
            instance_id=self.spec.instance_id,
            version=version,
            record_group=record.record_group.value,
            knowledge_kind=KnowledgeKind.CANDIDATE.value,
            verification_state=VerificationState.UNVERIFIED.value,
            provenance=[
                KnowledgeProvenance(
                    source=provenance_source,
                    source_version=record.source_version,
                    connector_version=self.spec.connector_version,
                    evidence_ref=clean_evidence_ref,
                )
            ],
            observed_at=record.observed_at,
            valid_from=record.observed_at,
            valid_to=None,
            confidence=0.5,
            owner=f"connector:{self.spec.connector_id}",
            classification=classification,
            retention=prior.record.retention if prior is not None else "90d",
            links=links,
            content_ref=(
                clean_object.uri
                if clean_object is not None
                else f"knowledge://{self.spec.connector_id}/{knowledge_id}/v{version}"
            ),
            supersedes=None,
        )
        content = RecordContent(
            content_text=clean_text,
            title=clean_title,
            source_connector_id=self.spec.connector_id,
            record_key=record.record_key,
            source_object_uri=(clean_object.uri if clean_object else None),
            source_object_digest=(clean_object.digest if clean_object else None),
            source_object_media_type=(
                clean_object.media_type if clean_object else None
            ),
            repository=record.repository,
            revision=record.revision,
            environment=record.environment,
            task_id=record.task_id,
            task_tags=record.task_tags,
            instruction_trust=InstructionTrust.UNTRUSTED_DATA,
            source_material_sha256=content_sha256,
        )
        with self.telemetry.span(
            "qaas.knowledge.record.write",
            {
                "instance_id": self.spec.instance_id,
                "connector_id": self.spec.connector_id,
                "knowledge_id": knowledge_id,
                "knowledge_version": version,
                "source_version": record.source_version,
            },
        ):
            result = await self.store.write_record(
                self.spec.caller(), kr, content=content
            )
        lag = (
            parse_utc_timestamp(now) - parse_utc_timestamp(record.observed_at)
        ).total_seconds()
        self.telemetry.record_ingestion_lag(
            connector_id=self.spec.connector_id,
            connector_version=self.spec.connector_version,
            seconds=lag,
        )
        return "created" if result.stored.record.version == 1 else "new_version"

    def _check_scope(self, record: SourceRecord) -> tuple[bool, str]:
        scope = self.spec.scope
        classification = (
            record.source_object.classification
            if record.source_object is not None
            else DataClassification.INTERNAL
        )
        if classification not in scope.allowed_classifications:
            return False, "out_of_scope_classification"
        if scope.allowed_repositories and record.repository not in (
            scope.allowed_repositories
        ):
            return False, "out_of_scope_repository"
        if (
            self.spec.kind == "repository"
            and record.revision is not None
            and GIT_REVISION_RE.match(record.revision) is None
        ):
            return False, "invalid_source_revision"
        if record.source_object is not None and record.source_object.uri.startswith(
            "repo://"
        ):
            remainder = record.source_object.uri[len("repo://") :]
            uri_parts = remainder.split("/")
            if len(uri_parts) < 3 or not uri_parts[0] or not uri_parts[1]:
                return False, "out_of_scope_path"
            uri_repo = f"{uri_parts[0]}/{uri_parts[1]}"
            if (
                scope.allowed_repositories
                and uri_repo not in scope.allowed_repositories
            ):
                return False, "out_of_scope_repository"
            if record.repository is not None and uri_repo != record.repository:
                return False, "out_of_scope_repository"
        if record.source_object is not None and scope.allowed_path_globs:
            path = extract_repo_path(record.source_object.uri, record.repository)
            if path is None or not path_matches_globs(path, scope.allowed_path_globs):
                return False, "out_of_scope_path"
        if (
            self.spec.kind == "issue"
            and scope.allowed_issue_labels
            and not (set(record.labels) & set(scope.allowed_issue_labels))
        ):
            return False, "out_of_scope_issue_label"
        if (
            record.environment is not None
            and record.environment not in scope.allowed_environments
        ):
            return False, "out_of_scope_environment"
        return True, ""

    async def health(self) -> ConnectorHealth:
        """Evaluate explicit connector health for preflight and ContextBundles."""
        cp = await self.checkpoint()
        health = evaluate_connector_health(
            self.spec.instance_id,
            self.spec.connector_id,
            self.spec.kind,
            cp,
            now_iso=self.clock.now_iso(),
        )
        if cp is not None:
            self.telemetry.record_checkpoint(
                connector_id=self.spec.connector_id,
                connector_version=self.spec.connector_version,
                checkpoint_version=cp.version,
                age_seconds=health.checkpoint_age_seconds,
            )
        return health


def evaluate_connector_health(
    instance_id: str,
    connector_id: str,
    kind: ConnectorKind,
    cp: KnowledgeCheckpoint | None,
    *,
    now_iso: str,
) -> ConnectorHealth:
    """Derive explicit health from a checkpoint at ``now_iso`` (``FR-007-10``)."""
    now_ts = parse_utc_timestamp(now_iso).timestamp()
    if cp is None:
        return ConnectorHealth(
            connector_id=connector_id,
            instance_id=instance_id,
            kind=kind,
            status=IngestionHealthStatus.NEVER_RUN,
            cursor=None,
            high_watermark=None,
            checkpoint_version=0,
            last_success_at=None,
            last_error_code=None,
            last_error_detail=None,
            stale=True,
            detail="connector has never run",
        )
    success_age = (
        max(0.0, now_ts - parse_utc_timestamp(cp.last_success_at).timestamp())
        if cp.last_success_at
        else float("inf")
    )
    checkpoint_age = (
        max(0.0, now_ts - parse_utc_timestamp(cp.last_committed_at).timestamp())
        if cp.last_committed_at
        else success_age
    )
    stale = success_age > cp.stale_after_seconds
    offset = int(cp.in_flight.get("offset") or 0) if cp.in_flight is not None else None
    total = len(cp.in_flight.get("records") or []) if cp.in_flight is not None else 0
    if cp.in_flight is not None:
        status = IngestionHealthStatus.PARTIAL
        detail = f"interrupted page at offset {offset}/{total}"
        partial = True
    elif cp.last_error_code:
        status = IngestionHealthStatus.FAILED
        detail = f"last run failed: {cp.last_error_code}"
        partial = True
    elif stale:
        status = IngestionHealthStatus.STALE
        detail = "checkpoint exceeds stale_after_seconds"
        partial = False
    elif cp.last_run_rejected > 0:
        status = IngestionHealthStatus.PARTIAL
        detail = f"{cp.last_run_rejected} records rejected or minimized in last run"
        partial = True
    else:
        status = IngestionHealthStatus.HEALTHY
        detail = "checkpoint committed and within freshness bound"
        partial = False
    return ConnectorHealth(
        connector_id=connector_id,
        instance_id=instance_id,
        kind=kind,
        status=status,
        cursor=cp.cursor,
        high_watermark=cp.high_watermark,
        checkpoint_version=cp.version,
        in_flight_offset=offset,
        last_success_at=cp.last_success_at,
        last_error_code=cp.last_error_code,
        last_error_detail=cp.last_error_detail,
        rejected_count=cp.last_run_rejected,
        stale=stale,
        partial=partial,
        lag_seconds=0.0 if success_age == float("inf") else success_age,
        checkpoint_age_seconds=(
            0.0 if checkpoint_age == float("inf") else checkpoint_age
        ),
        detail=detail,
    )


async def collect_ingestion_health(
    store: KnowledgeStore,
    specs: Sequence[ConnectorSpec],
    *,
    now_iso: str,
    expected_instance_id: str | None = None,
) -> list[ConnectorHealth]:
    """Collect health for all configured connectors, including never-run ones."""
    results: list[ConnectorHealth] = []
    for spec in specs:
        if (
            expected_instance_id is not None
            and spec.instance_id != expected_instance_id
        ):
            raise CrossInstanceKnowledgeError(
                "connector spec belongs to another engagement instance"
            )
        cp = await store.get_checkpoint(spec.instance_id, spec.connector_id)
        results.append(
            evaluate_connector_health(
                spec.instance_id,
                spec.connector_id,
                spec.kind,
                cp,
                now_iso=now_iso,
            )
        )
    return sorted(results, key=lambda h: h.connector_id)


class InMemoryReadOnlySource:
    """Deterministic synthetic read-only source for offline qualification."""

    def __init__(self, records: Sequence[SourceRecord]) -> None:
        """Store records in cursor order without exposing any mutation API."""
        self._records = list(records)
        self.fetch_calls = 0

    async def fetch_page(self, *, cursor: str | None, limit: int) -> SourcePage:
        """Return up to ``limit`` records strictly after ``cursor``."""
        self.fetch_calls += 1
        start = 0
        if cursor is not None:
            for idx, rec in enumerate(self._records):
                if rec.cursor == cursor:
                    start = idx + 1
                    break
        window = self._records[start : start + limit]
        next_cursor = window[-1].cursor if window else cursor
        has_more = start + limit < len(self._records)
        high = self._records[-1].source_version if self._records else None
        return SourcePage(
            records=window,
            next_cursor=next_cursor,
            high_watermark=high,
            has_more=has_more,
        )


class FileRepositorySource:
    """Read-only file-backed repository source confined to ``root`` and globs."""

    def __init__(
        self,
        root: Path | str,
        *,
        repository: str,
        scope: ConnectorScope,
        observed_at: str,
        revision: str | None = None,
    ) -> None:
        """Bind a local repository snapshot without any write capability."""
        self.root = Path(root).resolve(strict=True)
        self.repository = repository
        self.scope = scope
        self.observed_at = observed_at
        self.revision = revision

    def _safe_file(self, relative: str) -> Path | None:
        if not path_matches_globs(relative, self.scope.allowed_path_globs):
            return None
        pure = PurePosixPath(relative)
        if pure.is_absolute() or any(part in ("", ".", "..") for part in pure.parts):
            return None
        if any(part in SKIPPED_REPO_DIRS for part in pure.parts):
            return None
        current = self.root
        for part in pure.parts:
            current = current / part
            if current.is_symlink():
                return None
        candidate = current.resolve()
        if not candidate.is_relative_to(self.root) or not candidate.is_file():
            return None
        if candidate.stat().st_size > MAX_SOURCE_FILE_BYTES:
            return None
        return candidate

    def list_approved_files(self) -> list[tuple[str, bytes]]:
        """Return approved ``(relative_path, content)`` pairs in sorted order."""
        found: list[tuple[str, bytes]] = []
        for path in sorted(self.root.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(self.root).as_posix()
            safe = self._safe_file(rel)
            if safe is None:
                continue
            raw = safe.read_bytes()
            if b"\x00" in raw:
                continue
            found.append((rel, raw))
        return found

    async def fetch_page(self, *, cursor: str | None, limit: int) -> SourcePage:
        """Read approved text files as source records with blob SHA provenance."""
        files = self.list_approved_files()
        start = 0
        if cursor is not None:
            paths = [rel for rel, _ in files]
            if cursor in paths:
                start = paths.index(cursor) + 1
        window = files[start : start + limit]
        records: list[SourceRecord] = []
        for rel, raw in window:
            text = raw.decode("utf-8", errors="replace")
            blob_digest = sha256_digest(raw)
            records.append(
                SourceRecord(
                    record_key=rel,
                    cursor=rel,
                    source_version=blob_digest.removeprefix("sha256:"),
                    observed_at=self.observed_at,
                    title=rel,
                    text=text,
                    payload={"message_template": text[:512]},
                    source_object=SourceObjectRef(
                        uri=f"repo://{self.repository}/{rel}",
                        digest=blob_digest,
                        media_type="text/plain",
                        classification=DataClassification.INTERNAL,
                    ),
                    record_group=RecordGroup.TECHNICAL,
                    repository=self.repository,
                    revision=self.revision,
                    task_tags=("repository",),
                )
            )
        next_cursor = window[-1][0] if window else cursor
        high = sha256_digest("\n".join(rel for rel, _ in files)).removeprefix("sha256:")
        return SourcePage(
            records=records,
            next_cursor=next_cursor,
            high_watermark=high,
            has_more=start + limit < len(files),
        )

    def read_approved_text(self, relative: str) -> str:
        """Read one approved repository file, failing closed on traversal/symlinks."""
        safe = self._safe_file(relative)
        if safe is None:
            raise KnowledgeValidationError("path is outside approved repository scope")
        return safe.read_text(encoding="utf-8")


__all__ = [
    "BaseConnector",
    "ConnectorAdapter",
    "ConnectorHealth",
    "ConnectorInterruptedError",
    "ConnectorKind",
    "ConnectorScope",
    "ConnectorSpec",
    "FileRepositorySource",
    "InMemoryReadOnlySource",
    "IngestionSummary",
    "ReadOnlySource",
    "SourceObjectRef",
    "SourcePage",
    "SourceRecord",
    "collect_ingestion_health",
    "evaluate_connector_health",
    "extract_repo_path",
    "glob_to_regex",
    "path_matches_globs",
]
