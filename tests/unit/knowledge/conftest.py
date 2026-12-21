"""Shared fixtures for PRD-007 acceptance tests on Alembic-0005 SQLite."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from qaas.contracts.common import CONTRACT_VERSION, DataClassification
from qaas.contracts.models import KnowledgeProvenance, KnowledgeRecord
from qaas.deployment.migrations import run_db_migrations
from qaas.evidence.service import EvidenceService
from qaas.evidence.storage import LocalFilesystemBlobStore
from qaas.evidence.store import SqlAlchemyEvidenceStore
from qaas.knowledge.context import ContextAssembler
from qaas.knowledge.db import (
    build_knowledge_async_engine,
    build_knowledge_session_factory,
)
from qaas.knowledge.retrieval import KnowledgeRetriever
from qaas.knowledge.store import KnowledgeStore
from qaas.knowledge.telemetry import KnowledgeTelemetry
from qaas.orchestration.api import CallerContext

INSTANCE_ID = "11111111-1111-4111-8111-111111111111"
FOREIGN_INSTANCE_ID = "22222222-2222-4222-8222-222222222222"
TASK_ID = "66666666-6666-4666-8666-666666666666"
REVISION_V1 = "9f3c2a1b4d5e6f708192a3b4c5d6e7f8091a2b3c"
REVISION_V2 = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"
START_ISO = "2026-12-20T10:00:00Z"
VALID_FIXTURES = (
    Path(__file__).resolve().parents[2] / "fixtures" / "contracts" / "valid"
)
EVIDENCE_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "evidence"


class FakeClock:
    """Deterministic controllable UTC clock."""

    def __init__(self, start: str = START_ISO) -> None:
        self.current = start
        self._mono = 1000.0

    def now_iso(self) -> str:
        return self.current

    def monotonic(self) -> float:
        self._mono += 0.001
        return self._mono

    def advance(self, seconds: float) -> None:
        from datetime import UTC, datetime, timedelta

        base = datetime.fromisoformat(self.current.replace("Z", "+00:00"))
        self.current = (
            (base + timedelta(seconds=seconds))
            .astimezone(UTC)
            .isoformat()
            .replace("+00:00", "Z")
        )


@dataclass
class KnowledgeRig:
    main_db: Path
    engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]
    store: KnowledgeStore
    retriever: KnowledgeRetriever
    assembler: ContextAssembler
    telemetry: KnowledgeTelemetry
    clock: FakeClock
    steward: CallerContext
    client_owner: CallerContext
    agent: CallerContext
    worker: CallerContext
    viewer: CallerContext
    foreign_steward: CallerContext
    tmp_path: Path

    def with_retriever(self, retriever: KnowledgeRetriever) -> ContextAssembler:
        return ContextAssembler(
            self.store, retriever, clock=self.clock, telemetry=self.telemetry
        )


def make_record(
    *,
    knowledge_id: str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    instance_id: str = INSTANCE_ID,
    version: int = 1,
    record_group: str = "qe_practice",
    knowledge_kind: str = "curated",
    verification_state: str = "verified",
    confidence: float = 0.95,
    owner: str = "steward@example.invalid",
    classification: DataClassification = DataClassification.SYNTHETIC,
    retention: str = "365d",
    valid_from: str = "2026-12-01T00:00:00Z",
    valid_to: str | None = None,
    observed_at: str = START_ISO,
    source: str = "synthetic-org/ledger-service",
    source_version: str = REVISION_V1,
    connector_version: str = "1.0.0",
    evidence_ref: str | None = None,
    links: list[dict[str, str]] | None = None,
    content_ref: str = "knowledge://synthetic/ledger-rounding",
    supersedes: dict[str, Any] | None = None,
) -> KnowledgeRecord:
    return KnowledgeRecord(
        schema_version=CONTRACT_VERSION,
        knowledge_id=knowledge_id,
        instance_id=instance_id,
        version=version,
        record_group=record_group,
        knowledge_kind=knowledge_kind,
        verification_state=verification_state,
        provenance=[
            KnowledgeProvenance(
                source=source,
                source_version=source_version,
                connector_version=connector_version,
                evidence_ref=evidence_ref,
            )
        ],
        observed_at=observed_at,
        valid_from=valid_from,
        valid_to=valid_to,
        confidence=confidence,
        owner=owner,
        classification=classification,
        retention=retention,
        links=links or [],
        content_ref=content_ref,
        supersedes=supersedes,
    )


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
async def rig(tmp_path: Path, clock: FakeClock) -> Any:
    main_db = tmp_path / "qaas_app.sqlite"
    db_url = f"sqlite:///{main_db}"
    assert run_db_migrations(database_url=db_url) == []
    engine = build_knowledge_async_engine(db_url)
    session_factory = build_knowledge_session_factory(engine)

    async with engine.connect() as conn:
        fk = await conn.scalar(text("PRAGMA foreign_keys"))
        assert int(fk or 0) == 1
        version = await conn.scalar(text("SELECT version_num FROM alembic_version"))
        assert version == "0006_inference"
        attached = {
            row[1] for row in (await conn.exec_driver_sql("PRAGMA database_list")).all()
        }
        assert {"evidence", "events", "knowledge", "inference"} <= attached

    telemetry = KnowledgeTelemetry.recording()
    store = KnowledgeStore(session_factory, clock=clock, telemetry=telemetry)
    retriever = KnowledgeRetriever(store, telemetry=telemetry, clock=clock)
    assembler = ContextAssembler(store, retriever, clock=clock, telemetry=telemetry)
    knowledge_rig = KnowledgeRig(
        main_db=main_db,
        engine=engine,
        session_factory=session_factory,
        store=store,
        retriever=retriever,
        assembler=assembler,
        telemetry=telemetry,
        clock=clock,
        steward=CallerContext(
            subject="steward@example.invalid",
            instance_id=INSTANCE_ID,
            roles=["knowledge_steward"],
        ),
        client_owner=CallerContext(
            subject="client.owner@example.invalid",
            instance_id=INSTANCE_ID,
            roles=["client_owner"],
        ),
        agent=CallerContext(
            subject="sandbox-agent",
            instance_id=INSTANCE_ID,
            roles=["agent"],
        ),
        worker=CallerContext(
            subject="ingestion-worker",
            instance_id=INSTANCE_ID,
            roles=["ingestion_worker"],
        ),
        viewer=CallerContext(
            subject="viewer@example.invalid",
            instance_id=INSTANCE_ID,
            roles=["viewer"],
        ),
        foreign_steward=CallerContext(
            subject="foreign.steward@example.invalid",
            instance_id=FOREIGN_INSTANCE_ID,
            roles=["knowledge_steward"],
        ),
        tmp_path=tmp_path,
    )
    try:
        yield knowledge_rig
    finally:
        await engine.dispose()


@pytest.fixture
def blob_store(tmp_path: Path) -> LocalFilesystemBlobStore:
    return LocalFilesystemBlobStore(tmp_path / "blobs")


@pytest.fixture
def export_root(tmp_path: Path) -> Path:
    root = tmp_path / "exports"
    root.mkdir(mode=0o700)
    return root


@pytest.fixture
def evidence_service(
    rig: KnowledgeRig,
    blob_store: LocalFilesystemBlobStore,
    export_root: Path,
) -> EvidenceService:
    ev_store = SqlAlchemyEvidenceStore(rig.session_factory)
    return EvidenceService(ev_store, blob_store, export_root=export_root)


@pytest.fixture
def monotonic_start() -> float:
    return time.monotonic()
