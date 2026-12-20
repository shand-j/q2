"""Pytest fixtures for PRD-005 evidence unit and acceptance tests."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import aiosqlite
import pytest
from helpers import build_plan
from sqlalchemy import event
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from qaas.evidence.models import EvidenceBase
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import RunEvidencePlan
from qaas.evidence.storage import LocalFilesystemBlobStore
from qaas.evidence.store import InMemoryEvidenceStore, SqlAlchemyEvidenceStore


@pytest.fixture
def evidence_fixtures() -> Path:
    return Path(__file__).resolve().parents[2] / "fixtures" / "evidence"


@pytest.fixture
def contract_fixtures(repo_root: Path) -> Path:
    return repo_root / "tests" / "fixtures" / "contracts" / "valid"


@pytest.fixture
def run_spec_dict(contract_fixtures: Path) -> dict[str, Any]:
    return json.loads((contract_fixtures / "run-spec.json").read_text(encoding="utf-8"))


@pytest.fixture
def store() -> InMemoryEvidenceStore:
    return InMemoryEvidenceStore()


@pytest.fixture
def blob_store(tmp_path: Path) -> LocalFilesystemBlobStore:
    return LocalFilesystemBlobStore(tmp_path / "blobs")


@pytest.fixture
def export_root(tmp_path: Path) -> Path:
    root = tmp_path / "exports"
    root.mkdir()
    return root


@pytest.fixture
def service(
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    export_root: Path,
) -> EvidenceService:
    return EvidenceService(store, blob_store, export_root=export_root)


@pytest.fixture
def sample_plan(
    run_spec_dict: dict[str, Any], evidence_fixtures: Path
) -> RunEvidencePlan:
    return build_plan(run_spec_dict, evidence_fixtures)


@pytest.fixture
async def sql_store() -> AsyncIterator[SqlAlchemyEvidenceStore]:
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False, "timeout": 15},
    )

    @event.listens_for(engine.sync_engine, "connect")
    def _attach_with_fk(dbapi_conn: Any, _record: Any) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("ATTACH DATABASE ':memory:' AS evidence")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=15000")
        cursor.close()

    async with engine.connect() as conn:
        raw = await conn.get_raw_connection()
        assert isinstance(raw.driver_connection, aiosqlite.Connection)
    async with engine.begin() as conn:
        await conn.run_sync(EvidenceBase.metadata.create_all)
    try:
        yield SqlAlchemyEvidenceStore(
            async_sessionmaker(engine, expire_on_commit=False)
        )
    finally:
        await engine.dispose()
