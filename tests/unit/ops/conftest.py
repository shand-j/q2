"""Shared FK-enabled SQLite + ops schema harness for PRD-012 tests."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from qaas.contracts.models import InstanceConfig
from qaas.deployment.migrations import run_db_migrations
from qaas.events.config import EventPolicyBundle, build_default_policy_bundle
from qaas.events.policy import EventPolicyEngine
from qaas.events.providers import connections_from_instance_config
from qaas.events.store import EventsStore
from qaas.evidence.service import EvidenceService
from qaas.evidence.storage import LocalFilesystemBlobStore
from qaas.evidence.store import SqlAlchemyEvidenceStore
from qaas.ops.store import SqlAlchemyOpsStore, build_ops_async_engine
from qaas.ops.telemetry import InMemoryTelemetryBackend, OpsTelemetry
from qaas.orchestration.db import (
    SqlAlchemyOrchestrationStore,
    build_session_factory,
)
from qaas.orchestration.models import shift_iso
from qaas.orchestration.ports import DeterministicFakeProvider

REPO_ROOT = Path(__file__).resolve().parents[3]
VALID_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "contracts" / "valid"

INSTANCE_ID = "11111111-1111-4111-8111-111111111111"
FOREIGN_INSTANCE_ID = "22222222-2222-4222-8222-222222222222"


class FakeClock:
    """Deterministic controllable UTC clock."""

    def __init__(self, start: str = "2026-12-20T12:00:00Z") -> None:
        self.base_iso = start
        self.offset = 0.0
        self._mono = time.monotonic()

    def now_iso(self) -> str:
        return shift_iso(self.base_iso, seconds=self.offset)

    def monotonic(self) -> float:
        return (time.monotonic() - self._mono) + self.offset

    def advance(self, seconds: float) -> None:
        self.offset += seconds


@dataclass
class OpsRig:
    engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]
    ops_store: SqlAlchemyOpsStore
    orch_store: SqlAlchemyOrchestrationStore
    evidence_store: SqlAlchemyEvidenceStore
    events_store: EventsStore
    blobs: LocalFilesystemBlobStore
    evidence_service: EvidenceService
    provider: DeterministicFakeProvider
    clock: FakeClock
    instance_config: InstanceConfig
    policy_bundle: EventPolicyBundle
    telemetry_backend: InMemoryTelemetryBackend
    telemetry: OpsTelemetry
    run_spec_template: dict[str, Any]
    tmp_path: Path

    @property
    def instance_id(self) -> str:
        return INSTANCE_ID


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
async def ops_rig(tmp_path: Path, fake_clock: FakeClock) -> Any:
    main_db = tmp_path / "qaas_app.sqlite"
    db_url = f"sqlite:///{main_db}"
    assert run_db_migrations(database_url=db_url, instance_id=INSTANCE_ID) == []
    engine = build_ops_async_engine(db_url)
    session_factory = build_session_factory(engine)

    ops_store = SqlAlchemyOpsStore(session_factory)
    await ops_store.create_schema()

    async with engine.connect() as conn:
        fk = await conn.scalar(text("PRAGMA foreign_keys"))
        assert int(fk or 0) == 1
        version = await conn.scalar(text("SELECT version_num FROM alembic_version"))
        assert version == "0006_inference"

    raw_config = json.loads(
        (VALID_FIXTURES / "instance-config.json").read_text(encoding="utf-8")
    )
    raw_config["feature_flags"]["event_activation"] = True
    raw_config["feature_flags"]["ingestion"] = True
    instance_config = InstanceConfig.model_validate(raw_config)
    connections = connections_from_instance_config(instance_config)
    policy_bundle = build_default_policy_bundle(instance_config, connections)
    policy_engine = EventPolicyEngine(
        instance_config=instance_config,
        bundle=policy_bundle,
        connections=connections,
        clock=fake_clock,
    )

    orch_store = SqlAlchemyOrchestrationStore(session_factory)
    evidence_store = SqlAlchemyEvidenceStore(session_factory)
    events_store = EventsStore(
        session_factory, policy_engine=policy_engine, clock=fake_clock
    )
    blobs = LocalFilesystemBlobStore(tmp_path / "blobs")
    evidence_service = EvidenceService(
        evidence_store, blobs, export_root=tmp_path / "exports"
    )
    provider = DeterministicFakeProvider()
    backend = InMemoryTelemetryBackend()
    telemetry = OpsTelemetry(ops_store, backend, clock=fake_clock)
    run_spec_template = json.loads(
        (VALID_FIXTURES / "run-spec.json").read_text(encoding="utf-8")
    )

    rig = OpsRig(
        engine=engine,
        session_factory=session_factory,
        ops_store=ops_store,
        orch_store=orch_store,
        evidence_store=evidence_store,
        events_store=events_store,
        blobs=blobs,
        evidence_service=evidence_service,
        provider=provider,
        clock=fake_clock,
        instance_config=instance_config,
        policy_bundle=policy_bundle,
        telemetry_backend=backend,
        telemetry=telemetry,
        run_spec_template=run_spec_template,
        tmp_path=tmp_path,
    )
    try:
        yield rig
    finally:
        await engine.dispose()
