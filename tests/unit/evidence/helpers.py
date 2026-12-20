"""Shared constants and deterministic payload builders for PRD-005 tests."""

from __future__ import annotations

import io
import json
import struct
import tarfile
import zipfile
import zlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import aiosqlite
from sqlalchemy import event
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool, StaticPool

from qaas.contracts.adapter_spi import Deadline, IdempotencyIdentity, StartRequest
from qaas.contracts.canonical import sha256_digest
from qaas.contracts.common import DataClassification, ShardStatus
from qaas.contracts.models import EvidenceBundle, EvidenceEnvironment
from qaas.evidence.models import EvidenceBase
from qaas.evidence.safety import SafetyPolicy
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import (
    ArtifactRequirement,
    ArtifactUploadSpec,
    RunEvidencePlan,
    ShardExecutionResult,
    ShardRequirement,
    StoredArtifact,
)
from qaas.evidence.store import (
    EvidenceStore,
    InMemoryEvidenceStore,
    SqlAlchemyEvidenceStore,
)

INSTANCE_ID = "11111111-1111-4111-8111-111111111111"
OTHER_INSTANCE_ID = "22222222-2222-4222-8222-222222222222"
RUN_ID = "55555555-5555-4555-8555-555555555555"
EVIDENCE_ID = "88888888-8888-4888-8888-888888888888"
PROPOSAL_ID = "99999999-9999-4999-8999-999999999999"
ARTIFACT_IDS = {
    "unit_junit": "cccccccc-0001-4000-8000-000000000001",
    "unit_log": "cccccccc-0002-4000-8000-000000000002",
    "browser_junit": "cccccccc-0003-4000-8000-000000000003",
    "browser_shot": "cccccccc-0004-4000-8000-000000000004",
    "browser_trace": "cccccccc-0005-4000-8000-000000000005",
    "extra": "cccccccc-0006-4000-8000-000000000006",
}
ALL_PERMISSIONS = frozenset(
    {
        "evidence:read",
        "evidence:write",
        "evidence:finalize",
        "evidence:export",
        "evidence:restore",
        "artifact:read",
        "artifact:write",
        "artifact:finalize",
        "artifact:retention",
        "artifact:quarantine_read",
    }
)


def build_plan(
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
    *,
    attempt: int = 1,
) -> RunEvidencePlan:
    raw = json.loads(
        (evidence_fixtures / "multi-shard-plan.json").read_text(encoding="utf-8")
    )
    shards = [
        ShardRequirement(
            shard_id=shard["shard_id"],
            ordinal=shard["ordinal"],
            required_artifacts=[
                ArtifactRequirement.model_validate(item)
                for item in shard["required_artifacts"]
            ],
        )
        for shard in raw["shards"]
    ]
    environment = EvidenceEnvironment(
        images=[
            "ghcr.io/synthetic/qe-playwright-runner@sha256:" + "a" * 64,
            "docker.io/library/postgres@sha256:" + "c" * 64,
        ],
        image_digest="ghcr.io/synthetic/qe-playwright-runner@sha256:" + "a" * 64,
        dependencies=["postgres@sha256:" + "c" * 64],
        runtime={
            "language": "python",
            "version": "3.11.18",
            "browser": "chromium-131.0.6778",
        },
        network_policy="netpol-unit-python-v1",
        network_mode="ISOLATED",
        data_snapshot="sha256:" + "0" * 64,
        sandbox_vm_id=f"sbx-synthetic-{attempt:04d}",
        region="us-west1",
        resource_size="small",
    )
    return RunEvidencePlan.from_run_spec(
        run_spec_dict,
        attempt=attempt,
        shards=shards,
        environment=environment,
        started_at=raw["started_at"],
        retention=raw["retention"],
    )


def png_bytes(payload: bytes = b"synthetic-pixel-data") -> bytes:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00" + payload[:3].ljust(3, b"\x00"))
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


@asynccontextmanager
async def open_sql_store() -> AsyncIterator[SqlAlchemyEvidenceStore]:
    """Yield an FK-enforcing async-SQLite store and dispose its engine."""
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
    try:
        async with engine.begin() as conn:
            await conn.run_sync(EvidenceBase.metadata.create_all)
        yield SqlAlchemyEvidenceStore(
            async_sessionmaker(engine, expire_on_commit=False)
        )
    finally:
        await engine.dispose()


@asynccontextmanager
async def open_file_sql_store(
    directory: Path, *, label: str = "evidence"
) -> AsyncIterator[tuple[SqlAlchemyEvidenceStore, list[int]]]:
    """Yield a file-backed FK-enforcing store (NullPool) and per-connect FK values."""
    directory.mkdir(parents=True, exist_ok=True)
    main_db = (
        (directory / f"{label}-main.sqlite").resolve().as_posix().replace("'", "''")
    )
    ev_db = (
        (directory / f"{label}-evidence.sqlite").resolve().as_posix().replace("'", "''")
    )
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{main_db}",
        poolclass=NullPool,
        connect_args={"check_same_thread": False, "timeout": 20},
    )
    fk_values: list[int] = []

    @event.listens_for(engine.sync_engine, "connect")
    def _attach_with_fk(dbapi_conn: Any, _record: Any) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute(f"ATTACH DATABASE '{ev_db}' AS evidence")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=20000")
        cursor.execute("PRAGMA foreign_keys")
        row = cursor.fetchone()
        fk_values.append(int(row[0]) if row is not None else -1)
        cursor.close()

    async with engine.connect() as conn:
        raw = await conn.get_raw_connection()
        assert isinstance(raw.driver_connection, aiosqlite.Connection)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(EvidenceBase.metadata.create_all)
        yield (
            SqlAlchemyEvidenceStore(async_sessionmaker(engine, expire_on_commit=False)),
            fk_values,
        )
    finally:
        await engine.dispose()


@asynccontextmanager
async def open_backend_store(backend: str) -> AsyncIterator[EvidenceStore]:
    """Yield an in-memory or real-SQLite evidence store for parametrized tests."""
    if backend == "memory":
        yield InMemoryEvidenceStore()
    elif backend == "sql":
        async with open_sql_store() as store:
            yield store
    else:
        raise ValueError(f"unknown store backend: {backend}")


def _png_chunk(kind: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(kind + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)


def zip_bytes(
    entries: dict[str, bytes], *, compression: int = zipfile.ZIP_DEFLATED
) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=compression) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def tar_bytes(entries: dict[str, bytes], *, symlink: str | None = None) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        if symlink is not None:
            link = tarfile.TarInfo(name=symlink)
            link.type = tarfile.SYMTYPE
            link.linkname = "/etc/passwd"
            archive.addfile(link)
    return buffer.getvalue()


def elf_bytes() -> bytes:
    return b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 120


def pe_bytes() -> bytes:
    header = bytearray(b"MZ" + b"\x00" * 126)
    struct.pack_into("<I", header, 0x3C, 0x80)
    header[0x80:0x84] = b"PE\x00\x00"
    return bytes(header)


def make_spec(
    data: bytes,
    *,
    artifact_id: str = ARTIFACT_IDS["extra"],
    shard_id: str = "shard-unit",
    artifact_type: str = "log",
    filename: str = "output.log",
    media_type: str = "text/plain",
    classification: DataClassification = DataClassification.SYNTHETIC,
    retention: str = "90d",
    declared_digest: str | None = None,
) -> ArtifactUploadSpec:
    return ArtifactUploadSpec(
        artifact_id=artifact_id,
        shard_id=shard_id,
        artifact_type=artifact_type,
        filename=filename,
        media_type=media_type,
        size_bytes=len(data),
        digest=declared_digest or sha256_digest(data),
        classification=classification,
        retention=retention,
        runner_identity="runner-unit-python@sha256:" + "a" * 64,
        sandbox_vm_id="sbx-synthetic-0001",
    )


def start_request(
    spec: ArtifactUploadSpec,
    *,
    idempotency_key: str | None = None,
    instance_id: str = INSTANCE_ID,
    run_id: str = RUN_ID,
    attempt: int = 1,
) -> StartRequest:
    key = idempotency_key or f"idem-{spec.artifact_id}-attempt-{attempt}"
    return StartRequest(
        contract_version="1.1.0",
        identity=IdempotencyIdentity(
            instance_id=instance_id,
            run_id=run_id,
            attempt=attempt,
            shard_id=spec.shard_id or None,
            idempotency_key=key,
            request_sha256=sha256_digest(
                f"{spec.artifact_id}:{spec.digest}:{spec.size_bytes}"
            ),
        ),
        deadline=Deadline(timeout_seconds=120),
        payload=spec.model_dump(mode="json"),
    )


async def upload_artifact(
    service: EvidenceService,
    spec: ArtifactUploadSpec,
    data: bytes,
    *,
    chunk_size: int = 64 * 1024,
    idempotency_key: str | None = None,
    attempt: int = 1,
) -> StoredArtifact:
    started = await service.uploads.start(
        start_request(spec, idempotency_key=idempotency_key, attempt=attempt)
    )
    assert started.provider_handle is not None
    upload_id = started.provider_handle.removeprefix("upl_")
    offset = 0
    while offset < len(data):
        chunk = data[offset : offset + chunk_size]
        progress = await service.uploads.write_chunk(
            upload_id, offset=offset, data=chunk
        )
        offset = progress.next_offset
    return await service.uploads.finalize(upload_id)


def shard_result(
    shard_id: str,
    *,
    status: str = "passed",
    attempt: int = 1,
    previous_attempt_id: str | None = None,
) -> ShardExecutionResult:
    return ShardExecutionResult(
        shard_id=shard_id,
        attempt=attempt,
        terminal_classification=ShardStatus(status),
        previous_attempt_id=previous_attempt_id,
        sandbox_vm_id=f"sbx-{shard_id}-{attempt}",
        exit_code=0 if status == "passed" else 1,
        runner_identity="runner@sha256:" + "b" * 64,
    )


async def register_shard_results_only(
    service: EvidenceService,
    plan: RunEvidencePlan,
    *,
    previous_attempt_id: str | None = None,
) -> None:
    for shard_id in ("shard-unit", "shard-browser"):
        await service.record_shard_result(
            instance_id=plan.instance_id,
            run_id=plan.run_id,
            attempt=plan.attempt,
            result=shard_result(
                shard_id,
                attempt=plan.attempt,
                previous_attempt_id=previous_attempt_id,
            ),
            permissions=ALL_PERMISSIONS,
        )


async def register_complete_run(
    service: EvidenceService,
    plan: RunEvidencePlan,
    evidence_fixtures: Path,
    *,
    include_browser_artifacts: bool = True,
    previous_attempt_id: str | None = None,
) -> EvidenceBundle:
    await service.create_plan(
        plan, instance_id=plan.instance_id, permissions=ALL_PERMISSIONS
    )
    for key, shard_id, artifact_type, filename, media_type, payload in (
        (
            "unit_junit",
            "shard-unit",
            "junit_xml",
            "junit.xml",
            "application/xml",
            (evidence_fixtures / "junit-unit.xml").read_bytes(),
        ),
        (
            "unit_log",
            "shard-unit",
            "log",
            "unit.log",
            "text/plain",
            b"2 passed in 0.50s\n",
        ),
    ):
        await upload_artifact(
            service,
            make_spec(
                payload,
                artifact_id=ARTIFACT_IDS[key],
                shard_id=shard_id,
                artifact_type=artifact_type,
                filename=filename,
                media_type=media_type,
            ),
            payload,
            attempt=plan.attempt,
        )
    if include_browser_artifacts:
        for key, artifact_type, filename, media_type, payload in (
            (
                "browser_junit",
                "junit_xml",
                "junit.xml",
                "application/xml",
                (evidence_fixtures / "junit-browser.xml").read_bytes(),
            ),
            ("browser_shot", "screenshot", "final.png", "image/png", png_bytes()),
            (
                "browser_trace",
                "trace",
                "trace.zip",
                "application/zip",
                zip_bytes({"trace.json": b'{"events": []}'}),
            ),
        ):
            await upload_artifact(
                service,
                make_spec(
                    payload,
                    artifact_id=ARTIFACT_IDS[key],
                    shard_id="shard-browser",
                    artifact_type=artifact_type,
                    filename=filename,
                    media_type=media_type,
                ),
                payload,
                attempt=plan.attempt,
            )
    await register_shard_results_only(
        service, plan, previous_attempt_id=previous_attempt_id
    )
    return await service.finalize_run(
        instance_id=plan.instance_id,
        run_id=plan.run_id,
        attempt=plan.attempt,
        ended_at="2026-12-16T09:15:00Z",
        requested_status="passed",
        permissions=ALL_PERMISSIONS,
    )


__all__ = [
    "ALL_PERMISSIONS",
    "ARTIFACT_IDS",
    "EVIDENCE_ID",
    "INSTANCE_ID",
    "OTHER_INSTANCE_ID",
    "PROPOSAL_ID",
    "RUN_ID",
    "EvidenceBase",
    "SafetyPolicy",
    "build_plan",
    "elf_bytes",
    "make_spec",
    "open_backend_store",
    "open_file_sql_store",
    "open_sql_store",
    "pe_bytes",
    "png_bytes",
    "register_complete_run",
    "shard_result",
    "start_request",
    "tar_bytes",
    "upload_artifact",
    "zip_bytes",
]
