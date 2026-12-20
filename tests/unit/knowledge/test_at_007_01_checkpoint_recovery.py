"""AT-007-01: Checkpoint recovery, restart dedupe, and source provenance."""

from __future__ import annotations

from pathlib import Path

import pytest

from qaas.knowledge.connectors import (
    BaseConnector,
    ConnectorInterruptedError,
    ConnectorScope,
    ConnectorSpec,
    FileRepositorySource,
    InMemoryReadOnlySource,
    SourceObjectRef,
    SourceRecord,
    collect_ingestion_health,
)
from qaas.knowledge.errors import KnowledgeValidationError
from qaas.knowledge.models import IngestionHealthStatus

from .conftest import (
    INSTANCE_ID,
    REVISION_V1,
    REVISION_V2,
    KnowledgeRig,
)


def _repo_record(
    key: str, cursor: str, text: str, *, version: str = REVISION_V1
) -> SourceRecord:
    from qaas.contracts.canonical import sha256_digest

    return SourceRecord(
        record_key=key,
        cursor=cursor,
        source_version=version,
        observed_at="2026-12-20T09:59:00Z",
        title=key,
        text=text,
        payload={"repository": "synthetic-org/ledger-service"},
        source_object=SourceObjectRef(
            uri=f"repo://synthetic-org/ledger-service/{key}",
            digest=sha256_digest(text),
            media_type="text/x-python",
            classification="synthetic",
        ),
        repository="synthetic-org/ledger-service",
        revision=version,
        task_tags=("rounding", "ledger"),
    )


def _spec(connector_id: str, kind: str, **kwargs: object) -> ConnectorSpec:
    scope = kwargs.pop(
        "scope",
        ConnectorScope(
            allowed_repositories=("synthetic-org/ledger-service",),
            allowed_path_globs=("src/**", "docs/**"),
        ),
    )
    return ConnectorSpec(
        connector_id=connector_id,
        instance_id=INSTANCE_ID,
        kind=kind,  # type: ignore[arg-type]
        connector_version="1.2.0",
        scope=scope,
        stale_after_seconds=kwargs.pop("stale_after_seconds", 3600.0),
    )


@pytest.mark.at("AT-007-01")
@pytest.mark.parametrize(
    ("crash_after", "expected_offset", "expected_created", "expected_duplicates"),
    [(1, 0, 4, 1), (2, 1, 3, 1)],
)
async def test_interrupted_connector_resumes_without_gaps_or_duplicate_versions(
    rig: KnowledgeRig,
    crash_after: int,
    expected_offset: int,
    expected_created: int,
    expected_duplicates: int,
) -> None:
    records = [
        _repo_record(
            f"src/module_{idx}.py", str(idx), f"def rule_{idx}():\n    return {idx}\n"
        )
        for idx in range(1, 6)
    ]
    spec = _spec("conn-repo-read", "repository")
    source = InMemoryReadOnlySource(records)
    connector = BaseConnector(
        spec, source, rig.store, clock=rig.clock, telemetry=rig.telemetry
    )

    with pytest.raises(ConnectorInterruptedError):
        await connector.resume(crash_after=crash_after)

    interrupted = await connector.health()
    assert interrupted.status == IngestionHealthStatus.PARTIAL
    assert interrupted.partial is True
    assert interrupted.in_flight_offset == expected_offset

    restarted = BaseConnector(
        spec, source, rig.store, clock=rig.clock, telemetry=rig.telemetry
    )
    resumed = await restarted.resume()
    assert resumed.resumed_in_flight is True
    assert resumed.processed == 5 - expected_offset
    assert resumed.created == expected_created
    assert resumed.duplicates == expected_duplicates
    assert resumed.rejected == 0
    assert resumed.health is not None
    assert resumed.health.status == IngestionHealthStatus.HEALTHY

    snapshot = await rig.store.export_snapshot(rig.steward, INSTANCE_ID)
    assert len(snapshot.records) == 5
    assert all(r.record.version == 1 for r in snapshot.records)
    assert all(r.record.knowledge_kind == "candidate" for r in snapshot.records)
    assert all(r.record.verification_state == "unverified" for r in snapshot.records)

    again = await restarted.resume()
    assert again.duplicates == 0
    replay_source = InMemoryReadOnlySource(
        [r.model_copy(update={"cursor": f"re-{r.cursor}"}) for r in records]
    )
    replay = await BaseConnector(
        spec,
        replay_source,
        rig.store,
        clock=rig.clock,
        telemetry=rig.telemetry,
    ).resume()
    assert replay.created == 0
    assert replay.new_versions == 0
    assert replay.duplicates == 5

    after = await rig.store.export_snapshot(rig.steward, INSTANCE_ID)
    assert len(after.records) == 5
    assert rig.telemetry.sink is not None
    assert rig.telemetry.sink.total("qaas.knowledge.duplicate_suppressions") >= 6


@pytest.mark.at("AT-007-01")
async def test_repository_issue_and_test_history_revisions_preserve_provenance(
    rig: KnowledgeRig,
) -> None:
    repo_spec = _spec("conn-repo", "repository")
    issue_spec = ConnectorSpec(
        connector_id="conn-issues",
        instance_id=INSTANCE_ID,
        kind="issue",
        connector_version="2.1.0",
        scope=ConnectorScope(allowed_issue_labels=("qe-spec",)),
    )
    history_spec = ConnectorSpec(
        connector_id="conn-history",
        instance_id=INSTANCE_ID,
        kind="test_history",
        connector_version="1.0.3",
    )

    repo_v1 = [
        _repo_record("src/ledger.py", "1", "ROUNDING = 'HALF_UP'\n"),
        _repo_record("docs/guide.md", "2", "Ledger rounding guide\n"),
    ]
    issue_v1 = [
        SourceRecord(
            record_key="ISSUE-42",
            cursor="1",
            source_version="issue-rev-1",
            observed_at="2026-12-20T09:58:00Z",
            title="Specify ledger rounding",
            text="Ledger lines must use HALF_UP rounding.",
            payload={"issue": "ISSUE-42"},
            labels=("qe-spec",),
            task_tags=("rounding",),
        )
    ]
    history_v1 = [
        SourceRecord(
            record_key="test-history:login",
            cursor="1",
            source_version="run-100",
            observed_at="2026-12-20T09:57:00Z",
            title="Login journey history",
            text="Checkout login journey passed 40/40 runs.",
            payload={"pass_count": 40, "fail_count": 0},
            task_tags=("login",),
        )
    ]

    for spec, records in (
        (repo_spec, repo_v1),
        (issue_spec, issue_v1),
        (history_spec, history_v1),
    ):
        summary = await BaseConnector(
            spec,
            InMemoryReadOnlySource(records),
            rig.store,
            clock=rig.clock,
            telemetry=rig.telemetry,
        ).resume()
        assert summary.created == len(records)

    never_run_spec = ConnectorSpec(
        connector_id="conn-never-run",
        instance_id=INSTANCE_ID,
        kind="deployment",
        connector_version="1.0.0",
    )
    rig.clock.advance(7200)
    health = await collect_ingestion_health(
        rig.store,
        [repo_spec, issue_spec, history_spec, never_run_spec],
        now_iso=rig.clock.now_iso(),
        expected_instance_id=INSTANCE_ID,
    )
    by_id = {h.connector_id: h for h in health}
    assert by_id["conn-repo"].status == IngestionHealthStatus.STALE
    assert by_id["conn-issues"].status == IngestionHealthStatus.STALE
    assert by_id["conn-history"].status == IngestionHealthStatus.STALE
    assert by_id["conn-never-run"].status == IngestionHealthStatus.NEVER_RUN

    repo_v2 = [
        _repo_record(
            "src/ledger.py", "3", "ROUNDING = 'HALF_EVEN'\n", version=REVISION_V2
        ),
        _repo_record("docs/guide.md", "4", "Ledger rounding guide\n"),
    ]
    repo_summary = await BaseConnector(
        repo_spec, InMemoryReadOnlySource(repo_v2), rig.store, clock=rig.clock
    ).resume()
    assert repo_summary.new_versions == 1
    assert repo_summary.duplicates == 1

    issue_v2 = [
        issue_v1[0].model_copy(
            update={
                "cursor": "2",
                "source_version": "issue-rev-2",
                "text": "Corrected: ledger lines must use HALF_EVEN rounding.",
            }
        )
    ]
    issue_summary = await BaseConnector(
        issue_spec, InMemoryReadOnlySource(issue_v2), rig.store, clock=rig.clock
    ).resume()
    assert issue_summary.new_versions == 1

    history_v2 = [
        history_v1[0].model_copy(update={"cursor": "1-unchanged"}),
        SourceRecord(
            record_key="test-history:checkout",
            cursor="2",
            source_version="run-101",
            observed_at="2026-12-20T10:00:00Z",
            title="Checkout journey history",
            text="Checkout journey failed on rounding boundary.",
            payload={"pass_count": 38, "fail_count": 2},
            task_tags=("checkout", "rounding"),
        ),
    ]
    history_summary = await BaseConnector(
        history_spec, InMemoryReadOnlySource(history_v2), rig.store, clock=rig.clock
    ).resume()
    assert history_summary.created == 1
    assert history_summary.duplicates == 1

    snapshot = await rig.store.export_snapshot(rig.steward, INSTANCE_ID)
    by_key: dict[str, list] = {}
    for stored in snapshot.records:
        assert stored.content.record_key is not None
        by_key.setdefault(stored.content.record_key, []).append(stored)

    ledger_versions = sorted(by_key["src/ledger.py"], key=lambda r: r.record.version)
    assert [r.record.version for r in ledger_versions] == [1, 2]
    assert ledger_versions[0].record.provenance[0].source_version == REVISION_V1
    assert ledger_versions[1].record.provenance[0].source_version == REVISION_V2
    assert ledger_versions[1].record.provenance[0].connector_version == "1.2.0"
    assert ledger_versions[1].record.links[0].relationship == "derived_from"

    assert len(by_key["docs/guide.md"]) == 1
    issue_versions = sorted(by_key["ISSUE-42"], key=lambda r: r.record.version)
    assert [r.record.version for r in issue_versions] == [1, 2]
    assert issue_versions[1].record.provenance[0].connector_version == "2.1.0"
    assert issue_versions[1].record.provenance[0].source_version == "issue-rev-2"
    assert len(by_key["test-history:login"]) == 1
    assert len(by_key["test-history:checkout"]) == 1

    for stored in snapshot.records:
        prov = stored.record.provenance[0]
        assert prov.source
        assert prov.source_version
        assert prov.connector_version


@pytest.mark.at("AT-007-01")
async def test_partial_health_surfaces_out_of_scope_rejections(
    rig: KnowledgeRig,
) -> None:
    spec = _spec("conn-scoped", "repository")
    records = [
        _repo_record("src/allowed.py", "1", "ALLOWED = True\n"),
        _repo_record("secrets/prod.env", "2", "TOKEN=super-secret\n"),
        _repo_record("src/other.py", "3", "X = 1\n").model_copy(
            update={"repository": "other-org/forbidden-repo"}
        ),
    ]
    summary = await BaseConnector(
        spec,
        InMemoryReadOnlySource(records),
        rig.store,
        clock=rig.clock,
        telemetry=rig.telemetry,
    ).resume()
    assert summary.created == 1
    assert summary.rejected == 2
    assert summary.health is not None
    assert summary.health.status == IngestionHealthStatus.PARTIAL
    assert summary.health.partial is True
    assert summary.health.rejected_count == 2

    rejections = await rig.store.list_rejections(rig.steward, INSTANCE_ID)
    codes = {r.reason_code for r in rejections}
    assert codes == {"out_of_scope_path", "out_of_scope_repository"}
    assert all("super-secret" not in r.model_dump_json() for r in rejections)


@pytest.mark.at("AT-007-01")
def test_file_repository_source_confines_to_approved_globs(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "docs").mkdir(parents=True)
    (repo / "src").mkdir()
    (repo / "secrets").mkdir()
    (repo / "docs" / "guide.md").write_text("Approved guide\n", encoding="utf-8")
    (repo / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "secrets" / "prod.txt").write_text("do-not-read\n", encoding="utf-8")
    (repo / "docs" / "escape.md").symlink_to(repo / "secrets" / "prod.txt")

    scope = ConnectorScope(
        allowed_repositories=("synthetic-org/ledger-service",),
        allowed_path_globs=("docs/**", "src/**"),
    )
    source = FileRepositorySource(
        repo,
        repository="synthetic-org/ledger-service",
        scope=scope,
        observed_at="2026-12-20T09:00:00Z",
    )
    files = source.list_approved_files()
    assert [rel for rel, _ in files] == ["docs/guide.md", "src/app.py"]
    with pytest.raises(KnowledgeValidationError):
        source.read_approved_text("secrets/prod.txt")
    with pytest.raises(KnowledgeValidationError):
        source.read_approved_text("../secrets/prod.txt")
    with pytest.raises(KnowledgeValidationError):
        source.read_approved_text("docs/escape.md")


def test_repository_connector_requires_path_globs(rig: KnowledgeRig) -> None:
    spec = ConnectorSpec(
        connector_id="conn-bad",
        instance_id=INSTANCE_ID,
        kind="repository",
        connector_version="1.0.0",
    )
    with pytest.raises(KnowledgeValidationError):
        BaseConnector(spec, InMemoryReadOnlySource([]), rig.store, clock=rig.clock)
