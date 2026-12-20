"""Unit coverage for PRD-006 verification, normalization, outbox, and config guards."""

from __future__ import annotations

from typing import Any

import pytest

from qaas.contracts.adapter_spi import (
    OperationResult,
    ReconcileRequest,
    StartRequest,
    StatusRequest,
)
from qaas.events.config import build_default_policy_bundle
from qaas.events.errors import (
    EventAuthenticationError,
    EventConflictError,
    EventMappingError,
    EventScopeDeniedError,
)
from qaas.events.normalize import normalize_cdevents_event
from qaas.events.outbox import OutboxDispatcher
from qaas.events.providers import EnvSecretResolver, MappingSecretResolver
from qaas.events.service import EventGatewayService
from qaas.events.telemetry import EventsTelemetry
from qaas.events.verify import parse_event_timestamp, validate_content_type

from .conftest import (
    REVISION_1,
    REVISION_2,
    GatewayRig,
    canonical_bytes,
    github_headers,
    load_instance_config_dict,
    pr_payload,
)


@pytest.mark.at("AT-006-01")
async def test_secret_resolvers_and_timestamp_parsers_fail_closed() -> None:
    resolver = EnvSecretResolver({"MY_HOOK_SECRET": "synthetic-value"})
    assert await resolver.resolve("env-ref://MY_HOOK_SECRET") == "synthetic-value"
    with pytest.raises(EventAuthenticationError):
        await resolver.resolve("env-ref://MISSING_VAR")
    with pytest.raises(EventAuthenticationError):
        await resolver.resolve("secret://railway/unsupported")

    mapping = MappingSecretResolver({})
    with pytest.raises(EventAuthenticationError):
        await mapping.resolve("secret://instance/missing")

    assert parse_event_timestamp("1766145600").year == 2025
    assert parse_event_timestamp("1766145600000").year == 2025
    assert parse_event_timestamp("2026-12-19T12:00:00+02:00").hour == 10
    for bad in ("", "not-a-time", "2026-12-19T12:00:00"):
        with pytest.raises(EventAuthenticationError):
            parse_event_timestamp(bad)

    validate_content_type("application/vnd.github+json; charset=utf-8")
    validate_content_type("APPLICATION/JSON")


@pytest.mark.at("AT-006-02")
def test_cdevents_variants_and_unsupported_type() -> None:
    base: dict[str, Any] = {
        "specversion": "1.0",
        "id": "cde-1",
        "source": "synthetic-org/ledger-service",
        "time": "2026-12-19T11:59:00Z",
    }
    ci = normalize_cdevents_event(
        {
            **base,
            "type": "dev.cdevents.ci.pipeline-run.finished.v1",
            "data": {
                "repository": "synthetic-org/ledger-service",
                "pipelineRunName": "unit",
                "status": "failure",
                "revision": REVISION_1,
            },
        },
        received_at="2026-12-19T12:00:00Z",
    )
    assert ci.event_type == "ci.failed"
    assert ci.failure_signature == "ci:unit:failure"

    dep = normalize_cdevents_event(
        {
            **base,
            "type": "dev.cdevents.cd.deployment.finished.v1",
            "data": {
                "repository": "synthetic-org/ledger-service",
                "deploymentId": "dep-9",
                "targetEnvironment": "staging",
                "status": "success",
                "revision": REVISION_1,
            },
        },
        received_at="2026-12-19T12:00:00Z",
    )
    assert dep.event_type == "deployment.completed"
    assert dep.subject.environment == "staging"

    inc = normalize_cdevents_event(
        {
            **base,
            "type": "dev.cdevents.incident.resolved.v1",
            "subject": "inc-1",
            "data": {"repository": "synthetic-org/ledger-service"},
        },
        received_at="2026-12-19T12:00:00Z",
    )
    assert inc.event_type == "incident.resolved"

    with pytest.raises(EventMappingError):
        normalize_cdevents_event(
            {**base, "type": "dev.cdevents.unknown.thing.v1", "data": {}},
            received_at="2026-12-19T12:00:00Z",
        )


@pytest.mark.at("AT-006-01")
def test_gateway_refuses_disabled_event_activation_agents_or_inference(
    tmp_path: Any,
) -> None:
    from qaas.deployment.migrations import run_db_migrations
    from qaas.events.db import build_events_async_engine
    from qaas.orchestration.db import (
        SqlAlchemyOrchestrationStore,
        build_session_factory,
    )
    from qaas.orchestration.ports import DeterministicFakeProvider
    from qaas.orchestration.service import TemporalOrchestrationService

    url = f"sqlite:///{tmp_path}/guards.sqlite"
    run_db_migrations(database_url=url)

    for mutation in ("event_activation", "agent_authoring", "inference"):
        raw = load_instance_config_dict()
        if mutation == "event_activation":
            raw["feature_flags"]["event_activation"] = False
        elif mutation == "agent_authoring":
            raw["feature_flags"]["agent_authoring"] = True
        else:
            raw["inference_profile"]["enabled"] = True
            raw["inference_profile"]["chat_route"] = {
                "provider": "synthetic",
                "endpoint": "https://inference.synthetic.example/v1",
                "model": "synthetic-model",
                "secret_ref": "secret://instance/inference-key",
                "residency": "us-west1",
            }
        from qaas.contracts.models import InstanceConfig

        if mutation == "agent_authoring":
            with pytest.raises(ValueError, match="agent_authoring"):
                InstanceConfig.model_validate(raw)
            continue
        config = InstanceConfig.model_validate(raw)
        with pytest.raises(EventScopeDeniedError):
            build_default_policy_bundle(config)

    config = InstanceConfig.model_validate(load_instance_config_dict())
    engine = build_events_async_engine(url)
    orch = TemporalOrchestrationService(
        instance_config=config,
        store=SqlAlchemyOrchestrationStore(build_session_factory(engine)),
        provider=DeterministicFakeProvider(),
    )
    with pytest.raises(ValueError, match="store or session_factory"):
        EventGatewayService(instance_config=config, orchestrator=orch)


class _FailingOrchestrator:
    def __init__(self, *, retryable: bool) -> None:
        self.retryable = retryable
        self.calls = 0

    async def start(
        self,
        request: StartRequest,
        *,
        submitted_by: str = "consultant_launcher",
        causation_id: str | None = None,
    ) -> OperationResult:
        self.calls += 1
        if self.retryable:
            msg = "unknown outcome persisted token=ghp_" + "z" * 36
            raise RuntimeError(msg)
        from qaas.orchestration.errors import IdempotencyConflictError

        raise IdempotencyConflictError("conflicting digest for idempotency key")

    async def reconcile(self, request: ReconcileRequest) -> OperationResult:
        raise AssertionError("not expected")

    async def status(self, request: StatusRequest) -> OperationResult:
        raise AssertionError("not expected")


@pytest.mark.at("AT-006-05")
async def test_outbox_permanent_and_exhausted_transient_failures_dead_letter_redacted(
    rig: GatewayRig,
) -> None:
    body = canonical_bytes(pr_payload(number=301))
    resp = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=body,
        headers=github_headers("pull_request", "dlq-perm-1", body),
    )
    assert resp.status_code == 202
    permanent = _FailingOrchestrator(retryable=False)
    dispatcher = OutboxDispatcher(rig.store, permanent, max_concurrent=1)
    summary = await dispatcher.dispatch_pending(limit=1)
    assert summary.dead_lettered == 1
    assert permanent.calls == 1

    body2 = canonical_bytes(pr_payload(number=302, revision=REVISION_2))
    resp2 = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=body2,
        headers=github_headers("pull_request", "dlq-trans-1", body2),
    )
    assert resp2.status_code == 202
    transient = _FailingOrchestrator(retryable=True)
    retry_dispatcher = OutboxDispatcher(rig.store, transient, max_concurrent=1)
    for _ in range(5):
        rig.clock.advance(120.0)
        await retry_dispatcher.dispatch_pending(limit=1)
    assert transient.calls == 5

    dead_letters = await rig.store.list_dead_letters(rig.instance_id)
    assert len(dead_letters) == 2
    serialized = str([d.model_dump(mode="json") for d in dead_letters])
    assert "ghp_" + "z" * 36 not in serialized
    assert "[REDACTED]" in serialized
    reasons = {d.reason_code for d in dead_letters}
    assert "idempotency_conflict" in reasons


@pytest.mark.at("AT-006-06")
async def test_poll_checkpoint_optimistic_version_conflict(rig: GatewayRig) -> None:
    cp = await rig.store.get_checkpoint(rig.instance_id, "src-polled")
    saved = await rig.store.save_checkpoint(
        cp.model_copy(update={"cursor": "cursor-1"}), expected_version=cp.version
    )
    with pytest.raises(EventConflictError, match="concurrently modified"):
        await rig.store.save_checkpoint(
            cp.model_copy(update={"cursor": "stale-cursor"}),
            expected_version=cp.version,
        )
    assert saved.version == cp.version + 1


@pytest.mark.at("AT-006-02")
def test_events_telemetry_noop_and_recording() -> None:
    noop = EventsTelemetry.noop()
    with noop.span("qaas.events.test", {"event_id": "evt-1"}):
        pass
    noop.record_acceptance_latency(
        instance_id="i", connection_id="c", outcome="accepted", seconds=0.01
    )
    rec = EventsTelemetry.recording()
    with rec.span("qaas.events.test", {"event_id": "evt-1", "none": None}):
        pass
    rec.record_outbox_attempt(
        instance_id="i", outbox_id="o", attempt=1, outcome="dispatched"
    )
    assert rec.sink is not None
    assert rec.sink.spans[0][0] == "qaas.events.test"
    assert rec.sink.total("qaas.events.outbox_attempts") == 1
