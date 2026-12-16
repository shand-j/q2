"""AT-002-02 and AT-002-03: read-only preflight and fail-closed inference."""

from __future__ import annotations

from typing import Any

import pytest

from qaas.deployment.backend import (
    DestinationProbe,
    InMemoryRailwayBackend,
    LiveRailwayBackend,
)
from qaas.deployment.errors import (
    CrossEngagementError,
    MissingScopedTokenError,
    PlaintextSecretError,
)
from qaas.deployment.lifecycle import install_instance
from qaas.deployment.models import PREFLIGHT_BUDGET_SECONDS, DestinationKind
from qaas.deployment.preflight import check_inference_health, run_preflight
from qaas.deployment.render import RenderOptions, render_instance
from qaas.deployment.secrets import SigningContext


@pytest.mark.at("AT-002-02")
def test_preflight_is_read_only_and_within_five_minute_budget(
    consultancy_config: dict[str, Any], backend: InMemoryRailwayBackend
) -> None:
    rendered = render_instance(consultancy_config)
    report = run_preflight(rendered, backend)

    assert report.passed is True
    assert report.backend_mode == "fake"
    assert report.budget_seconds == PREFLIGHT_BUDGET_SECONDS == 300
    assert 0 <= report.elapsed_ms < PREFLIGHT_BUDGET_SECONDS * 1000
    assert backend.mutation_log == []
    assert (
        backend.get_project("synthetic-consultancy-ws", "synthetic-engagement-alpha")
        is None
    )
    check_ids = {c.check_id for c in report.checks}
    assert {
        "workspace.ownership",
        "project.clean_or_owned",
        "environment.stage",
        "region.supported",
        "bucket.region",
        "token.scoped",
        "sandbox.capability",
        "sandbox.concurrency",
        "destinations.ownership",
        "secret.ownership",
        "token.isolation",
        "temporal.retry_owner",
        "telemetry.private_otlp",
        "inference.fail_closed",
        "preflight.budget",
    }.issubset(check_ids)


@pytest.mark.at("AT-002-02")
def test_cross_engagement_project_collision_fails_before_creation(
    consultancy_config: dict[str, Any],
    client_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
    signing: SigningContext,
) -> None:
    install_instance(
        consultancy_config, backend, reviewer_id="rev-consultant-1", signing=signing
    )
    mutations_after_install = list(backend.mutation_log)

    client_config["hosting"]["workspace"] = "synthetic-consultancy-ws"
    client_config["hosting"]["project"] = "synthetic-engagement-alpha"
    for src in client_config["sources"]:
        src["project"] = "synthetic-engagement-alpha"
    for pol in client_config["network_policy"]["egress_policies"]:
        for dest in pol["destinations"]:
            if "project" in dest:
                dest["project"] = "synthetic-engagement-alpha"
    client_config["resource_inventory"] = []

    rendered = render_instance(client_config)
    report = run_preflight(rendered, backend)

    assert report.passed is False
    failed = {c.check_id: c for c in report.checks if c.status == "fail"}
    assert "project.clean_or_owned" in failed
    assert failed["project.clean_or_owned"].offending_path == "$.hosting.project"
    assert (
        failed["project.clean_or_owned"].offending_ref
        == "synthetic-consultancy-ws/synthetic-engagement-alpha"
    )
    assert backend.mutation_log == mutations_after_install
    assert (
        backend.get_project("synthetic-client-ws", "synthetic-engagement-beta") is None
    )


@pytest.mark.at("AT-002-02")
@pytest.mark.parametrize(
    "filename",
    ["cross-project-source.json", "cross-engagement-secret.json"],
)
def test_cross_engagement_fixture_references_fail_closed(
    fixture_loader: Any, filename: str
) -> None:
    raw = fixture_loader(f"invalid/{filename}")
    with pytest.raises(CrossEngagementError) as exc_info:
        render_instance(raw)
    assert "22222222-2222-4222-8222-222222222222" not in str(exc_info.value) or (
        "secret://" in str(exc_info.value)
    )


@pytest.mark.at("AT-002-02")
def test_plaintext_secret_fixture_rejected_without_leaking_value(
    fixture_loader: Any,
) -> None:
    raw = fixture_loader("invalid/plaintext-secret.json")
    literal = raw["sources"][0]["token"]
    with pytest.raises(PlaintextSecretError) as exc_info:
        render_instance(raw)
    assert literal not in str(exc_info.value)
    assert "plaintext credential" in str(exc_info.value)


@pytest.mark.at("AT-002-02")
@pytest.mark.parametrize(
    ("kind", "reference"),
    [
        (
            DestinationKind.EGRESS,
            "egress-browser-test:db.synthetic-engagement-alpha.railway.internal",
        ),
        (
            DestinationKind.SOURCE,
            "src-repo-alpha:git.synthetic-engagement-alpha.example",
        ),
        (DestinationKind.ARTIFACT, "bucket:synthetic-engagement-alpha-evidence"),
        (DestinationKind.DATABASE, "postgres:synthetic-engagement-alpha"),
        (DestinationKind.SECRET, "secret://11111111-1111-4111-8111-111111111111/token"),
    ],
)
def test_cross_engagement_destinations_identified_safely_before_creation(
    client_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
    kind: DestinationKind,
    reference: str,
) -> None:
    backend.set_destination(
        DestinationProbe(
            host="db.synthetic-engagement-alpha.railway.internal",
            reachable=True,
            owner_instance_id="11111111-1111-4111-8111-111111111111",
        )
    )
    rendered = render_instance(client_config)
    poisoned = rendered.model_copy(
        update={
            "destinations": [
                *rendered.destinations,
                rendered.destinations[0].model_copy(
                    update={
                        "kind": kind,
                        "path": f"$.injected.{kind.value}",
                        "reference": reference,
                        "instance_id": "11111111-1111-4111-8111-111111111111",
                        "project": "synthetic-engagement-alpha",
                        "host": (
                            "db.synthetic-engagement-alpha.railway.internal"
                            if kind == DestinationKind.EGRESS
                            else None
                        ),
                    }
                ),
            ]
        }
    )
    report = run_preflight(poisoned, backend)
    assert report.passed is False
    failures = [c for c in report.checks if c.status == "fail"]
    assert any(c.offending_path == f"$.injected.{kind.value}" for c in failures)
    assert any(c.offending_ref == reference for c in failures)
    assert backend.mutation_log == []
    assert (
        backend.get_project("synthetic-client-ws", "synthetic-engagement-beta") is None
    )


@pytest.mark.at("AT-002-02")
def test_workspace_ownership_region_and_sandbox_capacity_enforced(
    client_config: dict[str, Any], backend: InMemoryRailwayBackend
) -> None:
    wrong_owner = render_instance(client_config).model_copy(
        update={
            "config": render_instance(client_config).config.model_copy(
                update={"workspace_owner": "consultancy"}
            )
        }
    )
    report = run_preflight(wrong_owner, backend)
    assert report.passed is False
    assert "workspace.ownership" in {
        c.check_id for c in report.checks if c.status == "fail"
    }

    bad_region = render_instance(client_config).model_copy(
        update={
            "config": render_instance(client_config).config.model_copy(
                update={"region": "mars-north1"}
            )
        }
    )
    report = run_preflight(bad_region, backend)
    assert report.passed is False
    assert "region.supported" in {
        c.check_id for c in report.checks if c.status == "fail"
    }

    over_quota_config = json_copy(client_config)
    over_quota_config["execution_policy"]["quotas"]["max_concurrent_sandboxes"] = 64
    over_quota_rendered = render_instance(
        over_quota_config, RenderOptions(sandbox_cap=100)
    )
    report = run_preflight(over_quota_rendered, backend)
    assert report.passed is False
    capacity_failure = next(
        c for c in report.checks if c.check_id == "sandbox.concurrency"
    )
    assert capacity_failure.status == "fail"
    assert (
        capacity_failure.offending_path
        == "$.execution_policy.quotas.max_concurrent_sandboxes"
    )
    assert backend.mutation_log == []


@pytest.mark.at("AT-002-02")
def test_broad_or_missing_railway_tokens_rejected(
    consultancy_config: dict[str, Any], backend: InMemoryRailwayBackend
) -> None:
    from qaas.deployment.backend import TokenScope

    backend.register_token(
        "secret://railway/account-token", TokenScope(valid=True, scope="account")
    )
    rendered = render_instance(consultancy_config)
    report = run_preflight(
        rendered, backend, token_ref="secret://railway/account-token"
    )
    assert report.passed is False
    assert "token.scoped" in {c.check_id for c in report.checks if c.status == "fail"}

    report = run_preflight(rendered, backend, token_ref="secret://railway/missing")
    assert report.passed is False
    assert "token.scoped" in {c.check_id for c in report.checks if c.status == "fail"}
    assert backend.mutation_log == []


@pytest.mark.at("AT-002-02")
def test_live_backend_fails_closed_without_scoped_token(
    consultancy_config: dict[str, Any],
) -> None:
    rendered = render_instance(consultancy_config)
    live = LiveRailwayBackend(env={})
    with pytest.raises(MissingScopedTokenError):
        run_preflight(rendered, live)
    with pytest.raises(MissingScopedTokenError):
        live.ensure_project(
            "synthetic-consultancy-ws",
            "synthetic-engagement-alpha",
            instance_id=rendered.instance_id,
            environments=["validation"],
        )

    account_scoped = LiveRailwayBackend(
        env={
            "QAAS_RAILWAY_TOKEN": "rw_synthetic_scoped_token_123456",
            "QAAS_RAILWAY_TOKEN_SCOPE": "account",
        }
    )
    with pytest.raises(MissingScopedTokenError):
        run_preflight(rendered, account_scoped)


@pytest.mark.at("AT-002-03")
def test_unavailable_client_inference_fails_closed_without_fallback(
    client_inference_config: dict[str, Any], backend: InMemoryRailwayBackend
) -> None:
    backend.state.unavailable_hosts.append("inference.client-beta.example")
    rendered = render_instance(client_inference_config)

    health = check_inference_health(rendered, backend)
    assert health.enabled is True
    assert health.route_status == "fail_closed"
    assert health.fallback_policy == "fail_closed"
    assert health.fallback_attempted is False
    assert health.fallback_target is None
    assert health.deterministic_execution_available is True
    assert "zero consultancy, public, or Railway fallback" in health.detail

    report = run_preflight(rendered, backend)
    assert report.passed is False
    inference_check = next(
        c for c in report.checks if c.check_id == "inference.fail_closed"
    )
    assert inference_check.status == "fail"
    assert backend.mutation_log == []

    for env in rendered.service_env.values():
        assert "INFERENCE_FALLBACK_URL" not in env
        assert env.get("QAAS_INFERENCE_FALLBACK_POLICY", "fail_closed") == "fail_closed"


@pytest.mark.at("AT-002-03")
def test_disabled_inference_default_and_residency_mismatch(
    consultancy_config: dict[str, Any],
    client_inference_config: dict[str, Any],
    backend: InMemoryRailwayBackend,
) -> None:
    disabled = render_instance(consultancy_config)
    health = check_inference_health(disabled, backend)
    assert health.route_status == "disabled"
    assert health.fallback_attempted is False
    assert health.deterministic_execution_available is True

    client_inference_config["inference_profile"]["chat_route"]["residency"] = "eu"
    mismatched = render_instance(client_inference_config)
    report = run_preflight(mismatched, backend)
    assert report.passed is False
    assert "residency.inference_chat" in {
        c.check_id for c in report.checks if c.status == "fail"
    }


def json_copy(data: dict[str, Any]) -> dict[str, Any]:
    """Return a deep JSON copy of a fixture mapping."""
    import json

    copied: dict[str, Any] = json.loads(json.dumps(data))
    return copied
