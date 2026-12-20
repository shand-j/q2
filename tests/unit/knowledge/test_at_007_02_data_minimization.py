"""AT-007-02: Pre-persistence data minimization and safe rejected-record reports."""

from __future__ import annotations

import pytest

from qaas.contracts.common import DataClassification
from qaas.events.redaction import GatewayRedactor
from qaas.knowledge.connectors import (
    BaseConnector,
    ConnectorSpec,
    InMemoryReadOnlySource,
    SourceRecord,
)
from qaas.knowledge.minimize import DataMinimizer, MinimizationPolicy

from .conftest import INSTANCE_ID, KnowledgeRig

EMAIL_CANARY = "alice.synthetic@example.invalid"
SSN_CANARY = "123-45-6789"
IP_CANARY = "203.0.113.42"
TOKEN_CANARY = "sk-synthetic-abcdefghijklmnop"
GH_CANARY = "ghp_synthetic1234567890abcdefghij"
PASSWORD_CANARY = "Sup3rSecretSynthetic!"

ALL_CANARIES = (
    EMAIL_CANARY,
    SSN_CANARY,
    IP_CANARY,
    TOKEN_CANARY,
    GH_CANARY,
    PASSWORD_CANARY,
)


def _assert_no_canaries(text: str) -> None:
    for canary in ALL_CANARIES:
        assert canary not in text, f"canary leaked: {canary}"


@pytest.mark.at("AT-007-02")
async def test_observability_ingestion_minimizes_pii_and_credentials(
    rig: KnowledgeRig,
) -> None:
    redactor = GatewayRedactor([PASSWORD_CANARY])
    minimizer = DataMinimizer(
        MinimizationPolicy(mode="allowlist"),
        redactor=redactor,
        clock=rig.clock,
    )
    spec = ConnectorSpec(
        connector_id="conn-observability",
        instance_id=INSTANCE_ID,
        kind="observability",
        connector_version="1.0.0",
    )
    raw_payload = {
        "error_signature": "LedgerRoundingError: HALF_EVEN mismatch on line_item[2]",
        "status_code": 500,
        "route_template": "/v1/invoices/{invoice_id}",
        "count": 14,
        "customer_email": EMAIL_CANARY,
        "customer_ssn": SSN_CANARY,
        "client_ip": IP_CANARY,
        "api_token": TOKEN_CANARY,
        "password": PASSWORD_CANARY,
        "headers": {
            "Authorization": f"Bearer {GH_CANARY}",
            "Cookie": "session=synthetic-cookie",
        },
        "database_url": f"postgresql://app:{PASSWORD_CANARY}@db.internal:5432/prod",
        "internal_debug_blob": {"nested": "unapproved"},
    }
    record = SourceRecord(
        record_key="obs:invoice-500",
        cursor="1",
        source_version="prod-window-2026-12-20T09",
        observed_at="2026-12-20T09:59:00Z",
        title=f"Invoice 500 spike for {EMAIL_CANARY}",
        text=(
            f"LedgerRoundingError for {EMAIL_CANARY} from {IP_CANARY} "
            f"ssn={SSN_CANARY} token={TOKEN_CANARY} gh={GH_CANARY} "
            f"password={PASSWORD_CANARY}"
        ),
        payload=raw_payload,
        environment="staging",
        task_tags=("invoice", "rounding"),
    )
    connector = BaseConnector(
        spec,
        InMemoryReadOnlySource([record]),
        rig.store,
        minimizer=minimizer,
        clock=rig.clock,
        telemetry=rig.telemetry,
        redactor=redactor,
    )
    summary = await connector.resume()
    assert summary.created == 1

    snapshot = await rig.store.export_snapshot(rig.steward, INSTANCE_ID)
    assert len(snapshot.records) == 1
    stored = snapshot.records[0]
    persisted = stored.content.content_text + "\n" + stored.content.title
    assert "[REDACTED]" in persisted
    assert "LedgerRoundingError" in persisted
    _assert_no_canaries(persisted)
    _assert_no_canaries(stored.model_dump_json())

    rejections = await rig.store.list_rejections(rig.steward, INSTANCE_ID)
    assert rejections
    for report in rejections:
        _assert_no_canaries(report.model_dump_json())
    minimized_reports = [r for r in rejections if r.reason_code == "fields_minimized"]
    assert minimized_reports
    paths = set(minimized_reports[0].field_paths)
    assert {"customer_email", "customer_ssn", "client_ip", "headers"} <= paths
    assert "[SENSITIVE_KEY]" in paths
    assert minimized_reports[0].record_key_digest.startswith("sha256:")
    assert minimized_reports[0].payload_sha256.startswith("sha256:")
    _assert_no_canaries(snapshot.model_dump_json())


@pytest.mark.at("AT-007-02")
async def test_forbidden_only_and_restricted_payloads_are_rejected_safely(
    rig: KnowledgeRig,
) -> None:
    minimizer = DataMinimizer(MinimizationPolicy(mode="allowlist"), clock=rig.clock)
    only_forbidden = {
        "password": PASSWORD_CANARY,
        "customer_ssn": SSN_CANARY,
        "raw_log": f"user {EMAIL_CANARY} from {IP_CANARY}",
    }
    result = minimizer.minimize(
        only_forbidden,
        caller=rig.worker,
        source="obs:forbidden-only",
        record_key="obs:forbidden-only",
        connector_id="conn-obs",
    )
    assert result.accepted is False
    assert result.disposition == "rejected"
    assert result.sanitized_payload is None
    assert result.rejection is not None
    assert result.rejection.reason_code in {
        "credentials_only",
        "personal_data_only",
        "no_approved_content",
    }
    _assert_no_canaries(result.model_dump_json())

    restricted = minimizer.minimize(
        {"error_signature": "ApprovedSignature", "count": 3},
        caller=rig.worker,
        source="obs:restricted",
        record_key="obs:restricted",
        classification=DataClassification.RESTRICTED,
    )
    assert restricted.accepted is False
    assert restricted.rejection is not None
    assert restricted.rejection.reason_code == "forbidden_classification"

    strict_minimizer = DataMinimizer(
        MinimizationPolicy(mode="allowlist", reject_on_secret=True),
        clock=rig.clock,
    )
    strict = strict_minimizer.minimize(
        {"error_signature": "Approved", "api_token": TOKEN_CANARY},
        caller=rig.worker,
        source="obs:strict",
        record_key="obs:strict",
    )
    assert strict.accepted is False
    assert strict.rejection is not None
    assert strict.rejection.reason_code == "secret_detected"
    _assert_no_canaries(strict.model_dump_json())


@pytest.mark.at("AT-007-02")
def test_sanitized_exemplars_and_links_are_bounded_and_credential_free() -> None:
    minimizer = DataMinimizer(
        MinimizationPolicy(mode="allowlist", max_exemplars=2, max_string_length=128),
        redactor=GatewayRedactor([PASSWORD_CANARY]),
    )
    result = minimizer.minimize(
        {
            "error_signature": "TimeoutError",
            "exemplars": [
                f"timeout for {EMAIL_CANARY}",
                f"ssn {SSN_CANARY}",
                "third exemplar dropped",
            ],
            "source_uri": (
                f"https://svc:{PASSWORD_CANARY}@traces.example.invalid/t/1"
                "?token=abc123secret&span=9"
            ),
            "user_id": "customer-42",
        },
        caller=rig_worker(),
        source="obs:exemplars",
        record_key="obs:exemplars",
    )
    assert result.accepted is True
    assert result.sanitized_payload is not None
    exemplars = result.sanitized_payload["exemplars"]
    assert len(exemplars) == 2
    assert all(EMAIL_CANARY not in e and SSN_CANARY not in e for e in exemplars)
    link = result.sanitized_payload["source_uri"]
    assert PASSWORD_CANARY not in link
    assert "abc123secret" not in link
    assert "span=9" in link
    assert result.sanitized_payload["user_id"].startswith("pseudonym:sha256:")
    _assert_no_canaries(result.model_dump_json())


def rig_worker() -> object:
    from qaas.orchestration.api import CallerContext

    return CallerContext(
        subject="worker", instance_id=INSTANCE_ID, roles=["ingestion_worker"]
    )
