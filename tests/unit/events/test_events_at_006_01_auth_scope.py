"""AT-006-01: authentication, replay window, payload bounds, scope, and kill switch."""

from __future__ import annotations

import json
from typing import Any

import pytest

from qaas.events.store import compute_event_audit_digest

from .conftest import (
    GENERIC_SECRET,
    REVISION_2,
    GatewayRig,
    canonical_bytes,
    deployment_payload,
    generic_headers,
    github_headers,
    incident_payload,
    pr_payload,
)


def _assert_audit_chain(audits: list[Any]) -> None:
    assert audits, "expected audit records"
    previous: str | None = None
    for index, entry in enumerate(audits, start=1):
        assert entry.sequence == index
        assert entry.previous_digest == previous
        expected = compute_event_audit_digest(
            audit_id=entry.audit_id,
            instance_id=entry.instance_id,
            sequence=entry.sequence,
            actor=entry.actor,
            connection_id=entry.connection_id,
            action=entry.action,
            target_id=entry.target_id,
            outcome=entry.outcome,
            reason_code=entry.reason_code,
            reason=entry.reason,
            request_digest=entry.request_digest,
            previous_digest=entry.previous_digest,
            occurred_at=entry.occurred_at,
        )
        assert entry.record_digest == expected
        previous = entry.record_digest


@pytest.mark.at("AT-006-01")
async def test_valid_and_rejected_deliveries_are_audited_without_unauthorized_workflows(
    rig: GatewayRig,
) -> None:
    valid_body = canonical_bytes(pr_payload())
    valid = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=valid_body,
        headers=github_headers("pull_request", "deliv-valid-1", valid_body),
    )
    assert valid.status_code == 202, valid.text
    assert valid.json()["disposition"] == "accepted"
    assert valid.json()["outbox_id"] is not None

    # 1. Forged signature.
    forged = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=valid_body,
        headers=github_headers(
            "pull_request", "deliv-forged", valid_body, secret="wrong-secret"
        ),
    )
    assert forged.status_code == 401

    # 2. Tampered body after signing.
    tampered_body = canonical_bytes(pr_payload(title="tampered"))
    tampered = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=tampered_body,
        headers=github_headers("pull_request", "deliv-tampered", valid_body),
    )
    assert tampered.status_code == 401

    # 3. Expired timestamp on generic HMAC deployment (tolerance is 300s).
    dep_body = canonical_bytes(deployment_payload())
    expired = await rig.client.post(
        "/v1/events/webhooks/src-deploy",
        content=dep_body,
        headers=generic_headers(
            dep_body,
            delivery_id="deliv-expired",
            timestamp="2026-12-19T11:00:00Z",
        ),
    )
    assert expired.status_code == 401
    assert expired.json()["error"]["code"] == "timestamp_outside_window"

    # 4. Future timestamp outside replay window.
    future = await rig.client.post(
        "/v1/events/webhooks/src-deploy",
        content=dep_body,
        headers=generic_headers(
            dep_body,
            delivery_id="deliv-future",
            timestamp="2026-12-19T13:00:00Z",
        ),
    )
    assert future.status_code == 401
    assert future.json()["error"]["code"] == "timestamp_outside_window"

    # 5. Replayed delivery ID with identical body -> idempotent duplicate (no new work).
    replayed = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=valid_body,
        headers=github_headers("pull_request", "deliv-valid-1", valid_body),
    )
    assert replayed.status_code == 202
    assert replayed.json()["disposition"] == "duplicate"
    assert replayed.json()["event_id"] == valid.json()["event_id"]

    # 6. Delivery ID reused with a different canonical payload -> fail-closed 409.
    conflict_body = canonical_bytes(pr_payload(title="different-body"))
    conflict = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=conflict_body,
        headers=github_headers("pull_request", "deliv-valid-1", conflict_body),
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "event_idempotency_conflict"

    # 7a. Oversized payload rejected via Content-Length pre-check.
    oversized = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=b'{"pad":"' + (b"x" * 300_000) + b'"}',
        headers=github_headers("pull_request", "deliv-oversized", b"{}"),
    )
    assert oversized.status_code == 413
    assert oversized.json()["error"]["code"] == "payload_too_large"

    # 7b. Oversized chunked payload without Content-Length rejected while streaming.
    async def _chunks() -> Any:
        yield b'{"pad":"'
        yield b"y" * 300_000
        yield b'"}'

    chunked = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=_chunks(),
        headers=github_headers("pull_request", "deliv-chunked", b"{}"),
    )
    assert chunked.status_code == 413

    # 8. Wrong content types -> 415.
    for bad_ct in ("text/plain", "application/xml", ""):
        wrong_ct = await rig.client.post(
            "/v1/events/webhooks/src-repo-alpha",
            content=valid_body,
            headers=github_headers(
                "pull_request", "deliv-ct", valid_body, content_type=bad_ct
            ),
        )
        assert wrong_ct.status_code == 415, bad_ct
        assert wrong_ct.json()["error"]["code"] == "unsupported_media_type"

    # 9. Malformed JSON, duplicate keys, NaN, non-object root, schema violations -> 422.
    malformed_cases = [
        b'{"action": "opened"',
        b'{"action":"opened","action":"closed"}',
        b'{"action": NaN}',
        b"[1, 2, 3]",
        canonical_bytes({"action": "opened", "number": 42}),
    ]
    for index, bad_body in enumerate(malformed_cases):
        bad = await rig.client.post(
            "/v1/events/webhooks/src-repo-alpha",
            content=bad_body,
            headers=github_headers("pull_request", f"deliv-bad-{index}", bad_body),
        )
        assert bad.status_code == 422, bad_body
        assert bad.json()["error"]["code"] == "event_payload_invalid"

    # 10. Valid signature but out-of-scope repository -> 403.
    foreign_repo_body = canonical_bytes(
        {
            **pr_payload(),
            "repository": {"full_name": "attacker/other-repository"},
        }
    )
    out_of_scope = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=foreign_repo_body,
        headers=github_headers("pull_request", "deliv-foreign-repo", foreign_repo_body),
    )
    assert out_of_scope.status_code == 403
    assert out_of_scope.json()["error"]["code"] == "event_scope_denied"

    # 11. Valid signature but out-of-scope event type -> 403.
    labeled_body = canonical_bytes(pr_payload(action="labeled"))
    bad_event = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=labeled_body,
        headers=github_headers("pull_request", "deliv-labeled", labeled_body),
    )
    assert bad_event.status_code == 403
    assert bad_event.json()["error"]["code"] == "event_scope_denied"

    # 12. Unknown/cross-instance connection -> 403.
    unknown = await rig.client.post(
        "/v1/events/webhooks/conn-foreign-instance",
        content=valid_body,
        headers=github_headers("pull_request", "deliv-unknown", valid_body),
    )
    assert unknown.status_code == 403

    # No unauthorized delivery created an outbox entry or orchestration run;
    # the single valid delivery persisted its event + outbox row without starting a run.
    assert len(await rig.store.list_events(rig.instance_id)) == 1
    assert await rig.orch_store.list_runs(rig.instance_id) == []
    assert rig.provider.sandbox_create_calls == 0
    assert rig.provider.test_execute_calls == 0

    # Every rejection is safely audited with an intact hash chain.
    audits = await rig.store.list_audits(rig.instance_id)
    _assert_audit_chain(audits)
    rejection_codes = {
        a.reason_code for a in audits if a.outcome in ("rejected", "rate_limited")
    }
    assert {
        "event_authentication_failed",
        "timestamp_outside_window",
        "event_idempotency_conflict",
        "payload_too_large",
        "unsupported_media_type",
        "event_payload_invalid",
        "event_scope_denied",
    } <= rejection_codes


@pytest.mark.at("AT-006-01")
async def test_source_kill_switch_blocks_new_work_without_deleting_audit_history(
    rig: GatewayRig,
) -> None:
    body = canonical_bytes(pr_payload())
    first = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=body,
        headers=github_headers("pull_request", "deliv-before-kill", body),
    )
    assert first.status_code == 202
    before_audits = await rig.store.list_audits(rig.instance_id)

    disabled = await rig.client.post(
        "/v1/events/sources/src-repo-alpha/kill-switch",
        json={"enabled": False, "reason": "synthetic provider compromise drill"},
        headers=rig.auth_headers(),
    )
    assert disabled.status_code == 200, disabled.text
    assert disabled.json()["enabled"] is False

    blocked = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=body,
        headers=github_headers("pull_request", "deliv-after-kill", body),
    )
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "source_disabled"

    # Original envelope and audit history remain intact and inspectable.
    still_there = await rig.client.get(
        f"/v1/events/{first.json()['event_id']}",
        headers=rig.auth_headers("viewer-token"),
    )
    assert still_there.status_code == 200
    assert still_there.json()["envelope"]["event_id"] == first.json()["event_id"]
    after_audits = await rig.store.list_audits(rig.instance_id)
    assert len(after_audits) > len(before_audits)
    _assert_audit_chain(audits=after_audits)
    assert await rig.orch_store.list_runs(rig.instance_id) == []

    reenabled = await rig.client.post(
        "/v1/events/sources/src-repo-alpha/kill-switch",
        json={"enabled": True, "reason": "drill complete"},
        headers=rig.auth_headers(),
    )
    assert reenabled.status_code == 200
    body2 = canonical_bytes(
        pr_payload(action="synchronize", number=43, revision=REVISION_2)
    )
    resumed = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=body2,
        headers=github_headers("pull_request", "deliv-resumed", body2),
    )
    assert resumed.status_code == 202
    assert resumed.json()["disposition"] == "accepted"


@pytest.mark.at("AT-006-01")
async def test_generic_bearer_token_and_secret_redaction_on_ingress(
    rig: GatewayRig,
) -> None:
    payload = {
        **incident_payload(),
        "credentials": {"token": "ghp_" + "a" * 36},
        "note": f"Authorization: Bearer {GENERIC_SECRET}",
    }
    raw = json.dumps(payload).encode("utf-8")
    bad = await rig.client.post(
        "/v1/events/webhooks/src-incident",
        content=raw,
        headers={"content-type": "application/json", "authorization": "Bearer wrong"},
    )
    assert bad.status_code == 401

    ok = await rig.client.post(
        "/v1/events/webhooks/src-incident",
        content=raw,
        headers={
            "content-type": "application/json",
            "authorization": "Bearer synthetic-incident-bearer-token-v1",
            "x-qaas-delivery": "inc-bearer-1",
        },
    )
    assert ok.status_code == 202, ok.text
    audits = await rig.store.list_audits(rig.instance_id)
    serialized = json.dumps([a.model_dump(mode="json") for a in audits])
    assert "ghp_" + "a" * 36 not in serialized
    assert GENERIC_SECRET not in serialized
    assert "synthetic-incident-bearer-token-v1" not in serialized
