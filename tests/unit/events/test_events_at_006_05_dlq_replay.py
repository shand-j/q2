"""AT-006-05: redacted dead letters, fail-closed auth, and policy-corrected replay."""

from __future__ import annotations

import json

import pytest

from qaas.contracts.common import EnvironmentClass

from .conftest import (
    REVISION_1,
    GatewayRig,
    TemporalWorkerController,
    canonical_bytes,
    deployment_payload,
    generic_headers,
)


@pytest.mark.at("AT-006-05")
async def test_dead_letter_corrected_policy_replay_preserves_audit_without_duplicates(
    rig: GatewayRig,
    workers: TemporalWorkerController,
) -> None:
    initial_bundle = rig.policy_bundle.model_copy(
        update={
            "policy_version": "1.1.0",
            "allowed_environments": (EnvironmentClass.EPHEMERAL_NONPROD,),
        }
    )
    rig.gateway.update_policy(initial_bundle)

    canary = "ghp_" + "s" * 36
    payload = {
        **deployment_payload(
            deployment_id="dep-staging-1",
            revision=REVISION_1,
            environment="staging",
        ),
        "data": {"api_token": canary},
    }
    body = canonical_bytes(payload)
    accepted = await rig.client.post(
        "/v1/events/webhooks/src-deploy",
        content=body,
        headers=generic_headers(
            body,
            delivery_id="deliv-staging-1",
            timestamp=rig.clock.now_iso(),
        ),
    )
    assert accepted.status_code == 202, accepted.text
    accepted_body = accepted.json()
    assert accepted_body["disposition"] == "dead_lettered"
    assert accepted_body["reason_code"] == "environment_not_allowed"
    assert accepted_body["retryable"] is True
    event_id = accepted_body["event_id"]
    expected_intent_id = accepted_body["envelope"]["normalized_intent"]["intent_id"]

    # Production targets are never replayable (INV-014).
    prod_body = canonical_bytes(
        deployment_payload(
            deployment_id="dep-prod-1",
            revision=REVISION_1,
            environment="production",
        )
    )
    prod = await rig.client.post(
        "/v1/events/webhooks/src-deploy",
        content=prod_body,
        headers=generic_headers(
            prod_body,
            delivery_id="deliv-prod-1",
            timestamp=rig.clock.now_iso(),
        ),
    )
    assert prod.status_code == 202
    assert prod.json()["disposition"] == "dead_lettered"
    assert prod.json()["retryable"] is False

    # Dead-letter inspection is redacted and scoped.
    dlq_resp = await rig.client.get(
        "/v1/events/dead-letters", headers=rig.auth_headers("viewer-token")
    )
    assert dlq_resp.status_code == 200
    records = dlq_resp.json()
    assert len(records) == 2
    staging_dl = next(r for r in records if r["event_id"] == event_id)
    assert staging_dl["reason_code"] == "environment_not_allowed"
    assert staging_dl["safe_payload_ref"] == f"event://{event_id}"
    assert staging_dl["policy_version"] == "1.1.0"
    assert staging_dl["retryable"] is True
    assert staging_dl["replayed_at"] is None
    assert canary not in json.dumps(records)
    audits = await rig.store.list_audits(rig.instance_id)
    assert canary not in json.dumps([a.model_dump(mode="json") for a in audits])

    assert await rig.orch_store.list_runs(rig.instance_id) == []
    view = await rig.store.get_event(rig.instance_id, event_id)
    assert view is not None and view.outbox is None

    # Unauthorized replay callers fail closed.
    no_auth = await rig.client.post(f"/v1/events/{event_id}/replay", json={})
    assert no_auth.status_code == 401
    for token in ("viewer-token", "runner-token", "worker-token"):
        denied = await rig.client.post(
            f"/v1/events/{event_id}/replay",
            json={},
            headers=rig.auth_headers(token),
        )
        assert denied.status_code == 403, token
        assert denied.json()["error"]["code"] == "replay_unauthorized"

    foreign_replay = await rig.client.post(
        f"/v1/events/{event_id}/replay",
        json={},
        headers=rig.auth_headers("foreign-token"),
    )
    assert foreign_replay.status_code == 403
    assert foreign_replay.json()["error"]["code"] == "cross_instance_event"

    foreign_read = await rig.client.get(
        f"/v1/events/{event_id}", headers=rig.auth_headers("foreign-token")
    )
    assert foreign_read.status_code == 403
    foreign_dlq = await rig.client.get(
        "/v1/events/dead-letters", headers=rig.auth_headers("foreign-token")
    )
    assert foreign_dlq.status_code == 403

    # Non-retryable production dead letter cannot be replayed even by a consultant.
    prod_replay = await rig.client.post(
        f"/v1/events/{prod.json()['event_id']}/replay",
        json={"reason": "attempt production replay"},
        headers=rig.auth_headers(),
    )
    assert prod_replay.status_code == 403

    # Correct policy to allow staging (v1.2.0) and replay as a consultant.
    corrected_bundle = initial_bundle.model_copy(
        update={
            "policy_version": "1.2.0",
            "allowed_environments": (
                EnvironmentClass.EPHEMERAL_NONPROD,
                EnvironmentClass.STAGING,
            ),
        }
    )
    rig.gateway.update_policy(corrected_bundle)

    replay = await rig.client.post(
        f"/v1/events/{event_id}/replay",
        json={"reason": "staging allowlisted in policy v1.2.0"},
        headers=rig.auth_headers("launcher-token"),
    )
    assert replay.status_code == 202, replay.text
    replay_body = replay.json()
    assert replay_body["event_id"] == event_id
    assert replay_body["intent_id"] == expected_intent_id
    assert replay_body["policy_version"] == "1.2.0"
    assert replay_body["status"] == "pending"
    expected_run_id = replay_body["run_id"]

    summary = await rig.gateway.dispatch_outbox(limit=5)
    assert summary.dispatched == 1
    await workers.start()
    final = await workers.wait_for_run_state(expected_run_id, "PROPOSED")
    assert final["state"] == "PROPOSED"

    # Original dead-letter and audit history remain intact, now annotated as replayed.
    after_dlq = await rig.client.get(
        "/v1/events/dead-letters", headers=rig.auth_headers()
    )
    assert len(after_dlq.json()) == 2
    replayed_dl = next(r for r in after_dlq.json() if r["event_id"] == event_id)
    assert replayed_dl["replayed_at"] is not None
    assert replayed_dl["replayed_by"] == "launcher@example.invalid"
    assert replayed_dl["reason_code"] == "environment_not_allowed"

    audit_resp = await rig.client.get(
        f"/v1/events/{event_id}/audit", headers=rig.auth_headers("viewer-token")
    )
    assert audit_resp.status_code == 200
    audit_actions = [(a["action"], a["outcome"]) for a in audit_resp.json()]
    assert ("event.dead_letter", "dead_lettered") in audit_actions
    assert ("event.replay", "accepted") in audit_actions
    assert ("event.outbox.dispatch", "dispatched") in audit_actions

    # Re-replaying a dispatched event reuses identities: zero duplicate effects.
    second_replay = await rig.client.post(
        f"/v1/events/{event_id}/replay",
        json={"reason": "idempotent consultant re-replay"},
        headers=rig.auth_headers("launcher-token"),
    )
    assert second_replay.status_code == 202
    assert second_replay.json()["run_id"] == expected_run_id
    assert second_replay.json()["intent_id"] == replay_body["intent_id"]
    assert second_replay.json()["status"] == "dispatched"

    second_dispatch = await rig.gateway.dispatch_outbox(limit=5)
    assert second_dispatch.claimed == 0
    runs = await rig.orch_store.list_runs(rig.instance_id)
    assert len(runs) == 1
    assert runs[0].run_id == expected_run_id
    assert runs[0].policy_version == "1.2.0"
    submissions = await rig.orch_store.list_submissions(
        rig.instance_id, expected_run_id
    )
    assert len(submissions) == 1

    assert rig.provider.sandbox_create_calls == 1
    assert rig.provider.command_start_calls == 1
    assert rig.provider.test_execute_calls == 1
    assert rig.provider.artifact_finalize_calls == 1
    assert rig.provider.notify_calls == 1
