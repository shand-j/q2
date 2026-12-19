"""Golden-vector parity for canonical 1-based shard ordinals (issue #44)."""

from __future__ import annotations

import json
from typing import Any

import pytest
from temporalio.exceptions import ApplicationError

from qaas.contracts.adapter_spi import StartRequest
from qaas.contracts.canonical import (
    canonical_json,
    canonical_sha256,
    compute_shard_idempotency_key,
    compute_shard_key,
    run_spec_sha256,
    sha256_hex,
)
from qaas.contracts.models import RunSpec
from qaas.orchestration.models import ShardPhase
from qaas.orchestration.temporal_workflows import _ShardPoolState

from .conftest import REPO_ROOT, OrchestrationRig, TemporalHarness, make_start_payload

VECTOR_PATH = REPO_ROOT / "contracts" / "v1" / "test-vectors" / "runspec-v1-vector.json"


def _load_vector() -> dict[str, Any]:
    return json.loads(VECTOR_PATH.read_text(encoding="utf-8"))


def test_golden_runspec_fixture_matches_vector_digest_and_canonical_json(
    base_run_spec: dict[str, Any],
) -> None:
    vector = _load_vector()
    spec = RunSpec.model_validate(base_run_spec)
    assert run_spec_sha256(spec) == vector["run_spec_sha256"]
    assert (
        canonical_json(spec.canonical_wire_dict())
        == vector["canonicalization"]["canonical_json"]
    )


@pytest.mark.at("AT-003-01")
def test_compute_shard_key_and_idempotency_key_match_canonical_vector(
    base_run_spec: dict[str, Any],
) -> None:
    vector = _load_vector()
    expected = vector["shard_vectors"][0]
    spec = RunSpec.model_validate(base_run_spec)
    profile_digest = spec.execution_profile.sha256 or spec.runner_image_digest
    suite_digest = spec.source.suite_digest or run_spec_sha256(spec)
    total = spec.resources.resolved_shard_limit

    assert total == expected["total"] == 4
    assert profile_digest == expected["profile_digest"]
    assert suite_digest == expected["suite_digest"]

    keys = []
    for ordinal in range(1, total + 1):
        shard_key = compute_shard_key(
            spec.run_id, profile_digest, suite_digest, ordinal, total
        )
        broker_key = canonical_sha256(
            [spec.run_id, profile_digest, suite_digest, ordinal, total]
        )
        idem_key = compute_shard_idempotency_key(
            spec.instance_id, spec.run_id, expected["attempt"], shard_key
        )
        idem_preimage = canonical_json(
            [spec.instance_id, spec.run_id, expected["attempt"], shard_key]
        )
        broker_idem = f"idem:{sha256_hex(idem_preimage)}"
        assert shard_key == broker_key
        assert idem_key == broker_idem
        keys.append(shard_key)

        if ordinal == expected["ordinal"]:
            assert expected["ordinal"] == 1
            assert shard_key == expected["shard_key"]
            assert idem_key == expected["idempotency_key"]

    assert len(set(keys)) == total
    zero_based_first = compute_shard_key(
        spec.run_id, profile_digest, suite_digest, 0, total
    )
    assert zero_based_first != expected["shard_key"]


@pytest.mark.at("AT-003-01")
async def test_provision_shard_persists_canonical_1_based_vector_identity(
    rig: OrchestrationRig,
    base_run_spec: dict[str, Any],
) -> None:
    vector = _load_vector()
    expected = vector["shard_vectors"][0]
    payload = make_start_payload(base_run_spec)
    started = await rig.service.start(StartRequest.model_validate(payload))
    assert started.state == "accepted"

    run_id = base_run_spec["run_id"]
    shard = await rig.service.activities.provision_shard(run_id, 1, 1, 4)

    expected_hex = expected["shard_key"].removeprefix("sha256:")
    assert shard["ordinal"] == 1
    assert shard["total"] == 4
    assert shard["shard_id"] == f"shard-001-{expected_hex[:12]}"
    assert shard["idempotency_key"] == expected["idempotency_key"]
    assert shard["phase"] == ShardPhase.RUNNING.value

    persisted = await rig.store.get_shard(
        base_run_spec["instance_id"], run_id, 1, shard["shard_id"]
    )
    assert persisted is not None
    assert persisted.ordinal == 1
    assert persisted.total == 4
    assert persisted.idempotency_key == expected["idempotency_key"]


@pytest.mark.at("AT-003-01")
@pytest.mark.parametrize(
    ("ordinal", "total"),
    [(0, 4), (5, 4), (-1, 4), (1, 0), (2, 1)],
)
async def test_provision_shard_rejects_non_canonical_ordinals_before_effects(
    rig: OrchestrationRig,
    base_run_spec: dict[str, Any],
    ordinal: int,
    total: int,
) -> None:
    payload = make_start_payload(base_run_spec)
    await rig.service.start(StartRequest.model_validate(payload))

    with pytest.raises(ApplicationError) as exc_info:
        await rig.service.activities.provision_shard(
            base_run_spec["run_id"], 1, ordinal, total
        )

    assert exc_info.value.type == "invalid_shard_ordinal"
    assert exc_info.value.non_retryable is True
    assert rig.provider.sandbox_create_calls == 0
    assert rig.provider.credential_issue_calls == 0
    assert (
        await rig.store.list_shards(
            base_run_spec["instance_id"], base_run_spec["run_id"]
        )
        == []
    )


@pytest.mark.at("AT-003-01")
async def test_workflow_dispatches_contiguous_1_based_shard_ordinals(
    harness: TemporalHarness,
    base_run_spec: dict[str, Any],
) -> None:
    assert _ShardPoolState().next_ordinal == 1
    spec = {
        **base_run_spec,
        "resources": {
            **base_run_spec["resources"],
            "max_concurrent_shards": 2,
        },
    }
    await harness.start_worker()
    handle = await harness.start_run(spec)
    result = await handle.result()
    assert result["state"] == "PROPOSED"

    shards = await harness.rig.store.list_shards(spec["instance_id"], spec["run_id"])
    assert sorted(s.ordinal for s in shards) == [1, 2]
    assert {s.total for s in shards} == {2}
    for shard in shards:
        expected_key = compute_shard_key(
            spec["run_id"],
            spec["execution_profile"]["sha256"],
            spec["source"]["suite_digest"],
            shard.ordinal,
            2,
        )
        assert shard.idempotency_key == compute_shard_idempotency_key(
            spec["instance_id"], spec["run_id"], 1, expected_key
        )
        assert shard.shard_id.startswith(f"shard-{shard.ordinal:03d}-")
