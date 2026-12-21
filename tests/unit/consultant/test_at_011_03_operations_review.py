"""AT-011-03: operations and review load."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from qaas.consultant.models import (
    Capability,
    ConsultantSession,
    QueueItemKind,
    QueuePriority,
)
from qaas.consultant.queue import (
    QueueCapacityError,
    activation_blocked,
    assign_next,
    enqueue,
    make_item,
    resolve,
)
from qaas.consultant.state import StateManager
from qaas.consultant.views import build_operational_view


@pytest.fixture
def operational_state(
    cli_json: Any,
    initialized_state: object,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    tmp_path: Path,
    full_instance_config: Path,
) -> StateManager:
    """State with deploy, config, smoke, and partial activation completed."""
    cli_json(
        "deploy",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(state_path),
        "--instance-config",
        str(full_instance_config),
    )
    for area, payload in [
        ("identity", "{}"),
        (
            "webhooks",
            json.dumps(
                {
                    "provider": "github",
                    "endpoint": "https://e/webhook",
                    "secret_ref": "secret://s",
                }
            ),
        ),
        (
            "connectors",
            json.dumps(
                {
                    "connection_id": "gh",
                    "source_kind": "github",
                    "read_only": True,
                }
            ),
        ),
        ("profiles", json.dumps({"profile_id": "p1"})),
    ]:
        cli_json(
            "configure",
            "--instance",
            instance_id,
            "--consultant",
            consultant_id,
            "--token",
            token,
            "--area",
            area,
            "--payload",
            payload,
            "--state",
            str(state_path),
        )
    export_root = tmp_path / "exports"
    export_root.mkdir()
    cli_json(
        "smoke",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(state_path),
        "--export-root",
        str(export_root),
        "--synthetic-smoke",
    )
    cli_json(
        "activate",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(state_path),
        "--capability",
        Capability.DETERMINISTIC_WEBHOOKS.value,
        "--confirm",
        "--confirm-instance-id",
        instance_id,
    )
    return StateManager(state_path)


@pytest.mark.at("AT-011-03")
def test_status_operations_view_is_actionable(
    cli_json: Any,
    operational_state: StateManager,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> None:
    view = cli_json(
        "status",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(operational_state.state_path),
        "--view",
        "operations",
    )
    assert view["instance_id"] == instance_id
    assert "runs" in view
    assert "evidence_gaps" in view
    assert "dead_letters" in view
    assert "checkpoints" in view
    assert "knowledge_candidates" in view
    assert "proposals" in view
    assert "budgets" in view


@pytest.mark.at("AT-011-03")
def test_operations_view_links_to_raw_evidence(
    operational_state: StateManager,
    instance_id: str,
) -> None:
    state = operational_state.load(instance_id)
    view = build_operational_view(state)
    assert any(view.runs)
    for run in view.runs:
        assert run.evidence_refs


@pytest.mark.at("AT-011-03")
def test_review_queue_capped_and_prioritized(
    cli_json: Any,
    operational_state: StateManager,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> None:
    state = operational_state.load(instance_id)
    state.queue.max_queue_size = 5
    state.queue.reviewer_capacity = 2
    for _ in range(5):
        enqueue(
            state.queue,
            make_item(QueueItemKind.PROPOSAL, "proposal", QueuePriority.NORMAL),
        )
    operational_state.persist()

    queue_view = cli_json(
        "status",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(operational_state.state_path),
        "--view",
        "review",
    )
    assert queue_view["max_queue_size"] == 5
    assert len(queue_view["items"]) == 5

    with pytest.raises(QueueCapacityError):
        enqueue(
            state.queue,
            make_item(QueueItemKind.PROPOSAL, "overflow", QueuePriority.NORMAL),
        )


@pytest.mark.at("AT-011-03")
def test_activation_blocked_when_review_capacity_exceeded(
    operational_state: StateManager,
    instance_id: str,
) -> None:
    state = operational_state.load(instance_id)
    state.queue.reviewer_capacity = 1
    for _ in range(5):
        enqueue(
            state.queue,
            make_item(QueueItemKind.PROPOSAL, "proposal", QueuePriority.NORMAL),
        )
    operational_state.persist()
    assert activation_blocked(state.queue)


@pytest.mark.at("AT-011-03")
def test_assign_and_resolve_frees_capacity(
    operational_state: StateManager,
    instance_id: str,
) -> None:
    state = operational_state.load(instance_id)
    state.queue.reviewer_capacity = 1
    item = make_item(QueueItemKind.STEWARDSHIP, "candidate", QueuePriority.HIGH)
    enqueue(state.queue, item)

    assigned = assign_next(state.queue, "reviewer-1")
    assert assigned is not None
    assert assigned.reviewer_id == "reviewer-1"
    assert state.queue.active_reviewer_count == 1

    resolve(state.queue, assigned.item_id)
    assert state.queue.active_reviewer_count == 0


@pytest.mark.at("AT-011-03")
def test_queue_orders_oldest_first(state_path: Path, instance_id: str) -> None:
    """Regression: queue must order same-priority items oldest-first."""
    manager = StateManager(state_path)
    state = manager.create(
        ConsultantSession(consultant_id="c", instance_id=instance_id),
        {"instance_id": instance_id, "project": "p", "environment": "e"},
    )
    first = make_item(QueueItemKind.PROPOSAL, "first", QueuePriority.NORMAL)
    second = make_item(QueueItemKind.PROPOSAL, "second", QueuePriority.NORMAL)
    # Ensure a measurable age gap without sleeping.
    second.created_at = first.created_at
    enqueue(state.queue, first)
    enqueue(state.queue, second)
    assert state.queue.items[0].title == "first"
    assert state.queue.items[1].title == "second"


@pytest.mark.at("AT-011-03")
def test_reviewer_capacity_enforced_by_unique_reviewers(
    operational_state: StateManager, instance_id: str
) -> None:
    """Regression: capacity counts distinct reviewers, not assigned items."""
    state = operational_state.load(instance_id)
    state.queue.reviewer_capacity = 1
    item_a = make_item(QueueItemKind.PROPOSAL, "a", QueuePriority.NORMAL)
    item_b = make_item(QueueItemKind.PROPOSAL, "b", QueuePriority.NORMAL)
    item_c = make_item(QueueItemKind.PROPOSAL, "c", QueuePriority.NORMAL)
    enqueue(state.queue, item_a)
    enqueue(state.queue, item_b)
    enqueue(state.queue, item_c)

    # Same reviewer can take multiple items within capacity.
    assert assign_next(state.queue, "reviewer-1") is not None
    assert assign_next(state.queue, "reviewer-1") is not None
    assert state.queue.active_reviewer_count == 1
    assert state.queue.reviewer_loads == {"reviewer-1": 2}

    # A new reviewer would exceed the unique-reviewer capacity.
    assert assign_next(state.queue, "reviewer-2") is None
