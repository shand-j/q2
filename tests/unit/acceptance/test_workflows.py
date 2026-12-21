"""Unit tests for PRD-010 Temporal workflow signals and queries."""

from __future__ import annotations

import pytest

from qaas.acceptance import AcceptanceWorkflow, AcceptanceWorkflowInput


def test_workflow_stage_query_defaults_to_initialized() -> None:
    workflow = AcceptanceWorkflow()
    assert workflow.stage() == "initialized"


def test_workflow_review_signal_records_decision() -> None:
    workflow = AcceptanceWorkflow()
    workflow.review("reviewer-1", "approved", "LGTM")
    assert workflow._approval_decision == ("reviewer-1", "approved", "LGTM")


def test_workflow_promote_signal_records_decision() -> None:
    workflow = AcceptanceWorkflow()
    workflow.promote("reviewer-2", "approved", "promote")
    assert workflow._promotion_decision == ("reviewer-2", "approved", "promote")


def test_workflow_input_defaults() -> None:
    inp = AcceptanceWorkflowInput(proposal={}, instance_id="i", run_id="r")
    assert inp.policy_version == "1.1.0"
    assert inp.require_promotion is False


def test_workflow_review_signal_rejects_author_identity() -> None:
    workflow = AcceptanceWorkflow()
    workflow._proposal_author_identities = {"author-1"}
    workflow.review("author-1", "approved", "LGTM")
    assert workflow._approval_decision is None


def test_workflow_promote_signal_rejects_author_identity() -> None:
    workflow = AcceptanceWorkflow()
    workflow._proposal_author_identities = {"author-1"}
    workflow.promote("author-1", "approved", "promote")
    assert workflow._promotion_decision is None


def test_workflow_input_carries_publication_config() -> None:
    inp = AcceptanceWorkflowInput(
        proposal={},
        instance_id="i",
        run_id="r",
        proposal_author_identities={"author-1"},
        publication_target="pull_request",
        publication_revision="rev-abc",
        publication_paths=["tests/test_foo.py"],
    )
    assert inp.proposal_author_identities == {"author-1"}
    assert inp.publication_target == "pull_request"
    assert inp.publication_revision == "rev-abc"
    assert inp.publication_paths == ["tests/test_foo.py"]


@pytest.mark.asyncio
async def test_workflow_publish_if_configured_skips_when_no_target() -> None:
    workflow = AcceptanceWorkflow()
    inp = AcceptanceWorkflowInput(
        proposal={},
        instance_id="i",
        run_id="r",
        publication_paths=["tests/test_foo.py"],
    )
    result = await workflow._publish_if_configured(inp, {"record_id": "r1"})
    assert result is None


@pytest.mark.asyncio
async def test_workflow_publish_if_configured_rejects_empty_paths() -> None:
    workflow = AcceptanceWorkflow()
    inp = AcceptanceWorkflowInput(
        proposal={},
        instance_id="i",
        run_id="r",
        publication_target="pull_request",
        publication_revision="rev-abc",
        publication_paths=[],
    )
    result = await workflow._publish_if_configured(inp, {"record_id": "r1"})
    assert result is not None
    assert "paths must not be empty" in result["error"]


@pytest.mark.asyncio
async def test_workflow_publish_if_configured_dispatches_activity(
    monkeypatch,
) -> None:
    workflow = AcceptanceWorkflow()
    called = {}

    async def fake_execute_activity(name, args, **kwargs):
        called["name"] = name
        called["args"] = args
        return {"status": "published"}

    monkeypatch.setattr(
        "qaas.acceptance.workflows.workflow.execute_activity", fake_execute_activity
    )
    inp = AcceptanceWorkflowInput(
        proposal={},
        instance_id="i",
        run_id="r",
        publication_target="pull_request",
        publication_revision="rev-abc",
        publication_paths=["tests/test_foo.py"],
    )
    record = {"record_id": "r1"}
    result = await workflow._publish_if_configured(inp, record)
    assert result == {"status": "published"}
    assert called["name"] == "acceptance.publish"
    assert called["args"][0]["record"] is record
