"""Unit tests for client readiness report."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from qaas.contracts.models import Reviewer
from qaas.deployment.live_iac import LiveIacDriver
from qaas.deployment.models import DeploymentRecord, DeploymentStatus
from qaas.deployment.plan import approve_plan, create_plan
from qaas.deployment.readiness import (
    check_client_readiness,
    verify_source_build_commit,
)
from qaas.deployment.render import render_instance
from qaas.deployment.secrets import SigningContext


@pytest.fixture
def live_env() -> dict[str, str]:
    return {
        "QAAS_RAILWAY_TOKEN": "railway-test-token-12345678901234567890",
        "QAAS_RAILWAY_TOKEN_SCOPE": "project_environment",
        "RAILWAY_PROJECT_ID": "proj-uuid",
        "RAILWAY_ENVIRONMENT_ID": "env-uuid",
    }


@pytest.fixture
def driver(live_env: dict[str, str]) -> LiveIacDriver:
    return LiveIacDriver(env=live_env)


@pytest.fixture
def rendered(client_config: dict[str, Any]) -> Any:
    return render_instance(client_config)


@pytest.fixture
def signing() -> SigningContext:
    return SigningContext(key_id="test", key_hex="ab" * 32, test_only=True)


@pytest.fixture
def plan_and_approval(rendered: Any, signing: SigningContext) -> tuple[Any, Any]:
    preflight = MagicMock()
    preflight.passed = True
    preflight.config_digest = rendered.config_digest
    backend = MagicMock()
    backend.list_resources.return_value = []
    plan = create_plan(rendered, backend, preflight, live_mode=True)
    approval = approve_plan(
        plan,
        reviewer_id="reviewer-1",
        reviewers=[
            Reviewer(
                reviewer_id="reviewer-1",
                identity="Reviewer One",
                scopes=["deployment:approve"],
            )
        ],
        signing=signing,
    )
    return plan, approval


def _patch_verify_token(driver: LiveIacDriver) -> None:
    proc = MagicMock()
    proc.returncode = 0
    proc.stdout = json.dumps(
        {"services": {}, "volumes": {}, "buckets": {}, "sharedVariables": {}}
    )
    proc.stderr = ""
    patch.object(driver, "_run", return_value=proc).start()


def test_readiness_reports_pass_with_required_reads(
    rendered: Any,
    driver: LiveIacDriver,
    plan_and_approval: tuple[Any, Any],
    signing: SigningContext,
) -> None:
    """With valid inputs and required live reads, the report passes."""
    _patch_verify_token(driver)
    plan, approval = plan_and_approval
    report = check_client_readiness(
        rendered, driver, plan=plan, approval=approval, signing=signing
    )
    assert report.passed is True
    assert report.deployment_ready is True
    ids = {i.check_id for i in report.issues}
    assert "images.digest_pinned" in ids
    assert "shared_variables.present" in ids
    assert "token.scoped" in ids
    assert "plan.approval" in ids
    assert "signing_key.present" in ids
    assert "live_reads.supported" in ids
    live = next(i for i in report.issues if i.check_id == "live_reads.supported")
    assert live.status == "pass"


def test_readiness_fails_on_placeholder_image(
    rendered: Any,
    driver: LiveIacDriver,
    plan_and_approval: tuple[Any, Any],
    signing: SigningContext,
) -> None:
    _patch_verify_token(driver)
    plan, approval = plan_and_approval
    rendered.config.control_api_image = (
        "ghcr.io/shand-j/q2/control-api@sha256:"
        "placeholder1234567890abcdef1234567890abcdef1234567890abcdef12345678"
    )
    report = check_client_readiness(
        rendered, driver, plan=plan, approval=approval, signing=signing
    )
    assert report.passed is False
    assert report.deployment_ready is False
    assert any(
        i.check_id == "images.no_placeholder.control_api_image" and i.status == "fail"
        for i in report.issues
    )


def test_readiness_fails_on_github_without_commit(
    rendered: Any,
    driver: LiveIacDriver,
    plan_and_approval: tuple[Any, Any],
    signing: SigningContext,
) -> None:
    _patch_verify_token(driver)
    plan, approval = plan_and_approval
    rendered.config.source_build_mode = "github"
    rendered.config.source_build_commit_sha = None
    report = check_client_readiness(
        rendered, driver, plan=plan, approval=approval, signing=signing
    )
    assert report.passed is False
    assert report.deployment_ready is False
    assert any(
        i.check_id == "source_build.commit_sha" and i.status == "fail"
        for i in report.issues
    )


def test_readiness_fails_on_missing_token(
    rendered: Any, plan_and_approval: tuple[Any, Any], signing: SigningContext
) -> None:
    plan, approval = plan_and_approval
    driver = LiveIacDriver(env={})
    report = check_client_readiness(
        rendered, driver, plan=plan, approval=approval, signing=signing
    )
    assert report.passed is False
    assert report.deployment_ready is False
    assert any(
        i.check_id == "token.scoped" and i.status == "fail" for i in report.issues
    )


def test_readiness_fails_on_missing_approval(
    rendered: Any, driver: LiveIacDriver, signing: SigningContext
) -> None:
    _patch_verify_token(driver)
    report = check_client_readiness(rendered, driver, signing=signing)
    assert report.passed is False
    assert report.deployment_ready is False
    assert any(
        i.check_id == "plan.approval" and i.status == "blocked" for i in report.issues
    )


def test_readiness_fails_on_invalid_approval(
    rendered: Any,
    driver: LiveIacDriver,
    plan_and_approval: tuple[Any, Any],
    signing: SigningContext,
) -> None:
    _patch_verify_token(driver)
    plan, approval = plan_and_approval
    other_signing = SigningContext(key_id="other", key_hex="cd" * 32, test_only=True)
    report = check_client_readiness(
        rendered, driver, plan=plan, approval=approval, signing=other_signing
    )
    assert report.passed is False
    assert report.deployment_ready is False
    assert any(
        i.check_id == "plan.approval" and i.status == "fail" for i in report.issues
    )


def test_readiness_fails_when_required_read_missing(
    rendered: Any,
    driver: LiveIacDriver,
    plan_and_approval: tuple[Any, Any],
    signing: SigningContext,
) -> None:
    _patch_verify_token(driver)
    plan, approval = plan_and_approval
    driver.supported_live_reads = lambda: set()  # type: ignore[method-assign]
    report = check_client_readiness(
        rendered, driver, plan=plan, approval=approval, signing=signing
    )
    issue = next(i for i in report.issues if i.check_id == "live_reads.supported")
    assert issue.status == "fail"
    assert "verify_token" in issue.message


def test_verify_source_build_commit_matches(
    rendered: Any, signing: SigningContext
) -> None:
    rendered.config.source_build_mode = "github"
    rendered.config.source_build_commit_sha = "abcd" * 10
    deployments = [
        DeploymentRecord(
            deployment_id="dep-1",
            service="control-api",
            status=DeploymentStatus.SUCCESS,
            image="",
            plan_digest="",
            meta={"commitSha": "abcd" * 10},
        ),
        DeploymentRecord(
            deployment_id="dep-2",
            service="workflow-worker",
            status=DeploymentStatus.SUCCESS,
            image="",
            plan_digest="",
            meta={"commit_sha": "ABCD" + "abcd" * 9},
        ),
        DeploymentRecord(
            deployment_id="dep-3",
            service="sandbox-broker",
            status=DeploymentStatus.SUCCESS,
            image="",
            plan_digest="",
            meta={"source": {"commitSha": "abcd" * 10}},
        ),
    ]
    issues = verify_source_build_commit(rendered, deployments)
    assert all(i.status == "pass" for i in issues)


def test_verify_source_build_commit_mismatch(
    rendered: Any, signing: SigningContext
) -> None:
    rendered.config.source_build_mode = "github"
    rendered.config.source_build_commit_sha = "abcd" * 10
    deployments = [
        DeploymentRecord(
            deployment_id="dep-1",
            service="control-api",
            status=DeploymentStatus.SUCCESS,
            image="",
            plan_digest="",
            meta={"commitSha": "0000" * 10},
        ),
    ]
    issues = verify_source_build_commit(rendered, deployments)
    assert any(i.status == "fail" for i in issues)


def test_verify_source_build_commit_missing_metadata(
    rendered: Any, signing: SigningContext
) -> None:
    rendered.config.source_build_mode = "github"
    rendered.config.source_build_commit_sha = "abcd" * 10
    deployments = [
        DeploymentRecord(
            deployment_id="dep-1",
            service="control-api",
            status=DeploymentStatus.SUCCESS,
            image="",
            plan_digest="",
            meta={},
        ),
    ]
    issues = verify_source_build_commit(rendered, deployments)
    assert any(i.status == "blocked" for i in issues)


def test_verify_source_build_commit_missing_service(
    rendered: Any, signing: SigningContext
) -> None:
    rendered.config.source_build_mode = "github"
    rendered.config.source_build_commit_sha = "abcd" * 10
    issues = verify_source_build_commit(rendered, [])
    assert len(issues) == 3
    assert all(i.status == "blocked" for i in issues)
