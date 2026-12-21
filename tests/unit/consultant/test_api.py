"""Regression tests for the PRD-011 consultant API router."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from qaas.consultant.api import router
from qaas.consultant.credentials import (
    CREDENTIAL_ENV_VAR,
    derive_test_token,
    synthetic_credential_provider,
)
from qaas.consultant.models import (
    Capability,
    ConsultantSession,
    LaunchStep,
    SmokeCase,
    SmokeResult,
    StepStatus,
)
from qaas.consultant.state import StateManager


@pytest.fixture
def app() -> FastAPI:
    """Create a test app with only the consultant router."""
    fastapi_app = FastAPI()
    fastapi_app.include_router(router)
    return fastapi_app


@pytest.fixture
def client(app: FastAPI) -> TestClient:
    return TestClient(app)


@pytest.fixture(autouse=True)
def _set_test_master_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(CREDENTIAL_ENV_VAR, "synthetic-test-master-key-32bytes")


@pytest.fixture
def instance_id() -> str:
    return "11111111-1111-4111-8111-111111111111"


@pytest.fixture
def consultant_id() -> str:
    return "consultant-api-1"


@pytest.fixture
def token(instance_id: str) -> str:
    return derive_test_token(synthetic_credential_provider(), instance_id)


@pytest.fixture
def initialized_state(
    tmp_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    monkeypatch: pytest.MonkeyPatch,
) -> Path:
    """Create a launch state ready for activation and point the API at it."""
    state_path = tmp_path / "state.json"
    monkeypatch.setattr("qaas.consultant.state.DEFAULT_STATE_PATH", state_path)
    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "instance_id": instance_id,
                "project": "synthetic-client",
                "environment": "validation",
                "region": "us-west",
                "workspace_owner": "consultancy",
                "blueprint_version": "1.0.0",
            }
        ),
        encoding="utf-8",
    )
    manager = StateManager(state_path)
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    session = ConsultantSession(
        consultant_id=consultant_id,
        instance_id=instance_id,
        roles=["consultant_launcher"],
    )
    manager.create(session, raw)
    state = manager.load(instance_id)
    for step in LaunchStep:
        if step != LaunchStep.ACTIVATE:
            state.steps[step.value].status = StepStatus.COMPLETED
    state.smoke_history.append(
        SmokeResult(
            instance_id=instance_id,
            overall="passed",
            cases=[SmokeCase(case_id="signed_event", passed=True)],
        )
    )
    manager.persist()
    return state_path


@pytest.mark.at("AT-011-02")
def test_api_activate_requires_confirm_instance_id(
    client: TestClient,
    initialized_state: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> None:
    """Regression: API activation must require confirm_instance_id."""
    response = client.post(
        f"/consultant/{instance_id}/activate/{Capability.DETERMINISTIC_WEBHOOKS.value}",
        params={"confirm": True},
        headers={"X-Consultant-Token": token, "X-Consultant-Id": consultant_id},
    )
    assert response.status_code == 403
    assert "confirm-instance-id" in response.text.lower()


@pytest.mark.at("AT-011-02")
def test_api_activate_accepts_matching_confirm_instance_id(
    client: TestClient,
    initialized_state: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> None:
    """API activation succeeds with a matching confirm_instance_id."""
    response = client.post(
        f"/consultant/{instance_id}/activate/{Capability.DETERMINISTIC_WEBHOOKS.value}",
        params={"confirm": True, "confirm_instance_id": instance_id},
        headers={"X-Consultant-Token": token, "X-Consultant-Id": consultant_id},
    )
    assert response.status_code == 200
    assert response.json()["state"] == "active"
