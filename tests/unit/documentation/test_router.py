"""Control-api mounting and authorization tests for consultant documentation."""

from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from qaas.contracts.models import InstanceConfig
from qaas.documentation import DOCUMENT_CATALOG
from qaas.orchestration.api import CallerContext, StaticTokenAuthenticator
from qaas.orchestration.db import InMemoryOrchestrationStore
from qaas.orchestration.ports import DeterministicFakeProvider
from qaas.orchestration.service import TemporalOrchestrationService

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTANCE_ID = "11111111-1111-4111-8111-111111111111"
OTHER_INSTANCE_ID = "22222222-2222-4222-8222-222222222222"
READER_ROLES = (
    "viewer",
    "human_reviewer",
    "consultant_launcher",
    "ops_responder",
    "security_responder",
    "release_manager",
    "incident_commander",
)


def _client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> TestClient:
    instance = json.loads(
        (REPO_ROOT / "tests/fixtures/contracts/valid/instance-config.json").read_text(
            encoding="utf-8"
        )
    )
    env = {
        "QAAS_ENV": "test",
        "QAAS_INSTANCE_ID": INSTANCE_ID,
        "QAAS_INSTANCE_CONFIG_JSON": json.dumps(instance),
        "QAAS_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path / 'docs.sqlite'}",
        "QAAS_INVENTORY_HMAC_KEY": "ab" * 32,
        "AGENT_AUTHORING": "false",
        "EVENT_ACTIVATION": "false",
        "INGESTION": "false",
        "INFERENCE_ENABLED": "false",
        "QAAS_INFERENCE_FALLBACK_POLICY": "fail_closed",
        "QAAS_DETERMINISTIC_EXECUTION": "true",
    }
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    api_main = importlib.import_module("qaas.api.main")
    service = TemporalOrchestrationService(
        instance_config=InstanceConfig.model_validate(instance),
        store=InMemoryOrchestrationStore(),
        provider=DeterministicFakeProvider(),
    )
    tokens = {
        f"{role}-token": CallerContext(
            subject=f"{role}@example.invalid",
            instance_id=INSTANCE_ID,
            roles=[role],
        )
        for role in READER_ROLES
    }
    tokens["worker-token"] = CallerContext(
        subject="worker@example.invalid",
        instance_id=INSTANCE_ID,
        roles=["temporal_worker"],
    )
    tokens["other-instance-token"] = CallerContext(
        subject="other@example.invalid",
        instance_id=OTHER_INSTANCE_ID,
        roles=["viewer"],
    )
    return TestClient(api_main.create_app(service, StaticTokenAuthenticator(tokens)))


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> TestClient:
    return _client(monkeypatch, tmp_path)


def test_documentation_requires_authentication(client: TestClient) -> None:
    assert client.get("/v1/docs").status_code == 401
    assert client.get("/v1/docs/consultant-start-here").status_code == 401
    assert client.get("/v1/docs/consultant-start-here/source").status_code == 401


@pytest.mark.parametrize("role", READER_ROLES)
def test_all_documentation_reader_roles_can_read_catalog(
    role: str, client: TestClient
) -> None:
    response = client.get("/v1/docs", headers=_bearer(f"{role}-token"))
    assert response.status_code == 200
    assert response.json()["instance_id"] == INSTANCE_ID
    assert len(response.json()["documents"]) == len(DOCUMENT_CATALOG)
    assert response.json()["documents"][0]["href"].endswith("?format=html")


def test_worker_and_cross_instance_callers_are_denied(client: TestClient) -> None:
    for token in ("worker-token", "other-instance-token"):
        response = client.get("/v1/docs", headers=_bearer(token))
        assert response.status_code == 403
        assert "instance_id" not in response.text


def test_html_markdown_and_json_documents_are_available(
    client: TestClient,
) -> None:
    auth = _bearer("viewer-token")
    index = client.get("/v1/docs", headers={**auth, "Accept": "text/html"})
    assert index.status_code == 200
    assert index.headers["content-type"].startswith("text/html")
    assert index.headers["cache-control"] == "no-store"
    assert "default-src 'none'" in index.headers["content-security-policy"]
    assert "Consultant start here" in index.text

    document = client.get(
        "/v1/docs/consultant-start-here", headers={**auth, "Accept": "text/html"}
    )
    assert document.status_code == 200
    assert "<main>" in document.text
    assert "<script" not in document.text

    structured = client.get(
        "/v1/docs/consultant-start-here",
        headers={**auth, "Accept": "application/json"},
    )
    assert structured.status_code == 200
    assert structured.json()["slug"] == "consultant-start-here"
    assert structured.json()["markdown"]

    source = client.get("/v1/docs/consultant-start-here/source", headers=auth)
    assert source.status_code == 200
    assert source.headers["content-type"].startswith("text/markdown")
    assert source.text == structured.json()["markdown"]

    forced_html = client.get(
        "/v1/docs/consultant-start-here?format=html",
        headers={**auth, "Accept": "application/json"},
    )
    assert forced_html.status_code == 200
    assert forced_html.headers["content-type"].startswith("text/html")
    assert "<h1>Consultant start here</h1>" in forced_html.text

    forced_json = client.get(
        "/v1/docs/consultant-start-here?format=json",
        headers={**auth, "Accept": "text/html"},
    )
    assert forced_json.status_code == 200
    assert forced_json.headers["content-type"].startswith("application/json")

    invalid = client.get("/v1/docs/consultant-start-here?format=xml", headers=auth)
    assert invalid.status_code == 422


def test_unknown_document_is_404_without_fallback_file_access(
    client: TestClient,
) -> None:
    response = client.get("/v1/docs/not-in-catalog", headers=_bearer("viewer-token"))
    assert response.status_code == 404
    assert response.json() == {"detail": "document not found"}


def test_openapi_contains_documentation_routes(client: TestClient) -> None:
    paths = client.app.openapi()["paths"]
    assert "/v1/docs" in paths
    assert "/v1/docs/{slug}" in paths
    assert "/v1/docs/{slug}/source" in paths


def test_control_api_image_contains_documentation() -> None:
    dockerfile = (REPO_ROOT / "docker/control-api.Dockerfile").read_text(
        encoding="utf-8"
    )
    assert "COPY docs ./docs" in dockerfile
    assert "QAAS_DOCS_ROOT=/app/docs" in dockerfile
