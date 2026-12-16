"""Shared fixtures for PRD-002 deployment unit and acceptance tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from qaas.deployment.backend import InMemoryRailwayBackend
from qaas.deployment.secrets import SigningContext

REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def repo_root() -> Path:
    """Return repository root."""
    return REPO_ROOT


@pytest.fixture
def deployment_fixtures_dir() -> Path:
    """Return tests/fixtures/deployment path."""
    return REPO_ROOT / "tests" / "fixtures" / "deployment"


def load_deployment_fixture(name: str) -> dict[str, Any]:
    """Load a synthetic deployment fixture by filename."""
    path = REPO_ROOT / "tests" / "fixtures" / "deployment" / name
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


@pytest.fixture
def fixture_loader() -> Any:
    """Return the synthetic deployment fixture loader callable."""
    return load_deployment_fixture


@pytest.fixture
def consultancy_config() -> dict[str, Any]:
    """Synthetic consultancy-hosted InstanceConfig."""
    return load_deployment_fixture("instance-consultancy-hosted.json")


@pytest.fixture
def client_config() -> dict[str, Any]:
    """Synthetic client-hosted InstanceConfig."""
    return load_deployment_fixture("instance-client-hosted.json")


@pytest.fixture
def client_inference_config() -> dict[str, Any]:
    """Synthetic client-hosted InstanceConfig with client-provided inference."""
    return load_deployment_fixture("instance-client-inference.json")


@pytest.fixture
def backend() -> InMemoryRailwayBackend:
    """Fresh deterministic in-memory Railway backend."""
    return InMemoryRailwayBackend()


@pytest.fixture
def signing() -> SigningContext:
    """Synthetic 32-byte HMAC signing context for offline tests."""
    return SigningContext(
        key_id="qaas-synthetic-deployment-test-v1",
        key_hex="ab" * 32,
        test_only=True,
    )
