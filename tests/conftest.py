"""Repository-wide pytest configuration and shared fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest_plugins = ["qaas.testing.at_report"]

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def repo_root() -> Path:
    """Return the repository root path."""
    return REPO_ROOT
