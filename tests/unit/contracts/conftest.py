"""Fixtures and machine-readable AT reporting for contract unit tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

FIXTURES_ROOT = Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "contracts"


@pytest.fixture
def fixtures_root() -> Path:
    """Return the golden contract fixtures directory."""
    return FIXTURES_ROOT


@pytest.fixture
def manifest(fixtures_root: Path) -> dict[str, Any]:
    """Load the golden fixture manifest."""
    return json.loads((fixtures_root / "manifest.json").read_text(encoding="utf-8"))
