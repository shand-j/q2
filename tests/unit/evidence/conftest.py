"""Pytest fixtures for PRD-005 evidence unit and acceptance tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from helpers import build_plan

from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import RunEvidencePlan
from qaas.evidence.storage import LocalFilesystemBlobStore
from qaas.evidence.store import InMemoryEvidenceStore


@pytest.fixture
def evidence_fixtures() -> Path:
    return Path(__file__).resolve().parents[2] / "fixtures" / "evidence"


@pytest.fixture
def contract_fixtures(repo_root: Path) -> Path:
    return repo_root / "tests" / "fixtures" / "contracts" / "valid"


@pytest.fixture
def run_spec_dict(contract_fixtures: Path) -> dict[str, Any]:
    return json.loads((contract_fixtures / "run-spec.json").read_text(encoding="utf-8"))


@pytest.fixture
def store() -> InMemoryEvidenceStore:
    return InMemoryEvidenceStore()


@pytest.fixture
def blob_store(tmp_path: Path) -> LocalFilesystemBlobStore:
    return LocalFilesystemBlobStore(tmp_path / "blobs")


@pytest.fixture
def export_root(tmp_path: Path) -> Path:
    root = tmp_path / "exports"
    root.mkdir()
    return root


@pytest.fixture
def service(
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    export_root: Path,
) -> EvidenceService:
    return EvidenceService(store, blob_store, export_root=export_root)


@pytest.fixture
def sample_plan(
    run_spec_dict: dict[str, Any], evidence_fixtures: Path
) -> RunEvidencePlan:
    return build_plan(run_spec_dict, evidence_fixtures)
