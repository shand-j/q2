"""Shared fixtures and helpers for OFS v0.2.0 unit tests."""

import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
TEMPLATES_DIR = REPO_ROOT / "templates" / "ofs" / "v0.2.0"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "ofs"


@pytest.fixture
def templates_dir() -> Path:
    """Return the vendored OFS v0.2.0 templates directory."""
    return TEMPLATES_DIR


@pytest.fixture
def fixtures_dir() -> Path:
    """Return the synthetic OFS test fixtures directory."""
    return FIXTURES_DIR


@pytest.fixture
def minimal_tree(tmp_path: Path) -> Path:
    """Copy the valid minimal non-blueprint factory into a temp directory."""
    return copy_tree(FIXTURES_DIR / "valid-minimal", tmp_path / "factory")


@pytest.fixture
def nested_tree(tmp_path: Path) -> Path:
    """Copy the valid nested-blueprint factory into a temp directory."""
    return copy_tree(FIXTURES_DIR / "valid-nested-blueprint", tmp_path / "factory")


def copy_tree(src: Path, dst: Path) -> Path:
    """Copy an OFS tree preserving symlinks for loader rejection tests."""
    shutil.copytree(src, dst, symlinks=True)
    return dst


def read_yaml(path: Path) -> dict[str, Any]:
    """Read a YAML mapping from disk."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def write_yaml(path: Path, data: dict[str, Any]) -> None:
    """Write a YAML mapping to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        yaml.safe_dump(data, sort_keys=False, default_flow_style=False, width=88),
        encoding="utf-8",
    )


def read_md(path: Path) -> tuple[dict[str, Any], str]:
    """Read YAML frontmatter and Markdown body from a `.md` file."""
    text = path.read_text(encoding="utf-8")
    _, raw_fm, body = text.split("---", 2)
    fm = yaml.safe_load(raw_fm) or {}
    assert isinstance(fm, dict)
    return fm, body


def write_md(path: Path, fm: dict[str, Any], body: str) -> None:
    """Write YAML frontmatter and Markdown body to a `.md` file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = yaml.safe_dump(fm, sort_keys=False, default_flow_style=False, width=88)
    path.write_text(f"---\n{rendered}---\n{body.lstrip()}", encoding="utf-8")
