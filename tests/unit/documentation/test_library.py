"""Tests for the catalog-listed documentation source library."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from qaas.documentation import DOCUMENT_CATALOG, DocumentationLibrary
from qaas.documentation.library import DocumentSpec

REPO_ROOT = Path(__file__).resolve().parents[3]


def _write_catalog(root: Path) -> None:
    for spec in DOCUMENT_CATALOG:
        path = root / spec.path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            f"# {spec.title}\n\nSynthetic documentation.\n", encoding="utf-8"
        )


def test_repository_catalog_is_complete_and_rendered() -> None:
    library = DocumentationLibrary(REPO_ROOT / "docs")
    assert len(library.catalog) == 12
    assert len({spec.slug for spec in library.catalog}) == len(library.catalog)
    for spec in library.catalog:
        document = library.get(spec.slug)
        assert document is not None
        assert len(document.markdown) > 100
        assert document.html
        assert "<script" not in document.html.lower()
    assert "QaaS consultant documentation" in library.render_index()


def test_markdown_html_is_sanitized(tmp_path: Path) -> None:
    _write_catalog(tmp_path)
    first = tmp_path / DOCUMENT_CATALOG[0].path
    first.write_text(
        "# Safe\n\n<script>alert(1)</script>\n\n"
        "[bad](javascript:alert(1))\n\n[Launch](launch.md)\n",
        encoding="utf-8",
    )
    library = DocumentationLibrary(tmp_path)
    rendered = library.get(DOCUMENT_CATALOG[0].slug)
    assert rendered is not None
    assert "<script" not in rendered.html
    assert 'href="javascript:' not in rendered.html
    assert "<h1>Safe</h1>" in rendered.html
    assert 'href="/v1/docs/consultant-launch?format=html"' in rendered.html


def test_symlinked_document_is_rejected(tmp_path: Path) -> None:
    _write_catalog(tmp_path)
    outside = tmp_path.parent / "outside-document.md"
    outside.write_text("outside", encoding="utf-8")
    target = tmp_path / DOCUMENT_CATALOG[0].path
    target.unlink()
    target.symlink_to(outside)
    with pytest.raises(ValueError, match="symlink"):
        DocumentationLibrary(tmp_path)


def test_catalog_rejects_invalid_slug(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_catalog(tmp_path)
    invalid = DocumentSpec("../bad", "Bad", "Bad", "Bad", "consultant/index.md")
    monkeypatch.setattr("qaas.documentation.library.DOCUMENT_CATALOG", (invalid,))
    with pytest.raises(ValueError, match="invalid slug"):
        DocumentationLibrary(tmp_path)


def test_core_document_relative_links_resolve() -> None:
    documents = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "docs/README.md",
        REPO_ROOT / "docs/development.md",
        *(REPO_ROOT / "docs" / spec.path for spec in DOCUMENT_CATALOG),
    ]
    link_re = re.compile(r"(?<!!)\[[^]]+\]\(([^)]+)\)")
    for document in documents:
        text = document.read_text(encoding="utf-8")
        for raw_target in link_re.findall(text):
            target = raw_target.split("#", 1)[0].strip()
            if not target or "://" in target or target.startswith("mailto:"):
                continue
            assert (document.parent / target).exists(), (
                f"broken link in {document.relative_to(REPO_ROOT)}: {raw_target}"
            )
