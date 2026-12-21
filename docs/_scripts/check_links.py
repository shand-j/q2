#!/usr/bin/env python3
"""Lightweight docs-only relative link checker.

Scans README.md and docs/**/*.md, extracts relative Markdown links, and reports
any path that does not resolve in the repository. External URLs and anchors are
skipped.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCS_ROOT = REPO_ROOT / "docs"
LINK_RE = re.compile(r"\[([^\]]*)\]\(([^)]+)\)")


def collect_markdown_files() -> list[Path]:
    """Return README.md and all Markdown files under docs/."""
    files = [REPO_ROOT / "README.md"]
    files.extend(sorted((DOCS_ROOT).rglob("*.md")))
    return files


def extract_relative_links(text: str) -> list[str]:
    """Extract relative Markdown link targets, dropping anchors and external URLs."""
    links = []
    for _label, target in LINK_RE.findall(text):
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        if target.startswith("<") and target.endswith(">"):
            target = target[1:-1]
        # Drop anchor fragment.
        path_part = target.split("#", 1)[0]
        if not path_part:
            continue
        links.append(path_part)
    return links


def resolve_link(source: Path, link: str) -> Path | None:
    """Resolve a link relative to its source file or the repo root."""
    if link.startswith("/"):
        candidate = REPO_ROOT / link.lstrip("/")
    else:
        candidate = source.parent / link
    try:
        candidate = candidate.resolve()
    except OSError:
        return None
    if candidate.exists():
        return candidate
    # If the link points to a directory, accept an explicit README.md or index.md.
    if candidate.suffix == "":
        for name in ("README.md", "index.md"):
            if (candidate / name).exists():
                return candidate / name
    return None


def main() -> int:
    """Run the link checker and return a shell exit code."""
    files = collect_markdown_files()
    broken: list[tuple[Path, str]] = []
    checked = 0

    for source in files:
        text = source.read_text(encoding="utf-8")
        for link in extract_relative_links(text):
            checked += 1
            if resolve_link(source, link) is None:
                broken.append((source, link))

    if broken:
        print("Broken relative links:", file=sys.stderr)
        for source, link in broken:
            rel_source = source.relative_to(REPO_ROOT)
            print(f"  {rel_source} -> {link}", file=sys.stderr)
        return 1

    print(f"OK: {checked} relative links resolved across {len(files)} files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
