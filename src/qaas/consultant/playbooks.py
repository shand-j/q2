"""Versioned portable QE playbooks for PRD-011."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from qaas.consultant.models import Playbook, PlaybookKind
from qaas.evidence.specs import utc_now


class PlaybookExportError(Exception):
    """Raised when playbook export fails validation."""


_PLAYBOOK_ID_RE = re.compile(r"^[a-z0-9_-]+$")

# Well-known system symlinks (e.g. macOS /tmp -> /private/tmp) are allowed as
# legitimate parents of a temporary export directory.
_ALLOWED_SYMLINK_TARGETS: set[Path] = {Path("/tmp").resolve(), Path("/private/tmp")}

_BUILT_IN: dict[str, Playbook] = {
    "discovery": Playbook(
        playbook_id="pb-discovery",
        kind=PlaybookKind.DISCOVERY,
        title="Discovery and context capture",
        event_mappings={"push": "catalogue", "pull_request": "catalogue"},
        knowledge_refs=["knowledge://client-domain"],
        output_templates={"report": "discovery-report.md"},
    ),
    "planning": Playbook(
        playbook_id="pb-planning",
        kind=PlaybookKind.PLANNING,
        title="Planning and refinement",
        event_mappings={"issue": "plan", "pull_request": "plan"},
        output_templates={"board": "refinement-board.md"},
    ),
    "sprint": Playbook(
        playbook_id="pb-sprint",
        kind=PlaybookKind.SPRINT,
        title="Sprint testing",
        event_mappings={"pull_request": "test"},
        profile_refs=["profile://sprint-runner"],
    ),
    "exploratory": Playbook(
        playbook_id="pb-exploratory",
        kind=PlaybookKind.EXPLORATORY,
        title="Exploratory testing",
        event_mappings={"manual_trigger": "explore"},
    ),
    "regression": Playbook(
        playbook_id="pb-regression",
        kind=PlaybookKind.REGRESSION,
        title="Regression planning and execution",
        event_mappings={"release": "regression", "schedule": "regression"},
        profile_refs=["profile://regression-runner"],
    ),
    "triage": Playbook(
        playbook_id="pb-triage",
        kind=PlaybookKind.TRIAGE,
        title="Release-risk triage",
        event_mappings={"failure": "triage", "proposal": "triage"},
    ),
    "coaching": Playbook(
        playbook_id="pb-coaching",
        kind=PlaybookKind.COACHING,
        title="Client coaching",
        event_mappings={"outcome": "coach"},
        output_templates={"guide": "coaching-guide.md"},
    ),
}


def built_in_library() -> dict[str, Playbook]:
    """Return a fresh copy of the built-in playbook library."""
    return {k: v.model_copy() for k, v in _BUILT_IN.items()}


def _validate_playbook_id(pid: str) -> None:
    if not pid or not _PLAYBOOK_ID_RE.fullmatch(pid):
        msg = f"invalid playbook id: {pid!r}"
        raise PlaybookExportError(msg)


def select_playbooks(
    library: dict[str, Playbook],
    ids: list[str],
) -> dict[str, Playbook]:
    """Mark selected playbooks and verify they exist."""
    selected: dict[str, Playbook] = {}
    for pid in ids:
        _validate_playbook_id(pid)
        if pid not in library:
            msg = f"unknown playbook: {pid}"
            raise PlaybookExportError(msg)
        book = library[pid].model_copy(update={"selected": True})
        library[pid] = book
        selected[pid] = book
    return selected


def _confine_out_dir(out_dir: Path) -> Path:
    """Resolve and confine the export directory.

    Rejects ``..`` traversal and user-created symlink escapes. Well-known
    system symlinks such as macOS ``/tmp -> /private/tmp`` are permitted.
    """
    raw = str(out_dir)
    if not raw.strip() or "\x00" in raw:
        msg = "export path must be a non-empty path without NUL"
        raise PlaybookExportError(msg)

    requested = Path(raw)
    if any(part == ".." for part in requested.parts):
        msg = "export path must not contain '..' traversal segments"
        raise PlaybookExportError(msg)

    # Walk the original path components to detect symlinks before resolution.
    current = Path(requested.root) if requested.is_absolute() else Path()
    for segment in requested.parts:
        if segment in ("", "."):
            continue
        current = current / segment
        if current.is_symlink():
            target = current.resolve(strict=False)
            if target not in _ALLOWED_SYMLINK_TARGETS:
                msg = "symlinks are not permitted in export paths"
                raise PlaybookExportError(msg)
            # Continue walking from the resolved target so later segments are
            # resolved against the real path.
            current = target

    try:
        resolved = requested.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        msg = "export path could not be resolved"
        raise PlaybookExportError(msg) from exc

    return resolved


def export_playbooks(
    playbooks: dict[str, Playbook],
    instance_id: str,
    out_dir: Path,
) -> dict[str, Any]:
    """Export selected playbooks to a portable engagement-specific directory."""
    selected = {k: v for k, v in playbooks.items() if v.selected}
    if not selected:
        msg = "no playbooks selected for export"
        raise PlaybookExportError(msg)

    for book in selected.values():
        _validate_playbook_id(book.playbook_id)

    confined = _confine_out_dir(out_dir)
    confined.mkdir(parents=True, exist_ok=True)
    manifest = {
        "format": "q2-playbook-export/1",
        "instance_id": instance_id,
        "exported_at": utc_now().isoformat(),
        "playbooks": sorted(selected),
        "files": sorted(f"{book.playbook_id}.json" for book in selected.values()),
    }
    manifest_path = confined / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")

    for book in selected.values():
        path = confined / f"{book.playbook_id}.json"
        path.write_text(
            json.dumps(book.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    return {
        "out_dir": str(confined),
        "manifest": str(manifest_path),
        "playbooks": sorted(selected),
        "instance_id": instance_id,
    }
