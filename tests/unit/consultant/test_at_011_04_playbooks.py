"""AT-011-04: playbook portability."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from qaas.consultant import playbooks
from qaas.consultant.models import Playbook, PlaybookKind
from qaas.consultant.playbooks import (
    PlaybookExportError,
    _confine_out_dir,
    export_playbooks,
    select_playbooks,
)
from qaas.consultant.state import StateManager


@pytest.mark.at("AT-011-04")
def test_built_in_playbooks_cover_all_kinds() -> None:
    library = playbooks.built_in_library()
    kinds = {book.kind for book in library.values()}
    assert kinds == set(PlaybookKind)


@pytest.mark.at("AT-011-04")
def test_select_only_requested_playbooks() -> None:
    library = playbooks.built_in_library()
    selected = select_playbooks(library, ["discovery", "sprint", "regression"])
    assert set(selected) == {"discovery", "sprint", "regression"}
    assert all(selected[k].selected for k in selected)
    assert not library["coaching"].selected


@pytest.mark.at("AT-011-04")
def test_export_requires_selection(tmp_path: Path) -> None:
    library = playbooks.built_in_library()
    with pytest.raises(PlaybookExportError, match="no playbooks selected"):
        export_playbooks(library, "instance-1", tmp_path / "out")


@pytest.mark.at("AT-011-04")
def test_export_is_portable_and_engagement_specific(
    cli_json: Any,
    initialized_state: object,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    tmp_path: Path,
) -> None:
    out_dir = tmp_path / "playbook-export"
    result = cli_json(
        "export",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(state_path),
        "--playbook",
        "discovery",
        "--playbook",
        "sprint",
        "--playbook",
        "regression",
        "--out",
        str(out_dir),
    )
    assert result["instance_id"] == instance_id
    assert result["playbooks"] == ["discovery", "regression", "sprint"]
    assert (out_dir / "manifest.json").is_file()
    assert (out_dir / "pb-discovery.json").is_file()
    assert (out_dir / "pb-sprint.json").is_file()
    assert (out_dir / "pb-regression.json").is_file()
    assert not (out_dir / "pb-coaching.json").exists()


@pytest.mark.at("AT-011-04")
def test_two_engagements_have_independent_exports(
    tmp_path: Path,
) -> None:
    library_a = playbooks.built_in_library()
    library_b = playbooks.built_in_library()
    select_playbooks(library_a, ["discovery"])
    select_playbooks(library_b, ["triage", "coaching"])

    out_a = tmp_path / "engagement-a"
    out_b = tmp_path / "engagement-b"
    export_playbooks(library_a, "instance-a", out_a)
    export_playbooks(library_b, "instance-b", out_b)

    manifest_a = (out_a / "manifest.json").read_text(encoding="utf-8")
    manifest_b = (out_b / "manifest.json").read_text(encoding="utf-8")
    assert "instance-a" in manifest_a
    assert "instance-b" in manifest_b
    assert "pb-discovery.json" in manifest_a
    assert "pb-triage.json" in manifest_b


@pytest.mark.at("AT-011-04")
def test_cli_export_records_audit_in_state(
    cli_json: Any,
    initialized_state: object,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    tmp_path: Path,
) -> None:
    out_dir = tmp_path / "export"
    cli_json(
        "export",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(state_path),
        "--playbook",
        "discovery",
        "--out",
        str(out_dir),
    )
    manager = StateManager(state_path)
    state = manager.load(instance_id)
    assert state.exports
    assert state.exports[-1]["actor"] == consultant_id


@pytest.mark.at("AT-011-04")
def test_select_rejects_invalid_playbook_ids() -> None:
    library = playbooks.built_in_library()
    with pytest.raises(PlaybookExportError, match="invalid playbook id"):
        select_playbooks(library, ["bad.id"])


@pytest.mark.at("AT-011-04")
def test_export_rejects_traversal(tmp_path: Path) -> None:
    library = playbooks.built_in_library()
    select_playbooks(library, ["discovery"])
    with pytest.raises(PlaybookExportError, match="traversal"):
        export_playbooks(library, "i-1", tmp_path / ".." / "escape")


@pytest.mark.at("AT-011-04")
def test_export_rejects_symlink_escape(tmp_path: Path) -> None:
    library = playbooks.built_in_library()
    select_playbooks(library, ["discovery"])
    link = tmp_path / "link-out"
    link.symlink_to(tmp_path / "real")
    with pytest.raises(PlaybookExportError, match="symlinks"):
        _confine_out_dir(link / "subdir")


@pytest.mark.at("AT-011-04")
def test_export_allows_tmp_symlink_parent(tmp_path: Path) -> None:
    """Regression: legitimate /tmp symlink parents must not be rejected."""
    link = tmp_path / "tmp-link"
    link.symlink_to("/tmp")
    out = link / "qaas-export-test"
    resolved = _confine_out_dir(out)
    assert resolved.name == "qaas-export-test"


@pytest.mark.at("AT-011-04")
def test_export_rejects_invalid_custom_playbook_id(tmp_path: Path) -> None:
    """Regression: the actual playbook_id used as filename must be validated."""
    library = playbooks.built_in_library()
    library["custom"] = Playbook(
        playbook_id="custom.bad.id",
        kind=PlaybookKind.REGRESSION,
        title="Custom",
    )
    select_playbooks(library, ["custom"])
    with pytest.raises(PlaybookExportError, match="invalid playbook id"):
        export_playbooks(library, "i-1", tmp_path / "out")
