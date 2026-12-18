from pathlib import Path
from typing import Any

import pytest

from qaas.quota.workspaces import (
    is_forbidden_workspace,
    is_shand_j_q2_checkout,
    is_workspace_allowed,
)


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/shand-j/q2.git",
        "https://github.com/shand-j/q2",
        "https://github.com/shand-j/q2/",
        "git@github.com:shand-j/q2.git",
        "ssh://git@github.com/shand-j/q2.git",
        "HTTPS://GITHUB.COM/SHAND-J/Q2.GIT",
    ],
)
def test_q2_remote_url_variants_accepted(tmp_path: Path, url: str) -> None:
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text(f'[remote "origin"]\n\turl = {url}\n')
    assert is_shand_j_q2_checkout(str(tmp_path)) is True
    assert is_workspace_allowed(str(tmp_path)) is True


def test_linked_worktree_resolves_commondir_config(tmp_path: Path) -> None:
    main_git = tmp_path / "main" / ".git"
    worktree_git = main_git / "worktrees" / "wt1"
    worktree_git.mkdir(parents=True)
    (main_git / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/shand-j/q2.git\n'
    )
    (worktree_git / "commondir").write_text("../..\n")
    checkout = tmp_path / "wt1"
    checkout.mkdir()
    (checkout / ".git").write_text(f"gitdir: {worktree_git}\n")

    assert is_shand_j_q2_checkout(str(checkout)) is True
    assert is_workspace_allowed(str(checkout)) is True


def test_relative_gitdir_without_commondir_uses_gitdir_config(tmp_path: Path) -> None:
    gitdir = tmp_path / "gitdir"
    gitdir.mkdir()
    (gitdir / "config").write_text(
        '[remote "origin"]\n\turl = git@github.com:shand-j/q2.git\n'
    )
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / ".git").write_text("gitdir: ../gitdir\n")

    assert is_shand_j_q2_checkout(str(checkout)) is True


def test_malformed_or_missing_git_metadata_is_not_q2_checkout(tmp_path: Path) -> None:
    assert is_shand_j_q2_checkout("") is False
    assert is_shand_j_q2_checkout(str(tmp_path / "missing")) is False
    assert is_shand_j_q2_checkout(str(tmp_path)) is False

    empty_git = tmp_path / "empty"
    empty_git.mkdir()
    (empty_git / ".git").write_text("")
    assert is_shand_j_q2_checkout(str(empty_git)) is False

    bad_git = tmp_path / "bad"
    bad_git.mkdir()
    (bad_git / ".git").write_text("not a gitdir pointer\n")
    assert is_shand_j_q2_checkout(str(bad_git)) is False

    no_config = tmp_path / "no-config"
    (no_config / ".git").mkdir(parents=True)
    assert is_shand_j_q2_checkout(str(no_config)) is False

    missing_target = tmp_path / "missing-target"
    missing_target.mkdir()
    (missing_target / ".git").write_text("gitdir: /nonexistent/gitdir\n")
    assert is_shand_j_q2_checkout(str(missing_target)) is False


def test_forbidden_and_allowlist_precedence(tmp_path: Path) -> None:
    assert is_forbidden_workspace("") is False
    assert is_forbidden_workspace("/root/q-agent") is True
    assert is_forbidden_workspace("/root/q-agent/sub") is True
    assert is_forbidden_workspace("/root/q-agent-other") is False
    assert is_workspace_allowed("") is False
    assert (
        is_workspace_allowed(str(tmp_path), allowed_roots=("", str(tmp_path))) is True
    )
    assert is_workspace_allowed(str(tmp_path), allowed_roots=()) is False


def test_b4_permission_error_on_git_metadata_fails_closed(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """B-4 regression: PermissionError from is_dir/is_file/stat must fail
    closed (False) rather than propagating out of the allowlist."""
    checkout = tmp_path / "checkout"
    (checkout / ".git").mkdir(parents=True)
    (checkout / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/shand-j/q2.git\n'
    )
    original_is_file = Path.is_file
    original_is_dir = Path.is_dir

    def _deny_git_file(self: Path) -> bool:
        if self.name in ("config", "commondir", ".git"):
            raise PermissionError(13, "Permission denied", str(self))
        return original_is_file(self)

    def _deny_git_dir(self: Path) -> bool:
        if self.name == ".git":
            raise PermissionError(13, "Permission denied", str(self))
        return original_is_dir(self)

    monkeypatch.setattr(Path, "is_file", _deny_git_file)
    monkeypatch.setattr(Path, "is_dir", _deny_git_dir)
    assert is_shand_j_q2_checkout(str(checkout)) is False
    assert is_workspace_allowed(str(checkout)) is False


def test_b4_gitfile_pointing_at_unreadable_dir_fails_closed(tmp_path: Path) -> None:
    probe = tmp_path / "gitfile-probe"
    probe.mkdir()
    (probe / ".git").write_text("gitdir: /root/q-agent/.git\n")
    assert is_shand_j_q2_checkout(str(probe)) is False
    assert is_workspace_allowed(str(probe)) is False


def test_n2_subdirectory_of_q2_checkout_is_allowed_by_default(tmp_path: Path) -> None:
    """N2: a session workDir inside a monorepo subdirectory of a verified
    shand-j/q2 checkout inherits the checkout's allowlist eligibility."""
    checkout = tmp_path / "q2"
    (checkout / ".git").mkdir(parents=True)
    (checkout / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/shand-j/q2.git\n'
    )
    sub = checkout / "services" / "sandbox-broker"
    sub.mkdir(parents=True)

    assert is_shand_j_q2_checkout(str(sub)) is True
    assert is_workspace_allowed(str(sub)) is True
    assert is_workspace_allowed(str(sub), allowed_roots=(tmp_path / "other",)) is False

    other_sub = tmp_path / "other-repo" / "pkg"
    (tmp_path / "other-repo" / ".git").mkdir(parents=True)
    (tmp_path / "other-repo" / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/shand-j/other.git\n'
    )
    other_sub.mkdir()
    assert is_shand_j_q2_checkout(str(other_sub)) is False
    assert is_workspace_allowed(str(other_sub)) is False
