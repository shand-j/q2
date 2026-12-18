"""Workspace allowlist policy for automatic quota resume."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Final

FORBIDDEN_WORKSPACE_ROOTS: Final[tuple[str, ...]] = ("/root/q-agent",)
DEFAULT_WORKSPACE_ROOTS: Final[tuple[str, ...]] = ("/root/q2", "/var/lib/q2")

_Q2_REMOTE_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:https?://|ssh://git@|git@)github\.com[:/]shand-j/q2(?:\.git)?/?$",
    re.IGNORECASE,
)
_MAX_GIT_CONFIG_BYTES: Final[int] = 65_536


def _safe_realpath(path: str) -> str | None:
    try:
        return os.path.realpath(path)
    except OSError:
        return None


def _safe_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def _safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def is_forbidden_workspace(workspace_root: str) -> bool:
    """Return True for legacy workspaces that must never be resumed."""
    if not workspace_root:
        return False
    resolved = _safe_realpath(workspace_root)
    if resolved is None:
        return True
    return any(
        resolved == root or resolved.startswith(f"{root}/")
        for root in FORBIDDEN_WORKSPACE_ROOTS
    )


def _git_config_path(root: Path) -> Path | None:
    """Resolve the git config path for a checkout or linked worktree."""
    dot_git = root / ".git"
    try:
        if dot_git.is_dir():
            return dot_git / "config"
        if not dot_git.is_file():
            return None
        first = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()[0]
    except (OSError, IndexError):
        return None
    if not first.startswith("gitdir:"):
        return None
    gitdir = Path(first.partition(":")[2].strip())
    try:
        if not gitdir.is_absolute():
            gitdir = (root / gitdir).resolve()
    except OSError:
        return None
    if is_forbidden_workspace(str(gitdir)):
        return None
    commondir = gitdir / "commondir"
    if _safe_is_file(commondir):
        try:
            common = Path(
                commondir.read_text(encoding="utf-8", errors="replace").strip()
            )
            if not common.is_absolute():
                common = (gitdir / common).resolve()
            if is_forbidden_workspace(str(common)):
                return None
            return common / "config"
        except OSError:
            return None
    return gitdir / "config"


def _config_declares_q2(config_path: Path) -> bool:
    try:
        with config_path.open("rb") as handle:
            raw = handle.read(_MAX_GIT_CONFIG_BYTES)
    except OSError:
        return False
    for line in raw.decode("utf-8", errors="replace").splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip().lower() == "url" and _Q2_REMOTE_RE.match(value.strip()):
            return True
    return False


def is_shand_j_q2_checkout(workspace_root: str) -> bool:
    """Return True when the directory is inside a git checkout of shand-j/q2.

    Walks ancestors to the nearest enclosing ``.git`` directory or worktree
    pointer so monorepo subdirectories inherit the checkout's eligibility.
    Any filesystem error (including ``PermissionError``) fails closed.
    """
    if not workspace_root or is_forbidden_workspace(workspace_root):
        return False
    resolved_str = _safe_realpath(workspace_root)
    if resolved_str is None:
        return False
    resolved = Path(resolved_str)
    if not _safe_is_dir(resolved):
        return False
    for candidate in (resolved, *resolved.parents):
        if is_forbidden_workspace(str(candidate)):
            return False
        try:
            has_git = os.path.lexists(candidate / ".git")
        except OSError:
            return False
        if has_git:
            config_path = _git_config_path(candidate)
            if config_path is None:
                return False
            return _config_declares_q2(config_path)
    return False


def is_workspace_allowed(
    workspace_root: str,
    allowed_roots: Iterable[str] | None = None,
) -> bool:
    """Return True when a workspace is inside the configured Q2 allowlist.

    Legacy workspaces are always refused. When ``allowed_roots`` is provided,
    only directories equal to or beneath those roots are eligible. Otherwise
    built-in Q2 roots and verified ``shand-j/q2`` git checkouts/worktrees
    (including their subdirectories) are eligible.
    """
    if not workspace_root or is_forbidden_workspace(workspace_root):
        return False
    resolved = _safe_realpath(workspace_root)
    if resolved is None:
        return False
    if allowed_roots is not None:
        roots = [
            real for root in allowed_roots if root and (real := _safe_realpath(root))
        ]
        return any(
            resolved == root or resolved.startswith(f"{root}/") for root in roots
        )
    if any(
        resolved == root or resolved.startswith(f"{root}/")
        for root in DEFAULT_WORKSPACE_ROOTS
    ):
        return True
    return is_shand_j_q2_checkout(resolved)
