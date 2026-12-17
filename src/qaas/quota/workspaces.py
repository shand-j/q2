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


def is_forbidden_workspace(workspace_root: str) -> bool:
    """Return True for legacy workspaces that must never be resumed."""
    if not workspace_root:
        return False
    resolved = os.path.realpath(workspace_root)
    return any(
        resolved == root or resolved.startswith(f"{root}/")
        for root in FORBIDDEN_WORKSPACE_ROOTS
    )


def _git_config_path(root: Path) -> Path | None:
    """Resolve the git config path for a checkout or linked worktree."""
    dot_git = root / ".git"
    if dot_git.is_dir():
        return dot_git / "config"
    if not dot_git.is_file():
        return None
    try:
        first = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()[0]
    except (OSError, IndexError):
        return None
    if not first.startswith("gitdir:"):
        return None
    gitdir = Path(first.partition(":")[2].strip())
    if not gitdir.is_absolute():
        gitdir = (root / gitdir).resolve()
    commondir = gitdir / "commondir"
    if commondir.is_file():
        try:
            common = Path(
                commondir.read_text(encoding="utf-8", errors="replace").strip()
            )
            if not common.is_absolute():
                common = (gitdir / common).resolve()
            return common / "config"
        except OSError:
            pass
    return gitdir / "config"


def is_shand_j_q2_checkout(workspace_root: str) -> bool:
    """Return True when the directory is a git checkout/worktree of shand-j/q2."""
    if not workspace_root:
        return False
    root = Path(workspace_root)
    if not root.is_dir():
        return False
    config_path = _git_config_path(root)
    if config_path is None:
        return False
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


def is_workspace_allowed(
    workspace_root: str,
    allowed_roots: Iterable[str] | None = None,
) -> bool:
    """Return True when a workspace is inside the configured Q2 allowlist.

    Legacy workspaces are always refused. When ``allowed_roots`` is provided,
    only directories equal to or beneath those roots are eligible. Otherwise
    built-in Q2 roots and verified ``shand-j/q2`` git checkouts/worktrees are
    eligible.
    """
    if not workspace_root or is_forbidden_workspace(workspace_root):
        return False
    resolved = os.path.realpath(workspace_root)
    if allowed_roots is not None:
        roots = [os.path.realpath(root) for root in allowed_roots if root]
        return any(
            resolved == root or resolved.startswith(f"{root}/") for root in roots
        )
    if any(
        resolved == root or resolved.startswith(f"{root}/")
        for root in DEFAULT_WORKSPACE_ROOTS
    ):
        return True
    return is_shand_j_q2_checkout(resolved)
