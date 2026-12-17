import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from qaas.quota.models import SessionState

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def paused_session() -> SessionState:
    return SessionState(
        session_id="session_84bc88ca-797f-4f2f-9241-e503e8513602",
        workspace_id="wd_q2_15ab11bf2e73",
        workspace_root="/root/q2",
        pid=58932,
        role="tdm",
        model="kimi-code/kimi-for-coding-highspeed",
        goal_state="paused",
        created_at="2026-12-15T21:15:44.904000+00:00",
        updated_at="2026-12-15T22:52:20.639000+00:00",
    )


@pytest.fixture
def session_factory(tmp_path: Path):
    """Create synthetic on-disk Kimi sessions backed by wire.jsonl fixtures."""

    def _make(
        session_id: str = "session_abc",
        workspace_id: str = "wd_test",
        workspace_root: Path | None = None,
        fixture: str | None = None,
        records: list[dict[str, Any]] | None = None,
        created_at: str = "2026-12-15T21:15:44.904000+00:00",
        git_remote: str | None = "https://github.com/shand-j/q2.git",
    ) -> tuple[Path, SessionState]:
        root = workspace_root or (tmp_path / "workspaces" / session_id)
        root.mkdir(parents=True, exist_ok=True)
        if git_remote is not None:
            git_dir = root / ".git"
            git_dir.mkdir(parents=True, exist_ok=True)
            (git_dir / "config").write_text(
                f'[remote "origin"]\n\turl = {git_remote}\n',
                encoding="utf-8",
            )
        kimi_dir = tmp_path / ".kimi-code"
        kimi_dir.mkdir(parents=True, exist_ok=True)
        projects_path = kimi_dir / "projects.json"
        projects: dict[str, Any] = {"schema_version": 2, "projects": {}}
        if projects_path.exists():
            projects = json.loads(projects_path.read_text(encoding="utf-8"))
        projects["projects"][workspace_id] = {"root": str(root), "name": root.name}
        projects_path.write_text(json.dumps(projects), encoding="utf-8")
        session_dir = tmp_path / "sessions" / workspace_id / session_id
        wire = session_dir / "agents" / "main" / "wire.jsonl"
        wire.parent.mkdir(parents=True, exist_ok=True)
        if fixture is not None:
            shutil.copyfile(FIXTURES_DIR / fixture, wire)
        elif records is not None:
            wire.write_text(
                "".join(json.dumps(r) + "\n" for r in records), encoding="utf-8"
            )
        else:
            wire.write_text(
                json.dumps(
                    {
                        "type": "metadata",
                        "protocol_version": "1.5",
                        "created_at": 1797369344904,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
        state = SessionState(
            session_id=session_id,
            workspace_id=workspace_id,
            workspace_root=str(root),
            created_at=created_at,
        )
        return session_dir, state

    return _make
