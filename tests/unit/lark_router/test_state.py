"""Tests for persistent state store and corrupt-state quarantine."""

from __future__ import annotations

import json
import logging
import stat
from pathlib import Path

import pytest

from qaas.lark_router.models import DeadLetterRecord, Role, RouterState, utc_now
from qaas.lark_router.state import StateCorruptionError, StateStore


def test_missing_state_returns_fresh(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state")
    state = store.load()
    assert state.seen_message_ids == []
    assert state.dead_letters == []
    assert state.version == 2


def test_save_and_load_roundtrip_with_permissions(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state")
    state = RouterState(
        updated_at=utc_now(),
        seen_message_ids=["om_1"],
        dead_letters=[
            DeadLetterRecord(
                message_id="om_bad",
                chat_id="oc_" + "a" * 32,
                sender_id="ou_" + "1" * 32,
                attempts=3,
                error_class="LarkMessengerError",
                correlation_id="abc123def456",
                failed_at=utc_now(),
            )
        ],
    )
    session = store.get_or_create_session(state, Role.TECHNICAL_LEAD)
    session.session_id = "session_08d85db6-eac0-4c49-8d58-2dc3d3983b72"
    store.save(state)

    loaded = store.load()
    assert loaded.seen_message_ids == ["om_1"]
    assert len(loaded.dead_letters) == 1
    assert loaded.dead_letters[0].correlation_id == "abc123def456"
    assert loaded.sessions["technical_lead"].session_id == session.session_id

    dir_mode = stat.S_IMODE(store.state_dir.stat().st_mode)
    file_mode = stat.S_IMODE(store.state_path.stat().st_mode)
    assert dir_mode == 0o700
    assert file_mode == 0o600


def test_v1_state_without_dead_letters_loads(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state")
    store.state_path.write_text(
        json.dumps(
            {
                "version": 1,
                "updated_at": utc_now(),
                "seen_message_ids": ["om_old"],
                "sessions": {},
            }
        ),
        encoding="utf-8",
    )
    state = store.load()
    assert state.seen_message_ids == ["om_old"]
    assert state.dead_letters == []


def test_corrupt_json_quarantined_and_fails_closed(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    store = StateStore(tmp_path / "state")
    store.state_path.write_text(
        "{corrupt secret-token-should-not-leak", encoding="utf-8"
    )

    with (
        caplog.at_level(logging.ERROR),
        pytest.raises(StateCorruptionError, match="quarantined"),
    ):
        store.load()

    assert not store.state_path.exists()
    quarantined = list(store.state_dir.glob("state.json.corrupt-*"))
    assert len(quarantined) == 1
    assert quarantined[0].read_text(encoding="utf-8").startswith("{corrupt")
    assert stat.S_IMODE(quarantined[0].stat().st_mode) == 0o600
    assert "secret-token-should-not-leak" not in caplog.text
    assert "quarantined" in caplog.text


def test_schema_invalid_state_quarantined_without_input_values_in_logs(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    store = StateStore(tmp_path / "state")
    store.state_path.write_text(
        json.dumps(
            {"version": "not-an-int", "updated_at": "x", "private": "sensitive"}
        ),
        encoding="utf-8",
    )
    with (
        caplog.at_level(logging.ERROR),
        pytest.raises(StateCorruptionError),
    ):
        store.load()
    assert len(list(store.state_dir.glob("state.json.corrupt-*"))) == 1
    assert "sensitive" not in caplog.text
