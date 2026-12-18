import json
import os
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from qaas.quota.locks import (
    SessionLock,
    get_live_lock_holder,
    is_kimi_process,
    is_lock_holder_alive,
    read_session_lock,
    session_lock_path,
)


def _write_lock(kimi_dir: Path, session_id: str, payload: object) -> Path:
    path = session_lock_path(kimi_dir, session_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload) if not isinstance(payload, str) else payload)
    return path


def test_read_session_lock_handles_missing_corrupt_and_invalid(tmp_path: Path) -> None:
    assert read_session_lock(tmp_path, "s1") is None
    _write_lock(tmp_path, "s1", "{bad json")
    assert read_session_lock(tmp_path, "s1") is None
    _write_lock(tmp_path, "s1", "[1, 2]")
    assert read_session_lock(tmp_path, "s1") is None
    for bad_pid in (0, -1, "123", True, None):
        _write_lock(tmp_path, "s1", {"pid": bad_pid})
        assert read_session_lock(tmp_path, "s1") is None
    _write_lock(
        tmp_path,
        "s1",
        {
            "pid": 123,
            "token": "123:uuid",
            "hostname": "host",
            "startedAt": 1797387630375,
            "clientIdentity": "kimi_code_cli",
        },
    )
    lock = read_session_lock(tmp_path, "s1")
    assert lock is not None
    assert lock.pid == 123
    assert lock.token == "123:uuid"
    assert lock.started_at_ms == 1797387630375.0


def test_session_lock_path_sanitizes_traversal(tmp_path: Path) -> None:
    path = session_lock_path(tmp_path, "../../etc/passwd")
    assert path.parent == tmp_path / "locks" / "sessions"
    assert path.name == "passwd.lock"


def test_is_kimi_process_rejects_self_and_missing(tmp_path: Path) -> None:
    assert is_kimi_process(-1) is False
    assert is_kimi_process(os.getpid()) is False
    assert is_kimi_process(99_999_999) is False


def test_is_kimi_process_matches_kimi_argv(tmp_path: Path) -> None:
    with (
        patch("qaas.quota.locks._proc_start_time_ms", return_value=("S", 1000.0)),
        patch(
            "qaas.quota.locks._read_cmdline",
            return_value=["/root/.kimi-code/bin/kimi", "-S", "s1"],
        ),
    ):
        assert is_kimi_process(123) is True
    with (
        patch("qaas.quota.locks._proc_start_time_ms", return_value=("Z", 1000.0)),
        patch(
            "qaas.quota.locks._read_cmdline",
            return_value=["/root/.kimi-code/bin/kimi"],
        ),
    ):
        assert is_kimi_process(123) is False


@pytest.mark.parametrize(
    "argv",
    [
        ["/root/.kimi-code/bin/kimi", "-S", "s1"],
        ["kimi-code"],
        ["/usr/local/bin/kimi", "web", "--host", "127.0.0.1"],
        ["KIMI-CODE", "--version"],
        ["node", "/usr/local/bin/kimi", "-S", "s1"],
        [
            "node",
            "/usr/lib/node_modules/@moonshot-ai/kimi-code/dist/main.mjs",
            "web",
        ],
    ],
)
def test_is_kimi_process_accepts_kimi_executable_basenames(
    argv: list[str],
) -> None:
    with (
        patch("qaas.quota.locks._proc_start_time_ms", return_value=("S", 1000.0)),
        patch("qaas.quota.locks._read_cmdline", return_value=argv),
    ):
        assert is_kimi_process(123) is True


@pytest.mark.parametrize(
    "argv",
    [
        ["/tmp/pytest/.kimi-code/not-kimi"],
        ["/tmp/.kimi-code/bin/not-kimi", "-S", "s1"],
        ["node", "kimi.js"],
        ["node", "/tmp/kimi.js", "kimi-code"],
        ["python3", "/tmp/kimi.py"],
        ["vim", "/root/.kimi-code/config.toml"],
        ["code", "/tmp/kimi-code-workspace"],
        ["grep", "kimi-code"],
        ["grep", "-r", "kimi", "/tmp"],
        ["node", "-e", "console.log('kimi-code')"],
        ["bash", "-c", "/root/.kimi-code/bin/kimi -S s1"],
        ["/usr/local/bin/kimi-wrapper"],
        ["/usr/local/bin/kimi-code.bak"],
    ],
)
def test_is_kimi_process_rejects_substring_and_non_kimi_argv(
    argv: list[str],
) -> None:
    """F5 regression: only executable/script basenames identify Kimi, never
    substrings in parent directories or arbitrary command arguments."""
    with (
        patch("qaas.quota.locks._proc_start_time_ms", return_value=("S", 1000.0)),
        patch("qaas.quota.locks._read_cmdline", return_value=argv),
    ):
        assert is_kimi_process(123) is False


def test_is_lock_holder_alive_checks_hostname_boot_and_cwd(
    tmp_path: Path,
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    _write_lock(
        tmp_path,
        "s1",
        {
            "pid": 4321,
            "hostname": "other-host",
            "startedAt": 1797387630375,
        },
    )
    lock = read_session_lock(tmp_path, "s1")
    assert lock is not None
    with patch("qaas.quota.locks.is_kimi_process", return_value=True):
        assert is_lock_holder_alive(lock) is False

    _write_lock(
        tmp_path,
        "s1",
        {
            "pid": 4321,
            "hostname": os.uname().nodename,
            "startedAt": 1000,
        },
    )
    old_lock = read_session_lock(tmp_path, "s1")
    assert old_lock is not None
    with (
        patch("qaas.quota.locks.is_kimi_process", return_value=True),
        patch("qaas.quota.locks._boot_time_ms", return_value=10_000_000.0),
    ):
        assert is_lock_holder_alive(old_lock) is False

    recent = old_lock.__class__(
        session_id="s1",
        pid=4321,
        token=None,
        hostname=os.uname().nodename,
        started_at_ms=1797387630375.0,
        client_identity=None,
    )
    with (
        patch("qaas.quota.locks.is_kimi_process", return_value=True),
        patch("qaas.quota.locks._boot_time_ms", return_value=1797300000000.0),
        patch(
            "qaas.quota.locks._proc_start_time_ms",
            return_value=("S", 1797387631000.0),
        ),
    ):
        assert is_lock_holder_alive(recent, str(work)) is False

    with (
        patch("qaas.quota.locks.is_kimi_process", return_value=True),
        patch("qaas.quota.locks._boot_time_ms", return_value=1797300000000.0),
        patch(
            "qaas.quota.locks._proc_start_time_ms",
            return_value=("S", 1797387630000.0),
        ),
        patch("pathlib.Path.readlink", return_value=work),
    ):
        assert is_lock_holder_alive(recent, str(work)) is True
        assert get_live_lock_holder(tmp_path, "s1", str(work)) is None


def test_get_live_lock_holder_end_to_end(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    _write_lock(
        tmp_path,
        "s1",
        {
            "pid": 4321,
            "hostname": os.uname().nodename,
            "startedAt": 1797387630375,
        },
    )
    with (
        patch("qaas.quota.locks.is_kimi_process", return_value=True),
        patch("qaas.quota.locks._boot_time_ms", return_value=1797300000000.0),
        patch(
            "qaas.quota.locks._proc_start_time_ms",
            return_value=("S", 1797387630000.0),
        ),
        patch("pathlib.Path.readlink", return_value=work),
    ):
        holder = get_live_lock_holder(tmp_path, "s1", str(work))
        assert holder is not None
        assert holder.pid == 4321


@pytest.mark.parametrize(
    "started_at_ms",
    [
        None,
        float("nan"),
        float("inf"),
        float("-inf"),
        0.0,
        -100.0,
        99_999_999_999_999.0,
    ],
)
def test_h2_lock_rejects_missing_nonfinite_and_far_future_started_at(
    started_at_ms: float | None,
) -> None:
    lock = SessionLock(
        session_id="s1",
        pid=4321,
        token=None,
        hostname=os.uname().nodename,
        started_at_ms=started_at_ms,
        client_identity=None,
    )
    now_ms = time.time() * 1000.0
    with (
        patch("qaas.quota.locks.is_kimi_process", return_value=True),
        patch("qaas.quota.locks._boot_time_ms", return_value=now_ms - 86_400_000.0),
        patch(
            "qaas.quota.locks._proc_start_time_ms", return_value=("S", now_ms - 1000.0)
        ),
    ):
        assert is_lock_holder_alive(lock) is False


def test_h2_lock_rejects_started_at_more_than_tolerance_in_future() -> None:
    now_ms = time.time() * 1000.0
    lock = SessionLock(
        session_id="s1",
        pid=4321,
        token=None,
        hostname=os.uname().nodename,
        started_at_ms=now_ms + 60_000.0,
        client_identity=None,
    )
    with (
        patch("qaas.quota.locks.is_kimi_process", return_value=True),
        patch("qaas.quota.locks._boot_time_ms", return_value=now_ms - 86_400_000.0),
        patch(
            "qaas.quota.locks._proc_start_time_ms",
            return_value=("S", now_ms + 59_000.0),
        ),
    ):
        assert is_lock_holder_alive(lock) is False


def test_h2_lock_fails_closed_when_boot_or_proc_start_unknown() -> None:
    now_ms = time.time() * 1000.0
    lock = SessionLock(
        session_id="s1",
        pid=4321,
        token=None,
        hostname=os.uname().nodename,
        started_at_ms=now_ms - 1000.0,
        client_identity=None,
    )
    with (
        patch("qaas.quota.locks.is_kimi_process", return_value=True),
        patch("qaas.quota.locks._boot_time_ms", return_value=None),
        patch(
            "qaas.quota.locks._proc_start_time_ms", return_value=("S", now_ms - 1000.0)
        ),
    ):
        assert is_lock_holder_alive(lock) is False
    with (
        patch("qaas.quota.locks.is_kimi_process", return_value=True),
        patch("qaas.quota.locks._boot_time_ms", return_value=now_ms - 86_400_000.0),
        patch("qaas.quota.locks._proc_start_time_ms", return_value=("S", None)),
    ):
        assert is_lock_holder_alive(lock) is False


def test_h2_spoofed_interpreter_argv0_kimi_rejected() -> None:
    """Same-UID execv(python, ['kimi', '-c', ...]) must not pass identity."""
    with (
        patch("qaas.quota.locks._proc_start_time_ms", return_value=("S", 1000.0)),
        patch(
            "qaas.quota.locks._read_cmdline",
            return_value=["kimi", "-c", "import time; time.sleep(15)"],
        ),
        patch("pathlib.Path.readlink", return_value=Path("/usr/bin/python3.11")),
    ):
        assert is_kimi_process(4321) is False
    with (
        patch("qaas.quota.locks._proc_start_time_ms", return_value=("S", 1000.0)),
        patch("qaas.quota.locks._read_cmdline", return_value=["kimi-code"]),
        patch("pathlib.Path.readlink", return_value=Path("/usr/bin/python3.11")),
    ):
        assert is_kimi_process(4321) is False
    # Real Kimi CLI sets process.title='kimi-code' under Node (argv reduced to title).
    with (
        patch("qaas.quota.locks._proc_start_time_ms", return_value=("S", 1000.0)),
        patch("qaas.quota.locks._read_cmdline", return_value=["kimi-code"]),
        patch("pathlib.Path.readlink", return_value=Path("/usr/local/bin/node")),
    ):
        assert is_kimi_process(4321) is True


@pytest.mark.parametrize(
    ("argv", "exe_name"),
    [
        (["/root/.kimi-code/bin/kimi", "-p", "/goal do thing"], "kimi"),
        (["/root/.kimi-code/bin/kimi", "--print", "hello"], "kimi"),
        (["kimi", "-c"], "kimi"),
        (["kimi-code", "-p", "/goal x"], "kimi-code"),
        (["node", "/usr/local/bin/kimi", "-p", "/goal x"], "node"),
    ],
)
def test_r3_reg2_native_kimi_print_and_continue_flags_accepted(
    argv: list[str], exe_name: str
) -> None:
    with (
        patch("qaas.quota.locks._proc_start_time_ms", return_value=("S", 1000.0)),
        patch("qaas.quota.locks._read_cmdline", return_value=argv),
        patch("pathlib.Path.readlink", return_value=Path(f"/usr/local/bin/{exe_name}")),
    ):
        assert is_kimi_process(4321) is True


@pytest.mark.parametrize(
    ("argv", "exe_name"),
    [
        (["node", "-e", "console.log(1)"], "node"),
        (["node", "--print", "1"], "node"),
        (["python3", "-c", "import time"], "python3"),
        (["kimi", "-c", "import time"], "python3.11"),
        (["kimi", "-p", "spoof"], "bash"),
    ],
)
def test_r3_reg2_runtime_inline_eval_and_interpreter_spoofs_still_rejected(
    argv: list[str], exe_name: str
) -> None:
    with (
        patch("qaas.quota.locks._proc_start_time_ms", return_value=("S", 1000.0)),
        patch("qaas.quota.locks._read_cmdline", return_value=argv),
        patch("pathlib.Path.readlink", return_value=Path(f"/usr/bin/{exe_name}")),
    ):
        assert is_kimi_process(4321) is False


def test_read_session_lock_ignores_directory(tmp_path: Path) -> None:
    path = session_lock_path(tmp_path, "s1")
    path.mkdir(parents=True)
    with pytest.raises(OSError):
        path.read_text()
    assert read_session_lock(tmp_path, "s1") is None
