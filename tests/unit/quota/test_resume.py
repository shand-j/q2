import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from qaas.quota.resume import ResumeError, ResumeExecutor, _is_recovery_record
from qaas.quota.server import KimiApiError, KimiServerError, ServerInfo

SERVER = ServerInfo("127.0.0.1", 7789, "synthetic-token-abcdef123456")


def _pid_alive(pid: int) -> bool:
    proc = Path(f"/proc/{pid}")
    if not proc.exists():
        return False
    try:
        stat = (proc / "stat").read_text()
        return stat[stat.rfind(")") + 2] not in ("Z", "X")
    except OSError:
        return False


def _make_script(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    path.chmod(0o755)
    return path


def test_h3_recovery_record_accepts_real_tokens_used_field() -> None:
    assert _is_recovery_record({"type": "goal.update", "tokensUsed": 12}) is True
    assert _is_recovery_record({"type": "goal.update", "turnsUsed": 2}) is True


def test_missing_binary_raises_resume_error(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    executor = ResumeExecutor(
        tmp_path / "not-kimi", kimi_dir=tmp_path, session_base_dir=tmp_path / "sessions"
    )
    with pytest.raises(ResumeError, match="not found"):
        executor.run(session)


def test_server_api_resume_verifies_goal_active(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    session_dir, session = session_factory(fixture="wire_quota_paused.jsonl")
    wire = session_dir / "agents" / "main" / "wire.jsonl"

    def _fake_resume(info: ServerInfo, session_id: str) -> dict[str, Any]:
        assert session_id == session.session_id
        with wire.open("a", encoding="utf-8") as handle:
            handle.write(
                json.dumps(
                    {
                        "type": "goal.update",
                        "status": "active",
                        "time": 1797372000000,
                    }
                )
                + "\n"
            )
        return {"session": {"id": session_id}}

    monkeypatch.setattr("qaas.quota.resume.resume_session_goal", _fake_resume)
    executor = ResumeExecutor(
        tmp_path / "kimi", kimi_dir=tmp_path, session_base_dir=tmp_path / "sessions"
    )
    result = executor.run(session, server=SERVER)
    assert result["returncode"] == 0
    assert result["verified"] is True
    assert result["method"] == "server_api"
    assert result["goal_status"] == "active"


def test_server_api_resume_handles_session_occupied_40931(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    _, session = session_factory(fixture="wire_quota_paused.jsonl")

    def _occupied(info: ServerInfo, session_id: str) -> dict[str, Any]:
        raise KimiApiError(40931, "session occupied")

    monkeypatch.setattr("qaas.quota.resume.resume_session_goal", _occupied)
    executor = ResumeExecutor(
        tmp_path / "kimi", kimi_dir=tmp_path, session_base_dir=tmp_path / "sessions"
    )
    result = executor.run(session, server=SERVER)
    assert result["skipped"] is True
    assert result["retryable"] is False
    assert result["reason"] == "session_occupied"


@pytest.mark.parametrize("code", [40914, 40916])
def test_server_api_resume_non_resumable_goal_not_retried(
    tmp_path: Path, session_factory: Any, monkeypatch: Any, code: int
) -> None:
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    monkeypatch.setattr(
        "qaas.quota.resume.resume_session_goal",
        lambda _i, _s: (_ for _ in ()).throw(KimiApiError(code, "not resumable")),
    )
    executor = ResumeExecutor(
        tmp_path / "kimi", kimi_dir=tmp_path, session_base_dir=tmp_path / "sessions"
    )
    result = executor.run(session, server=SERVER)
    assert result["verified"] is False
    assert result["retryable"] is False


def test_server_api_transient_error_is_retryable(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    monkeypatch.setattr(
        "qaas.quota.resume.resume_session_goal",
        lambda _i, _s: (_ for _ in ()).throw(KimiServerError("connection refused")),
    )
    executor = ResumeExecutor(
        tmp_path / "kimi", kimi_dir=tmp_path, session_base_dir=tmp_path / "sessions"
    )
    result = executor.run(session, server=SERVER)
    assert result["verified"] is False
    assert result["retryable"] is True


def test_server_api_unverified_resume_times_out(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    monkeypatch.setattr(
        "qaas.quota.resume.resume_session_goal", lambda _i, _s: {"ok": True}
    )
    executor = ResumeExecutor(
        tmp_path / "kimi",
        kimi_dir=tmp_path,
        session_base_dir=tmp_path / "sessions",
        verify_timeout_seconds=0.2,
        poll_interval_seconds=0.02,
    )
    result = executor.run(session, server=SERVER)
    assert result["verified"] is False
    assert result["timed_out"] is True
    assert result["returncode"] == -1


def test_completed_goal_is_skipped_before_api_call(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    _, session = session_factory(fixture="wire_completed_with_quoted_tool_result.jsonl")
    called = False

    def _fake(info: ServerInfo, sid: str) -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    monkeypatch.setattr("qaas.quota.resume.resume_session_goal", _fake)
    executor = ResumeExecutor(
        tmp_path / "kimi", kimi_dir=tmp_path, session_base_dir=tmp_path / "sessions"
    )
    result = executor.run(session, server=SERVER)
    assert result["skipped"] is True
    assert called is False


def test_lock_conflict_skips_without_calling_api_or_spawning(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    lock_dir = tmp_path / "locks" / "sessions"
    lock_dir.mkdir(parents=True)
    (lock_dir / f"{session.session_id}.lock").write_text(
        json.dumps(
            {
                "version": 1,
                "pid": 4321,
                "startedAt": 1797387630375,
                "hostname": os.uname().nodename,
                "clientIdentity": "kimi_code_cli",
            }
        )
    )
    monkeypatch.setattr("qaas.quota.locks.is_kimi_process", lambda _pid: True)
    monkeypatch.setattr(
        "qaas.quota.locks._proc_start_time_ms", lambda _pid: ("S", 1797387630000.0)
    )
    monkeypatch.setattr("qaas.quota.locks._boot_time_ms", lambda: 1797300000000.0)
    monkeypatch.setattr(
        "qaas.quota.resume.resume_session_goal",
        lambda _i, _s: pytest.fail("API must not be called when lock is held"),
    )
    executor = ResumeExecutor(
        tmp_path / "kimi", kimi_dir=tmp_path, session_base_dir=tmp_path / "sessions"
    )
    result = executor.run(session, server=SERVER)
    assert result["skipped"] is True
    assert result["reason"] == "session_locked"
    assert result["holder_pid"] == 4321


def test_stale_lock_with_pid_reuse_does_not_block(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    session_dir, session = session_factory(fixture="wire_quota_paused.jsonl")
    lock_dir = tmp_path / "locks" / "sessions"
    lock_dir.mkdir(parents=True)
    (lock_dir / f"{session.session_id}.lock").write_text(
        json.dumps(
            {
                "version": 1,
                "pid": 4321,
                "startedAt": 1797387630375,
                "hostname": os.uname().nodename,
            }
        )
    )
    # PID 4321 was reused by a process started AFTER the lock was written.
    monkeypatch.setattr("qaas.quota.locks.is_kimi_process", lambda _pid: True)
    monkeypatch.setattr(
        "qaas.quota.locks._proc_start_time_ms", lambda _pid: ("S", 1797387700000.0)
    )
    monkeypatch.setattr("qaas.quota.locks._boot_time_ms", lambda: 1797300000000.0)
    wire = session_dir / "agents" / "main" / "wire.jsonl"

    def _fake(info: ServerInfo, sid: str) -> dict[str, Any]:
        with wire.open("a", encoding="utf-8") as handle:
            handle.write('{"type": "goal.update", "status": "active"}\n')
        return {}

    monkeypatch.setattr("qaas.quota.resume.resume_session_goal", _fake)
    executor = ResumeExecutor(
        tmp_path / "kimi", kimi_dir=tmp_path, session_base_dir=tmp_path / "sessions"
    )
    assert executor.run(session, server=SERVER)["verified"] is True


def test_pty_no_sighup_before_verified_active_and_cwd_propagation(
    tmp_path: Path, session_factory: Any
) -> None:
    session_dir, session = session_factory(fixture="wire_quota_paused.jsonl")
    wire = session_dir / "agents" / "main" / "wire.jsonl"
    cwd_file = tmp_path / "observed_cwd.txt"
    sighup_file = tmp_path / "sighup.txt"
    fake = _make_script(
        tmp_path / "fake-kimi",
        f"""
import os, signal, sys
wire = {str(wire)!r}
cwd_file = {str(cwd_file)!r}
sighup_file = {str(sighup_file)!r}
in_turn = False
def on_hup(signum, frame):
    with open(sighup_file, "a") as fh:
        fh.write("in_turn=" + str(in_turn) + "\\n")
signal.signal(signal.SIGHUP, on_hup)
with open(cwd_file, "w") as fh:
    fh.write(os.getcwd())
# Emit > 128 KiB before reading stdin to prove the PTY master is drained.
sys.stdout.write("x" * 140000)
sys.stdout.write("\\nREADY\\n")
sys.stdout.flush()
for line in sys.stdin:
    cmd = line.strip()
    if cmd == "/goal resume":
        in_turn = True
        with open(wire, "a") as fh:
            fh.write(
                '{{"type": "goal.update", "status": "active", '
                '"time": 1797372000000}}\\n'
            )
            fh.flush()
        import time
        time.sleep(0.5)
        with open(wire, "a") as fh:
            fh.write(
                '{{"type": "turn.ended", "reason": "completed", '
                '"time": 1797372001000}}\\n'
            )
            fh.flush()
        in_turn = False
    elif cmd == "/exit":
        sys.exit(0)
sys.exit(0)
""",
    )
    executor = ResumeExecutor(
        fake,
        kimi_dir=tmp_path,
        session_base_dir=tmp_path / "sessions",
        timeout_seconds=10.0,
    )
    result = executor.run(session)
    assert result["verified"] is True, result
    assert result["returncode"] == 0, result
    assert result["method"] == "pty"
    assert cwd_file.read_text() == session.workspace_root
    assert not sighup_file.exists(), "PTY master was closed while Kimi was active"


def test_pty_timeout_kills_entire_process_group_without_orphans(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    child_file = tmp_path / "child_pid.txt"
    fake = _make_script(
        tmp_path / "hanging-kimi",
        f"""
import signal, subprocess, sys, time
signal.signal(signal.SIGHUP, signal.SIG_IGN)
child_code = (
    "import signal, time; "
    "signal.signal(signal.SIGHUP, signal.SIG_IGN); "
    "time.sleep(300)"
)
child = subprocess.Popen([sys.executable, "-c", child_code])
with open({str(child_file)!r}, "w") as fh:
    fh.write(str(child.pid))
sys.stdout.write("READY\\n")
sys.stdout.flush()
time.sleep(300)
""",
    )
    executor = ResumeExecutor(
        fake,
        kimi_dir=tmp_path,
        session_base_dir=tmp_path / "sessions",
        timeout_seconds=1.2,
        verify_timeout_seconds=0.8,
        poll_interval_seconds=0.02,
    )
    result = executor.run(session)
    assert result["verified"] is False
    assert result["timed_out"] is True
    assert result["returncode"] != 0
    child_pid = int(child_file.read_text())
    deadline = time.monotonic() + 2.0
    while _pid_alive(child_pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _pid_alive(child_pid), f"orphan child {child_pid} survived timeout"


def test_pty_aborts_on_lock_dialog_without_sending_goal_resume(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    typed_file = tmp_path / "typed.txt"
    fake = _make_script(
        tmp_path / "dialog-kimi",
        f"""
import sys, time
sys.stdout.write("This session is in use by another Kimi Code process. Take over?\\n")
sys.stdout.flush()
with open({str(typed_file)!r}, "w") as fh:
    fh.write(sys.stdin.readline())
time.sleep(300)
""",
    )
    executor = ResumeExecutor(
        fake,
        kimi_dir=tmp_path,
        session_base_dir=tmp_path / "sessions",
        timeout_seconds=3.0,
        poll_interval_seconds=0.02,
    )
    result = executor.run(session)
    assert result["skipped"] is True
    assert result["reason"] == "session_occupied_dialog"
    assert result["verified"] is False
    assert time.sleep(0.1) is None
    assert typed_file.read_text() == ""


def test_pty_exit_zero_without_wire_verification_is_not_success(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    fake = _make_script(
        tmp_path / "exit0-kimi",
        """
import sys
sys.stdout.write("READY\\n")
sys.stdout.flush()
for line in sys.stdin:
    if line.strip() == "/goal resume":
        sys.exit(0)
""",
    )
    executor = ResumeExecutor(
        fake,
        kimi_dir=tmp_path,
        session_base_dir=tmp_path / "sessions",
        timeout_seconds=3.0,
        poll_interval_seconds=0.02,
    )
    result = executor.run(session)
    assert result["verified"] is False
    assert result["returncode"] == -1


def test_legacy_q_agent_workspace_is_refused(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    session.workspace_root = "/root/q-agent"
    executor = ResumeExecutor(
        tmp_path / "kimi", kimi_dir=tmp_path, session_base_dir=tmp_path / "sessions"
    )
    result = executor.run(session, server=SERVER)
    assert result["skipped"] is True
    assert result["retryable"] is False
    assert result["reason"] == "forbidden legacy workspace"


def test_executor_refuses_workspace_outside_allowlist(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    _, session = session_factory(
        fixture="wire_quota_paused.jsonl",
        git_remote="https://github.com/other/repo.git",
    )
    called = False

    def _fake(info: ServerInfo, sid: str) -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    monkeypatch.setattr("qaas.quota.resume.resume_session_goal", _fake)
    executor = ResumeExecutor(
        tmp_path / "kimi", kimi_dir=tmp_path, session_base_dir=tmp_path / "sessions"
    )
    result = executor.run(session, server=SERVER)
    assert result["skipped"] is True
    assert result["retryable"] is False
    assert "allowlist" in result["reason"]
    assert called is False


def test_executor_forbidden_legacy_workspace_even_under_allowed_root(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    session.workspace_root = "/root/q-agent/sub"
    executor = ResumeExecutor(
        tmp_path / "kimi",
        kimi_dir=tmp_path,
        session_base_dir=tmp_path / "sessions",
        allowed_workspace_roots=("/root",),
    )
    result = executor.run(session, server=SERVER)
    assert result["skipped"] is True
    assert result["reason"] == "forbidden legacy workspace"


def test_pty_verified_active_turn_is_never_killed_past_deadline(
    tmp_path: Path, session_factory: Any
) -> None:
    """F1 regression: a verified-active continuation turn that outlives the
    startup deadline must not be SIGTERM'd; verified recovery is success."""
    session_dir, session = session_factory(fixture="wire_quota_paused.jsonl")
    wire = session_dir / "agents" / "main" / "wire.jsonl"
    sigterm_file = tmp_path / "sigterm.txt"
    fake = _make_script(
        tmp_path / "slow-turn-kimi",
        f"""
import signal, sys, time
wire = {str(wire)!r}
sigterm_file = {str(sigterm_file)!r}
def on_term(signum, frame):
    with open(sigterm_file, "a") as fh:
        fh.write("term\\n")
signal.signal(signal.SIGTERM, on_term)
sys.stdout.write("\\nREADY\\n")
sys.stdout.flush()
for line in sys.stdin:
    cmd = line.strip()
    if cmd == "/goal resume":
        with open(wire, "a") as fh:
            fh.write(
                '{{"type": "goal.update", "status": "active", '
                '"time": 1797372000000}}\\n'
            )
            fh.flush()
        # Continuation turn deliberately outlives timeout_seconds.
        time.sleep(2.5)
        with open(wire, "a") as fh:
            fh.write(
                '{{"type": "turn.ended", "reason": "completed", '
                '"time": 1797372003000}}\\n'
            )
            fh.flush()
    elif cmd == "/exit":
        sys.exit(0)
""",
    )
    executor = ResumeExecutor(
        fake,
        kimi_dir=tmp_path,
        session_base_dir=tmp_path / "sessions",
        timeout_seconds=1.5,
        verify_timeout_seconds=1.0,
        poll_interval_seconds=0.02,
    )
    result = executor.run(session)
    assert result["verified"] is True, result
    assert result["timed_out"] is False, result
    assert result["returncode"] == 0, result
    assert result["method"] == "pty"
    assert not sigterm_file.exists(), "verified-active turn was SIGTERM'd"


def test_pty_fast_settled_turn_sends_exit_without_waiting_settle_timeout(
    tmp_path: Path, session_factory: Any
) -> None:
    """A turn that starts and completes within one poll batch must be
    recognized as settled immediately and exited cleanly."""
    session_dir, session = session_factory(fixture="wire_quota_paused.jsonl")
    wire = session_dir / "agents" / "main" / "wire.jsonl"
    fake = _make_script(
        tmp_path / "fast-turn-kimi",
        f"""
import sys
wire = {str(wire)!r}
sys.stdout.write("\\nREADY\\n")
sys.stdout.flush()
for line in sys.stdin:
    cmd = line.strip()
    if cmd == "/goal resume":
        with open(wire, "a") as fh:
            fh.write(
                '{{"type": "goal.update", "status": "active", '
                '"time": 1797372000000}}\\n'
            )
            fh.write(
                '{{"type": "turn.ended", "reason": "completed", '
                '"time": 1797372001000}}\\n'
            )
            fh.flush()
    elif cmd == "/exit":
        sys.exit(0)
""",
    )
    executor = ResumeExecutor(
        fake,
        kimi_dir=tmp_path,
        session_base_dir=tmp_path / "sessions",
        timeout_seconds=3.0,
        verify_timeout_seconds=1.0,
        turn_settle_timeout_seconds=0.25,
        poll_interval_seconds=0.05,
    )
    result = executor.run(session)
    assert result["verified"] is True, result
    assert result["returncode"] == 0, result
    assert "left_running" not in result, result


def test_pty_left_running_turn_is_reaped_after_natural_exit(
    tmp_path: Path, session_factory: Any
) -> None:
    """When a verified turn outlives the settle budget, the TUI is left
    running unharmed and reaped (no zombie / fd leak) once it exits."""
    session_dir, session = session_factory(fixture="wire_quota_paused.jsonl")
    wire = session_dir / "agents" / "main" / "wire.jsonl"
    pid_file = tmp_path / "tui_pid.txt"
    fake = _make_script(
        tmp_path / "long-turn-kimi",
        f"""
import os, sys, time
wire = {str(wire)!r}
with open({str(pid_file)!r}, "w") as fh:
    fh.write(str(os.getpid()))
sys.stdout.write("\\nREADY\\n")
sys.stdout.flush()
for line in sys.stdin:
    if line.strip() == "/goal resume":
        with open(wire, "a") as fh:
            fh.write(
                '{{"type": "goal.update", "status": "active", '
                '"time": 1797372000000}}\\n'
            )
            fh.flush()
        time.sleep(0.6)
        with open(wire, "a") as fh:
            fh.write(
                '{{"type": "turn.ended", "reason": "completed", '
                '"time": 1797372001000}}\\n'
            )
            fh.flush()
        sys.exit(0)
""",
    )
    executor = ResumeExecutor(
        fake,
        kimi_dir=tmp_path,
        session_base_dir=tmp_path / "sessions",
        timeout_seconds=2.0,
        verify_timeout_seconds=1.0,
        turn_settle_timeout_seconds=0.2,
        poll_interval_seconds=0.02,
    )
    result = executor.run(session)
    assert result["verified"] is True, result
    assert result["left_running"] is True, result
    assert result["returncode"] == 0, result
    child_pid = int(pid_file.read_text())
    deadline = time.monotonic() + 2.0
    while Path(f"/proc/{child_pid}").exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not Path(f"/proc/{child_pid}").exists(), "left-running TUI was not reaped"


def test_pty_left_running_flood_is_drained_and_reaches_turn_ended(
    tmp_path: Path, session_factory: Any
) -> None:
    """P2/B-2 regression: a left-running TUI emitting >256 KiB after the
    settle budget must keep draining so it never blocks in write()."""
    session_dir, session = session_factory(fixture="wire_quota_paused.jsonl")
    wire = session_dir / "agents" / "main" / "wire.jsonl"
    done_file = tmp_path / "done.txt"
    pid_file = tmp_path / "pid.txt"
    fake = _make_script(
        tmp_path / "flood-kimi",
        f"""
import os, sys, time
wire = {str(wire)!r}
done = {str(done_file)!r}
with open({str(pid_file)!r}, "w") as fh:
    fh.write(str(os.getpid()))
sys.stdout.write("\\nREADY\\n")
sys.stdout.flush()
for line in sys.stdin:
    if line.strip() == "/goal resume":
        with open(wire, "a") as fh:
            fh.write('{{"type": "goal.update", "status": "active"}}\\n')
            fh.flush()
        time.sleep(0.4)
        chunk = b"X" * 65536
        for _ in range(4):
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
        with open(wire, "a") as fh:
            fh.write('{{"type": "turn.ended", "reason": "completed"}}\\n')
            fh.flush()
        with open(done, "w") as fh:
            fh.write("finished")
        sys.exit(0)
""",
    )
    executor = ResumeExecutor(
        fake,
        kimi_dir=tmp_path,
        session_base_dir=tmp_path / "sessions",
        timeout_seconds=3.0,
        verify_timeout_seconds=1.0,
        turn_settle_timeout_seconds=0.2,
        poll_interval_seconds=0.02,
    )
    result = executor.run(session)
    assert result["verified"] is True, result
    assert result.get("left_running") is True, result
    child_pid = int(pid_file.read_text())
    deadline = time.monotonic() + 3.0
    while not done_file.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert done_file.exists(), "left-running TUI deadlocked during >256 KiB flood"
    assert '"turn.ended"' in wire.read_text()
    deadline = time.monotonic() + 2.0
    while Path(f"/proc/{child_pid}").exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not Path(f"/proc/{child_pid}").exists(), "flooded TUI was not reaped"


def test_pty_master_fd_closed_on_drain_exception(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    """N1 regression: an exception inside the PTY loop must terminate the
    child and close master_fd exactly once."""
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    fake = _make_script(
        tmp_path / "sleepy-kimi",
        """
import sys, time
sys.stdout.write("READY\\n")
sys.stdout.flush()
time.sleep(30)
""",
    )
    executor = ResumeExecutor(
        fake,
        kimi_dir=tmp_path,
        session_base_dir=tmp_path / "sessions",
        timeout_seconds=2.0,
        poll_interval_seconds=0.02,
    )
    calls = {"n": 0}
    original = executor._drain_available

    def _failing_drain(*args: Any, **kwargs: Any) -> bool:
        calls["n"] += 1
        if calls["n"] >= 2:
            raise RuntimeError("injected drain failure")
        return original(*args, **kwargs)

    monkeypatch.setattr(executor, "_drain_available", _failing_drain)
    before_fds = len(list(Path("/proc/self/fd").iterdir()))
    with pytest.raises(RuntimeError, match="injected drain failure"):
        executor.run(session)
    time.sleep(0.05)
    after_fds = len(list(Path("/proc/self/fd").iterdir()))
    assert after_fds <= before_fds, f"PTY master fd leaked: {before_fds} -> {after_fds}"


def test_pty_early_slave_close_before_resume_write_is_handled(
    tmp_path: Path, session_factory: Any
) -> None:
    """N1: if the child closes the slave right after READY, the /goal resume
    write fails cleanly without leaking master_fd or raising raw OSError."""
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    fake = _make_script(
        tmp_path / "early-close-kimi",
        """
import os, time
os.write(1, b"READY\\n")
os.close(0)
os.close(1)
os.close(2)
time.sleep(0.5)
""",
    )
    executor = ResumeExecutor(
        fake,
        kimi_dir=tmp_path,
        session_base_dir=tmp_path / "sessions",
        timeout_seconds=2.0,
        poll_interval_seconds=0.02,
    )
    before_fds = len(list(Path("/proc/self/fd").iterdir()))
    result = executor.run(session)
    assert result["verified"] is False
    assert result["returncode"] != 0
    after_fds = len(list(Path("/proc/self/fd").iterdir()))
    assert after_fds <= before_fds


def test_pty_redacts_secrets_in_child_output(
    tmp_path: Path, session_factory: Any
) -> None:
    session_dir, session = session_factory(fixture="wire_quota_paused.jsonl")
    wire = session_dir / "agents" / "main" / "wire.jsonl"
    secret = "syntheticchildsecret1234567890"
    fake = _make_script(
        tmp_path / "noisy-kimi",
        f"""
import sys
sys.stdout.write("READY Authorization: Bearer {secret}\\n")
sys.stdout.flush()
for line in sys.stdin:
    if line.strip() == "/goal resume":
        with open({str(wire)!r}, "a") as fh:
            fh.write('{{"type": "goal.update", "status": "active"}}\\n')
            fh.write('{{"type": "turn.ended", "reason": "completed"}}\\n')
    elif line.strip() == "/exit":
        sys.exit(0)
""",
    )
    executor = ResumeExecutor(
        fake,
        kimi_dir=tmp_path,
        session_base_dir=tmp_path / "sessions",
        timeout_seconds=5.0,
        poll_interval_seconds=0.02,
    )
    result = executor.run(session)
    assert result["verified"] is True
    assert secret not in result["stdout"]
