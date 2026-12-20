"""Syntax, static, and sandboxed functional tests for ops/lark/start-router.sh."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "ops" / "lark" / "start-router.sh"
ROUTING_CONFIG = REPO_ROOT / "ops" / "lark" / "q2-routing.json"


@pytest.mark.parametrize("shell", ["bash", "sh"])
def test_start_router_shell_syntax(shell: str) -> None:
    proc = subprocess.run(
        [shell, "-n", str(SCRIPT)],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_start_router_static_hardening() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "/root/q2" not in text
    assert "/root/worktrees" not in text
    assert "nohup" not in text
    assert "Q2_REPO_ROOT" in text
    assert "/cmdline" in text
    assert "qaas.lark_router" in text
    assert 'exec "${VENV_PYTHON}"' in text


def _stage_checkout(base: Path) -> tuple[Path, Path]:
    script_copy = base / "ops" / "lark" / "start-router.sh"
    script_copy.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(SCRIPT, script_copy)
    shutil.copy2(ROUTING_CONFIG, script_copy.parent / "q2-routing.json")
    calls_log = base / "calls.log"
    fake_python = base / ".venv" / "bin" / "python"
    fake_python.parent.mkdir(parents=True, exist_ok=True)
    fake_python.write_text(
        "#!/usr/bin/env bash\n"
        'printf \'%s|%s|%s\\n\' "$*" "${QAAS_LARK_ROUTER_REPO_PATH}" '
        '"${QAAS_LARK_ROUTER_WORKTREE_PATH}" >>"' + str(calls_log) + '"\n',
        encoding="utf-8",
    )
    fake_python.chmod(0o700)
    return script_copy, calls_log


def _run_script(
    script: Path, home: Path, extra_env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    env = {
        "HOME": str(home),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
    }
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        ["bash", str(script)],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def test_script_relative_repo_root_detection_and_foreground_exec(
    tmp_path: Path,
) -> None:
    checkout = tmp_path / "railway-app"
    script, calls_log = _stage_checkout(checkout)
    home = tmp_path / "home"
    home.mkdir()

    proc = _run_script(script, home)
    assert proc.returncode == 0, proc.stderr
    lines = calls_log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert lines[0] == f"-m qaas.lark_router.cli validate-config|{checkout}|{checkout}"
    assert lines[1] == f"-m qaas.lark_router.cli run|{checkout}|{checkout}"

    pid_file = home / ".local" / "state" / "qaas" / "lark-router" / "router.pid"
    assert pid_file.is_file()
    assert pid_file.read_text(encoding="utf-8").strip().isdigit()
    assert (pid_file.stat().st_mode & 0o777) == 0o600


def test_q2_repo_root_env_override(tmp_path: Path) -> None:
    script_dir = tmp_path / "elsewhere" / "ops" / "lark"
    script_dir.mkdir(parents=True)
    script = script_dir / "start-router.sh"
    shutil.copy2(SCRIPT, script)
    target_repo = tmp_path / "var-lib-q2-worktree"
    _, calls_log = _stage_checkout(target_repo)
    home = tmp_path / "home"
    home.mkdir()

    proc = _run_script(script, home, {"Q2_REPO_ROOT": str(target_repo)})
    assert proc.returncode == 0, proc.stderr
    lines = calls_log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert all(line.endswith(f"|{target_repo}|{target_repo}") for line in lines)


def test_recycled_pid_is_not_trusted_or_killed(tmp_path: Path) -> None:
    checkout = tmp_path / "checkout"
    script, calls_log = _stage_checkout(checkout)
    home = tmp_path / "home"
    state_dir = home / ".local" / "state" / "qaas" / "lark-router"
    state_dir.mkdir(parents=True)
    pid_file = state_dir / "router.pid"

    bystander = subprocess.Popen(["sleep", "30"])
    try:
        pid_file.write_text(f"{bystander.pid}\n", encoding="utf-8")
        proc = _run_script(script, home)
        assert proc.returncode == 0, proc.stderr
        assert "already running" not in proc.stdout
        assert bystander.poll() is None, "recycled PID must never be killed"
        assert calls_log.is_file()
        assert len(calls_log.read_text(encoding="utf-8").splitlines()) == 2
        assert pid_file.read_text(encoding="utf-8").strip() != str(bystander.pid)
    finally:
        bystander.terminate()
        bystander.wait(timeout=5)


def test_live_router_pid_refuses_duplicate_start(tmp_path: Path) -> None:
    checkout = tmp_path / "checkout"
    script, calls_log = _stage_checkout(checkout)
    home = tmp_path / "home"
    state_dir = home / ".local" / "state" / "qaas" / "lark-router"
    state_dir.mkdir(parents=True)
    pid_file = state_dir / "router.pid"

    router_proc = subprocess.Popen(
        [
            "bash",
            "-c",
            "exec -a 'python3 -m qaas.lark_router.cli run' sleep 30",
        ]
    )
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            cmdline = Path(f"/proc/{router_proc.pid}/cmdline").read_bytes()
            if b"qaas.lark_router" in cmdline:
                break
            time.sleep(0.02)
        pid_file.write_text(f"{router_proc.pid}\n", encoding="utf-8")
        proc = _run_script(script, home)
        assert proc.returncode == 0, proc.stderr
        assert f"Router already running (pid={router_proc.pid})" in proc.stdout
        assert not calls_log.exists()
        assert router_proc.poll() is None
    finally:
        router_proc.terminate()
        router_proc.wait(timeout=5)
