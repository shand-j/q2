"""Execute controlled resume commands for quota-paused Kimi sessions."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any


class ResumeError(Exception):
    """Raised when a resume command cannot be executed."""


class ResumeExecutor:
    """Abstraction over the supported Kimi resume mechanism.

    The supported mechanism is ``kimi -S <session-id>``. Because this opens an
    interactive TUI session, the executor detaches the process into its own
    session and attaches a pseudo-terminal so the CLI can initialize. The
    actual continuation input (``/goal resume``) is sent through stdin.
    """

    def __init__(self, kimi_binary: Path) -> None:
        """Initialize with the path to the Kimi CLI binary."""
        self.kimi_binary = kimi_binary

    def _build_command(self, session_id: str) -> list[str]:
        """Return the resume command for a session."""
        return [str(self.kimi_binary), "-S", session_id]

    def run(self, session_id: str) -> dict[str, Any]:
        """Run the resume command detached with a PTY.

        Args:
            session_id: The Kimi session id to resume.

        Returns:
            A dictionary with ``returncode`` and metadata about the attempt.
        """
        if not self.kimi_binary.exists():
            msg = f"Kimi binary not found at {self.kimi_binary}"
            raise ResumeError(msg)

        command = self._build_command(session_id)
        script = (
            "import os, pty, sys, time\n"
            "pid, fd = pty.fork()\n"
            "if pid == 0:\n"
            "    os.execv(sys.argv[1], sys.argv[1:])\n"
            "else:\n"
            "    time.sleep(2)\n"
            "    os.write(fd, b'/goal resume\\n')\n"
            "    time.sleep(1)\n"
            "    os.write(fd, b'continue\\n')\n"
            "    time.sleep(3)\n"
            "    os.close(fd)\n"
            "    _, status = os.waitpid(pid, 0)\n"
            "    sys.exit(os.waitstatus_to_exitcode(status))\n"
        )
        try:
            result = subprocess.run(
                ["python3", "-c", script, *command],
                capture_output=True,
                text=True,
                start_new_session=True,
                timeout=30,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            return {
                "session_id": session_id,
                "returncode": -1,
                "timed_out": True,
                "stdout": exc.stdout or "",
                "stderr": exc.stderr or "",
            }
        return {
            "session_id": session_id,
            "returncode": result.returncode,
            "timed_out": False,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }
