"""Post quota scheduling/recovery events to Q2 Delivery via Lark."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class Notification:
    """A concise notification payload for Q2 Delivery."""

    event_id: str
    title: str
    body: str
    chat_id: str
    thread_id: str | None = None


class LarkNotifier:
    """Send notifications through the official lark-cli bot identity."""

    def __init__(self, chat_id: str, lark_cli: str | Path = "lark-cli") -> None:
        """Initialize the notifier with a target chat and CLI path."""
        self.chat_id = chat_id
        self.lark_cli = str(lark_cli)

    def _redact(self, text: str) -> str:
        """Remove anything that looks like a secret from notification text."""
        for token in ("eP9V", "Bearer ", "token="):
            if token in text:
                text = text.split(token)[0] + f"{token}<redacted>"
        return text

    def send(self, notification: Notification) -> dict[str, Any]:
        """Send a text message to the configured chat.

        Args:
            notification: The notification to send.

        Returns:
            A dictionary with the CLI result and output.
        """
        content = self._redact(f"**{notification.title}**\n\n{notification.body}")
        cmd = [
            self.lark_cli,
            "im",
            "+messages-send",
            "--chat-id",
            notification.chat_id,
            "--msg-type",
            "text",
            "--content",
            content,
        ]
        if notification.thread_id:
            cmd.extend(["--thread-id", notification.thread_id])
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            return {
                "event_id": notification.event_id,
                "returncode": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr,
            }
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {
                "event_id": notification.event_id,
                "returncode": -1,
                "error": str(exc),
            }

    def notify_scheduled(
        self,
        event_id: str,
        session_id: str,
        reset_at: str,
        job_id: str,
    ) -> dict[str, Any]:
        """Notify Q2 Delivery that a resume has been scheduled."""
        body = (
            f"Session `{session_id}` is quota-paused.\n"
            f"Estimated reset: `{reset_at}`.\n"
            f"Resume job: `{job_id}`."
        )
        return self.send(
            Notification(
                event_id=event_id,
                title="Quota recovery: resume scheduled",
                body=body,
                chat_id=self.chat_id,
            )
        )

    def notify_recovered(
        self,
        event_id: str,
        session_id: str,
        job_id: str,
        result: dict[str, Any],
    ) -> dict[str, Any]:
        """Notify Q2 Delivery that a resume job ran."""
        body = (
            f"Session `{session_id}` resume job `{job_id}` completed.\n"
            f"Return code: `{result.get('returncode')}`.\n"
            f"Timed out: `{result.get('timed_out', False)}`."
        )
        return self.send(
            Notification(
                event_id=event_id,
                title="Quota recovery: resume executed",
                body=body,
                chat_id=self.chat_id,
            )
        )

    def notify_blocked(
        self,
        event_id: str,
        session_id: str,
        reason: str,
    ) -> dict[str, Any]:
        """Notify Q2 Delivery that recovery is blocked and needs human action."""
        body = f"Session `{session_id}` recovery blocked: {reason}"
        return self.send(
            Notification(
                event_id=event_id,
                title="Quota recovery: blocked",
                body=body,
                chat_id=self.chat_id,
            )
        )
