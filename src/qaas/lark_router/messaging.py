"""Outbound Lark messaging helpers."""

from __future__ import annotations

import json
import logging
import subprocess
from typing import Any, cast

from qaas.lark_router.config import RouterSettings
from qaas.lark_router.models import OutboundMessage

logger = logging.getLogger(__name__)


class LarkMessengerError(Exception):
    """Raised when outbound messaging fails."""


class LarkMessenger:
    """Send text responses back to Lark chats."""

    def __init__(self, settings: RouterSettings) -> None:
        self.settings = settings
        self._lark_cli = str(settings.lark_cli_bin)

    def send(self, message: OutboundMessage) -> dict[str, Any]:
        """Send a text message to the originating chat."""
        argv = [
            self._lark_cli,
            "im",
            "+messages-send",
            "--as",
            "bot",
            "--chat-id",
            message.chat_id,
            "--text",
            message.text,
        ]
        if message.reply_to_message_id:
            argv.extend(["--reply-to", message.reply_to_message_id])

        logger.debug("Sending Lark message: chat=%s", message.chat_id)
        try:
            proc = subprocess.run(
                argv,
                cwd=str(self.settings.repo_path),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            msg = "Lark message send timed out"
            raise LarkMessengerError(msg) from exc
        except OSError as exc:
            msg = f"Failed to start lark-cli: {exc}"
            raise LarkMessengerError(msg) from exc

        if proc.returncode != 0:
            stderr = proc.stderr.strip()
            msg = f"lark-cli messages-send exited {proc.returncode}: {stderr[:500]}"
            raise LarkMessengerError(msg)

        try:
            return cast(dict[str, Any], json.loads(proc.stdout))
        except json.JSONDecodeError as exc:
            logger.warning(
                "Could not parse messages-send output: %s", proc.stdout[:500]
            )
            return {"raw": proc.stdout, "parse_error": str(exc)}
