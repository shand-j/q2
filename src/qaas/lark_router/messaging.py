"""Outbound Lark messaging helpers."""

from __future__ import annotations

import json
import logging
import subprocess
from typing import Any, cast

from qaas.lark_router.config import RouterSettings
from qaas.lark_router.models import OutboundMessage
from qaas.lark_router.redact import redact_diagnostic

logger = logging.getLogger(__name__)


class LarkMessengerError(Exception):
    """Raised when outbound messaging fails."""

    def __init__(self, message: str, *, transient: bool = True) -> None:
        super().__init__(message)
        self.transient = transient


class LarkMessenger:
    """Send text responses back to Lark chats."""

    def __init__(self, settings: RouterSettings) -> None:
        self.settings = settings
        self._lark_cli = str(settings.lark_cli_bin)

    def build_argv(self, message: OutboundMessage) -> list[str]:
        """Build the lark-cli argv for a reply or top-level message."""
        argv = [self._lark_cli, "im"]
        if message.reply_to_message_id:
            argv.extend(
                [
                    "+messages-reply",
                    "--as",
                    "bot",
                    "--message-id",
                    message.reply_to_message_id,
                    "--text",
                    message.text,
                ]
            )
            if message.reply_in_thread:
                argv.append("--reply-in-thread")
        else:
            argv.extend(
                [
                    "+messages-send",
                    "--as",
                    "bot",
                    "--chat-id",
                    message.chat_id,
                    "--text",
                    message.text,
                ]
            )
        if message.idempotency_key:
            argv.extend(["--idempotency-key", message.idempotency_key[:50]])
        return argv

    def send(self, message: OutboundMessage) -> dict[str, Any]:
        """Send a text reply (or top-level message) to the originating chat."""
        argv = self.build_argv(message)
        logger.debug(
            "Sending Lark message: command=%s chat=%s reply_to=%s",
            argv[2],
            message.chat_id,
            message.reply_to_message_id,
        )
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
            raise LarkMessengerError(msg, transient=True) from exc
        except OSError as exc:
            logger.error("Failed to start lark-cli: %s", redact_diagnostic(str(exc)))
            msg = "Failed to start lark-cli"
            raise LarkMessengerError(msg, transient=True) from exc

        if proc.returncode != 0:
            logger.warning(
                "lark-cli %s exited %s: %s",
                argv[2],
                proc.returncode,
                redact_diagnostic(proc.stderr),
            )
            msg = f"lark-cli {argv[2]} exited {proc.returncode}"
            raise LarkMessengerError(msg, transient=proc.returncode != 2)

        try:
            payload = cast(dict[str, Any], json.loads(proc.stdout))
        except json.JSONDecodeError as exc:
            logger.warning(
                "Could not parse %s output: %s",
                argv[2],
                redact_diagnostic(proc.stdout),
            )
            msg = f"lark-cli {argv[2]} returned non-JSON output"
            raise LarkMessengerError(msg, transient=True) from exc

        if payload.get("ok") is False:
            logger.warning(
                "lark-cli %s returned error envelope: %s",
                argv[2],
                redact_diagnostic(proc.stdout),
            )
            msg = f"lark-cli {argv[2]} returned an error envelope"
            raise LarkMessengerError(msg, transient=False)

        return payload
