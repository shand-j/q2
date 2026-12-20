"""Outbound Lark messaging helpers."""

from __future__ import annotations

import json
import logging
import re
import subprocess
from typing import Any

from qaas.lark_router.config import (
    CHAT_ID_PATTERN,
    LarkRoutingConfig,
    RouterSettings,
)
from qaas.lark_router.models import OutboundMessage
from qaas.lark_router.redact import redact_diagnostic

logger = logging.getLogger(__name__)

MESSAGE_ID_PATTERN = r"^om_[A-Za-z0-9_-]{1,64}$"


class LarkMessengerError(Exception):
    """Raised when outbound messaging fails."""

    def __init__(self, message: str, *, transient: bool = True) -> None:
        super().__init__(message)
        self.transient = transient


def validate_reply_target(
    registered_chat_ids: frozenset[str], message: OutboundMessage
) -> None:
    """Fail closed on malformed or unregistered outbound reply targets."""
    if re.fullmatch(CHAT_ID_PATTERN, message.chat_id) is None:
        logger.warning(
            "Refusing outbound message with malformed chat target: %s",
            redact_diagnostic(message.chat_id),
        )
        msg = "refusing to send to malformed reply target"
        raise LarkMessengerError(msg, transient=False)
    if message.chat_id not in registered_chat_ids:
        logger.warning(
            "Refusing outbound message to unregistered chat target: %s",
            redact_diagnostic(message.chat_id),
        )
        msg = "refusing to send to unregistered reply target"
        raise LarkMessengerError(msg, transient=False)
    if (
        message.reply_to_message_id is not None
        and re.fullmatch(MESSAGE_ID_PATTERN, message.reply_to_message_id) is None
    ):
        logger.warning(
            "Refusing outbound reply with malformed message id: %s",
            redact_diagnostic(message.reply_to_message_id),
        )
        msg = "refusing to reply to malformed message id"
        raise LarkMessengerError(msg, transient=False)


class LarkMessenger:
    """Send text responses back to Lark chats."""

    def __init__(self, settings: RouterSettings, config: LarkRoutingConfig) -> None:
        self.settings = settings
        self.config = config
        self._lark_cli = str(settings.lark_cli_bin)
        self._registered_chat_ids = config.registered_chat_ids

    def validate_reply_target(self, message: OutboundMessage) -> None:
        """Validate an outbound reply target before running any subprocess."""
        validate_reply_target(self._registered_chat_ids, message)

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
        self.validate_reply_target(message)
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
            payload: Any = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            logger.warning(
                "Could not parse %s output: %s",
                argv[2],
                redact_diagnostic(proc.stdout),
            )
            msg = f"lark-cli {argv[2]} returned non-JSON output"
            raise LarkMessengerError(msg, transient=True) from exc

        if not isinstance(payload, dict):
            logger.warning(
                "lark-cli %s returned non-object JSON (%s)",
                argv[2],
                type(payload).__name__,
            )
            msg = f"lark-cli {argv[2]} returned non-object JSON output"
            raise LarkMessengerError(msg, transient=False)

        if payload.get("ok") is False:
            logger.warning(
                "lark-cli %s returned error envelope: %s",
                argv[2],
                redact_diagnostic(proc.stdout),
            )
            msg = f"lark-cli {argv[2]} returned an error envelope"
            raise LarkMessengerError(msg, transient=False)

        return payload
