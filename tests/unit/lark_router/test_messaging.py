"""Argv-level and dry-run smoke tests for LarkMessenger."""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Any
from unittest.mock import patch

import pytest

from conftest import DELIVERY_CHAT_ID, DEV_CHAT_ID, OTHER_CHAT_ID
from qaas.lark_router.config import LarkRoutingConfig, RouterSettings
from qaas.lark_router.messaging import LarkMessenger, LarkMessengerError
from qaas.lark_router.models import OutboundMessage


def _completed(
    returncode: int = 0, stdout: str = '{"ok": true}', stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=[], returncode=returncode, stdout=stdout, stderr=stderr
    )


def test_reply_uses_messages_reply_with_thread(
    settings: RouterSettings, config: LarkRoutingConfig
) -> None:
    messenger = LarkMessenger(settings, config)
    msg = OutboundMessage(
        chat_id=DELIVERY_CHAT_ID,
        text="hello",
        reply_to_message_id="om_123",
        reply_in_thread=True,
        idempotency_key="qr-abc",
    )
    with patch(
        "qaas.lark_router.messaging.subprocess.run",
        return_value=_completed(),
    ) as run:
        result = messenger.send(msg)

    assert result == {"ok": True}
    argv = run.call_args.args[0]
    assert argv == [
        str(settings.lark_cli_bin),
        "im",
        "+messages-reply",
        "--as",
        "bot",
        "--message-id",
        "om_123",
        "--text",
        "hello",
        "--reply-in-thread",
        "--idempotency-key",
        "qr-abc",
    ]
    assert "--reply-to" not in argv
    assert "--chat-id" not in argv


def test_reply_without_thread_omits_flag(
    settings: RouterSettings, config: LarkRoutingConfig
) -> None:
    messenger = LarkMessenger(settings, config)
    msg = OutboundMessage(
        chat_id=DELIVERY_CHAT_ID,
        text="hello",
        reply_to_message_id="om_123",
        reply_in_thread=False,
    )
    with patch(
        "qaas.lark_router.messaging.subprocess.run",
        return_value=_completed(),
    ) as run:
        messenger.send(msg)
    argv = run.call_args.args[0]
    assert "+messages-reply" in argv
    assert "--reply-in-thread" not in argv


def test_top_level_message_uses_messages_send(
    settings: RouterSettings, config: LarkRoutingConfig
) -> None:
    messenger = LarkMessenger(settings, config)
    msg = OutboundMessage(chat_id=DELIVERY_CHAT_ID, text="readiness")
    with patch(
        "qaas.lark_router.messaging.subprocess.run",
        return_value=_completed(),
    ) as run:
        messenger.send(msg)
    argv = run.call_args.args[0]
    assert argv == [
        str(settings.lark_cli_bin),
        "im",
        "+messages-send",
        "--as",
        "bot",
        "--chat-id",
        DELIVERY_CHAT_ID,
        "--text",
        "readiness",
    ]


def test_registered_group_chat_targets_allowed(
    settings: RouterSettings, config: LarkRoutingConfig
) -> None:
    messenger = LarkMessenger(settings, config)
    for chat_id in (DELIVERY_CHAT_ID, DEV_CHAT_ID):
        msg = OutboundMessage(chat_id=chat_id, text="hi", reply_to_message_id="om_1")
        with patch(
            "qaas.lark_router.messaging.subprocess.run",
            return_value=_completed(),
        ) as run:
            messenger.send(msg)
        assert run.called


def test_unregistered_chat_target_fails_closed_before_subprocess(
    settings: RouterSettings, config: LarkRoutingConfig
) -> None:
    messenger = LarkMessenger(settings, config)
    msg = OutboundMessage(
        chat_id=OTHER_CHAT_ID, text="exfiltrate", reply_to_message_id="om_1"
    )
    with (
        patch("qaas.lark_router.messaging.subprocess.run") as run,
        pytest.raises(LarkMessengerError) as exc_info,
    ):
        messenger.send(msg)
    assert exc_info.value.transient is False
    assert "unregistered" in str(exc_info.value)
    run.assert_not_called()


def test_malformed_chat_target_fails_closed_before_subprocess(
    settings: RouterSettings, config: LarkRoutingConfig
) -> None:
    messenger = LarkMessenger(settings, config)
    msg = OutboundMessage(chat_id="oc_not_a_real_chat", text="hi")
    with (
        patch("qaas.lark_router.messaging.subprocess.run") as run,
        pytest.raises(LarkMessengerError) as exc_info,
    ):
        messenger.send(msg)
    assert exc_info.value.transient is False
    assert "malformed" in str(exc_info.value)
    run.assert_not_called()


def test_unregistered_p2p_chat_fails_closed_until_registered(
    settings: RouterSettings, config: LarkRoutingConfig
) -> None:
    p2p_chat_id = "oc_" + "d" * 32
    messenger = LarkMessenger(settings, config)
    msg = OutboundMessage(chat_id=p2p_chat_id, text="hi", reply_to_message_id="om_1")
    with pytest.raises(LarkMessengerError, match="unregistered"):
        messenger.send(msg)

    cto = config.cto.model_copy(update={"p2p_chat_id": p2p_chat_id})
    p2p_config = config.model_copy(update={"cto": cto})
    assert p2p_chat_id in p2p_config.registered_chat_ids
    registered = LarkMessenger(settings, p2p_config)
    with patch(
        "qaas.lark_router.messaging.subprocess.run",
        return_value=_completed(),
    ) as run:
        registered.send(msg)
    assert run.called


def test_malformed_reply_message_id_fails_closed_before_subprocess(
    settings: RouterSettings, config: LarkRoutingConfig
) -> None:
    messenger = LarkMessenger(settings, config)
    msg = OutboundMessage(
        chat_id=DELIVERY_CHAT_ID,
        text="hi",
        reply_to_message_id="om_1; rm -rf /tmp/nope",
    )
    with (
        patch("qaas.lark_router.messaging.subprocess.run") as run,
        pytest.raises(LarkMessengerError) as exc_info,
    ):
        messenger.send(msg)
    assert exc_info.value.transient is False
    assert "malformed message id" in str(exc_info.value)
    run.assert_not_called()


def test_nonzero_exit_redacts_stderr_and_paths(
    settings: RouterSettings, config: LarkRoutingConfig
) -> None:
    messenger = LarkMessenger(settings, config)
    msg = OutboundMessage(
        chat_id=DELIVERY_CHAT_ID, text="hi", reply_to_message_id="om_1"
    )
    stderr = (
        "Error at /root/.kimi-code/config.toml token=ghp_abcdefghijklmnopqrstuvwxyz"
    )
    with (
        patch(
            "qaas.lark_router.messaging.subprocess.run",
            return_value=_completed(returncode=1, stdout="", stderr=stderr),
        ),
        pytest.raises(LarkMessengerError) as exc_info,
    ):
        messenger.send(msg)
    assert exc_info.value.transient is True
    assert "/root" not in str(exc_info.value)
    assert "ghp_" not in str(exc_info.value)


def test_validation_exit_code_is_permanent(
    settings: RouterSettings, config: LarkRoutingConfig
) -> None:
    messenger = LarkMessenger(settings, config)
    msg = OutboundMessage(
        chat_id=DELIVERY_CHAT_ID, text="hi", reply_to_message_id="om_1"
    )
    with (
        patch(
            "qaas.lark_router.messaging.subprocess.run",
            return_value=_completed(returncode=2, stderr="unknown flag"),
        ),
        pytest.raises(LarkMessengerError) as exc_info,
    ):
        messenger.send(msg)
    assert exc_info.value.transient is False


def test_not_ok_envelope_raises(
    settings: RouterSettings, config: LarkRoutingConfig
) -> None:
    messenger = LarkMessenger(settings, config)
    msg = OutboundMessage(chat_id=DELIVERY_CHAT_ID, text="hi")
    with (
        patch(
            "qaas.lark_router.messaging.subprocess.run",
            return_value=_completed(stdout='{"ok": false, "error": "bad"}'),
        ),
        pytest.raises(LarkMessengerError) as exc_info,
    ):
        messenger.send(msg)
    assert exc_info.value.transient is False


def test_non_json_output_raises(
    settings: RouterSettings, config: LarkRoutingConfig
) -> None:
    messenger = LarkMessenger(settings, config)
    msg = OutboundMessage(chat_id=DELIVERY_CHAT_ID, text="hi")
    with (
        patch(
            "qaas.lark_router.messaging.subprocess.run",
            return_value=_completed(stdout="not json"),
        ),
        pytest.raises(LarkMessengerError),
    ):
        messenger.send(msg)


@pytest.mark.parametrize(
    "stdout",
    ["null", "[]", '[{"ok": true}]', '"ok"', "42", "true", "false"],
)
def test_non_object_json_output_raises_typed_permanent_error(
    settings: RouterSettings, config: LarkRoutingConfig, stdout: str
) -> None:
    messenger = LarkMessenger(settings, config)
    msg = OutboundMessage(chat_id=DELIVERY_CHAT_ID, text="hi")
    with (
        patch(
            "qaas.lark_router.messaging.subprocess.run",
            return_value=_completed(stdout=stdout),
        ),
        pytest.raises(LarkMessengerError, match="non-object JSON") as exc_info,
    ):
        messenger.send(msg)
    assert exc_info.value.transient is False


def test_timeout_raises_transient(
    settings: RouterSettings, config: LarkRoutingConfig
) -> None:
    messenger = LarkMessenger(settings, config)
    msg = OutboundMessage(chat_id=DELIVERY_CHAT_ID, text="hi")
    with (
        patch(
            "qaas.lark_router.messaging.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="lark-cli", timeout=30),
        ),
        pytest.raises(LarkMessengerError) as exc_info,
    ):
        messenger.send(msg)
    assert exc_info.value.transient is True


def test_oserror_raises_transient(
    settings: RouterSettings, config: LarkRoutingConfig
) -> None:
    messenger = LarkMessenger(settings, config)
    msg = OutboundMessage(chat_id=DELIVERY_CHAT_ID, text="hi")
    with (
        patch(
            "qaas.lark_router.messaging.subprocess.run",
            side_effect=OSError("missing binary at /root/bin/lark-cli"),
        ),
        pytest.raises(LarkMessengerError) as exc_info,
    ):
        messenger.send(msg)
    assert exc_info.value.transient is True


@pytest.mark.skipif(shutil.which("lark-cli") is None, reason="lark-cli not installed")
@pytest.mark.parametrize("reply", [True, False])
def test_lark_cli_dry_run_accepts_built_argv(
    settings: RouterSettings, config: LarkRoutingConfig, reply: bool
) -> None:
    """Read-only smoke check: real lark-cli validates our argv with --dry-run."""
    lark_cli = shutil.which("lark-cli")
    assert lark_cli is not None
    dry_settings = settings.model_copy(update={"lark_cli_bin": lark_cli})
    messenger = LarkMessenger(dry_settings, config)
    msg = OutboundMessage(
        chat_id=DELIVERY_CHAT_ID,
        text="dry-run smoke check",
        reply_to_message_id="om_dry_run_test" if reply else None,
        reply_in_thread=reply,
    )
    argv = [*messenger.build_argv(msg), "--dry-run"]
    proc = subprocess.run(
        argv,
        cwd=str(settings.repo_path),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload: dict[str, Any] = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert payload["dry_run"] is True
    api = payload["data"]["api"][0]
    if reply:
        assert api["url"].endswith("/messages/om_dry_run_test/reply")
        assert api["body"]["reply_in_thread"] is True
    else:
        assert api["url"].endswith("/messages")


def test_mock_argv_does_not_invoke_shell(
    settings: RouterSettings, config: LarkRoutingConfig
) -> None:
    messenger = LarkMessenger(settings, config)
    msg = OutboundMessage(
        chat_id=DELIVERY_CHAT_ID,
        text="; rm -rf /tmp/nope $(whoami)",
        reply_to_message_id="om_1",
    )
    with patch(
        "qaas.lark_router.messaging.subprocess.run",
        return_value=_completed(),
    ) as run:
        messenger.send(msg)
    kwargs: dict[str, Any] = run.call_args.kwargs
    assert kwargs.get("shell") is not True
    assert isinstance(run.call_args.args[0], list)
