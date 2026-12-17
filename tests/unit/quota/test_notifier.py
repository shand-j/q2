import json
import subprocess
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from qaas.quota.notifier import (
    LarkNotifier,
    Notification,
    redact_result,
    redact_secret_text,
)

SYNTHETIC_SECRET = "syntheticcanary9f8e7d6c5b4a"


class CapturingNotifier(LarkNotifier):
    """Capture the command that would be executed instead of running it."""

    def __init__(self, chat_id: str, extra_secrets: tuple[str, ...] = ()) -> None:
        super().__init__(chat_id, extra_secrets=extra_secrets)
        self.captured: list[list[str]] = []

    def send(self, notification: Notification) -> dict[str, Any]:
        content = self._redact(f"**{notification.title}**\n\n{notification.body}")
        self.captured.append(["lark-cli", "im", "+messages-send", content])
        return {"returncode": 0}


@pytest.mark.parametrize(
    "body",
    [
        f"Authorization: Bearer {SYNTHETIC_SECRET}",
        f"authorization: bearer {SYNTHETIC_SECRET}",
        f"Authorization: Basic {SYNTHETIC_SECRET}",
        f"token={SYNTHETIC_SECRET}",
        f"TOKEN={SYNTHETIC_SECRET}",
        f"api_key={SYNTHETIC_SECRET}",
        f"API_KEY={SYNTHETIC_SECRET}",
        f"password={SYNTHETIC_SECRET}",
        f"client_secret: {SYNTHETIC_SECRET}",
        f"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.{SYNTHETIC_SECRET}",
        f"sk-{SYNTHETIC_SECRET}",
        f"prefix {SYNTHETIC_SECRET} suffix",
    ],
)
def test_redaction_blocks_case_and_format_bypasses_preserving_message(
    body: str,
) -> None:
    notifier = CapturingNotifier("oc_test", extra_secrets=(SYNTHETIC_SECRET,))
    notifier.send(
        Notification(
            event_id="e1",
            title="Test",
            body=f"BEFORE_MARKER {body} AFTER_MARKER",
            chat_id="oc_test",
        )
    )
    content = notifier.captured[0][-1]
    assert SYNTHETIC_SECRET not in content
    assert "BEFORE_MARKER" in content
    assert "AFTER_MARKER" in content
    assert "<REDACTED>" in content or "[REDACTED]" in content


def test_redaction_handles_multiple_secrets_in_one_message() -> None:
    notifier = CapturingNotifier("oc_test")
    body = (
        "first token=abc123def456 then normal text "
        "and Authorization: Bearer zyx987wvu654 end"
    )
    notifier.send(Notification(event_id="e1", title="T", body=body, chat_id="oc_test"))
    content = notifier.captured[0][-1]
    assert "abc123def456" not in content
    assert "zyx987wvu654" not in content
    assert "then normal text" in content
    assert content.endswith("end")


def test_notify_scheduled_captures_event_with_usage() -> None:
    notifier = CapturingNotifier("oc_test")
    notifier.notify_scheduled(
        event_id="e2",
        session_id="session_abc",
        reset_at="2026-12-16T03:52:20+00:00",
        job_id="job_abc",
        usage_percent=83.2,
    )
    assert len(notifier.captured) == 1
    assert "resume scheduled" in notifier.captured[0][-1]
    assert "83.2%" in notifier.captured[0][-1]


def test_notify_recovered_captures_event() -> None:
    notifier = CapturingNotifier("oc_test")
    notifier.notify_recovered(
        event_id="e3",
        session_id="session_abc",
        job_id="job_abc",
        result={"returncode": 0, "verified": True, "method": "server_api"},
    )
    assert len(notifier.captured) == 1
    assert "resume verified" in notifier.captured[0][-1]


def test_notify_blocked_captures_event() -> None:
    notifier = CapturingNotifier("oc_test")
    notifier.notify_blocked(
        event_id="e4",
        session_id="session_abc",
        reason="no server available",
    )
    assert len(notifier.captured) == 1
    assert "blocked" in notifier.captured[0][-1]


def test_send_records_and_redacts_subprocess_result() -> None:
    notifier = LarkNotifier(chat_id="oc_test", extra_secrets=(SYNTHETIC_SECRET,))
    with patch(
        "subprocess.run",
        return_value=MagicMock(
            returncode=0, stdout=f"ok {SYNTHETIC_SECRET}", stderr="warn"
        ),
    ) as mock_run:
        result = notifier.send(
            Notification(event_id="e5", title="Hello", body="World", chat_id="oc_test")
        )
    assert result["returncode"] == 0
    assert SYNTHETIC_SECRET not in result["stdout"]
    assert mock_run.called
    sent_cmd = mock_run.call_args.args[0]
    assert sent_cmd[:3] == ["lark-cli", "im", "+messages-send"]
    assert "--as" in sent_cmd and sent_cmd[sent_cmd.index("--as") + 1] == "bot"
    assert "--text" in sent_cmd
    assert "--idempotency-key" in sent_cmd


def test_send_with_thread_id_uses_messages_reply() -> None:
    notifier = LarkNotifier(chat_id="oc_test")
    with patch(
        "subprocess.run",
        return_value=MagicMock(returncode=0, stdout="ok", stderr=""),
    ) as mock_run:
        notifier.send(
            Notification(
                event_id="e8",
                title="T",
                body="B",
                chat_id="oc_test",
                thread_id="om_thread1",
            )
        )
    sent_cmd = mock_run.call_args.args[0]
    assert sent_cmd[:3] == ["lark-cli", "im", "+messages-reply"]
    assert "--message-id" in sent_cmd
    assert sent_cmd[sent_cmd.index("--message-id") + 1] == "om_thread1"


def test_send_records_error_on_timeout_and_oserror() -> None:
    notifier = LarkNotifier(chat_id="oc_test")
    with patch("subprocess.run", side_effect=OSError("no such file")):
        result = notifier.send(
            Notification(event_id="e6", title="Hello", body="World", chat_id="oc_test")
        )
    assert result["returncode"] == -1
    assert "no such file" in result["error"]

    with patch(
        "subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="lark", timeout=30)
    ):
        result = notifier.send(
            Notification(event_id="e7", title="Hello", body="World", chat_id="oc_test")
        )
    assert result["returncode"] == -1


def test_redact_result_sanitizes_nested_stdout_and_stderr() -> None:
    payload = {
        "returncode": 0,
        "stdout": f"Bearer {SYNTHETIC_SECRET}",
        "nested": {"stderr": f"password={SYNTHETIC_SECRET}"},
    }
    cleaned = redact_result(payload, (SYNTHETIC_SECRET,))
    assert SYNTHETIC_SECRET not in str(cleaned)


def test_redact_result_recurses_into_nested_dicts_lists_and_tuples() -> None:
    """F4 regression: supplemental credential patterns must be applied at
    every depth of nested dicts, lists, and tuples, not just top-level."""
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.c2lnbmF0dXJlYnl0ZXM"
    pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQSynthetic"
    pem = f"-----BEGIN PRIVATE KEY-----\n{pem_body}\n-----END PRIVATE KEY-----"
    payload = {
        "detail": {
            "msg": f"failed password={SYNTHETIC_SECRET} token={jwt} end",
            "items": [
                {"note": f"api_key={SYNTHETIC_SECRET}"},
                ["deep", {"deeper": f"Authorization: Bearer {SYNTHETIC_SECRET}"}],
                pem,
            ],
        },
        "entries": (f"client_secret={SYNTHETIC_SECRET}", {"ok": True}),
        "auth": {"accessToken": SYNTHETIC_SECRET},
    }
    cleaned = redact_result(payload, (SYNTHETIC_SECRET,))
    serialized = json.dumps(cleaned)
    assert SYNTHETIC_SECRET not in serialized
    assert jwt not in serialized
    assert pem_body not in serialized
    assert "failed password=" in cleaned["detail"]["msg"]
    assert "end" in cleaned["detail"]["msg"]
    assert cleaned["detail"]["items"][1][1]["deeper"].startswith(
        "Authorization: Bearer "
    )
    assert cleaned["entries"][1] == {"ok": True}
    assert cleaned["auth"]["accessToken"] == "[REDACTED]"


@pytest.mark.parametrize(
    "block",
    [
        "-----BEGIN PRIVATE KEY-----\nMIItest\n-----END PRIVATE KEY-----",
        (
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n"
            "-----END OPENSSH PRIVATE KEY-----"
        ),
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\ntruncatedbodywithoutend",
    ],
)
def test_redact_secret_text_removes_pem_blocks(block: str) -> None:
    cleaned = redact_secret_text(f"before\n{block}\nafter")
    assert "MIItest" not in cleaned
    assert "b3BlbnNzaC1rZXktdjEAAAAA" not in cleaned
    assert "truncatedbodywithoutend" not in cleaned
    assert cleaned.startswith("before\n")
    if "truncatedbodywithoutend" not in block:
        assert cleaned.endswith("\nafter")
    assert "[REDACTED]" in cleaned


@pytest.mark.parametrize(
    "ref",
    [
        "secret://vault/my-token",
        "ref=secret://vault/key",
        "ref=vault://kv/key",
        "ref=env-ref://TOKEN",
    ],
)
def test_h1_secret_reference_uris_preserved(ref: str) -> None:
    assert redact_secret_text(ref) == ref


def test_h1_secret_refs_preserved_under_sensitive_keys_while_literals_redacted() -> (
    None
):
    cleaned = redact_result(
        {
            "token": "secret://vault/key",
            "tokenRef": "vault://kv/token",
            "api_key": "env-ref://API_KEY",
            "password": "literal-password-9876",
            "msg": "token=secret://vault/key password=hunter2",
        }
    )
    assert cleaned["token"] == "secret://vault/key"
    assert cleaned["tokenRef"] == "vault://kv/token"
    assert cleaned["api_key"] == "env-ref://API_KEY"
    assert "literal-password-9876" not in str(cleaned)
    assert "hunter2" not in str(cleaned)
    assert "secret://vault/key" in cleaned["msg"]


def test_h1_pgp_private_key_block_and_unicode_escaped_jwt_redacted() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.c2lnbmF0dXJlYnl0ZXM"
    escaped = jwt.replace("e", "\\u0065")
    pgp_body = "lQOYBF5SyntheticPGPKeyBody0123456789"
    pgp = (
        f"-----BEGIN PGP PRIVATE KEY BLOCK-----\n{pgp_body}\n"
        "-----END PGP PRIVATE KEY BLOCK-----"
    )
    truncated_pgp = f"-----BEGIN PGP PRIVATE KEY BLOCK-----\n{pgp_body}"

    for text in (
        pgp,
        truncated_pgp,
        escaped,
        f"failed with {escaped}",
        f"token={escaped}",
    ):
        cleaned = redact_secret_text(text)
        assert pgp_body not in cleaned
        assert "c2lnbmF0dXJlYnl0ZXM" not in cleaned
        assert "[REDACTED]" in cleaned


def test_outbound_notification_redacts_pem_and_nested_result() -> None:
    """Outbound Lark payloads (title/body and recovered result fields) are
    recursively redacted before the CLI command is constructed."""
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.c2lnbmF0dXJlYnl0ZXM"
    pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQSynthetic"
    pem = f"-----BEGIN RSA PRIVATE KEY-----\n{pem_body}\n-----END RSA PRIVATE KEY-----"
    notifier = LarkNotifier(chat_id="oc_test", extra_secrets=(SYNTHETIC_SECRET,))
    with patch(
        "subprocess.run",
        return_value=MagicMock(returncode=0, stdout="ok", stderr=""),
    ) as mock_run:
        notifier.send(
            Notification(
                event_id="f4",
                title=f"Recovery {jwt}",
                body=f"Diagnostics:\n{pem}\npassword={SYNTHETIC_SECRET}",
                chat_id="oc_test",
            )
        )
        notifier.notify_recovered(
            event_id="f4b",
            session_id="session_abc",
            job_id="qr_abc",
            result={
                "method": {"nested": [f"token={jwt}"]},
                "goal_status": f"active api_key={SYNTHETIC_SECRET}",
            },
        )
    for call in mock_run.call_args_list:
        sent_text = call.args[0][call.args[0].index("--text") + 1]
        assert SYNTHETIC_SECRET not in sent_text
        assert jwt not in sent_text
        assert pem_body not in sent_text
