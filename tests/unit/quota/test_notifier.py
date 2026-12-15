from unittest.mock import MagicMock, patch

from qaas.quota.notifier import LarkNotifier, Notification


class CapturingNotifier(LarkNotifier):
    """Capture the command that would be executed instead of running it."""

    def __init__(self, chat_id: str) -> None:
        super().__init__(chat_id)
        self.captured: list[list[str]] = []

    def send(self, notification: Notification) -> dict:
        content = self._redact(f"**{notification.title}**\n\n{notification.body}")
        self.captured.append(["lark-cli", "im", "+messages-send", content])
        return {"returncode": 0}


def test_redaction_strips_token_prefix() -> None:
    notifier = CapturingNotifier("oc_test")
    notifier.send(
        Notification(
            event_id="e1",
            title="Test",
            body="Authorization: Bearer eP9VjQbPRs5YEursecretvalue",
            chat_id="oc_test",
        )
    )
    content = notifier.captured[0][-1]
    assert "secretvalue" not in content
    assert "eP9V<redacted>" in content or "<redacted>" in content


def test_redaction_strips_bearer_literal() -> None:
    notifier = CapturingNotifier("oc_test")
    notifier.send(
        Notification(
            event_id="e1",
            title="Test",
            body="token=Bearer abc123def456",
            chat_id="oc_test",
        )
    )
    content = notifier.captured[0][-1]
    assert "abc123def456" not in content
    assert "<redacted>" in content


def test_notify_scheduled_captures_event() -> None:
    notifier = CapturingNotifier("oc_test")
    notifier.notify_scheduled(
        event_id="e2",
        session_id="session_abc",
        reset_at="2026-12-16T03:52:20+00:00",
        job_id="job_abc",
    )
    assert len(notifier.captured) == 1
    assert "resume scheduled" in notifier.captured[0][-1]


def test_notify_recovered_captures_event() -> None:
    notifier = CapturingNotifier("oc_test")
    notifier.notify_recovered(
        event_id="e3",
        session_id="session_abc",
        job_id="job_abc",
        result={"returncode": 0, "timed_out": False},
    )
    assert len(notifier.captured) == 1
    assert "resume executed" in notifier.captured[0][-1]


def test_notify_blocked_captures_event() -> None:
    notifier = CapturingNotifier("oc_test")
    notifier.notify_blocked(
        event_id="e4",
        session_id="session_abc",
        reason="no server available",
    )
    assert len(notifier.captured) == 1
    assert "blocked" in notifier.captured[0][-1]


def test_send_records_subprocess_result() -> None:
    notifier = LarkNotifier(chat_id="oc_test")
    with patch(
        "subprocess.run",
        return_value=MagicMock(returncode=0, stdout="ok", stderr=""),
    ) as mock_run:
        result = notifier.send(
            Notification(
                event_id="e5",
                title="Hello",
                body="World",
                chat_id="oc_test",
            )
        )
    assert result["returncode"] == 0
    assert mock_run.called


def test_send_records_error_on_subprocess_failure() -> None:
    notifier = LarkNotifier(chat_id="oc_test")
    with patch(
        "subprocess.run",
        side_effect=OSError("no such file"),
    ) as mock_run:
        result = notifier.send(
            Notification(
                event_id="e6",
                title="Hello",
                body="World",
                chat_id="oc_test",
            )
        )
    assert result["returncode"] == -1
    assert "no such file" in result["error"]
    assert mock_run.called
