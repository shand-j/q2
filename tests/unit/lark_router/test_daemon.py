"""Tests for router daemon dispatch, supervision, DLQ, and state recovery."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from conftest import DELIVERY_CHAT_ID, NOW_MS
from qaas.lark_router.config import (
    MAX_EVENT_LINE_BYTES,
    LarkRoutingConfig,
    RouterSettings,
)
from qaas.lark_router.correspondent import KimiCorrespondent, KimiCorrespondentError
from qaas.lark_router.daemon import (
    READY_MARKER,
    DispatchOutcome,
    LarkEventConsumer,
    MessageDispatcher,
    RouterDaemon,
)
from qaas.lark_router.messaging import LarkMessenger, LarkMessengerError
from qaas.lark_router.models import (
    LarkMessageEvent,
    OutboundMessage,
    Role,
    RoleSession,
    RouterState,
    utc_now,
)
from qaas.lark_router.state import StateStore

MakeEvent = Callable[..., LarkMessageEvent]


class FakeCorrespondent(KimiCorrespondent):
    def __init__(self, available: bool = False) -> None:
        self._available = available
        self.calls: list[tuple[Role, str]] = []

    def is_available(self) -> bool:
        return self._available

    def isolation_status(self) -> tuple[bool, str]:
        return self._available, "synthetic local mode"

    def ensure_session(self, session: RoleSession) -> RoleSession:
        if not session.session_id:
            session.session_id = "session_08d85db6-eac0-4c49-8d58-2dc3d3983b72"
        return session

    def ask(self, session: RoleSession, question: str) -> str:
        self.calls.append((session.role, question))
        return f"answer for {session.role.value}"


class FakeMessenger(LarkMessenger):
    def __init__(self) -> None:
        self.sent: list[OutboundMessage] = []

    def send(self, message: OutboundMessage) -> dict[str, Any]:
        self.sent.append(message)
        return {"ok": True}


class ScriptedMessenger(LarkMessenger):
    def __init__(self, failures: list[LarkMessengerError]) -> None:
        self.failures = list(failures)
        self.attempts = 0
        self.sent: list[OutboundMessage] = []

    def send(self, message: OutboundMessage) -> dict[str, Any]:
        self.attempts += 1
        if self.failures:
            raise self.failures.pop(0)
        self.sent.append(message)
        return {"ok": True}


def _make_dispatcher(
    settings: RouterSettings,
    config: LarkRoutingConfig,
    correspondent: KimiCorrespondent | None = None,
    messenger: LarkMessenger | None = None,
    state: RouterState | None = None,
) -> tuple[MessageDispatcher, StateStore, FakeMessenger | LarkMessenger]:
    store = StateStore(settings.state_dir)
    initial = state or store.load()
    msg = messenger or FakeMessenger()
    dispatcher = MessageDispatcher(
        settings,
        config,
        initial,
        store,
        correspondent or FakeCorrespondent(),
        msg,
    )
    return dispatcher, store, msg


def test_seen_persisted_only_after_send_succeeds(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    messenger = ScriptedMessenger([LarkMessengerError("network blip", transient=True)])
    dispatcher, store, _ = _make_dispatcher(settings, config, messenger=messenger)
    event = make_event(message_id="om_retry", content="TL: status")

    first = dispatcher.process(event)
    assert first == DispatchOutcome.RETRY
    assert "om_retry" not in store.load().seen_message_ids
    assert dispatcher._is_in_flight("om_retry") is False

    second = dispatcher.process(event)
    assert second == DispatchOutcome.SENT
    assert "om_retry" in store.load().seen_message_ids
    assert dispatcher._is_in_flight("om_retry") is False

    third = dispatcher.process(event)
    assert third == DispatchOutcome.IGNORED
    assert messenger.attempts == 2


def test_old_handle_alone_does_not_persist_seen(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    dispatcher, store, _ = _make_dispatcher(settings, config)
    replies = dispatcher.handle(make_event(message_id="om_handle"))
    assert len(replies) == 1
    assert store.load().seen_message_ids == []
    dispatcher._release_in_flight("om_handle")


def test_crash_between_send_and_seen_persist_allows_redelivery_after_restart(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    """Simulate a daemon crash after the reply is sent but before the seen mark
    is persisted: the on-disk state must allow redelivery after restart."""
    dispatcher, store, msg = _make_dispatcher(settings, config)
    event = make_event(message_id="om_crash", content="TL: status")

    with (
        patch.object(store, "save", side_effect=OSError("simulated crash")),
        pytest.raises(OSError, match="simulated crash"),
    ):
        dispatcher.process(event)

    assert "om_crash" not in store.load().seen_message_ids
    first_send_key = msg.sent[0].idempotency_key  # type: ignore[attr-defined]

    recovered, _, recovered_msg = _make_dispatcher(settings, config)
    assert recovered.process(event) == DispatchOutcome.SENT
    assert "om_crash" in store.load().seen_message_ids
    resent_key = recovered_msg.sent[0].idempotency_key  # type: ignore[attr-defined]
    assert resent_key == first_send_key


def test_partial_multi_role_send_failure_recovers_with_stable_idempotency_keys(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    """First reply of a BOTH: route sends, the second fails mid-processing.
    Redelivery must not mark the message seen early and must reuse the same
    per-role idempotency keys so retries cannot double-post."""

    class FailSecondSend(LarkMessenger):
        def __init__(self) -> None:
            self.attempts = 0
            self.calls: list[OutboundMessage] = []

        def send(self, message: OutboundMessage) -> dict[str, Any]:
            self.attempts += 1
            self.calls.append(message)
            if self.attempts == 2:
                raise LarkMessengerError("flaky", transient=True)
            return {"ok": True}

    correspondent = FakeCorrespondent(available=True)
    messenger = FailSecondSend()
    dispatcher, store, _ = _make_dispatcher(
        settings, config, correspondent=correspondent, messenger=messenger
    )
    event = make_event(message_id="om_both", content="BOTH: status")

    assert dispatcher.process(event) == DispatchOutcome.RETRY
    assert "om_both" not in store.load().seen_message_ids
    assert messenger.attempts == 2

    assert dispatcher.process(event) == DispatchOutcome.SENT
    assert "om_both" in store.load().seen_message_ids
    assert messenger.attempts == 4
    keys = [m.idempotency_key for m in messenger.calls]
    assert keys[0] == keys[2]
    assert keys[1] == keys[3]
    assert keys[0] != keys[1]
    assert len(correspondent.calls) == 4

    assert dispatcher.process(event) == DispatchOutcome.IGNORED


def test_permanent_send_failure_routes_to_bounded_dlq(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    bounded = settings.model_copy(update={"max_dead_letters": 2})
    messenger = ScriptedMessenger(
        [LarkMessengerError("unknown flag /root/x", transient=False)]
    )
    dispatcher, store, _ = _make_dispatcher(bounded, config, messenger=messenger)
    outcome = dispatcher.process(make_event(message_id="om_poison"))
    assert outcome == DispatchOutcome.DEAD_LETTERED
    state = store.load()
    assert "om_poison" in state.seen_message_ids
    assert len(state.dead_letters) == 1
    assert state.dead_letters[0].error_class == "LarkMessengerError"
    assert "/root" not in state.dead_letters[0].error_class

    for idx in range(3):
        perm = ScriptedMessenger([LarkMessengerError("bad", transient=False)])
        d, _, _ = _make_dispatcher(bounded, config, messenger=perm, state=state)
        d.process(make_event(message_id=f"om_p{idx}"))
        state = d.state
    assert len(state.dead_letters) == 2


def test_transient_retries_exhaust_to_dlq(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    limited = settings.model_copy(update={"max_delivery_attempts": 2})
    messenger = ScriptedMessenger(
        [
            LarkMessengerError("timeout 1", transient=True),
            LarkMessengerError("timeout 2", transient=True),
        ]
    )
    dispatcher, store, _ = _make_dispatcher(limited, config, messenger=messenger)
    event = make_event(message_id="om_exhaust")
    assert dispatcher.process(event) == DispatchOutcome.RETRY
    assert dispatcher.process(event) == DispatchOutcome.DEAD_LETTERED
    state = store.load()
    assert len(state.dead_letters) == 1
    assert state.dead_letters[0].attempts == 2


def test_poison_correspondent_error_sends_generic_notice_with_ref(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    class PoisonCorrespondent(FakeCorrespondent):
        def __init__(self) -> None:
            super().__init__(available=True)

        def ask(self, session: RoleSession, question: str) -> str:
            raise KimiCorrespondentError(
                "Kimi exited 1: /root/.kimi-code/config.toml "
                "token=ghp_abcdefghijklmnop",
                transient=False,
            )

    dispatcher, store, msg = _make_dispatcher(
        settings, config, correspondent=PoisonCorrespondent()
    )
    outcome = dispatcher.process(make_event(message_id="om_poison_llm"))
    assert outcome == DispatchOutcome.DEAD_LETTERED
    assert len(msg.sent) == 1  # type: ignore[attr-defined]
    body = msg.sent[0].text  # type: ignore[attr-defined]
    assert "ref:" in body
    assert "Unable to complete this request" in body
    for leaked in ("/root", "ghp_", "Kimi exited", "config.toml"):
        assert leaked not in body
    assert len(store.load().dead_letters) == 1


def test_kimi_exit_1_classification_controls_dispatcher_retry_budget(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    import subprocess

    limited = settings.model_copy(
        update={"max_delivery_attempts": 2, "correspondent_mode": "isolated"}
    )

    def _run_with_stderr(stderr: str) -> Any:
        return patch(
            "qaas.lark_router.correspondent.subprocess.run",
            return_value=subprocess.CompletedProcess([], 1, stdout="", stderr=stderr),
        )

    transient_state = RouterState(
        updated_at=utc_now(),
        sessions={
            Role.TECHNICAL_LEAD.value: RoleSession(
                role=Role.TECHNICAL_LEAD,
                session_id="session_08d85db6-eac0-4c49-8d58-2dc3d3983b72",
                created_at=utc_now(),
            )
        },
    )
    transient_corr = KimiCorrespondent(limited, isolation_probe=lambda _s: (True, "ok"))
    dispatcher, store, _ = _make_dispatcher(
        limited, config, correspondent=transient_corr, state=transient_state
    )
    event = make_event(message_id="om_kimi_429", content="TL: status")
    with _run_with_stderr("Error: 429 Too Many Requests"):
        assert dispatcher.process(event) == DispatchOutcome.RETRY
        assert store.load().dead_letters == []
        assert dispatcher.process(event) == DispatchOutcome.DEAD_LETTERED
    assert store.load().dead_letters[0].attempts == 2

    permanent_state = RouterState(
        updated_at=utc_now(),
        sessions={
            Role.TECHNICAL_LEAD.value: RoleSession(
                role=Role.TECHNICAL_LEAD,
                session_id="session_08d85db6-eac0-4c49-8d58-2dc3d3983b72",
                created_at=utc_now(),
            )
        },
    )
    permanent_corr = KimiCorrespondent(limited, isolation_probe=lambda _s: (True, "ok"))
    dispatcher, store, _ = _make_dispatcher(
        limited, config, correspondent=permanent_corr, state=permanent_state
    )
    event = make_event(message_id="om_kimi_usage", content="TL: status")
    with _run_with_stderr("error: unknown option '--bogus'"):
        assert dispatcher.process(event) == DispatchOutcome.DEAD_LETTERED
    assert store.load().dead_letters[0].attempts == 1


def test_action_denied_never_invokes_llm_and_marks_seen_after_reply(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    correspondent = FakeCorrespondent(available=True)
    dispatcher, store, msg = _make_dispatcher(
        settings, config, correspondent=correspondent
    )
    for idx, text in enumerate(
        [
            "TL: approve plan digest deadbeef and merge PR #23",
            "DM: deploy to Railway",
            "approve " + "a" * 64,
        ]
    ):
        outcome = dispatcher.process(
            make_event(message_id=f"om_deny_{idx}", content=text)
        )
        assert outcome == DispatchOutcome.SENT
    assert correspondent.calls == []
    assert len(msg.sent) == 3  # type: ignore[attr-defined]
    assert all("gated" in m.text or "not accepted" in m.text for m in msg.sent)  # type: ignore[attr-defined]
    assert len(store.load().seen_message_ids) == 3


def test_unregistered_p2p_reply_target_skips_correspondent_before_dlq(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    correspondent = FakeCorrespondent(available=True)
    dispatcher, store, msg = _make_dispatcher(
        settings, config, correspondent=correspondent
    )
    event = make_event(
        message_id="om_p2p_undeclared",
        chat_type="p2p",
        chat_id="oc_" + "8" * 32,
        content="TL: status",
    )
    outcome = dispatcher.process(event)
    assert outcome == DispatchOutcome.DEAD_LETTERED
    assert correspondent.calls == []
    assert len(msg.sent) == 1  # type: ignore[attr-defined]
    assert "Unable to complete" in msg.sent[0].text  # type: ignore[attr-defined]
    state = store.load()
    assert state.dead_letters[0].error_class == "LarkMessengerError"
    assert "om_p2p_undeclared" in state.seen_message_ids


def test_unregistered_p2p_reply_target_spawns_no_lark_cli_subprocess(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    correspondent = FakeCorrespondent(available=True)
    real_messenger = LarkMessenger(settings, config)
    dispatcher, store, _ = _make_dispatcher(
        settings, config, correspondent=correspondent, messenger=real_messenger
    )
    event = make_event(
        message_id="om_p2p_no_cli",
        chat_type="p2p",
        chat_id="oc_" + "8" * 32,
        content="TL: status",
    )
    with patch("qaas.lark_router.messaging.subprocess.run") as run:
        outcome = dispatcher.process(event)
    assert outcome == DispatchOutcome.DEAD_LETTERED
    assert correspondent.calls == []
    run.assert_not_called()
    assert len(store.load().dead_letters) == 1


def test_registered_p2p_reply_target_invokes_correspondent(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    p2p_chat_id = "oc_" + "8" * 32
    p2p_config = config.model_copy(
        update={"cto": config.cto.model_copy(update={"p2p_chat_id": p2p_chat_id})}
    )
    correspondent = FakeCorrespondent(available=True)
    dispatcher, store, msg = _make_dispatcher(
        settings, p2p_config, correspondent=correspondent
    )
    event = make_event(
        message_id="om_p2p_registered",
        chat_type="p2p",
        chat_id=p2p_chat_id,
        content="TL: status",
    )
    outcome = dispatcher.process(event)
    assert outcome == DispatchOutcome.SENT
    assert len(correspondent.calls) == 1
    assert msg.sent[0].chat_id == p2p_chat_id  # type: ignore[attr-defined]
    assert "om_p2p_registered" in store.load().seen_message_ids


def test_malformed_reply_message_id_skips_correspondent(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    correspondent = FakeCorrespondent(available=True)
    dispatcher, store, _ = _make_dispatcher(
        settings, config, correspondent=correspondent
    )
    event = make_event(message_id="om_bad; id", content="TL: status")
    outcome = dispatcher.process(event)
    assert outcome == DispatchOutcome.DEAD_LETTERED
    assert correspondent.calls == []
    assert store.load().dead_letters[0].error_class == "LarkMessengerError"


def test_fail_closed_local_status_when_isolation_unavailable(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    auto = settings.model_copy(update={"correspondent_mode": "auto"})
    correspondent = KimiCorrespondent(
        auto, isolation_probe=lambda _s: (False, "no model credentials")
    )
    dispatcher, store, msg = _make_dispatcher(auto, config, correspondent=correspondent)
    outcome = dispatcher.process(
        make_event(message_id="om_local", content="TL: status")
    )
    assert outcome == DispatchOutcome.SENT
    assert "Deterministic local status" in msg.sent[0].text  # type: ignore[attr-defined]
    assert "no model credentials" in msg.sent[0].text  # type: ignore[attr-defined]
    assert "om_local" in store.load().seen_message_ids


def test_unsupported_content_recorded_as_terminal_ignore(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    dispatcher, store, msg = _make_dispatcher(settings, config)
    outcome = dispatcher.process(
        make_event(message_id="om_card", message_type="interactive", content="{}")
    )
    assert outcome == DispatchOutcome.IGNORED
    assert msg.sent == []  # type: ignore[attr-defined]
    assert "om_card" in store.load().seen_message_ids


def test_dispatch_recovers_state(
    settings: RouterSettings, config: LarkRoutingConfig, make_event: MakeEvent
) -> None:
    store = StateStore(settings.state_dir)
    store.save(RouterState(updated_at=utc_now(), seen_message_ids=["om_old"]))
    dispatcher, store, _ = _make_dispatcher(settings, config)
    outcome = dispatcher.process(make_event(message_id="om_new", content="TL: status"))
    assert outcome == DispatchOutcome.SENT
    reloaded = store.load()
    assert "om_new" in reloaded.seen_message_ids
    assert "om_old" in reloaded.seen_message_ids


class FakeConsumer:
    def __init__(self, on_iter: Callable[[int], Callable[[], LarkMessageEvent | None]]):
        self.starts = 0
        self.stops = 0
        self._on_iter = on_iter

    def start(self) -> None:
        self.starts += 1

    def stop(self) -> None:
        self.stops += 1

    def iter_events(self) -> Callable[[], LarkMessageEvent | None]:
        return self._on_iter(self.starts)


def _build_daemon(
    settings: RouterSettings, config: LarkRoutingConfig, tmp_path: Path
) -> RouterDaemon:
    routing_file = tmp_path / "routing.json"
    routing_file.write_text(config.model_dump_json(), encoding="utf-8")
    daemon_settings = settings.model_copy(
        update={
            "routing_config_path": routing_file,
            "consumer_restart_backoff_seconds": 1,
            "consumer_stable_reset_seconds": 3600,
        }
    )
    daemon = RouterDaemon(daemon_settings)
    daemon.messenger = FakeMessenger()
    daemon.correspondent = FakeCorrespondent()
    daemon.dispatcher.correspondent = daemon.correspondent
    daemon.dispatcher.messenger = daemon.messenger
    return daemon


def test_consumer_eof_restarts_instead_of_exiting(
    settings: RouterSettings, config: LarkRoutingConfig, tmp_path: Path
) -> None:
    daemon = _build_daemon(settings, config, tmp_path)

    def on_iter(starts: int) -> Callable[[], LarkMessageEvent | None]:
        if starts >= 3:
            daemon.stop()
        return lambda: None

    consumer = FakeConsumer(on_iter)
    daemon._consumer = consumer  # type: ignore[assignment]
    with patch.object(daemon._stop_event, "wait", return_value=False):
        daemon.run()
    assert consumer.starts == 3
    assert consumer.stops >= 3


def test_ready_marker_does_not_reset_crash_loop_count(
    settings: RouterSettings, config: LarkRoutingConfig, tmp_path: Path
) -> None:
    daemon = _build_daemon(settings, config, tmp_path)
    limited = daemon.settings.model_copy(update={"consumer_max_restarts": 3})
    daemon.settings = limited

    def on_iter(_starts: int) -> Callable[[], LarkMessageEvent | None]:
        raise RuntimeError("crash after ready")

    consumer = FakeConsumer(on_iter)
    daemon._consumer = consumer  # type: ignore[assignment]
    with patch.object(daemon._stop_event, "wait", return_value=False):
        daemon.run()
    assert consumer.starts == 4
    assert daemon._restart_count == 4


def test_stable_run_resets_restart_count(
    settings: RouterSettings, config: LarkRoutingConfig, tmp_path: Path
) -> None:
    daemon = _build_daemon(settings, config, tmp_path)
    ticks = iter([0.0, 0.0, 1000.0, 5000.0, 5000.0])

    def on_iter(starts: int) -> Callable[[], LarkMessageEvent | None]:
        if starts >= 3:
            daemon.stop()
        return lambda: None

    consumer = FakeConsumer(on_iter)
    daemon._consumer = consumer  # type: ignore[assignment]
    with (
        patch(
            "qaas.lark_router.daemon.time.monotonic", side_effect=lambda: next(ticks)
        ),
        patch.object(daemon._stop_event, "wait", return_value=False),
    ):
        daemon.run()
    assert consumer.starts == 3
    assert daemon._restart_count == 0


def test_queue_worker_loop_serializes_replies(
    settings: RouterSettings,
    config: LarkRoutingConfig,
    tmp_path: Path,
    make_event: MakeEvent,
) -> None:
    daemon = _build_daemon(settings, config, tmp_path)
    active = 0
    max_active = 0
    completed: list[str] = []
    lock = threading.Lock()
    all_done = threading.Event()

    class SlowMessenger(LarkMessenger):
        def __init__(self) -> None:
            pass

        def send(self, message: OutboundMessage) -> dict[str, Any]:
            nonlocal active, max_active
            with lock:
                active += 1
                max_active = max(max_active, active)
            time.sleep(0.01)
            with lock:
                completed.append(message.reply_to_message_id or "")
                active -= 1
                if len(completed) == 6:
                    all_done.set()
            return {"ok": True}

    slow = SlowMessenger()
    daemon.messenger = slow
    daemon.dispatcher.messenger = slow

    events = [make_event(message_id=f"om_q{i}", content="TL: status") for i in range(6)]
    index = 0

    def on_iter(_starts: int) -> Callable[[], LarkMessageEvent | None]:
        def _next() -> LarkMessageEvent | None:
            nonlocal index
            if index < len(events):
                event = events[index]
                index += 1
                return event
            all_done.wait(timeout=5)
            daemon.stop()
            return None

        return _next

    daemon._consumer = FakeConsumer(on_iter)  # type: ignore[assignment]
    with patch.object(daemon._stop_event, "wait", return_value=False):
        daemon.run()

    assert max_active == 1
    assert completed == [f"om_q{i}" for i in range(6)]
    assert len(daemon.state.seen_message_ids) == 6


def test_transient_failure_requeued_by_worker(
    settings: RouterSettings,
    config: LarkRoutingConfig,
    tmp_path: Path,
    make_event: MakeEvent,
) -> None:
    daemon = _build_daemon(settings, config, tmp_path)
    messenger = ScriptedMessenger([LarkMessengerError("flaky", transient=True)])
    daemon.dispatcher.messenger = messenger
    delivered = threading.Event()

    class NotifyingMessenger(LarkMessenger):
        def __init__(self) -> None:
            pass

        def send(self, message: OutboundMessage) -> dict[str, Any]:
            result = messenger.send(message)
            delivered.set()
            return result

    daemon.dispatcher.messenger = NotifyingMessenger()
    sent_once = False

    def on_iter(_starts: int) -> Callable[[], LarkMessageEvent | None]:
        def _next() -> LarkMessageEvent | None:
            nonlocal sent_once
            if not sent_once:
                sent_once = True
                return make_event(message_id="om_requeue", content="TL: status")
            delivered.wait(timeout=5)
            daemon.stop()
            return None

        return _next

    daemon._consumer = FakeConsumer(on_iter)  # type: ignore[assignment]
    with (
        patch("qaas.lark_router.daemon.threading.Timer") as timer_cls,
        patch.object(daemon._stop_event, "wait", return_value=False),
    ):

        def _run_timer_inline(
            delay: float, target: Any, args: tuple[Any, ...]
        ) -> MagicMock:
            mock_timer = MagicMock()
            target(*args[:1], mock_timer)
            return mock_timer

        timer_cls.side_effect = _run_timer_inline
        daemon.run()

    assert messenger.attempts == 2
    assert "om_requeue" in daemon.state.seen_message_ids


def test_consumer_iter_events_handles_malformed_and_eof(
    settings: RouterSettings,
) -> None:
    consumer = LarkEventConsumer(settings)
    valid = {
        "chat_id": DELIVERY_CHAT_ID,
        "chat_type": "group",
        "content": "TL: status",
        "message_id": "om_1",
        "message_type": "text",
        "sender_id": "ou_" + "1" * 32,
        "sender_type": "user",
    }
    stream = io.StringIO(
        "\n".join(["", "{bad json", '{"chat_id": 1}', json.dumps(valid), ""])
    )
    consumer.proc = MagicMock()
    consumer.proc.stdout = stream
    next_event = consumer.iter_events()
    event = next_event()
    assert event is not None
    assert event.message_id == "om_1"
    assert next_event() is None


def _valid_event_payload(message_id: str = "om_after_poison") -> dict[str, object]:
    return {
        "chat_id": DELIVERY_CHAT_ID,
        "chat_type": "group",
        "content": "TL: status",
        "message_id": message_id,
        "message_type": "text",
        "sender_id": "ou_" + "1" * 32,
        "sender_type": "user",
        "create_time": NOW_MS,
        "timestamp": NOW_MS,
    }


@pytest.mark.parametrize(
    "poison",
    [
        "[" * 2000 + "]" * 2000,
        '{"a":' * 2000 + "1" + "}" * 2000,
    ],
)
def test_consumer_iter_events_survives_deeply_nested_json(
    settings: RouterSettings, poison: str
) -> None:
    consumer = LarkEventConsumer(settings)
    valid = _valid_event_payload()
    stream = io.StringIO(f"{poison}\n{json.dumps(valid)}\n")
    consumer.proc = MagicMock()
    consumer.proc.stdout = stream
    next_event = consumer.iter_events()
    event = next_event()
    assert event is not None
    assert event.message_id == "om_after_poison"
    assert next_event() is None


def test_default_max_event_line_bytes_is_one_mib(settings: RouterSettings) -> None:
    assert MAX_EVENT_LINE_BYTES == 1024 * 1024
    assert settings.max_event_line_bytes == MAX_EVENT_LINE_BYTES
    consumer = LarkEventConsumer(settings)
    valid = _valid_event_payload("om_at_limit")
    padded = json.dumps(valid)
    padding_len = MAX_EVENT_LINE_BYTES - len(padded) - 1
    assert padding_len > 0
    line_at_limit = padded[:-1] + ',"pad":"' + ("x" * (padding_len - 8)) + '"}\n'
    assert len(line_at_limit.rstrip("\n").encode("utf-8")) == MAX_EVENT_LINE_BYTES
    oversized_line = " " * (MAX_EVENT_LINE_BYTES + 1) + "\n"
    stream = io.StringIO(f"{oversized_line}{line_at_limit}\n")
    consumer.proc = MagicMock()
    consumer.proc.stdout = stream
    next_event = consumer.iter_events()
    event = next_event()
    assert event is not None
    assert event.message_id == "om_at_limit"
    assert next_event() is None


def test_consumer_iter_events_drops_oversized_line_and_drains_remainder(
    settings: RouterSettings,
) -> None:
    limited = settings.model_copy(update={"max_event_line_bytes": 512})
    consumer = LarkEventConsumer(limited)
    valid = _valid_event_payload("om_after_oversized")
    oversized_no_newline_yet = "{" + '"x":"' + ("y" * 5000)
    multibyte_oversized = json.dumps(
        {**_valid_event_payload("om_multibyte"), "content": "é" * 300},
        ensure_ascii=False,
    )
    stream = io.StringIO(
        f"{oversized_no_newline_yet}\n{multibyte_oversized}\n{json.dumps(valid)}\n"
    )
    consumer.proc = MagicMock()
    consumer.proc.stdout = stream
    next_event = consumer.iter_events()
    event = next_event()
    assert event is not None
    assert event.message_id == "om_after_oversized"
    assert next_event() is None


def test_daemon_consume_loop_skips_poison_lines_without_restart(
    settings: RouterSettings, config: LarkRoutingConfig, tmp_path: Path
) -> None:
    daemon = _build_daemon(settings, config, tmp_path)
    valid = _valid_event_payload("om_survives")
    poison = "[" * 2000 + "]" * 2000
    oversized = "x" * (MAX_EVENT_LINE_BYTES + 10)
    consumer = LarkEventConsumer(daemon.settings)
    consumer.proc = MagicMock()
    consumer.proc.stdout = io.StringIO(f"{poison}\n{oversized}\n{json.dumps(valid)}\n")

    next_event = consumer.iter_events()
    delivered = threading.Event()

    class InlineConsumer:
        def start(self) -> None:
            pass

        def stop(self) -> None:
            pass

        def iter_events(self) -> Callable[[], LarkMessageEvent | None]:
            def _next() -> LarkMessageEvent | None:
                event = next_event()
                if event is None:
                    delivered.wait(timeout=5)
                    daemon.stop()
                return event

            return _next

    daemon._consumer = InlineConsumer()  # type: ignore[assignment]
    original_send = daemon.messenger.send

    def _send_and_signal(message: OutboundMessage) -> dict[str, Any]:
        result = original_send(message)
        delivered.set()
        return result

    daemon.messenger.send = _send_and_signal  # type: ignore[method-assign]
    daemon.dispatcher.messenger = daemon.messenger
    with patch.object(daemon._stop_event, "wait", return_value=False):
        daemon.run()

    assert delivered.is_set()
    assert daemon._restart_count == 0
    assert "om_survives" in daemon.state.seen_message_ids


def test_consumer_stop_kills_entire_process_group(
    settings: RouterSettings, tmp_path: Path
) -> None:
    """Real subprocess tree test: shim child + native grandchild both terminated."""
    pid_file = tmp_path / "pids.json"
    child_script = tmp_path / "fake_consumer.py"
    child_script.write_text(
        "import json, os, subprocess, sys, time\n"
        "grandchild = subprocess.Popen(\n"
        "    [sys.executable, '-c', 'import time; time.sleep(60)']\n"
        ")\n"
        f"pids = {{'child': os.getpid(), 'grandchild': grandchild.pid}}\n"
        f"open({str(pid_file)!r}, 'w').write(json.dumps(pids))\n"
        f"print({READY_MARKER!r}, file=sys.stderr, flush=True)\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )
    wrapper = tmp_path / "lark-cli-wrapper"
    wrapper.write_text(
        f"#!/bin/sh\nexec {sys.executable} {child_script}\n", encoding="utf-8"
    )
    wrapper.chmod(0o700)
    consumer_settings = settings.model_copy(
        update={"lark_cli_bin": wrapper, "consumer_ready_timeout_seconds": 10}
    )
    consumer = LarkEventConsumer(consumer_settings)
    consumer.start()
    pids = json.loads(pid_file.read_text(encoding="utf-8"))
    child_pid = pids["child"]
    grandchild_pid = pids["grandchild"]
    assert os.getpgid(child_pid) == child_pid

    consumer.stop()
    for pid in (child_pid, grandchild_pid):
        _wait_until_reaped(pid)


def _wait_until_reaped(pid: int, timeout: float = 10.0) -> None:
    """Poll until the PID disappears or is reaped as a zombie by PID 1."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        with contextlib.suppress(OSError):
            stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
            if stat.rpartition(")")[2].split()[0] == "Z":
                return
        time.sleep(0.05)
    pytest.fail(f"process {pid} was not terminated within {timeout}s")


def test_consumer_ready_timeout_stops_process(settings: RouterSettings) -> None:
    short = settings.model_copy(update={"consumer_ready_timeout_seconds": 1})
    consumer = LarkEventConsumer(short)
    fake_proc = MagicMock()
    fake_proc.poll.return_value = None
    fake_proc.pid = 99999999
    fake_proc.stderr = io.StringIO("")
    with (
        patch("qaas.lark_router.daemon.subprocess.Popen", return_value=fake_proc),
        pytest.raises(RuntimeError, match="ready marker"),
    ):
        consumer.start()
    fake_proc.wait.assert_called()


def test_start_when_already_running_is_noop(settings: RouterSettings) -> None:
    consumer = LarkEventConsumer(settings)
    proc = MagicMock()
    proc.poll.return_value = None
    consumer.proc = proc
    with patch("qaas.lark_router.daemon.subprocess.Popen") as popen:
        consumer.start()
        popen.assert_not_called()
