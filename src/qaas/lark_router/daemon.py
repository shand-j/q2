"""Lark event consumer daemon and message dispatch loop."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import threading
from collections.abc import Callable
from queue import Empty, Full, Queue
from typing import Any

from qaas.lark_router.config import (
    LarkRoutingConfig,
    RouterSettings,
    load_routing_config,
)
from qaas.lark_router.correspondent import KimiCorrespondent, KimiCorrespondentError
from qaas.lark_router.messaging import LarkMessenger, LarkMessengerError
from qaas.lark_router.models import (
    LarkMessageEvent,
    OutboundMessage,
    Role,
    RouteDecision,
    RouterState,
)
from qaas.lark_router.security import MessageRouterSecurity, ReplayChecker
from qaas.lark_router.state import StateStore

logger = logging.getLogger(__name__)

READY_MARKER = "[event] ready event_key=im.message.receive_v1"


class LarkEventConsumer:
    """Manage the lark-cli event consume subprocess."""

    def __init__(self, settings: RouterSettings) -> None:
        self.settings = settings
        self.proc: subprocess.Popen[str] | None = None
        self._lock = threading.Lock()
        self._ready = threading.Event()

    def start(self) -> None:
        """Start the consumer subprocess and wait for the ready marker."""
        with self._lock:
            if self.proc is not None:
                return
            argv = [
                str(self.settings.lark_cli_bin),
                "event",
                "consume",
                "im.message.receive_v1",
                "--as",
                "bot",
            ]
            logger.info("Starting lark-cli event consumer: %s", " ".join(argv))
            self.proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                stdin=subprocess.DEVNULL,
            )
            self._ready.clear()

        stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
        stderr_thread.start()

        if not self._ready.wait(timeout=30):
            self.stop()
            msg = "lark-cli consumer did not emit ready marker within 30s"
            raise RuntimeError(msg)
        logger.info("lark-cli event consumer ready")

    def _drain_stderr(self) -> None:
        """Watch stderr for the ready marker and log diagnostics."""
        if self.proc is None or self.proc.stderr is None:
            return
        for line in self.proc.stderr:
            line = line.rstrip()
            if READY_MARKER in line:
                self._ready.set()
            logger.debug("lark-cli stderr: %s", line)
        logger.info("lark-cli stderr stream ended")

    def stop(self) -> None:
        """Signal the consumer to exit gracefully."""
        with self._lock:
            proc = self.proc
            self.proc = None
        if proc is None:
            return
        if proc.poll() is None:
            logger.info("Sending SIGTERM to lark-cli consumer pid=%s", proc.pid)
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                logger.warning("Killing lark-cli consumer pid=%s", proc.pid)
                proc.kill()
                proc.wait()
        logger.info("lark-cli consumer stopped")

    def iter_events(self) -> Callable[[], LarkMessageEvent | None]:
        """Return a generator-like callable yielding parsed events."""
        if self.proc is None or self.proc.stdout is None:
            raise RuntimeError("consumer not started")
        stdout = self.proc.stdout

        def _next() -> LarkMessageEvent | None:
            while self.proc is not None:
                line = stdout.readline()
                if not line:
                    return None
                line = line.strip()
                if not line:
                    continue
                try:
                    data: Any = json.loads(line)
                    return LarkMessageEvent.model_validate(data)
                except (json.JSONDecodeError, Exception) as exc:
                    logger.warning("Malformed event line dropped: %s", exc)
            return None

        return _next


class MessageDispatcher:
    """Route allowed messages to role correspondents and send replies."""

    def __init__(
        self,
        settings: RouterSettings,
        config: LarkRoutingConfig,
        state: RouterState,
        store: StateStore,
        correspondent: KimiCorrespondent,
        messenger: LarkMessenger,
    ) -> None:
        self.settings = settings
        self.config = config
        self.state = state
        self.store = store
        self.correspondent = correspondent
        self.messenger = messenger
        self.replay = ReplayChecker(
            state.seen_message_ids, settings.dedupe_history_size
        )
        self.security = MessageRouterSecurity(
            config, set(state.seen_message_ids), settings.max_message_content_length
        )

    def handle(self, event: LarkMessageEvent) -> list[OutboundMessage]:
        """Process one event and return any outbound replies."""
        decision = self.security.evaluate(event)
        logger.info(
            "Event %s from %s in %s: %s",
            event.message_id,
            event.sender_id,
            event.chat_id,
            decision.reason,
        )
        if not decision.allowed:
            return []

        if not self.replay.record(event.message_id):
            logger.info("Replay detected for %s after security pass", event.message_id)
            return []

        self.security.update_seen(event.message_id)
        self.state.seen_message_ids = self.replay.snapshot()

        route = decision.route
        if route is None:
            return []

        if route.is_approval_request:
            return self._handle_approval(event, route)

        replies: list[OutboundMessage] = []
        for role in route.roles:
            try:
                text = self._ask_role(role, route.body, event)
            except KimiCorrespondentError as exc:
                logger.exception("Correspondent failed for role %s", role)
                text = f"[correspondent error: {exc}]"
            replies.append(
                OutboundMessage(
                    chat_id=event.chat_id,
                    text=f"[{role.value}] {text}",
                    reply_to_message_id=event.message_id,
                )
            )
        return replies

    def _ask_role(self, role: Role, body: str, event: LarkMessageEvent) -> str:
        from qaas.lark_router.state import StateStore  # local to avoid cycle

        store = StateStore(self.settings.state_dir)
        session = store.get_or_create_session(self.state, role)
        session = self.correspondent.ensure_session(session)
        self.state.sessions[role.value] = session

        context = (
            f"Incoming Lark message from CTO in chat {event.chat_id}\n"
            f"Message ID: {event.message_id}\n"
            f"Request: {body}"
        )
        answer = self.correspondent.ask(session, context)
        self.store.save(self.state)
        return answer

    def _handle_approval(
        self, event: LarkMessageEvent, route: RouteDecision
    ) -> list[OutboundMessage]:
        digest = route.approval_digest or ""
        text = (
            "Approval requests are not accepted via Lark. "
            "Please open a GitHub PR and request review with the exact change digest. "
            f"Referenced digest: {digest[:16]}..."
        )
        return [
            OutboundMessage(
                chat_id=event.chat_id,
                text=text,
                reply_to_message_id=event.message_id,
            )
        ]

    def save_state(self) -> None:
        """Persist current deduplication and session state."""
        self.store.save(self.state)


class RouterDaemon:
    """Supervised daemon consuming Lark events and dispatching to correspondents."""

    def __init__(self, settings: RouterSettings | None = None) -> None:
        self.settings = settings or RouterSettings()
        self.config = load_routing_config(self.settings.routing_config_path)
        self.store = StateStore(self.settings.state_dir)
        self.state = self.store.load()
        self.correspondent = KimiCorrespondent(self.settings)
        self.messenger = LarkMessenger(self.settings)
        self.dispatcher = MessageDispatcher(
            self.settings,
            self.config,
            self.state,
            self.store,
            self.correspondent,
            self.messenger,
        )
        self._consumer = LarkEventConsumer(self.settings)
        self._queue: Queue[LarkMessageEvent] = Queue(
            maxsize=self.settings.max_queue_depth
        )
        self._stop_event = threading.Event()
        self._restart_count = 0

    def run(self) -> None:
        """Run the daemon until stopped."""
        logger.info("Lark router daemon starting")
        self.store.save(self.state)

        while not self._stop_event.is_set():
            try:
                self._consumer.start()
                self._restart_count = 0
                self._consume_loop()
            except Exception:
                logger.exception("Consumer loop failed")
                self._consumer.stop()
                self._restart_count += 1
                if self._restart_count > self.settings.consumer_max_restarts:
                    logger.error("Max consumer restarts exceeded; shutting down")
                    break
                backoff = min(
                    self.settings.consumer_restart_backoff_seconds
                    * self._restart_count,
                    60,
                )
                logger.info("Restarting consumer in %ss", backoff)
                self._stop_event.wait(backoff)

        self.stop()
        logger.info("Lark router daemon stopped")

    def _consume_loop(self) -> None:
        """Read events and dispatch them with bounded concurrency."""
        next_event = self._consumer.iter_events()
        worker = threading.Thread(target=self._worker_loop, daemon=True)
        worker.start()

        while not self._stop_event.is_set():
            event = next_event()
            if event is None:
                logger.warning("Event stream ended; consumer will restart")
                break
            try:
                self._queue.put(event, timeout=1)
            except Full:
                logger.warning(
                    "Dispatch queue full; dropping event %s", event.message_id
                )

        self._consumer.stop()
        self._stop_event.set()
        worker.join(timeout=self.settings.max_correspondent_runtime_seconds + 5)

    def _worker_loop(self) -> None:
        """Process queued events one at a time."""
        while not self._stop_event.is_set():
            try:
                event = self._queue.get(timeout=1)
            except Empty:
                continue
            try:
                replies = self.dispatcher.handle(event)
                for reply in replies:
                    try:
                        self.messenger.send(reply)
                    except LarkMessengerError:
                        logger.exception("Failed to send reply")
            except Exception:
                logger.exception("Failed to handle event %s", event.message_id)

    def stop(self) -> None:
        """Request graceful shutdown."""
        self._stop_event.set()
        self._consumer.stop()
        self.dispatcher.save_state()


def setup_logging(level: str) -> None:
    """Configure structured console logging."""
    logging.basicConfig(
        stream=sys.stdout,
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
