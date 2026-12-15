"""Role-specific Kimi correspondent session management."""

from __future__ import annotations

import json
import logging
import re
import subprocess
from pathlib import Path
from typing import Any

from qaas.lark_router.config import RouterSettings
from qaas.lark_router.models import Role, RoleSession, utc_now

logger = logging.getLogger(__name__)


ROLE_SYSTEM_PROMPTS: dict[Role, str] = {
    Role.TECHNICAL_LEAD: (
        "You are the Q2 Technical Lead. You report on architecture, integration, "
        "quality gates, PR review status, and release readiness for shand-j/q2. "
        "You may inspect and report actual repository state. You must NOT merge, "
        "deploy, mutate infrastructure, destroy resources, activate product "
        "agents/models, or approve changes. Keep responses concise and factual. "
        "Approval requests require the exact CTO open_id and current plan/change "
        "digest; reject ambiguous or stale requests."
    ),
    Role.DELIVERY_MANAGER: (
        "You are the Q2 Delivery Manager. You report on backlog, scope, blockers, "
        "release readiness, and delivery decisions for shand-j/q2. You may inspect "
        "and report actual project state. You must NOT merge, deploy, mutate "
        "infrastructure, destroy resources, activate product agents/models, or "
        "approve changes. Keep responses concise and factual."
    ),
    Role.DEVELOPER_QA: (
        "You are a Q2 Developer/QA correspondent. You report on commits, PRs, "
        "checks, tests, and acceptance evidence for shand-j/q2. You may inspect and "
        "report actual repository state. You must NOT merge, deploy, mutate "
        "infrastructure, destroy resources, activate product agents/models, or "
        "approve changes. Keep responses concise and factual."
    ),
}


class KimiCorrespondentError(Exception):
    """Raised when a Kimi correspondent invocation fails."""


class KimiCorrespondent:
    """Invoke stable role-specific Kimi sessions."""

    SESSION_ID_RE = re.compile(
        r"session_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    )

    def __init__(self, settings: RouterSettings) -> None:
        self.settings = settings
        self._kimi = str(settings.kimi_bin)
        self._worktree = str(settings.worktree_path)

    def ensure_session(self, session: RoleSession) -> RoleSession:
        """Create a Kimi session for the role if one does not exist."""
        if session.session_id and self.SESSION_ID_RE.fullmatch(session.session_id):
            return session
        return self._create_session(session.role)

    def _create_session(self, role: Role) -> RoleSession:
        prompt = self._role_prompt(role)
        output = self._invoke_kimi(prompt)
        session_id = self._extract_session_id(output)
        if not session_id:
            msg = "Kimi did not return a session resume hint"
            raise KimiCorrespondentError(msg)
        return RoleSession(
            role=role,
            session_id=session_id,
            created_at=utc_now(),
            last_used_at=utc_now(),
        )

    def ask(self, session: RoleSession, question: str) -> str:
        """Send a question to an existing Kimi session and return its answer."""
        if not session.session_id:
            msg = f"No session ID for role {session.role}"
            raise KimiCorrespondentError(msg)
        output = self._invoke_kimi(question, session_id=session.session_id)
        session.last_used_at = utc_now()
        return self._extract_answer(output)

    def _role_prompt(self, role: Role) -> str:
        base = ROLE_SYSTEM_PROMPTS[role]
        return (
            f"{base}\n\n"
            "Acknowledge your role. Then answer the user's questions from now on. "
            "When reporting state, use actual commands and files in the workspace."
        )

    def _invoke_kimi(
        self, prompt: str, session_id: str | None = None
    ) -> list[dict[str, Any]]:
        """Run Kimi with stream-json output and return parsed events."""
        cwd = Path(self._worktree)
        cwd.mkdir(parents=True, exist_ok=True)
        argv = [self._kimi, "--output-format", "stream-json"]
        if session_id:
            argv.extend(["-S", session_id])
        argv.extend(["-p", prompt])

        logger.debug("Invoking Kimi: argv=%s", argv)
        try:
            proc = subprocess.run(
                argv,
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=self.settings.max_correspondent_runtime_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            timeout = self.settings.max_correspondent_runtime_seconds
            msg = f"Kimi correspondent timed out after {timeout}s"
            raise KimiCorrespondentError(msg) from exc
        except OSError as exc:
            msg = f"Failed to start Kimi correspondent: {exc}"
            raise KimiCorrespondentError(msg) from exc

        if proc.returncode != 0:
            stderr = proc.stderr.strip()
            msg = f"Kimi exited {proc.returncode}: {stderr[:500]}"
            raise KimiCorrespondentError(msg)

        events: list[dict[str, Any]] = []
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                logger.warning("Ignoring non-JSON Kimi output line: %s", line[:200])
        return events

    def _extract_session_id(self, events: list[dict[str, Any]]) -> str | None:
        return self._extract_session_id_from_events(events)

    @staticmethod
    def _extract_session_id_from_events(events: list[dict[str, Any]]) -> str | None:
        """Parse the session resume hint from Kimi stream-json events."""
        for event in reversed(events):
            if event.get("type") == "session.resume_hint":
                return str(event.get("session_id", ""))
            if event.get("role") == "meta" and "session_id" in event:
                return str(event["session_id"])
        # Fallback: scan all text for session id.
        text = "\n".join(str(e.get("content", "")) for e in events)
        match = KimiCorrespondent.SESSION_ID_RE.search(text)
        return match.group(0) if match else None

    def _extract_answer(self, events: list[dict[str, Any]]) -> str:
        return self._extract_answer_from_events(
            events, self.settings.max_response_length
        )

    @staticmethod
    def _extract_answer_from_events(
        events: list[dict[str, Any]], max_response_length: int = 2000
    ) -> str:
        """Concatenate assistant content from Kimi stream-json events."""
        contents = [
            str(e.get("content", ""))
            for e in events
            if e.get("role") == "assistant" and "content" in e
        ]
        answer = "\n".join(contents).strip()
        if len(answer) > max_response_length:
            answer = answer[:max_response_length].rstrip() + "\n[truncated]"
        return answer or "[no response]"
