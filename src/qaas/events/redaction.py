"""Centralized secret redaction for event gateway responses, audit, and DLQ."""

from __future__ import annotations

import re
import threading
from collections.abc import Iterable
from urllib.parse import quote, quote_plus

from qaas.contracts.redaction import REDACTED, redact_text

_URL_USERINFO_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)[^@\s]+(@)",
    re.IGNORECASE,
)


class GatewayRedactor:
    """Scrubs URL userinfo passwords, configured provider secrets, and token shapes."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        """Initialize with an optional iterable of literal provider secrets."""
        self._lock = threading.Lock()
        self._secrets: set[str] = set()
        self.add_secrets(secrets)

    def add_secret(self, value: str | None) -> None:
        """Register a resolved literal secret so diagnostics never echo it."""
        if (
            not value
            or len(value) < 4
            or value.startswith(("secret://", "vault://", "env-ref://"))
        ):
            return
        variants = {
            value,
            quote(value, safe=""),
            quote_plus(value),
            quote_plus(value, safe=""),
        }
        with self._lock:
            self._secrets.update(v for v in variants if len(v) >= 4)

    def add_secrets(self, values: Iterable[str]) -> None:
        """Register multiple literal secrets."""
        for value in values:
            self.add_secret(value)

    def redact(self, text: str) -> str:
        """Return ``text`` with URL passwords, registered secrets, and tokens masked."""
        without_url_passwords = _URL_USERINFO_RE.sub(r"\1" + REDACTED + r"\2", text)
        with self._lock:
            secrets = tuple(sorted(self._secrets, key=len, reverse=True))
        return redact_text(without_url_passwords, secrets)


DEFAULT_REDACTOR = GatewayRedactor()


__all__ = ["DEFAULT_REDACTOR", "GatewayRedactor"]
