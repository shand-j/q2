"""Failure classification that never weakens assertions."""

from __future__ import annotations

import re
from typing import Any

from qaas.proposals.models import FailureClass


class FailureClassifier:
    """Classify execution/test failures into product/test/environment/etc."""

    _ENVIRONMENT_PATTERNS: tuple[re.Pattern[str], ...] = (
        re.compile(r"connection\s*(refused|reset|timed out|timeout)", re.IGNORECASE),
        re.compile(r"(dns|name resolution|network|socket)\s*error", re.IGNORECASE),
        re.compile(r"(503|502|504|500)\s*service\s*unavailable", re.IGNORECASE),
        re.compile(r"temporary\s*failure\s*in\s*name\s*resolution", re.IGNORECASE),
        re.compile(r"no\s*route\s*to\s*host", re.IGNORECASE),
        re.compile(r"outage", re.IGNORECASE),
    )
    _TEST_CODE_PATTERNS: tuple[re.Pattern[str], ...] = (
        re.compile(r"syntax\s*error", re.IGNORECASE),
        re.compile(r"indentation\s*error", re.IGNORECASE),
        re.compile(r"nameerror|modulenotfounderror|importerror", re.IGNORECASE),
        re.compile(r"cannot\s*find\s*symbol", re.IGNORECASE),
        re.compile(r"compilation\s*failed", re.IGNORECASE),
        re.compile(r"fixture\s*.*\s*not\s*found", re.IGNORECASE),
    )
    _MISSING_CONTEXT_PATTERNS: tuple[re.Pattern[str], ...] = (
        re.compile(r"missing\s*context", re.IGNORECASE),
        re.compile(r"insufficient\s*information", re.IGNORECASE),
        re.compile(r"unknown\s*(function|method|field|variable)", re.IGNORECASE),
        re.compile(r"no\s*oracle", re.IGNORECASE),
    )

    def classify(self, exit_code: int | None, stdout: str, stderr: str) -> FailureClass:
        """Classify a failure from execution output."""
        combined = f"{stdout}\n{stderr}"
        if self._matches_any(combined, self._ENVIRONMENT_PATTERNS):
            return FailureClass.ENVIRONMENT
        if self._matches_any(combined, self._MISSING_CONTEXT_PATTERNS):
            return FailureClass.MISSING_CONTEXT
        if self._matches_any(combined, self._TEST_CODE_PATTERNS):
            return FailureClass.TEST_CODE
        if exit_code == 0:
            # No failure evidence; treat as unknown rather than product.
            return FailureClass.UNKNOWN
        if exit_code is not None and exit_code > 0:
            return FailureClass.PRODUCT
        return FailureClass.UNKNOWN

    @staticmethod
    def _matches_any(text: str, patterns: tuple[re.Pattern[str], ...]) -> bool:
        return any(pattern.search(text) for pattern in patterns)

    def summarize(
        self, failure_class: FailureClass, stdout: str, stderr: str
    ) -> dict[str, Any]:
        """Return a JSON-serializable failure summary."""
        return {
            "failure_class": failure_class.value,
            "assertions_weakened": False,
            "stdout_snippet": stdout[-500:],
            "stderr_snippet": stderr[-500:],
        }
