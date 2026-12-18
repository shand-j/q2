"""Retry taxonomy, deterministic backoff, and repeated-signature stop (FR-003-04/08)."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from temporalio.common import RetryPolicy

from qaas.contracts.adapter_spi import IdempotencyIdentity
from qaas.contracts.canonical import canonical_json, sha256_digest
from qaas.contracts.common import ErrorClass
from qaas.contracts.validation import REPO_ROOT
from qaas.orchestration.db import OrchestrationStore
from qaas.orchestration.errors import RepeatedFailureSignatureError
from qaas.orchestration.models import RetryAction, RetryDecision, ShardState

DEFAULT_TAXONOMY_PATH = (
    REPO_ROOT / "contracts" / "adapter-spi" / "v1" / "error-taxonomy.json"
)

TRANSIENT_TEMPORAL_ERRORS = frozenset(
    {
        ErrorClass.PROVIDER_THROTTLE.value,
        "ProviderThrottleError",
    }
)

_DOMAIN_NON_RETRYABLE = (
    "budget_exceeded",
    "idempotency_conflict",
    "unknown_outcome_reconcile_required",
    "feature_disabled_fail_closed",
    "cross_instance_access_denied",
    "unauthorized_role",
    "invalid_state_transition",
    "repeated_failure_signature",
    "product_failure",
    "test_failure",
    "missing_context",
    "security_signal",
    "unknown",
    "malformed_response",
)

_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_SHARD_ID_RE = re.compile(r"\bshard-\d+-[0-9a-fA-F]{6,}\b")
_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_BARE_HEX_RE = re.compile(r"\b[0-9a-fA-F]{12,}\b")
_LINE_RE = re.compile(r"\bline\s+\d+\b", re.IGNORECASE)
_NUM_RE = re.compile(r"\b\d+\b")


@dataclass(frozen=True)
class TaxonomyRule:
    """One entry from ``contracts/adapter-spi/v1/error-taxonomy.json``."""

    error_class: ErrorClass
    retryable_by_temporal: bool
    reconcile_first: bool
    consumes_repair_budget: bool
    description: str


def load_error_taxonomy(
    path: Path | None = None,
) -> dict[ErrorClass, TaxonomyRule]:
    """Load the canonical v1 adapter error taxonomy policy."""
    doc = json.loads((path or DEFAULT_TAXONOMY_PATH).read_text(encoding="utf-8"))
    rules: dict[ErrorClass, TaxonomyRule] = {}
    for item in doc["x-qaas-policy"]:
        cls = ErrorClass(str(item["error_class"]))
        rules[cls] = TaxonomyRule(
            error_class=cls,
            retryable_by_temporal=bool(item["retryable_by_temporal"]),
            reconcile_first=bool(item["reconcile_first"]),
            consumes_repair_budget=bool(item["consumes_repair_budget"]),
            description=str(item["description"]),
        )
    return rules


def deterministic_backoff(
    attempt: int,
    *,
    base_seconds: float = 1.0,
    cap_seconds: float = 30.0,
    seed: str = "",
) -> float:
    """Compute bounded exponential backoff with deterministic digest jitter.

    Uses SHA-256 over ``(seed, attempt)`` rather than ``random`` so workflow
    replay produces the exact same delay on every worker.
    """
    exponent = min(max(0, attempt - 1), 30)
    base = min(cap_seconds, base_seconds * float(2**exponent))
    digest = hashlib.sha256(f"{seed}:{attempt}".encode()).digest()
    fraction = int.from_bytes(digest[:4], "big") / float(2**32)
    jitter = 0.5 + fraction
    return round(min(cap_seconds, base * jitter), 3)


class RetryClassifier:
    """Selects the sole permitted retry/reconcile/classify path per failure."""

    def __init__(
        self,
        rules: dict[ErrorClass, TaxonomyRule] | None = None,
        *,
        default_max_attempts: int = 3,
    ) -> None:
        """Initialize from the canonical error taxonomy."""
        self._rules = rules or load_error_taxonomy()
        self._default_max_attempts = default_max_attempts

    @property
    def rules(self) -> dict[ErrorClass, TaxonomyRule]:
        """Return the loaded taxonomy rules."""
        return dict(self._rules)

    def classify(
        self,
        *,
        error_class: ErrorClass,
        attempt: int = 1,
        max_attempts: int | None = None,
        effect_dispatched: bool = False,
        agents_enabled: bool = False,
        identity: IdempotencyIdentity | None = None,
    ) -> RetryDecision:
        """Classify a failure and select its permitted path (FR-003-04/08).

        In M0/M1 (``agents_enabled=False``):
        - Only ``provider_throttle`` retries inline with bounded backoff.
        - ``infrastructure_failure`` reconciles first if an effect was already
          dispatched, otherwise retries within ``max_attempts``.
        - ``unknown`` never retries blindly; it always routes to reconciliation.
        - ``malformed_response`` fails closed because inference is disabled.
        - ``product_failure`` and ``test_failure`` are classified without blind
          Temporal retries; ``test_failure`` only consumes repair budget in M3+.
        - ``missing_context`` requests a new approved ContextBundle.
        - ``security_signal`` quarantines immediately.
        """
        rule = self._rules[error_class]
        ceiling = self._default_max_attempts if max_attempts is None else max_attempts
        seed = identity.idempotency_key if identity else error_class.value

        if error_class == ErrorClass.SECURITY_SIGNAL:
            return RetryDecision(
                error_class=error_class,
                action=RetryAction.QUARANTINE,
                retryable=False,
                reconcile_first=False,
                consumes_repair_budget=False,
                attempt=attempt,
                max_attempts=ceiling,
                delay_seconds=0.0,
                reason="security signal quarantines immediately without retry",
            )
        if error_class == ErrorClass.UNKNOWN or (
            rule.reconcile_first and effect_dispatched
        ):
            return RetryDecision(
                error_class=error_class,
                action=RetryAction.RECONCILE_FIRST,
                retryable=False,
                reconcile_first=True,
                consumes_repair_budget=False,
                attempt=attempt,
                max_attempts=ceiling,
                delay_seconds=0.0,
                reason=(
                    "outcome may have applied; query original idempotency "
                    "identity before any new effect"
                ),
            )
        if error_class == ErrorClass.PROVIDER_THROTTLE:
            allowed = rule.retryable_by_temporal and ceiling > 1 and attempt < ceiling
            return RetryDecision(
                error_class=error_class,
                action=RetryAction.RETRY if allowed else RetryAction.CLASSIFY_NO_RETRY,
                retryable=allowed,
                reconcile_first=False,
                consumes_repair_budget=False,
                attempt=attempt,
                max_attempts=ceiling,
                delay_seconds=(
                    deterministic_backoff(attempt, seed=seed) if allowed else 0.0
                ),
                reason=(
                    "provider throttle: bounded Temporal backoff retry"
                    if allowed
                    else "provider throttle retry ceiling exhausted"
                ),
            )
        if error_class == ErrorClass.INFRASTRUCTURE_FAILURE:
            allowed = rule.retryable_by_temporal and ceiling > 1 and attempt < ceiling
            return RetryDecision(
                error_class=error_class,
                action=RetryAction.RETRY if allowed else RetryAction.CLASSIFY_NO_RETRY,
                retryable=allowed,
                reconcile_first=False,
                consumes_repair_budget=False,
                attempt=attempt,
                max_attempts=ceiling,
                delay_seconds=(
                    deterministic_backoff(attempt, seed=seed) if allowed else 0.0
                ),
                reason=(
                    "transient infrastructure failure before dispatch: bounded retry"
                    if allowed
                    else "infrastructure retry ceiling exhausted"
                ),
            )
        if error_class == ErrorClass.MALFORMED_RESPONSE:
            allowed = agents_enabled and attempt < 2
            return RetryDecision(
                error_class=error_class,
                action=RetryAction.RETRY if allowed else RetryAction.FAIL_CLOSED,
                retryable=allowed,
                reconcile_first=False,
                consumes_repair_budget=False,
                attempt=attempt,
                max_attempts=2 if agents_enabled else 1,
                delay_seconds=(
                    deterministic_backoff(attempt, seed=seed) if allowed else 0.0
                ),
                reason=(
                    "single bounded structured-output retry in M3+"
                    if allowed
                    else "inference/agents disabled in M0/M1: fail closed"
                ),
            )
        if error_class == ErrorClass.TEST_FAILURE:
            repair = agents_enabled and rule.consumes_repair_budget
            return RetryDecision(
                error_class=error_class,
                action=(
                    RetryAction.REPAIR_BOUNDED
                    if repair
                    else RetryAction.CLASSIFY_NO_RETRY
                ),
                retryable=False,
                reconcile_first=False,
                consumes_repair_budget=repair,
                attempt=attempt,
                max_attempts=ceiling,
                delay_seconds=0.0,
                reason=(
                    "candidate test defect eligible for bounded M3+ authoring repair"
                    if repair
                    else "candidate test defect classified without blind Temporal retry"
                ),
            )
        if error_class == ErrorClass.PRODUCT_FAILURE:
            return RetryDecision(
                error_class=error_class,
                action=RetryAction.CLASSIFY_NO_RETRY,
                retryable=False,
                reconcile_first=False,
                consumes_repair_budget=False,
                attempt=attempt,
                max_attempts=ceiling,
                delay_seconds=0.0,
                reason="verified product defect classified; never weaken assertions",
            )
        return RetryDecision(
            error_class=error_class,
            action=RetryAction.CLASSIFY_NO_RETRY,
            retryable=False,
            reconcile_first=False,
            consumes_repair_budget=False,
            attempt=attempt,
            max_attempts=ceiling,
            delay_seconds=0.0,
            reason="missing approved context; request new approved ContextBundle",
        )

    def temporal_retry_policy(
        self,
        *,
        max_attempts: int = 3,
        initial_interval_seconds: float = 1.0,
        maximum_interval_seconds: float = 30.0,
        backoff_coefficient: float = 2.0,
    ) -> RetryPolicy:
        """Build the outer Temporal ``RetryPolicy`` for transient classes only."""
        from datetime import timedelta

        return RetryPolicy(
            initial_interval=timedelta(seconds=initial_interval_seconds),
            maximum_interval=timedelta(seconds=maximum_interval_seconds),
            backoff_coefficient=backoff_coefficient,
            maximum_attempts=max_attempts,
            non_retryable_error_types=sorted(
                set(_DOMAIN_NON_RETRYABLE) - set(TRANSIENT_TEMPORAL_ERRORS)
            ),
        )


class FailureSignatureGuard:
    """Stops repair loops when an identical failure signature repeats (FR-003-08)."""

    def __init__(self, *, max_repeats: int = 1) -> None:
        """Initialize with the maximum tolerated identical repeat count."""
        self._max_repeats = max_repeats

    @staticmethod
    def normalize_signature(
        *,
        error_class: ErrorClass,
        code: str,
        detail: str = "",
    ) -> str:
        """Hash a normalized failure signature independent of volatile IDs/lines."""
        normalized = _UUID_RE.sub("<uuid>", detail)
        normalized = _SHARD_ID_RE.sub("shard-<n>", normalized)
        normalized = _HEX_RE.sub("<hex>", normalized)
        normalized = _BARE_HEX_RE.sub("<hex>", normalized)
        normalized = _LINE_RE.sub("line <n>", normalized)
        normalized = _NUM_RE.sub("<n>", normalized)
        normalized = " ".join(normalized.split())[:512]
        return sha256_digest(
            canonical_json(
                {"error_class": error_class.value, "code": code, "detail": normalized}
            )
        )

    async def record_and_check(
        self,
        store: OrchestrationStore,
        *,
        shard: ShardState,
        signature: str,
    ) -> int:
        """Persist the shard's failure signature and count repeats in the run.

        Raises:
            RepeatedFailureSignatureError: When the same signature has already
                occurred ``max_repeats`` times in this run.
        """
        existing = await store.list_shards(shard.instance_id, shard.run_id)
        occurrences = sum(1 for s in existing if s.failure_signature == signature)
        if occurrences >= self._max_repeats + 1:
            raise RepeatedFailureSignatureError(signature, occurrences)
        return occurrences

    @staticmethod
    def is_repeated(
        shards: list[ShardState], signature: str, *, max_repeats: int = 1
    ) -> bool:
        """Return True when ``signature`` appears more than ``max_repeats`` times."""
        return sum(1 for s in shards if s.failure_signature == signature) > max_repeats


__all__ = [
    "DEFAULT_TAXONOMY_PATH",
    "FailureSignatureGuard",
    "RetryClassifier",
    "TaxonomyRule",
    "deterministic_backoff",
    "load_error_taxonomy",
]
