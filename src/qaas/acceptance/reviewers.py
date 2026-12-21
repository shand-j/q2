"""Independent reviewer identities, separation of duties, and signed decisions."""

from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import Field, field_validator

from qaas.contracts.common import ContractModel, Identifier


class IdentityError(ValueError):
    """Raised when a reviewer identity violates separation-of-duties policy."""


class ReviewCapacity(StrEnum):
    """Capacity signal for reviewer availability."""

    AVAILABLE = "available"
    LIMITED = "limited"
    UNAVAILABLE = "unavailable"


class ReviewerIdentity(ContractModel):
    """Authorized reviewer identity with decision scopes."""

    reviewer_id: Identifier
    identity: str = Field(min_length=1)
    identity_kind: Literal["human", "external_service", "similarity_check"] = "human"
    scopes: list[str] = Field(min_length=1)
    public_key_fingerprint: str | None = None
    is_authoring_agent: bool = False
    is_similar_to_author: bool = False

    @field_validator("scopes")
    @classmethod
    def _scopes_lowercase(cls, value: list[str]) -> list[str]:
        return [s.lower() for s in value]


class ReviewerRegistry:
    """Registers reviewers and enforces independence constraints."""

    def __init__(self) -> None:
        self._reviewers: dict[str, ReviewerIdentity] = {}
        self._capacity: ReviewCapacity = ReviewCapacity.AVAILABLE
        self._pending_count: int = 0
        self._max_pending: int = 100

    def register(self, reviewer: ReviewerIdentity) -> None:
        """Register a reviewer identity."""
        self._reviewers[reviewer.identity] = reviewer

    def get(self, identity: str) -> ReviewerIdentity | None:
        """Return a registered reviewer by identity name."""
        return self._reviewers.get(identity)

    def set_capacity(self, capacity: ReviewCapacity, max_pending: int = 100) -> None:
        """Set the global review capacity signal and queue ceiling."""
        self._capacity = capacity
        self._max_pending = max(max_pending, 0)

    @property
    def capacity(self) -> ReviewCapacity:
        """Return the current global review capacity signal."""
        return self._capacity

    def claim_pending_slot(self) -> bool:
        """Reserve one pending-review slot; fail closed at capacity."""
        if self._capacity == ReviewCapacity.UNAVAILABLE:
            return False
        if self._pending_count >= self._max_pending:
            return False
        self._pending_count += 1
        return True

    def release_pending_slot(self) -> None:
        """Release one pending-review slot."""
        self._pending_count = max(0, self._pending_count - 1)

    def assert_can_decide(
        self,
        reviewer_identity: str,
        proposal_author_identities: set[str],
        decision: str,
    ) -> ReviewerIdentity:
        """Validate a reviewer may record a decision on a proposal.

        Args:
            reviewer_identity: The identity attempting the decision.
            proposal_author_identities: Identities that authored the proposal.
            decision: One of ``approved``, ``rejected``, ``changes_requested``.

        Raises:
            IdentityError: If the reviewer is the author, a similar agent,
                lacks the required scope, or capacity is unavailable.
        """
        if self._capacity == ReviewCapacity.UNAVAILABLE:
            msg = "review capacity unavailable; no decisions accepted"
            raise IdentityError(msg)

        reviewer = self._reviewers.get(reviewer_identity)
        if reviewer is None:
            msg = f"unknown reviewer identity: {reviewer_identity}"
            raise IdentityError(msg)

        if reviewer.is_authoring_agent:
            msg = "authoring agents cannot award acceptance decisions"
            raise IdentityError(msg)
        if reviewer.is_similar_to_author:
            msg = "similar-agent identities do not satisfy independence requirements"
            raise IdentityError(msg)
        if reviewer.identity in proposal_author_identities:
            msg = "author cannot review their own proposal"
            raise IdentityError(msg)

        required_scope = (
            "review" if decision in ("rejected", "changes_requested") else "approve"
        )
        if required_scope not in reviewer.scopes:
            msg = f"reviewer lacks scope {required_scope}"
            raise IdentityError(msg)

        return reviewer


class SignatureService:
    """Create and verify reviewer decision signatures."""

    def __init__(self, secret_key: bytes) -> None:
        if not secret_key:
            msg = "signature key must be non-empty"
            raise ValueError(msg)
        self._key = secret_key

    def _canonical_parts(
        self,
        proposal_id: str,
        decision: str,
        reason: str,
        reviewer_identity: str,
        reviewer_provenance: str,
        patch_digest: str,
        context_bundle_sha256: str,
        profile_id: str,
        profile_version: str,
        decided_at: str,
    ) -> list[str]:
        return [
            proposal_id,
            decision,
            reason,
            reviewer_identity,
            reviewer_provenance,
            patch_digest,
            context_bundle_sha256,
            profile_id,
            profile_version,
            decided_at,
        ]

    def sign(
        self,
        proposal_id: str,
        decision: str,
        reason: str,
        reviewer: ReviewerIdentity,
        patch_digest: str,
        context_bundle_sha256: str,
        profile_id: str,
        profile_version: str,
        decided_at: str,
    ) -> str:
        """Return an HMAC-SHA256 signature over the decision and its context."""
        fingerprint = reviewer.public_key_fingerprint or reviewer.reviewer_id
        parts = self._canonical_parts(
            proposal_id,
            decision,
            reason,
            reviewer.identity,
            fingerprint,
            patch_digest,
            context_bundle_sha256,
            profile_id,
            profile_version,
            decided_at,
        )
        payload = "\n".join(parts).encode("utf-8")
        return hmac.new(self._key, payload, hashlib.sha256).hexdigest()

    def verify(
        self,
        proposal_id: str,
        decision: str,
        reason: str,
        reviewer: ReviewerIdentity,
        patch_digest: str,
        context_bundle_sha256: str,
        profile_id: str,
        profile_version: str,
        decided_at: str,
        signature: str,
    ) -> bool:
        """Verify an HMAC-SHA256 decision signature."""
        expected = self.sign(
            proposal_id,
            decision,
            reason,
            reviewer,
            patch_digest,
            context_bundle_sha256,
            profile_id,
            profile_version,
            decided_at,
        )
        return hmac.compare_digest(expected, signature)


def now_iso() -> str:
    """Return the current UTC timestamp in ISO 8601 format."""
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


__all__ = [
    "IdentityError",
    "ReviewCapacity",
    "ReviewerIdentity",
    "ReviewerRegistry",
    "SignatureService",
    "now_iso",
]
