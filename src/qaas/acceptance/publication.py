"""Idempotent, scoped proposal publication with synthetic backends."""

from __future__ import annotations

import hashlib
import uuid
from typing import Any, Protocol

from qaas.acceptance.models import (
    AcceptanceRecord,
    AcceptanceState,
    PublicationHandle,
    PublicationRecord,
    PublicationTarget,
)
from qaas.contracts.models import Proposal


class PublicationError(ValueError):
    """Raised when a publication request violates policy."""


class IdempotencyConflictError(PublicationError):
    """Raised when an idempotency key collides with a different request."""


# Backwards-compatible alias used by early PRD-010 tests.
IdempotencyConflict = IdempotencyConflictError


class ScopeViolationError(PublicationError):
    """Raised when a publish request targets paths outside the write_scope."""


# Backwards-compatible alias used by early PRD-010 tests.
ScopeViolation = ScopeViolationError


class PublicationBackend(Protocol):
    """Abstract idempotent publication adapter."""

    async def publish(
        self,
        proposal: Proposal,
        target: PublicationTarget,
        handle: PublicationHandle,
    ) -> str:
        """Create or update the external artifact and return a provider handle."""
        ...

    async def revoke(self, handle: str, reason: str) -> None:
        """Revoke a previously published artifact."""
        ...


class SyntheticPublicationBackend:
    """In-memory publication backend for tests."""

    def __init__(self) -> None:
        self._artifacts: dict[str, dict[str, Any]] = {}

    async def publish(
        self,
        proposal: Proposal,
        target: PublicationTarget,
        handle: PublicationHandle,
    ) -> str:
        """Create or update the in-memory artifact and return its key."""
        key = handle.handle
        now = uuid.uuid4().hex
        new_artifact = {
            "proposal_id": proposal.proposal_id,
            "target": target.value,
            "revision": handle.revision,
            "allowed_paths": handle.allowed_paths,
            "created_at": now,
        }
        if key in self._artifacts:
            existing = self._artifacts[key]
            if existing["proposal_id"] != proposal.proposal_id:
                raise IdempotencyConflict("idempotency key belongs to another proposal")
            existing["superseded"] = True
            existing["superseded_at"] = now
            self._artifacts[f"{key}:superseded:{now}"] = existing
        self._artifacts[key] = new_artifact
        return key

    async def revoke(self, handle: str, reason: str) -> None:
        """Mark the in-memory artifact as revoked."""
        artifact = self._artifacts.get(handle)
        if artifact is None:
            raise PublicationError("unknown publication handle")
        artifact["revoked"] = True
        artifact["revocation_reason"] = reason


class PublicationService:
    """Publish accepted proposals idempotently within write_scope."""

    def __init__(
        self,
        backend: PublicationBackend,
        published_by_activity: str = "acceptance.publish",
    ) -> None:
        self.backend = backend
        self.published_by_activity = published_by_activity
        self._records: dict[str, PublicationRecord] = {}

    @staticmethod
    def idempotency_key(
        proposal_id: str, target: PublicationTarget, revision: str
    ) -> str:
        """Return a deterministic idempotency key."""
        payload = f"{proposal_id}:{target.value}:{revision}".encode()
        return hashlib.sha256(payload).hexdigest()

    async def publish(
        self,
        record: AcceptanceRecord,
        target: PublicationTarget,
        revision: str,
        paths: list[str],
    ) -> PublicationRecord:
        """Publish an accepted proposal to one target."""
        if (
            record.state != AcceptanceState.ACCEPTED
            and record.state != AcceptanceState.PROMOTED
        ):
            msg = f"proposal not accepted (state={record.state}); publication denied"
            raise PublicationError(msg)
        if not paths:
            msg = "publication paths must not be empty"
            raise PublicationError(msg)

        proposal = record.proposal_snapshot
        allowed = set(proposal.write_scope.allowed_paths)
        for path in paths:
            if path not in allowed:
                msg = f"path {path} outside write_scope"
                raise ScopeViolation(msg)

        key = self.idempotency_key(record.proposal_id, target, revision)
        existing = self._records.get(key)
        if existing is not None and existing.proposal_id != record.proposal_id:
            raise IdempotencyConflict("idempotency key collision")

        handle = PublicationHandle(
            target=target,
            handle=key,
            revision=revision,
            allowed_paths=paths,
        )
        provider_handle = await self.backend.publish(proposal, target, handle)

        if existing is not None:
            updated = existing.model_copy(
                update={
                    "status": "published",
                    "handle": provider_handle,
                    "published_at": now_iso(),
                }
            )
        else:
            updated = PublicationRecord(
                publication_id=str(uuid.uuid4()),
                proposal_id=record.proposal_id,
                idempotency_key=key,
                target=target,
                handle=provider_handle,
                status="published",
                published_at=now_iso(),
                published_by_activity=self.published_by_activity,
                accepted_record_id=record.record_id,
            )
        self._records[key] = updated
        return updated

    async def publish_update(
        self,
        record: AcceptanceRecord,
        target: PublicationTarget,
        revision: str,
        paths: list[str],
    ) -> PublicationRecord:
        """Update a published proposal; requires fresh acceptance."""
        if record.state not in (AcceptanceState.ACCEPTED, AcceptanceState.PROMOTED):
            msg = "updated proposal must be re-accepted before publication"
            raise PublicationError(msg)
        key = self.idempotency_key(record.proposal_id, target, revision)
        existing = self._records.get(key)
        if existing is None:
            msg = "no existing publication to update"
            raise PublicationError(msg)
        if existing.proposal_id != record.proposal_id:
            raise IdempotencyConflict("idempotency key belongs to another proposal")
        if existing.accepted_record_id == record.record_id:
            msg = "update requires a fresh acceptance record after conflict or change"
            raise PublicationError(msg)
        # Supersede old record.
        superseded = existing.model_copy(update={"status": "superseded"})
        self._records[f"{key}:superseded:{uuid.uuid4().hex}"] = superseded
        return await self.publish(record, target, revision, paths)

    async def revoke(
        self,
        proposal_id: str,
        target: PublicationTarget,
        revision: str,
        reason: str,
    ) -> PublicationRecord:
        """Revoke a published proposal."""
        key = self.idempotency_key(proposal_id, target, revision)
        record = self._records.get(key)
        if record is None or record.handle is None:
            msg = "no publication to revoke"
            raise PublicationError(msg)
        if record.status == "revoked":
            msg = "publication already revoked"
            raise PublicationError(msg)
        await self.backend.revoke(record.handle, reason)
        updated = record.model_copy(
            update={
                "status": "revoked",
                "revoked_at": now_iso(),
                "revocation_reason": reason,
            }
        )
        self._records[key] = updated
        return updated


def now_iso() -> str:
    """Return the current UTC timestamp in ISO 8601 format."""
    from datetime import UTC, datetime

    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


__all__ = [
    "IdempotencyConflict",
    "PublicationBackend",
    "PublicationError",
    "PublicationService",
    "ScopeViolation",
    "SyntheticPublicationBackend",
]
