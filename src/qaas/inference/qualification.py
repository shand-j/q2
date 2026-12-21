"""Route/profile qualification, activation, and immediate rollback."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from qaas.inference.models import InferenceProfile


@dataclass
class ProfileActivation:
    """Holds an active inference profile and a candidate for qualification."""

    active: InferenceProfile | None = None
    candidate: InferenceProfile | None = None
    qualification_passed: bool = False
    history: list[dict[str, Any]] = field(default_factory=list)
    _previous_active: InferenceProfile | None = field(default=None, repr=False)

    def propose_candidate(self, profile: InferenceProfile) -> None:
        """Stage a candidate profile; it does not become active yet."""
        self.candidate = profile
        self.qualification_passed = False
        self.history.append(
            {
                "action": "proposed",
                "profile_version": profile.profile_version,
            }
        )

    def mark_qualification_passed(self, qualification_ref: str) -> None:
        """Record that the candidate passed the engagement qualification suite."""
        if self.candidate is None:
            msg = "no candidate profile to qualify"
            raise RuntimeError(msg)
        self.qualification_passed = True
        if self.candidate is not None:
            self.candidate.qualification_ref = qualification_ref
        self.history.append(
            {
                "action": "qualified",
                "profile_version": self.candidate.profile_version,
                "qualification_ref": qualification_ref,
            }
        )

    def activate_candidate(self) -> InferenceProfile:
        """Promote the qualified candidate to active and return it."""
        if self.candidate is None:
            msg = "no candidate profile to activate"
            raise RuntimeError(msg)
        if not self.qualification_passed:
            msg = "candidate must pass qualification before activation"
            raise RuntimeError(msg)
        self._previous_active = self.active
        previous = self.active.profile_version if self.active else None
        self.active = self.candidate
        self.candidate = None
        self.qualification_passed = False
        self.history.append(
            {
                "action": "activated",
                "profile_version": self.active.profile_version,
                "previous_profile_version": previous,
            }
        )
        return self.active

    def rollback(self) -> InferenceProfile | None:
        """Discard the candidate and restore the previous active profile, if any."""
        discarded = self.candidate.profile_version if self.candidate else None
        if self._previous_active is not None:
            self.active = self._previous_active
            self._previous_active = None
        self.candidate = None
        self.qualification_passed = False
        self.history.append(
            {
                "action": "rollback",
                "discarded_profile_version": discarded,
                "restored_profile_version": self.active.profile_version
                if self.active
                else None,
            }
        )
        return self.active
