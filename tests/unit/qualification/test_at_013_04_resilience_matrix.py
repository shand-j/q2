"""AT-013-04: resilience fault matrix."""

from __future__ import annotations

import pytest

from qaas.qualification.errors import (
    DuplicateEffectError,
    OrphanResourceError,
    QualificationError,
)
from qaas.qualification.resilience import FaultKind, ResilienceMatrix

pytestmark = pytest.mark.at("AT-013-04")


def test_all_faults_pass_by_default():
    matrix = ResilienceMatrix()
    results = matrix.run()
    assert len(results) == len(FaultKind)
    matrix.assert_passed(results)


def test_duplicate_event_effect_fails_closed():
    matrix = ResilienceMatrix(
        duplicate_effect={FaultKind.DUPLICATE_EVENT},
    )
    results = matrix.run()
    duplicate = next(r for r in results if r.fault == FaultKind.DUPLICATE_EVENT)
    assert duplicate.duplicate_effect
    with pytest.raises(DuplicateEffectError):
        matrix.assert_passed(results)


def test_orphan_resource_fails_closed():
    matrix = ResilienceMatrix(
        orphans={FaultKind.SANDBOX_TIMEOUT: ["orphan-sandbox-1"]},
    )
    results = matrix.run()
    with pytest.raises(OrphanResourceError):
        matrix.assert_passed(results)


def test_unauthorized_route_fails_closed():
    matrix = ResilienceMatrix(
        unauthorized_route={FaultKind.THROTTLE},
    )
    results = matrix.run()
    with pytest.raises(QualificationError, match="unauthorized route"):
        matrix.assert_passed(results)


def test_unrecoverable_state_fails_closed():
    matrix = ResilienceMatrix(
        unrecoverable_state={FaultKind.CREDENTIAL_FAILURE},
    )
    results = matrix.run()
    with pytest.raises(QualificationError, match="unrecoverable state"):
        matrix.assert_passed(results)


def test_worker_restart_and_reconnect_recover():
    matrix = ResilienceMatrix()
    results = matrix.run()
    for kind in (FaultKind.WORKER_RESTART, FaultKind.DISCONNECT_RECONNECT):
        result = next(r for r in results if r.fault == kind)
        assert result.recovered
        assert result.passed()
