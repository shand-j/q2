"""AT-013-05: second-consultant clean-environment rehearsal."""

from __future__ import annotations

import pytest

from qaas.qualification.adapters import (
    SyntheticConsultantBackend,
    SyntheticRehearsalBackend,
)
from qaas.qualification.errors import QualificationError
from qaas.qualification.rehearsal import SecondConsultantRehearsal

pytestmark = pytest.mark.at("AT-013-05")


@pytest.mark.asyncio
async def test_second_consultant_rehearsal_passes():
    consultant = SyntheticConsultantBackend()
    rehearsal = SyntheticRehearsalBackend(
        smoke_passed=True,
        export_passed=True,
        restore_passed=True,
        teardown_passed=True,
        copy_state=False,
    )
    service = SecondConsultantRehearsal(consultant, rehearsal)
    report = await service.run("consultant-2", ("git", "jira"))
    assert report.smoke_passed
    assert report.export_passed
    assert report.restore_passed
    assert report.teardown_passed
    assert not report.copied_state
    assert report.passed


@pytest.mark.asyncio
async def test_copied_state_fails_rehearsal():
    rehearsal = SyntheticRehearsalBackend(copy_state=True)
    service = SecondConsultantRehearsal(SyntheticConsultantBackend(), rehearsal)
    report = await service.run("consultant-2", ("git",))
    assert report.copied_state
    assert not report.passed


@pytest.mark.asyncio
async def test_ad_hoc_change_fails_rehearsal():
    rehearsal = SyntheticRehearsalBackend(ad_hoc_changes=["manual token injection"])
    service = SecondConsultantRehearsal(SyntheticConsultantBackend(), rehearsal)
    report = await service.run("consultant-2", ("git",))
    assert report.ad_hoc_changes
    assert not report.passed


@pytest.mark.asyncio
async def test_orphan_resource_fails_rehearsal():
    rehearsal = SyntheticRehearsalBackend(orphans=["leftover-bucket"])
    service = SecondConsultantRehearsal(SyntheticConsultantBackend(), rehearsal)
    report = await service.run("consultant-2", ("git",))
    assert not report.teardown_passed
    assert not report.passed


@pytest.mark.asyncio
async def test_unsupported_connector_combination_fails():
    consultant = SyntheticConsultantBackend(supported_connectors={"git"})
    service = SecondConsultantRehearsal(consultant, SyntheticRehearsalBackend())
    with pytest.raises(QualificationError, match="unsupported connector"):
        await service.run("consultant-2", ("git", "unsupported"))
