"""Second-consultant clean-environment rehearsal for PRD-013."""

from __future__ import annotations

from qaas.qualification.errors import QualificationError
from qaas.qualification.models import RehearsalReport
from qaas.qualification.ports import ConsultantBackendPort, RehearsalBackendPort


class SecondConsultantRehearsal:
    """Verify a second consultant can deploy, smoke, export, restore, and tear down."""

    def __init__(
        self,
        consultant: ConsultantBackendPort,
        rehearsal: RehearsalBackendPort,
        *,
        runbook_version: str = "1.1.0",
    ) -> None:
        self.consultant = consultant
        self.rehearsal = rehearsal
        self.runbook_version = runbook_version

    async def run(
        self,
        consultant_id: str,
        connector_combination: tuple[str, ...],
    ) -> RehearsalReport:
        """Execute the full rehearsal and return a report."""
        supported = await self.consultant.validate_connector_combination(
            list(connector_combination)
        )
        if not supported:
            raise QualificationError(
                f"unsupported connector combination: {connector_combination}",
                code="unsupported_connectors",
            )
        launch_steps = await self.consultant.runbook_steps("launch")
        if not launch_steps:
            raise QualificationError(
                "launch runbook is empty",
                code="empty_runbook",
            )

        instance_id = await self.rehearsal.deploy_fresh_instance(
            consultant_id, connector_combination
        )
        smoke_passed = await self.rehearsal.run_smoke_tests(instance_id)
        manifest_ref = await self.rehearsal.export_instance(instance_id)
        restore_passed = await self.rehearsal.restore_instance(
            instance_id, manifest_ref
        )
        teardown_passed = await self.rehearsal.teardown_instance(instance_id)
        orphans = await self.rehearsal.list_orphan_resources(instance_id)

        report = self.rehearsal.report(consultant_id, instance_id)
        if orphans:
            report.teardown_passed = False
            report.passed = False
        if not smoke_passed or not restore_passed or not teardown_passed:
            report.passed = False
        return report
