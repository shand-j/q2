"""Independent acceptance gates and synthetic test backends."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, Protocol

from qaas.acceptance.models import (
    AcceptanceProfile,
    FailureClass,
    GateKind,
    GateResult,
    GateSpecification,
    GateStatus,
)
from qaas.contracts.models import Proposal


class EvidenceStorePort(Protocol):
    """Abstract evidence retrieval for gate evaluation."""

    async def fetch(self, evidence_id: str) -> dict[str, Any] | None:
        """Return evidence payload or None if missing/untrusted."""
        ...

    async def is_trusted(self, evidence_id: str) -> bool:
        """Return True when evidence is present and integrity-verified."""
        ...


class TestBackendPort(Protocol):
    """Abstract test execution backend for behavioral and stability gates."""

    async def run(
        self,
        command: str,
        *,
        revision: str | None = None,
        order_seed: int | None = None,
        parallel: bool = False,
    ) -> dict[str, Any]:
        """Run a test command and return structured results."""
        ...


class SyntheticTestBackend:
    """In-memory configurable test backend for deterministic acceptance tests."""

    def __init__(
        self,
        outcomes: dict[str, dict[str, Any]] | None = None,
        flaky_commands: set[str] | None = None,
        order_dependent_commands: set[str] | None = None,
        revision_outcomes: dict[str, dict[str, dict[str, Any]]] | None = None,
    ) -> None:
        self._outcomes = outcomes or {}
        self._flaky_commands = flaky_commands or set()
        self._order_dependent_commands = order_dependent_commands or set()
        self._revision_outcomes = revision_outcomes or {}
        self._call_count: dict[str, int] = {}

    async def run(
        self,
        command: str,
        *,
        revision: str | None = None,
        order_seed: int | None = None,
        parallel: bool = False,
    ) -> dict[str, Any]:
        """Return a configured outcome, with flaky/revision overrides."""
        self._call_count[command] = self._call_count.get(command, 0) + 1
        if revision is not None and revision in self._revision_outcomes:
            outcome = self._revision_outcomes[revision].get(
                command,
                self._outcomes.get(
                    command,
                    {"exit_code": 1, "stdout": "", "stderr": "no outcome configured"},
                ),
            )
        else:
            outcome = self._outcomes.get(
                command,
                {"exit_code": 1, "stdout": "", "stderr": "no outcome configured"},
            )

        if command in self._flaky_commands:
            count = self._call_count[command]
            if count == 1:
                return {
                    "exit_code": 0,
                    "stdout": "1 passed",
                    "stderr": "",
                    "command": command,
                }
            return {
                "exit_code": 1,
                "stdout": "",
                "stderr": "AssertionError: flaky",
                "command": command,
            }

        if command in self._order_dependent_commands and order_seed is not None:
            return {
                "exit_code": 1,
                "stdout": "",
                "stderr": "AssertionError: order dependent",
                "command": command,
            }

        result = dict(outcome)
        result["command"] = command
        result["revision"] = revision
        result["order_seed"] = order_seed
        result["parallel"] = parallel
        return result


class InMemoryEvidenceStore:
    """Synthetic evidence store with optional trust flags."""

    def __init__(
        self,
        payloads: dict[str, dict[str, Any]] | None = None,
        trusted: set[str] | None = None,
    ) -> None:
        self._payloads = payloads or {}
        self._trusted = trusted if trusted is not None else set(self._payloads.keys())

    async def fetch(self, evidence_id: str) -> dict[str, Any] | None:
        """Return evidence payload or None if missing."""
        return self._payloads.get(evidence_id)

    async def is_trusted(self, evidence_id: str) -> bool:
        """Return True when evidence is present and integrity-verified."""
        return evidence_id in self._trusted and evidence_id in self._payloads

    def mark_untrusted(self, evidence_id: str) -> None:
        """Mark evidence as untrusted without removing the payload."""
        self._trusted.discard(evidence_id)

    def remove(self, evidence_id: str) -> None:
        """Remove evidence payload and trust flag."""
        self._payloads.pop(evidence_id, None)
        self._trusted.discard(evidence_id)


class GateEvaluator:
    """Run acceptance gates in dependency order with early stopping."""

    _ORDER: tuple[GateKind, ...] = (
        GateKind.PROVENANCE,
        GateKind.EVIDENCE_COMPLETENESS,
        GateKind.COMPILATION,
        GateKind.TEST_DISCOVERY,
        GateKind.INTENDED_TESTS,
        GateKind.HIDDEN_TESTS,
        GateKind.REPRODUCTION,
        GateKind.STABILITY,
        GateKind.COVERAGE,
        GateKind.MUTATION,
        GateKind.ASSERTION_QUALITY,
        GateKind.MAINTAINABILITY,
        GateKind.SECURITY,
    )

    def __init__(
        self,
        profile: AcceptanceProfile,
        evidence_store: EvidenceStorePort,
        test_backend: TestBackendPort,
    ) -> None:
        self.profile = profile
        self.evidence_store = evidence_store
        self.test_backend = test_backend
        self._gate_map: dict[GateKind, GateSpecification] = {
            g.gate_id: g for g in profile.gates
        }

    async def evaluate(self, proposal: Proposal) -> list[GateResult]:
        """Run all configured gates in order, stopping on mandatory failure."""
        results: list[GateResult] = []
        halted = False
        for kind in self._ORDER:
            spec = self._gate_map.get(kind)
            if spec is None:
                continue
            if halted:
                results.append(
                    GateResult(
                        gate_id=kind,
                        status=GateStatus.PENDING,
                        evaluator_version=spec.evaluator_version,
                        raw_output=["skipped due to earlier mandatory failure"],
                    )
                )
                continue

            result = await self._run_gate(kind, spec, proposal)
            results.append(result)
            if spec.mandatory and result.status in (
                GateStatus.FAILED,
                GateStatus.STALE,
                GateStatus.QUARANTINED,
            ):
                halted = True
        return results

    async def _run_gate(
        self, kind: GateKind, spec: GateSpecification, proposal: Proposal
    ) -> GateResult:
        runner = _GATE_RUNNERS[kind]
        return await runner(self, spec, proposal)

    async def _check_provenance(
        self, spec: GateSpecification, proposal: Proposal
    ) -> GateResult:
        reasons: list[str] = []
        status = GateStatus.PASSED
        if not proposal.context_bundle_sha256.startswith("sha256:"):
            reasons.append("context_bundle_sha256 missing sha256 prefix")
            status = GateStatus.FAILED
        if len(proposal.evidence_ids) == 0:
            reasons.append("no evidence_ids")
            status = GateStatus.FAILED
        if proposal.write_scope.type == "none" and proposal.status != "rejected":
            reasons.append("write_scope none for non-rejected proposal")
            status = GateStatus.FAILED
        if not proposal.content_ref.startswith("evidence://"):
            reasons.append("content_ref must use evidence:// scheme")
            status = GateStatus.FAILED
        return GateResult(
            gate_id=GateKind.PROVENANCE,
            status=status,
            evaluator_version=spec.evaluator_version,
            raw_output=reasons if reasons else ["provenance ok"],
        )

    async def _check_evidence_completeness(
        self, spec: GateSpecification, proposal: Proposal
    ) -> GateResult:
        missing: list[str] = []
        stale: list[str] = []
        for evidence_id in proposal.evidence_ids:
            payload = await self.evidence_store.fetch(evidence_id)
            if payload is None:
                missing.append(evidence_id)
                continue
            if not await self.evidence_store.is_trusted(evidence_id):
                stale.append(evidence_id)
        if missing:
            return GateResult(
                gate_id=GateKind.EVIDENCE_COMPLETENESS,
                status=GateStatus.STALE,
                evaluator_version=spec.evaluator_version,
                raw_output=[f"missing evidence: {e}" for e in missing],
                failure_class=FailureClass.MISSING_CONTEXT,
            )
        if stale:
            return GateResult(
                gate_id=GateKind.EVIDENCE_COMPLETENESS,
                status=GateStatus.STALE,
                evaluator_version=spec.evaluator_version,
                raw_output=[f"untrusted evidence: {e}" for e in stale],
                failure_class=FailureClass.MISSING_CONTEXT,
            )
        return GateResult(
            gate_id=GateKind.EVIDENCE_COMPLETENESS,
            status=GateStatus.PASSED,
            evaluator_version=spec.evaluator_version,
            raw_output=["all evidence present and trusted"],
        )

    async def _check_compilation(
        self, spec: GateSpecification, proposal: Proposal
    ) -> GateResult:
        allowed = proposal.write_scope.allowed_paths
        if not allowed:
            return GateResult(
                gate_id=GateKind.COMPILATION,
                status=GateStatus.FAILED,
                evaluator_version=spec.evaluator_version,
                raw_output=["no allowed_paths in write_scope"],
                failure_class=FailureClass.TEST_CODE,
            )
        return GateResult(
            gate_id=GateKind.COMPILATION,
            status=GateStatus.PASSED,
            evaluator_version=spec.evaluator_version,
            raw_output=["patch paths within write_scope"],
        )

    async def _check_test_discovery(
        self, spec: GateSpecification, proposal: Proposal
    ) -> GateResult:
        # Synthetic discovery: at least one allowed path must look like a test file.
        tests = [p for p in proposal.write_scope.allowed_paths if "test" in p.lower()]
        if not tests:
            return GateResult(
                gate_id=GateKind.TEST_DISCOVERY,
                status=GateStatus.FAILED,
                evaluator_version=spec.evaluator_version,
                raw_output=["no discovered test files"],
                failure_class=FailureClass.TEST_CODE,
            )
        return GateResult(
            gate_id=GateKind.TEST_DISCOVERY,
            status=GateStatus.PASSED,
            evaluator_version=spec.evaluator_version,
            raw_output=[f"discovered {len(tests)} test file(s)"],
            diagnostics={"discovered_tests": tests},
        )

    async def _run_intended_tests(
        self, spec: GateSpecification, proposal: Proposal
    ) -> GateResult:
        return await self._run_test_commands(
            GateKind.INTENDED_TESTS, spec, proposal, failure_class=FailureClass.PRODUCT
        )

    async def _run_hidden_tests(
        self, spec: GateSpecification, proposal: Proposal
    ) -> GateResult:
        # Hidden tests are independent from the author and stored under a separate key.
        hidden_commands = spec.params.get("hidden_commands", [])
        if not hidden_commands:
            return GateResult(
                gate_id=GateKind.HIDDEN_TESTS,
                status=GateStatus.WAIVED,
                evaluator_version=spec.evaluator_version,
                raw_output=["no hidden test commands configured"],
            )
        failures = 0
        outputs: list[str] = []
        for command in hidden_commands:
            result = await self.test_backend.run(command)
            if result.get("exit_code", 1) != 0:
                failures += 1
                outputs.append(f"hidden fail: {command}: {result.get('stderr', '')}")
        if failures:
            return GateResult(
                gate_id=GateKind.HIDDEN_TESTS,
                status=GateStatus.FAILED,
                evaluator_version=spec.evaluator_version,
                raw_output=outputs,
                failure_class=FailureClass.PRODUCT,
            )
        return GateResult(
            gate_id=GateKind.HIDDEN_TESTS,
            status=GateStatus.PASSED,
            evaluator_version=spec.evaluator_version,
            raw_output=["all hidden tests passed"]
            if outputs
            else ["hidden tests skipped"],
        )

    async def _check_reproduction(
        self, spec: GateSpecification, proposal: Proposal
    ) -> GateResult:
        if proposal.proposal_type != "reproduction":
            return GateResult(
                gate_id=GateKind.REPRODUCTION,
                status=GateStatus.WAIVED,
                evaluator_version=spec.evaluator_version,
                raw_output=["not a reproduction proposal"],
            )
        defective = spec.params.get("defective_revision")
        fixed = spec.params.get("fixed_revision")
        command = spec.params.get("command", "pytest")
        if not defective or not fixed:
            return GateResult(
                gate_id=GateKind.REPRODUCTION,
                status=GateStatus.FAILED,
                evaluator_version=spec.evaluator_version,
                raw_output=["defective_revision and fixed_revision required"],
                failure_class=FailureClass.MISSING_CONTEXT,
            )
        before = await self.test_backend.run(command, revision=defective)
        after = await self.test_backend.run(command, revision=fixed)
        before_pass = before.get("exit_code", 1) == 0
        after_pass = after.get("exit_code", 1) == 0
        if before_pass:
            return GateResult(
                gate_id=GateKind.REPRODUCTION,
                status=GateStatus.FAILED,
                evaluator_version=spec.evaluator_version,
                raw_output=["defective revision did not fail"],
                failure_class=FailureClass.TEST_CODE,
            )
        if not after_pass:
            return GateResult(
                gate_id=GateKind.REPRODUCTION,
                status=GateStatus.FAILED,
                evaluator_version=spec.evaluator_version,
                raw_output=["fixed revision did not pass"],
                failure_class=FailureClass.PRODUCT,
            )
        return GateResult(
            gate_id=GateKind.REPRODUCTION,
            status=GateStatus.PASSED,
            evaluator_version=spec.evaluator_version,
            raw_output=["fail-before/pass-after verified"],
        )

    async def _check_stability(
        self, spec: GateSpecification, proposal: Proposal
    ) -> GateResult:
        repeat = self.profile.stability_repeat_count
        commands = [
            c for c in proposal.write_scope.allowed_paths if "test" in c.lower()
        ]
        if not commands:
            return GateResult(
                gate_id=GateKind.STABILITY,
                status=GateStatus.WAIVED,
                evaluator_version=spec.evaluator_version,
                raw_output=["no test commands for stability"],
            )
        flaky: list[str] = []
        for command in commands:
            results = [await self.test_backend.run(command) for _ in range(repeat)]
            outcomes = {r.get("exit_code", 1) for r in results}
            if len(outcomes) > 1:
                flaky.append(command)
            reordered = await self.test_backend.run(command, order_seed=42)
            if reordered.get("exit_code", 1) != 0:
                flaky.append(f"{command} (reordered)")
        if flaky:
            return GateResult(
                gate_id=GateKind.STABILITY,
                status=GateStatus.QUARANTINED,
                evaluator_version=spec.evaluator_version,
                raw_output=[f"quarantined flaky: {c}" for c in flaky],
                failure_class=FailureClass.TEST_CODE,
            )
        return GateResult(
            gate_id=GateKind.STABILITY,
            status=GateStatus.PASSED,
            evaluator_version=spec.evaluator_version,
            raw_output=[f"stable across {repeat} repeats and reorder"],
        )

    async def _check_coverage(
        self, spec: GateSpecification, proposal: Proposal
    ) -> GateResult:
        # Coverage is diagnostic only; never sufficient alone.
        coverage = spec.params.get("line_coverage", 0.0)
        return GateResult(
            gate_id=GateKind.COVERAGE,
            status=GateStatus.PASSED,
            evaluator_version=spec.evaluator_version,
            raw_output=[f"line coverage {coverage:.1%} (diagnostic only)"],
            diagnostics={"line_coverage": coverage, "sufficient_alone": False},
        )

    async def _check_mutation(
        self, spec: GateSpecification, proposal: Proposal
    ) -> GateResult:
        killed = spec.params.get("mutants_killed")
        total = spec.params.get("mutants_total")
        if total is None:
            return GateResult(
                gate_id=GateKind.MUTATION,
                status=GateStatus.WAIVED,
                evaluator_version=spec.evaluator_version,
                raw_output=["no mutation data configured"],
            )
        if killed is None or total == 0:
            return GateResult(
                gate_id=GateKind.MUTATION,
                status=GateStatus.FAILED,
                evaluator_version=spec.evaluator_version,
                raw_output=["mutation denominator missing"],
                failure_class=FailureClass.TEST_CODE,
            )
        ratio = killed / total
        if ratio < 0.5:
            return GateResult(
                gate_id=GateKind.MUTATION,
                status=GateStatus.FAILED,
                evaluator_version=spec.evaluator_version,
                raw_output=[f"mutation score {ratio:.1%} below threshold"],
                failure_class=FailureClass.TEST_CODE,
            )
        return GateResult(
            gate_id=GateKind.MUTATION,
            status=GateStatus.PASSED,
            evaluator_version=spec.evaluator_version,
            raw_output=[f"mutation score {ratio:.1%}"],
            diagnostics={"mutants_killed": killed, "mutants_total": total},
        )

    async def _check_assertion_quality(
        self, spec: GateSpecification, proposal: Proposal
    ) -> GateResult:
        vacuous = spec.params.get("vacuous_assertion_count", 0)
        snapshot_count = spec.params.get("broad_snapshot_count", 0)
        mock_only = spec.params.get("mock_only_restatement", False)
        arbitrary_sleep = spec.params.get("arbitrary_sleep", False)
        issues: list[str] = []
        if vacuous:
            issues.append(f"{vacuous} vacuous assertion(s)")
        if snapshot_count:
            issues.append(f"{snapshot_count} broad snapshot(s)")
        if mock_only:
            issues.append("mock-only implementation restatement")
        if arbitrary_sleep:
            issues.append("arbitrary sleep")
        if issues:
            return GateResult(
                gate_id=GateKind.ASSERTION_QUALITY,
                status=GateStatus.FAILED,
                evaluator_version=spec.evaluator_version,
                raw_output=issues,
                failure_class=FailureClass.TEST_CODE,
            )
        return GateResult(
            gate_id=GateKind.ASSERTION_QUALITY,
            status=GateStatus.PASSED,
            evaluator_version=spec.evaluator_version,
            raw_output=["no weak-oracle patterns detected"],
        )

    async def _check_maintainability(
        self, spec: GateSpecification, proposal: Proposal
    ) -> GateResult:
        diff_lines = spec.params.get("diff_lines", 0)
        duplicate_blocks = spec.params.get("duplicate_blocks", 0)
        if diff_lines > self.profile.max_diff_lines:
            return GateResult(
                gate_id=GateKind.MAINTAINABILITY,
                status=GateStatus.FAILED,
                evaluator_version=spec.evaluator_version,
                raw_output=[
                    f"diff {diff_lines} lines exceeds {self.profile.max_diff_lines}"
                ],
                failure_class=FailureClass.TEST_CODE,
            )
        if duplicate_blocks:
            return GateResult(
                gate_id=GateKind.MAINTAINABILITY,
                status=GateStatus.FAILED,
                evaluator_version=spec.evaluator_version,
                raw_output=[f"{duplicate_blocks} duplicate block(s)"],
                failure_class=FailureClass.TEST_CODE,
            )
        return GateResult(
            gate_id=GateKind.MAINTAINABILITY,
            status=GateStatus.PASSED,
            evaluator_version=spec.evaluator_version,
            raw_output=[f"diff {diff_lines} lines within budget"],
        )

    async def _check_security(
        self, spec: GateSpecification, proposal: Proposal
    ) -> GateResult:
        forbidden = spec.params.get("forbidden_patterns", [])
        for pattern in forbidden:
            if pattern in (proposal.content_ref or ""):
                return GateResult(
                    gate_id=GateKind.SECURITY,
                    status=GateStatus.FAILED,
                    evaluator_version=spec.evaluator_version,
                    raw_output=[f"forbidden pattern in content_ref: {pattern}"],
                    failure_class=FailureClass.UNKNOWN,
                )
        return GateResult(
            gate_id=GateKind.SECURITY,
            status=GateStatus.PASSED,
            evaluator_version=spec.evaluator_version,
            raw_output=["no forbidden patterns detected"],
        )

    async def _run_test_commands(
        self,
        kind: GateKind,
        spec: GateSpecification,
        proposal: Proposal,
        failure_class: FailureClass,
    ) -> GateResult:
        commands = [
            c for c in proposal.write_scope.allowed_paths if "test" in c.lower()
        ]
        if not commands:
            return GateResult(
                gate_id=kind,
                status=GateStatus.FAILED,
                evaluator_version=spec.evaluator_version,
                raw_output=["no test commands"],
                failure_class=FailureClass.TEST_CODE,
            )
        failures = 0
        outputs: list[str] = []
        for command in commands:
            result = await self.test_backend.run(command)
            if result.get("exit_code", 1) != 0:
                failures += 1
                outputs.append(f"fail: {command}: {result.get('stderr', '')}")
        if failures:
            return GateResult(
                gate_id=kind,
                status=GateStatus.FAILED,
                evaluator_version=spec.evaluator_version,
                raw_output=outputs,
                failure_class=failure_class,
            )
        return GateResult(
            gate_id=kind,
            status=GateStatus.PASSED,
            evaluator_version=spec.evaluator_version,
            raw_output=[f"all {len(commands)} test command(s) passed"],
        )


_GATE_RUNNERS: dict[
    GateKind,
    Callable[[GateEvaluator, GateSpecification, Proposal], Awaitable[GateResult]],
] = {
    GateKind.PROVENANCE: GateEvaluator._check_provenance,
    GateKind.EVIDENCE_COMPLETENESS: GateEvaluator._check_evidence_completeness,
    GateKind.COMPILATION: GateEvaluator._check_compilation,
    GateKind.TEST_DISCOVERY: GateEvaluator._check_test_discovery,
    GateKind.INTENDED_TESTS: GateEvaluator._run_intended_tests,
    GateKind.HIDDEN_TESTS: GateEvaluator._run_hidden_tests,
    GateKind.REPRODUCTION: GateEvaluator._check_reproduction,
    GateKind.STABILITY: GateEvaluator._check_stability,
    GateKind.COVERAGE: GateEvaluator._check_coverage,
    GateKind.MUTATION: GateEvaluator._check_mutation,
    GateKind.ASSERTION_QUALITY: GateEvaluator._check_assertion_quality,
    GateKind.MAINTAINABILITY: GateEvaluator._check_maintainability,
    GateKind.SECURITY: GateEvaluator._check_security,
}


__all__ = [
    "EvidenceStorePort",
    "GateEvaluator",
    "GateResult",
    "GateStatus",
    "InMemoryEvidenceStore",
    "SyntheticTestBackend",
    "TestBackendPort",
]
