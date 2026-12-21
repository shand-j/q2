"""Proposal-only agent factory and portfolio evaluation."""

from __future__ import annotations

import uuid
from pathlib import Path

from qaas.proposals.adapters import AdapterFactory
from qaas.proposals.budgets import BudgetGuard
from qaas.proposals.exploration import ExploratoryWorker
from qaas.proposals.failure import FailureClassifier
from qaas.proposals.models import (
    AgentMode,
    AuthoringProfile,
    AuthoringStage,
    Candidate,
    CandidateStatus,
    ExplorationCharter,
    ExplorationResult,
    PortfolioConfig,
    PortfolioResult,
    ProposalDraft,
    ProposalStatus,
    RankedTask,
    Task,
)
from qaas.proposals.parsers import ConventionParser, PatchValidator, ScaffoldGenerator
from qaas.proposals.ports import EvidencePort, ExecutionPort, InferencePort
from qaas.proposals.selection import TaskSelector
from qaas.proposals.state_machine import AuthoringStateMachine
from qaas.proposals.tools import ToolRegistry


class ProposalAgentFactory:
    """Factory for bounded, proposal-only authoring agents."""

    def __init__(
        self,
        inference_port: InferencePort,
        execution_port: ExecutionPort,
        evidence_port: EvidencePort,
    ) -> None:
        self.inference_port = inference_port
        self.execution_port = execution_port
        self.evidence_port = evidence_port
        self.adapter_factory = AdapterFactory()

    async def select_and_rank(
        self,
        tasks: list[Task],
        review_capacity: str,
        profile: AuthoringProfile,
        agent_authoring: bool,
    ) -> tuple[list[RankedTask], list[RankedTask], bool]:
        """Rank and admit tasks."""
        from qaas.proposals.models import ReviewCapacity, SelectionInput

        selector = TaskSelector(
            SelectionInput(
                tasks=tasks,
                review_capacity=ReviewCapacity(review_capacity),
                profile=profile,
                agent_authoring=agent_authoring,
            )
        )
        output = selector.select()
        return output.admitted, output.rejected, output.stop

    async def run_authoring_pipeline(
        self,
        task: Task,
        profile: AuthoringProfile,
        repo_root: Path,
        mode: AgentMode = AgentMode.DETERMINISTIC,
    ) -> Candidate:
        """Run the deterministic authoring pipeline for one task."""
        candidate_id = f"candidate-{uuid.uuid4().hex[:12]}"
        candidate = Candidate(
            candidate_id=candidate_id,
            mode=mode,
            status=CandidateStatus.PENDING,
        )
        budget = BudgetGuard(profile)
        parser = ConventionParser(repo_root)
        scaffold_generator = ScaffoldGenerator(parser)
        classifier = FailureClassifier()
        validator = PatchValidator(
            parser.detect_language(Path(task.target_path or "."))
        )
        machine = AuthoringStateMachine(
            budget=budget,
            scaffold_generator=scaffold_generator,
            failure_classifier=classifier,
            patch_validator=validator,
        )

        stage: AuthoringStage | None = machine.initial_stage()
        scaffold = None
        if task.target_path:
            scaffold = scaffold_generator.scaffold_for(Path(task.target_path))

        while stage is not None and candidate.status not in {
            CandidateStatus.SUCCEEDED,
            CandidateStatus.HALTED,
            CandidateStatus.REJECTED,
            CandidateStatus.FAILED,
        }:
            generation_stage = stage in {AuthoringStage.GENERATE, AuthoringStage.REPAIR}
            if generation_stage and not budget.check_model_calls(1):
                candidate.status = CandidateStatus.HALTED
                break
            if stage == AuthoringStage.EXECUTE:
                if not budget.check_execution_attempts(1):
                    candidate.status = CandidateStatus.HALTED
                    break
                command = self._derive_execution_command(task)
                if command is None:
                    candidate.status = CandidateStatus.HALTED
                    break
                result = await self.execution_port.run_tests(
                    command=command,
                    task_id=task.task_id,
                    run_id=candidate.candidate_id,
                )
                candidate, stage, attempt = machine.run_stage(
                    stage,
                    candidate,
                    exit_code=result["exit_code"],
                    stdout=result["stdout"],
                    stderr=result["stderr"],
                )
                budget.commit_execution_attempts(attempt.execution_count)
                budget.commit_actions(attempt.action_count)
                continue

            if stage == AuthoringStage.GENERATE:
                generated = await self._call_model(task, profile, stage)
                candidate, stage, attempt = machine.run_stage(
                    stage,
                    candidate,
                    scaffold=scaffold,
                    generated_body=generated,
                )
                budget.commit_model_calls(attempt.model_calls)
                budget.commit_actions(attempt.action_count)
                budget.commit_diff_lines(attempt.diff_lines)
            elif stage == AuthoringStage.REPAIR:
                if not (budget.check_model_calls(1) and budget.check_actions(2)):
                    candidate.status = CandidateStatus.HALTED
                    break
                generated = await self._call_model(task, profile, stage)
                candidate, stage, attempt = machine.run_stage(
                    stage,
                    candidate,
                    scaffold=scaffold,
                    generated_body=generated,
                )
                budget.commit_model_calls(attempt.model_calls)
                budget.commit_actions(attempt.action_count)
                budget.commit_diff_lines(attempt.diff_lines)
            elif stage == AuthoringStage.MINIMIZE:
                candidate, stage, attempt = machine.run_stage(
                    stage,
                    candidate,
                )
                budget.commit_diff_lines(attempt.diff_lines)
            else:
                candidate, stage, _attempt = machine.run_stage(
                    stage,
                    candidate,
                    scaffold=scaffold,
                )

        budget.record_candidate(candidate)
        return candidate

    def _derive_execution_command(self, task: Task) -> str | None:
        """Return the deterministic execution command from task context.

        Fail closed when no command is configured.
        """
        commands = task.context.test_commands
        if not commands:
            return None
        # Use the first configured command for deterministic execution.
        return commands[0]

    async def run_exploratory(
        self,
        charter: ExplorationCharter,
        profile: AuthoringProfile,
    ) -> ExplorationResult:
        """Run a bounded exploratory charter."""
        registry = ToolRegistry(
            allowed_tool_kinds=list(profile.allowed_tool_kinds),
            allowed_test_paths=[],
            allowed_hosts=profile.allowed_hosts,
            forbidden_hosts=profile.forbidden_hosts,
        )
        worker = ExploratoryWorker(charter, registry)
        return await worker.run_synthetic(reproduction_available=True)

    async def build_proposal(
        self,
        task: Task,
        candidate: Candidate,
        profile: AuthoringProfile,
    ) -> ProposalDraft:
        """Package a candidate into a reviewable ProposalDraft."""
        proposal_id = str(uuid.uuid4())
        evidence = [
            await self.evidence_port.link(
                proposal_id=proposal_id,
                artifact_id=f"ev-{candidate.candidate_id}",
                description="candidate generation evidence",
            )
        ]
        return ProposalDraft(
            proposal_id=proposal_id,
            task_id=task.task_id,
            profile_version=profile.profile_version,
            status=ProposalStatus.DRAFT,
            patch=candidate.patch,
            findings=candidate.findings,
            commands=candidate.commands,
            environment_provenance={
                "python": "synthetic",
                "profile_version": profile.profile_version,
                "mode": candidate.mode.value,
            },
            evidence_links=evidence,
            rationale=[
                "candidate produced through deterministic state machine",
                f"mode={candidate.mode.value}",
            ],
            limitations=[
                "requires independent review before publication",
                "model-generated assertions are not self-acceptance",
            ],
            questions=[
                "Does the patch cover the changed code?",
                "Are the oracles independently checkable?",
            ],
            candidates=[candidate],
            mode=candidate.mode,
        )

    async def evaluate_portfolio(
        self,
        configs: list[PortfolioConfig],
        task: Task,
        repo_root: Path,
    ) -> list[PortfolioResult]:
        """Evaluate a portfolio of authoring configurations and retain unique value."""
        results: list[PortfolioResult] = []
        accepted_patches: set[str] = set()
        for config in configs:
            if config.mode == AgentMode.DETERMINISTIC:
                candidate = await self._run_deterministic_adapter(task, config)
            else:
                candidate = await self._run_agent_adapter(task, config)
            accepted = bool(
                candidate.status == CandidateStatus.SUCCEEDED and candidate.patch
            )
            value = float(accepted)
            diff_lines = candidate.patch.count("\n") if candidate.patch else 0
            cost = sum(
                0.01 for a in candidate.attempts if a.model_calls > 0
            ) + 0.001 * len(candidate.attempts)
            unique = False
            if accepted:
                patch_key = _normalize_patch(candidate.patch or "")
                unique = patch_key not in accepted_patches
                if unique:
                    accepted_patches.add(patch_key)
            # Retain only if it adds unique qualified value.
            retained = unique and value > 0
            results.append(
                PortfolioResult(
                    config=config,
                    accepted_value=value,
                    reliability=float(accepted),
                    mean_diff_lines=float(diff_lines),
                    total_cost_usd=cost,
                    retained=retained,
                    unique=unique,
                )
            )
        # Voting is never counted as independent acceptance.
        return results

    async def _run_deterministic_adapter(
        self,
        task: Task,
        config: PortfolioConfig,
    ) -> Candidate:
        """Run the configured deterministic generator adapter."""
        generator = self.adapter_factory.get_generator_adapter("fake_deterministic")
        return await generator.generate(task, config.profile)

    async def _run_agent_adapter(
        self,
        task: Task,
        config: PortfolioConfig,
    ) -> Candidate:
        """Run the configured agent adapter (OpenHands, LangGraph, etc.)."""
        adapter_name = config.agent_adapter
        if adapter_name == "none":
            adapter_name = "fake_openhands"
        adapter = self.adapter_factory.get_agent_adapter(adapter_name)
        budget = BudgetGuard(config.profile)
        return await adapter.run(
            task,
            config.profile,
            config.mode,
            budget.summary(),
        )

    async def _call_model(
        self,
        task: Task,
        profile: AuthoringProfile,
        stage: AuthoringStage,
    ) -> str:
        """Call the inference port for a generation/repair stage."""
        if not profile.agent_authoring:
            return "def test_synthetic():\n    pass\n"
        schema = {
            "type": "object",
            "properties": {"body": {"type": "string"}},
            "required": ["body"],
        }
        messages = [
            {
                "role": "system",
                "content": "Generate a minimal, convention-aware test body.",
            },
            {
                "role": "user",
                "content": f"task={task.summary} stage={stage.value}",
            },
        ]
        result = await self.inference_port.structured_request(
            task_id=task.task_id,
            run_id=f"run-{uuid.uuid4().hex[:12]}",
            task_type=f"proposal_{stage.value}",
            output_schema=schema,
            messages=messages,
            context_bundle_digest=task.context.context_bundle_digest,
        )
        body: str = result.get("body", "    pass\n")
        return body


def _normalize_patch(patch: str) -> str:
    """Normalize a patch for uniqueness comparison."""
    return "\n".join(line.strip() for line in patch.splitlines() if line.strip())
