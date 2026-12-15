"""Tests for OFS v0.2.0 schema, cross-file invariant, and secret validation."""

import json
import shutil
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from conftest import read_md, read_yaml, write_md, write_yaml
from qaas.ofs import (
    OFLLoadError,
    OFSValidationError,
    collect_issues,
    load_factory,
    resolve_factory_path,
    scan_for_secrets,
    validate_factory,
    verify_provenance,
)


def assert_invalid(tree_path: Path, *expected_codes: str) -> OFSValidationError:
    with pytest.raises(OFSValidationError) as exc_info:
        validate_factory(load_factory(tree_path))
    codes = exc_info.value.codes()
    for code in expected_codes:
        assert code in codes, f"Expected {code} in {sorted(codes)}:\n{exc_info.value}"
    return exc_info.value


def mutate_factory(root: Path, mutator: Any) -> None:
    path = root / "factory.yaml"
    doc = read_yaml(path)
    mutator(doc)
    write_yaml(path, doc)


def mutate_worker(root: Path, name: str, mutator: Any) -> None:
    path = root / f"workers/{name}/worker.md"
    fm, body = read_md(path)
    mutator(fm)
    write_md(path, fm, body)


def mutate_runner(root: Path, mutator: Any) -> None:
    path = root / "runners/railway-sandbox.yaml"
    doc = read_yaml(path)
    mutator(doc)
    write_yaml(path, doc)


def add_blueprint(root: Path) -> None:
    def apply(factory: dict[str, Any]) -> None:
        factory["blueprint"] = {
            "worker": "foreman",
            "start": {"to": "run"},
            "stages": {
                "run": {
                    "worker": "qe-runner",
                    "prompt": "Run deterministic tests.",
                    "to": "end",
                }
            },
        }

    mutate_factory(root, apply)
    for name in ("foreman", "qe-runner", "evidence-reviewer"):
        mutate_worker(root, name, lambda fm: fm.pop("spawnableBy", None))


class TestValidTrees:
    @pytest.mark.parametrize("profile", ["consultancy-hosted", "client-hosted"])
    def test_shipped_templates_valid(self, templates_dir: Path, profile: str) -> None:
        tree = load_factory(templates_dir / profile)
        assert collect_issues(tree) == []
        validate_factory(tree)

    @pytest.mark.parametrize("fixture", ["valid-minimal", "valid-nested-blueprint"])
    def test_valid_fixtures(self, fixtures_dir: Path, fixture: str) -> None:
        tree = load_factory(fixtures_dir / fixture)
        assert collect_issues(tree) == []

    def test_provenance_intact(self) -> None:
        assert verify_provenance() == []


class TestOnDiskInvalidFixtures:
    @pytest.mark.parametrize(
        ("fixture", "codes"),
        [
            ("two-foremen", ("worker.foreman_count",)),
            ("missing-foreman", ("worker.foreman_count",)),
            ("unpinned-image", ("runner.unpinned_image",)),
            ("unpinned-sha", ("benchmark.unpinned_sha", "schema.benchmark_task")),
            (
                "secret-literal",
                (
                    "secret.plaintext_credential_key",
                    "secret.github_token",
                    "secret.credential_assignment",
                ),
            ),
            ("spawn-cycle", ("worker.spawn_cycle",)),
            ("blueprint-retry-ownership", ("blueprint.retry_ownership",)),
            ("scorer-acceptance-escalation", ("scorer.acceptance_escalation",)),
            ("cross-client-repo", ("xqaas.cross_engagement",)),
            ("hook-traversal", ("hook.path_invalid",)),
            ("webhook-credential-header", ("webhook.credential_header",)),
            ("automation-stage-overrides", ("automation.stage_overrides",)),
            ("blueprint-unreachable-end", ("blueprint.end_unreachable",)),
            ("benchmark-task-mismatch", ("benchmark.task_bijection",)),
        ],
    )
    def test_invalid_fixture_codes(
        self, fixtures_dir: Path, fixture: str, codes: tuple[str, ...]
    ) -> None:
        assert_invalid(fixtures_dir / fixture, *codes)

    def test_secret_values_are_redacted(self, fixtures_dir: Path) -> None:
        error = assert_invalid(fixtures_dir / "secret-literal", "secret.github_token")
        rendered = str(error) + json.dumps([asdict(issue) for issue in error.issues])
        assert "synthetic-plaintext-api-key-9876543210" not in rendered
        assert "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" not in rendered


class TestWorkerAndSpawnInvariants:
    def test_self_spawn_rejected(self, minimal_tree: Path) -> None:
        mutate_worker(
            minimal_tree,
            "qe-runner",
            lambda fm: fm.update({"spawnableBy": ["qe-runner"]}),
        )
        assert_invalid(minimal_tree, "worker.spawn_cycle")

    def test_unknown_spawnable_by_rejected(self, minimal_tree: Path) -> None:
        mutate_worker(
            minimal_tree,
            "foreman",
            lambda fm: fm.update({"spawnableBy": ["ghost-worker"]}),
        )
        assert_invalid(minimal_tree, "worker.spawnable_by_unknown")

    def test_empty_spawnable_by_allows_no_siblings(self, minimal_tree: Path) -> None:
        mutate_worker(
            minimal_tree, "foreman", lambda fm: fm.update({"spawnableBy": []})
        )
        assert collect_issues(load_factory(minimal_tree)) == []

    def test_spawnable_by_forbidden_with_blueprint(self, minimal_tree: Path) -> None:
        add_blueprint(minimal_tree)
        mutate_worker(
            minimal_tree,
            "foreman",
            lambda fm: fm.update({"spawnableBy": ["qe-runner"]}),
        )
        assert_invalid(minimal_tree, "worker.spawnable_by_with_blueprint")

    def test_zero_workers_rejected(self, minimal_tree: Path) -> None:
        shutil.rmtree(minimal_tree / "workers")
        assert_invalid(minimal_tree, "worker.none")

    def test_model_and_harness_mutually_exclusive(self, minimal_tree: Path) -> None:
        mutate_worker(
            minimal_tree,
            "qe-runner",
            lambda fm: fm.update(
                {"model": "other-model", "harness": {"type": "oz", "model": "m"}}
            ),
        )
        assert_invalid(minimal_tree, "schema.worker")

    def test_harness_type_unresolved(self, minimal_tree: Path) -> None:
        mutate_worker(
            minimal_tree,
            "qe-runner",
            lambda fm: fm.update({"harness": {"type": None, "reasoningLevel": "low"}}),
        )
        assert_invalid(minimal_tree, "inheritance.harness_type_unresolved")

    def test_harness_inherits_defaults(self, minimal_tree: Path) -> None:
        def set_harness(factory: dict[str, Any]) -> None:
            factory["workerDefaults"].pop("model")
            factory["workerDefaults"]["harness"] = {
                "type": "oz",
                "model": "synthetic-harness-model",
            }

        mutate_factory(minimal_tree, set_harness)
        mutate_worker(
            minimal_tree,
            "qe-runner",
            lambda fm: fm.update({"harness": {"reasoningLevel": "low"}}),
        )
        assert collect_issues(load_factory(minimal_tree)) == []


class TestBlueprintInvariants:
    def test_root_must_be_foreman(self, minimal_tree: Path) -> None:
        add_blueprint(minimal_tree)
        mutate_factory(
            minimal_tree,
            lambda f: f["blueprint"].update({"worker": "qe-runner"}),
        )
        assert_invalid(minimal_tree, "blueprint.root_not_foreman")

    def test_duplicate_stage_names_across_scopes(self, nested_tree: Path) -> None:
        def apply(factory: dict[str, Any]) -> None:
            scope = factory["blueprint"]["stages"]["execute-scope"]
            scope["stages"]["propose-fix"] = {
                "worker": "qe-runner",
                "prompt": "Duplicate name.",
                "to": "end",
            }

        mutate_factory(nested_tree, apply)
        assert_invalid(nested_tree, "blueprint.duplicate_stage")

    def test_unknown_stage_worker(self, minimal_tree: Path) -> None:
        add_blueprint(minimal_tree)
        mutate_factory(
            minimal_tree,
            lambda f: f["blueprint"]["stages"]["run"].update({"worker": "nobody"}),
        )
        assert_invalid(minimal_tree, "blueprint.unknown_worker")

    def test_foreman_staffed_in_nested_scope(self, nested_tree: Path) -> None:
        def apply(factory: dict[str, Any]) -> None:
            scope = factory["blueprint"]["stages"]["execute-scope"]
            scope["stages"]["unit-tests"]["worker"] = "foreman"

        mutate_factory(nested_tree, apply)
        assert_invalid(nested_tree, "blueprint.foreman_in_nested_scope")

    def test_containment_cycle_rejected(self, nested_tree: Path) -> None:
        def apply(factory: dict[str, Any]) -> None:
            scope = factory["blueprint"]["stages"]["execute-scope"]
            scope["stages"]["inner"] = {
                "worker": "evidence-reviewer",
                "start": {"to": "back-to-runner"},
                "stages": {
                    "back-to-runner": {
                        "worker": "qe-runner",
                        "prompt": "Cycle back to ancestor scope worker.",
                        "to": "end",
                    }
                },
                "to": "end",
            }

        mutate_factory(nested_tree, apply)
        assert_invalid(nested_tree, "blueprint.containment_cycle")

    def test_missing_prompt_file(self, nested_tree: Path) -> None:
        (nested_tree / "stages/propose-fix.md").unlink()
        assert_invalid(nested_tree, "blueprint.prompt_file")

    def test_prompt_file_traversal(self, nested_tree: Path) -> None:
        def apply(factory: dict[str, Any]) -> None:
            factory["blueprint"]["stages"]["propose-fix"]["prompt"] = {
                "file": "../outside.md"
            }

        mutate_factory(nested_tree, apply)
        assert_invalid(nested_tree, "blueprint.prompt_file")

    def test_proposal_requires_human_gate(self, nested_tree: Path) -> None:
        def apply(factory: dict[str, Any]) -> None:
            factory["blueprint"]["stages"]["propose-fix"].pop("gates")

        mutate_factory(nested_tree, apply)
        assert_invalid(nested_tree, "blueprint.missing_human_gate")

    def test_start_cannot_target_end(self, minimal_tree: Path) -> None:
        add_blueprint(minimal_tree)
        mutate_factory(
            minimal_tree, lambda f: f["blueprint"].update({"start": {"to": "end"}})
        )
        assert_invalid(minimal_tree, "blueprint.start_edge_invalid")

    def test_stage_edge_must_target_sibling_or_end(self, minimal_tree: Path) -> None:
        add_blueprint(minimal_tree)
        mutate_factory(
            minimal_tree,
            lambda f: f["blueprint"]["stages"]["run"].update({"to": "missing"}),
        )
        assert_invalid(minimal_tree, "blueprint.edge_invalid")

    def test_blueprint_cannot_authorize_external_effects(
        self, minimal_tree: Path
    ) -> None:
        add_blueprint(minimal_tree)
        mutate_factory(
            minimal_tree,
            lambda f: f["blueprint"].update(
                {"x-qaas": {"authorizesExternalEffects": True}}
            ),
        )
        assert_invalid(minimal_tree, "blueprint.external_effects")

    def test_blueprint_stage_cannot_own_retries(self, minimal_tree: Path) -> None:
        add_blueprint(minimal_tree)
        mutate_factory(
            minimal_tree,
            lambda f: f["blueprint"]["stages"]["run"].update(
                {"x-qaas": {"outerRetryOwner": "foreman"}}
            ),
        )
        assert_invalid(minimal_tree, "blueprint.retry_ownership")


class TestAutomationInvariants:
    def test_empty_triggers_rejected(self, minimal_tree: Path) -> None:
        path = minimal_tree / "automations/nightly/automation.md"
        fm, body = read_md(path)
        fm["triggers"] = []
        write_md(path, fm, body)
        assert_invalid(minimal_tree, "schema.automation", "automation.no_triggers")

    def test_worker_and_stage_mutually_exclusive(self, nested_tree: Path) -> None:
        path = nested_tree / "automations/stage-trigger/automation.md"
        fm, body = read_md(path)
        fm["worker"] = "qe-runner"
        write_md(path, fm, body)
        assert_invalid(nested_tree, "automation.target_conflict")

    def test_unknown_worker_target(self, minimal_tree: Path) -> None:
        path = minimal_tree / "automations/nightly/automation.md"
        fm, body = read_md(path)
        fm["worker"] = "missing"
        write_md(path, fm, body)
        assert_invalid(minimal_tree, "automation.unknown_worker")

    def test_stage_target_requires_blueprint(self, minimal_tree: Path) -> None:
        path = minimal_tree / "automations/nightly/automation.md"
        fm, body = read_md(path)
        fm.pop("worker")
        fm["stage"] = "run"
        write_md(path, fm, body)
        assert_invalid(minimal_tree, "automation.stage_requires_blueprint")

    def test_unknown_stage_target(self, nested_tree: Path) -> None:
        path = nested_tree / "automations/stage-trigger/automation.md"
        fm, body = read_md(path)
        fm["stage"] = "missing-stage"
        write_md(path, fm, body)
        assert_invalid(nested_tree, "automation.unknown_stage")

    def test_at_most_one_unnamed_schedule(self, minimal_tree: Path) -> None:
        path = minimal_tree / "automations/nightly/automation.md"
        fm, body = read_md(path)
        fm["triggers"] = [
            {
                "provider": "schedule",
                "event": "cron_fired",
                "schedule": {"cron": "@daily"},
            },
            {
                "provider": "schedule",
                "event": "cron_fired",
                "schedule": {"cron": "@hourly"},
            },
        ]
        write_md(path, fm, body)
        assert_invalid(minimal_tree, "automation.unnamed_schedule")

    def test_non_schedule_trigger_cannot_have_schedule(
        self, minimal_tree: Path
    ) -> None:
        path = minimal_tree / "automations/nightly/automation.md"
        fm, body = read_md(path)
        fm["triggers"] = [
            {
                "provider": "webhook",
                "event": "received",
                "schedule": {"name": "bad", "cron": "@daily"},
            }
        ]
        write_md(path, fm, body)
        assert_invalid(minimal_tree, "automation.non_schedule_cron")

    def test_scheduled_trigger_requires_cron(self, minimal_tree: Path) -> None:
        path = minimal_tree / "automations/nightly/automation.md"
        fm, body = read_md(path)
        fm["triggers"] = [{"provider": "schedule", "event": "cron_fired"}]
        write_md(path, fm, body)
        assert_invalid(minimal_tree, "schema.automation", "automation.missing_cron")

    def test_unknown_webhook_source(self, minimal_tree: Path) -> None:
        path = minimal_tree / "automations/nightly/automation.md"
        fm, body = read_md(path)
        fm["triggers"] = [
            {
                "provider": "webhook",
                "event": "received",
                "filter": {"source": "unknown"},
            }
        ]
        write_md(path, fm, body)
        assert_invalid(minimal_tree, "automation.unknown_webhook")


class TestRunnerWebhookScorerBenchmark:
    @pytest.mark.parametrize(
        ("os_name", "extra"),
        [
            ("macos", {"linux": {"dockerImage": "img@sha256:" + "b" * 64}}),
            ("windows", {"mac": {"version": "14"}}),
            ("linux", {"mac": {"version": "14"}}),
        ],
    )
    def test_runner_os_conflicts(
        self, minimal_tree: Path, os_name: str, extra: dict[str, Any]
    ) -> None:
        def apply(doc: dict[str, Any]) -> None:
            doc["platform"] = {"os": os_name, **extra}

        mutate_runner(minimal_tree, apply)
        assert_invalid(minimal_tree, "runner.os_conflict")

    def test_runner_missing_linux_image(self, minimal_tree: Path) -> None:
        mutate_runner(minimal_tree, lambda d: d["platform"].update({"linux": {}}))
        assert_invalid(minimal_tree, "runner.missing_image")

    def test_runner_m0_invariant_enforced(self, minimal_tree: Path) -> None:
        mutate_runner(
            minimal_tree,
            lambda d: d["x-qaas"].update({"checkpointCredentials": True}),
        )
        assert_invalid(minimal_tree, "runner.m0_invariant")

    def test_unknown_runner_reference(self, minimal_tree: Path) -> None:
        mutate_worker(
            minimal_tree, "qe-runner", lambda fm: fm.update({"runner": "missing"})
        )
        assert_invalid(minimal_tree, "runner.unknown")

    def test_webhook_signature_rules(self, minimal_tree: Path) -> None:
        path = minimal_tree / "webhooks/synthetic-source.yaml"
        doc = read_yaml(path)
        doc["authMode"] = "token"
        write_yaml(path, doc)
        assert_invalid(minimal_tree, "webhook.auth_rules")

    def test_webhook_invalid_header_name(self, minimal_tree: Path) -> None:
        path = minimal_tree / "webhooks/synthetic-source.yaml"
        doc = read_yaml(path)
        doc["deliveryIdHeader"] = "Bad Header"
        write_yaml(path, doc)
        assert_invalid(minimal_tree, "webhook.invalid_header")

    def test_webhook_undeclared_secret(self, minimal_tree: Path) -> None:
        path = minimal_tree / "webhooks/synthetic-source.yaml"
        doc = read_yaml(path)
        doc["secretName"] = "SYNTHETIC_UNDECLARED_KEY"
        write_yaml(path, doc)
        assert_invalid(minimal_tree, "webhook.undeclared_secret")

    def test_scorer_empty_rubric(self, minimal_tree: Path) -> None:
        path = minimal_tree / "scorers/empty/scorer.md"
        write_md(
            path,
            {
                "name": "empty",
                "workers": ["qe-runner"],
                "passingScore": 0.5,
                "labels": [
                    {"value": "yes", "score": 1.0},
                    {"value": "no", "score": 0.0},
                ],
            },
            "   \n",
        )
        assert_invalid(minimal_tree, "scorer.empty_rubric")

    def test_scorer_duplicate_name(self, minimal_tree: Path) -> None:
        for slug in ("one", "two"):
            write_md(
                minimal_tree / f"scorers/{slug}/scorer.md",
                {
                    "name": "duplicate-scorer",
                    "workers": ["qe-runner"],
                    "passingScore": 0.5,
                    "labels": [
                        {"value": "yes", "score": 1.0},
                        {"value": "no", "score": 0.0},
                    ],
                },
                "Rubric.",
            )
        assert_invalid(minimal_tree, "scorer.duplicate_name")

    def test_scorer_unknown_worker(self, minimal_tree: Path) -> None:
        write_md(
            minimal_tree / "scorers/bad/scorer.md",
            {
                "name": "bad",
                "workers": ["ghost"],
                "passingScore": 0.5,
                "labels": [
                    {"value": "yes", "score": 1.0},
                    {"value": "no", "score": 0.0},
                ],
            },
            "Rubric.",
        )
        assert_invalid(minimal_tree, "scorer.unknown_worker")

    def test_scorer_stage_requires_blueprint(self, minimal_tree: Path) -> None:
        write_md(
            minimal_tree / "scorers/stage/scorer.md",
            {
                "name": "stage",
                "stages": ["run"],
                "passingScore": 0.5,
                "labels": [
                    {"value": "yes", "score": 1.0},
                    {"value": "no", "score": 0.0},
                ],
            },
            "Rubric.",
        )
        assert_invalid(minimal_tree, "scorer.stage_requires_blueprint")

    def test_scorer_unknown_stage(self, nested_tree: Path) -> None:
        path = nested_tree / "scorers/stage-quality/scorer.md"
        fm, body = read_md(path)
        fm["stages"] = ["missing"]
        write_md(path, fm, body)
        assert_invalid(nested_tree, "scorer.unknown_stage")

    def test_scorer_label_span_and_uniqueness(self, minimal_tree: Path) -> None:
        write_md(
            minimal_tree / "scorers/span/scorer.md",
            {
                "name": "span",
                "workers": ["qe-runner"],
                "passingScore": 0.5,
                "labels": [
                    {"value": "high", "score": 0.9},
                    {"value": "high", "score": 1.0},
                ],
            },
            "Rubric.",
        )
        assert_invalid(
            minimal_tree, "scorer.duplicate_label", "scorer.passing_score_span"
        )

    def test_scorer_sampling_disabled_in_m0(self, minimal_tree: Path) -> None:
        write_md(
            minimal_tree / "scorers/sampled/scorer.md",
            {
                "name": "sampled",
                "workers": ["qe-runner"],
                "passingScore": 0.5,
                "samplingRate": 25,
                "labels": [
                    {"value": "yes", "score": 1.0},
                    {"value": "no", "score": 0.0},
                ],
            },
            "Rubric.",
        )
        assert_invalid(minimal_tree, "scorer.sampling_enabled")

    def test_scorer_cannot_authorize_effects(self, minimal_tree: Path) -> None:
        write_md(
            minimal_tree / "scorers/effects/scorer.md",
            {
                "name": "effects",
                "workers": ["qe-runner"],
                "passingScore": 0.5,
                "samplingRate": 0,
                "labels": [
                    {"value": "yes", "score": 1.0},
                    {"value": "no", "score": 0.0},
                ],
                "x-qaas": {
                    "llmJudgeEnabled": False,
                    "grantsAcceptance": False,
                    "authorizesExternalEffects": True,
                    "advisoryOnly": True,
                },
            },
            "Rubric.",
        )
        assert_invalid(minimal_tree, "scorer.acceptance_escalation")

    def test_benchmark_duplicate_suite_and_config(self, minimal_tree: Path) -> None:
        for slug in ("b1", "b2"):
            write_yaml(
                minimal_tree / f"benchmarks/{slug}/suite.yaml",
                {
                    "name": "same-suite",
                    "worker": "qe-runner",
                    "tasks": [],
                    "configurations": [
                        {
                            "name": "cfg",
                            "workers": [{"worker": "qe-runner", "model": "m"}],
                        },
                        {"name": "cfg", "workers": [{"worker": "ghost", "model": "m"}]},
                    ],
                },
            )
        assert_invalid(
            minimal_tree,
            "benchmark.duplicate_suite_name",
            "benchmark.duplicate_configuration",
            "benchmark.unknown_worker",
        )

    def test_benchmark_stage_requires_blueprint(self, minimal_tree: Path) -> None:
        write_yaml(
            minimal_tree / "benchmarks/bs/suite.yaml",
            {"name": "bs", "stage": "run", "tasks": []},
        )
        assert_invalid(minimal_tree, "benchmark.stage_requires_blueprint")

    def test_benchmark_unknown_stage(self, nested_tree: Path) -> None:
        path = nested_tree / "benchmarks/stage-smoke/suite.yaml"
        doc = read_yaml(path)
        doc["stage"] = "missing"
        write_yaml(path, doc)
        assert_invalid(nested_tree, "benchmark.unknown_stage")

    def test_benchmark_sha_mismatch(self, minimal_tree: Path) -> None:
        write_yaml(
            minimal_tree / "benchmarks/bm/tasks/t1.yaml",
            {
                "title": "T1",
                "prompt": "Run.",
                "successCriteria": "Pass.",
                "startingRepoRefs": ["github.com:syn-org/syn-repo@" + "c" * 40],
            },
        )
        write_yaml(
            minimal_tree / "benchmarks/bm/suite.yaml",
            {"name": "bm", "worker": "qe-runner", "tasks": ["t1"]},
        )
        assert_invalid(minimal_tree, "benchmark.sha_mismatch")

    def test_benchmark_unknown_repo(self, minimal_tree: Path) -> None:
        write_yaml(
            minimal_tree / "benchmarks/bm/tasks/t1.yaml",
            {
                "title": "T1",
                "prompt": "Run.",
                "successCriteria": "Pass.",
                "startingRepoRefs": [
                    {
                        "codeForge": "github",
                        "owner": "other",
                        "repo": "repo",
                        "ref": "d" * 40,
                    }
                ],
            },
        )
        write_yaml(
            minimal_tree / "benchmarks/bm/suite.yaml",
            {"name": "bm", "worker": "qe-runner", "tasks": ["t1"]},
        )
        assert_invalid(minimal_tree, "benchmark.unknown_repo")


class TestReposHooksAndExtensions:
    def test_multi_forge_requires_code_forge(self, minimal_tree: Path) -> None:
        def apply(factory: dict[str, Any]) -> None:
            factory["codeForges"] = ["github", "gitlab"]
            factory["repositories"][0].pop("codeForge")

        mutate_factory(minimal_tree, apply)
        assert_invalid(minimal_tree, "factory.repo_codeforge_required")

    def test_unknown_forge_rejected(self, minimal_tree: Path) -> None:
        mutate_factory(
            minimal_tree,
            lambda f: f["repositories"][0].update({"codeForge": "bitbucket"}),
        )
        assert_invalid(minimal_tree, "factory.repo_codeforge_unknown")

    def test_duplicate_repo_rejected(self, minimal_tree: Path) -> None:
        def apply(factory: dict[str, Any]) -> None:
            repo = dict(factory["repositories"][0])
            repo.pop("deferred", None)
            factory["repositories"].append(repo)

        mutate_factory(minimal_tree, apply)
        assert_invalid(minimal_tree, "factory.duplicate_repo")

    def test_required_repos_must_match(self, minimal_tree: Path) -> None:
        mutate_worker(
            minimal_tree,
            "qe-runner",
            lambda fm: fm.update(
                {"requiredRepos": [{"owner": "other", "name": "unknown"}]}
            ),
        )
        assert_invalid(minimal_tree, "repo.required_unknown")

    def test_hook_without_repo_must_be_absolute(self, minimal_tree: Path) -> None:
        mutate_worker(
            minimal_tree,
            "qe-runner",
            lambda fm: fm.update(
                {"hooks": [{"format": "cursor", "path": "relative/hooks"}]}
            ),
        )
        assert_invalid(minimal_tree, "hook.path_not_absolute")

    def test_hook_unsupported_format_rejected(self, minimal_tree: Path) -> None:
        mutate_factory(
            minimal_tree,
            lambda f: f["x-qaas"].update({"supportedHookFormats": []}),
        )
        assert_invalid(minimal_tree, "hook.unsupported_format")

    def test_hook_windows_absolute_path(self, minimal_tree: Path) -> None:
        mutate_runner(minimal_tree, lambda d: d["platform"].update({"os": "windows"}))
        mutate_worker(
            minimal_tree,
            "qe-runner",
            lambda fm: fm.update(
                {"hooks": [{"format": "cursor", "path": "C:\\hooks"}]}
            ),
        )
        assert_invalid(minimal_tree, "schema.runner")

    def test_default_deny_egress_required(self, minimal_tree: Path) -> None:
        mutate_factory(minimal_tree, lambda f: f.pop("networkPolicy"))
        mutate_worker(minimal_tree, "foreman", lambda fm: fm.pop("networkPolicy"))
        assert_invalid(minimal_tree, "network.default_deny_required")

    def test_x_qaas_missing(self, minimal_tree: Path) -> None:
        mutate_factory(minimal_tree, lambda f: f.pop("x-qaas"))
        assert_invalid(minimal_tree, "xqaas.missing")

    def test_x_qaas_agents_must_be_disabled(self, minimal_tree: Path) -> None:
        mutate_factory(
            minimal_tree, lambda f: f["x-qaas"].update({"agentsEnabled": True})
        )
        assert_invalid(minimal_tree, "xqaas.schema", "xqaas.agents_enabled")

    def test_client_hosted_inference_no_fallback(self, minimal_tree: Path) -> None:
        def apply(factory: dict[str, Any]) -> None:
            factory["x-qaas"]["profile"] = "client_hosted"
            factory["x-qaas"]["railway"]["ownership"] = "client"
            factory["x-qaas"]["inference"]["mode"] = "fail_closed"
            factory["x-qaas"]["inference"]["allowConsultancyFallback"] = True

        mutate_factory(minimal_tree, apply)
        assert_invalid(minimal_tree, "xqaas.client_inference_fallback", "xqaas.schema")

    def test_client_hosted_ownership_required(self, minimal_tree: Path) -> None:
        def apply(factory: dict[str, Any]) -> None:
            factory["x-qaas"]["profile"] = "client_hosted"
            factory["x-qaas"]["inference"]["mode"] = "fail_closed"

        mutate_factory(minimal_tree, apply)
        assert_invalid(minimal_tree, "xqaas.client_ownership")

    def test_client_hosted_shared_state_forbidden(self, minimal_tree: Path) -> None:
        def apply(factory: dict[str, Any]) -> None:
            factory["x-qaas"]["profile"] = "client_hosted"
            factory["x-qaas"]["railway"]["ownership"] = "client"
            factory["x-qaas"]["inference"]["mode"] = "fail_closed"
            factory["x-qaas"]["stateIsolation"]["sharedRuntimeState"] = True

        mutate_factory(minimal_tree, apply)
        assert_invalid(minimal_tree, "xqaas.shared_state")

    def test_foreman_must_be_routing_only(self, minimal_tree: Path) -> None:
        def apply(fm: dict[str, Any]) -> None:
            fm["x-qaas"]["executionMode"] = "deterministic_sandbox"
            fm["x-qaas"]["runnerProfileRef"] = (
                "qaas://runner-profiles/railway-sandbox-qe@v1.0.0"
            )
            fm["x-qaas"]["egressPolicyRef"] = (
                "qaas://egress-policies/default-deny-qe@v1.0.0"
            )
            fm["x-qaas"]["evidenceProfileRef"] = (
                "qaas://evidence-profiles/complete-bundle@v1.0.0"
            )

        mutate_worker(minimal_tree, "foreman", apply)
        assert_invalid(minimal_tree, "xqaas.foreman_side_effects")

    def test_worker_profile_ref_must_match_factory(self, minimal_tree: Path) -> None:
        mutate_worker(
            minimal_tree,
            "qe-runner",
            lambda fm: fm["x-qaas"].update(
                {"egressPolicyRef": "qaas://egress-policies/other@v1.0.0"}
            ),
        )
        assert_invalid(minimal_tree, "xqaas.profile_ref_mismatch")

    def test_worker_engagement_must_match_factory(self, minimal_tree: Path) -> None:
        mutate_worker(
            minimal_tree,
            "qe-runner",
            lambda fm: fm["x-qaas"].update({"engagementRef": "syn-eng-other-99"}),
        )
        assert_invalid(minimal_tree, "xqaas.cross_engagement")

    def test_skill_validation(self, minimal_tree: Path) -> None:
        write_md(
            minimal_tree / "skills/bad-skill/SKILL.md",
            {"name": "wrong-name", "description": " "},
            " ",
        )
        assert_invalid(
            minimal_tree,
            "skill.name_mismatch",
            "skill.missing_description",
            "skill.empty_body",
        )

    def test_duplicate_global_skill_rejected(self, minimal_tree: Path) -> None:
        write_md(
            minimal_tree / "skills/nested/shared-skill/SKILL.md",
            {"name": "shared-skill", "description": "Duplicate."},
            "Body.",
        )
        assert_invalid(minimal_tree, "skill.duplicate_name")


class TestSecretScannerAndProvenance:
    @pytest.mark.parametrize(
        "snippet",
        [
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "AKIA" + "1234567890ABCDEF",
            "sk-ant-" + "a" * 30,
            "xoxb-" + "1234567890-abcdef",
            "Authorization: Bearer " + "t" * 24,
            "https://user:hunter2@example.com/repo",
        ],
    )
    def test_token_patterns_detected_and_redacted(self, snippet: str) -> None:
        findings = scan_for_secrets({"worker.md": snippet.encode()})
        assert findings
        assert all(snippet not in f.detail for f in findings)

    def test_env_inline_secret_detected(self, minimal_tree: Path) -> None:
        mutate_worker(
            minimal_tree,
            "qe-runner",
            lambda fm: fm.update(
                {
                    "mcpServers": {
                        "remote": {
                            "command": "npx",
                            "env": {"GENERIC": "0123456789abcdef" * 3},
                        }
                    }
                }
            ),
        )
        assert_invalid(minimal_tree, "secret.embedded_env_secret")

    def test_env_secret_reference_allowed(self, minimal_tree: Path) -> None:
        mutate_worker(
            minimal_tree,
            "qe-runner",
            lambda fm: fm.update(
                {
                    "mcpServers": {
                        "remote": {
                            "command": "npx",
                            "env": {"GENERIC": "${SYNTHETIC_MINI_TOKEN}"},
                        }
                    }
                }
            ),
        )
        assert collect_issues(load_factory(minimal_tree)) == []

    def test_provenance_detects_tampering(
        self, templates_dir: Path, tmp_path: Path
    ) -> None:
        upstream_copy = tmp_path / "upstream"
        shutil.copytree(templates_dir / "upstream", upstream_copy)
        spec = upstream_copy / "SPEC.md"
        spec.write_text(
            spec.read_text(encoding="utf-8") + "\ntampered\n", encoding="utf-8"
        )
        codes = {i.code for i in verify_provenance(upstream_copy)}
        assert "provenance.sha256_mismatch" in codes

    def test_provenance_detects_missing_and_bad_metadata(
        self, templates_dir: Path, tmp_path: Path
    ) -> None:
        upstream_copy = tmp_path / "upstream"
        shutil.copytree(templates_dir / "upstream", upstream_copy)
        (upstream_copy / "LICENSE").unlink()
        prov_path = upstream_copy / "PROVENANCE.json"
        prov = json.loads(prov_path.read_text(encoding="utf-8"))
        prov["revision"] = "0" * 40
        prov_path.write_text(json.dumps(prov), encoding="utf-8")
        codes = {i.code for i in verify_provenance(upstream_copy)}
        assert "provenance.metadata" in codes
        assert "provenance.file_missing" in codes

    def test_provenance_missing_file(self, tmp_path: Path) -> None:
        codes = {i.code for i in verify_provenance(tmp_path)}
        assert "provenance.missing" in codes

    def test_symlink_in_blueprint_prompt(self, nested_tree: Path) -> None:
        real = nested_tree / "stages/propose-fix.md"
        link = nested_tree / "stages/linked.md"
        link.symlink_to(real)
        with pytest.raises(OFLLoadError, match="Symlinks are not permitted"):
            resolve_factory_path(nested_tree, "stages/linked.md")
        with pytest.raises(OFLLoadError, match="Symlinks are not permitted"):
            load_factory(nested_tree)
