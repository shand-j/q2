"""Deterministic mapping of validated OFS v0.2.0 trees to internal QaaS config.

Temporal remains the sole owner of outer retries and side effects, agents and
LLM-as-a-judge scorers are disabled in M0/M1, blueprints never own outer retries
or external effects, and scorers never grant acceptance or external effects.
"""

import hashlib
import json
from pathlib import Path
from typing import Any

from qaas.ofs.loader import load_factory, resolve_factory_path
from qaas.ofs.models import (
    JsonDict,
    LoadedFactory,
    OFSMappingError,
    RenderedFactory,
)
from qaas.ofs.validator import default_templates_dir, validate_factory


def _as_dict(value: Any) -> JsonDict:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _repo_sort_key(repo: JsonDict) -> tuple[str, str, str]:
    return (str(repo["code_forge"]), str(repo["owner"]), str(repo["name"]))


def _map_repo_ref(ref: JsonDict) -> JsonDict:
    return {
        "owner": ref.get("owner"),
        "name": ref.get("name"),
        "code_forge": ref.get("codeForge"),
    }


def _map_repo_refs(refs: Any) -> list[JsonDict]:
    return sorted(
        (_map_repo_ref(_as_dict(r)) for r in _as_list(refs)), key=_repo_sort_key
    )


def _map_hooks(hooks: list[JsonDict]) -> list[JsonDict]:
    mapped: list[JsonDict] = []
    for hook in hooks:
        item: JsonDict = {
            "format": hook.get("format"),
            "path": hook.get("path"),
            "strict": bool(hook.get("strict", False)),
            "on_ask": hook.get("onAsk", "deny"),
            "allow_deferred": bool(hook.get("allowDeferred", False)),
        }
        if isinstance(hook.get("repository"), dict):
            item["repository"] = _map_repo_ref(hook["repository"])
        mapped.append(item)
    return mapped


def _resolve_model_binding(
    fm: JsonDict, defaults: JsonDict
) -> tuple[str | None, str | None]:
    default_harness = _as_dict(defaults.get("harness"))
    if isinstance(fm.get("model"), str):
        return fm["model"], "default"
    harness = fm.get("harness")
    if isinstance(harness, dict):
        model = harness.get("model")
        if not isinstance(model, str) or not model:
            model = default_harness.get("model") or defaults.get("model")
        htype = harness.get("type")
        if not isinstance(htype, str) or not htype:
            htype = default_harness.get("type") or "default"
        return (model if isinstance(model, str) else None), htype
    if isinstance(defaults.get("model"), str):
        return defaults["model"], "default"
    model = default_harness.get("model")
    htype = default_harness.get("type")
    return (
        model if isinstance(model, str) else None,
        htype if isinstance(htype, str) else None,
    )


def _visible_skills(tree: LoadedFactory, worker_name: str) -> list[str]:
    visible: dict[str, str] = {}
    for rel_path in tree.skills:
        parts = rel_path.split("/")
        if parts[0] == "skills":
            visible[parts[-2]] = rel_path
    prefix = f"workers/{worker_name}/skills/"
    for rel_path in tree.skills:
        if rel_path.startswith(prefix):
            visible[rel_path.split("/")[-2]] = rel_path
    return sorted(visible)


def _map_edges(edges: Any) -> Any:
    if isinstance(edges, str):
        return edges
    return [
        {"stage": _as_dict(item).get("stage"), "when": _as_dict(item).get("when")}
        for item in _as_list(edges)
    ]


def _map_scope(scope: JsonDict, tree: LoadedFactory) -> JsonDict:
    stages: dict[str, JsonDict] = {}
    for name, raw_stage in _as_dict(scope.get("stages")).items():
        stage = _as_dict(raw_stage)
        prompt = stage.get("prompt")
        if isinstance(prompt, dict) and isinstance(prompt.get("file"), str):
            file_rel = prompt["file"]
            prompt_file = resolve_factory_path(tree.root, file_rel)
            prompt_data: JsonDict = {
                "file": file_rel,
                "sha256": hashlib.sha256(prompt_file.read_bytes()).hexdigest(),
            }
        else:
            prompt_data = {"inline": prompt}
        stage_ext = _as_dict(stage.get("x-qaas"))
        mapped_stage: JsonDict = {
            "display_name": stage.get("displayName"),
            "worker": stage.get("worker"),
            "inputs": stage.get("inputs"),
            "outputs": stage.get("outputs"),
            "prompt": prompt_data,
            "to": _map_edges(stage.get("to")),
            "gates": {
                gate_name: {
                    "when": _as_dict(gate).get("when"),
                    "prompt": _as_dict(gate).get("prompt"),
                    "outputs": _as_dict(gate).get("outputs"),
                }
                for gate_name, gate in _as_dict(stage.get("gates")).items()
            },
            "side_effect_class": stage_ext.get("sideEffectClass", "none"),
            "outer_retry_owner": stage_ext.get("outerRetryOwner", "temporal"),
            "direct_production_deploy_allowed": stage_ext.get(
                "directProductionDeployAllowed", False
            ),
        }
        if isinstance(stage.get("start"), dict) and isinstance(
            stage.get("stages"), dict
        ):
            mapped_stage["scope"] = _map_scope(stage, tree)
        stages[name] = mapped_stage
    return {
        "start": {"to": _map_edges(_as_dict(scope.get("start")).get("to"))},
        "stages": stages,
    }


def _map_workers(tree: LoadedFactory) -> tuple[dict[str, JsonDict], dict[str, Any]]:
    factory = tree.factory
    defaults = _as_dict(factory.get("workerDefaults"))
    default_secrets = [
        s for s in _as_list(defaults.get("secrets")) if isinstance(s, str)
    ]
    default_hooks = [_as_dict(h) for h in _as_list(defaults.get("hooks"))]
    factory_hooks = [_as_dict(h) for h in _as_list(factory.get("hooks"))]
    factory_policy = (
        _as_dict(factory.get("networkPolicy"))
        if isinstance(factory.get("networkPolicy"), dict)
        else None
    )
    workers: dict[str, JsonDict] = {}
    worker_policies: dict[str, Any] = {}
    for name, doc in tree.workers.items():
        fm = doc.frontmatter
        wext = _as_dict(fm.get("x-qaas"))
        model, harness_type = _resolve_model_binding(fm, defaults)
        secrets = (
            [s for s in _as_list(fm.get("secrets")) if isinstance(s, str)]
            if "secrets" in fm
            else default_secrets
        )
        policy = (
            _as_dict(fm.get("networkPolicy"))
            if isinstance(fm.get("networkPolicy"), dict)
            else factory_policy
        )
        worker_policies[name] = policy
        worker_hooks = (
            [_as_dict(h) for h in _as_list(fm.get("hooks"))]
            if "hooks" in fm
            else default_hooks
        )
        workers[name] = {
            "role": fm.get("workerRole") or "custom",
            "description": fm.get("description"),
            "model": model,
            "harness_type": harness_type,
            "model_invocation_enabled": False,
            "runner": fm.get("runner") or defaults.get("runner"),
            "secrets": sorted(set(secrets)),
            "required_repos": _map_repo_refs(fm.get("requiredRepos")),
            "hooks": _map_hooks([*worker_hooks, *factory_hooks]),
            "spawnable_by": (
                sorted(w for w in _as_list(fm.get("spawnableBy")) if isinstance(w, str))
                if "spawnableBy" in fm
                else None
            ),
            "skills": _visible_skills(tree, name),
            "prompt_sha256": _sha256_text(doc.body),
            "engagement_ref": wext.get("engagementRef"),
            "execution_mode": wext.get("executionMode"),
            "side_effect_owner": wext.get("sideEffectOwner", "temporal"),
            "outer_retry_owner": wext.get("outerRetryOwner", "temporal"),
            "direct_side_effects_allowed": wext.get("directSideEffectsAllowed", False),
            "can_grant_acceptance": wext.get("canGrantAcceptance", False),
            "runner_profile_ref": wext.get("runnerProfileRef"),
            "acceptance_profile_ref": wext.get("acceptanceProfileRef"),
            "egress_policy_ref": wext.get("egressPolicyRef"),
            "evidence_profile_ref": wext.get("evidenceProfileRef"),
        }
    return workers, worker_policies


def _map_runners(tree: LoadedFactory) -> dict[str, JsonDict]:
    runners: dict[str, JsonDict] = {}
    for name, runner_doc in tree.runners.items():
        platform = _as_dict(runner_doc.get("platform"))
        linux = _as_dict(platform.get("linux"))
        shape = _as_dict(runner_doc.get("instanceShape"))
        caps = _as_dict(runner_doc.get("capabilities"))
        rext = _as_dict(runner_doc.get("x-qaas"))
        image = linux.get("dockerImage")
        digest = (
            image.split("@", 1)[1] if isinstance(image, str) and "@" in image else None
        )
        runners[name] = {
            "description": runner_doc.get("description"),
            "os": platform.get("os", "linux"),
            "arch": platform.get("arch"),
            "docker_image": image,
            "image_digest": digest,
            "vcpus": shape.get("vcpus"),
            "memory_gb": shape.get("memoryGb"),
            "computer_use": bool(caps.get("computerUse", False)),
            "setup_commands": list(_as_list(runner_doc.get("setupCommands"))),
            "railway_sandbox": {
                "engagement_ref": rext.get("engagementRef"),
                "platform": rext.get("platform"),
                "network_isolation": rext.get("networkIsolation"),
                "default_deny_egress": rext.get("defaultDenyEgress"),
                "non_root_user": rext.get("nonRootUser"),
                "fresh_vm_per_shard": rext.get("freshVmPerShard"),
                "checkpoint_credentials": rext.get("checkpointCredentials"),
                "allow_provider_control_access": rext.get("allowProviderControlAccess"),
                "allow_cloud_metadata_access": rext.get("allowCloudMetadataAccess"),
                "egress_policy_ref": rext.get("egressPolicyRef"),
                "runner_profile_ref": rext.get("runnerProfileRef"),
                "idle_timeout_seconds": rext.get("idleTimeoutSeconds"),
                "max_output_bytes": rext.get("maxOutputBytes"),
            },
        }
    return runners


def _map_repositories(tree: LoadedFactory) -> list[JsonDict]:
    factory = tree.factory
    forges = [f for f in _as_list(factory.get("codeForges")) if isinstance(f, str)]
    repositories: list[JsonDict] = []
    for raw_repo in _as_list(factory.get("repositories")):
        repo = _as_dict(raw_repo)
        rext = _as_dict(repo.get("x-qaas"))
        forge = repo.get("codeForge")
        if forge is None and len(forges) == 1:
            forge = forges[0]
        repositories.append(
            {
                "owner": repo.get("owner"),
                "name": repo.get("name"),
                "code_forge": forge,
                "deferred": bool(repo.get("deferred", False)),
                "engagement_ref": rext.get("engagementRef"),
                "pinned_commit_sha": rext.get("pinnedCommitSha"),
                "allowed_workspace_refs": sorted(
                    w
                    for w in _as_list(rext.get("allowedWorkspaceRefs"))
                    if isinstance(w, str)
                ),
            }
        )
    return sorted(repositories, key=_repo_sort_key)


def _map_automations(tree: LoadedFactory, foreman: str | None) -> dict[str, JsonDict]:
    automations: dict[str, JsonDict] = {}
    for name, auto_doc in tree.automations.items():
        fm = auto_doc.frontmatter
        aext = _as_dict(fm.get("x-qaas"))
        automations[name] = {
            "display_name": fm.get("displayName"),
            "enabled": bool(fm.get("enabled", True)),
            "worker": fm.get("worker") or foreman,
            "stage": fm.get("stage"),
            "triggers": list(_as_list(fm.get("triggers"))),
            "required_repos": _map_repo_refs(fm.get("requiredRepos")),
            "prompt_sha256": _sha256_text(auto_doc.body),
            "engagement_ref": aext.get("engagementRef"),
            "deduplicate_by_delivery_id": aext.get("deduplicateByDeliveryId"),
            "idempotency_owner": "temporal",
            "direct_side_effects_allowed": aext.get("directSideEffectsAllowed", False),
        }
    return automations


def _map_webhooks(tree: LoadedFactory) -> dict[str, JsonDict]:
    webhooks: dict[str, JsonDict] = {}
    for name, hook_doc in tree.webhooks.items():
        wext = _as_dict(hook_doc.get("x-qaas"))
        webhooks[name] = {
            "auth_mode": hook_doc.get("authMode", "token"),
            "signature_scheme": hook_doc.get("signatureScheme"),
            "secret_name": hook_doc.get("secretName"),
            "delivery_id_header": hook_doc.get("deliveryIdHeader"),
            "enabled": bool(hook_doc.get("enabled", True)),
            "require_delivery_id": wext.get("requireDeliveryId"),
            "deduplicate_before_dispatch": wext.get("deduplicateBeforeDispatch"),
        }
    return webhooks


def _map_scorers(tree: LoadedFactory) -> dict[str, JsonDict]:
    scorers: dict[str, JsonDict] = {}
    for slug, scorer_doc in tree.scorers.items():
        fm = scorer_doc.frontmatter
        sext = _as_dict(fm.get("x-qaas"))
        labels = [
            {
                "value": _as_dict(label).get("value"),
                "score": _as_dict(label).get("score"),
                "description": _as_dict(label).get("description"),
            }
            for label in _as_list(fm.get("labels"))
        ]
        labels.sort(key=lambda label: str(label["value"]))
        scorers[slug] = {
            "name": fm.get("name"),
            "workers": sorted(
                w for w in _as_list(fm.get("workers")) if isinstance(w, str)
            ),
            "stages": sorted(
                s for s in _as_list(fm.get("stages")) if isinstance(s, str)
            ),
            "scope_mode": fm.get("scopeMode"),
            "passing_score": fm.get("passingScore"),
            "labels": labels,
            "sampling_rate": fm.get("samplingRate", 100),
            "llm_judge_enabled": sext.get("llmJudgeEnabled", False),
            "grants_acceptance": sext.get("grantsAcceptance", False),
            "authorizes_external_effects": sext.get("authorizesExternalEffects", False),
            "advisory_only": sext.get("advisoryOnly", True),
            "rubric_sha256": _sha256_text(scorer_doc.body),
        }
    return scorers


def _map_benchmarks(tree: LoadedFactory) -> dict[str, JsonDict]:
    benchmarks: dict[str, JsonDict] = {}
    for slug, suite in tree.benchmark_suites.items():
        configurations: list[JsonDict] = []
        for raw_cfg in _as_list(suite.get("configurations")):
            cfg = _as_dict(raw_cfg)
            overrides: list[JsonDict] = []
            for raw_override in _as_list(cfg.get("workers")):
                override = _as_dict(raw_override)
                harness = override.get("harness")
                overrides.append(
                    {
                        "worker": override.get("worker"),
                        "model": override.get("model"),
                        "harness": (
                            {
                                "type": _as_dict(harness).get("type"),
                                "model": _as_dict(harness).get("model"),
                            }
                            if isinstance(harness, dict)
                            else None
                        ),
                    }
                )
            overrides.sort(key=lambda o: str(o["worker"]))
            configurations.append({"name": cfg.get("name"), "workers": overrides})
        configurations.sort(key=lambda c: str(c["name"]))
        tasks: dict[str, JsonDict] = {}
        for task_slug, task in tree.benchmark_tasks.get(slug, {}).items():
            tasks[task_slug] = {
                "title": task.get("title"),
                "prompt": task.get("prompt"),
                "success_criteria": task.get("successCriteria"),
                "tags": sorted(
                    t for t in _as_list(task.get("tags")) if isinstance(t, str)
                ),
                "starting_repo_refs": list(_as_list(task.get("startingRepoRefs"))),
                "enabled_in_m0_m1": False,
            }
        benchmarks[slug] = {
            "name": suite.get("name"),
            "description": suite.get("description"),
            "worker": suite.get("worker"),
            "stage": suite.get("stage"),
            "scope_mode": suite.get("scopeMode"),
            "tasks": list(_as_list(suite.get("tasks"))),
            "configurations": configurations,
            "task_definitions": tasks,
            "enabled_in_m0_m1": False,
        }
    return benchmarks


def _assert_stage_invariants(stage_name: str, stage: JsonDict) -> None:
    if (
        stage["outer_retry_owner"] != "temporal"
        or stage["direct_production_deploy_allowed"] is not False
    ):
        raise OFSMappingError(
            f"Blueprint stage {stage_name!r} attempts retry or production ownership"
        )
    nested = stage.get("scope")
    if isinstance(nested, dict):
        for child_name, child_stage in nested["stages"].items():
            _assert_stage_invariants(child_name, child_stage)


def _assert_mapping_invariants(config: JsonDict) -> None:
    """Prove Temporal retry/effect ownership and non-escalating scorer authority."""
    if (
        config["outer_retry_owner"] != "temporal"
        or config["side_effect_owner"] != "temporal"
    ):
        raise OFSMappingError(
            "Temporal must remain the sole outer retry and side-effect owner"
        )
    if config["agents_enabled"] is not False or config["scorers_enabled"] is not False:
        raise OFSMappingError("Agents and LLM scorers must remain disabled in M0/M1")
    acceptance = config["acceptance"]
    if (
        acceptance["scorer_override_allowed"] is not False
        or acceptance["self_acceptance_allowed"] is not False
        or acceptance["human_gate_required_for_proposals"] is not True
    ):
        raise OFSMappingError(
            "Independent QE acceptance and human proposal gates are mandatory"
        )
    blueprint = config["blueprint"]
    if blueprint is not None:
        if (
            blueprint["outer_retry_owner"] != "temporal"
            or blueprint["side_effect_owner"] != "temporal"
            or blueprint["authorizes_external_effects"] is not False
        ):
            raise OFSMappingError(
                "Blueprints must never own outer retries or external effects"
            )
        for stage_name, stage in blueprint["stages"].items():
            _assert_stage_invariants(stage_name, stage)
    for worker_name, worker in config["workers"].items():
        if (
            worker["outer_retry_owner"] != "temporal"
            or worker["side_effect_owner"] != "temporal"
            or worker["direct_side_effects_allowed"] is not False
            or worker["can_grant_acceptance"] is not False
            or worker["model_invocation_enabled"] is not False
        ):
            raise OFSMappingError(
                f"Worker {worker_name!r} violates M0/M1 authority bounds"
            )
    for slug, scorer in config["scorers"].items():
        if (
            scorer["grants_acceptance"] is not False
            or scorer["authorizes_external_effects"] is not False
            or scorer["advisory_only"] is not True
            or scorer["llm_judge_enabled"] is not False
            or scorer["sampling_rate"] != 0
        ):
            raise OFSMappingError(
                f"Scorer {slug!r} attempts acceptance or effect escalation"
            )


def build_factory_config(tree: LoadedFactory) -> JsonDict:
    """Map native OFS fields and validated `x-qaas` blocks into internal config.

    Args:
        tree: A loaded OFS v0.2.0 factory tree (validate before calling).

    Returns:
        The internal factory configuration dictionary.
    """
    factory = tree.factory
    ext = _as_dict(factory.get("x-qaas"))
    railway = _as_dict(ext.get("railway"))
    inference = _as_dict(ext.get("inference"))
    isolation = _as_dict(ext.get("stateIsolation"))
    foreman = next(
        (
            name
            for name, doc in tree.workers.items()
            if doc.frontmatter.get("workerRole") == "foreman"
        ),
        None,
    )
    workers, worker_policies = _map_workers(tree)
    blueprint = None
    if isinstance(factory.get("blueprint"), dict):
        bp = factory["blueprint"]
        bp_ext = _as_dict(bp.get("x-qaas"))
        blueprint = {
            "root_worker": bp.get("worker"),
            "outer_retry_owner": bp_ext.get("outerRetryOwner", "temporal"),
            "side_effect_owner": bp_ext.get("sideEffectOwner", "temporal"),
            "authorizes_external_effects": bp_ext.get(
                "authorizesExternalEffects", False
            ),
            **_map_scope(bp, tree),
        }
    return {
        "contract_version": ext.get("contractVersion"),
        "schema_version": factory.get("schemaVersion"),
        "profile": ext.get("profile"),
        "factory_name": factory.get("name"),
        "engagement": {
            "engagement_ref": ext.get("engagementRef"),
            "workspace_ref": railway.get("workspaceRef"),
            "project_ref": railway.get("projectRef"),
            "environment_ref": railway.get("environmentRef"),
            "region": railway.get("region"),
            "ownership": railway.get("ownership"),
            "shared_control_plane": railway.get("sharedControlPlane", False),
            "cross_engagement_refs_allowed": railway.get(
                "crossEngagementRefsAllowed", False
            ),
            "token_scope": railway.get("tokenScope"),
        },
        "inference": {
            "mode": inference.get("mode"),
            "allow_fallback": inference.get("allowFallback", False),
            "allow_consultancy_fallback": inference.get(
                "allowConsultancyFallback", False
            ),
            "allow_public_fallback": inference.get("allowPublicFallback", False),
            "endpoint_ref": inference.get("endpointRef"),
        },
        "state_isolation": {
            "shared_runtime_state": isolation.get("sharedRuntimeState", False),
            "shared_memory": isolation.get("sharedMemory", False),
            "share_checkpoints_across_engagements": isolation.get(
                "shareCheckpointsAcrossEngagements", False
            ),
        },
        "agents_enabled": ext.get("agentsEnabled", False),
        "deterministic_execution": ext.get("deterministicExecution", True),
        "forbid_provider_control_access": ext.get("forbidProviderControlAccess", True),
        "outer_retry_owner": ext.get("outerRetryOwner", "temporal"),
        "side_effect_owner": ext.get("sideEffectOwner", "temporal"),
        "scorers_enabled": False,
        "acceptance": {
            "acceptance_profile_ref": ext.get("acceptanceProfileRef"),
            "scorer_override_allowed": False,
            "self_acceptance_allowed": False,
            "human_gate_required_for_proposals": True,
        },
        "repositories": _map_repositories(tree),
        "secrets": sorted(
            s for s in _as_list(factory.get("secrets")) if isinstance(s, str)
        ),
        "egress_policy": {
            "egress_policy_ref": ext.get("egressPolicyRef"),
            "default_deny": True,
            "factory_network_policy": (
                _as_dict(factory.get("networkPolicy"))
                if isinstance(factory.get("networkPolicy"), dict)
                else None
            ),
            "forbid_provider_control_access": True,
            "workers": worker_policies,
        },
        "runners": _map_runners(tree),
        "workers": workers,
        "blueprint": blueprint,
        "automations": _map_automations(tree, foreman),
        "webhooks": _map_webhooks(tree),
        "scorers": _map_scorers(tree),
        "benchmarks": _map_benchmarks(tree),
        "skills": {
            rel_path: {
                "name": _as_dict(doc.frontmatter).get("name"),
                "description": _as_dict(doc.frontmatter).get("description"),
                "body_sha256": _sha256_text(doc.body),
            }
            for rel_path, doc in tree.skills.items()
        },
        "supported_hook_formats": sorted(
            f for f in _as_list(ext.get("supportedHookFormats")) if isinstance(f, str)
        ),
    }


def canonical_json(config: JsonDict) -> str:
    """Serialize a config mapping as canonical JSON (sorted keys, tight separators)."""
    return json.dumps(
        config,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def render_factory(
    tree: LoadedFactory,
    *,
    templates_dir: str | Path | None = None,
    validate: bool = True,
) -> RenderedFactory:
    """Validate and deterministically render a factory tree with a SHA-256 digest.

    Args:
        tree: A loaded OFS v0.2.0 factory tree.
        templates_dir: Override for `templates/ofs/v0.2.0`.
        validate: Run full OFS + `x-qaas` validation before mapping (default True).

    Returns:
        The internal config, canonical JSON string, and SHA-256 hex digest.

    Raises:
        OFSValidationError: If validation is enabled and the tree is invalid.
        OFSMappingError: If any mapping safety invariant cannot be proven.
    """
    if validate:
        validate_factory(tree, templates_dir=templates_dir)
    config = build_factory_config(tree)
    _assert_mapping_invariants(config)
    rendered_json = canonical_json(config)
    digest = hashlib.sha256(rendered_json.encode("utf-8")).hexdigest()
    return RenderedFactory(config=config, canonical_json=rendered_json, sha256=digest)


def render_factory_tree(
    root: str | Path,
    *,
    templates_dir: str | Path | None = None,
) -> RenderedFactory:
    """Load, validate, and deterministically render an OFS factory directory.

    Args:
        root: Path to the factory root directory.
        templates_dir: Override for `templates/ofs/v0.2.0`.

    Returns:
        The deterministic rendered factory.
    """
    return render_factory(load_factory(root), templates_dir=templates_dir)


__all__ = [
    "build_factory_config",
    "canonical_json",
    "default_templates_dir",
    "render_factory",
    "render_factory_tree",
]
