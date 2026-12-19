"""Offline runtime readiness checks for Railway IaC env, broker targets, and refs.

All tests in this module are ordinary descriptive tests without ``@pytest.mark.at``
so committed AT-001..AT-005 reports remain byte-identical.
"""

from __future__ import annotations

import inspect
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from qaas.api.config import (
    load_authenticator,
    load_broker_provider,
    load_broker_provider_config,
    load_runtime_settings,
)
from qaas.api.providers import UnavailableEffectProvider
from qaas.deployment.backend import InMemoryRailwayBackend
from qaas.deployment.errors import (
    ConfigValidationError,
    ImageVerificationError,
)
from qaas.deployment.images import DEFAULT_IMAGE_SIGNATURES
from qaas.deployment.models import RenderedInstance, ResourceKind
from qaas.deployment.plan import create_plan
from qaas.deployment.preflight import run_preflight
from qaas.deployment.render import (
    RenderOptions,
    build_broker_approved_targets,
    is_valid_broker_approved_host,
    load_instance_config,
    render_broker_approved_targets_json,
    render_instance,
)
from qaas.evidence.storage import S3StorageConfig
from qaas.orchestration.broker_provider import HttpBrokerEffectProvider

SYNTHETIC_HMAC_HEX = bytes(range(1, 33)).hex()
SYNTHETIC_BROKER_TOKEN = "synthetic-broker-service-token-0123456789abcdef"
SYNTHETIC_PG_PASSWORD = "synthetic-pg-password-0123456789abcdef"
SYNTHETIC_S3_BUCKET = "qaas-artifacts-a1b2c3d4"
SYNTHETIC_S3_ENDPOINT = "https://t3.storageapi.dev"
SYNTHETIC_S3_REGION = "auto"
SYNTHETIC_S3_ACCESS = "synthetic-access-key-id-0123"
SYNTHETIC_S3_SECRET = "synthetic-secret-access-key-0123456789abcdef"

SHARED_RUNTIME_VALUES = {
    "QAAS_INSTANCE_HMAC_KEY": SYNTHETIC_HMAC_HEX,
    "QAAS_BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN,
    "QAAS_CONTROL_API_TOKEN": "synthetic-control-api-token-0123456789abcdef",
    "RAILWAY_BROKER_TOKEN": "synthetic-railway-project-token-0123456789abcdef",
}


def _resolve_ref_value(value: str) -> str:
    if value.startswith("shared-ref://"):
        name = value.removeprefix("shared-ref://")
        return SHARED_RUNTIME_VALUES.get(
            name, "synthetic-shared-secret-value-0123456789abcdef"
        )
    if value.startswith("railway-ref://"):
        target = value.removeprefix("railway-ref://")
        if target.endswith(".PGPORT"):
            return "5432"
        if target.endswith(".PGHOST"):
            return "postgres.railway.internal"
        if target.endswith(".PGUSER"):
            return "qaas_runtime"
        if target.endswith(".PGPASSWORD"):
            return SYNTHETIC_PG_PASSWORD
        if target.endswith(".BUCKET"):
            return SYNTHETIC_S3_BUCKET
        if target.endswith(".ENDPOINT"):
            return SYNTHETIC_S3_ENDPOINT
        if target.endswith(".REGION"):
            return SYNTHETIC_S3_REGION
        if target.endswith(".ACCESS_KEY_ID"):
            return SYNTHETIC_S3_ACCESS
        if target.endswith(".SECRET_ACCESS_KEY"):
            return SYNTHETIC_S3_SECRET
        return "synthetic-railway-injected-value"
    return value


def _resolved_service_env(rendered: RenderedInstance, service: str) -> dict[str, str]:
    return {
        key: _resolve_ref_value(value)
        for key, value in rendered.service_env[service].items()
    }


def _with_service_env(
    rendered: RenderedInstance,
    service: str,
    *,
    set_values: dict[str, str] | None = None,
    pop_keys: tuple[str, ...] = (),
) -> RenderedInstance:
    envs = {k: dict(v) for k, v in rendered.service_env.items()}
    target = envs[service]
    for key in pop_keys:
        target.pop(key, None)
    for key, value in (set_values or {}).items():
        target[key] = value
    return rendered.model_copy(update={"service_env": envs})


@pytest.mark.parametrize("service", ["control-api", "workflow-worker"])
async def test_rendered_env_boots_runtime_settings_and_broker_provider(
    consultancy_config: dict[str, Any],
    client_config: dict[str, Any],
    service: str,
) -> None:
    for raw in (consultancy_config, client_config):
        rendered = render_instance(raw)
        blueprint_env = rendered.service_env[service]
        assert "preserve()" not in blueprint_env.values()
        assert "RAILWAY_TOKEN" not in blueprint_env
        assert "BROKER_TOKEN" not in blueprint_env
        assert "QAAS_BROKER_TOKEN" not in blueprint_env
        assert blueprint_env["QAAS_EVIDENCE_MODE"] == "required"
        assert blueprint_env["BROKER_BASE_URL"] == (
            "http://sandbox-broker.railway.internal:8080"
        )
        assert blueprint_env["SANDBOX_BROKER_URL"] == (
            "http://sandbox-broker.railway.internal:8080"
        )
        assert blueprint_env["AGENT_AUTHORING"] == "false"
        assert blueprint_env["INFERENCE_ENABLED"] == "false"
        assert blueprint_env["QAAS_INFERENCE_FALLBACK_POLICY"] == "fail_closed"
        assert blueprint_env["QAAS_DETERMINISTIC_EXECUTION"] == "true"
        assert blueprint_env["BROKER_SERVICE_TOKEN"].startswith("shared-ref://")

        parsed_ic = json.loads(blueprint_env["QAAS_INSTANCE_CONFIG_JSON"])
        assert parsed_ic == rendered.config.instance_config
        assert parsed_ic["instance_id"] == rendered.instance_id
        assert blueprint_env["QAAS_INSTANCE_ID"] == rendered.instance_id
        load_instance_config(parsed_ic)

        if service == "control-api":
            assert blueprint_env["QAAS_EXPORT_ROOT"] == "/evidence-exports"
            assert blueprint_env["QAAS_INVENTORY_HMAC_KEY"].startswith("shared-ref://")
        else:
            assert "QAAS_EXPORT_ROOT" not in blueprint_env
            assert "QAAS_INVENTORY_HMAC_KEY" not in blueprint_env

        env = _resolved_service_env(rendered, service)
        settings = load_runtime_settings(env)
        assert settings.instance_id == rendered.instance_id
        assert settings.database_url.database == "qaas_app"
        assert settings.database_url.drivername == "postgresql+asyncpg"

        broker_cfg = load_broker_provider_config(settings, env)
        assert broker_cfg is not None
        assert broker_cfg.base_url == ("http://sandbox-broker.railway.internal:8080")
        assert broker_cfg.token_ref == "env-ref://BROKER_SERVICE_TOKEN"

        provider = load_broker_provider(settings, env)
        assert provider is not None
        assert not isinstance(provider, UnavailableEffectProvider)
        assert isinstance(provider, HttpBrokerEffectProvider)
        close = getattr(provider, "aclose", None)
        if callable(close):
            result = close()
            if inspect.isawaitable(result):
                await result

        s3 = S3StorageConfig.from_env(env)
        assert s3.bucket == SYNTHETIC_S3_BUCKET
        assert s3.endpoint_url == SYNTHETIC_S3_ENDPOINT
        assert s3.region == SYNTHETIC_S3_REGION
        assert s3.access_key_id is not None
        assert s3.secret_access_key is not None
        assert s3.access_key_id.get_secret_value() == SYNTHETIC_S3_ACCESS
        assert s3.secret_access_key.get_secret_value() == SYNTHETIC_S3_SECRET

        if service == "control-api":
            authenticator = load_authenticator(settings, env)
            assert authenticator is not None


def test_s3_storage_from_env_fallback_names_resolve_same_values(
    consultancy_config: dict[str, Any],
) -> None:
    rendered = render_instance(consultancy_config)
    for service in ("control-api", "workflow-worker"):
        full_env = _resolved_service_env(rendered, service)
        primary = S3StorageConfig.from_env(full_env)
        fallback_env = {
            k: v for k, v in full_env.items() if not k.startswith("RAILWAY_BUCKET_")
        }
        fallback = S3StorageConfig.from_env(fallback_env)
        assert primary.bucket == fallback.bucket == SYNTHETIC_S3_BUCKET
        assert primary.endpoint_url == fallback.endpoint_url
        assert primary.region == fallback.region
        assert primary.access_key_id is not None
        assert fallback.access_key_id is not None
        assert primary.secret_access_key is not None
        assert fallback.secret_access_key is not None
        assert (
            primary.access_key_id.get_secret_value()
            == fallback.access_key_id.get_secret_value()
        )
        assert (
            primary.secret_access_key.get_secret_value()
            == fallback.secret_access_key.get_secret_value()
        )


def test_token_isolation_and_secret_env_absence(
    consultancy_config: dict[str, Any],
) -> None:
    rendered = render_instance(consultancy_config)
    broker_env = rendered.service_env["sandbox-broker"]
    assert broker_env["RAILWAY_TOKEN"].startswith("shared-ref://")
    assert broker_env["RAILWAY_AUTH_TYPE"] == "project-token"
    assert "BROKER_SIGNING_KEYS_JSON" not in broker_env
    assert broker_env["BROKER_SIGNING_KEYS_PATH"] == "/data/keyring.json"
    assert broker_env["BROKER_PROFILE_DIR"] == "/data/profiles"
    assert broker_env["BROKER_STATE_PATH"] == "/data/broker-state.json"
    assert broker_env["BROKER_STATE_REQUIRE_MOUNT"] == "true"
    assert broker_env["BROKER_ALLOW_PRIVATE_NETWORK"] == "false"
    for service, env in rendered.service_env.items():
        assert "BROKER_TOKEN" not in env
        assert "QAAS_BROKER_TOKEN" not in env
        if service != "sandbox-broker":
            assert "RAILWAY_TOKEN" not in env


@pytest.fixture(scope="module")
def compiled_broker_config(tmp_path_factory: pytest.TempPathFactory) -> Path:
    repo_root = Path(__file__).resolve().parents[3]
    tsc = repo_root / "node_modules" / ".bin" / "tsc"
    node = shutil.which("node")
    assert tsc.is_file(), "npm ci must install the root TypeScript compiler"
    assert node is not None, "node is required for deployment IaC evaluation"
    out_dir = tmp_path_factory.mktemp("broker-config-dist")
    proc = subprocess.run(
        [
            str(tsc),
            str(repo_root / "services/sandbox-broker/src/config.ts"),
            "--outDir",
            str(out_dir),
            "--target",
            "ES2023",
            "--module",
            "NodeNext",
            "--moduleResolution",
            "NodeNext",
            "--esModuleInterop",
            "--skipLibCheck",
            "--resolveJsonModule",
            "--types",
            "node",
            "--typeRoots",
            str(repo_root / "node_modules" / "@types"),
            "--declaration",
            "false",
            "--sourceMap",
            "false",
        ],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    (out_dir / "package.json").write_text('{"type":"module"}\n', encoding="utf-8")
    config_js = out_dir / "config.js"
    assert config_js.is_file()
    return config_js


def test_rendered_broker_env_passes_real_parser_and_strict_load_config(
    compiled_broker_config: Path,
    consultancy_config: dict[str, Any],
    client_config: dict[str, Any],
) -> None:
    script = """
const mod = await import(process.env.CONFIG_MODULE_URL);
const env = JSON.parse(process.env.BROKER_ENV_JSON);
const parsed = mod.parseApprovedTargets(env.BROKER_APPROVED_TARGETS_JSON);
const cfg = mod.loadConfig(env);
let emptyRejected = false;
try {
  mod.loadConfig({ ...env, BROKER_APPROVED_TARGETS_JSON: "[]" });
} catch (err) {
  emptyRejected = err && err.code === "VALIDATION_FAILED";
}
let unknownKeyRejected = false;
try {
  mod.parseApprovedTargets(
    JSON.stringify([{ host: "pypi.org", ports: [443], extra: 1 }])
  );
} catch (err) {
  unknownKeyRejected = err && err.code === "VALIDATION_FAILED";
}
process.stdout.write(JSON.stringify({
  targetCount: parsed.length,
  hosts: parsed.map((t) => t.host),
  authType: cfg.railwayAuthType,
  requireMount: cfg.stateRequireDedicatedMount,
  signingKeysPath: cfg.signingKeysPath,
  profileDir: cfg.profileDir,
  statePath: cfg.statePath,
  allowPrivate: cfg.allowPrivateNetwork,
  effectiveLimit: mod.effectiveConcurrencyLimit(cfg),
  emptyRejected,
  unknownKeyRejected,
}));
"""
    node = shutil.which("node")
    assert node is not None
    for raw in (consultancy_config, client_config):
        rendered = render_instance(raw)
        benv = _resolved_service_env(rendered, "sandbox-broker")
        benv["RAILWAY_ENVIRONMENT_ID"] = "runtime-environment-id"
        proc = subprocess.run(
            [node, "--input-type=module", "-e", script],
            env={
                "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                "HOME": os.environ.get("HOME", "/tmp"),
                "CONFIG_MODULE_URL": compiled_broker_config.as_uri(),
                "BROKER_ENV_JSON": json.dumps(benv),
            },
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        result = json.loads(proc.stdout)
        assert 1 <= result["targetCount"] <= 64
        hosts = result["hosts"]
        assert "pypi.org" in hosts
        assert "files.pythonhosted.org" in hosts
        assert not any(h.endswith(".railway.internal") for h in hosts)
        assert result["authType"] == "project-token"
        assert result["requireMount"] is True
        assert result["signingKeysPath"] == "/data/keyring.json"
        assert result["profileDir"] == "/data/profiles"
        assert result["statePath"] == "/data/broker-state.json"
        assert result["allowPrivate"] is False
        assert result["effectiveLimit"] >= 1
        assert result["emptyRejected"] is True
        assert result["unknownKeyRejected"] is True


def test_is_valid_broker_approved_host_rules() -> None:
    for good in (
        "pypi.org",
        "files.pythonhosted.org",
        "pypi-proxy.synthetic.example",
        "sub.domain.co.uk",
    ):
        assert is_valid_broker_approved_host(good) is True
    for bad in (
        "",
        "localhost",
        "foo.localhost",
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "fd00::1",
        "app.railway.internal",
        "railway.internal",
        "foo.railway.app",
        "backboard.railway.com",
        "api.railway.com",
        "x.rlwy.net",
        "metadata.google.internal",
        "metadata.evil.google.internal",
        "host.docker.internal",
        "foo.local",
        "bad host!.com",
        123,
        None,
    ):
        assert is_valid_broker_approved_host(bad) is False


def test_approved_target_filtering_normalization_caps_and_empty_fail_closed(
    consultancy_config: dict[str, Any],
) -> None:
    cfg = json.loads(json.dumps(consultancy_config))
    extra_dests = [
        {"host": "PYPI.ORG.", "ports": [8443, 443], "purpose": "package_registry"},
        {"host": "10.1.2.3", "ports": [443], "purpose": "private address"},
        {"host": "127.0.0.1", "ports": [443], "purpose": "loopback"},
        {"host": "localhost", "ports": [443], "purpose": "local"},
        {
            "host": "internal-target.railway.internal",
            "ports": [8080],
            "purpose": "railway private",
        },
    ]
    cfg["network_policy"]["egress_policies"][0]["destinations"].extend(extra_dests)
    parsed = load_instance_config(cfg)
    targets = build_broker_approved_targets(parsed)
    hosts = [t["host"] for t in targets]
    assert hosts == sorted(hosts)
    assert hosts.count("pypi.org") == 1
    pypi_entry = next(t for t in targets if t["host"] == "pypi.org")
    assert pypi_entry == {"host": "pypi.org", "ports": [443, 8443]}
    assert not any(h.endswith(".railway.internal") for h in hosts)
    assert not {"10.1.2.3", "127.0.0.1", "localhost"} & set(hosts)
    assert json.loads(render_broker_approved_targets_json(parsed)) == targets

    many_hosts = json.loads(json.dumps(consultancy_config))
    many_dests = [
        {
            "host": f"host-{idx:03d}.example.com",
            "ports": [443],
            "purpose": "package_registry",
        }
        for idx in range(80)
    ]
    many_hosts["network_policy"]["egress_policies"][0]["destinations"].extend(
        many_dests
    )
    capped = build_broker_approved_targets(load_instance_config(many_hosts))
    assert len(capped) == 64
    capped_hosts = [t["host"] for t in capped]
    assert capped_hosts == sorted(capped_hosts)
    assert len(set(capped_hosts)) == 64

    too_many_ports = json.loads(json.dumps(consultancy_config))
    too_many_ports["network_policy"]["egress_policies"][0]["destinations"].append(
        {
            "host": "ports-heavy.example.com",
            "ports": [10000 + i for i in range(17)],
            "purpose": "package_registry",
        }
    )
    with pytest.raises(ConfigValidationError, match="1\\.\\.16 ports"):
        build_broker_approved_targets(load_instance_config(too_many_ports))

    empty_cfg = json.loads(json.dumps(consultancy_config))
    for policy in empty_cfg["network_policy"]["egress_policies"]:
        policy["destinations"] = [
            {
                "host": "only-app.synthetic-engagement-alpha.railway.internal",
                "ports": [8080],
                "purpose": "instance-local test target",
            }
        ]
    with pytest.raises(
        ConfigValidationError, match="zero non-private DNS approved targets"
    ):
        render_instance(empty_cfg)


def test_preflight_additive_runtime_checks_fail_closed_on_tampering(
    consultancy_config: dict[str, Any], backend: InMemoryRailwayBackend
) -> None:
    rendered = render_instance(consultancy_config)
    clean = run_preflight(rendered, backend)
    assert clean.passed is True
    clean_ids = {c.check_id for c in clean.checks}
    assert {
        "broker.approved_targets",
        "runtime.instance_config",
        "evidence.s3_config",
    } <= clean_ids

    cases = [
        (
            _with_service_env(
                rendered,
                "sandbox-broker",
                set_values={"BROKER_APPROVED_TARGETS_JSON": "[]"},
            ),
            "broker.approved_targets",
        ),
        (
            _with_service_env(
                rendered,
                "sandbox-broker",
                set_values={
                    "BROKER_APPROVED_TARGETS_JSON": (
                        '[{"host":"evil.railway.app","ports":[443]}]'
                    )
                },
            ),
            "broker.approved_targets",
        ),
        (
            _with_service_env(
                rendered,
                "sandbox-broker",
                set_values={
                    "BROKER_APPROVED_TARGETS_JSON": (
                        '[{"host":"pypi.org","ports":[443],"extra":1}]'
                    )
                },
            ),
            "broker.approved_targets",
        ),
        (
            _with_service_env(
                rendered,
                "workflow-worker",
                set_values={"QAAS_EVIDENCE_MODE": "disabled"},
            ),
            "evidence.s3_config",
        ),
        (
            _with_service_env(
                rendered,
                "control-api",
                set_values={"AWS_SECRET_ACCESS_KEY": "preserve()"},
            ),
            "evidence.s3_config",
        ),
        (
            _with_service_env(
                rendered,
                "workflow-worker",
                set_values={"AWS_S3_BUCKET": "railway-ref://bucket.other.BUCKET"},
            ),
            "evidence.s3_config",
        ),
        (
            _with_service_env(
                rendered,
                "workflow-worker",
                set_values={"QAAS_EXPORT_ROOT": "/tmp/exports"},
            ),
            "evidence.s3_config",
        ),
        (
            _with_service_env(
                rendered,
                "control-api",
                pop_keys=("QAAS_EXPORT_ROOT",),
            ),
            "evidence.s3_config",
        ),
        (
            _with_service_env(
                rendered,
                "workflow-worker",
                set_values={"QAAS_INSTANCE_CONFIG_JSON": "{}"},
            ),
            "runtime.instance_config",
        ),
        (
            _with_service_env(
                rendered,
                "control-api",
                pop_keys=("BROKER_BASE_URL",),
            ),
            "runtime.instance_config",
        ),
        (
            _with_service_env(
                rendered,
                "control-api",
                set_values={"BROKER_TOKEN": "plaintext"},
            ),
            "runtime.instance_config",
        ),
        (
            _with_service_env(
                rendered,
                "control-api",
                set_values={"RAILWAY_TOKEN": "shared-ref://RAILWAY_BROKER_TOKEN"},
            ),
            "token.isolation",
        ),
    ]
    for tampered, expected_check in cases:
        report = run_preflight(tampered, backend)
        assert report.passed is False
        failed_ids = {c.check_id for c in report.checks if c.status == "fail"}
        assert expected_check in failed_ids
        failed_text = json.dumps([c.model_dump(mode="json") for c in report.checks])
        assert "plaintext" not in failed_text


def test_parse_blueprint_config_validates_new_fields(
    tmp_path: Path, repo_root: Path, consultancy_config: dict[str, Any]
) -> None:
    rendered = render_instance(consultancy_config)
    base_cfg = rendered.config.model_dump(mode="json", by_alias=True)
    cfg_path = tmp_path / "blueprint-config.json"
    cfg_path.write_text(json.dumps(base_cfg), encoding="utf-8")
    script = """
import { register } from "node:module";
import { pathToFileURL } from "node:url";
import { readFileSync } from "node:fs";
register(pathToFileURL(process.env.LOADER_PATH).href);
const mod = await import(pathToFileURL(process.env.BLUEPRINT_PATH).href);
const base = JSON.parse(readFileSync(process.env.CFG_PATH, "utf8"));
const results = [];
const run = (label, fn) => {
  try { fn(); results.push({ label, threw: false }); }
  catch { results.push({ label, threw: true }); }
};
run("base", () => mod.parseBlueprintConfig(base));
run("no_instance_config", () => {
  const c = { ...base }; delete c.instanceConfig;
  mod.parseBlueprintConfig(c);
});
run("mismatched_instance_id", () => mod.parseBlueprintConfig({
  ...base, instanceConfig: { ...base.instanceConfig, instance_id: "other" },
}));
run("ic_agent_authoring", () => mod.parseBlueprintConfig({
  ...base,
  instanceConfig: {
    ...base.instanceConfig,
    feature_flags: { ...base.instanceConfig.feature_flags, agent_authoring: true },
  },
}));
run("ic_inference_fallback", () => mod.parseBlueprintConfig({
  ...base,
  instanceConfig: {
    ...base.instanceConfig,
    inference_profile: {
      ...base.instanceConfig.inference_profile,
      fallback_policy: "open",
    },
  },
}));
run("no_targets_json", () => {
  const c = { ...base }; delete c.brokerApprovedTargetsJson;
  mod.parseBlueprintConfig(c);
});
run("empty_targets", () => mod.parseBlueprintConfig({
  ...base, brokerApprovedTargetsJson: "[]",
}));
run("bad_json_targets", () => mod.parseBlueprintConfig({
  ...base, brokerApprovedTargetsJson: "not-json",
}));
run("too_many_targets", () => mod.parseBlueprintConfig({
  ...base,
  brokerApprovedTargetsJson: JSON.stringify(
    Array.from({ length: 65 }, (_, i) => ({ host: `h${i}.example.com`, ports: [443] }))
  ),
}));
run("internal_host_target", () => mod.parseBlueprintConfig({
  ...base, brokerApprovedTargetsJson: '[{"host":"a.railway.internal","ports":[443]}]',
}));
run("ip_host_target", () => mod.parseBlueprintConfig({
  ...base, brokerApprovedTargetsJson: '[{"host":"1.2.3.4","ports":[443]}]',
}));
run("unknown_key_target", () => mod.parseBlueprintConfig({
  ...base, brokerApprovedTargetsJson: '[{"host":"a.example.com","ports":[443],"x":1}]',
}));
run("empty_ports_target", () => mod.parseBlueprintConfig({
  ...base, brokerApprovedTargetsJson: '[{"host":"a.example.com","ports":[]}]',
}));
run("out_of_range_port", () => mod.parseBlueprintConfig({
  ...base, brokerApprovedTargetsJson: '[{"host":"a.example.com","ports":[70000]}]',
}));
run("agent_authoring_true", () => mod.parseBlueprintConfig({
  ...base, agentAuthoring: true,
}));
run("inference_fallback_open", () => mod.parseBlueprintConfig({
  ...base, inferenceFallbackPolicy: "open",
}));
run("unpinned_image", () => mod.parseBlueprintConfig({
  ...base, controlApiImage: "ghcr.io/shand-j/q2/control-api:latest",
}));
process.stdout.write(JSON.stringify(results));
"""
    node = shutil.which("node")
    assert node is not None
    proc = subprocess.run(
        [
            node,
            "--no-warnings",
            "--experimental-strip-types",
            "--input-type=module",
            "-e",
            script,
        ],
        cwd=repo_root / ".railway",
        env={
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
            "LOADER_PATH": str(repo_root / ".railway" / "testing" / "iac-loader.mjs"),
            "BLUEPRINT_PATH": str(repo_root / ".railway" / "railway.ts"),
            "CFG_PATH": str(cfg_path),
        },
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    results = json.loads(proc.stdout)

    by_label = {r["label"]: r["threw"] for r in results}
    assert by_label.pop("base") is False
    assert by_label
    assert all(by_label.values()), by_label


def test_graph_manifest_and_plan_consistency(
    consultancy_config: dict[str, Any], backend: InMemoryRailwayBackend
) -> None:
    rendered = render_instance(consultancy_config)
    services = {
        node["name"]: node
        for node in rendered.graph["resources"]
        if node["kind"] == "service"
    }
    control_cfg = services["control-api"]["config"]
    assert control_cfg["preDeploy"] == ["python -m qaas.deployment.migrations"]
    assert control_cfg["deploy"]["preDeployTimeoutSeconds"] == 600
    assert control_cfg["healthcheck"] == "/healthz"
    assert (
        control_cfg["volumeMounts"]["/evidence-exports"]["name"]
        == "control-evidence-export"
    )
    worker_cfg = services["workflow-worker"]["config"]
    assert worker_cfg["start"] == "python -m qaas.workflows.worker"
    assert "healthcheck" not in worker_cfg
    broker_cfg = services["sandbox-broker"]["config"]
    assert "rootDirectory" not in broker_cfg["source"]
    assert broker_cfg["source"] == {
        "type": "image",
        "image": rendered.config.sandbox_broker_image,
    }
    assert broker_cfg["start"] == "/app/services/sandbox-broker/docker-entrypoint.sh"
    assert "/data" in broker_cfg["volumeMounts"]

    by_address = {r.address: r for r in rendered.resources}
    export_vol = by_address["volume.control-evidence-export"]
    assert export_vol.kind == ResourceKind.VOLUME
    assert export_vol.stateful is True
    assert export_vol.privileged is False
    assert export_vol.parent == "service.control-api"
    assert "variable.sandbox-broker/BROKER_SIGNING_KEYS_JSON" not in by_address
    for spec in rendered.resources:
        if spec.kind == ResourceKind.VARIABLE and spec.parent:
            svc_name = spec.parent.removeprefix("service.")
            assert spec.name == f"{svc_name}:{spec.name.split(':', 1)[1]}"
            env_key = spec.name.split(":", 1)[1]
            assert env_key in rendered.service_env[svc_name]

    preflight = run_preflight(rendered, backend)
    plan = create_plan(rendered, backend, preflight)
    assert plan.desired["volume.control-evidence-export"] is not None
    for svc_name in ("control-api", "workflow-worker", "sandbox-broker"):
        desired_env = plan.desired[f"service.{svc_name}"]["env"]
        assert desired_env == rendered.service_env[svc_name]
    assert "volume.control-evidence-export" in {
        c.address for c in plan.changes if c.action == "create"
    }


def test_image_signature_and_export_volume_overrides(
    consultancy_config: dict[str, Any],
) -> None:
    custom_digest = "9" * 64
    custom_image = f"ghcr.io/shand-j/q2/control-api@sha256:{custom_digest}"
    custom_sig = f"cosign://shand-j/q2/control-api@sha256:{custom_digest}"
    rendered = render_instance(
        consultancy_config,
        RenderOptions(
            image_overrides={"controlApiImage": custom_image},
            image_signatures={"controlApiImage": custom_sig},
            export_volume_size_mb=2048,
        ),
    )
    assert rendered.config.control_api_image == custom_image
    assert rendered.config.image_signatures["controlApiImage"] == custom_sig
    assert rendered.config.export_volume_size_mb == 2048
    services = {
        node["name"]: node
        for node in rendered.graph["resources"]
        if node["kind"] == "service"
    }
    assert services["control-api"]["config"]["source"]["image"] == custom_image
    volumes = [n for n in rendered.graph["resources"] if n.get("kind") == "volume"]
    export_node = next(v for v in volumes if v["name"] == "control-evidence-export")
    assert export_node["config"]["sizeMB"] == 2048

    default_rendered = render_instance(consultancy_config)
    assert (
        default_rendered.config.image_signatures["controlApiImage"]
        == DEFAULT_IMAGE_SIGNATURES["controlApiImage"]
    )
    with pytest.raises(ImageVerificationError):
        render_instance(
            consultancy_config,
            RenderOptions(
                image_signatures={"controlApiImage": "https://unsigned.example"}
            ),
        )
