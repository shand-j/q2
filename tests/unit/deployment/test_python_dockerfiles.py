"""Static and layout-smoke checks for Python control-api and worker Dockerfiles.

No Docker daemon is required or invoked here. Layout smoke reproduces the exact
Dockerfile ``COPY`` set and runs ``uv sync --frozen --no-dev`` into ``app/.venv``
on ``/tmp`` (pytest ``tmp_path``), proving ``PYTHONPATH``/``contracts`` path math
and config/module boot. All tests are non-AT tests (no ``@pytest.mark.at``).
"""

from __future__ import annotations

import ast
import fnmatch
import json
import os
import shlex
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Any

import pytest

from qaas.deployment.render import render_instance

VERIFIED_PYTHON_DIGEST = (
    "sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1"
)
EXPECTED_CMD = {
    "control-api": [
        "uvicorn",
        "qaas.api.main:app",
        "--host",
        "0.0.0.0",
        "--port",
        "8080",
    ],
    "workflow-worker": ["python", "-m", "qaas.workflows.worker"],
}
SYNTHETIC_HMAC_HEX = bytes(range(1, 33)).hex()


def _logical_lines(text: str) -> list[str]:
    lines: list[str] = []
    buf = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
        else:
            buf += raw
            lines.append(buf.strip())
            buf = ""
    if buf:
        lines.append(buf.strip())
    return lines


def _parse_env(lines: list[str]) -> dict[str, str]:
    env: dict[str, str] = {}
    for line in lines:
        if not line.startswith("ENV "):
            continue
        for token in shlex.split(line[4:].strip()):
            assert "=" in token, f"expected KEY=VALUE ENV token: {token}"
            key, _, value = token.partition("=")
            env[key] = value
    return env


def _copy_sources(lines: list[str]) -> list[str]:
    sources: list[str] = []
    for line in lines:
        if line.startswith("COPY "):
            args = shlex.split(line)[1:]
            assert args and not args[0].startswith("--")
            sources.extend(args[:-1])
    return sources


def _ignore_patterns(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _excluded(rel_path: str, patterns: list[str]) -> bool:
    for pat in patterns:
        if pat.startswith("!"):
            continue
        clean = pat.rstrip("/")
        if (
            fnmatch.fnmatch(rel_path, clean)
            or fnmatch.fnmatch(rel_path, f"{clean}/*")
            or fnmatch.fnmatch(rel_path, f"*/{clean}")
            or rel_path.startswith(f"{clean}/")
        ):
            return True
    return False


@pytest.mark.parametrize("name", ["control-api", "workflow-worker"])
def test_dockerfiles_static_supply_chain_and_layout_contract(
    name: str, repo_root: Path, consultancy_config: dict[str, Any]
) -> None:
    dockerfile = repo_root / "docker" / f"{name}.Dockerfile"
    ignore_file = repo_root / "docker" / f"{name}.Dockerfile.dockerignore"
    assert dockerfile.is_file()
    assert ignore_file.is_file()

    text = dockerfile.read_text(encoding="utf-8")
    assert ":latest" not in text
    assert "preserve()" not in text
    assert "PRIVATE KEY-----" not in text

    lines = _logical_lines(text)
    from_lines = [ln for ln in lines if ln.startswith("FROM ")]
    assert len(from_lines) == 1
    base_ref = from_lines[0].split()[1]
    assert base_ref == (f"python:3.11-slim-bookworm@{VERIFIED_PYTHON_DIGEST}")

    assert "WORKDIR /app" in lines
    workdir_idx = lines.index("WORKDIR /app")
    first_copy_idx = next(i for i, ln in enumerate(lines) if ln.startswith("COPY "))
    assert workdir_idx < first_copy_idx

    run_lines = [ln for ln in lines if ln.startswith("RUN ")]
    assert any("uv==0.13.16" in ln and "pip install" in ln for ln in run_lines)
    assert any("uv sync --frozen --no-dev" in ln for ln in run_lines)
    assert any("groupadd --gid 10001" in ln for ln in run_lines)
    assert any("useradd --uid 10001" in ln for ln in run_lines)

    copy_sources = _copy_sources(lines)
    assert {
        "pyproject.toml",
        "uv.lock",
        "README.md",
        "src",
        "contracts",
    } <= set(copy_sources)
    for source in copy_sources:
        assert (repo_root / source).exists(), source

    pyproject = tomllib.loads(
        (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    )
    wheel_cfg = pyproject["tool"]["hatch"]["build"]["targets"]["wheel"]
    assert wheel_cfg["packages"] == ["src/qaas"]

    user_lines = [ln for ln in lines if ln.startswith("USER ")]
    assert user_lines[-1] == "USER 10001"
    last_run_idx = max(i for i, ln in enumerate(lines) if ln.startswith("RUN "))
    user_idx = next(i for i, ln in enumerate(lines) if ln.startswith("USER "))
    assert last_run_idx < user_idx

    env = _parse_env(lines)
    assert env["VIRTUAL_ENV"] == "/app/.venv"
    assert env["PYTHONPATH"] == "/app/src"
    assert env["PATH"].startswith("/app/.venv/bin:")
    assert env["PYTHONUNBUFFERED"] == "1"
    assert env["PYTHONDONTWRITEBYTECODE"] == "1"
    forbidden_env_keys = {
        "RAILWAY_TOKEN",
        "BROKER_SERVICE_TOKEN",
        "BROKER_TOKEN",
        "QAAS_BROKER_TOKEN",
        "PGPASSWORD",
        "AWS_SECRET_ACCESS_KEY",
        "QAAS_INVENTORY_HMAC_KEY",
        "CONTROL_API_TOKEN",
    }
    assert forbidden_env_keys.isdisjoint(env.keys())
    for value in env.values():
        assert "preserve()" not in value

    cmd_lines = [ln for ln in lines if ln.startswith("CMD ")]
    assert len(cmd_lines) == 1
    cmd = json.loads(cmd_lines[0][len("CMD ") :])
    assert cmd == EXPECTED_CMD[name]

    if name == "control-api":
        assert "docs" in copy_sources
        assert env["QAAS_DOCS_ROOT"] == "/app/docs"
        expose_lines = [ln for ln in lines if ln.startswith("EXPOSE ")]
        assert any("8080" in ln.split()[1:] for ln in expose_lines)
        assert "/evidence-exports" in text
        main_src = (repo_root / "src" / "qaas" / "api" / "main.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(main_src)
        has_app = any(
            isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "app" for t in node.targets)
            for node in tree.body
        )
        assert has_app
    else:
        assert all("EXPOSE" not in ln for ln in lines)
        worker_src = (repo_root / "src" / "qaas" / "workflows" / "worker.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(worker_src)
        assert any(
            isinstance(node, ast.FunctionDef) and node.name == "main"
            for node in tree.body
        )

    assert (
        repo_root / "src" / "qaas" / "deployment" / "migrations" / "__main__.py"
    ).is_file()

    rendered = render_instance(consultancy_config)
    services = {
        node["name"]: node
        for node in rendered.graph["resources"]
        if node["kind"] == "service"
    }
    assert services[name]["config"]["start"].split() == cmd

    patterns = _ignore_patterns(ignore_file)
    assert not any(p.startswith("!") for p in patterns)
    assert "*" not in patterns
    assert ".git" in patterns
    assert ".venv" in patterns
    assert "tests" in patterns
    assert any("node_modules" in p for p in patterns)
    assert any("__pycache__" in p for p in patterns)
    assert ".env" in patterns
    for required in (
        "pyproject.toml",
        "uv.lock",
        "README.md",
        "src",
        "src/qaas/__init__.py",
        "contracts",
        "contracts/v1/instance-config.json",
        "contracts/x-qaas/v1/extension.json",
        *(("docs", "docs/consultant/index.md") if name == "control-api" else ()),
    ):
        assert not _excluded(required, patterns), required


@pytest.mark.parametrize("name", ["control-api", "workflow-worker"])
def test_root_dockerignore_not_created_by_author_d(repo_root: Path, name: str) -> None:
    assert (repo_root / "docker" / f"{name}.Dockerfile").is_file()
    root_ignore = repo_root / ".dockerignore"
    assert not root_ignore.exists(), (
        "root .dockerignore is outside Author D ownership; "
        "use sibling Dockerfile.dockerignore"
    )


@pytest.fixture(scope="module")
def synced_docker_app(tmp_path_factory: pytest.TempPathFactory) -> Path:
    repo_root = Path(__file__).resolve().parents[3]
    uv_bin = shutil.which("uv")
    assert uv_bin is not None, "uv is required for layout smoke verification"

    app = tmp_path_factory.mktemp("docker-layout") / "app"
    app.mkdir(parents=True)
    for filename in ("pyproject.toml", "uv.lock", "README.md"):
        shutil.copy2(repo_root / filename, app / filename)
    shutil.copytree(
        repo_root / "src",
        app / "src",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"),
    )
    shutil.copytree(
        repo_root / "contracts",
        app / "contracts",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    shutil.copytree(repo_root / "docs", app / "docs")

    uv_env = dict(os.environ)
    uv_env["UV_PROJECT_ENVIRONMENT"] = str(app / ".venv")
    uv_env["UV_PYTHON"] = "python3"
    uv_env["TOKIO_WORKER_THREADS"] = "1"
    proc = subprocess.run(
        [uv_bin, "sync", "--frozen", "--no-dev"],
        cwd=app,
        env=uv_env,
        capture_output=True,
        text=True,
        timeout=240,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert (app / ".venv" / "bin" / "python").is_file()
    return app


def test_equivalent_uv_sync_layout_boots_config_schemas_and_apps(
    synced_docker_app: Path,
    tmp_path: Path,
    consultancy_config: dict[str, Any],
) -> None:
    app = synced_docker_app
    rendered = render_instance(consultancy_config)
    export_dir = app / "evidence-exports"
    export_dir.mkdir(mode=0o700, exist_ok=True)

    child_env: dict[str, str] = {
        "PATH": f"{app}/.venv/bin:/usr/local/bin:/usr/bin:/bin",
        "HOME": os.environ.get("HOME", "/tmp"),
        "TMPDIR": str(tmp_path),
        "VIRTUAL_ENV": str(app / ".venv"),
        "PYTHONPATH": str(app / "src"),
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "QAAS_DOCS_ROOT": str(app / "docs"),
        "UV_PYTHON": "python3",
        "QAAS_INSTANCE_CONFIG_JSON": rendered.service_env["control-api"][
            "QAAS_INSTANCE_CONFIG_JSON"
        ],
        "QAAS_INSTANCE_ID": rendered.instance_id,
        "QAAS_ENVIRONMENT": rendered.environment,
        "QAAS_DATABASE_NAME": "qaas_app",
        "PGHOST": "postgres.railway.internal",
        "PGPORT": "5432",
        "PGUSER": "qaas_runtime",
        "PGPASSWORD": "synthetic-pg-password-0123456789abcdef",
        "BROKER_BASE_URL": "http://sandbox-broker.railway.internal:8080",
        "SANDBOX_BROKER_URL": "http://sandbox-broker.railway.internal:8080",
        "BROKER_SERVICE_TOKEN": "synthetic-broker-service-token-0123456789abcdef",
        "QAAS_INVENTORY_HMAC_KEY": SYNTHETIC_HMAC_HEX,
        "AGENT_AUTHORING": "false",
        "EVENT_ACTIVATION": "false",
        "INGESTION": "false",
        "INFERENCE_ENABLED": "false",
        "QAAS_INFERENCE_FALLBACK_POLICY": "fail_closed",
        "QAAS_DETERMINISTIC_EXECUTION": "true",
        "QAAS_EVIDENCE_MODE": "required",
        "QAAS_EXPORT_ROOT": str(export_dir),
        "RAILWAY_BUCKET_NAME": "qaas-artifacts-a1b2c3d4",
        "S3_BUCKET": "qaas-artifacts-a1b2c3d4",
        "AWS_S3_BUCKET": "qaas-artifacts-a1b2c3d4",
        "RAILWAY_BUCKET_ENDPOINT": "https://t3.storageapi.dev",
        "S3_ENDPOINT_URL": "https://t3.storageapi.dev",
        "AWS_ENDPOINT_URL": "https://t3.storageapi.dev",
        "RAILWAY_BUCKET_REGION": "auto",
        "AWS_DEFAULT_REGION": "auto",
        "AWS_REGION": "auto",
        "RAILWAY_BUCKET_ACCESS_KEY_ID": "synthetic-access-key-id-0123",
        "AWS_ACCESS_KEY_ID": "synthetic-access-key-id-0123",
        "RAILWAY_BUCKET_SECRET_ACCESS_KEY": "synthetic-secret-key-0123456789",
        "AWS_SECRET_ACCESS_KEY": "synthetic-secret-key-0123456789",
    }
    if os.environ.get("UV_CACHE_DIR"):
        child_env["UV_CACHE_DIR"] = os.environ["UV_CACHE_DIR"]

    script = r"""
import importlib.util
import json
import os
import sys
from pathlib import Path

import qaas
from jsonschema import Draft202012Validator
from qaas.contracts import validation
from qaas.contracts.validation import validate_contract
from qaas.evidence.storage import S3StorageConfig

validation_file = Path(validation.__file__).resolve()
app_root = Path(os.environ["VIRTUAL_ENV"]).parent
schema_dir = validation.DEFAULT_SCHEMA_DIR
expected_schema_dir = app_root / "contracts" / "v1"
assert validation_file == app_root / "src" / "qaas" / "contracts" / "validation.py"
assert validation_file.parents[3] == app_root
assert schema_dir == expected_schema_dir
assert schema_dir.is_dir()

checked = 0
for cname, fname in validation.CONTRACT_FILES.items():
    path = (
        schema_dir.parent / "x-qaas" / "v1" / fname
        if cname == "x-qaas"
        else schema_dir / fname
    )
    assert path.is_file(), str(path)
    schema = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    checked += 1

inst = json.loads(os.environ["QAAS_INSTANCE_CONFIG_JSON"])
res = validate_contract("InstanceConfig", inst)
assert res.valid, res.errors

s3_primary = S3StorageConfig.from_env(os.environ)
s3_fallback = S3StorageConfig.from_env(
    {k: v for k, v in os.environ.items() if not k.startswith("RAILWAY_BUCKET_")}
)
assert s3_primary.bucket == s3_fallback.bucket
assert s3_primary.endpoint_url == s3_fallback.endpoint_url
assert s3_primary.region == s3_fallback.region

import qaas.api.main as api_main
import qaas.workflows.worker as worker_mod

openapi_paths = list(api_main.app.openapi().get("paths", {}))
migrations_spec = importlib.util.find_spec("qaas.deployment.migrations.__main__")
assert migrations_spec is not None

summary = {
    "sys_prefix": sys.prefix,
    "qaas_file": str(Path(qaas.__file__).resolve()),
    "validation_file": str(validation_file),
    "parents3": str(validation_file.parents[3]),
    "schema_dir": str(schema_dir),
    "schemas_checked": checked,
    "s3_bucket": s3_primary.bucket,
    "s3_endpoint": s3_primary.endpoint_url,
    "s3_region": s3_primary.region,
    "app_type": type(api_main.app).__name__,
    "healthz_registered": "/healthz" in openapi_paths,
    "worker_main_callable": callable(worker_mod.main),
}
print(json.dumps(summary))
"""
    proc = subprocess.run(
        [str(app / ".venv" / "bin" / "python"), "-c", script],
        cwd=app,
        env=child_env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    summary = json.loads(proc.stdout)
    assert summary["sys_prefix"] == str(app / ".venv")
    assert summary["qaas_file"] == str(app / "src" / "qaas" / "__init__.py")
    assert summary["parents3"] == str(app)
    assert summary["schema_dir"] == str(app / "contracts" / "v1")
    assert summary["schemas_checked"] == 8
    assert summary["s3_bucket"] == "qaas-artifacts-a1b2c3d4"
    assert summary["s3_endpoint"] == "https://t3.storageapi.dev"
    assert summary["s3_region"] == "auto"
    assert summary["app_type"] == "FastAPI"
    assert summary["healthz_registered"] is True
    assert summary["worker_main_callable"] is True
