"""Fixtures for PRD-004 cross-language broker SPI and acceptance tests."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from spi_harness import ExecutionSpiClient

REPO_ROOT = Path(__file__).resolve().parents[3]
BROKER_DIR = REPO_ROOT / "services" / "sandbox-broker"
BROKER_ENTRY = BROKER_DIR / "dist" / "src" / "index.js"
INSTANCE_ID = "11111111-1111-4111-8111-111111111111"
SERVICE_TOKEN = "synthetic-py-spi-token-0123456789abcdef"
APPROVED_TARGETS = [
    {
        "host": "app.synthetic.internal",
        "ports": [443],
        "allow_load": True,
        "allow_security": True,
        "allow_private_network": False,
    },
    {
        "host": "db.synthetic.internal",
        "ports": [5432],
        "allow_load": False,
        "allow_security": False,
        "allow_private_network": True,
    },
]


@pytest.fixture(scope="session")
def broker_dist() -> Path:
    """Ensure the TypeScript broker is compiled before cross-language tests run."""
    node = shutil.which("node")
    npm = shutil.which("npm")
    if node is None or npm is None:
        msg = "Node.js and npm are required for PRD-004 broker SPI acceptance tests"
        raise RuntimeError(msg)
    sources = [*(BROKER_DIR / "src").rglob("*.ts"), BROKER_DIR / "tsconfig.json"]
    newest_src = max(p.stat().st_mtime for p in sources)
    if not BROKER_ENTRY.exists() or BROKER_ENTRY.stat().st_mtime < newest_src:
        subprocess.run(
            [npm, "run", "build", "--workspace", "services/sandbox-broker"],
            cwd=REPO_ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
    return BROKER_ENTRY


@pytest.fixture
def execution_fixtures() -> Path:
    """Return the PRD-004 synthetic fixture directory."""
    return REPO_ROOT / "tests" / "fixtures" / "execution"


@pytest.fixture
def golden_run_spec() -> dict[str, Any]:
    """Load the canonical golden RunSpec v1 fixture."""
    path = REPO_ROOT / "contracts" / "v1" / "examples" / "run-spec.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture
def broker_factory(broker_dist: Path, tmp_path: Path) -> Callable[..., Any]:
    """Return an async context manager factory launching isolated broker processes."""

    @asynccontextmanager
    async def _launch(
        *,
        instance_id: str = INSTANCE_ID,
        state_dir: Path | None = None,
        scenarios: list[dict[str, Any]] | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> AsyncIterator[tuple[ExecutionSpiClient, str]]:
        port = _free_port()
        state_path = (state_dir or (tmp_path / f"broker-{port}")) / "state.json"
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("BROKER_", "RAILWAY_")) and k != "NODE_ENV"
        }
        env.update(
            {
                "BROKER_INSTANCE_ID": instance_id,
                "BROKER_SERVICE_TOKEN": SERVICE_TOKEN,
                "BROKER_HOST": "127.0.0.1",
                "BROKER_PORT": str(port),
                "BROKER_RAILWAY_MODE": "fake",
                "BROKER_STATE_PATH": str(state_path),
                "BROKER_MAX_SOURCE_CONCURRENCY": "2",
                "BROKER_MAX_INSTANCE_CONCURRENCY": "3",
                "BROKER_APPROVED_TARGETS_JSON": json.dumps(APPROVED_TARGETS),
                "BROKER_KILL_GRACE_MS": "50",
            }
        )
        if scenarios is not None:
            env["BROKER_FAKE_SCENARIOS_JSON"] = json.dumps(scenarios)
        if extra_env:
            env.update(extra_env)
        proc = subprocess.Popen(
            [shutil.which("node") or "node", str(broker_dist)],
            cwd=str(BROKER_DIR),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        base_url = f"http://127.0.0.1:{port}"
        try:
            async with httpx.AsyncClient() as probe:
                for _ in range(100):
                    if proc.poll() is not None:
                        out, err = proc.communicate()
                        msg = (
                            f"Broker exited early ({proc.returncode}): "
                            f"{err.decode()} {out.decode()}"
                        )
                        raise AssertionError(msg)
                    try:
                        resp = await probe.get(f"{base_url}/healthz", timeout=0.3)
                        if resp.status_code == 200:
                            break
                    except httpx.TransportError:
                        pass
                    await asyncio.sleep(0.03)
                else:
                    msg = "Broker did not become healthy within 3s"
                    raise AssertionError(msg)
            async with ExecutionSpiClient(
                base_url, SERVICE_TOKEN, instance_id, REPO_ROOT
            ) as client:
                client.broker_process = proc
                yield client, base_url
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    return _launch


async def wait_terminal(
    client: ExecutionSpiClient, identity: dict[str, Any], handle: str
) -> dict[str, Any]:
    """Poll ``/execution/status`` until the operation leaves active states."""
    for _ in range(200):
        result = await client.status(identity, provider_handle=handle)
        if result["state"] in {"succeeded", "failed", "cancelled", "unknown"}:
            return result
        await asyncio.sleep(0.02)
    msg = f"Execution {handle} did not reach a terminal state"
    raise AssertionError(msg)
