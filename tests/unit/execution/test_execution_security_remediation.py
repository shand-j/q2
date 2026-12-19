"""Adversarial startup and image-policy tests for audit defects (a), (b), and (c)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from conftest import BROKER_DIR, BROKER_ENTRY, INSTANCE_ID, REPO_ROOT, SERVICE_TOKEN

SYNTHETIC_SECRET = "a2c49ba666722906a4cf1464da46dcaf1196d6b6215d136e7b740e4b28968672"
VECTOR_SECRET = "02d63f9849504d53b04ac1d040ca91950773fa98844f43bd310cb44a760227d5"


def _keyring_doc(
    *,
    key_id: str = "qaas-prod-hmac-v1",
    secret_hex: str = (
        "9f2c7a41e8b34d6c8f01a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7"
    ),
    test_only: bool = False,
    root_test_only: bool = False,
) -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "keyring_id": "qaas-engagement-prod-keyring",
        "test_only": root_test_only,
        "warning": "Engagement production runner profile keyring",
        "keys": [
            {
                "key_id": key_id,
                "algorithm": "HMAC-SHA256",
                "test_only": test_only,
                "secret_hex": secret_hex,
            }
        ],
    }


@pytest.mark.at("AT-004-01")
@pytest.mark.at("AT-004-03")
@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("missing_keyring_path", "BROKER_SIGNING_KEYS_PATH is required"),
        ("empty_keyring_file", "is empty"),
        ("unreadable_keyring_path", "Cannot read profile signing keyring"),
        ("renamed_synthetic_keyring", "Synthetic or test-only signing keyring path"),
        ("copy_and_flip_broker_key", "copy-and-flip"),
        ("copy_and_flip_vector_key", "copy-and-flip"),
        ("test_only_key_in_railway", "copy-and-flip|test-only"),
        (
            "allow_synthetic_override",
            "BROKER_ALLOW_SYNTHETIC_TEST_KEYS=true is forbidden",
        ),
        ("state_mount_bypass", "BROKER_STATE_REQUIRE_MOUNT=false is forbidden"),
        ("missing_state_path", "BROKER_STATE_PATH is required"),
        ("missing_approved_targets", "BROKER_APPROVED_TARGETS_JSON is required"),
        (
            "empty_approved_targets",
            "BROKER_APPROVED_TARGETS_JSON must contain at least 1 target",
        ),
        ("production_fake_mode", "fake is forbidden when NODE_ENV=production"),
        ("symlinked_state_path", "symlink"),
        ("tmpfs_state_path", "ephemeral directory /dev/shm"),
    ],
)
def test_broker_startup_fails_closed_in_railway_mode(
    broker_dist: Path, tmp_path: Path, case: str, expected: str
) -> None:
    valid_keys = tmp_path / "prod-keys.json"
    valid_keys.write_text(json.dumps(_keyring_doc()), encoding="utf-8")
    state_file = tmp_path / "state.json"
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("BROKER_", "RAILWAY_")) and k != "NODE_ENV"
    }
    env.update(
        {
            "BROKER_INSTANCE_ID": INSTANCE_ID,
            "BROKER_SERVICE_TOKEN": SERVICE_TOKEN,
            "BROKER_HOST": "127.0.0.1",
            "BROKER_PORT": "0",
            "BROKER_RAILWAY_MODE": "railway",
            "RAILWAY_TOKEN": "rw_scoped_synthetic_project_token_123456",
            "BROKER_SIGNING_KEYS_PATH": str(valid_keys),
            "BROKER_STATE_PATH": str(state_file),
            "BROKER_APPROVED_TARGETS_JSON": json.dumps(
                [{"host": "app.synthetic.internal", "ports": [443], "allow_load": True}]
            ),
        }
    )

    if case == "missing_keyring_path":
        env.pop("BROKER_SIGNING_KEYS_PATH")
    elif case == "empty_keyring_file":
        empty = tmp_path / "empty.json"
        empty.write_text("  \n", encoding="utf-8")
        env["BROKER_SIGNING_KEYS_PATH"] = str(empty)
    elif case == "unreadable_keyring_path":
        env["BROKER_SIGNING_KEYS_PATH"] = str(tmp_path / "does-not-exist.json")
    elif case == "renamed_synthetic_keyring":
        renamed = tmp_path / "renamed-synthetic.json"
        renamed.write_text(
            (BROKER_DIR / "test/fixtures/signing-keys.synthetic.json").read_text(
                encoding="utf-8"
            ),
            encoding="utf-8",
        )
        env["BROKER_SIGNING_KEYS_PATH"] = str(renamed)
    elif case == "copy_and_flip_broker_key":
        flipped = tmp_path / "flipped.json"
        flipped.write_text(
            json.dumps(
                _keyring_doc(key_id="qaas-prod-hmac-v1", secret_hex=SYNTHETIC_SECRET)
            ),
            encoding="utf-8",
        )
        env["BROKER_SIGNING_KEYS_PATH"] = str(flipped)
    elif case == "copy_and_flip_vector_key":
        flipped = tmp_path / "flipped-vector.json"
        flipped.write_text(
            json.dumps(
                _keyring_doc(key_id="qaas-prod-vector-v1", secret_hex=VECTOR_SECRET)
            ),
            encoding="utf-8",
        )
        env["BROKER_SIGNING_KEYS_PATH"] = str(flipped)
    elif case == "test_only_key_in_railway":
        test_key = tmp_path / "test-key.json"
        test_key.write_text(
            json.dumps(
                _keyring_doc(
                    key_id="qaas-prod-looking-id",
                    secret_hex="ab12" * 16,
                    test_only=True,
                    root_test_only=True,
                )
            ),
            encoding="utf-8",
        )
        env["BROKER_SIGNING_KEYS_PATH"] = str(test_key)
    elif case == "allow_synthetic_override":
        env["BROKER_ALLOW_SYNTHETIC_TEST_KEYS"] = "true"
    elif case == "state_mount_bypass":
        env["BROKER_STATE_REQUIRE_MOUNT"] = "false"
    elif case == "missing_state_path":
        env.pop("BROKER_STATE_PATH")
    elif case == "missing_approved_targets":
        env.pop("BROKER_APPROVED_TARGETS_JSON")
    elif case == "empty_approved_targets":
        env["BROKER_APPROVED_TARGETS_JSON"] = "[]"
    elif case == "production_fake_mode":
        env["NODE_ENV"] = "production"
        env["BROKER_RAILWAY_MODE"] = "fake"
    elif case == "symlinked_state_path":
        link = tmp_path / "state-link.json"
        link.symlink_to(tmp_path / "real-state.json")
        env["BROKER_STATE_PATH"] = str(link)
    elif case == "tmpfs_state_path":
        if not Path("/dev/shm").is_dir():
            pytest.fail("/dev/shm is required to verify tmpfs state rejection")
        env["BROKER_STATE_PATH"] = "/dev/shm/qaas-prd004-should-never-write.json"

    result = subprocess.run(
        [shutil.which("node") or "node", str(broker_dist)],
        cwd=str(BROKER_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode != 0, f"{case} unexpectedly started: {result.stdout}"
    assert re.search(expected, result.stderr), f"{case}: {result.stderr}"
    assert "rw_scoped_synthetic_project_token_123456" not in result.stderr


@pytest.mark.at("AT-004-03")
def test_python_hmac_verifier_rejects_malformed_and_tampered_macs() -> None:
    from qaas.contracts.canonical import hmac_sha256_hex, verify_hmac_sha256_hex

    good_mac = hmac_sha256_hex(SYNTHETIC_SECRET, "payload")
    assert verify_hmac_sha256_hex(SYNTHETIC_SECRET, "payload", good_mac)
    assert verify_hmac_sha256_hex(SYNTHETIC_SECRET, "payload", good_mac.upper())
    assert not verify_hmac_sha256_hex(SYNTHETIC_SECRET, "tampered", good_mac)
    assert not verify_hmac_sha256_hex(SYNTHETIC_SECRET, "payload", "00" * 32)
    assert not verify_hmac_sha256_hex(SYNTHETIC_SECRET, "payload", "abc")
    assert not verify_hmac_sha256_hex(SYNTHETIC_SECRET, "payload", "zz" * 32)


@pytest.mark.at("AT-004-01")
@pytest.mark.at("AT-004-03")
def test_dockerfile_pins_base_digest_and_excludes_synthetic_runtime_files() -> None:
    dockerfile = (BROKER_DIR / "Dockerfile").read_text(encoding="utf-8")
    from_lines = [line for line in dockerfile.splitlines() if line.startswith("FROM ")]
    assert len(from_lines) == 2
    for line in from_lines:
        assert "@sha256:" in line
        digest = line.split("@sha256:")[1].split()[0]
        assert len(digest) == 64
        int(digest, 16)
    runtime_stage = dockerfile.split(" AS runtime", maxsplit=1)[1]
    assert "--omit=dev" in runtime_stage
    assert "services/sandbox-broker/test" not in runtime_stage
    assert "signing-keys.synthetic" not in runtime_stage
    assert "Forbidden synthetic key or profile material" in runtime_stage
    prod_profiles = list((BROKER_DIR / "profiles/runners/v1").glob("*.json"))
    assert prod_profiles == []
    assert BROKER_ENTRY.name == "index.js"
    assert REPO_ROOT.joinpath("contracts/v1/run-spec.json").is_file()
