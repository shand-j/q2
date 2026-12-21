"""Keep the launch wizard reference aligned with its interactive prompts."""

from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]


def test_wizard_reference_documents_every_interactive_prompt() -> None:
    source = REPO_ROOT / "src/qaas/consultant/launch.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    collector = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "collect_launch_inputs"
    )
    labels: list[str] = []
    for node in ast.walk(collector):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "prompt"
        ):
            label = ast.literal_eval(node.args[0])
            assert isinstance(label, str)
            labels.append(label)

    assert len(labels) == 47
    reference = (REPO_ROOT / "docs/consultant/launch-wizard-reference.md").read_text(
        encoding="utf-8"
    )
    for label in labels:
        prompt = label.split(" (", 1)[0]
        assert prompt in reference, f"undocumented wizard prompt: {label}"


def test_wizard_reference_documents_live_credentials() -> None:
    reference = (REPO_ROOT / "docs/consultant/launch-wizard-reference.md").read_text(
        encoding="utf-8"
    )
    for name in (
        "QAAS_CONSULTANT_ID",
        "QAAS_CONSULTANT_MASTER_KEY",
        "QAAS_RAILWAY_TOKEN",
        "QAAS_INSTANCE_SIGNING_KEY",
        "RAILWAY_BROKER_TOKEN",
        "QAAS_BROKER_SERVICE_TOKEN",
        "QAAS_INSTANCE_HMAC_KEY",
        "QAAS_CONTROL_API_TOKEN",
    ):
        assert name in reference
