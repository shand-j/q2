from pathlib import Path

import pytest

from qaas.quota.resume import ResumeError, ResumeExecutor


def test_missing_binary_raises_resume_error(tmp_path: Path) -> None:
    executor = ResumeExecutor(tmp_path / "not-kimi")
    with pytest.raises(ResumeError, match="not found"):
        executor.run("session_abc")


def test_run_records_result_for_fake_binary(tmp_path: Path) -> None:
    fake_binary = tmp_path / "kimi"
    fake_binary.write_text("#!/bin/sh\nexit 0\n")
    fake_binary.chmod(0o755)
    executor = ResumeExecutor(fake_binary)
    result = executor.run("session_abc")
    assert result["returncode"] == 0
    assert result["timed_out"] is False
