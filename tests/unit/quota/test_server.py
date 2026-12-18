import io
import json
import os
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from qaas.quota import server as server_module
from qaas.quota.models import QuotaType
from qaas.quota.server import (
    KimiApiError,
    KimiServerError,
    ServerInfo,
    _discover_running_instance,
    _probe_server,
    _read_token,
    _start_server,
    get_oauth_usage,
    get_server,
    get_session,
    list_interactions,
    list_sessions,
    parse_oauth_usage,
    resume_session_goal,
)

FIXTURES = Path(__file__).parent / "fixtures"
SYNTHETIC_TOKEN = "synthetic-server-token-0123456789abcdef"


def _mock_response(body: bytes, status: int = 200) -> MagicMock:
    response = MagicMock()
    response.read.return_value = body
    response.status = status
    response.__enter__ = MagicMock(return_value=response)
    response.__exit__ = MagicMock(return_value=False)
    return response


def test_server_info_enforces_loopback_and_valid_port() -> None:
    info = ServerInfo("localhost", 7789, "tok")
    assert info.base_url == "http://127.0.0.1:7789"
    assert ServerInfo("::1", 7789, "tok").host == "127.0.0.1"
    for bad_host in ("0.0.0.0", "192.168.1.10", "example.com", ""):
        with pytest.raises(ValueError, match="non-loopback"):
            ServerInfo(bad_host, 7789, "tok")
    for bad_port in (0, -1, 70000, True):
        with pytest.raises(ValueError, match="port"):
            ServerInfo("127.0.0.1", bad_port, "tok")  # type: ignore[arg-type]


def test_read_token(tmp_path: Path) -> None:
    token_path = tmp_path / "server.token"
    token_path.write_text("my-test-token\n")
    assert _read_token(token_path) == "my-test-token"


def _write_instance(
    kimi_dir: Path,
    name: str = "inst.json",
    pid: int = 1234,
    host: str = "127.0.0.1",
    port: int = 7789,
) -> Path:
    instances = kimi_dir / "server" / "instances"
    instances.mkdir(parents=True, exist_ok=True)
    path = instances / name
    path.write_text(json.dumps({"pid": pid, "host": host, "port": port}))
    return path


def test_discover_running_instance_returns_none_when_empty(tmp_path: Path) -> None:
    assert _discover_running_instance(tmp_path) is None
    (tmp_path / "server" / "instances").mkdir(parents=True)
    assert _discover_running_instance(tmp_path) is None


def test_discover_running_instance_rejects_non_kimi_pid(tmp_path: Path) -> None:
    (tmp_path / "server.token").write_text(SYNTHETIC_TOKEN)
    _write_instance(tmp_path, pid=os.getpid())
    assert _discover_running_instance(tmp_path) is None


def test_discover_running_instance_rejects_dead_pid(tmp_path: Path) -> None:
    (tmp_path / "server.token").write_text(SYNTHETIC_TOKEN)
    _write_instance(tmp_path, pid=99_999_999)
    assert _discover_running_instance(tmp_path) is None


def test_discover_running_instance_skips_non_loopback_and_bad_json(
    tmp_path: Path,
) -> None:
    (tmp_path / "server.token").write_text(SYNTHETIC_TOKEN)
    _write_instance(tmp_path, name="remote.json", host="0.0.0.0")
    _write_instance(tmp_path, name="badport.json", port="not-a-port")  # type: ignore[arg-type]
    bad = tmp_path / "server" / "instances" / "corrupt.json"
    bad.write_text("{not json")
    non_dict = tmp_path / "server" / "instances" / "list.json"
    non_dict.write_text("[1, 2, 3]")
    with patch("qaas.quota.server.is_kimi_process", return_value=True):
        assert _discover_running_instance(tmp_path) is None


def test_discover_running_instance_accepts_verified_kimi_loopback(
    tmp_path: Path,
) -> None:
    (tmp_path / "server.token").write_text(SYNTHETIC_TOKEN + "\n")
    _write_instance(tmp_path, pid=4242, host="127.0.0.1", port=7790)
    with patch("qaas.quota.server.is_kimi_process", return_value=True) as mock_check:
        info = _discover_running_instance(tmp_path)
    assert info is not None
    assert info.base_url == "http://127.0.0.1:7790"
    assert info.token == SYNTHETIC_TOKEN
    mock_check.assert_called_once_with(4242)


def test_list_sessions_parses_envelope_list_and_dict_responses() -> None:
    info = ServerInfo("127.0.0.1", 7789, SYNTHETIC_TOKEN)
    for body in (
        {"code": 0, "msg": "success", "data": {"items": [{"id": "session_1"}]}},
        [{"id": "session_1"}],
        {"sessions": [{"id": "session_1"}]},
        {"code": 0, "msg": "success", "data": [{"id": "session_1"}]},
    ):
        with patch(
            "urllib.request.urlopen",
            return_value=_mock_response(json.dumps(body).encode()),
        ):
            sessions = list_sessions(info)
        assert [s["id"] for s in sessions] == ["session_1"]

    with patch(
        "urllib.request.urlopen",
        return_value=_mock_response(b'{"code": 0, "data": {}}'),
    ):
        assert list_sessions(info) == []


def test_list_sessions_connection_refused_raises_kimi_server_error() -> None:
    info = ServerInfo("127.0.0.1", 7789, SYNTHETIC_TOKEN)
    err = urllib.error.URLError(ConnectionRefusedError("connection refused"))
    with (
        patch("urllib.request.urlopen", side_effect=err),
        pytest.raises(KimiServerError, match="unreachable"),
    ):
        list_sessions(info)


def test_request_handles_http_error_timeout_bad_json_and_redacts_token() -> None:
    info = ServerInfo("127.0.0.1", 7789, SYNTHETIC_TOKEN)
    http_err = urllib.error.HTTPError(
        info.base_url + "/api/v1/sessions",
        401,
        "Unauthorized",
        hdrs=None,  # type: ignore[arg-type]
        fp=io.BytesIO(
            json.dumps({"code": 40112, "msg": f"bad token {SYNTHETIC_TOKEN}"}).encode()
        ),
    )
    with (
        patch("urllib.request.urlopen", side_effect=http_err),
        pytest.raises(KimiApiError) as exc_info,
    ):
        list_sessions(info)
    assert exc_info.value.code == 40112
    assert SYNTHETIC_TOKEN not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)

    http_500 = urllib.error.HTTPError(
        info.base_url,
        500,
        "Server Error",
        hdrs=None,
        fp=io.BytesIO(b"oops"),  # type: ignore[arg-type]
    )
    with (
        patch("urllib.request.urlopen", side_effect=http_500),
        pytest.raises(KimiServerError, match="HTTP 500"),
    ):
        list_sessions(info)

    with (
        patch("urllib.request.urlopen", side_effect=TimeoutError("timed out")),
        pytest.raises(KimiServerError, match="timed out"),
    ):
        list_sessions(info)

    with (
        patch("urllib.request.urlopen", side_effect=OSError("socket closed")),
        pytest.raises(KimiServerError, match="connection error"),
    ):
        list_sessions(info)

    with (
        patch("urllib.request.urlopen", return_value=_mock_response(b"{bad json")),
        pytest.raises(KimiServerError, match="Invalid JSON"),
    ):
        list_sessions(info)


def test_probe_server_true_on_200_false_on_error() -> None:
    info = ServerInfo("127.0.0.1", 7789, SYNTHETIC_TOKEN)
    body = json.dumps({"code": 0, "msg": "success", "data": {"items": []}}).encode()
    with patch("urllib.request.urlopen", return_value=_mock_response(body)):
        assert _probe_server(info) is True
    with patch("urllib.request.urlopen", side_effect=OSError("connection refused")):
        assert _probe_server(info) is False


def test_start_server_binds_loopback_in_new_session(tmp_path: Path) -> None:
    with patch("subprocess.Popen", return_value=MagicMock()) as mock_popen:
        _start_server(tmp_path, port=7791)
    args, kwargs = mock_popen.call_args
    assert args[0] == [
        str(tmp_path / "bin" / "kimi"),
        "web",
        "--host",
        "127.0.0.1",
        "--port",
        "7791",
        "--no-open",
    ]
    assert kwargs["start_new_session"] is True


def test_get_server_missing_token_raises(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="token not found"):
        get_server(tmp_path)


def test_get_server_returns_healthy_existing(tmp_path: Path) -> None:
    (tmp_path / "server.token").write_text(SYNTHETIC_TOKEN)
    existing = ServerInfo("127.0.0.1", 7789, SYNTHETIC_TOKEN)
    with (
        patch.object(
            server_module, "_discover_running_instance", return_value=existing
        ),
        patch.object(server_module, "_probe_server", return_value=True),
        patch.object(server_module, "_start_server") as mock_start,
    ):
        assert get_server(tmp_path) is existing
    mock_start.assert_not_called()


def test_get_server_raises_when_unhealthy_and_start_false(tmp_path: Path) -> None:
    (tmp_path / "server.token").write_text(SYNTHETIC_TOKEN)
    with (
        patch.object(server_module, "_discover_running_instance", return_value=None),
        pytest.raises(RuntimeError, match="start=False"),
    ):
        get_server(tmp_path, start=False)


def test_get_server_starts_and_waits_until_ready(tmp_path: Path) -> None:
    (tmp_path / "server.token").write_text(SYNTHETIC_TOKEN)
    proc = MagicMock()
    proc.poll.return_value = None
    with (
        patch.object(server_module, "_discover_running_instance", return_value=None),
        patch.object(server_module, "_start_server", return_value=proc),
        patch.object(server_module, "_probe_server", side_effect=[False, True]),
        patch("time.sleep"),
    ):
        info = get_server(tmp_path, port=7792, start=True)
    assert info.port == 7792
    proc.terminate.assert_not_called()


def test_get_server_terminates_failed_startup(tmp_path: Path) -> None:
    (tmp_path / "server.token").write_text(SYNTHETIC_TOKEN)
    proc = MagicMock()
    proc.poll.return_value = None
    with (
        patch.object(server_module, "_discover_running_instance", return_value=None),
        patch.object(server_module, "_start_server", return_value=proc),
        patch.object(server_module, "_probe_server", return_value=False),
        patch("time.monotonic", side_effect=[0.0, 0.0, 20.0]),
        pytest.raises(RuntimeError, match="failed to become ready"),
    ):
        get_server(tmp_path, start=True, timeout_seconds=5.0)
    proc.terminate.assert_called_once_with()


def test_get_session_and_list_interactions() -> None:
    info = ServerInfo("127.0.0.1", 7789, SYNTHETIC_TOKEN)
    with patch(
        "urllib.request.urlopen",
        return_value=_mock_response(b'{"code": 0, "data": {"id": "s1"}}'),
    ):
        assert get_session(info, "s1") == {"id": "s1"}

    interactions_body = json.dumps(
        {
            "code": 0,
            "data": {"items": [{"interaction_id": "i1", "kind": "approval"}]},
        }
    ).encode()
    with patch(
        "urllib.request.urlopen",
        return_value=_mock_response(interactions_body),
    ):
        assert list_interactions(info, "s1")[0]["interaction_id"] == "i1"

    with patch(
        "urllib.request.urlopen",
        return_value=_mock_response(b'{"code": 0, "data": {}}'),
    ):
        assert list_interactions(info, "s1") == []


def test_resume_session_goal_posts_goal_control_resume() -> None:
    info = ServerInfo("127.0.0.1", 7789, SYNTHETIC_TOKEN)
    body = b'{"code": 0, "msg": "success", "data": {"session": {"id": "s1"}}}'
    with patch(
        "urllib.request.urlopen", return_value=_mock_response(body)
    ) as mock_open:
        result = resume_session_goal(info, "s1")
    assert result == {"session": {"id": "s1"}}
    request = mock_open.call_args.args[0]
    assert request.full_url == "http://127.0.0.1:7789/api/v1/sessions/s1/profile"
    assert request.get_method() == "POST"
    assert json.loads(request.data.decode()) == {
        "agent_config": {"goal_control": "resume"}
    }


def test_resume_session_goal_surfaces_session_occupied_40931() -> None:
    info = ServerInfo("127.0.0.1", 7789, SYNTHETIC_TOKEN)
    body = b'{"code": 40931, "msg": "session occupied", "data": null}'
    with (
        patch("urllib.request.urlopen", return_value=_mock_response(body)),
        pytest.raises(KimiApiError) as exc_info,
    ):
        resume_session_goal(info, "s1")
    assert exc_info.value.code == 40931


def test_get_oauth_usage_reads_verified_fixture() -> None:
    info = ServerInfo("127.0.0.1", 7789, SYNTHETIC_TOKEN)
    raw = (FIXTURES / "oauth_usage.json").read_bytes()
    with patch("urllib.request.urlopen", return_value=_mock_response(raw)):
        windows = get_oauth_usage(info)
    by_key = {w.source_key: w for w in windows}
    assert by_key["limit5h"].quota_type == QuotaType.FIVE_HOUR
    assert by_key["limit5h"].reset_at == "2026-12-16T05:31:35Z"
    assert by_key["monthTotal"].quota_type == QuotaType.MONTHLY


def test_parse_oauth_usage_ignores_missing_usages() -> None:
    assert parse_oauth_usage({"quota": {}}) == []
    assert parse_oauth_usage({"quota": {"usages": {"limit5h": {}}}}) == []


@pytest.mark.parametrize(
    "data",
    [
        {},
        None,
        {"quota": {}},
        {"quota": {"usages": {}}},
        {"quota": {"usages": {"limit5h": {"usedRatio": "bad"}}}},
        {"quota": {"usages": {"limit5h": {"usedRatio": float("nan")}}}},
    ],
)
def test_b3_get_oauth_usage_raises_on_empty_or_malformed_200_payload(
    data: object,
) -> None:
    """B-3 regression: HTTP-200 envelopes without valid quota windows must
    raise KimiServerError so the scheduler fails closed (None, not [])."""
    info = ServerInfo("127.0.0.1", 7789, SYNTHETIC_TOKEN)
    body = json.dumps({"code": 0, "msg": "success", "data": data}).encode()
    with (
        patch("urllib.request.urlopen", return_value=_mock_response(body)),
        pytest.raises(KimiServerError, match="quota usage"),
    ):
        get_oauth_usage(info)


def test_h3_parse_oauth_usage_rejects_non_finite_and_negative_ratios() -> None:
    payload = {
        "quota": {
            "usages": {
                "limit5h": {
                    "usedRatio": float("nan"),
                    "resetAt": "2026-12-17T15:00:00Z",
                },
                "monthTotal": {"usedRatio": -0.5, "resetAt": "2026-12-20T00:00:00Z"},
                "monthCode": {
                    "usedRatio": float("inf"),
                    "resetAt": "2026-12-20T00:00:00Z",
                },
                "weekTotal": {"usedRatio": 0.0, "resetAt": "2026-12-20T00:00:00Z"},
                "weekCode": {"usedRatio": 1.5, "resetAt": "2026-12-20T00:00:00Z"},
            }
        }
    }
    windows = {w.source_key: w.used_ratio for w in parse_oauth_usage(payload)}
    assert windows == {"weekTotal": 0.0, "weekCode": 1.5}
