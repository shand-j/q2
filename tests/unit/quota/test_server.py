import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from qaas.quota.server import (
    ServerInfo,
    _discover_running_instance,
    _probe_server,
    _read_token,
    list_sessions,
)


def test_read_token(tmp_path: Path) -> None:
    token_path = tmp_path / "server.token"
    token_path.write_text("my-test-token\n")
    assert _read_token(token_path) == "my-test-token"


def test_discover_running_instance_returns_none_when_empty(tmp_path: Path) -> None:
    instances = tmp_path / "server" / "instances"
    instances.mkdir(parents=True)
    assert _discover_running_instance(tmp_path) is None


def test_list_sessions_parses_list_response() -> None:
    info = ServerInfo("127.0.0.1", 7789, "token")
    body = json.dumps([{"id": "session_1"}, {"id": "session_2"}]).encode("utf-8")
    mock_response = MagicMock()
    mock_response.read.return_value = body
    mock_response.__enter__ = MagicMock(return_value=mock_response)
    mock_response.__exit__ = MagicMock(return_value=False)
    with patch("urllib.request.urlopen", return_value=mock_response):
        sessions = list_sessions(info)
    assert [s["id"] for s in sessions] == ["session_1", "session_2"]


def test_list_sessions_parses_dict_response() -> None:
    info = ServerInfo("127.0.0.1", 7789, "token")
    body = json.dumps({"sessions": [{"id": "session_1"}]}).encode("utf-8")
    mock_response = MagicMock()
    mock_response.read.return_value = body
    mock_response.__enter__ = MagicMock(return_value=mock_response)
    mock_response.__exit__ = MagicMock(return_value=False)
    with patch("urllib.request.urlopen", return_value=mock_response):
        sessions = list_sessions(info)
    assert [s["id"] for s in sessions] == ["session_1"]


def test_probe_server_returns_true_on_200() -> None:
    info = ServerInfo("127.0.0.1", 7789, "token")
    mock_response = MagicMock()
    mock_response.status = 200
    mock_response.__enter__ = MagicMock(return_value=mock_response)
    mock_response.__exit__ = MagicMock(return_value=False)
    with patch("urllib.request.urlopen", return_value=mock_response):
        assert _probe_server(info) is True


def test_probe_server_returns_false_on_error() -> None:
    info = ServerInfo("127.0.0.1", 7789, "token")
    with patch("urllib.request.urlopen", side_effect=OSError("connection refused")):
        assert _probe_server(info) is False
