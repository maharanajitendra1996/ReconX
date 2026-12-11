"""Unit tests for the HTTP/HTTPS analyzer module."""

from __future__ import annotations

import socket
from unittest.mock import MagicMock, patch

import pytest
import requests

from modules import TargetValidationError
from modules.http_analyzer import run_http_analysis


def _make_response(
    url: str,
    status_code: int = 200,
    reason: str = "OK",
    headers: dict[str, str] | None = None,
) -> MagicMock:
    resp = MagicMock(spec=requests.Response)
    resp.url = url
    resp.status_code = status_code
    resp.reason = reason
    resp.headers = headers or {}
    resp.is_redirect = status_code in (301, 302, 303, 307, 308)
    resp.is_permanent_redirect = status_code in (301, 308)
    return resp


class TestHttpAnalyzer:
    """Test HTTP/HTTPS analysis with mocked network sessions and DNS."""

    @patch("modules.http_analyzer.socket.getaddrinfo")
    def test_http_and_https_redirect_handling(self, mock_getaddrinfo: MagicMock) -> None:
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        ]
        mock_session = MagicMock(spec=requests.Session)

        https_ok = _make_response(
            "https://example.com/",
            status_code=200,
            reason="OK",
            headers={"Server": "nginx", "Content-Type": "text/html; charset=utf-8"},
        )
        http_redirect = _make_response(
            "http://example.com/",
            status_code=301,
            reason="Moved Permanently",
            headers={"Location": "https://www.example.com/"},
        )
        https_www_ok = _make_response(
            "https://www.example.com/",
            status_code=200,
            reason="OK",
            headers={"Server": "nginx", "Content-Type": "text/html"},
        )

        mock_session.get.side_effect = [https_ok, http_redirect, https_www_ok]
        mock_session.request.side_effect = [
            _make_response("https://example.com/", 200, "OK"),
            _make_response("https://example.com/", 200, "OK"),
            _make_response("https://example.com/", 204, "No Content", headers={"Allow": "GET, HEAD, OPTIONS"}),
        ]

        result = run_http_analysis("example.com", session=mock_session)

        assert result["status"] == "completed"
        assert result["https_available"] is True
        assert result["http_available"] is True
        assert result["status_code"] == 200
        assert result["final_url"] == "https://example.com/"
        assert result["server"] == "nginx"
        assert result["schemes"]["http"]["redirect_chain"][0]["location"] == "https://www.example.com/"
        assert result["methods"]["allow_header"] == ["GET", "HEAD", "OPTIONS"]

    @patch("modules.http_analyzer.socket.getaddrinfo")
    def test_cross_domain_redirect_is_blocked(self, mock_getaddrinfo: MagicMock) -> None:
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        ]
        mock_session = MagicMock(spec=requests.Session)

        https_redirect = _make_response(
            "https://example.com/",
            status_code=302,
            reason="Found",
            headers={"Location": "https://unrelated-domain.org/login"},
        )
        http_timeout = requests.exceptions.Timeout("timed out")
        mock_session.get.side_effect = [https_redirect, http_timeout]
        mock_session.request.return_value = _make_response("https://example.com/", 302, "Found")

        result = run_http_analysis("example.com", session=mock_session)

        assert result["status"] == "partial"
        assert any("unrelated-domain.org" in err for err in result["errors"])

    @patch("modules.http_analyzer.socket.getaddrinfo")
    def test_restricted_ip_blocks_request(self, mock_getaddrinfo: MagicMock) -> None:
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ]
        mock_session = MagicMock(spec=requests.Session)

        result = run_http_analysis("example.com", session=mock_session)

        assert result["status"] == "failed"
        assert result["https_available"] is False
        assert result["http_available"] is False
        assert any("restricted IP" in err for err in result["errors"])
        mock_session.get.assert_not_called()

    def test_invalid_target_rejected(self) -> None:
        with pytest.raises(TargetValidationError):
            run_http_analysis("https://example.com")
