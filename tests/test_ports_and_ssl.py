"""Unit tests for TCP port range parsing, SSL certificate parsing, and CLI safeguards."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from modules import TargetValidationError
from modules.port_scanner import parse_port_range, run_port_scan
from modules.ssl_checker import parse_cert_datetime, parse_certificate_dict, run_ssl_check
from reconx import confirm_target_authorization, main


class TestPortScanner:
    """Validate port range parsing and safe TCP scanning controls."""

    def test_valid_port_ranges(self) -> None:
        assert parse_port_range("80,443,8080") == [80, 443, 8080]
        assert parse_port_range("20-23, 80") == [20, 21, 22, 23, 80]

    @pytest.mark.parametrize(
        "bad_range",
        [
            "",
            "0",
            "65536",
            "100-50",
            "80-",
            "abc",
            "1-2-3",
            "1-2000",
        ],
    )
    def test_invalid_port_ranges_raise(self, bad_range: str) -> None:
        with pytest.raises(TargetValidationError):
            parse_port_range(bad_range, max_ports=1024)

    @patch("modules.port_scanner.socket.socket")
    @patch("modules.port_scanner.socket.getaddrinfo")
    def test_port_scan_reports_open_and_closed(
        self,
        mock_getaddrinfo: MagicMock,
        mock_socket_cls: MagicMock,
    ) -> None:
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        ]
        mock_sock = MagicMock()
        mock_sock.connect_ex.side_effect = lambda addr: 0 if addr[1] == 443 else 111
        mock_socket_cls.return_value = mock_sock

        result = run_port_scan("example.com", ports=[80, 443], rate_limit_delay=0.0)

        assert result["status"] == "completed"
        assert [p["port"] for p in result["open_ports"]] == [443]
        assert [p["port"] for p in result["closed_ports"]] == [80]

    @patch("modules.port_scanner.socket.getaddrinfo")
    def test_port_scan_aborts_on_private_ip(self, mock_getaddrinfo: MagicMock) -> None:
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.50", 0)),
        ]

        with pytest.raises(TargetValidationError):
            run_port_scan("example.com", ports=[80])


class TestSslChecker:
    """Validate certificate parsing and strict TLS error handling."""

    def test_parse_certificate_dict(self) -> None:
        sample_cert = {
            "subject": ((("commonName", "example.com"),), (("organizationName", "Example Inc"),)),
            "issuer": ((("countryName", "US"),), (("commonName", "Example Root CA"),)),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Dec 31 23:59:59 2026 GMT",
            "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
            "serialNumber": "1234567890",
            "version": 3,
        }
        ref_now = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
        parsed = parse_certificate_dict(sample_cert, now=ref_now)

        assert parsed["subject"]["commonName"] == "example.com"
        assert parsed["issuer"]["commonName"] == "Example Root CA"
        assert parsed["days_until_expiration"] == 30
        assert parsed["is_expired"] is False
        assert parsed["subject_alt_names"] == ["DNS:example.com", "DNS:www.example.com"]

    def test_parse_cert_datetime_invalid_raises(self) -> None:
        with pytest.raises(ValueError):
            parse_cert_datetime("not-a-date")

    @patch("modules.ssl_checker._resolve_public_ip", return_value="93.184.216.34")
    @patch("modules.ssl_checker.socket.create_connection")
    def test_ssl_verification_failure_is_reported(
        self,
        mock_create_conn: MagicMock,
        _mock_resolve: MagicMock,
    ) -> None:
        mock_ctx = MagicMock()
        mock_ctx.wrap_socket.side_effect = ssl.SSLCertVerificationError("certificate has expired")

        with patch("modules.ssl_checker.ssl.create_default_context", return_value=mock_ctx):
            result = run_ssl_check("example.com")

        assert result["status"] == "failed"
        assert result["verified"] is False
        assert result["validation_status"] == "expired"
        assert "certificate has expired" in result["errors"][0].lower()


class TestCliSafeguards:
    """Validate CLI authorization gate and error exit codes."""

    def test_authorization_requires_explicit_confirmation(self) -> None:
        assert confirm_target_authorization("example.com", preconfirmed=False, confirm_fn=lambda _: False) is False
        assert confirm_target_authorization("example.com", preconfirmed=False, confirm_fn=lambda _: True) is True
        assert confirm_target_authorization("example.com", preconfirmed=True) is True

    def test_cli_rejects_invalid_target(self) -> None:
        exit_code = main(["-d", "http://example.com", "--dns", "--confirm-authorization"])
        assert exit_code == 1

    def test_cli_all_modules_and_html_report_generation(self, tmp_path) -> None:
        fake_dns = {
            "target": "example.com",
            "records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []},
            "resolved_ips": ["93.184.216.34"],
            "errors": [],
            "status": "completed",
        }
        fake_ports = {
            "target": "example.com",
            "resolved_ip": "93.184.216.34",
            "scanned_ports": [80, 443],
            "open_ports": [{"port": 443, "state": "open", "service": "https"}],
            "closed_ports": [{"port": 80, "state": "closed", "service": "http"}],
            "results": [
                {"port": 80, "state": "closed", "service": "http"},
                {"port": 443, "state": "open", "service": "https"},
            ],
            "errors": [],
            "status": "completed",
        }
        fake_http = {
            "target": "example.com",
            "https_available": True,
            "http_available": True,
            "status_code": 200,
            "reason": "OK",
            "final_url": "https://example.com/",
            "redirect_chain": [],
            "response_time_ms": 25.0,
            "server": "ECS",
            "content_type": "text/html",
            "headers": {"Strict-Transport-Security": "max-age=31536000"},
            "methods": {"tested_methods": {"GET": {"status_code": 200, "reason": "OK"}}, "allow_header": []},
            "errors": [],
            "status": "completed",
        }
        fake_ssl = {
            "target": "example.com",
            "port": 443,
            "validation_status": "valid",
            "verified": True,
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "certificate": {
                "subject": {"commonName": "example.com"},
                "issuer": {"commonName": "Example CA"},
                "valid_from": "2026-01-01T00:00:00+00:00",
                "expiration_date": "2027-01-01T00:00:00+00:00",
                "days_until_expiration": 200,
                "subject_alt_names": ["DNS:example.com"],
            },
            "errors": [],
            "status": "completed",
        }

        with (
            patch("reconx.run_dns_lookup", return_value=fake_dns),
            patch("reconx.run_port_scan", return_value=fake_ports),
            patch("reconx.run_http_analysis", return_value=fake_http),
            patch("reconx.run_ssl_check", return_value=fake_ssl),
        ):
            exit_code = main(
                [
                    "-d",
                    "example.com",
                    "--all",
                    "--output",
                    "html",
                    "--output-dir",
                    str(tmp_path),
                    "--confirm-authorization",
                ]
            )

        assert exit_code == 0
        generated = list(tmp_path.glob("reconx_example.com_*.html"))
        assert len(generated) == 1
        assert "example.com" in generated[0].read_text(encoding="utf-8")
