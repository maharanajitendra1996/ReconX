"""Unit tests for DNS reconnaissance and target domain validation."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import dns.exception
import dns.resolver
import pytest

from modules import TargetValidationError, validate_target
from modules.dns_lookup import run_dns_lookup


class TestTargetValidation:
    """Validate strict domain normalization and rejection of invalid targets."""

    @pytest.mark.parametrize(
        "raw_target,expected",
        [
            ("example.com", "example.com"),
            ("  SUB.Example.COM. ", "sub.example.com"),
            ("my-app.security.io", "my-app.security.io"),
        ],
    )
    def test_valid_domains(self, raw_target: str, expected: str) -> None:
        assert validate_target(raw_target) == expected

    @pytest.mark.parametrize(
        "bad_target",
        [
            "",
            "   ",
            "http://example.com",
            "https://example.com/path",
            "example.com:8080",
            "user@example.com",
            "localhost",
            "app.local",
            "127.0.0.1",
            "192.168.1.10",
            "invalid domain.com",
            "singlelabel",
            "-bad.example.com",
            "bad..example.com",
            "example.123",
        ],
    )
    def test_invalid_targets_raise(self, bad_target: str) -> None:
        with pytest.raises(TargetValidationError):
            validate_target(bad_target)


class TestDnsLookup:
    """Test DNS lookup behavior with mocked dnspython resolvers."""

    def test_dns_successful_resolution(self) -> None:
        mock_resolver = MagicMock()

        def fake_resolve(domain: str, rtype: str):
            assert domain == "example.com"
            if rtype == "A":
                return ["93.184.216.34"]
            if rtype == "AAAA":
                return ["2606:2800:220:1:248:1893:25c8:1946"]
            if rtype == "MX":
                return [SimpleNamespace(preference=10, exchange="mail.example.com.")]
            if rtype == "NS":
                return [SimpleNamespace(target="ns1.example.com."), SimpleNamespace(target="ns2.example.com.")]
            if rtype == "TXT":
                return [SimpleNamespace(strings=[b"v=spf1 -all"])]
            if rtype == "CNAME":
                raise dns.resolver.NoAnswer()
            raise AssertionError(f"Unexpected record type {rtype}")

        mock_resolver.resolve.side_effect = fake_resolve

        result = run_dns_lookup("example.com", resolver=mock_resolver)

        assert result["status"] == "completed"
        assert result["errors"] == []
        assert result["records"]["A"] == ["93.184.216.34"]
        assert result["records"]["AAAA"] == ["2606:2800:220:1:248:1893:25c8:1946"]
        assert result["records"]["MX"] == ["10 mail.example.com"]
        assert result["records"]["NS"] == ["ns1.example.com", "ns2.example.com"]
        assert result["records"]["TXT"] == ["v=spf1 -all"]
        assert result["records"]["CNAME"] == []
        assert result["resolved_ips"] == ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]

    def test_dns_nxdomain_failure(self) -> None:
        mock_resolver = MagicMock()
        mock_resolver.resolve.side_effect = dns.resolver.NXDOMAIN()

        result = run_dns_lookup("nonexistent.example.com", resolver=mock_resolver)

        assert result["status"] == "failed"
        assert result["resolved_ips"] == []
        assert len(result["errors"]) == 1
        assert "NXDOMAIN" in result["errors"][0]["error"]

    def test_dns_timeout_partial_failure(self) -> None:
        mock_resolver = MagicMock()

        def fake_resolve(_domain: str, rtype: str):
            if rtype == "A":
                return ["93.184.216.34"]
            if rtype == "TXT":
                raise dns.exception.Timeout()
            raise dns.resolver.NoAnswer()

        mock_resolver.resolve.side_effect = fake_resolve

        result = run_dns_lookup("example.com", resolver=mock_resolver)

        assert result["status"] == "partial"
        assert result["records"]["A"] == ["93.184.216.34"]
        assert any(err["record_type"] == "TXT" for err in result["errors"])
