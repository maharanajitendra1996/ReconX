"""Unit tests for the HTTP security header analyzer module."""

from __future__ import annotations

from unittest.mock import patch

from modules.header_analyzer import (
    SECURITY_HEADER_SPECS,
    analyze_security_headers,
    run_header_analysis,
)


class TestSecurityHeaders:
    """Test detection of present and missing HTTP security headers."""

    def test_all_security_headers_present_case_insensitive(self) -> None:
        headers = {
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "x-content-type-options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=(), camera=()",
            "Cross-Origin-Resource-Policy": "same-origin",
        }

        result = analyze_security_headers(headers, target="example.com", source_url="https://example.com/")

        assert result["status"] == "completed"
        assert result["present_count"] == len(SECURITY_HEADER_SPECS)
        assert result["missing_count"] == 0
        assert all(item["status"] == "present" for item in result["findings"])
        assert "not confirmed vulnerabilities" in result["note"].lower()

    def test_missing_security_headers(self) -> None:
        headers = {
            "Server": "Apache",
            "Content-Type": "text/html",
            "X-Content-Type-Options": "nosniff",
        }

        result = analyze_security_headers(headers, target="example.com", source_url="https://example.com/")

        assert result["present_count"] == 1
        assert result["missing_count"] == len(SECURITY_HEADER_SPECS) - 1
        by_name = {f["header"]: f for f in result["findings"]}
        assert by_name["X-Content-Type-Options"]["status"] == "present"
        assert by_name["X-Content-Type-Options"]["value"] == "nosniff"
        assert by_name["Strict-Transport-Security"]["status"] == "missing"
        assert by_name["Strict-Transport-Security"]["value"] is None
        assert "architecture" in by_name["Content-Security-Policy"]["recommendation"].lower()

    @patch("modules.header_analyzer.run_http_analysis")
    def test_run_header_analysis_handles_unreachable_target(self, mock_http) -> None:
        mock_http.return_value = {
            "status": "failed",
            "final_url": None,
            "headers": {},
            "errors": ["HTTPS: Connection timed out"],
        }

        result = run_header_analysis("example.com")

        assert result["status"] == "failed"
        assert result["findings"] == []
        assert result["errors"] == ["HTTPS: Connection timed out"]
