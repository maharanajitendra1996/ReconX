"""Unit tests for the JSON, HTML, and TXT report generator module."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from modules import TargetValidationError
from modules.report_generator import build_report_payload, generate_report


def _sample_payload() -> dict:
    results = {
        "dns": {
            "status": "completed",
            "records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []},
            "resolved_ips": ["93.184.216.34"],
            "errors": [],
        },
        "ports": {
            "status": "completed",
            "resolved_ip": "93.184.216.34",
            "scanned_ports": [80, 443],
            "open_ports": [{"port": 443, "state": "open", "service": "https"}],
            "results": [
                {"port": 80, "state": "closed", "service": "http"},
                {"port": 443, "state": "open", "service": "https"},
            ],
            "errors": [],
        },
        "http": {
            "status": "completed",
            "https_available": True,
            "http_available": True,
            "status_code": 200,
            "reason": "OK",
            "final_url": "https://example.com/",
            "redirect_chain": [],
            "response_time_ms": 42.5,
            "server": "<script>alert('xss')</script>",
            "content_type": "text/html",
            "methods": {"tested_methods": {"GET": {"status_code": 200, "reason": "OK"}}},
            "errors": [],
        },
        "headers": {
            "status": "completed",
            "present_count": 1,
            "missing_count": 6,
            "findings": [
                {
                    "header": "X-Content-Type-Options",
                    "status": "present",
                    "value": "nosniff",
                    "explanation": "Prevents MIME sniffing.",
                    "recommendation": "Keep nosniff enabled.",
                }
            ],
            "note": "Applicability depends on architecture.",
        },
        "ssl": {
            "status": "completed",
            "validation_status": "valid",
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "certificate": {
                "subject": {"commonName": "example.com"},
                "issuer": {"commonName": "Test CA"},
                "valid_from": "2026-01-01T00:00:00+00:00",
                "expiration_date": "2027-01-01T00:00:00+00:00",
                "days_until_expiration": 180,
                "subject_alt_names": ["DNS:example.com"],
            },
            "errors": ["Sample non-fatal warning"],
        },
    }
    return build_report_payload(
        target="example.com",
        modules_executed=["dns", "ports", "http", "headers", "ssl"],
        results=results,
        scan_timestamp="2026-12-12T00:00:00+00:00",
    )


class TestReportGenerator:
    """Test JSON, HTML, and TXT report creation and safety."""

    def test_generate_json_report(self, tmp_path: Path) -> None:
        payload = _sample_payload()
        out_file = generate_report(payload, output_format="json", output_dir=tmp_path)

        assert out_file.exists()
        assert out_file.suffix == ".json"
        loaded = json.loads(out_file.read_text(encoding="utf-8"))
        assert loaded["project"] == "ReconX"
        assert loaded["target_domain"] == "example.com"
        assert loaded["scan_timestamp"] == "2026-12-12T00:00:00+00:00"
        assert loaded["modules_executed"] == ["dns", "ports", "http", "headers", "ssl"]
        assert loaded["dns_information"]["resolved_ips"] == ["93.184.216.34"]
        assert loaded["port_scan_results"]["open_ports"][0]["port"] == 443
        assert loaded["http_analysis"]["status_code"] == 200
        assert loaded["security_header_findings"]["present_count"] == 1
        assert loaded["ssl_certificate_information"]["validation_status"] == "valid"
        assert "[SSL] Sample non-fatal warning" in loaded["execution_errors"]

    def test_generate_html_report_escapes_untrusted_values(self, tmp_path: Path) -> None:
        payload = _sample_payload()
        out_file = generate_report(payload, output_format="html", output_dir=tmp_path)

        content = out_file.read_text(encoding="utf-8")
        assert out_file.suffix == ".html"
        assert "ReconX" in content
        assert "example.com" in content
        assert "<script>alert('xss')</script>" not in content
        assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in content

    def test_generate_txt_report(self, tmp_path: Path) -> None:
        payload = _sample_payload()
        out_file = generate_report(payload, output_format="txt", output_dir=tmp_path)

        content = out_file.read_text(encoding="utf-8")
        assert out_file.suffix == ".txt"
        assert "1. DNS INFORMATION" in content
        assert "2. PORT SCAN RESULTS" in content
        assert "3. HTTP ANALYSIS" in content
        assert "4. SECURITY HEADER FINDINGS" in content
        assert "5. SSL/TLS CERTIFICATE INFORMATION" in content
        assert "6. EXECUTION ERRORS" in content

    def test_invalid_report_format_raises(self, tmp_path: Path) -> None:
        payload = _sample_payload()
        with pytest.raises(TargetValidationError):
            generate_report(payload, output_format="xml", output_dir=tmp_path)
