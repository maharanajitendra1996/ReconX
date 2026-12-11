"""HTTP security header analysis module."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from modules import validate_target
from modules.http_analyzer import run_http_analysis

SECURITY_HEADER_SPECS: tuple[dict[str, str], ...] = (
    {
        "name": "Strict-Transport-Security",
        "explanation": (
            "Instructs browsers to communicate with the site exclusively over HTTPS, "
            "reducing exposure to protocol downgrade and cookie hijacking attacks."
        ),
        "recommendation": (
            "Consider enabling HSTS (e.g., 'max-age=31536000; includeSubDomains') once all "
            "subdomains and endpoints reliably support HTTPS; applicability depends on TLS architecture."
        ),
    },
    {
        "name": "Content-Security-Policy",
        "explanation": (
            "Defines approved sources for scripts, styles, frames, and other resources to mitigate "
            "Cross-Site Scripting (XSS) and unauthorized content injection."
        ),
        "recommendation": (
            "Evaluate a tailored Content-Security-Policy aligned with your application architecture "
            "(HTML web apps benefit most; pure JSON APIs may only need a minimal policy such as default-src 'none')."
        ),
    },
    {
        "name": "X-Frame-Options",
        "explanation": (
            "Controls whether the page may be embedded in <frame>, <iframe>, or <object> elements "
            "to defend against clickjacking."
        ),
        "recommendation": (
            "Consider 'DENY' or 'SAMEORIGIN' (or CSP 'frame-ancestors') if the application renders UI "
            "that should not be framed externally; omit or scope carefully if intentional embedding is required."
        ),
    },
    {
        "name": "X-Content-Type-Options",
        "explanation": (
            "Prevents browsers from MIME-sniffing a response away from the declared Content-Type, "
            "reducing the risk of misinterpreted uploads or text responses."
        ),
        "recommendation": (
            "Set 'X-Content-Type-Options: nosniff' on responses serving user-accessible content or API payloads, "
            "ensuring accurate Content-Type headers are sent."
        ),
    },
    {
        "name": "Referrer-Policy",
        "explanation": (
            "Controls how much Referer information is shared when navigating away from the origin, "
            "helping avoid unintended leakage of URL paths or query parameters."
        ),
        "recommendation": (
            "Consider 'strict-origin-when-cross-origin' or 'no-referrer' depending on analytics and "
            "cross-origin integration requirements."
        ),
    },
    {
        "name": "Permissions-Policy",
        "explanation": (
            "Restricts browser features and APIs (such as camera, microphone, geolocation) available "
            "to the page and embedded iframes."
        ),
        "recommendation": (
            "Define a Permissions-Policy disabling unused browser capabilities where appropriate for "
            "browser-rendered applications; applicability depends on frontend feature needs."
        ),
    },
    {
        "name": "Cross-Origin-Resource-Policy",
        "explanation": (
            "Prevents other origins from loading sensitive cross-origin subresources in no-cors mode, "
            "complementing Spectre/side-channel mitigations."
        ),
        "recommendation": (
            "Consider 'same-origin' or 'same-site' for sensitive endpoints, or 'cross-origin' if assets "
            "are intentionally shared across domains; evaluate based on CDN and asset-sharing design."
        ),
    },
)


def analyze_security_headers(
    headers: Mapping[str, str],
    target: str | None = None,
    source_url: str | None = None,
) -> dict[str, Any]:
    """Inspect a mapping of HTTP response headers against security best practices."""
    normalized_lookup = {k.lower(): (k, v) for k, v in headers.items()}
    findings: list[dict[str, Any]] = []
    present_count = 0
    missing_count = 0

    for spec in SECURITY_HEADER_SPECS:
        canonical = spec["name"]
        match = normalized_lookup.get(canonical.lower())
        if match is not None and str(match[1]).strip() != "":
            observed_value = str(match[1]).strip()
            status = "present"
            present_count += 1
        else:
            observed_value = None
            status = "missing"
            missing_count += 1

        findings.append(
            {
                "header": canonical,
                "status": status,
                "value": observed_value,
                "explanation": spec["explanation"],
                "recommendation": spec["recommendation"],
            }
        )

    return {
        "target": target,
        "source_url": source_url,
        "findings": findings,
        "present_count": present_count,
        "missing_count": missing_count,
        "note": (
            "Missing headers are informational observations, not confirmed vulnerabilities; "
            "their applicability depends on the application's architecture and threat model."
        ),
        "status": "completed",
    }


def run_header_analysis(
    target: str,
    headers: Mapping[str, str] | None = None,
    source_url: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Analyze HTTP security headers for a validated target domain.

    If pre-fetched headers are provided, analyzes them directly without making redundant requests.
    """
    domain = validate_target(target)

    if headers is not None:
        return analyze_security_headers(headers=headers, target=domain, source_url=source_url)

    http_result = run_http_analysis(domain, timeout=timeout)
    if http_result["status"] == "failed" and not http_result.get("headers"):
        return {
            "target": domain,
            "source_url": http_result.get("final_url"),
            "findings": [],
            "present_count": 0,
            "missing_count": 0,
            "note": (
                "Header inspection could not be completed because neither HTTP nor HTTPS returned a response."
            ),
            "errors": http_result.get("errors", ["No HTTP/HTTPS response received."]),
            "status": "failed",
        }

    result = analyze_security_headers(
        headers=http_result.get("headers", {}),
        target=domain,
        source_url=http_result.get("final_url"),
    )
    result["errors"] = http_result.get("errors", [])
    return result
