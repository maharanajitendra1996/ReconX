"""HTTP and HTTPS response analysis module."""

from __future__ import annotations

import socket
import time
from typing import Any
from urllib.parse import urljoin, urlparse

import requests

from modules import is_restricted_ip, is_same_or_subdomain, validate_target

DEFAULT_SAFE_METHODS: tuple[str, ...] = ("GET", "HEAD", "OPTIONS")


def _check_host_in_scope(hostname: str | None, target_domain: str) -> str | None:
    """Return an error reason if hostname is outside target scope or resolves to a restricted IP."""
    if not hostname:
        return "Redirect URL is missing a hostname."

    if not is_same_or_subdomain(hostname, target_domain):
        return f"Cross-domain redirect to '{hostname}' was not followed to keep scan within target scope."

    try:
        addr_info = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return f"Unable to resolve host '{hostname}': {exc}"

    for _, _, _, _, sockaddr in addr_info:
        if is_restricted_ip(sockaddr[0]):
            return f"Host '{hostname}' resolved to restricted IP '{sockaddr[0]}'; request blocked."

    return None


def _probe_url_with_safe_redirects(
    session: requests.Session,
    start_url: str,
    target_domain: str,
    timeout: float,
    max_redirects: int,
    user_agent: str,
) -> dict[str, Any]:
    """Send a GET request following only in-scope redirects up to max_redirects."""
    current_url = start_url
    redirect_chain: list[dict[str, Any]] = []
    headers = {"User-Agent": user_agent}
    total_elapsed_ms = 0.0
    final_response: requests.Response | None = None
    stopped_reason: str | None = None

    for _ in range(max_redirects + 1):
        parsed = urlparse(current_url)
        if parsed.scheme not in ("http", "https"):
            stopped_reason = f"Unsupported redirect scheme '{parsed.scheme}'."
            break

        scope_error = _check_host_in_scope(parsed.hostname, target_domain)
        if scope_error:
            stopped_reason = scope_error
            break

        start_ts = time.perf_counter()
        response = session.get(
            current_url,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
            verify=True,
        )
        total_elapsed_ms += (time.perf_counter() - start_ts) * 1000.0
        final_response = response

        if response.is_redirect or response.is_permanent_redirect:
            location = response.headers.get("Location")
            if not location:
                break
            next_url = urljoin(current_url, location)
            redirect_chain.append(
                {
                    "url": current_url,
                    "status_code": response.status_code,
                    "location": next_url,
                }
            )
            current_url = next_url
            continue
        break
    else:
        stopped_reason = f"Exceeded maximum redirect limit ({max_redirects})."

    if final_response is None:
        return {
            "available": False,
            "initial_url": start_url,
            "final_url": current_url,
            "status_code": None,
            "reason": None,
            "redirect_chain": redirect_chain,
            "response_time_ms": round(total_elapsed_ms, 2),
            "server": None,
            "content_type": None,
            "headers": {},
            "error": stopped_reason or "No HTTP response received.",
        }

    resp_headers = dict(final_response.headers)
    result: dict[str, Any] = {
        "available": True,
        "initial_url": start_url,
        "final_url": final_response.url or current_url,
        "status_code": final_response.status_code,
        "reason": final_response.reason,
        "redirect_chain": redirect_chain,
        "response_time_ms": round(total_elapsed_ms, 2),
        "server": resp_headers.get("Server"),
        "content_type": resp_headers.get("Content-Type"),
        "headers": resp_headers,
        "error": stopped_reason,
    }
    return result


def _inspect_safe_methods(
    session: requests.Session,
    url: str,
    methods: tuple[str, ...] | list[str],
    timeout: float,
    user_agent: str,
) -> dict[str, Any]:
    """Safely check read-only/discovery HTTP methods (GET, HEAD, OPTIONS) on the target URL."""
    observed: dict[str, Any] = {}
    allow_header: list[str] = []
    headers = {"User-Agent": user_agent}

    for method in methods:
        method_upper = method.upper()
        if method_upper not in DEFAULT_SAFE_METHODS:
            continue
        try:
            resp = session.request(
                method_upper,
                url,
                headers=headers,
                timeout=timeout,
                allow_redirects=False,
                verify=True,
            )
            observed[method_upper] = {
                "status_code": resp.status_code,
                "reason": resp.reason,
            }
            if method_upper == "OPTIONS" and "Allow" in resp.headers:
                allow_header = [m.strip().upper() for m in resp.headers["Allow"].split(",") if m.strip()]
        except requests.RequestException as exc:
            observed[method_upper] = {"error": str(exc)}

    return {
        "tested_methods": observed,
        "allow_header": allow_header,
    }


def run_http_analysis(
    target: str,
    timeout: float = 10.0,
    max_redirects: int = 5,
    user_agent: str = "ReconX/1.0.0 (Authorized Security Reconnaissance)",
    safe_methods: list[str] | tuple[str, ...] | None = None,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    """Analyze HTTP and HTTPS responses for a validated target domain."""
    domain = validate_target(target)
    methods = list(safe_methods) if safe_methods else list(DEFAULT_SAFE_METHODS)

    owns_session = session is None
    active_session = session if session is not None else requests.Session()
    scheme_results: dict[str, dict[str, Any]] = {}
    errors: list[str] = []

    try:
        for scheme in ("https", "http"):
            start_url = f"{scheme}://{domain}/"
            try:
                probe = _probe_url_with_safe_redirects(
                    session=active_session,
                    start_url=start_url,
                    target_domain=domain,
                    timeout=float(timeout),
                    max_redirects=int(max_redirects),
                    user_agent=user_agent,
                )
            except requests.exceptions.SSLError as exc:
                probe = {
                    "available": False,
                    "initial_url": start_url,
                    "final_url": start_url,
                    "status_code": None,
                    "reason": None,
                    "redirect_chain": [],
                    "response_time_ms": None,
                    "server": None,
                    "content_type": None,
                    "headers": {},
                    "error": f"TLS/SSL error: {exc}",
                }
            except requests.exceptions.Timeout:
                probe = {
                    "available": False,
                    "initial_url": start_url,
                    "final_url": start_url,
                    "status_code": None,
                    "reason": None,
                    "redirect_chain": [],
                    "response_time_ms": None,
                    "server": None,
                    "content_type": None,
                    "headers": {},
                    "error": f"Request timed out after {timeout}s.",
                }
            except requests.RequestException as exc:
                probe = {
                    "available": False,
                    "initial_url": start_url,
                    "final_url": start_url,
                    "status_code": None,
                    "reason": None,
                    "redirect_chain": [],
                    "response_time_ms": None,
                    "server": None,
                    "content_type": None,
                    "headers": {},
                    "error": str(exc),
                }

            if probe.get("error"):
                errors.append(f"{scheme.upper()}: {probe['error']}")
            scheme_results[scheme] = probe

        https_info = scheme_results["https"]
        http_info = scheme_results["http"]
        primary = https_info if https_info["available"] else http_info

        methods_info: dict[str, Any] = {"tested_methods": {}, "allow_header": []}
        if primary["available"]:
            target_url = primary["final_url"]
            parsed_primary = urlparse(target_url)
            if not _check_host_in_scope(parsed_primary.hostname, domain):
                methods_info = _inspect_safe_methods(
                    session=active_session,
                    url=target_url,
                    methods=methods,
                    timeout=float(timeout),
                    user_agent=user_agent,
                )
    finally:
        if owns_session:
            active_session.close()

    any_available = https_info["available"] or http_info["available"]
    if any_available and not errors:
        status = "completed"
    elif any_available:
        status = "partial"
    else:
        status = "failed"

    return {
        "target": domain,
        "https_available": https_info["available"],
        "http_available": http_info["available"],
        "status_code": primary.get("status_code"),
        "reason": primary.get("reason"),
        "final_url": primary.get("final_url"),
        "redirect_chain": primary.get("redirect_chain", []),
        "response_time_ms": primary.get("response_time_ms"),
        "server": primary.get("server"),
        "content_type": primary.get("content_type"),
        "headers": primary.get("headers", {}),
        "methods": methods_info,
        "schemes": scheme_results,
        "errors": errors,
        "status": status,
    }
