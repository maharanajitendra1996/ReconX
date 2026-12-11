"""Lightweight TCP connectivity scanner module."""

from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

from modules import TargetValidationError, is_restricted_ip, validate_target

DEFAULT_COMMON_PORTS: tuple[int, ...] = (
    21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 5432, 6379, 8080, 8443
)

FALLBACK_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    465: "smtps",
    587: "submission",
    993: "imaps",
    995: "pop3s",
    3306: "mysql",
    5432: "postgresql",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
}


def parse_port_range(port_spec: str, max_ports: int = 1024) -> list[int]:
    """Parse a port specification such as '80,443' or '1-100' into sorted unique ports."""
    if not isinstance(port_spec, str) or not port_spec.strip():
        raise TargetValidationError("Port specification must be a non-empty string.")

    ports: set[int] = set()
    for raw_part in port_spec.split(","):
        part = raw_part.strip()
        if not part:
            raise TargetValidationError(f"Empty port entry in specification '{port_spec}'.")

        if "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                raise TargetValidationError(f"Invalid port range '{part}'. Expected format 'start-end'.")
            start = int(bounds[0])
            end = int(bounds[1])
            if start < 1 or end > 65535 or start > end:
                raise TargetValidationError(
                    f"Port range '{part}' must satisfy 1 <= start <= end <= 65535."
                )
            if len(ports) + (end - start + 1) > max_ports:
                raise TargetValidationError(
                    f"Requested port count exceeds the safety limit of {max_ports} ports."
                )
            ports.update(range(start, end + 1))
        else:
            if not part.isdigit():
                raise TargetValidationError(f"Invalid port value '{part}'.")
            port = int(part)
            if port < 1 or port > 65535:
                raise TargetValidationError(f"Port {port} must be between 1 and 65535.")
            ports.add(port)
            if len(ports) > max_ports:
                raise TargetValidationError(
                    f"Requested port count exceeds the safety limit of {max_ports} ports."
                )

    return sorted(ports)


def identify_service(port: int) -> str:
    """Identify the standard TCP service name for a port number."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return FALLBACK_SERVICES.get(port, "unknown")


def _resolve_target_address(domain: str) -> tuple[str, int]:
    """Resolve a domain to an authorized public IP address and address family."""
    try:
        addr_info = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise OSError(f"Unable to resolve host '{domain}': {exc}") from exc

    if not addr_info:
        raise OSError(f"No network addresses returned for '{domain}'.")

    for family, _, _, _, sockaddr in addr_info:
        ip_str = sockaddr[0]
        if not is_restricted_ip(ip_str):
            return ip_str, family

    raise TargetValidationError(
        f"Target '{domain}' resolved only to restricted/private IP addresses; scan aborted."
    )


def _check_single_port(
    ip_address: str,
    family: int,
    port: int,
    timeout: float,
    rate_limit_delay: float,
) -> dict[str, Any]:
    """Perform a single standard TCP connect check on one port."""
    if rate_limit_delay > 0:
        time.sleep(rate_limit_delay)

    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    state = "closed"
    error_detail: str | None = None
    try:
        result = sock.connect_ex((ip_address, port))
        if result == 0:
            state = "open"
    except socket.timeout:
        state = "filtered/timeout"
        error_detail = "Connection timed out"
    except OSError as exc:
        state = "closed"
        error_detail = str(exc)
    finally:
        sock.close()

    entry: dict[str, Any] = {
        "port": port,
        "state": state,
        "service": identify_service(port),
    }
    if error_detail:
        entry["detail"] = error_detail
    return entry


def run_port_scan(
    target: str,
    ports: list[int] | tuple[int, ...] | None = None,
    port_range: str | None = None,
    timeout: float = 1.5,
    max_ports: int = 1024,
    max_workers: int = 25,
    rate_limit_delay: float = 0.01,
    progress_callback: Callable[[int, int], None] | None = None,
) -> dict[str, Any]:
    """Scan specified or common TCP ports on an authorized target domain."""
    domain = validate_target(target)
    if timeout <= 0 or timeout > 10.0:
        raise TargetValidationError("Port scan timeout must be between 0 and 10 seconds.")

    if port_range is not None:
        target_ports = parse_port_range(port_range, max_ports=max_ports)
    elif ports is not None:
        validated_ports = sorted(dict.fromkeys(int(p) for p in ports))
        if not validated_ports or any(p < 1 or p > 65535 for p in validated_ports):
            raise TargetValidationError("All ports must be integers between 1 and 65535.")
        if len(validated_ports) > max_ports:
            raise TargetValidationError(
                f"Requested port count exceeds the safety limit of {max_ports} ports."
            )
        target_ports = validated_ports
    else:
        target_ports = list(DEFAULT_COMMON_PORTS)

    try:
        ip_address, family = _resolve_target_address(domain)
    except TargetValidationError:
        raise
    except OSError as exc:
        return {
            "target": domain,
            "resolved_ip": None,
            "scanned_ports": target_ports,
            "open_ports": [],
            "closed_ports": [],
            "results": [],
            "errors": [str(exc)],
            "status": "failed",
        }

    worker_count = max(1, min(int(max_workers), 25, len(target_ports)))
    results: list[dict[str, Any]] = []
    completed_count = 0
    total_count = len(target_ports)

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {
            executor.submit(
                _check_single_port,
                ip_address,
                family,
                port,
                float(timeout),
                float(rate_limit_delay),
            ): port
            for port in target_ports
        }
        for future in as_completed(futures):
            results.append(future.result())
            completed_count += 1
            if progress_callback is not None:
                progress_callback(completed_count, total_count)

    results.sort(key=lambda item: item["port"])
    open_ports = [item for item in results if item["state"] == "open"]
    closed_ports = [item for item in results if item["state"] != "open"]

    return {
        "target": domain,
        "resolved_ip": ip_address,
        "scanned_ports": target_ports,
        "open_ports": open_ports,
        "closed_ports": closed_ports,
        "results": results,
        "errors": [],
        "status": "completed",
    }
