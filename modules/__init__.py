"""ReconX core package with shared exceptions, configuration, and target validation."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

DEFAULT_SETTINGS: dict[str, Any] = {
    "app": {
        "name": "ReconX",
        "version": "1.0.0",
        "description": "Automated Web Reconnaissance Toolkit for authorized security assessments",
    },
    "dns": {
        "record_types": ["A", "AAAA", "MX", "NS", "TXT", "CNAME"],
        "timeout_seconds": 5.0,
        "lifetime_seconds": 8.0,
    },
    "port_scanner": {
        "common_ports": [21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 5432, 6379, 8080, 8443],
        "default_timeout_seconds": 1.5,
        "max_ports_per_scan": 1024,
        "max_workers": 25,
        "rate_limit_delay_seconds": 0.01,
    },
    "http": {
        "timeout_seconds": 10.0,
        "max_redirects": 5,
        "user_agent": "ReconX/1.0.0 (Authorized Security Reconnaissance)",
        "safe_methods": ["GET", "HEAD", "OPTIONS"],
    },
    "ssl": {
        "port": 443,
        "timeout_seconds": 5.0,
    },
    "reports": {
        "output_dir": "reports",
        "default_format": "json",
    },
}

_DOMAIN_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59})$")


class ReconXError(Exception):
    """Base exception for all ReconX errors."""


class TargetValidationError(ReconXError):
    """Raised when a target domain or scan parameter fails validation."""


class ConfigurationError(ReconXError):
    """Raised when configuration cannot be loaded or parsed."""


class ScanExecutionError(ReconXError):
    """Raised when a reconnaissance module fails unexpectedly."""


def load_settings(config_path: Path | str | None = None) -> dict[str, Any]:
    """Load toolkit settings from JSON, falling back to defaults if unspecified."""
    if config_path is None:
        default_path = Path(__file__).resolve().parent.parent / "config" / "settings.json"
        if not default_path.exists():
            return json.loads(json.dumps(DEFAULT_SETTINGS))
        path = default_path
    else:
        path = Path(config_path)
        if not path.exists():
            raise ConfigurationError(f"Configuration file not found: {path}")

    try:
        raw_text = path.read_text(encoding="utf-8")
        loaded = json.loads(raw_text)
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"Failed to load configuration from {path}: {exc}") from exc

    if not isinstance(loaded, dict):
        raise ConfigurationError(f"Configuration root must be a JSON object: {path}")

    merged = json.loads(json.dumps(DEFAULT_SETTINGS))
    for section, values in loaded.items():
        if isinstance(values, dict) and isinstance(merged.get(section), dict):
            merged[section].update(values)
        else:
            merged[section] = values
    return merged


def is_restricted_ip(ip_str: str) -> bool:
    """Return True if the IP address is private, loopback, link-local, multicast, or reserved."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_target(target: str) -> str:
    """Validate and normalize a target domain name.

    Rejects empty strings, URLs with schemes/paths/ports, IP addresses, localhost,
    and malformed hostnames to prevent unintended scanning.
    """
    if not isinstance(target, str):
        raise TargetValidationError("Target domain must be a string.")

    cleaned = target.strip().rstrip(".").lower()
    if not cleaned:
        raise TargetValidationError("Target domain cannot be empty.")

    if any(ch.isspace() for ch in cleaned):
        raise TargetValidationError("Target domain must not contain whitespace.")

    if "://" in cleaned or any(sym in cleaned for sym in ("/", "\\", "?", "#", "@", ":")):
        raise TargetValidationError(
            "Provide a bare domain name without scheme, port, credentials, or path (e.g., 'example.com')."
        )

    if cleaned == "localhost" or cleaned.endswith(".localhost") or cleaned.endswith(".local"):
        raise TargetValidationError("Localhost and '.local' hostnames are not permitted targets.")

    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    else:
        raise TargetValidationError(
            "Raw IP addresses are not accepted; provide an authorized domain name (e.g., 'example.com')."
        )

    if len(cleaned) > 253:
        raise TargetValidationError("Target domain exceeds maximum length of 253 characters.")

    labels = cleaned.split(".")
    if len(labels) < 2:
        raise TargetValidationError("Target must be a fully qualified domain name (e.g., 'example.com').")

    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise TargetValidationError(f"Invalid domain label '{label}' in target '{target}'.")

    if not _TLD_RE.match(labels[-1]):
        raise TargetValidationError(f"Invalid top-level domain '{labels[-1]}' in target '{target}'.")

    return cleaned


def is_same_or_subdomain(candidate_host: str, target_domain: str) -> bool:
    """Check whether candidate_host matches target_domain or is a direct/nested subdomain of it."""
    host = candidate_host.strip().rstrip(".").lower()
    target = target_domain.strip().rstrip(".").lower()
    return host == target or host.endswith(f".{target}")
