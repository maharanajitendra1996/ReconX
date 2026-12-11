"""SSL/TLS certificate inspection module using Python's standard ssl library."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from modules import TargetValidationError, is_restricted_ip, validate_target

CERT_TIME_FORMATS: tuple[str, ...] = ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z")


def parse_cert_datetime(raw_date: str) -> datetime:
    """Parse an OpenSSL/Python ssl certificate timestamp string into a UTC datetime."""
    cleaned = " ".join(raw_date.split())
    for fmt in CERT_TIME_FORMATS:
        try:
            dt = datetime.strptime(cleaned, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    raise ValueError(f"Unrecognized certificate date format: '{raw_date}'")


def _format_name_tuples(name_tuples: tuple[Any, ...] | None) -> dict[str, str]:
    """Convert Python ssl subject/issuer nested tuples into a flat dictionary."""
    parsed: dict[str, str] = {}
    if not name_tuples:
        return parsed
    for rdn in name_tuples:
        for attr_name, attr_value in rdn:
            if attr_name in parsed:
                parsed[attr_name] = f"{parsed[attr_name]}, {attr_value}"
            else:
                parsed[attr_name] = attr_value
    return parsed


def parse_certificate_dict(
    cert: dict[str, Any],
    now: datetime | None = None,
) -> dict[str, Any]:
    """Extract subject, issuer, validity dates, SANs, and expiration metrics from a peer cert dict."""
    reference_now = now if now is not None else datetime.now(timezone.utc)
    if reference_now.tzinfo is None:
        reference_now = reference_now.replace(tzinfo=timezone.utc)

    subject = _format_name_tuples(cert.get("subject"))
    issuer = _format_name_tuples(cert.get("issuer"))

    not_before_raw = cert.get("notBefore")
    not_after_raw = cert.get("notAfter")
    valid_from = parse_cert_datetime(not_before_raw) if not_before_raw else None
    valid_until = parse_cert_datetime(not_after_raw) if not_after_raw else None

    days_until_expiration: int | None = None
    is_expired = False
    if valid_until is not None:
        delta = valid_until - reference_now
        days_until_expiration = delta.days
        is_expired = delta.total_seconds() < 0

    san_entries: list[str] = []
    for san_type, san_value in cert.get("subjectAltName", ()):
        san_entries.append(f"{san_type}:{san_value}")

    return {
        "subject": subject,
        "issuer": issuer,
        "valid_from": valid_from.isoformat() if valid_from else None,
        "expiration_date": valid_until.isoformat() if valid_until else None,
        "days_until_expiration": days_until_expiration,
        "is_expired": is_expired,
        "subject_alt_names": san_entries,
        "serial_number": cert.get("serialNumber"),
        "version": cert.get("version"),
    }


def _resolve_public_ip(domain: str, port: int) -> str:
    """Resolve domain to a public IP address before opening a TLS socket."""
    try:
        addr_info = socket.getaddrinfo(domain, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise OSError(f"Unable to resolve '{domain}': {exc}") from exc

    for _, _, _, _, sockaddr in addr_info:
        ip_str = sockaddr[0]
        if not is_restricted_ip(ip_str):
            return ip_str

    raise TargetValidationError(
        f"Target '{domain}' resolved only to restricted/private IP addresses; TLS check aborted."
    )


def run_ssl_check(
    target: str,
    port: int = 443,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Connect to target:port using strict TLS verification and inspect the certificate."""
    domain = validate_target(target)
    if port < 1 or port > 65535:
        raise TargetValidationError("TLS port must be between 1 and 65535.")

    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    try:
        _resolve_public_ip(domain, port)
        with socket.create_connection((domain, port), timeout=float(timeout)) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=domain) as tls_sock:
                cert = tls_sock.getpeercert()
                tls_version = tls_sock.version()
                cipher_info = tls_sock.cipher()
    except TargetValidationError:
        raise
    except ssl.SSLCertVerificationError as exc:
        reason = getattr(exc, "verify_message", None) or str(exc)
        status_label = "expired" if "expired" in reason.lower() else "verification_failed"
        return {
            "target": domain,
            "port": port,
            "validation_status": status_label,
            "verified": False,
            "tls_version": None,
            "cipher": None,
            "certificate": None,
            "errors": [f"Certificate verification failed: {reason}"],
            "status": "failed",
        }
    except ssl.SSLError as exc:
        return {
            "target": domain,
            "port": port,
            "validation_status": "ssl_error",
            "verified": False,
            "tls_version": None,
            "cipher": None,
            "certificate": None,
            "errors": [f"TLS error: {exc}"],
            "status": "failed",
        }
    except (socket.timeout, TimeoutError):
        return {
            "target": domain,
            "port": port,
            "validation_status": "timeout",
            "verified": False,
            "tls_version": None,
            "cipher": None,
            "certificate": None,
            "errors": [f"TLS connection to {domain}:{port} timed out after {timeout}s."],
            "status": "failed",
        }
    except OSError as exc:
        return {
            "target": domain,
            "port": port,
            "validation_status": "connection_failed",
            "verified": False,
            "tls_version": None,
            "cipher": None,
            "certificate": None,
            "errors": [f"Unable to connect to {domain}:{port}: {exc}"],
            "status": "failed",
        }

    parsed_cert = parse_certificate_dict(cert or {})
    validation_status = "expired" if parsed_cert["is_expired"] else "valid"

    return {
        "target": domain,
        "port": port,
        "validation_status": validation_status,
        "verified": True,
        "tls_version": tls_version,
        "cipher": cipher_info[0] if cipher_info else None,
        "certificate": parsed_cert,
        "errors": [],
        "status": "completed",
    }
