"""DNS reconnaissance module using dnspython."""

from __future__ import annotations

from typing import Any

import dns.exception
import dns.resolver

from modules import validate_target

SUPPORTED_RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")


def _format_rdata(record_type: str, rdata: Any) -> str:
    """Format a dnspython rdata object into a clean human-readable string."""
    if record_type == "MX":
        exchange = str(rdata.exchange).rstrip(".")
        return f"{rdata.preference} {exchange}"
    if record_type in ("NS", "CNAME"):
        return str(rdata.target).rstrip(".")
    if record_type == "TXT":
        if hasattr(rdata, "strings"):
            parts = [part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part) for part in rdata.strings]
            return "".join(parts)
        return str(rdata).strip('"')
    return str(rdata).strip()


def run_dns_lookup(
    target: str,
    record_types: list[str] | tuple[str, ...] | None = None,
    timeout: float = 5.0,
    lifetime: float = 8.0,
    resolver: dns.resolver.Resolver | None = None,
) -> dict[str, Any]:
    """Perform DNS record lookups for a validated target domain.

    Returns a structured dictionary with queried records, resolved IPs,
    any per-record errors, and overall module status.
    """
    domain = validate_target(target)
    selected_types = list(record_types) if record_types else list(SUPPORTED_RECORD_TYPES)

    active_resolver = resolver if resolver is not None else dns.resolver.Resolver()
    active_resolver.timeout = float(timeout)
    active_resolver.lifetime = float(lifetime)

    records: dict[str, list[str]] = {rtype: [] for rtype in selected_types}
    errors: list[dict[str, str]] = []
    resolved_ips: list[str] = []
    nxdomain_hit = False

    for rtype in selected_types:
        rtype_upper = rtype.upper()
        try:
            answer = active_resolver.resolve(domain, rtype_upper)
            values = [_format_rdata(rtype_upper, rdata) for rdata in answer]
            if rtype_upper == "MX":
                values.sort(key=lambda item: int(item.split(" ", 1)[0]) if item.split(" ", 1)[0].isdigit() else 0)
            else:
                values = sorted(dict.fromkeys(values))

            records[rtype_upper] = values
            if rtype_upper in ("A", "AAAA"):
                for ip in values:
                    if ip not in resolved_ips:
                        resolved_ips.append(ip)
        except dns.resolver.NoAnswer:
            # Absence of a specific record type (e.g. CNAME or AAAA) is normal.
            records[rtype_upper] = []
        except dns.resolver.NXDOMAIN:
            nxdomain_hit = True
            errors.append({"record_type": rtype_upper, "error": f"Domain '{domain}' does not exist (NXDOMAIN)."})
            break
        except dns.resolver.NoNameservers as exc:
            errors.append({"record_type": rtype_upper, "error": f"No nameservers available: {exc}"})
        except dns.exception.Timeout:
            errors.append({"record_type": rtype_upper, "error": f"DNS query timed out after {lifetime}s."})
        except dns.exception.DNSException as exc:
            errors.append({"record_type": rtype_upper, "error": str(exc)})

    has_records = any(bool(vals) for vals in records.values())
    if nxdomain_hit or (errors and not has_records):
        status = "failed"
    elif errors:
        status = "partial"
    else:
        status = "completed"

    return {
        "target": domain,
        "records": records,
        "resolved_ips": resolved_ips,
        "errors": errors,
        "status": status,
    }
