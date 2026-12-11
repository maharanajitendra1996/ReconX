"""Report generation module supporting JSON, HTML, and TXT formats."""

from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from modules import TargetValidationError

SUPPORTED_REPORT_FORMATS: tuple[str, ...] = ("json", "html", "txt")


def build_report_payload(
    target: str,
    modules_executed: list[str],
    results: dict[str, Any],
    errors: list[str] | None = None,
    project_name: str = "ReconX",
    version: str = "1.0.0",
    scan_timestamp: str | None = None,
) -> dict[str, Any]:
    """Assemble a canonical report payload containing all required reconnaissance sections."""
    timestamp = scan_timestamp or datetime.now(timezone.utc).isoformat()
    collected_errors: list[str] = list(errors) if errors else []

    for mod_name in ("dns", "ports", "http", "headers", "ssl"):
        mod_data = results.get(mod_name)
        if isinstance(mod_data, dict):
            for err in mod_data.get("errors", []):
                if isinstance(err, dict):
                    msg = f"[{mod_name.upper()}:{err.get('record_type', 'ERR')}] {err.get('error', '')}"
                else:
                    msg = f"[{mod_name.upper()}] {err}"
                if msg not in collected_errors:
                    collected_errors.append(msg)

    return {
        "project": project_name,
        "version": version,
        "target_domain": target,
        "scan_timestamp": timestamp,
        "modules_executed": list(modules_executed),
        "dns_information": results.get("dns"),
        "port_scan_results": results.get("ports"),
        "http_analysis": results.get("http"),
        "security_header_findings": results.get("headers"),
        "ssl_certificate_information": results.get("ssl"),
        "execution_errors": collected_errors,
    }


def _safe_filename_stem(target: str) -> str:
    """Create a filesystem-safe domain label for report filenames."""
    return re.sub(r"[^a-zA-Z0-9._-]", "_", target)


def render_txt_report(payload: dict[str, Any]) -> str:
    """Render a structured plain-text reconnaissance report."""
    lines: list[str] = [
        "=" * 72,
        f"{payload['project']} v{payload['version']} - Security Reconnaissance Report",
        "=" * 72,
        f"Target Domain   : {payload['target_domain']}",
        f"Scan Timestamp  : {payload['scan_timestamp']}",
        f"Modules Executed: {', '.join(payload['modules_executed']) or 'None'}",
        "",
    ]

    # DNS Section
    lines.append("-" * 72)
    lines.append("1. DNS INFORMATION")
    lines.append("-" * 72)
    dns_data = payload.get("dns_information")
    if not dns_data:
        lines.append("Not executed.")
    else:
        lines.append(f"Status: {dns_data.get('status', 'unknown')}")
        ips = dns_data.get("resolved_ips", [])
        lines.append(f"Resolved IPs: {', '.join(ips) if ips else 'None'}")
        for rtype, vals in dns_data.get("records", {}).items():
            lines.append(f"  {rtype:<6}: {', '.join(vals) if vals else 'None'}")
    lines.append("")

    # Port Scan Section
    lines.append("-" * 72)
    lines.append("2. PORT SCAN RESULTS")
    lines.append("-" * 72)
    port_data = payload.get("port_scan_results")
    if not port_data:
        lines.append("Not executed.")
    else:
        lines.append(f"Status     : {port_data.get('status', 'unknown')}")
        lines.append(f"Resolved IP: {port_data.get('resolved_ip') or 'N/A'}")
        lines.append(f"Ports Probed: {len(port_data.get('scanned_ports', []))}")
        open_ports = port_data.get("open_ports", [])
        lines.append(f"Open Ports ({len(open_ports)}):")
        if open_ports:
            for entry in open_ports:
                lines.append(f"  - {entry['port']}/tcp  open  ({entry.get('service', 'unknown')})")
        else:
            lines.append("  None observed.")
    lines.append("")

    # HTTP Analysis Section
    lines.append("-" * 72)
    lines.append("3. HTTP ANALYSIS")
    lines.append("-" * 72)
    http_data = payload.get("http_analysis")
    if not http_data:
        lines.append("Not executed.")
    else:
        lines.append(f"Status          : {http_data.get('status', 'unknown')}")
        lines.append(f"HTTPS Available : {http_data.get('https_available')}")
        lines.append(f"HTTP Status     : {http_data.get('status_code')} {http_data.get('reason') or ''}".strip())
        lines.append(f"Final URL       : {http_data.get('final_url') or 'N/A'}")
        lines.append(f"Response Time   : {http_data.get('response_time_ms')} ms")
        lines.append(f"Server Header   : {http_data.get('server') or 'Not disclosed'}")
        lines.append(f"Content-Type    : {http_data.get('content_type') or 'N/A'}")
        chain = http_data.get("redirect_chain", [])
        if chain:
            lines.append("Redirect Chain:")
            for hop in chain:
                lines.append(f"  - {hop['status_code']} {hop['url']} -> {hop['location']}")
        methods = http_data.get("methods", {}).get("tested_methods", {})
        if methods:
            lines.append("Safely Tested Methods:")
            for method, info in methods.items():
                summary = f"{info.get('status_code')} {info.get('reason')}" if "status_code" in info else info.get("error")
                lines.append(f"  - {method}: {summary}")
    lines.append("")

    # Security Headers Section
    lines.append("-" * 72)
    lines.append("4. SECURITY HEADER FINDINGS")
    lines.append("-" * 72)
    header_data = payload.get("security_header_findings")
    if not header_data:
        lines.append("Not executed.")
    else:
        lines.append(f"Status: {header_data.get('status', 'unknown')}")
        lines.append(
            f"Summary: {header_data.get('present_count', 0)} present, "
            f"{header_data.get('missing_count', 0)} missing"
        )
        for finding in header_data.get("findings", []):
            lines.append(f"  * {finding['header']} [{finding['status'].upper()}]")
            lines.append(f"    Value         : {finding['value'] or 'Not Set'}")
            lines.append(f"    Explanation   : {finding['explanation']}")
            lines.append(f"    Recommendation: {finding['recommendation']}")
        if header_data.get("note"):
            lines.append(f"Note: {header_data['note']}")
    lines.append("")

    # SSL Certificate Section
    lines.append("-" * 72)
    lines.append("5. SSL/TLS CERTIFICATE INFORMATION")
    lines.append("-" * 72)
    ssl_data = payload.get("ssl_certificate_information")
    if not ssl_data:
        lines.append("Not executed.")
    else:
        lines.append(f"Status            : {ssl_data.get('status', 'unknown')}")
        lines.append(f"Validation Status : {ssl_data.get('validation_status', 'unknown')}")
        lines.append(f"TLS Version       : {ssl_data.get('tls_version') or 'N/A'}")
        lines.append(f"Cipher            : {ssl_data.get('cipher') or 'N/A'}")
        cert = ssl_data.get("certificate")
        if cert:
            lines.append(f"Subject           : {cert.get('subject')}")
            lines.append(f"Issuer            : {cert.get('issuer')}")
            lines.append(f"Valid From        : {cert.get('valid_from')}")
            lines.append(f"Expiration Date   : {cert.get('expiration_date')}")
            lines.append(f"Days Remaining    : {cert.get('days_until_expiration')}")
            sans = cert.get("subject_alt_names", [])
            lines.append(f"SANs              : {', '.join(sans) if sans else 'None'}")
    lines.append("")

    # Execution Errors Section
    lines.append("-" * 72)
    lines.append("6. EXECUTION ERRORS")
    lines.append("-" * 72)
    exec_errors = payload.get("execution_errors", [])
    if exec_errors:
        for err in exec_errors:
            lines.append(f"  - {err}")
    else:
        lines.append("None.")
    lines.append("")
    return "\n".join(lines)


def _esc(value: Any) -> str:
    """Safely HTML-escape any value for HTML report embedding."""
    if value is None:
        return "N/A"
    return html.escape(str(value), quote=True)


def render_html_report(payload: dict[str, Any]) -> str:
    """Render a self-contained, XSS-safe HTML reconnaissance report."""
    dns_data = payload.get("dns_information")
    port_data = payload.get("port_scan_results")
    http_data = payload.get("http_analysis")
    header_data = payload.get("security_header_findings")
    ssl_data = payload.get("ssl_certificate_information")
    exec_errors = payload.get("execution_errors", [])

    # DNS HTML
    if not dns_data:
        dns_html = "<p class='muted'>Module not executed.</p>"
    else:
        dns_rows = "".join(
            f"<tr><td><strong>{_esc(rtype)}</strong></td>"
            f"<td>{_esc(', '.join(vals) if vals else 'None')}</td></tr>"
            for rtype, vals in dns_data.get("records", {}).items()
        )
        dns_html = (
            f"<p><strong>Status:</strong> {_esc(dns_data.get('status'))} | "
            f"<strong>Resolved IPs:</strong> {_esc(', '.join(dns_data.get('resolved_ips', [])) or 'None')}</p>"
            f"<table><thead><tr><th>Record Type</th><th>Values</th></tr></thead>"
            f"<tbody>{dns_rows}</tbody></table>"
        )

    # Port Scan HTML
    if not port_data:
        port_html = "<p class='muted'>Module not executed.</p>"
    else:
        port_rows = "".join(
            f"<tr><td>{_esc(item['port'])}/tcp</td>"
            f"<td><span class='badge {'badge-ok' if item['state'] == 'open' else 'badge-muted'}'>"
            f"{_esc(item['state'])}</span></td>"
            f"<td>{_esc(item.get('service', 'unknown'))}</td></tr>"
            for item in port_data.get("results", [])
        )
        port_html = (
            f"<p><strong>Status:</strong> {_esc(port_data.get('status'))} | "
            f"<strong>Resolved IP:</strong> {_esc(port_data.get('resolved_ip') or 'N/A')} | "
            f"<strong>Open Ports:</strong> {len(port_data.get('open_ports', []))} / "
            f"{len(port_data.get('scanned_ports', []))}</p>"
            + (
                f"<table><thead><tr><th>Port</th><th>State</th><th>Service</th></tr></thead>"
                f"<tbody>{port_rows}</tbody></table>"
                if port_rows
                else "<p class='muted'>No port probe results recorded.</p>"
            )
        )

    # HTTP HTML
    if not http_data:
        http_html = "<p class='muted'>Module not executed.</p>"
    else:
        chain_items = "".join(
            f"<li>{_esc(h['status_code'])} {_esc(h['url'])} &rarr; {_esc(h['location'])}</li>"
            for h in http_data.get("redirect_chain", [])
        )
        methods = http_data.get("methods", {}).get("tested_methods", {})
        method_items = "".join(
            f"<li><strong>{_esc(m)}</strong>: {_esc(info.get('status_code') or info.get('error'))}</li>"
            for m, info in methods.items()
        )
        http_html = (
            f"<table><tbody>"
            f"<tr><th>Status</th><td>{_esc(http_data.get('status'))}</td></tr>"
            f"<tr><th>HTTPS Available</th><td>{_esc(http_data.get('https_available'))}</td></tr>"
            f"<tr><th>HTTP Status</th><td>{_esc(http_data.get('status_code'))} {_esc(http_data.get('reason') or '')}</td></tr>"
            f"<tr><th>Final URL</th><td>{_esc(http_data.get('final_url'))}</td></tr>"
            f"<tr><th>Response Time</th><td>{_esc(http_data.get('response_time_ms'))} ms</td></tr>"
            f"<tr><th>Server</th><td>{_esc(http_data.get('server') or 'Not disclosed')}</td></tr>"
            f"<tr><th>Content-Type</th><td>{_esc(http_data.get('content_type'))}</td></tr>"
            f"</tbody></table>"
            + (f"<h3>Redirect Chain</h3><ul>{chain_items}</ul>" if chain_items else "")
            + (f"<h3>Observed HTTP Methods</h3><ul>{method_items}</ul>" if method_items else "")
        )

    # Security Headers HTML
    if not header_data:
        header_html = "<p class='muted'>Module not executed.</p>"
    else:
        header_rows = "".join(
            f"<tr>"
            f"<td><strong>{_esc(f['header'])}</strong></td>"
            f"<td><span class='badge {'badge-ok' if f['status'] == 'present' else 'badge-warn'}'>"
            f"{_esc(f['status'].upper())}</span></td>"
            f"<td><code>{_esc(f['value'] or 'Not Set')}</code></td>"
            f"<td>{_esc(f['explanation'])}</td>"
            f"<td>{_esc(f['recommendation'])}</td>"
            f"</tr>"
            for f in header_data.get("findings", [])
        )
        header_html = (
            f"<p><strong>Present:</strong> {_esc(header_data.get('present_count', 0))} | "
            f"<strong>Missing:</strong> {_esc(header_data.get('missing_count', 0))}</p>"
            f"<p class='muted'>{_esc(header_data.get('note', ''))}</p>"
            + (
                "<table><thead><tr><th>Header</th><th>Status</th><th>Observed Value</th>"
                "<th>Security Explanation</th><th>Recommendation</th></tr></thead>"
                f"<tbody>{header_rows}</tbody></table>"
                if header_rows
                else ""
            )
        )

    # SSL HTML
    if not ssl_data:
        ssl_html = "<p class='muted'>Module not executed.</p>"
    else:
        cert = ssl_data.get("certificate") or {}
        sans = ", ".join(cert.get("subject_alt_names", [])) if cert else "None"
        ssl_html = (
            f"<table><tbody>"
            f"<tr><th>Module Status</th><td>{_esc(ssl_data.get('status'))}</td></tr>"
            f"<tr><th>Validation Status</th><td>{_esc(ssl_data.get('validation_status'))}</td></tr>"
            f"<tr><th>TLS Version</th><td>{_esc(ssl_data.get('tls_version'))}</td></tr>"
            f"<tr><th>Cipher</th><td>{_esc(ssl_data.get('cipher'))}</td></tr>"
            f"<tr><th>Subject</th><td>{_esc(cert.get('subject') if cert else 'N/A')}</td></tr>"
            f"<tr><th>Issuer</th><td>{_esc(cert.get('issuer') if cert else 'N/A')}</td></tr>"
            f"<tr><th>Valid From</th><td>{_esc(cert.get('valid_from') if cert else 'N/A')}</td></tr>"
            f"<tr><th>Expiration Date</th><td>{_esc(cert.get('expiration_date') if cert else 'N/A')}</td></tr>"
            f"<tr><th>Days Until Expiration</th><td>{_esc(cert.get('days_until_expiration') if cert else 'N/A')}</td></tr>"
            f"<tr><th>Subject Alternative Names</th><td>{_esc(sans)}</td></tr>"
            f"</tbody></table>"
        )

    # Errors HTML
    if exec_errors:
        errors_html = "<ul>" + "".join(f"<li>{_esc(err)}</li>" for err in exec_errors) + "</ul>"
    else:
        errors_html = "<p class='muted'>No execution errors reported.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{_esc(payload['project'])} Report - {_esc(payload['target_domain'])}</title>
  <style>
    :root {{
      --bg: #0f172a;
      --card: #1e293b;
      --border: #334155;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --ok: #22c55e;
      --warn: #f59e0b;
    }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      margin: 0;
      padding: 2rem;
      line-height: 1.5;
    }}
    .container {{ max-width: 1120px; margin: 0 auto; }}
    header, section {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1.5rem;
      margin-bottom: 1.5rem;
    }}
    h1 {{ margin: 0 0 0.5rem 0; color: var(--accent); }}
    h2 {{ margin-top: 0; color: var(--accent); border-bottom: 1px solid var(--border); padding-bottom: 0.4rem; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 0.75rem; }}
    th, td {{ border: 1px solid var(--border); padding: 0.6rem; text-align: left; vertical-align: top; }}
    th {{ background: #0b1220; color: var(--accent); }}
    code {{ background: #0b1220; padding: 0.15rem 0.35rem; border-radius: 4px; word-break: break-all; }}
    .muted {{ color: var(--muted); }}
    .badge {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 999px; font-size: 0.8rem; font-weight: 600; }}
    .badge-ok {{ background: rgba(34, 197, 94, 0.2); color: #4ade80; }}
    .badge-warn {{ background: rgba(245, 158, 11, 0.2); color: #fbbf24; }}
    .badge-muted {{ background: rgba(148, 163, 184, 0.2); color: #cbd5e1; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>{_esc(payload['project'])} v{_esc(payload['version'])} &mdash; Reconnaissance Report</h1>
      <p><strong>Target Domain:</strong> {_esc(payload['target_domain'])}</p>
      <p><strong>Scan Timestamp (UTC):</strong> {_esc(payload['scan_timestamp'])}</p>
      <p><strong>Modules Executed:</strong> {_esc(', '.join(payload['modules_executed']) or 'None')}</p>
    </header>
    <section><h2>1. DNS Information</h2>{dns_html}</section>
    <section><h2>2. Port Scan Results</h2>{port_html}</section>
    <section><h2>3. HTTP Analysis</h2>{http_html}</section>
    <section><h2>4. Security Header Findings</h2>{header_html}</section>
    <section><h2>5. SSL/TLS Certificate Information</h2>{ssl_html}</section>
    <section><h2>6. Execution Errors</h2>{errors_html}</section>
  </div>
</body>
</html>
"""


def generate_report(
    payload: dict[str, Any],
    output_format: str = "json",
    output_dir: Path | str = "reports",
) -> Path:
    """Write a reconnaissance report in JSON, HTML, or TXT format and return its Path."""
    fmt = output_format.strip().lower()
    if fmt not in SUPPORTED_REPORT_FORMATS:
        raise TargetValidationError(
            f"Unsupported report format '{output_format}'. Choose from: {', '.join(SUPPORTED_REPORT_FORMATS)}."
        )

    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    timestamp_slug = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    domain_slug = _safe_filename_stem(payload["target_domain"])
    file_path = out_path / f"reconx_{domain_slug}_{timestamp_slug}.{fmt}"

    if fmt == "json":
        content = json.dumps(payload, indent=2, default=str)
    elif fmt == "html":
        content = render_html_report(payload)
    else:
        content = render_txt_report(payload)

    file_path.write_text(content, encoding="utf-8")
    return file_path
