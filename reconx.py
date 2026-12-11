"""ReconX - Automated Web Reconnaissance Toolkit CLI."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn
from rich.prompt import Confirm
from rich.table import Table
from rich.text import Text

from modules import (
    ConfigurationError,
    ReconXError,
    TargetValidationError,
    load_settings,
    validate_target,
)
from modules.dns_lookup import run_dns_lookup
from modules.header_analyzer import run_header_analysis
from modules.http_analyzer import run_http_analysis
from modules.port_scanner import parse_port_range, run_port_scan
from modules.report_generator import build_report_payload, generate_report
from modules.ssl_checker import run_ssl_check

BANNER = r"""
 ____                      __  __
|  _ \ ___  ___ ___  _ __  \ \/ /
| |_) / _ \/ __/ _ \| '_ \  \  / 
|  _ <  __/ (_| (_) | | | | /  \ 
|_| \_\___|\___\___/|_| |_|/_/\_\
""".strip("\n")

console = Console(highlight=False)


def build_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser for ReconX."""
    parser = argparse.ArgumentParser(
        prog="reconx.py",
        description="ReconX - Automated Web Reconnaissance Toolkit for authorized security assessments.",
        epilog=(
            "Authorization Notice: Only scan domains you own or have explicit written permission to test.\n"
            "Example: python reconx.py -d example.com --all --output html"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-d", "--domain", required=True, help="Authorized target domain (e.g., example.com)")
    parser.add_argument("--dns", action="store_true", help="Run DNS reconnaissance (A, AAAA, MX, NS, TXT, CNAME)")
    parser.add_argument("--ports", action="store_true", help="Run lightweight TCP port connectivity checks")
    parser.add_argument(
        "--port-range",
        default=None,
        help="Custom TCP port list or range (e.g., '1-100' or '80,443,8080')",
    )
    parser.add_argument("--http", action="store_true", help="Run HTTP and HTTPS response analysis")
    parser.add_argument("--headers", action="store_true", help="Run HTTP security header analysis")
    parser.add_argument("--ssl", action="store_true", help="Run SSL/TLS certificate inspection")
    parser.add_argument("--all", action="store_true", help="Run all reconnaissance modules")
    parser.add_argument(
        "--output",
        choices=["json", "html", "txt", "all"],
        default=None,
        help="Generate a report in json, html, txt, or all formats",
    )
    parser.add_argument("--output-dir", default=None, help="Directory for generated reports (default: reports)")
    parser.add_argument("--timeout", type=float, default=None, help="Override network timeout in seconds")
    parser.add_argument("--config", default=None, help="Path to custom JSON settings file")
    parser.add_argument(
        "--confirm-authorization",
        action="store_true",
        help="Explicitly confirm authorization to scan the target (for non-interactive runs)",
    )
    parser.add_argument("--version", action="version", version="ReconX 1.0.0")
    return parser


def resolve_selected_modules(args: argparse.Namespace) -> list[str]:
    """Determine which reconnaissance modules to execute from CLI flags."""
    if args.all:
        return ["dns", "ports", "http", "headers", "ssl"]

    selected: list[str] = []
    if args.dns:
        selected.append("dns")
    if args.ports or args.port_range is not None:
        selected.append("ports")
    if args.http:
        selected.append("http")
    if args.headers:
        selected.append("headers")
    if args.ssl:
        selected.append("ssl")

    if not selected:
        return ["dns", "ports", "http", "headers", "ssl"]
    return selected


def confirm_target_authorization(
    domain: str,
    preconfirmed: bool,
    confirm_fn: Callable[[str], bool] | None = None,
) -> bool:
    """Require explicit operator confirmation of authorization before scanning."""
    if preconfirmed:
        return True

    prompt_text = f"Do you confirm you have explicit authorization to scan '{domain}'?"
    if confirm_fn is not None:
        return bool(confirm_fn(prompt_text))

    if not sys.stdin.isatty():
        console.print(
            "[bold red]Authorization Error:[/bold red] Interactive confirmation is required before scanning. "
            "Run interactively or pass [bold]--confirm-authorization[/bold] to acknowledge authorization."
        )
        return False

    return Confirm.ask(f"[bold yellow]{prompt_text}[/bold yellow]", default=False, console=console)


def _status_badge(status: str) -> str:
    """Format module status with Rich color tags."""
    normalized = status.lower()
    if normalized in ("completed", "valid", "present", "open"):
        return f"[bold green]{status.upper()}[/bold green]"
    if normalized in ("partial", "missing", "filtered/timeout"):
        return f"[bold yellow]{status.upper()}[/bold yellow]"
    if normalized in ("failed", "expired", "verification_failed", "ssl_error", "timeout", "connection_failed"):
        return f"[bold red]{status.upper()}[/bold red]"
    return f"[dim]{status.upper()}[/dim]"


def display_banner(settings: dict[str, Any]) -> None:
    """Display the ReconX ASCII banner, version, and short description."""
    app_cfg = settings.get("app", {})
    version = app_cfg.get("version", "1.0.0")
    description = app_cfg.get("description", "Automated Web Reconnaissance Toolkit")
    console.print(Text(BANNER, style="bold cyan"))
    console.print(f"[bold white]ReconX v{version}[/bold white] - [dim]{description}[/dim]\n")


def display_target_info(domain: str, modules: list[str], timestamp: str) -> None:
    """Display target metadata before scan execution."""
    info_table = Table.grid(padding=(0, 2))
    info_table.add_column(style="bold cyan")
    info_table.add_column(style="white")
    info_table.add_row("Target Domain:", domain)
    info_table.add_row("Modules Selected:", ", ".join(m.upper() for m in modules))
    info_table.add_row("Authorization:", "Confirmed by operator")
    info_table.add_row("Started (UTC):", timestamp)
    console.print(Panel(info_table, title="[bold cyan]Target Information[/bold cyan]", border_style="cyan"))


def display_dns_results(dns_data: dict[str, Any]) -> None:
    """Render DNS reconnaissance results in a Rich table."""
    table = Table(title="DNS Reconnaissance Results", border_style="cyan", show_lines=True)
    table.add_column("Record Type", style="bold cyan", width=12)
    table.add_column("Values", style="white")

    for rtype, values in dns_data.get("records", {}).items():
        table.add_row(rtype, "\n".join(values) if values else "[dim]None[/dim]")

    resolved_ips = dns_data.get("resolved_ips", [])
    table.add_row("Resolved IPs", ", ".join(resolved_ips) if resolved_ips else "[dim]None[/dim]")
    console.print(table)


def display_port_results(port_data: dict[str, Any]) -> None:
    """Render TCP port scan results in a Rich table."""
    resolved_ip = port_data.get("resolved_ip") or "Unresolved"
    total_probed = len(port_data.get("scanned_ports", []))
    open_ports = port_data.get("open_ports", [])

    table = Table(
        title=f"TCP Port Connectivity ({resolved_ip} | {len(open_ports)} open / {total_probed} probed)",
        border_style="cyan",
    )
    table.add_column("Port", style="bold cyan", width=10)
    table.add_column("State", width=16)
    table.add_column("Service", style="white")

    all_results = port_data.get("results", [])
    rows_to_show = all_results if len(all_results) <= 30 else open_ports
    if not rows_to_show and all_results:
        console.print(
            Panel(
                f"Probed {total_probed} ports on {resolved_ip}. No open TCP ports detected.",
                title="[bold cyan]TCP Port Connectivity[/bold cyan]",
                border_style="cyan",
            )
        )
        return

    for entry in rows_to_show:
        table.add_row(f"{entry['port']}/tcp", _status_badge(entry["state"]), entry.get("service", "unknown"))

    if len(all_results) > 30 and len(open_ports) < len(all_results):
        table.caption = f"Showing open ports only ({len(all_results) - len(open_ports)} closed/filtered ports omitted)."
    console.print(table)


def display_http_results(http_data: dict[str, Any]) -> None:
    """Render HTTP/HTTPS response analysis in a Rich table."""
    table = Table(title="HTTP / HTTPS Analysis", border_style="cyan")
    table.add_column("Attribute", style="bold cyan", width=22)
    table.add_column("Observed Value", style="white")

    table.add_row("HTTPS Available", "[green]Yes[/green]" if http_data.get("https_available") else "[red]No[/red]")
    table.add_row("HTTP Available", "[green]Yes[/green]" if http_data.get("http_available") else "[red]No[/red]")
    status_code = http_data.get("status_code")
    reason = http_data.get("reason") or ""
    table.add_row("HTTP Status", f"{status_code} {reason}".strip() if status_code else "[red]Unavailable[/red]")
    table.add_row("Final URL", http_data.get("final_url") or "N/A")
    rt = http_data.get("response_time_ms")
    table.add_row("Response Time", f"{rt} ms" if rt is not None else "N/A")
    table.add_row("Server Header", http_data.get("server") or "[dim]Not disclosed[/dim]")
    table.add_row("Content-Type", http_data.get("content_type") or "[dim]N/A[/dim]")

    chain = http_data.get("redirect_chain", [])
    if chain:
        chain_str = "\n".join(f"{hop['status_code']} {hop['url']} -> {hop['location']}" for hop in chain)
    else:
        chain_str = "[dim]None[/dim]"
    table.add_row("Redirect Chain", chain_str)

    tested = http_data.get("methods", {}).get("tested_methods", {})
    if tested:
        method_str = ", ".join(
            f"{m}: {info.get('status_code') or info.get('error')}" for m, info in tested.items()
        )
    else:
        method_str = "[dim]None[/dim]"
    table.add_row("Safe Methods Tested", method_str)
    console.print(table)


def display_header_results(header_data: dict[str, Any]) -> None:
    """Render HTTP security header inspection results in a Rich table."""
    table = Table(title="HTTP Security Header Analysis", border_style="cyan", show_lines=True)
    table.add_column("Header", style="bold cyan", width=28)
    table.add_column("Status", width=10)
    table.add_column("Observed Value", style="white", width=26)
    table.add_column("Security Explanation & Recommendation", style="white")

    findings = header_data.get("findings", [])
    if not findings:
        console.print("[yellow]No security header findings available (HTTP/HTTPS probe did not succeed).[/yellow]")
        return

    for finding in findings:
        details = f"{finding['explanation']}\n[dim]Recommendation: {finding['recommendation']}[/dim]"
        table.add_row(
            finding["header"],
            _status_badge(finding["status"]),
            finding["value"] or "[dim]Not Set[/dim]",
            details,
        )

    table.caption = header_data.get("note")
    console.print(table)


def display_ssl_results(ssl_data: dict[str, Any]) -> None:
    """Render SSL/TLS certificate inspection results in a Rich table."""
    table = Table(title="SSL/TLS Certificate Analysis", border_style="cyan")
    table.add_column("Field", style="bold cyan", width=24)
    table.add_column("Value", style="white")

    table.add_row("Validation Status", _status_badge(ssl_data.get("validation_status", "unknown")))
    table.add_row("TLS Version", ssl_data.get("tls_version") or "N/A")
    table.add_row("Cipher Suite", ssl_data.get("cipher") or "N/A")

    cert = ssl_data.get("certificate")
    if cert:
        subject = ", ".join(f"{k}={v}" for k, v in cert.get("subject", {}).items()) or "N/A"
        issuer = ", ".join(f"{k}={v}" for k, v in cert.get("issuer", {}).items()) or "N/A"
        sans = ", ".join(cert.get("subject_alt_names", [])) or "None"
        table.add_row("Subject", subject)
        table.add_row("Issuer", issuer)
        table.add_row("Valid From", cert.get("valid_from") or "N/A")
        table.add_row("Expiration Date", cert.get("expiration_date") or "N/A")
        days = cert.get("days_until_expiration")
        table.add_row("Days Until Expiration", str(days) if days is not None else "N/A")
        table.add_row("Subject Alt Names", sans)
    else:
        table.add_row("Certificate Details", "[red]Unavailable due to TLS validation/connection error[/red]")

    console.print(table)


def display_summary(
    domain: str,
    modules: list[str],
    results: dict[str, Any],
    report_paths: list[Path],
    all_errors: list[str],
) -> None:
    """Display module status overview and final completion summary."""
    status_table = Table(title="Module Execution Status", border_style="cyan")
    status_table.add_column("Module", style="bold cyan", width=18)
    status_table.add_column("Status", width=14)
    status_table.add_column("Summary", style="white")

    for mod in modules:
        mod_res = results.get(mod) or {}
        mod_status = mod_res.get("status", "unknown")
        if mod == "dns":
            summary = f"{len(mod_res.get('resolved_ips', []))} resolved IP(s)"
        elif mod == "ports":
            summary = f"{len(mod_res.get('open_ports', []))} open / {len(mod_res.get('scanned_ports', []))} probed"
        elif mod == "http":
            code = mod_res.get("status_code")
            summary = f"HTTP {code}" if code else "No HTTP response"
        elif mod == "headers":
            summary = (
                f"{mod_res.get('present_count', 0)} present, "
                f"{mod_res.get('missing_count', 0)} missing"
            )
        elif mod == "ssl":
            summary = f"Validation: {mod_res.get('validation_status', 'unknown')}"
        else:
            summary = "-"
        status_table.add_row(mod.upper(), _status_badge(mod_status), summary)

    console.print(status_table)

    summary_lines = [f"[bold white]Target:[/bold white] {domain}"]
    if all_errors:
        summary_lines.append(f"[bold yellow]Warnings/Errors:[/bold yellow] {len(all_errors)}")
        for err in all_errors:
            summary_lines.append(f"  - [yellow]{err}[/yellow]")
    else:
        summary_lines.append("[bold green]Execution Errors:[/bold green] None")

    if report_paths:
        summary_lines.append("[bold cyan]Generated Reports:[/bold cyan]")
        for path in report_paths:
            summary_lines.append(f"  - {path}")

    console.print(Panel("\n".join(summary_lines), title="[bold green]Scan Complete[/bold green]", border_style="green"))


def execute_scan(args: argparse.Namespace, settings: dict[str, Any]) -> int:
    """Execute the configured reconnaissance workflow and render results."""
    domain = validate_target(args.domain)
    selected_modules = resolve_selected_modules(args)

    if args.timeout is not None and (args.timeout <= 0 or args.timeout > 60):
        raise TargetValidationError("Global --timeout must be greater than 0 and at most 60 seconds.")

    if "ports" in selected_modules and args.port_range is not None:
        max_ports = int(settings["port_scanner"]["max_ports_per_scan"])
        parse_port_range(args.port_range, max_ports=max_ports)

    display_banner(settings)
    if not confirm_target_authorization(domain, preconfirmed=args.confirm_authorization):
        console.print("[bold red]Scan cancelled: target authorization not confirmed.[/bold red]")
        return 1

    scan_timestamp = datetime.now(timezone.utc).isoformat()
    display_target_info(domain, selected_modules, scan_timestamp)

    results: dict[str, Any] = {}
    execution_errors: list[str] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
    ) as progress:
        overall_task = progress.add_task("[cyan]Running reconnaissance modules...", total=len(selected_modules))

        if "dns" in selected_modules:
            progress.update(overall_task, description="[cyan]Running DNS reconnaissance...")
            dns_cfg = settings["dns"]
            timeout = float(args.timeout) if args.timeout else float(dns_cfg["timeout_seconds"])
            results["dns"] = run_dns_lookup(
                domain,
                record_types=dns_cfg["record_types"],
                timeout=timeout,
                lifetime=max(timeout, float(dns_cfg["lifetime_seconds"])),
            )
            progress.advance(overall_task)

        if "ports" in selected_modules:
            port_cfg = settings["port_scanner"]
            port_timeout = min(float(args.timeout), 10.0) if args.timeout else float(port_cfg["default_timeout_seconds"])
            port_task = progress.add_task("[cyan]Scanning TCP ports...", total=100)

            def _on_port_progress(done: int, total: int) -> None:
                if total > 0:
                    progress.update(port_task, completed=int((done / total) * 100))

            progress.update(overall_task, description="[cyan]Running TCP port connectivity checks...")
            results["ports"] = run_port_scan(
                domain,
                ports=None if args.port_range else port_cfg["common_ports"],
                port_range=args.port_range,
                timeout=port_timeout,
                max_ports=int(port_cfg["max_ports_per_scan"]),
                max_workers=int(port_cfg["max_workers"]),
                rate_limit_delay=float(port_cfg["rate_limit_delay_seconds"]),
                progress_callback=_on_port_progress,
            )
            progress.update(port_task, completed=100, visible=False)
            progress.advance(overall_task)

        if "http" in selected_modules:
            progress.update(overall_task, description="[cyan]Analyzing HTTP/HTTPS responses...")
            http_cfg = settings["http"]
            http_timeout = float(args.timeout) if args.timeout else float(http_cfg["timeout_seconds"])
            results["http"] = run_http_analysis(
                domain,
                timeout=http_timeout,
                max_redirects=int(http_cfg["max_redirects"]),
                user_agent=str(http_cfg["user_agent"]),
                safe_methods=http_cfg["safe_methods"],
            )
            progress.advance(overall_task)

        if "headers" in selected_modules:
            progress.update(overall_task, description="[cyan]Inspecting HTTP security headers...")
            http_cfg = settings["http"]
            http_timeout = float(args.timeout) if args.timeout else float(http_cfg["timeout_seconds"])
            if "http" in results:
                http_res = results["http"]
                if http_res.get("headers"):
                    results["headers"] = run_header_analysis(
                        domain,
                        headers=http_res["headers"],
                        source_url=http_res.get("final_url"),
                    )
                else:
                    results["headers"] = {
                        "target": domain,
                        "source_url": http_res.get("final_url"),
                        "findings": [],
                        "present_count": 0,
                        "missing_count": 0,
                        "note": "Header inspection could not be completed because HTTP/HTTPS returned no response.",
                        "errors": http_res.get("errors", []),
                        "status": "failed",
                    }
            else:
                results["headers"] = run_header_analysis(domain, timeout=http_timeout)
            progress.advance(overall_task)

        if "ssl" in selected_modules:
            progress.update(overall_task, description="[cyan]Inspecting SSL/TLS certificate...")
            ssl_cfg = settings["ssl"]
            ssl_timeout = float(args.timeout) if args.timeout else float(ssl_cfg["timeout_seconds"])
            results["ssl"] = run_ssl_check(
                domain,
                port=int(ssl_cfg["port"]),
                timeout=ssl_timeout,
            )
            progress.advance(overall_task)

    console.print()
    if "dns" in results:
        display_dns_results(results["dns"])
    if "ports" in results:
        display_port_results(results["ports"])
    if "http" in results:
        display_http_results(results["http"])
    if "headers" in results:
        display_header_results(results["headers"])
    if "ssl" in results:
        display_ssl_results(results["ssl"])

    app_cfg = settings.get("app", {})
    payload = build_report_payload(
        target=domain,
        modules_executed=selected_modules,
        results=results,
        errors=execution_errors,
        project_name=app_cfg.get("name", "ReconX"),
        version=app_cfg.get("version", "1.0.0"),
        scan_timestamp=scan_timestamp,
    )

    report_paths: list[Path] = []
    if args.output:
        output_dir = args.output_dir or settings["reports"]["output_dir"]
        formats = ["json", "html", "txt"] if args.output == "all" else [args.output]
        for fmt in formats:
            report_paths.append(generate_report(payload, output_format=fmt, output_dir=output_dir))

    display_summary(domain, selected_modules, results, report_paths, payload["execution_errors"])
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint with centralized exception handling."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        settings = load_settings(args.config)
        return execute_scan(args, settings)
    except (TargetValidationError, ConfigurationError, ReconXError) as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        return 1
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Scan interrupted by user.[/bold yellow]")
        return 130
    except Exception as exc:  # pragma: no cover - defensive fallback
        console.print(f"[bold red]Unexpected error:[/bold red] {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
