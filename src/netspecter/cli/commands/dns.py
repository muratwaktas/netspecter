"""
NetSpecter CLI Command: dns.
Executes deep DNS intelligence, mail security (SPF/DMARC) auditing, AXFR zone transfer checks,
passive Certificate Transparency subdomain enumeration, and dangling CNAME takeover auditing.
"""

from __future__ import annotations

import asyncio
import time
from typing import Annotated

import typer
from rich.progress import Progress, SpinnerColumn, TextColumn

from netspecter.cli.ui import (
    console,
    print_banner,
    print_final_summary,
    print_target_header,
    render_dns_table,
    render_findings_table,
)
from netspecter.core.models import NetSpecterReport
from netspecter.dns.engine import audit_dns_target, normalize_domain
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report


def run_dns_command(
    domain: Annotated[str, typer.Argument(help="Target domain name (e.g. example.com)")],
    no_subdomains: Annotated[
        bool,
        typer.Option(
            "--no-subdomains", help="Skip passive certificate transparency subdomain enumeration"
        ),
    ] = False,
    no_axfr: Annotated[
        bool, typer.Option("--no-axfr", help="Skip DNS AXFR zone transfer checks")
    ] = False,
    timeout: Annotated[
        float, typer.Option("--timeout", "-t", help="DNS query timeout in seconds")
    ] = 4.0,
    output_html: Annotated[
        str | None, typer.Option("--html", help="Path to save HTML report")
    ] = None,
    output_json: Annotated[
        str | None, typer.Option("--json", help="Path to save JSON report")
    ] = None,
    output_sarif: Annotated[
        str | None, typer.Option("--sarif", help="Path to save GitHub SARIF report")
    ] = None,
) -> None:
    """Performs deep DNS intelligence, email spoofing posture audit, and subdomain asset discovery."""
    clean_domain = normalize_domain(domain)
    print_banner()
    print_target_header(clean_domain, "DNS Intelligence & Subdomain Recon")

    start_time = time.perf_counter()
    report = NetSpecterReport(target=clean_domain, scan_type="dns_recon")

    dns_report = None
    all_findings = []

    with Progress(
        SpinnerColumn(spinner_name="dots"),
        TextColumn("[bold cyan]{task.description}"),
        console=console,
    ) as progress:
        progress.add_task(f"Running DNS intelligence on {clean_domain}...", total=None)

        async def _run():
            nonlocal dns_report, all_findings
            dns_report, all_findings = await audit_dns_target(
                target=clean_domain,
                enumerate_subdomains=not no_subdomains,
                check_zone_transfer=not no_axfr,
                timeout=timeout,
            )

        asyncio.run(_run())

    if dns_report:
        report.dns_audit = dns_report
        render_dns_table(dns_report)

    report.all_findings = all_findings
    report.duration_seconds = round(time.perf_counter() - start_time, 2)
    report.calculate_summary()

    console.print()
    render_findings_table(all_findings)
    print_final_summary(report)

    # Export Reports
    if output_html:
        path = export_html_report(report, output_html)
        console.print(f"[bold green]✔ HTML Report saved to: [cyan]{path}[/cyan][/bold green]")

    if output_json:
        path = export_json_report(report, output_json)
        console.print(f"[bold green]✔ JSON Report saved to: [cyan]{path}[/cyan][/bold green]")

    if output_sarif:
        path = export_sarif_report(report, output_sarif)
        console.print(
            f"[bold green]✔ SARIF Report (GitHub Security) saved to: [cyan]{path}[/cyan][/bold green]"
        )
