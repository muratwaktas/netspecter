"""
NetSpecter CLI Command: waf.
Performs Web Application Firewall (WAF) and CDN edge fingerprinting,
confidence scoring, and origin IP disclosure auditing.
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
    render_findings_table,
    render_waf_table,
)
from netspecter.core.models import NetSpecterReport
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report
from netspecter.waf.engine import audit_waf_target


def run_waf_command(
    url: Annotated[str, typer.Argument(help="Target website URL (e.g. https://example.com)")],
    no_probe: Annotated[
        bool,
        typer.Option("--no-probe", help="Perform passive-only detection (skip provocation probes)"),
    ] = False,
    timeout: Annotated[
        float, typer.Option("--timeout", "-t", help="HTTP timeout in seconds")
    ] = 6.0,
    headers: Annotated[
        list[str] | None,
        typer.Option(
            "--header",
            "-H",
            help="Custom HTTP request header (e.g. -H 'Authorization: Bearer token')",
        ),
    ] = None,
    cookie: Annotated[
        str | None,
        typer.Option(
            "--cookie", "-C", help="Custom HTTP Cookie string (e.g. -C 'session=xyz; token=123')"
        ),
    ] = None,
    proxy: Annotated[
        str | None,
        typer.Option("--proxy", help="Upstream HTTP/SOCKS proxy (e.g. http://127.0.0.1:8080)"),
    ] = None,
    http2: Annotated[
        bool,
        typer.Option("--http2/--no-http2", help="Enable or disable HTTP/2 protocol multiplexing"),
    ] = True,
    retries: Annotated[
        int,
        typer.Option(
            "--retries", help="Max retry attempts on 429/503 and transient errors", min=0, max=10
        ),
    ] = 3,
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
    """Fingerprints Web Application Firewalls (Cloudflare, AWS WAF, Akamai, Imperva, etc.) protecting a target."""
    print_banner()
    print_target_header(url, "WAF & CDN Fingerprinting")

    start_time = time.perf_counter()
    report = NetSpecterReport(target=url, scan_type="waf_fingerprint")

    waf_report = None
    all_findings = []

    with Progress(
        SpinnerColumn(spinner_name="dots"),
        TextColumn("[bold cyan]{task.description}"),
        console=console,
    ) as progress:
        progress.add_task(f"Fingerprinting WAF & CDN infrastructure on {url}...", total=None)

        async def _run():
            nonlocal waf_report, all_findings
            waf_report, all_findings = await audit_waf_target(
                target_url=url,
                active_probes=not no_probe,
                timeout=timeout,
                headers=headers,
                cookies=cookie,
                proxy=proxy,
                http2=http2,
                retries=retries,
            )

        asyncio.run(_run())

    if waf_report:
        report.waf_audit = waf_report
        render_waf_table(waf_report)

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
