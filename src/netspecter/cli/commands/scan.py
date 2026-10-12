"""
NetSpecter CLI Command: scan.
Performs high-performance asynchronous port scanning and service banner grabbing.
"""

from __future__ import annotations

import asyncio
import socket
import time
from typing import Annotated

import typer
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)

from netspecter.cli.ui import (
    console,
    print_banner,
    print_final_summary,
    print_target_header,
    render_findings_table,
    render_ports_table,
)
from netspecter.core.models import NetSpecterReport
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.scanner.port_scanner import parse_port_range, scan_host_ports
from netspecter.scanner.probes.vuln_correlator import correlate_service_cves


def run_scan_command(
    target: Annotated[
        str, typer.Argument(help="Target IP or hostname (e.g. 192.168.1.1, scanme.nmap.org)")
    ],
    ports: Annotated[
        str, typer.Option("--ports", "-p", help="Port range: 'top20', 'top100', '80,443', '1-1024'")
    ] = "top100",
    concurrency: Annotated[
        int, typer.Option("--concurrency", "-c", help="Simultaneous port connection workers")
    ] = 200,
    timeout: Annotated[
        float, typer.Option("--timeout", "-t", help="Socket connection timeout in seconds")
    ] = 1.5,
    no_banner: Annotated[
        bool, typer.Option("--no-banner", help="Disable service banner grabbing")
    ] = False,
    deep_probe: Annotated[
        bool, typer.Option("--deep-probe/--no-deep-probe", help="Perform deep protocol handshake and CVE correlation")
    ] = True,
    output_html: Annotated[
        str | None, typer.Option("--html", help="Path to save HTML report")
    ] = None,
    output_json: Annotated[
        str | None, typer.Option("--json", help="Path to save JSON report")
    ] = None,
) -> None:
    """Scans TCP ports on a target host and extracts service banners and protocol fingerprints."""
    print_banner()
    print_target_header(target, f"Port Scanner [{ports}]")

    start_time = time.perf_counter()
    report = NetSpecterReport(target=target, scan_type="port_scan")

    # Resolve target to IP if hostname
    try:
        target_ip = socket.gethostbyname(target)
    except Exception as e:
        console.print(f"[bold red]✘ Target resolution failed for '{target}': {e}[/bold red]")
        raise typer.Exit(code=1) from e

    port_list = parse_port_range(ports)
    console.print(
        f"[dim]Initiating scan against [bold cyan]{target_ip}[/bold cyan] ({len(port_list)} ports requested)...[/dim]\n"
    )

    host_finding = None

    async def _scan():
        nonlocal host_finding
        with Progress(
            SpinnerColumn(spinner_name="dots"),
            TextColumn("[bold cyan]{task.description}"),
            BarColumn(bar_width=40),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("Probing ports...", total=len(port_list))

            def _on_progress(completed: int, total: int):
                progress.update(task, completed=completed)

            host_finding = await scan_host_ports(
                ip=target_ip,
                ports=port_list,
                concurrency=concurrency,
                timeout=timeout,
                grab_banner=not no_banner,
                deep_probe=deep_probe,
                progress_callback=_on_progress,
            )

    asyncio.run(_scan())

    if host_finding:
        host_finding.hostname = target if target != target_ip else None
        report.hosts = [host_finding]
        for p in host_finding.open_ports:
            if p.service and p.service.cves:
                _, srv_findings = correlate_service_cves(
                    service_name=p.service.name,
                    product=p.service.product,
                    version=p.service.version,
                    target_ip=target_ip,
                    port=p.port,
                    metadata=p.service.metadata,
                )
                report.all_findings.extend(srv_findings)

    report.duration_seconds = round(time.perf_counter() - start_time, 2)
    report.calculate_summary()

    if host_finding:
        render_ports_table(host_finding)

    if report.all_findings:
        render_findings_table(report.all_findings)

    print_final_summary(report)

    if output_html:
        path = export_html_report(report, output_html)
        console.print(f"[bold green]✔ HTML Report saved to: [cyan]{path}[/cyan][/bold green]")

    if output_json:
        path = export_json_report(report, output_json)
        console.print(f"[bold green]✔ JSON Report saved to: [cyan]{path}[/cyan][/bold green]")
