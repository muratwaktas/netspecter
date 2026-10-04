"""
NetSpecter CLI Command: discover.
Discovers active hosts on a local subnet or IP range.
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
    render_hosts_table,
)
from netspecter.core.models import HostFinding, NetSpecterReport
from netspecter.discovery.arp import arp_discover_subnet
from netspecter.discovery.ping import discover_hosts
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report


def run_discover_command(
    target: Annotated[
        str, typer.Argument(help="Target CIDR, IP range, or hostname (e.g. 192.168.1.0/24)")
    ],
    arp: Annotated[
        bool, typer.Option("--arp", "-a", help="Use Layer-2 ARP discovery for local subnet")
    ] = False,
    timeout: Annotated[
        float, typer.Option("--timeout", "-t", help="Probe timeout in seconds")
    ] = 1.0,
    output_html: Annotated[
        str | None, typer.Option("--html", help="Path to save HTML report")
    ] = None,
    output_json: Annotated[
        str | None, typer.Option("--json", help="Path to save JSON report")
    ] = None,
) -> None:
    """Discovers active hosts on a network using asynchronous TCP/ICMP or ARP sweeps."""
    print_banner()
    print_target_header(target, "Network Discovery")

    start_time = time.perf_counter()
    report = NetSpecterReport(target=target, scan_type="discovery")
    hosts: list[HostFinding] = []

    async def _discover():
        nonlocal hosts
        if arp:
            with console.status("[bold cyan]Executing ARP subnet discovery sweep...[/bold cyan]"):
                hosts = await arp_discover_subnet(target, timeout=timeout)
        else:
            with Progress(
                SpinnerColumn(spinner_name="dots"),
                TextColumn("[progress.description]{task.description}"),
                console=console,
            ) as progress:
                task = progress.add_task(f"[cyan]Scanning network range {target}...", total=None)
                async for host in discover_hosts(target, timeout=timeout):
                    hosts.append(host)
                    progress.update(task, description=f"[green]Discovered live host: {host.ip}")

    asyncio.run(_discover())

    report.hosts = hosts
    report.duration_seconds = round(time.perf_counter() - start_time, 2)
    report.calculate_summary()

    render_hosts_table(hosts)
    print_final_summary(report)

    if output_html:
        path = export_html_report(report, output_html)
        console.print(f"[bold green]✔ HTML Report saved to: [cyan]{path}[/cyan][/bold green]")

    if output_json:
        path = export_json_report(report, output_json)
        console.print(f"[bold green]✔ JSON Report saved to: [cyan]{path}[/cyan][/bold green]")
