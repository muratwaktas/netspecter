"""
NetSpecter CLI Command: scan.
Performs high-performance asynchronous port scanning, service banner grabbing,
UDP perimeter discovery, and CIDR subnet sweeps.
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
    TaskID,
    TextColumn,
    TimeElapsedColumn,
)

from netspecter.cli.ui import (
    console,
    print_banner,
    print_final_summary,
    print_target_header,
    render_discovered_hosts_table,
    render_findings_table,
    render_ports_table,
)
from netspecter.core.models import NetSpecterReport
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.scanner.port_scanner import parse_port_range, scan_host_comprehensive
from netspecter.scanner.probes.vuln_correlator import correlate_service_cves
from netspecter.scanner.subnet_sweeper import sweep_subnet


def run_scan_command(
    target: Annotated[
        str,
        typer.Argument(
            help="Target IP, hostname, or CIDR (e.g. 192.168.1.1, scanme.nmap.org, 192.168.1.0/24)"
        ),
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
        bool,
        typer.Option(
            "--deep-probe/--no-deep-probe",
            help="Perform deep protocol handshake and CVE correlation",
        ),
    ] = True,
    udp: Annotated[
        bool, typer.Option("--udp", "-u", help="Enable UDP port and service probing")
    ] = False,
    udp_ports: Annotated[
        str, typer.Option("--udp-ports", help="UDP port specification (e.g. '53,123,161,11211')")
    ] = "53,123,137,161,500,1194,1900,5353,11211",
    sweep_only: Annotated[
        bool, typer.Option("--sweep-only", help="Perform active host discovery sweep only")
    ] = False,
    output_html: Annotated[
        str | None, typer.Option("--html", help="Path to save HTML report")
    ] = None,
    output_json: Annotated[
        str | None, typer.Option("--json", help="Path to save JSON report")
    ] = None,
) -> None:
    """Scans TCP/UDP ports and sweeps subnets with service fingerprinting and CVE correlation."""
    print_banner()
    mode_label = "Subnet Sweeper" if sweep_only else f"Port Scanner [{ports}]"
    if udp and not sweep_only:
        mode_label += " + UDP"
    print_target_header(target, mode_label)

    start_time = time.perf_counter()
    report = NetSpecterReport(target=target, scan_type="port_scan")

    # Check if target is a CIDR network or IP range
    is_network_spec = any(char in target for char in ("/", "-")) or ("," in target)

    if is_network_spec or sweep_only:
        console.print(
            f"[dim]Initiating active subnet host discovery against [bold cyan]{target}[/bold cyan]...[/dim]\n"
        )
        with Progress(
            SpinnerColumn(spinner_name="dots"),
            TextColumn("[bold cyan]{task.description}"),
            BarColumn(bar_width=40),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("Sweeping subnet hosts...", total=100)

            def _sweep_progress(completed: int, total: int) -> None:
                progress.update(task, total=total, completed=completed)

            alive_hosts = asyncio.run(
                sweep_subnet(
                    target,
                    timeout=timeout,
                    concurrency=min(concurrency, 150),
                    progress_callback=_sweep_progress,
                )
            )

        render_discovered_hosts_table(alive_hosts)

        if sweep_only or not alive_hosts:
            report.hosts = alive_hosts
            report.duration_seconds = round(time.perf_counter() - start_time, 2)
            report.calculate_summary()
            print_final_summary(report)
            return

        # Use discovered active host IPs as scan targets
        targets_to_scan = [h.ip for h in alive_hosts]
    else:
        # Resolve single host
        try:
            target_ip = socket.gethostbyname(target)
            targets_to_scan = [target_ip]
        except Exception as e:
            console.print(f"[bold red]✘ Target resolution failed for '{target}': {e}[/bold red]")
            raise typer.Exit(code=1) from e

    port_list = parse_port_range(ports)
    parsed_udp_ports = parse_port_range(udp_ports) if udp else []

    console.print(
        f"[dim]Scanning [bold cyan]{len(targets_to_scan)}[/bold cyan] host(s) "
        f"({len(port_list)} TCP ports"
        f"{f', {len(parsed_udp_ports)} UDP ports' if udp else ''})...[/dim]\n"
    )

    for host_ip in targets_to_scan:
        with Progress(
            SpinnerColumn(spinner_name="dots"),
            TextColumn(f"[bold cyan]Scanning {host_ip}..."),
            BarColumn(bar_width=40),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task = progress.add_task(f"Probing {host_ip}...", total=len(port_list))

            def _on_progress(completed: int, total: int, task_id: TaskID = task) -> None:
                progress.update(task_id, completed=completed)

            host_finding, extra_findings = asyncio.run(
                scan_host_comprehensive(
                    ip=host_ip,
                    tcp_ports=port_list,
                    udp_ports=parsed_udp_ports,
                    scan_udp=udp,
                    concurrency=concurrency,
                    timeout=timeout,
                    grab_banner=not no_banner,
                    deep_probe=deep_probe,
                    progress_callback=_on_progress,
                )
            )

        host_finding.hostname = target if target != host_ip and not is_network_spec else None
        report.hosts.append(host_finding)
        report.all_findings.extend(extra_findings)

        # Correlate CVEs for discovered services
        for p in host_finding.open_ports:
            if p.service:
                matched_cves, srv_findings = correlate_service_cves(
                    service_name=p.service.name,
                    product=p.service.product,
                    version=p.service.version,
                    target_ip=host_ip,
                    port=p.port,
                    metadata=p.service.metadata,
                    include_catalog=True,
                )
                if matched_cves and not p.service.cves:
                    p.service.cves = matched_cves
                report.all_findings.extend(srv_findings)

        render_ports_table(host_finding)

    report.duration_seconds = round(time.perf_counter() - start_time, 2)
    report.calculate_summary()

    if report.all_findings:
        render_findings_table(report.all_findings)

    print_final_summary(report)

    if output_html:
        path = export_html_report(report, output_html)
        console.print(f"[bold green]✔ HTML Report saved to: [cyan]{path}[/cyan][/bold green]")

    if output_json:
        path = export_json_report(report, output_json)
        console.print(f"[bold green]✔ JSON Report saved to: [cyan]{path}[/cyan][/bold green]")
