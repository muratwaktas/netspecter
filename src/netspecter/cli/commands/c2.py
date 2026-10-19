"""
NetSpecter CLI Command: c2.
Adversary Emulation, Malleable C2 Beacon Simulation, and Multi-Hop Lateral Movement Modeling.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.panel import Panel
from rich.table import Table

from netspecter.c2.malleable import BUILTIN_MALLEABLE_PROFILES, MalleableEngine
from netspecter.c2.models import BeaconInstance, HostZone
from netspecter.c2.simulator import C2Simulator
from netspecter.cli.ui import console, print_banner
from netspecter.core.models import NetSpecterReport

app = typer.Typer(
    help="NetSpecter C2 Beaconing & Lateral Movement Simulation Suite.",
    no_args_is_help=True,
)


@app.command(name="profiles", help="List all available built-in malleable C2 adversary profiles.")
def list_c2_profiles_command() -> None:
    """Displays all embedded adversary emulation communication profiles."""
    print_banner()
    table = Table(title="NetSpecter Malleable C2 Adversary Profiles", border_style="cyan")
    table.add_column("Profile ID", style="bold yellow")
    table.add_column("Adversary Group", style="white")
    table.add_column("Protocol", style="bold cyan")
    table.add_column("Base Sleep", style="green")
    table.add_column("Jitter %", style="magenta")
    table.add_column("Sample URI / Subdomain", style="dim white")

    for key, p in BUILTIN_MALLEABLE_PROFILES.items():
        sample_uri = p.uri_paths[0] if p.uri_paths else p.dns_subdomain
        table.add_row(
            key,
            p.adversary_group,
            p.protocol.value,
            f"{p.sleep_interval_sec}s",
            f"±{p.jitter_percent}%",
            sample_uri,
        )

    console.print(table)


@app.command(name="beacon", help="Simulate C2 beacon check-in heartbeats with malleable jitter.")
def simulate_beacon_command(
    profile: Annotated[
        str,
        typer.Option(
            "--profile",
            "-p",
            help="Adversary profile (apt29_cozy_bear, apt28_fancy_bear, cobalt_strike_jquery)",
        ),
    ] = "apt29_cozy_bear",
    count: Annotated[
        int,
        typer.Option("--count", "-c", help="Number of simulated check-in cycles", min=1, max=20),
    ] = 5,
    host: Annotated[
        str,
        typer.Option("--host", "-h", help="Simulated compromised implant host IP"),
    ] = "10.100.4.15",
) -> None:
    """Simulates real-world beacon egress cycles incorporating randomized sleep jitter."""
    print_banner()
    p_obj = MalleableEngine.get_profile(profile)

    console.print(
        f"[bold cyan]🛰 Launching C2 Beacon Simulation for [bold yellow]{p_obj.adversary_group}[/bold yellow]...[/bold cyan]"
    )
    console.print(
        f"  [dim white]Protocol: {p_obj.protocol.value} | Base Interval: {p_obj.sleep_interval_sec}s | Jitter: ±{p_obj.jitter_percent}%[/dim white]\n"
    )

    dummy_beacon = BeaconInstance(
        host_ip=host,
        hostname=f"compromised-{host.replace('.', '-')}.corp.internal",
        zone=HostZone.PERIMETER_DMZ,
        username="www-data",
        is_elevated=False,
        profile_name=p_obj.name,
    )

    table = Table(title=f"Beacon Telemetry Feed: {dummy_beacon.hostname}", border_style="cyan")
    table.add_column("Cycle #", style="bold white", width=8)
    table.add_column("Target URI / DNS Query", style="bold yellow")
    table.add_column("Sleep (with Jitter)", style="green", width=20)
    table.add_column("Privilege", style="cyan", width=16)
    table.add_column("User-Agent / Egress Headers", style="dim white")

    for i in range(1, count + 1):
        checkin = MalleableEngine.synthesize_beacon_checkin(dummy_beacon, p_obj)
        target_endpoint = checkin.get("uri_endpoint") or checkin.get("dns_query") or "/"
        sleep_dur = checkin["sleep_interval_seconds"]
        table.add_row(
            str(i),
            target_endpoint,
            f"{sleep_dur} seconds",
            checkin["privileges"],
            checkin["user_agent"][:40] + "...",
        )

    console.print(table)


@app.command(
    name="lateral", help="Simulate multi-hop lateral movement trajectory & EDR detection footprint."
)
def simulate_lateral_command(
    report_file: Annotated[
        Path | None,
        typer.Option("--report", "-r", help="Path to NetSpecter assessment report JSON"),
    ] = None,
    entry_host: Annotated[
        str,
        typer.Option("--from", "-f", help="Entry foothold host IP or hostname"),
    ] = "10.100.4.15",
    target: Annotated[
        str,
        typer.Option("--to", "-t", help="Target crown jewel objective"),
    ] = "Active Directory Domain Controller (DC01)",
    profile: Annotated[
        str,
        typer.Option("--profile", "-p", help="Adversary profile to emulate"),
    ] = "apt29_cozy_bear",
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Optional path to export simulation JSON report"),
    ] = None,
) -> None:
    """Executes multi-hop adversary pivoting simulation and models SOC detection footprints."""
    print_banner()

    report: NetSpecterReport | None = None
    if report_file and report_file.exists():
        try:
            report_dict = json.loads(report_file.read_text(encoding="utf-8"))
            report = NetSpecterReport.model_validate(report_dict)
            console.print(
                f"[bold cyan]📄 Loaded network topology from report: [bold white]{report_file.name}[/bold white][/bold cyan]"
            )
        except Exception:
            pass

    console.print(
        f"[bold cyan]⚔️ Simulating Adversary Lateral Movement from [bold yellow]{entry_host}[/bold yellow] ➔ [bold red]{target}[/bold red]...[/bold cyan]\n"
    )

    sim_report = C2Simulator.run_simulation(
        target_org="Enterprise Target Corp",
        profile_name=profile,
        entry_ip=entry_host,
        target_objective=target,
        report=report,
    )

    plan = sim_report.lateral_plans[0]

    # 1. Lateral Hops Table
    hops_table = Table(title="Multi-Hop Lateral Movement Trajectory", border_style="cyan")
    hops_table.add_column("Hop #", style="bold white", width=6)
    hops_table.add_column("Source ➔ Target", style="bold yellow")
    hops_table.add_column("Zone Transition", style="dim white")
    hops_table.add_column("Technique (MITRE)", style="cyan")
    hops_table.add_column("Noise Profile", style="magenta")
    hops_table.add_column("Required Credential", style="green")

    for h in plan.hops:
        noise_color = (
            "green"
            if h.estimated_noise_level == "Stealthy"
            else ("yellow" if h.estimated_noise_level == "Detectable" else "red")
        )
        hops_table.add_row(
            str(h.step_number),
            f"{h.source_host} ➔ {h.target_host}",
            f"{h.source_zone.value} ➔ {h.target_zone.value}",
            f"{h.technique_name} ({h.technique.value})",
            f"[{noise_color}]{h.estimated_noise_level}[/{noise_color}]",
            h.required_credentials,
        )

    console.print(hops_table)

    # 2. EDR & SIEM Detection Matrix Table
    edr_table = Table(
        title="Anticipated EDR & SOC Detection Telemetry Footprint", border_style="yellow"
    )
    edr_table.add_column("Hop #", style="bold white", width=6)
    edr_table.add_column("MITRE ID", style="bold cyan", width=12)
    edr_table.add_column("Sysmon IDs", style="green", width=12)
    edr_table.add_column("WinSec IDs", style="magenta", width=12)
    edr_table.add_column("Process Spawned", style="white")
    edr_table.add_column("Network Artifact", style="dim white")

    for item in sim_report.edr_detection_matrix:
        sysmon_str = ", ".join(str(i) for i in item["sysmon_events"]) or "N/A"
        winsec_str = ", ".join(str(i) for i in item["windows_events"]) or "N/A"
        edr_table.add_row(
            str(item["hop"]),
            item["mitre_id"],
            sysmon_str,
            winsec_str,
            item["process"],
            item["network_port"],
        )

    console.print(edr_table)

    # 3. Strategic Choke Point Directive
    console.print(
        Panel.fit(
            f"[bold green]✔ {sim_report.choke_point_isolation_recommendation}[/bold green]",
            title="[bold yellow]Strategic Choke Point Isolation Directive[/bold yellow]",
            border_style="yellow",
        )
    )

    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(sim_report.model_dump_json(indent=2), encoding="utf-8")
        console.print(
            f"[bold green]✔ Simulation report saved successfully to: [cyan]{output.resolve()}[/cyan][/bold green]"
        )
