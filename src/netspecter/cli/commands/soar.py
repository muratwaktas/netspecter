"""
NetSpecter CLI Command: soar.
Enterprise Security Orchestration, Automation, and Response (SOAR) & Purple Team Suite:
SIEM event streaming (ECS, Splunk HEC, Sentinel CEF, Syslog), automated containment playbooks,
MITRE D3FEND defensive countermeasure matrices, and Purple Team MTTD/MTTR posture evaluation.
"""

from __future__ import annotations

import asyncio
from typing import Annotated, Any

import typer
from rich.panel import Panel
from rich.table import Table

from netspecter.cli.ui import console, print_banner
from netspecter.core.models import RiskSeverity, WebFinding
from netspecter.soar import (
    D3fendMatrixEngine,
    PlaybookEngine,
    PurpleTeamEvaluator,
    SiemFormat,
    SiemStreamer,
    SpecterSoarEngine,
)

app = typer.Typer(
    name="soar",
    help="Enterprise SIEM/SOAR & Purple Team automated incident containment suite.",
    no_args_is_help=True,
)


@app.command("playbooks")
def list_playbooks_command() -> None:
    """List all available enterprise incident containment playbooks."""
    print_banner()
    playbooks = PlaybookEngine.list_playbooks()

    table = Table(
        title="[bold cyan]NetSpecter SOAR - Turnkey Incident Containment Playbooks[/bold cyan]",
        header_style="bold magenta",
        border_style="cyan",
    )
    table.add_column("Playbook ID", style="bold yellow", width=24)
    table.add_column("Name", style="bold white", width=36)
    table.add_column("Category", style="cyan", width=22)
    table.add_column("Trigger", style="dim", width=20)
    table.add_column("Steps", justify="center", width=8)
    table.add_column("Est. Time", justify="center", width=12)
    table.add_column("D3FEND Controls", style="green", width=18)

    for pb in playbooks:
        table.add_row(
            pb.playbook_id,
            pb.name,
            pb.category,
            pb.trigger_type.value,
            str(len(pb.steps)),
            f"{pb.estimated_containment_time_seconds}s",
            ", ".join(pb.d3fend_countermeasures),
        )

    console.print(table)
    console.print(
        f"\n[bold green]✓[/bold green] [dim]Loaded {len(playbooks)} automated containment playbooks into active memory.[/dim]\n"
    )


@app.command("playbook")
def run_playbook_command(
    playbook_id: Annotated[
        str,
        typer.Argument(help="Playbook ID (e.g. PLAYBOOK-HOST-ISO-01, PLAYBOOK-AWS-QUAR-02)"),
    ],
    target_host: Annotated[
        str,
        typer.Option("--target-host", "-h", help="Target host IP or domain for isolation"),
    ] = "192.168.1.100",
    execute: Annotated[
        bool,
        typer.Option(
            "--execute/--dry-run", help="Execute real host commands or perform safe simulation"
        ),
    ] = False,
) -> None:
    """Execute or simulate an incident containment playbook."""
    print_banner()
    pb = PlaybookEngine.get_playbook(playbook_id)
    if not pb:
        console.print(f"[bold red]Error:[/bold red] Playbook '{playbook_id}' not found in catalog.")
        raise typer.Exit(code=1)

    params = {"host_ip": target_host, "soc_management_ip": "10.0.0.50"}
    dry_run = not execute

    console.print(
        Panel(
            f"[bold yellow]Playbook:[/bold yellow] {pb.name} ({pb.playbook_id})\n"
            f"[bold cyan]Category:[/bold cyan] {pb.category}\n"
            f"[bold green]Mode:[/bold green] {'[bold red]LIVE EXECUTION[/bold red]' if execute else '[bold cyan]SAFE SIMULATION (DRY-RUN)[/bold cyan]'}\n"
            f"[bold white]Target:[/bold white] {target_host}",
            title="[bold magenta]SOAR Incident Containment[/bold magenta]",
            border_style="cyan",
        )
    )

    res = PlaybookEngine.execute_playbook(pb, target_params=params, dry_run=dry_run)

    table = Table(
        title="[bold cyan]Playbook Execution Workflow[/bold cyan]",
        header_style="bold magenta",
        border_style="cyan",
    )
    table.add_column("Step", style="dim", width=6)
    table.add_column("Name", style="bold white", width=34)
    table.add_column("Action Type", style="cyan", width=26)
    table.add_column("Executed Command", style="yellow", width=48)
    table.add_column("Status", style="bold green", width=16)

    for idx, log in enumerate(res.step_logs, start=1):
        table.add_row(
            str(idx),
            log["name"],
            log["action_type"],
            log["command"][:46] + ("..." if len(log["command"]) > 46 else ""),
            log["status"],
        )

    console.print(table)
    console.print(
        f"\n[bold green]✓[/bold green] Playbook completed in [bold white]{res.duration_seconds}s[/bold white]. Status: [bold green]{res.status.value}[/bold green]"
    )

    if res.rollback_commands:
        console.print(
            "\n[bold yellow]Rollback Instructions (in case of false-positive):[/bold yellow]"
        )
        for rb in res.rollback_commands:
            console.print(f"  [dim]$[/dim] {rb}")
    console.print("")


@app.command("script")
def script_command(
    playbook_id: Annotated[
        str,
        typer.Argument(help="Playbook ID (e.g. PLAYBOOK-HOST-ISO-01, PLAYBOOK-AWS-QUAR-02)"),
    ],
    target_host: Annotated[
        str,
        typer.Option("--target-host", "-h", help="Target host IP or domain"),
    ] = "192.168.1.100",
) -> None:
    """Generate standalone executable Bash/PowerShell containment script."""
    pb = PlaybookEngine.get_playbook(playbook_id)
    if not pb:
        console.print(f"[bold red]Error:[/bold red] Playbook '{playbook_id}' not found.")
        raise typer.Exit(code=1)

    params = {"host_ip": target_host, "soc_management_ip": "10.0.0.50"}
    script_content = PlaybookEngine.generate_containment_script(pb, target_params=params)
    console.print(script_content)


@app.command("d3fend")
def d3fend_command(
    techniques: Annotated[
        list[str] | None,
        typer.Option(
            "--technique", "-t", help="MITRE ATT&CK technique IDs (e.g. T1059.001, T1003)"
        ),
    ] = None,
) -> None:
    """Evaluate MITRE D3FEND defensive countermeasures for ATT&CK techniques."""
    print_banner()
    tech_list = techniques or ["T1059.001", "T1003.001", "T1190", "T1078.004", "T1486", "T1071.004"]
    matrix = D3fendMatrixEngine.evaluate_matrix(tech_list)

    console.print(
        Panel(
            f"[bold white]MITRE ATT&CK Techniques Evaluated:[/bold white] {len(tech_list)}\n"
            f"[bold green]Defensive Countermeasure Coverage Score:[/bold green] [bold cyan]{matrix.coverage_score}%[/bold cyan]\n"
            f"[bold white]Total Active D3FEND Countermeasures in Matrix:[/bold white] {matrix.total_countermeasures_available}",
            title="[bold magenta]MITRE D3FEND Defensive Posture[/bold magenta]",
            border_style="cyan",
        )
    )

    table = Table(
        title="[bold cyan]D3FEND Countermeasures & Tactic Breakdown[/bold cyan]",
        header_style="bold magenta",
        border_style="cyan",
    )
    table.add_column("D3FEND ID", style="bold yellow", width=14)
    table.add_column("Countermeasure Name", style="bold white", width=30)
    table.add_column("Tactic", style="cyan", width=14)
    table.add_column("Mapped ATT&CK", style="dim", width=24)
    table.add_column("Technical Implementation", style="green", width=42)

    for cm in matrix.countermeasures[:8]:
        table.add_row(
            cm.d3fend_id,
            cm.name,
            cm.tactic.value,
            ", ".join(cm.mitre_attack_techniques[:3]),
            cm.technical_implementation[:40]
            + ("..." if len(cm.technical_implementation) > 40 else ""),
        )

    console.print(table)

    if matrix.high_priority_gaps:
        console.print("\n[bold red]High-Priority D3FEND Defensive Gaps:[/bold red]")
        for g in matrix.high_priority_gaps:
            console.print(
                f"  • [bold yellow]{g['technique_id']}[/bold yellow] ({g['technique_name']}): Recommend deploying [bold green]{g['recommended_countermeasure']}[/bold green]"
            )
    console.print("")


@app.command("purple")
def purple_eval_command(
    target: Annotated[
        str,
        typer.Option("--target", "-t", help="Target enterprise perimeter or domain"),
    ] = "enterprise.corp",
) -> None:
    """Run collaborative Purple Team gap assessment (MTTD, MTTR, detection vs response)."""
    print_banner()
    report = PurpleTeamEvaluator.evaluate_purple_team_posture(target=target)

    console.print(
        Panel(
            f"[bold white]Target Perimeter:[/bold white] {target}\n"
            f"[bold green]Detection Coverage Score:[/bold green] [bold cyan]{report.overall_detection_coverage_percent}%[/bold cyan]\n"
            f"[bold green]Automated Containment Score:[/bold green] [bold cyan]{report.overall_response_efficiency_percent}%[/bold cyan]\n"
            f"[bold yellow]Mean Time to Detect (MTTD):[/bold yellow] {report.average_mttd_seconds}s\n"
            f"[bold yellow]Mean Time to Respond (MTTR):[/bold yellow] {report.average_mttr_seconds}s\n"
            f"[bold red]Critical Blind Spots:[/bold red] {report.blindspot_count}",
            title="[bold magenta]Purple Team Posture Telemetry[/bold magenta]",
            border_style="cyan",
        )
    )

    table = Table(
        title="[bold cyan]Attack Procedure vs Blue Team Detection & Containment[/bold cyan]",
        header_style="bold magenta",
        border_style="cyan",
    )
    table.add_column("Technique ID", style="bold yellow", width=14)
    table.add_column("Procedure", style="bold white", width=28)
    table.add_column("Tactic", style="dim", width=16)
    table.add_column("Verdict", style="bold", width=20)
    table.add_column("MTTD", justify="right", width=10)
    table.add_column("MTTR", justify="right", width=10)
    table.add_column("Containment Playbook", style="green", width=24)

    for sim in report.simulations:
        verdict_color = (
            "green"
            if sim.verdict.value == "PREVENTED"
            else "cyan"
            if sim.verdict.value == "DETECTED_ALERTED"
            else "yellow"
            if sim.verdict.value == "LOGGED_SILENT"
            else "bold red"
        )
        table.add_row(
            sim.technique_id,
            sim.technique_name,
            sim.tactic,
            f"[{verdict_color}]{sim.verdict.value}[/{verdict_color}]",
            f"{sim.mttd_seconds}s",
            f"{sim.mttr_seconds}s",
            sim.containment_playbook_id or "Manual Escalation",
        )

    console.print(table)
    if report.critical_blindspots:
        console.print("\n[bold red]Identified SOC Telemetry Blind Spots:[/bold red]")
        for bs in report.critical_blindspots:
            console.print(f"  [bold red]✖[/bold red] {bs}")
    console.print("")


@app.command("stream-siem")
def stream_siem_command(
    format_type: Annotated[
        str,
        typer.Option(
            "--format", "-f", help="SIEM format: ECS, SPLUNK_HEC, SENTINEL_CEF, SYSLOG_RFC5424"
        ),
    ] = "ECS",
    endpoint: Annotated[
        str,
        typer.Option("--endpoint", "-e", help="Remote SIEM endpoint URL"),
    ] = "https://siem.corp/api/v1/events",
) -> None:
    """Format and stream or simulate security findings to enterprise SIEM/XDR."""
    print_banner()
    try:
        s_format = SiemFormat(format_type.upper())
    except ValueError:
        console.print(
            f"[bold red]Error:[/bold red] Invalid SIEM format '{format_type}'. Supported: ECS, SPLUNK_HEC, SENTINEL_CEF, SYSLOG_RFC5424"
        )
        raise typer.Exit(code=1) from None

    sample_finding = WebFinding(
        id="FINDING-SAMPLE-01",
        title="[CRITICAL] Unauthenticated Remote Code Execution in Web App",
        severity=RiskSeverity.CRITICAL,
        category="RCE",
        url="https://target.corp/api/v1/exec",
        endpoint="/api/v1/exec",
        description="Command injection parameter vulnerable to remote command execution.",
        remediation="Apply input sanitization and restrict shell execution.",
        cve_id="CVE-2024-6387",
    )

    formatted: dict[str, Any] | str
    if s_format == SiemFormat.ECS:
        formatted = SiemStreamer.format_ecs(sample_finding)
    elif s_format == SiemFormat.SPLUNK_HEC:
        formatted = SiemStreamer.format_splunk_hec(sample_finding)
    elif s_format == SiemFormat.SENTINEL_CEF:
        formatted = SiemStreamer.format_sentinel_cef(sample_finding)
    elif s_format == SiemFormat.SYSLOG_RFC5424:
        formatted = SiemStreamer.format_syslog_rfc5424(sample_finding)
    else:
        formatted = SiemStreamer.format_webhook_generic(sample_finding)

    console.print(f"[bold cyan]Serialized Event Payload ({s_format.value}):[/bold cyan]")
    if isinstance(formatted, dict):
        import json

        console.print(json.dumps(formatted, indent=2))
    else:
        console.print(str(formatted))

    log = asyncio.run(
        SiemStreamer.stream_event(
            payload=formatted,
            endpoint=endpoint,
            format_type=s_format,
            dry_run=True,
        )
    )
    console.print(
        f"\n[bold green]✓[/bold green] SIEM Event Stream Status: [bold cyan]{log.status}[/bold cyan] -> {log.destination_endpoint}\n"
    )


@app.command("eval")
def eval_command(
    target: Annotated[
        str,
        typer.Option("--target", "-t", help="Target domain for SOAR demonstration"),
    ] = "enterprise.corp",
) -> None:
    """Run master SpecterSOAR demonstration assessment."""
    print_banner()
    console.print(f"[bold cyan]Launching SpecterSOAR Orchestration for '{target}'...[/bold cyan]")
    report = SpecterSoarEngine.generate_demo_report(target=target)

    console.print(
        Panel(
            f"[bold white]Target:[/bold white] {report.target}\n"
            f"[bold white]SIEM Events Formatted & Streamed:[/bold white] {report.siem_events_generated}\n"
            f"[bold white]Automated Containment Playbooks Executed:[/bold white] {len(report.executed_playbooks)}\n"
            f"[bold white]D3FEND Countermeasure Coverage Score:[/bold white] {report.d3fend_matrix.coverage_score if report.d3fend_matrix else 0.0}%\n"
            f"[bold white]Purple Team Detection Coverage:[/bold white] {report.purple_team_report.overall_detection_coverage_percent if report.purple_team_report else 0.0}%\n"
            f"[bold white]Purple Team Response Efficiency:[/bold white] {report.purple_team_report.overall_response_efficiency_percent if report.purple_team_report else 0.0}%\n"
            f"[bold white]MTTD:[/bold white] {report.purple_team_report.average_mttd_seconds if report.purple_team_report else 0.0}s | "
            f"[bold white]MTTR:[/bold white] {report.purple_team_report.average_mttr_seconds if report.purple_team_report else 0.0}s",
            title="[bold magenta]SpecterSOAR Master Assessment Summary[/bold magenta]",
            border_style="cyan",
        )
    )
    console.print(
        f"[bold green]✓[/bold green] Generated {len(report.to_web_findings())} elevated SOC defensive findings.\n"
    )
