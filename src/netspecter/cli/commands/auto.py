"""
NetSpecter CLI Command: auto.
Autonomous threat modeling and adaptive security assessment pipeline.
Given only an IP address or hostname, the autonomous brain profiles the target,
deduces running services, and adaptively fires targeted vulnerability probes.
"""

from __future__ import annotations

import asyncio
from typing import Annotated

import typer
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from netspecter.autonomous.models import AutonomousDecision, AutonomousPhase, TargetContext
from netspecter.autonomous.orchestrator import AutonomousOrchestrator
from netspecter.cli.ui import (
    console,
    print_banner,
    print_final_summary,
    print_target_header,
    render_findings_table,
    render_ports_table,
    render_vulnerability_chains_table,
)
from netspecter.core.models import NetSpecterReport, WebFinding
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report


def run_auto_command(
    target: Annotated[
        str,
        typer.Argument(
            help="Target IP address or hostname (e.g. 192.168.1.50, scanme.nmap.org, example.com)"
        ),
    ],
    concurrency: Annotated[
        int, typer.Option("--concurrency", "-c", help="Concurrent socket & HTTP workers")
    ] = 150,
    timeout: Annotated[
        float, typer.Option("--timeout", "-t", help="Network timeout in seconds")
    ] = 3.0,
    no_cloud: Annotated[
        bool, typer.Option("--no-cloud", help="Skip public cloud storage bucket reconnaissance")
    ] = False,
    no_templates: Annotated[
        bool,
        typer.Option("--no-templates", help="Skip targeted Nuclei-style vulnerability templates"),
    ] = False,
    output_html: Annotated[
        str | None, typer.Option("--html", help="Path to save interactive HTML report")
    ] = None,
    output_json: Annotated[
        str | None, typer.Option("--json", help="Path to save JSON report")
    ] = None,
    output_sarif: Annotated[
        str | None, typer.Option("--sarif", help="Path to save GitHub OASIS SARIF report")
    ] = None,
) -> None:
    """
    Autonomous Adaptive Security Assessment.
    Enter an IP or domain; NetSpecter's decision engine automatically maps the attack surface,
    determines technologies, and executes relevant vulnerability audits.
    """
    print_banner()
    print_target_header(target, "Autonomous Threat Modeling Kernel")

    console.print(
        Panel(
            Text.from_markup(
                f"[bold cyan]🧠 Autonomous Decision Engine Activated[/bold cyan]\n"
                f"[dim]Analyzing target input [bold white]{target}[/bold white]. The orchestrator will dynamically profile open daemons, "
                f"unravel TLS certificates, map attack surfaces, and fire targeted exploit templates without manual intervention.[/dim]"
            ),
            border_style="cyan",
            title="[bold yellow]MISSION PROFILE[/bold yellow]",
        )
    )
    console.print()

    decision_log: list[AutonomousDecision] = []

    def _on_decision(d: AutonomousDecision) -> None:
        decision_log.append(d)
        console.print(d.format_cli())

    def _on_phase(phase: AutonomousPhase, desc: str) -> None:
        console.print(
            f"\n[bold bright_white]─── 🚀 Phase: [bold magenta]{phase.value.upper()}[/bold magenta] ───[/bold bright_white]"
        )
        console.print(f"[dim cyan]ℹ {desc}[/dim cyan]")

    def _on_finding(f: WebFinding) -> None:
        sev_color = "red" if f.severity.value in ("CRITICAL", "HIGH") else "yellow"
        console.print(
            f"  [bold {sev_color}]⚡ [VULN IDENTIFIED][/bold {sev_color}] [bold white]{f.title}[/bold white] [dim]({f.endpoint})[/dim]"
        )

    orchestrator = AutonomousOrchestrator(
        on_decision=_on_decision,
        on_phase=_on_phase,
        on_finding=_on_finding,
    )

    async def _run_autonomous() -> tuple[TargetContext, NetSpecterReport]:
        return await orchestrator.execute(
            target=target,
            concurrency=concurrency,
            timeout=timeout,
            active_cloud_audit=not no_cloud,
            active_templates=not no_templates,
        )

    context, report = asyncio.run(_run_autonomous())

    # -------------------------------------------------------------
    # Render Output Telemetry
    # -------------------------------------------------------------
    console.print("\n" + "=" * 80)
    console.print("[bold cyan]📊 AUTONOMOUS RECONNAISSANCE SUMMARY & DECISION AUDIT[/bold cyan]")
    console.print("=" * 80 + "\n")

    # Render Discovered Target Identity Table
    id_table = Table(title="[+] Target Infrastructure Profile", border_style="cyan")
    id_table.add_column("Property", style="bold cyan")
    id_table.add_column("Resolved Value", style="bright_white")

    id_table.add_row("Target IP", context.resolved_ip or target)
    id_table.add_row("PTR Hostname", context.resolved_hostname or "-")
    id_table.add_row("Discovered Domains", ", ".join(context.discovered_domains) or "-")
    id_table.add_row(
        "Detected OS",
        (context.host_finding.os_match if context.host_finding else None) or "Unknown",
    )
    id_table.add_row("Detected WAF", context.detected_waf or "None / Unshielded")
    id_table.add_row(
        "Detected Tech Stack", ", ".join(context.detected_technologies) or "Generic / Undetermined"
    )
    id_table.add_row("Primary Web Service", context.primary_web_url or "-")
    id_table.add_row("Crawled URLs Count", str(len(context.crawled_urls)))
    id_table.add_row("Autonomous Decisions", str(len(context.decisions)))

    cve_findings = [
        f for f in report.all_findings if getattr(f, "cve_id", None) or getattr(f, "cve", None)
    ]
    kev_findings = [f for f in cve_findings if getattr(f, "is_cisa_kev", False)]
    if cve_findings:
        id_table.add_row(
            "Correlated CVEs",
            f"[bold red]{len(cve_findings)}[/bold red] (CISA KEV Actively Exploited: [bold red]{len(kev_findings)}[/bold red])",
        )

    console.print(id_table)
    console.print()

    # Render Port Breakdown
    if context.host_finding:
        render_ports_table(context.host_finding)
        console.print()

    # Render Findings Table
    if report.all_findings:
        render_findings_table(report.all_findings)
        console.print()

    # Render Correlated Attack Chains & Multi-Stage Exploit Paths
    vuln_chains = getattr(report, "vulnerability_chains", [])
    if vuln_chains:
        render_vulnerability_chains_table(vuln_chains)
        console.print()

    print_final_summary(report)

    rem_patches = getattr(report, "remediation_patches", [])
    if rem_patches:
        console.print(
            f"[bold green]✔ Autonomous Remediation: Synthesized {len(rem_patches)} turnkey patch(es) & Ansible playbook in [cyan]./remediations/[/cyan][/bold green]"
        )
        console.print()

    # Export Reports
    if output_html:
        path = export_html_report(report, output_html)
        console.print(
            f"[bold green]✔ Interactive HTML Report saved to: [cyan]{path}[/cyan][/bold green]"
        )

    if output_json:
        path = export_json_report(report, output_json)
        console.print(
            f"[bold green]✔ Machine JSON Report saved to: [cyan]{path}[/cyan][/bold green]"
        )

    if output_sarif:
        path = export_sarif_report(report, output_sarif)
        console.print(
            f"[bold green]✔ GitHub OASIS SARIF Report saved to: [cyan]{path}[/cyan][/bold green]"
        )
