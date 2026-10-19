"""
NetSpecter CLI Active Directory Attack Graph & Escalation Command.
Audits Windows domain ACLs, identifies Kerberoast/AS-REP roasting candidates,
calculates shortest paths to Domain Admin, and exports BloodHound-compatible datasets.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.panel import Panel
from rich.table import Table

from netspecter.audit.network.ad.auditor import ActiveDirectoryAuditor
from netspecter.audit.network.ad.bloodhound_exporter import BloodHoundExporter
from netspecter.audit.network.ad.collector import ADDataCollector
from netspecter.audit.network.ad.graph_engine import ADAttackGraph
from netspecter.cli.ui import console, print_banner

ad_app = typer.Typer(
    name="ad",
    help="Active Directory Attack Graph, DACL Abuse, and Privilege Escalation Engine.",
    no_args_is_help=True,
)


@ad_app.command(name="audit-mock")
def audit_mock_domain(
    export_bloodhound: Annotated[
        Path | None,
        typer.Option("--export-bloodhound", "-o", help="Path to export BloodHound ZIP bundle"),
    ] = None,
) -> None:
    """Runs full audit workflow against the realistic enterprise simulation (NORTHWIND.CORP)."""
    print_banner()
    console.print(
        Panel(
            "[bold cyan]Active Directory Security & Attack Graph Engine[/bold cyan]\n"
            "[dim]Simulating Enterprise Domain Audit: NORTHWIND.CORP (Multi-Tier AD Topology)[/dim]",
            border_style="cyan",
        )
    )

    with console.status(
        "[bold green]Building Attack Graph & Calculating Shortest Paths...[/bold green]"
    ):
        graph, report = ActiveDirectoryAuditor.audit_mock_domain()

    # Overview Metrics Table
    summary_table = Table(title="Domain Overview & Primitive Inventory", border_style="cyan")
    summary_table.add_column("Metric", style="bold")
    summary_table.add_column("Value", style="yellow")
    summary_table.add_row("Domain Name", report.domain_name)
    summary_table.add_row("Domain SID", report.domain_sid)
    summary_table.add_row("Total Users", str(report.total_users))
    summary_table.add_row("Total Groups", str(report.total_groups))
    summary_table.add_row("Total Computers", str(report.total_computers))
    summary_table.add_row("High-Value Targets (HVTs)", str(report.high_value_targets_count))
    summary_table.add_row(
        "Kerberoastable Accounts", ", ".join(report.kerberoastable_accounts) or "None"
    )
    summary_table.add_row(
        "AS-REP Roastable Accounts", ", ".join(report.asrep_roastable_accounts) or "None"
    )
    summary_table.add_row(
        "Unconstrained Delegations", ", ".join(report.unconstrained_delegations) or "None"
    )
    summary_table.add_row("Vulnerable DACL Abuse Edges", str(report.weak_dacl_count))
    console.print(summary_table)

    # Attack Paths Table
    if report.attack_paths:
        path_table = Table(
            title=f"Discovered Attack Paths to Domain Admins ({len(report.attack_paths)} paths)",
            border_style="red",
        )
        path_table.add_column("#", style="dim", width=4)
        path_table.add_column("Starting Principal", style="bold cyan")
        path_table.add_column("Target (Crown Jewel)", style="bold red")
        path_table.add_column("Hops", justify="center")
        path_table.add_column("Risk", justify="center", style="bold yellow")
        path_table.add_column("Exploitation Chain", style="magenta")

        for idx, p in enumerate(report.attack_paths, start=1):
            chain_str = " ➔ ".join(
                f"[bold]{s.from_name}[/bold] --({s.edge_type.value})--> [bold]{s.to_name}[/bold]"
                for s in p.steps
            )
            path_table.add_row(
                str(idx),
                p.source_name,
                p.target_name,
                str(p.hop_count),
                f"{p.risk_score}/10",
                chain_str,
            )
        console.print(path_table)

    # Choke Points Table
    if report.choke_points:
        cp_table = Table(
            title="Remediation Choke Points (High-Leverage Defensive Fixes)", border_style="green"
        )
        cp_table.add_column("Object Name", style="bold white")
        cp_table.add_column("Type", style="cyan")
        cp_table.add_column("Paths Broken", justify="center", style="bold green")
        cp_table.add_column("Impact Score", justify="center", style="bold yellow")
        cp_table.add_column("Recommended Action", style="dim")

        for cp in report.choke_points:
            cp_table.add_row(
                cp.node_name,
                cp.node_type.value,
                str(cp.paths_intersected),
                f"{cp.impact_score}/10",
                cp.recommendation,
            )
        console.print(cp_table)

    # Export BloodHound if requested
    if export_bloodhound:
        out_path = BloodHoundExporter.save_zip(graph, export_bloodhound)
        console.print(
            f"[bold green]✓[/bold green] BloodHound ZIP bundle exported to: [bold cyan]{out_path}[/bold cyan]"
        )


@ad_app.command(name="ingest-sharphound")
def ingest_sharphound(
    zip_path: Annotated[Path, typer.Argument(help="Path to SharpHound ZIP file")],
    export_bloodhound: Annotated[
        Path | None,
        typer.Option("--export-bloodhound", "-o", help="Export sanitized BloodHound bundle"),
    ] = None,
) -> None:
    """Ingests a SharpHound ZIP export and analyzes attack paths to Domain Admins."""
    print_banner()
    if not zip_path.is_file():
        console.print(f"[bold red]Error:[/bold red] File not found: {zip_path}")
        raise typer.Exit(1)

    graph = ADAttackGraph()
    with console.status(
        "[bold green]Ingesting SharpHound data and constructing attack graph...[/bold green]"
    ):
        count = ADDataCollector.ingest_sharphound_zip(zip_path, graph)

    console.print(
        f"[bold green]✓[/bold green] Ingested {count} datasets into graph. Total nodes: {len(graph.nodes)}"
    )
    auditor = ActiveDirectoryAuditor(graph)
    report = auditor.audit_graph()
    console.print(
        f"[bold green]✓[/bold green] Discovered {len(report.attack_paths)} attack paths to High-Value Targets."
    )
