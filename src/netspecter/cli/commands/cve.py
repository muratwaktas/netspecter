"""
NetSpecter CLI Command: cve.
Threat Intelligence, CPE 2.3 normalization, CISA KEV active exploitation catalog,
EPSS weaponization scoring, and offline-capable CVE evaluation.
"""

from __future__ import annotations

import asyncio
import json
from typing import Annotated

import typer
from rich import box
from rich.panel import Panel
from rich.table import Table

from netspecter.cli.ui import console, print_banner
from netspecter.core.models import RiskSeverity
from netspecter.cve.database import CveDatabase
from netspecter.cve.feed_sync import FeedSyncEngine

app = typer.Typer(
    name="cve",
    help="Threat intelligence, CVE lookup, CISA KEV correlation, and EPSS weaponization queries.",
    no_args_is_help=True,
)


@app.command("stats")
def stats_command() -> None:
    """Displays threat intelligence catalog coverage and weaponization metrics."""
    print_banner()
    db = CveDatabase.get_instance()
    stats = db.get_stats()

    table = Table(
        title="NetSpecter Threat Intelligence & CVE Catalog",
        box=box.ROUNDED,
        header_style="bold cyan",
    )
    table.add_column("Metric", style="bold white", width=36)
    table.add_column("Value", style="bold green", justify="right", width=18)

    table.add_row("Total Curated CVEs Tracked", str(stats.total_cves))
    table.add_row(
        "CISA KEV Actively Exploited in the Wild",
        f"[bold red]{stats.cisa_kev_count}[/bold red]",
    )
    table.add_row(
        "High EPSS Score (>=10% Weaponization)",
        f"[bold yellow]{stats.high_epss_count}[/bold yellow]",
    )
    table.add_row(
        "Critical Severity CVEs (CVSS 9.0 - 10.0)",
        f"[bold red]{stats.critical_severity_count}[/bold red]",
    )
    table.add_row(
        "High Severity CVEs (CVSS 7.0 - 8.9)",
        f"[bold orange3]{stats.high_severity_count}[/bold orange3]",
    )
    table.add_row("Software Vendors Covered", str(stats.vendors_covered))
    table.add_row("Target Products / Daemons Covered", str(stats.products_covered))
    table.add_row("Catalog Synchronization Status", stats.last_synced or "Active")

    console.print(table)


@app.command("search")
def search_command(
    query: Annotated[
        str | None,
        typer.Argument(
            help="Search keyword across CVE IDs, titles, descriptions, vendors or products"
        ),
    ] = None,
    min_cvss: Annotated[
        float,
        typer.Option(
            "--min-cvss", "-s", help="Minimum CVSS v3.1 base score (0.0 to 10.0)", min=0.0, max=10.0
        ),
    ] = 0.0,
    cisa_kev_only: Annotated[
        bool,
        typer.Option(
            "--cisa-kev", "-k", help="Filter strictly for CISA KEV actively exploited CVEs"
        ),
    ] = False,
    vendor: Annotated[
        str | None,
        typer.Option(
            "--vendor", "-v", help="Filter by vendor key (e.g. nginx, apache, oracle, microsoft)"
        ),
    ] = None,
    product: Annotated[
        str | None,
        typer.Option(
            "--product", "-p", help="Filter by product key (e.g. openssh, tomcat, php, iis)"
        ),
    ] = None,
    limit: Annotated[
        int,
        typer.Option("--limit", "-l", help="Maximum records to display", min=1, max=200),
    ] = 25,
    output_json: Annotated[
        bool,
        typer.Option("--json", "-j", help="Output raw JSON results for piping"),
    ] = False,
) -> None:
    """Searches the threat intelligence catalog for vulnerabilities matching criteria."""
    db = CveDatabase.get_instance()
    results = db.search(
        query=query,
        min_cvss=min_cvss,
        cisa_kev_only=cisa_kev_only,
        vendor=vendor,
        product=product,
        limit=limit,
    )

    if output_json:
        data = [r.model_dump() for r in results]
        typer.echo(json.dumps(data, indent=2))
        return

    print_banner()
    title_str = f"CVE Search Results: query='{query or '*'}' (Found: {len(results)})"
    table = Table(title=title_str, box=box.ROUNDED, header_style="bold cyan")
    table.add_column("CVE ID", style="bold white", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("CVSS", justify="center")
    table.add_column("EPSS", justify="right")
    table.add_column("CISA KEV", justify="center")
    table.add_column("Product")
    table.add_column("Vulnerability Title")

    for r in results:
        # Severity styling
        sev_color = (
            "red"
            if r.severity == RiskSeverity.CRITICAL
            else "orange3"
            if r.severity == RiskSeverity.HIGH
            else "yellow"
            if r.severity == RiskSeverity.MEDIUM
            else "blue"
        )
        sev_str = f"[{sev_color}]{r.severity.value.upper()}[/{sev_color}]"

        # KEV indicator
        kev_str = "[bold red]YES[/bold red]" if r.is_cisa_kev else "[dim]No[/dim]"

        # EPSS score
        epss_str = f"{r.epss_score * 100:.1f}%" if r.epss_score > 0 else "[dim]N/A[/dim]"

        table.add_row(
            f"[bold cyan]{r.cve_id}[/bold cyan]",
            sev_str,
            f"{r.cvss_score:.1f}",
            epss_str,
            kev_str,
            f"{r.vendor}/{r.product}",
            r.title[:34] + "..." if len(r.title) > 34 else r.title,
        )

    console.print(table)


@app.command("lookup")
def lookup_command(
    product: Annotated[
        str | None,
        typer.Option(
            "--product", "-p", help="Software product name (e.g. openssh, nginx, tomcat, php)"
        ),
    ] = None,
    version: Annotated[
        str | None,
        typer.Option(
            "--version", "-v", help="Software version string (e.g. 8.5p1, 2.4.49, 1.18.0)"
        ),
    ] = None,
    banner: Annotated[
        str | None,
        typer.Option(
            "--banner", "-b", help="Raw service banner string (e.g. Apache/2.4.49 (Unix) PHP/8.1.0)"
        ),
    ] = None,
    service: Annotated[
        str,
        typer.Option("--service", "-s", help="Service name / protocol (e.g. http, ssh, ftp)"),
    ] = "http",
    target: Annotated[
        str,
        typer.Option("--target", "-t", help="Target IP or hostname for finding context"),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", help="Port number for finding context"),
    ] = 80,
    output_json: Annotated[
        bool,
        typer.Option("--json", "-j", help="Output results as JSON"),
    ] = False,
) -> None:
    """Evaluates a software version or banner against the threat intelligence database."""
    if not product and not banner and not version:
        console.print(
            "[bold red]Error:[/bold red] Provide at least --product, --version, or --banner."
        )
        raise typer.Exit(code=1)

    db = CveDatabase.get_instance()
    result = db.evaluate_service(
        target_endpoint=target,
        port=port,
        service_name=service,
        product=product,
        version=version,
        banner=banner,
    )

    if output_json:
        typer.echo(json.dumps(result.model_dump(), indent=2))
        return

    print_banner()

    # Overview panel
    cpe_str = result.cpe or "cpe:2.3:a:unknown:unknown:*:*:*:*:*:*:*:*"
    summary_text = (
        f"[bold white]Detected Product:[/bold white] [cyan]{result.vendor}/{result.product}[/cyan]\n"
        f"[bold white]Normalized Version:[/bold white] [yellow]{result.version}[/yellow]\n"
        f"[bold white]Inferred CPE 2.3:[/bold white] [dim]{cpe_str}[/dim]\n"
        f"[bold white]Matched Vulnerabilities:[/bold white] "
        f"[{'bold red' if result.cves else 'green'}]{len(result.cves)} CVEs[/{'bold red' if result.cves else 'green'}] "
        f"(Max CVSS: {result.max_cvss:.1f}, Top EPSS: {result.highest_epss * 100:.1f}%, CISA KEV: {result.cisa_kev_count})"
    )
    console.print(Panel(summary_text, title="Service Telemetry Evaluation", border_style="cyan"))

    if not result.cves:
        console.print(
            "\n[bold green][✓] No known high-severity CVEs identified for this version constraint.[/bold green]\n"
        )
        return

    # Details table
    table = Table(
        title="Identified Vulnerabilities & Threat Intelligence",
        box=box.ROUNDED,
        header_style="bold red",
    )
    table.add_column("CVE ID", style="bold white", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Constraint")
    table.add_column("EPSS", justify="right")
    table.add_column("CISA KEV", justify="center")
    table.add_column("Fix Version", no_wrap=True)
    table.add_column("Title")

    for cve in result.cves:
        sev_color = "red" if cve.severity == RiskSeverity.CRITICAL else "orange3"
        kev_label = "[bold red]EXPLOITED[/bold red]" if cve.is_cisa_kev else "[dim]No[/dim]"
        epss_label = f"{cve.epss_score * 100:.1f}%" if cve.epss_score > 0 else "[dim]N/A[/dim]"

        table.add_row(
            f"[bold cyan]{cve.cve_id}[/bold cyan]",
            f"[{sev_color}]{cve.severity.value.upper()}[/{sev_color}]",
            cve.version_expression,
            epss_label,
            kev_label,
            f"[green]{cve.fixed_version or 'Vendor Patch'}[/green]",
            cve.title[:34] + "..." if len(cve.title) > 34 else cve.title,
        )

    console.print(table)


@app.command("sync")
def sync_command(
    offline: Annotated[
        bool,
        typer.Option(
            "--offline", help="Use local cached JSON files without performing network HTTP requests"
        ),
    ] = False,
    timeout: Annotated[
        float,
        typer.Option("--timeout", "-t", help="Timeout in seconds for external feed endpoints"),
    ] = 10.0,
) -> None:
    """Synchronizes CISA Known Exploited Vulnerabilities (KEV) and EPSS feeds."""
    print_banner()
    console.print("[cyan][*] Initializing threat intelligence feed synchronization...[/cyan]")
    engine = FeedSyncEngine()
    db = CveDatabase.get_instance()

    with console.status(
        "[bold green]Downloading CISA KEV and EPSS intelligence...", spinner="dots"
    ):
        stats = asyncio.run(engine.sync_all(db=db, offline=offline))

    console.print(
        f"[bold green][✓] Threat feed synchronized successfully![/bold green] Mode: [yellow]{stats.last_synced}[/yellow]"
    )
    console.print(
        f"[white]Active CISA KEV Entries in Catalog:[/white] [bold red]{stats.cisa_kev_count}[/bold red]"
    )
    console.print(
        f"[white]High Weaponization EPSS Candidates:[/white] [bold yellow]{stats.high_epss_count}[/bold yellow]"
    )
