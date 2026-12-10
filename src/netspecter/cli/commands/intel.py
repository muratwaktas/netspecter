"""
NetSpecter CLI Commands: Threat Intelligence, Brand Protection & Dark Web Breach Suite.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Annotated

import typer

from netspecter.cli.ui import (
    console,
    render_breach_table,
    render_ransomware_table,
    render_typosquat_table,
)
from netspecter.intel.breach import BreachIntelligenceEngine
from netspecter.intel.models import TyposquatReport
from netspecter.intel.ransomware import RANSOMWARE_CAMPAIGNS, RansomwareThreatEngine
from netspecter.intel.typosquat import TyposquatEngine

intel_app = typer.Typer(
    name="intel",
    help="Threat Intelligence, Brand Protection (Typosquatting) & Dark Web Breach suite.",
    no_args_is_help=True,
)


@intel_app.command(name="typosquat")
def typosquat_command(
    target: Annotated[
        str, typer.Argument(help="Domain name to audit (e.g. corp.com or github.com)")
    ],
    max_candidates: Annotated[
        int, typer.Option("--max", "-n", help="Maximum permutations to evaluate")
    ] = 50,
    concurrency: Annotated[
        int, typer.Option("--concurrency", "-c", help="Concurrent DNS resolution workers")
    ] = 20,
    json_output: Annotated[bool, typer.Option("--json", help="Output raw JSON format")] = False,
) -> None:
    """Detect typosquatting, homoglyph phishing clones, and brand impersonation."""
    with console.status(
        f"[bold cyan]Synthesizing permutations and resolving DNS for {target}...[/bold cyan]"
    ):
        engine = TyposquatEngine(concurrency=concurrency, timeout=3.0)
        report: TyposquatReport = asyncio.run(
            engine.audit_domain(target, max_candidates=max_candidates)
        )

    if json_output:
        console.print_json(report.model_dump_json(indent=2))
    else:
        render_typosquat_table(report)


@intel_app.command(name="breach")
def breach_command(
    query: Annotated[
        str, typer.Argument(help="Email address or domain to search for historical breach exposure")
    ],
    password: Annotated[
        str | None,
        typer.Option(
            "--password", "-p", help="Check password leak using zero-knowledge k-anonymity"
        ),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Output raw JSON format")] = False,
) -> None:
    """Investigate dark web breaches and verify credentials with zero-knowledge K-Anonymity."""
    engine = BreachIntelligenceEngine()

    if password:
        with console.status(
            "[bold magenta]Validating password via zero-knowledge SHA-1 k-anonymity...[/bold magenta]"
        ):
            k_res = asyncio.run(engine.verify_password_k_anonymity(password))

        if json_output:
            console.print_json(k_res.model_dump_json(indent=2))
        else:
            if k_res.is_pwned:
                console.print(
                    f"\n[bold red][ALERT: COMPROMISED CREDENTIAL][/bold red] "
                    f"Password has been leaked [bold red]{k_res.leak_count:,}[/bold red] times in verified data dumps! "
                    f"(SHA-1 Prefix: [cyan]{k_res.sha1_prefix}[/cyan], Severity: [bold red]{k_res.risk_severity}[/bold red])"
                )
            else:
                console.print(
                    f"\n[bold green][VERIFIED SAFE][/bold green] "
                    f"Password prefix [cyan]{k_res.sha1_prefix}[/cyan] has 0 known occurrences in public breach repositories."
                )
        return

    with console.status(
        f"[bold magenta]Searching historical compromise datasets for {query}...[/bold magenta]"
    ):
        result = engine.search_breaches(query)

    if json_output:
        console.print_json(result.model_dump_json(indent=2))
    else:
        render_breach_table(result)


@intel_app.command(name="ransomware")
def ransomware_command(
    target: Annotated[str, typer.Argument(help="Target name or domain identifier")] = "Target Host",
    cves: Annotated[
        list[str] | None,
        typer.Option("--cve", help="Specific CVE IDs to evaluate (e.g. CVE-2023-4966)"),
    ] = None,
    from_report: Annotated[
        Path | None, typer.Option("--from-report", "-f", help="Path to NetSpecter JSON scan report")
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Output raw JSON format")] = False,
) -> None:
    """Correlate detected vulnerabilities directly to active global Ransomware Cartels."""
    detected_cves: list[str] = list(cves or [])

    if from_report and from_report.exists():
        try:
            with open(from_report, encoding="utf-8") as f:
                data = json.load(f)
                findings = data.get("findings", [])
                for item in findings:
                    cve = item.get("cve_id")
                    if cve and cve not in detected_cves:
                        detected_cves.append(cve)
        except Exception as e:
            console.print(f"[bold red]Failed to parse report {from_report}: {e}[/bold red]")
            raise typer.Exit(code=1) from None

    if not detected_cves:
        console.print(
            "[yellow]Notice: No CVE IDs specified via --cve or found in --from-report. "
            "Correlating against baseline perimeter threat matrix.[/yellow]"
        )

    engine = RansomwareThreatEngine()
    correlation = engine.correlate_target_cves(
        target=target,
        detected_cve_ids=detected_cves,
    )

    if json_output:
        console.print_json(correlation.model_dump_json(indent=2))
    else:
        render_ransomware_table(correlation)


@intel_app.command(name="actors")
def list_actors_command(
    json_output: Annotated[bool, typer.Option("--json", help="Output raw JSON format")] = False,
) -> None:
    """Display all tracked global Ransomware Cartels and their weaponized exploit weapons."""
    if json_output:
        data = [c.model_dump() for c in RANSOMWARE_CAMPAIGNS]
        console.print_json(json.dumps(data, indent=2))
    else:
        from rich.table import Table

        table = Table(
            title="Global Threat Actor & Ransomware Cartel Matrix",
            border_style="red",
            header_style="bold red",
        )
        table.add_column("Cartel / Syndicate", style="bold white")
        table.add_column("Origin", style="dim")
        table.add_column("Key Weaponized CVEs", style="bold red")
        table.add_column("Targeted Industries", style="cyan")
        table.add_column("Extortion Model", style="yellow")

        for c in RANSOMWARE_CAMPAIGNS:
            table.add_row(
                c.actor_name,
                c.origin_region or "Global",
                ", ".join(c.weaponized_cves),
                ", ".join(c.target_sectors[:3]),
                ", ".join(c.extortion_tactics[:1]),
            )
        console.print()
        console.print(table)
