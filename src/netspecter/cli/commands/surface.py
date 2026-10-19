"""NetSpecter CLI Command: surface.

External Attack Surface Management (EASM):
Certificate Transparency discovery, ASN/BGP reconnaissance,
Subdomain Takeover detection, Cyber Attack Graph modeling, and Surface Drift tracking.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Annotated

import typer
from rich.panel import Panel

from netspecter.cli.ui import (
    console,
    print_banner,
    render_asn_summary,
    render_attack_surface_graph_summary,
    render_ct_logs_table,
    render_surface_drift_table,
    render_takeover_findings_table,
)
from netspecter.core.models import NetSpecterReport
from netspecter.surface.asn import AsnLookupEngine
from netspecter.surface.ct_logs import CertificateTransparencyEngine
from netspecter.surface.drift import SurfaceDriftAnalyzer
from netspecter.surface.graph import AttackGraphBuilder
from netspecter.surface.takeover import SubdomainTakeoverDetector

app = typer.Typer(
    name="surface",
    help="External Attack Surface Management (EASM), Graph Modeling & Takeover Scanner.",
    no_args_is_help=True,
)


@app.command(name="discover", help="Discover asset surface via Certificate Transparency & BGP ASN.")
def discover_surface_command(
    domain: Annotated[str, typer.Argument(help="Target apex domain (e.g. example.com)")],
    ct_logs: Annotated[
        bool, typer.Option("--ct/--no-ct", help="Query crt.sh Certificate Transparency logs")
    ] = True,
    asn_lookup: Annotated[
        bool, typer.Option("--asn/--no-asn", help="Resolve ASN & BGP network route")
    ] = True,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Save discovered surface to JSON")
    ] = None,
) -> None:
    """Discovers exposed hostnames via CT logs and resolves organization ASN routing."""
    print_banner()
    console.print(
        f"[bold cyan]🔍 Discovering External Attack Surface for [bold yellow]{domain}[/bold yellow]...[/bold cyan]\n"
    )

    async def _run() -> dict:
        results: dict = {"domain": domain, "ct_records": [], "subdomains": [], "asn": None}

        if ct_logs:
            console.print("[dim]Querying Certificate Transparency (crt.sh)...[/dim]")
            ct_engine = CertificateTransparencyEngine()
            ct_records = await ct_engine.query_domain(domain)
            results["ct_records"] = [r.model_dump() for r in ct_records]
            subs = ct_engine.extract_subdomains(ct_records, domain)
            results["subdomains"] = subs
            render_ct_logs_table(ct_records)
            console.print(
                f"\n[bold green]✔ Discovered {len(subs)} unique subdomains from CT logs.[/bold green]"
            )

        if asn_lookup:
            console.print(f"\n[dim]Resolving ASN and BGP network details for {domain}...[/dim]")
            asn_engine = AsnLookupEngine()
            asn_rec = await asn_engine.lookup(domain)
            if asn_rec:
                results["asn"] = asn_rec.model_dump()
                render_asn_summary(asn_rec)
            else:
                console.print(f"[dim yellow]Could not determine ASN for {domain}.[/dim yellow]")

        return results

    try:
        discovered = asyncio.run(_run())
    except Exception as e:
        console.print(f"[bold red]Discovery error:[/bold red] {e}")
        raise typer.Exit(code=1) from e

    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(discovered, indent=2, default=str), encoding="utf-8")
        console.print(f"\n[bold green]✔ Discovered surface exported to {output}[/bold green]")


@app.command(name="takeover", help="Audit subdomains for dangling cloud CNAMEs & takeovers.")
def takeover_command(
    domains: Annotated[
        list[str], typer.Argument(help="Subdomain(s) to verify for takeover vulnerabilities")
    ],
    concurrency: Annotated[
        int, typer.Option("--concurrency", "-c", help="Concurrent probe tasks")
    ] = 15,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Save takeover findings to JSON")
    ] = None,
) -> None:
    """Verifies DNS CNAME delegations against signatures of over 20 cloud services."""
    print_banner()
    console.print(
        f"[bold cyan]🎯 Scanning [bold yellow]{len(domains)}[/bold yellow] domain(s) for Subdomain Takeovers...[/bold cyan]\n"
    )

    async def _run() -> list:
        detector = SubdomainTakeoverDetector()
        return await detector.scan_domains(domains, concurrency=concurrency)

    try:
        findings = asyncio.run(_run())
    except Exception as e:
        console.print(f"[bold red]Takeover scan error:[/bold red] {e}")
        raise typer.Exit(code=1) from e

    render_takeover_findings_table(findings)

    vuln_count = sum(1 for f in findings if f.status.value == "vulnerable")
    if vuln_count > 0:
        console.print(
            Panel(
                f"[bold red]CRITICAL: {vuln_count} subdomain(s) are actively vulnerable to takeover![/bold red]\n"
                "Adversaries can claim these abandoned cloud resources to host phishing pages or steal session cookies.",
                border_style="red",
            )
        )

    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        dump_data = [f.model_dump() for f in findings]
        output.write_text(json.dumps(dump_data, indent=2, default=str), encoding="utf-8")
        console.print(f"\n[bold green]✔ Findings saved to {output}[/bold green]")


@app.command(
    name="graph", help="Synthesize Cyber Attack Graph & Cytoscape interactive HTML visualizer."
)
def graph_command(
    report_file: Annotated[Path, typer.Argument(help="Path to NetSpecter report JSON file")],
    html: Annotated[
        Path | None, typer.Option("--html", help="Path to write interactive Cytoscape HTML")
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Path to write attack graph JSON")
    ] = None,
) -> None:
    """Models multi-layer cyber topology and critical paths from scan report."""
    print_banner()
    if not report_file.exists():
        console.print(f"[bold red]Report file not found:[/bold red] {report_file}")
        raise typer.Exit(code=1)

    try:
        raw_data = json.loads(report_file.read_text(encoding="utf-8"))
        report = NetSpecterReport.model_validate(raw_data)
    except Exception as e:
        console.print(f"[bold red]Failed to parse NetSpecter report:[/bold red] {e}")
        raise typer.Exit(code=1) from e

    console.print(
        f"[bold cyan]🕸️ Constructing Cyber Attack Graph for [bold yellow]{report.target}[/bold yellow]...[/bold cyan]\n"
    )
    graph = AttackGraphBuilder.from_report(report)
    render_attack_surface_graph_summary(graph)

    if html:
        html.parent.mkdir(parents=True, exist_ok=True)
        html_content = AttackGraphBuilder.render_html(graph)
        html.write_text(html_content, encoding="utf-8")
        console.print(
            f"\n[bold green]✔ Interactive Cyber Attack Graph exported to {html}[/bold green]"
        )

    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(graph.model_dump(), indent=2, default=str), encoding="utf-8")
        console.print(f"[bold green]✔ Graph topology exported to {output}[/bold green]")


@app.command(name="diff", help="Track environmental attack surface drift between scans.")
def diff_command(
    baseline: Annotated[Path, typer.Argument(help="Path to baseline NetSpecter report JSON")],
    current: Annotated[Path, typer.Argument(help="Path to current NetSpecter report JSON")],
    markdown: Annotated[
        Path | None, typer.Option("--markdown", "-m", help="Export markdown diff summary")
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Save drift analysis to JSON")
    ] = None,
) -> None:
    """Compares baseline and current scans to detect asset expansion or risk remediation."""
    print_banner()
    for p in (baseline, current):
        if not p.exists():
            console.print(f"[bold red]Report file not found:[/bold red] {p}")
            raise typer.Exit(code=1)

    try:
        base_rep = NetSpecterReport.model_validate(json.loads(baseline.read_text(encoding="utf-8")))
        curr_rep = NetSpecterReport.model_validate(json.loads(current.read_text(encoding="utf-8")))
    except Exception as e:
        console.print(f"[bold red]Failed to parse reports:[/bold red] {e}")
        raise typer.Exit(code=1) from e

    drift = SurfaceDriftAnalyzer.compare_reports(base_rep, curr_rep)
    render_surface_drift_table(drift)

    if markdown:
        markdown.parent.mkdir(parents=True, exist_ok=True)
        md_text = SurfaceDriftAnalyzer.format_markdown(drift)
        markdown.write_text(md_text, encoding="utf-8")
        console.print(f"\n[bold green]✔ Drift markdown summary exported to {markdown}[/bold green]")

    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(drift.model_dump(), indent=2, default=str), encoding="utf-8")
        console.print(f"[bold green]✔ Drift data saved to {output}[/bold green]")
