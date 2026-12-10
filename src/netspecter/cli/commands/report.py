"""
NetSpecter CLI Report Command Group.
Provides executive report generation, terminal posture dashboards, and CVSS calculators.
"""

from __future__ import annotations

import json
import webbrowser
from pathlib import Path
from typing import Annotated

import typer
from rich.panel import Panel
from rich.table import Table

from netspecter.cli.ui import console, print_banner
from netspecter.core.models import NetSpecterReport
from netspecter.exploit.chaining import VulnerabilityChainingEngine
from netspecter.reporting.cvss import CvssEngine
from netspecter.reporting.executive import (
    export_executive_report,
    generate_executive_summary_dict,
)

app = typer.Typer(
    name="report",
    help="Enterprise Executive Pentest Reporting & CVSS Analytics Suite.",
    no_args_is_help=True,
)


def _load_report(input_path: Path) -> NetSpecterReport:
    """Loads and deserializes a NetSpecter report from a JSON file."""
    if not input_path.exists():
        console.print(f"[bold red]Error:[/bold red] Report file '{input_path}' not found.")
        raise typer.Exit(code=1)

    try:
        content = input_path.read_text(encoding="utf-8")
        data = json.loads(content)
        return NetSpecterReport.model_validate(data)
    except Exception as exc:
        console.print(f"[bold red]Error parsing report JSON:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc


@app.command(
    name="executive",
    help="Generate an enterprise C-Level Executive & Technical Pentest Report (HTML).",
)
def generate_executive(
    input_file: Annotated[
        Path,
        typer.Option(
            "--input",
            "-i",
            help="Path to the completed NetSpecter scan report JSON file.",
            exists=True,
            readable=True,
        ),
    ],
    output_file: Annotated[
        Path,
        typer.Option(
            "--output",
            "-o",
            help="Destination path for the standalone HTML pentest report.",
        ),
    ] = Path("netspecter-executive-report.html"),
    open_browser: Annotated[
        bool,
        typer.Option(
            "--open",
            "-b",
            help="Automatically open the generated report in the default web browser.",
        ),
    ] = False,
) -> None:
    """Generate an enterprise C-Level Executive Pentest Report."""
    print_banner()
    console.print(f"[cyan]Loading scan findings from [bold]{input_file}[/bold]...[/cyan]")

    report = _load_report(input_file)
    if not report.vulnerability_chains:
        report.vulnerability_chains = VulnerabilityChainingEngine.correlate_findings(
            report.all_findings, report=report
        )
    exported_path = export_executive_report(report, output_file)

    summary_dict = generate_executive_summary_dict(report)
    posture_score = summary_dict["posture_score"]
    posture_grade = summary_dict["posture_grade"]
    label = summary_dict["posture_label"]

    grade_style = (
        "bold green"
        if posture_score >= 80
        else ("bold yellow" if posture_score >= 60 else "bold red")
    )

    console.print(
        Panel.fit(
            f"[bold white]Executive Pentest Report Generated Successfully[/bold white]\n\n"
            f"Target: [bold cyan]{report.target}[/bold cyan]\n"
            f"Security Posture: [{grade_style}]{posture_score}/100 (Grade {posture_grade} - {label})[/{grade_style}]\n"
            f"Estimated Loss Exposure: [bold red]{summary_dict['financial_risk_usd']}[/bold red]\n"
            f"HTML Report: [bold green]{exported_path}[/bold green]",
            title="[bold cyan]NetSpecter Reporting[/bold cyan]",
            border_style="cyan",
        )
    )

    if open_browser:
        console.print("[dim]Opening report in default browser...[/dim]")
        webbrowser.open(f"file://{Path(exported_path).resolve()}")


@app.command(
    name="summary", help="Display an executive risk posture scorecard directly in the terminal."
)
def terminal_summary(
    input_file: Annotated[
        Path,
        typer.Option(
            "--input",
            "-i",
            help="Path to the completed NetSpecter scan report JSON file.",
            exists=True,
            readable=True,
        ),
    ],
) -> None:
    """Display an executive risk scorecard in terminal."""
    print_banner()
    report = _load_report(input_file)
    summary_dict = generate_executive_summary_dict(report)

    score = summary_dict["posture_score"]
    grade = summary_dict["posture_grade"]
    label = summary_dict["posture_label"]
    counts = summary_dict["summary_counts"]

    # Table 1: KPI Posture
    kpi_table = Table(title="Executive Posture & Financial Risk Summary", border_style="cyan")
    kpi_table.add_column("Metric", style="bold white")
    kpi_table.add_column("Evaluation", style="cyan")

    grade_color = "green" if score >= 80 else ("yellow" if score >= 60 else "red")
    kpi_table.add_row("Target Asset", str(report.target))
    kpi_table.add_row("Security Posture Score", f"[{grade_color}]{score}/100[/{grade_color}]")
    kpi_table.add_row("Executive Grade", f"[{grade_color}]{grade} ({label})[/{grade_color}]")
    kpi_table.add_row(
        "Estimated Breach Liability", f"[bold red]{summary_dict['financial_risk_usd']}[/bold red]"
    )
    kpi_table.add_row(
        "Finding Distribution",
        f"[red]Critical: {counts['critical']}[/red] | [dark_orange]High: {counts['high']}[/dark_orange] | "
        f"[yellow]Medium: {counts['medium']}[/yellow] | [green]Low: {counts['low']}[/green]",
    )
    console.print(kpi_table)

    # Table 2: Remediation Roadmap
    roadmap = summary_dict.get("remediation_roadmap", [])
    if roadmap:
        road_table = Table(title="Prioritized Remediation Roadmap & SLAs", border_style="yellow")
        road_table.add_column("SLA", style="bold yellow")
        road_table.add_column("Finding", style="white")
        road_table.add_column("Severity / CVSS", style="bold")
        road_table.add_column("Owner", style="cyan")
        road_table.add_column("Action Directive", style="dim")

        for item in roadmap[:8]:
            sev = item["severity"]
            sev_style = (
                "red"
                if sev == "CRITICAL"
                else (
                    "dark_orange" if sev == "HIGH" else ("yellow" if sev == "MEDIUM" else "green")
                )
            )
            road_table.add_row(
                f"{item['sla_days']} Days",
                item["title"][:40],
                f"[{sev_style}]{sev} ({item['cvss_score']})[/{sev_style}]",
                item["owner"],
                item["action"][:50] + "...",
            )
        console.print(road_table)


@app.command(name="cvss", help="Calculate CVSS v3.1 base score and subscores from a vector string.")
def calculate_cvss(
    vector: Annotated[
        str,
        typer.Argument(
            help="CVSS v3.1 vector string (e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H)",
        ),
    ],
) -> None:
    """Calculate CVSS v3.1 vector in terminal."""
    try:
        metrics = CvssEngine.parse_vector(vector)
    except Exception as exc:
        console.print(f"[bold red]Error parsing CVSS vector:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    table = Table(title="CVSS v3.1 Base Metrics & Scoring Analysis", border_style="cyan")
    table.add_column("Metric Field", style="bold white")
    table.add_column("Vector Value", style="cyan")
    table.add_column("Weight / Result", style="bold green")

    table.add_row("Vector String", metrics.vector_string, "-")
    table.add_row("Attack Vector (AV)", metrics.av.label, f"{metrics.av.weight}")
    table.add_row("Attack Complexity (AC)", metrics.ac.label, f"{metrics.ac.weight}")
    table.add_row(
        "Privileges Required (PR)",
        metrics.pr.label,
        f"{metrics.pr.weight(metrics.scope.value == 'C')}",
    )
    table.add_row("User Interaction (UI)", metrics.ui.label, f"{metrics.ui.weight}")
    table.add_row("Scope (S)", metrics.scope.label, "-")
    table.add_row("Confidentiality (C)", metrics.conf.label, f"{metrics.conf.weight}")
    table.add_row("Integrity (I)", metrics.integ.label, f"{metrics.integ.weight}")
    table.add_row("Availability (A)", metrics.avail.label, f"{metrics.avail.weight}")
    table.add_row("---", "---", "---")
    table.add_row("Impact Sub-Score (ISS)", f"{metrics.iss:.3f}", "-")
    table.add_row("Impact Score", f"{metrics.impact_score}", "-")
    table.add_row("Exploitability Score", f"{metrics.exploitability_score}", "-")

    sev_style = (
        "bold red"
        if metrics.severity.value in ["HIGH", "CRITICAL"]
        else ("bold yellow" if metrics.severity.value == "MEDIUM" else "bold green")
    )
    table.add_row(
        "CVSS Base Score",
        f"[{sev_style}]{metrics.base_score}[/{sev_style}]",
        f"[{sev_style}]{metrics.severity.value}[/{sev_style}]",
    )

    console.print(table)


@app.command(
    name="diagnose",
    help="Display 5-dimension deep diagnostic RCA, attack simulation, and code patches in terminal.",
)
def diagnose_findings(
    input_file: Annotated[
        Path,
        typer.Option(
            "--input",
            "-i",
            help="Path to the completed NetSpecter scan report JSON file.",
            exists=True,
            readable=True,
        ),
    ],
    finding_id: Annotated[
        str | None,
        typer.Option(
            "--id",
            help="Filter and display deep diagnostics for a specific finding ID or title snippet.",
        ),
    ] = None,
) -> None:
    """Displays 5-dimension deep diagnostic breakdown and code patches for report findings."""
    print_banner()
    report = _load_report(input_file)
    findings = report.all_findings

    if finding_id:
        target_f = [
            f for f in findings if f.id == finding_id or (finding_id.lower() in f.title.lower())
        ]
        if not target_f:
            console.print(
                f"[bold red]Error:[/bold red] Finding '{finding_id}' not found in report."
            )
            raise typer.Exit(code=1)
        findings = target_f

    if not findings:
        console.print("[yellow]No security findings registered in report.[/yellow]")
        return

    console.print(
        f"[bold cyan]🔍 NetSpecter 5-Dimension Deep Security Diagnostics ({len(findings)} Findings)[/bold cyan]\n"
    )

    for idx, f in enumerate(findings, 1):
        diag = f.get_deep_analysis()
        comp = diag.affected_component
        rc = diag.root_cause
        att = diag.attack_simulation
        rem = diag.remediation_playbook

        sev_str = f.severity.value
        sev_color = (
            "red"
            if sev_str in ["CRITICAL", "HIGH"]
            else ("yellow" if sev_str == "MEDIUM" else "green")
        )

        content = []
        content.append(
            f"[bold {sev_color}]● Severity:[/] [{sev_color}]{sev_str}[/{sev_color}] | [bold white]Category:[/] {f.category or 'General'}"
        )
        content.append(
            f"[bold cyan]📍 Architecture Location:[/] [white]{comp.location_display}[/] ([yellow]{comp.layer.value}[/])"
        )
        content.append(f"[bold cyan]🎯 Parameter Role:[/] [dim]{comp.parameter_role}[/]\n")

        content.append("[bold yellow]🔬 Root Cause Analysis (RCA):[/]")
        content.append(f"  [bold]{rc.flaw_title}[/]")
        content.append(f"  {rc.flaw_summary}")
        content.append(f"  [dim]Mechanism: {rc.underlying_mechanism}[/]\n")

        if rc.vulnerable_code_snippet:
            content.append("[bold red]⚠️ Vulnerable Code Pattern:[/] [dim](Why defenses failed)[/]")
            content.append(f"[red]{rc.vulnerable_code_snippet}[/]\n")

        content.append("[bold magenta]⚡ Reproducible Attack Simulation (cURL):[/]")
        content.append(f"[cyan]{att.reproducible_curl}[/]\n")

        if rem.code_patches:
            first_patch = next(iter(rem.code_patches.values()))
            content.append(
                f"[bold green]🛠️ Certified Safe Code Patch ({first_patch.framework_title}):[/]"
            )
            content.append(f"[green]{first_patch.secure_code}[/]\n")

        if rem.verification_checklist:
            content.append("[bold white]✅ Verification Checklist:[/]")
            for check in rem.verification_checklist:
                content.append(f"  [green]✓[/green] {check}")

        panel = Panel(
            "\n".join(content),
            title=f"[bold {sev_color}]#{idx} - {f.title}[/]",
            border_style=sev_color,
            expand=False,
        )
        console.print(panel)
        console.print()
