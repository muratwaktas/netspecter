"""
NetSpecter CLI Commands for Software Supply Chain & CI/CD Security.
Executes automated pipeline audits, detects PwnRequest and dependency confusion risks,
and synthesizes hardened GitHub Actions workflows and scoped registry configs.
"""

from __future__ import annotations

from pathlib import Path

import typer
from rich.panel import Panel
from rich.table import Table

from netspecter.cli.ui import console, print_banner
from netspecter.core.models import RiskSeverity
from netspecter.supplychain.engine import SupplyChainEngine
from netspecter.supplychain.workflow_auditor import WorkflowAuditor

supplychain_app = typer.Typer(
    name="supplychain",
    help="Audit CI/CD workflows, OIDC cloud federation, and package dependency confusion.",
    no_args_is_help=True,
)


@supplychain_app.command("audit")
def audit_repository_cmd(
    target_path: str = typer.Argument(
        ".",
        help="Path to repository or directory containing workflows and package manifests.",
    ),
    generate_remediations: bool = typer.Option(
        True,
        "--remediate/--no-remediate",
        help="Automatically generate hardened workflow and registry configs.",
    ),
) -> None:
    """Audit an entire repository for CI/CD pipeline and software supply chain vulnerabilities."""
    print_banner()
    console.print(
        f"[bold cyan]🔍 Scanning Software Supply Chain & CI/CD Pipelines at:[/bold cyan] {target_path}\n"
    )

    report = SupplyChainEngine.audit_repository(target_path)

    # Summary Panel
    sev_summary = (
        f"[red]Critical: {report.critical_count}[/red] | "
        f"[orange3]High: {report.high_count}[/orange3] | "
        f"[yellow]Medium: {report.medium_count}[/yellow] | "
        f"[blue]Low: {report.low_count}[/blue]"
    )
    console.print(
        Panel(
            f"Workflows Scanned: [bold]{report.total_workflows_scanned}[/bold] | "
            f"Manifests Scanned: [bold]{report.total_manifests_scanned}[/bold] | "
            f"Total Findings: [bold]{len(report.findings)}[/bold]\n"
            f"Severity Breakdown: {sev_summary}",
            title="[bold green]Supply Chain Audit Summary[/bold green]",
            border_style="green",
        )
    )

    if not report.findings:
        console.print(
            "[bold green]✔ No critical CI/CD or supply chain vulnerabilities identified.[/bold green]\n"
        )
        return

    # Findings Table
    table = Table(
        title="Identified Supply Chain Vulnerabilities",
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("Severity", style="bold", width=12)
    table.add_column("Type / Title", width=42)
    table.add_column("File / Component", width=30)
    table.add_column("Remediation", width=40)

    for f in report.findings:
        sev_color = (
            "red"
            if f.severity == RiskSeverity.CRITICAL
            else "orange3"
            if f.severity == RiskSeverity.HIGH
            else "yellow"
        )
        table.add_row(
            f"[{sev_color}]{f.severity.value}[/{sev_color}]",
            f.title,
            f.file_path + (f":{f.line_number}" if f.line_number else ""),
            f.remediation[:80] + "...",
        )

    console.print(table)
    console.print()

    # Remediations section
    if generate_remediations and report.remediations_generated:
        console.print("[bold cyan]🛠 Synthesized DevSecOps Remediation Configs:[/bold cyan]")
        for fname, config_content in report.remediations_generated.items():
            console.print(
                Panel(
                    config_content,
                    title=f"[bold yellow]{fname}[/bold yellow]",
                    border_style="yellow",
                )
            )


@supplychain_app.command("scan-workflow")
def scan_workflow_cmd(
    workflow_path: str = typer.Argument(..., help="Path to GitHub Actions workflow YAML file."),
) -> None:
    """Analyze a specific GitHub Actions workflow for PwnRequest, script injection, and token risks."""
    print_banner()
    console.print(f"[bold cyan]🔍 Auditing Workflow File:[/bold cyan] {workflow_path}\n")

    path = Path(workflow_path)
    if not path.is_file():
        console.print(f"[bold red]Error: Workflow file '{workflow_path}' not found.[/bold red]")
        raise typer.Exit(code=1)

    analysis = WorkflowAuditor.audit_file(path)
    console.print(
        f"Workflow: [bold]{analysis.workflow_name}[/bold] | Triggers: {', '.join(analysis.triggers)}"
    )
    console.print(
        f"PwnRequest Detected: [bold red]{analysis.has_pwn_request}[/bold red] | Script Injection: [bold red]{analysis.has_script_injection}[/bold red]"
    )
    console.print(
        f"Unpinned Actions: [bold yellow]{analysis.unpinned_actions_count}[/bold yellow] | OIDC Used: {analysis.has_oidc_usage}\n"
    )

    if analysis.findings:
        table = Table(
            title="Workflow Security Findings", show_header=True, header_style="bold cyan"
        )
        table.add_column("Severity", width=12)
        table.add_column("Finding", width=45)
        table.add_column("Target Line", width=15)

        for f in analysis.findings:
            sev_color = (
                "red"
                if f.severity == RiskSeverity.CRITICAL
                else "orange3"
                if f.severity == RiskSeverity.HIGH
                else "yellow"
            )
            table.add_row(
                f"[{sev_color}]{f.severity.value}[/{sev_color}]",
                f.title,
                f"Line {f.line_number}" if f.line_number else "Global",
            )
        console.print(table)
    else:
        console.print("[bold green]✔ Workflow adheres to security best practices.[/bold green]")


@supplychain_app.command("harden")
def harden_workflow_cmd(
    workflow_path: str = typer.Argument(..., help="Path to workflow file to harden."),
    output_path: str | None = typer.Option(
        None, "--output", "-o", help="Optional output destination file."
    ),
) -> None:
    """Automatically harden a GitHub Actions workflow with SHA pinning and safe expressions."""
    print_banner()
    path = Path(workflow_path)
    if not path.is_file():
        console.print(f"[bold red]Error: File '{workflow_path}' not found.[/bold red]")
        raise typer.Exit(code=1)

    content = path.read_text(encoding="utf-8")
    hardened = SupplyChainEngine.generate_hardened_workflow(content)

    if output_path:
        out = Path(output_path)
        out.write_text(hardened, encoding="utf-8")
        console.print(f"[bold green]✔ Hardened workflow written to: {out}[/bold green]")
    else:
        console.print(
            Panel(
                hardened,
                title=f"[bold green]Hardened {path.name}[/bold green]",
                border_style="green",
            )
        )
