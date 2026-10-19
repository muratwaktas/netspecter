"""
NetSpecter CLI Subcommand: bas.
Breach and Attack Simulation (BAS), MITRE ATT&CK Enterprise Matrix navigation,
threat actor playbook emulation, and Sigma defense pack synthesis.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from netspecter.bas.catalog import get_technique
from netspecter.bas.engine import bas_engine
from netspecter.bas.models import DetectionVerdict
from netspecter.bas.profiles import list_profiles
from netspecter.cli.ui import console, print_banner

app = typer.Typer(
    name="bas",
    help="Enterprise Breach and Attack Simulation (BAS) & MITRE ATT&CK Adversary Emulation.",
    no_args_is_help=True,
)


@app.command(name="run", help="Execute an adversary emulation campaign against a target.")
def run_bas_campaign(
    target: Annotated[
        str, typer.Argument(help="Target hostname, IP address, or URL (e.g. 192.168.1.10)")
    ],
    profile: Annotated[
        str,
        typer.Option(
            "--profile",
            "-p",
            help="Adversary profile slug ('apt29', 'fin7', 'sandworm', 'lazarus', 'lockbit3', 'full_spectrum')",
        ),
    ] = "apt29",
    report: Annotated[
        str | None,
        typer.Option(
            "--report",
            "-r",
            help="Optional path to existing NetSpecter report JSON to correlate real perimeter findings",
        ),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run/--no-dry-run",
            help="Execute atomic tests safely in non-destructive dry-run mode",
        ),
    ] = True,
    export_sigma: Annotated[
        str | None,
        typer.Option(
            "--export-sigma",
            help="File path to save the generated consolidated Sigma detection rules (e.g. ./sigma_pack.yml)",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Output full campaign report telemetry as JSON"),
    ] = False,
) -> None:
    """Execute an automated Breach and Attack Simulation campaign."""
    target_findings: list[dict[str, Any]] = []

    if report:
        report_path = Path(report)
        if report_path.is_file():
            try:
                data = json.loads(report_path.read_text(encoding="utf-8"))
                # Extract findings
                if "web_findings" in data:
                    target_findings.extend(data["web_findings"])
                if "findings" in data:
                    target_findings.extend(data["findings"])
            except Exception as err:
                console.print(
                    f"[bold yellow]⚠️ Warning:[/bold yellow] Could not parse report file: {err}"
                )

    campaign = bas_engine.simulate_adversary(
        target=target,
        profile_id=profile,
        dry_run=dry_run,
        target_findings=target_findings,
    )

    if json_output:
        console.print_json(data=campaign.to_dict())
        return

    print_banner()
    console.print(
        Panel(
            f"[bold cyan]Adversary Profile:[/bold cyan] {campaign.profile.name}\n"
            f"[bold cyan]Origin:[/bold cyan] {campaign.profile.origin}\n"
            f"[bold cyan]Target Scope:[/bold cyan] [bold white]{campaign.target}[/bold white]\n"
            f"[bold cyan]Mode:[/bold cyan] {'[green]Safe Dry-Run Simulation[/green]' if dry_run else '[yellow]Active Atomic Execution[/yellow]'}\n"
            f"[bold cyan]Campaign ID:[/bold cyan] {campaign.campaign_id}",
            title="[bold magenta]🛡️ Breach & Attack Simulation (BAS) Execution[/bold magenta]",
            border_style="magenta",
        )
    )

    # 1. Techniques Execution Table
    table = Table(title="Emulated Adversary Kill Chain (MITRE ATT&CK)", border_style="cyan")
    table.add_column("Technique ID", style="bold cyan", width=12)
    table.add_column("Technique Name", style="white", min_width=25)
    table.add_column("Tactic", style="magenta", width=18)
    table.add_column("Telemetry Source", style="dim", min_width=20)
    table.add_column("Verdict", justify="center", width=14)

    for res in campaign.results:
        if res.verdict == DetectionVerdict.BLOCKED:
            verdict_badge = "[bold green]BLOCKED[/bold green]"
        elif res.verdict == DetectionVerdict.DETECTED:
            verdict_badge = "[bold yellow]DETECTED[/bold yellow]"
        elif res.verdict == DetectionVerdict.LOGGED_ONLY:
            verdict_badge = "[bold blue]LOGGED[/bold blue]"
        else:
            verdict_badge = "[bold red on black]BLIND SPOT[/bold red on black]"

        table.add_row(
            res.technique_id,
            res.technique_name,
            res.tactic.value,
            res.telemetry_source,
            verdict_badge,
        )

    console.print(table)

    # 2. Scorecard & Metrics Panel
    det_color = (
        "green"
        if campaign.detection_posture_score >= 80
        else ("yellow" if campaign.detection_posture_score >= 50 else "red")
    )
    prev_color = "green" if campaign.prevention_efficiency_score >= 50 else "yellow"

    summary_text = Text()
    summary_text.append(
        f"• Total Techniques Exercised: {campaign.total_techniques}\n", style="bold white"
    )
    summary_text.append(f"• Prevented by Controls: {campaign.blocked_count}\n", style="bold green")
    summary_text.append(f"• Alerted by SIEM/SOC:  {campaign.detected_count}\n", style="bold yellow")
    summary_text.append(f"• Telemetry Logged Only: {campaign.logged_count}\n", style="bold blue")
    summary_text.append(
        f"• Detection Blind Spots: {campaign.blind_spot_count}\n\n", style="bold red"
    )
    summary_text.append(
        f"• Detection Posture Score:   {campaign.detection_posture_score}%\n",
        style=f"bold {det_color}",
    )
    summary_text.append(
        f"• Prevention Efficiency:     {campaign.prevention_efficiency_score}%\n",
        style=f"bold {prev_color}",
    )
    summary_text.append(
        f"• Recommended Sigma Rules:   {len(campaign.recommended_sigma_pack)} rules ready to deploy\n",
        style="bold cyan",
    )

    console.print(
        Panel(
            summary_text,
            title="[bold green]📊 Defensive Posture & Detection Scorecard[/bold green]",
            border_style="green",
        )
    )

    # 3. Compliance Impact Summary
    if campaign.compliance_summaries:
        comp_table = Table(title="Regulatory Compliance Posture Alignment", border_style="blue")
        comp_table.add_column("Framework", style="bold white", width=22)
        comp_table.add_column("Controls Tested", justify="right", width=16)
        comp_table.add_column("Passed", justify="right", style="green", width=10)
        comp_table.add_column("Failed Gaps", justify="right", style="red", width=12)
        comp_table.add_column("Readiness %", justify="right", style="bold cyan", width=14)

        for cs in campaign.compliance_summaries:
            comp_table.add_row(
                cs.framework.value,
                str(cs.total_controls_tested),
                str(cs.controls_passed),
                str(cs.controls_failed),
                f"{cs.readiness_percentage}%",
            )
        console.print(comp_table)

    # 4. Export Sigma Defense Pack if requested
    if export_sigma:
        out_path = Path(export_sigma)
        yaml_pack = bas_engine.export_sigma_pack_yaml(campaign)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(yaml_pack, encoding="utf-8")
        console.print(
            f"\n[bold green]✔ Successfully exported consolidated Sigma defense pack to:[/bold green] [bold cyan]{out_path.resolve()}[/bold cyan]"
        )


@app.command(name="profiles", help="List all available adversary threat actor profiles.")
def show_profiles(
    json_output: Annotated[bool, typer.Option("--json", help="Output profiles as JSON")] = False,
) -> None:
    """Display curated threat actor profiles."""
    profiles = list_profiles()

    if json_output:
        console.print_json(data={"profiles": [p.model_dump(mode="json") for p in profiles]})
        return

    print_banner()
    table = Table(title="Curated Adversary Profiles (APT / Threat Actors)", border_style="cyan")
    table.add_column("Slug", style="bold cyan", width=14)
    table.add_column("Name", style="bold white", min_width=25)
    table.add_column("Origin", style="magenta", min_width=22)
    table.add_column("Sophistication", style="dim", width=22)
    table.add_column("TTPs Count", justify="right", style="green", width=12)

    for p in profiles:
        table.add_row(
            p.actor_id,
            p.name,
            p.origin,
            p.sophistication,
            str(len(p.ordered_technique_ids)),
        )

    console.print(table)


@app.command(name="matrix", help="Display the 14-tactic MITRE ATT&CK Enterprise Matrix.")
def show_matrix(
    tactic: Annotated[
        str | None,
        typer.Option(
            "--tactic", "-t", help="Filter by tactic name (e.g. 'Initial Access', 'Execution')"
        ),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Output matrix as JSON")] = False,
) -> None:
    """Display the complete enterprise technique matrix."""
    matrix_data = bas_engine.get_enterprise_matrix()

    if json_output:
        console.print_json(data=matrix_data)
        return

    print_banner()
    table = Table(title="MITRE ATT&CK Enterprise Matrix Navigator", border_style="magenta")
    table.add_column("Tactic ID", style="bold cyan", width=10)
    table.add_column("Tactic Name", style="bold white", min_width=22)
    table.add_column("Techniques Count", justify="right", style="green", width=16)
    table.add_column("Sample Technique IDs", style="dim", min_width=35)

    for t in matrix_data["tactics"]:
        if tactic and tactic.lower() not in t["tactic_name"].lower():
            continue

        sample_ids = ", ".join(x["technique_id"] for x in t["techniques"][:3])
        if len(t["techniques"]) > 3:
            sample_ids += f", +{len(t['techniques']) - 3} more"

        table.add_row(
            t["tactic_id"],
            t["tactic_name"],
            str(t["techniques_count"]),
            sample_ids,
        )

    console.print(table)


@app.command(name="sigma", help="Inspect and display Sigma detection rule for a technique.")
def show_sigma_rule(
    technique_id: Annotated[
        str, typer.Argument(help="Technique ID (e.g. 'T1059.001', 'T1190', 'T1003.001')")
    ],
    export: Annotated[
        str | None, typer.Option("--export", "-o", help="Save Sigma rule to file")
    ] = None,
) -> None:
    """Display production-ready Sigma detection rule."""
    tech = get_technique(technique_id.upper())
    if not tech:
        console.print(
            f"[bold red]Error:[/bold red] Technique '{technique_id}' not found in catalog."
        )
        raise typer.Exit(code=1)

    if not tech.sigma_rules:
        console.print(f"[yellow]No pre-configured Sigma rule found for {technique_id}.[/yellow]")
        return

    rule = tech.sigma_rules[0]
    print_banner()
    console.print(
        Panel(
            f"[bold cyan]Rule ID:[/bold cyan] {rule.rule_id}\n"
            f"[bold cyan]Title:[/bold cyan] {rule.title}\n"
            f"[bold cyan]Severity Level:[/bold cyan] [bold red]{rule.level.upper()}[/bold red]\n"
            f"[bold cyan]Technique:[/bold cyan] {tech.technique_id} ({tech.name})\n"
            f"[bold cyan]Telemetry:[/bold cyan] {tech.telemetry_data_source}",
            title="[bold yellow]📜 Sigma Detection Rule Definition[/bold yellow]",
            border_style="yellow",
        )
    )

    console.print(f"[dim]{rule.detection_yaml}[/dim]\n")

    if export:
        out_file = Path(export)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(rule.detection_yaml, encoding="utf-8")
        console.print(f"[bold green]✔ Saved Sigma rule to {out_file.resolve()}[/bold green]")
