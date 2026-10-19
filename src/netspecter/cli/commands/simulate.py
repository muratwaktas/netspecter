"""
NetSpecter CLI Command: simulate.
Adversary multi-hop attack path simulation, Dijkstra shortest-path computation,
betweenness centrality choke point discovery, What-If patch impact simulation,
and turnkey automated remediation synthesis.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from netspecter.autonomous.attack_simulator import AttackSimulator
from netspecter.autonomous.orchestrator import AutonomousOrchestrator
from netspecter.cli.ui import console, print_banner
from netspecter.core.models import NetSpecterReport
from netspecter.exploit.attack_graph import AttackGraph
from netspecter.remediation.engine import AutonomousRemediationEngine


def run_simulate_command(
    target_or_report: Annotated[
        str,
        typer.Argument(
            help="Target domain/IP (e.g. 192.168.1.50, corp.local) or path to an existing NetSpecter report JSON file"
        ),
    ],
    patch: Annotated[
        str | None,
        typer.Option(
            "--patch",
            "-p",
            help="Simulate What-If patch impact against a specific CVE (e.g. CVE-2024-6387) or node ID",
        ),
    ] = None,
    export_playbook: Annotated[
        str | None,
        typer.Option(
            "--export-playbook",
            help="File path to save the generated idempotent Ansible Playbook (e.g. ./site_remediation.yml)",
        ),
    ] = None,
    export_scripts: Annotated[
        str | None,
        typer.Option(
            "--export-scripts",
            help="Directory path to export generated turnkey Bash mitigation scripts",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Output full simulation and graph telemetry as JSON"),
    ] = False,
    mermaid: Annotated[
        bool,
        typer.Option("--mermaid", help="Print Mermaid flowchart syntax of the attack graph"),
    ] = False,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", "-c", help="Concurrent probe workers if scanning target"),
    ] = 100,
) -> None:
    """Execute adversary path simulation, choke point discovery, and remediation synthesis."""
    if not json_output:
        print_banner()

    # 1. Resolve or generate NetSpecterReport
    report_path = Path(target_or_report)
    if report_path.is_file():
        try:
            raw_text = report_path.read_text(encoding="utf-8")
            report = NetSpecterReport.model_validate_json(raw_text)
            if not json_output:
                console.print(
                    f"[bold cyan]NetSpecter[/bold cyan] Loaded audit report: [yellow]{report_path}[/yellow]"
                )
        except Exception as exc:
            console.print(f"[bold red]Failed to load report from {report_path}: {exc}[/bold red]")
            raise typer.Exit(code=1) from exc
    else:
        # Run autonomous assessment to generate report
        if not json_output:
            console.print(
                f"[bold cyan]NetSpecter[/bold cyan] Running autonomous reconnaissance against: [bold white]{target_or_report}[/bold white]..."
            )
        orchestrator = AutonomousOrchestrator()

        async def _run_scan() -> NetSpecterReport:
            _, rep = await orchestrator.execute(
                target=target_or_report,
                concurrency=concurrency,
            )
            return rep

        report = asyncio.run(_run_scan())

    # 2. Compile Attack Graph & Run Simulation
    graph = AttackGraph.compile_from_report(report)
    sim_report = AttackSimulator.run_simulation(graph, target=report.target)
    bundle = AutonomousRemediationEngine.synthesize_patches(
        findings=report.all_findings, target=report.target
    )

    # 3. Handle What-If Patch Simulation (if requested)
    whatif_result: dict[str, Any] | None = None
    if patch:
        patch_target = patch.strip()
        filtered_findings = []
        for f in report.all_findings:
            if patch_target.upper() in (f.cve_id or "").upper():
                continue
            if patch_target.lower() in f.id.lower() or patch_target.lower() in f.title.lower():
                continue
            if patch_target.lower() in (f.endpoint or "").lower():
                continue
            filtered_findings.append(f)

        import copy

        patched_report = copy.copy(report)
        patched_report.all_findings = filtered_findings
        patched_report.calculate_summary()

        patched_graph = AttackGraph.compile_from_report(patched_report)
        patched_sim = AttackSimulator.run_simulation(patched_graph, target=report.target)

        initial_paths_count = sim_report.viable_paths_count
        residual_paths_count = patched_sim.viable_paths_count
        paths_severed = max(0, initial_paths_count - residual_paths_count)
        risk_drop = (
            (paths_severed / initial_paths_count * 100.0) if initial_paths_count > 0 else 100.0
        )
        whatif_result = {
            "patched_target": patch_target,
            "initial_viable_paths": initial_paths_count,
            "residual_viable_paths": residual_paths_count,
            "paths_severed": paths_severed,
            "risk_reduction_percentage": round(risk_drop, 2),
            "is_crown_jewels_isolated": residual_paths_count == 0,
        }

    # 4. Handle Exports
    if export_playbook:
        pb_path = Path(export_playbook)
        pb_path.parent.mkdir(parents=True, exist_ok=True)
        pb_path.write_text(bundle.ansible_playbook or "# Empty Playbook", encoding="utf-8")
        if not json_output:
            console.print(
                f"[bold green]Exported Ansible Playbook to:[/bold green] {pb_path.resolve()}"
            )

    if export_scripts:
        scripts_dir = Path(export_scripts)
        scripts_dir.mkdir(parents=True, exist_ok=True)
        for p in bundle.patches:
            out_file = scripts_dir / p.file_name
            out_file.write_text(p.content, encoding="utf-8")
            try:
                out_file.chmod(0o755)
            except Exception:
                pass
        manifest_file = scripts_dir / "remediation_manifest.json"
        manifest_file.write_text(
            json.dumps([p.model_dump() for p in bundle.patches], indent=2),
            encoding="utf-8",
        )
        if not json_output:
            console.print(
                f"[bold green]Exported {len(bundle.patches)} mitigation scripts to:[/bold green] {scripts_dir.resolve()}"
            )

    # 5. Output Modes
    if json_output:
        full_payload = {
            "target": report.target,
            "graph": graph.to_dict(),
            "simulation": sim_report.to_dict(),
            "remediation_summary": bundle.summary,
            "patches": [p.model_dump() for p in bundle.patches],
            "ansible_playbook": bundle.ansible_playbook,
            "what_if": whatif_result,
            "mermaid": graph.to_mermaid(),
        }
        print(json.dumps(full_payload, indent=2))
        return

    if mermaid:
        console.print(
            Panel(graph.to_mermaid(), title="[bold cyan]Mermaid Attack Graph Flowchart[/bold cyan]")
        )
        return

    # Rich Visual CLI Dashboard
    _render_simulation_terminal(report, graph, sim_report, bundle, whatif_result)


def _render_simulation_terminal(
    report: NetSpecterReport,
    graph: AttackGraph,
    sim_report: Any,
    bundle: Any,
    whatif: dict[str, Any] | None,
) -> None:
    """Format and render adversary path simulation and choke points using Rich tables."""
    # Summary KPI Panel
    opt = sim_report.shortest_path_to_compromise
    ttc_str = f"{sim_report.fastest_ttc_minutes} mins" if sim_report.fastest_ttc_minutes else "N/A"

    summary_text = Text()
    summary_text.append(f"Target: {report.target}\n", style="bold cyan")
    summary_text.append(
        f"Attack Graph Topology: {len(graph.nodes)} nodes, {len(graph.edges)} edges\n",
        style="white",
    )
    summary_text.append(
        f"Viable Attack Paths Evaluated: {sim_report.viable_paths_count}\n", style="bold yellow"
    )
    summary_text.append(f"Fastest Time-to-Compromise (TTC): {ttc_str}\n", style="bold green")
    summary_text.append(
        f"Strategic Choke Points Identified: {len(sim_report.top_choke_points)}\n",
        style="bold magenta",
    )
    summary_text.append(
        f"Turnkey Mitigations Synthesized: {bundle.total_patches} bash patches + Idempotent Ansible Playbook",
        style="bold green",
    )

    console.print(
        Panel(
            summary_text,
            title="[bold red]Adversary Path Simulation & Threat Telemetry[/bold red]",
            border_style="red",
        )
    )

    # 1. Optimal Attack Path Stepper
    if opt and opt.nodes:
        path_table = Table(
            title=f"[bold yellow]Adversary Shortest Attack Path to Compromise ({opt.title})[/bold yellow]",
            border_style="bright_yellow",
            show_header=True,
            header_style="bold yellow",
        )
        path_table.add_column("Hop", justify="center", style="cyan", width=6)
        path_table.add_column("Node ID", style="bold cyan")
        path_table.add_column("Type", style="yellow")
        path_table.add_column("Asset / Endpoint", style="white")
        path_table.add_column("Node Name / Title", style="bold red")

        for idx, node in enumerate(opt.nodes):
            path_table.add_row(
                str(idx + 1),
                node.id,
                node.node_type.value.upper(),
                node.asset or "internal",
                node.name,
            )
        console.print(path_table)
    else:
        console.print(
            "[dim]No complete multi-hop escalation paths found from perimeter to crown jewels.[/dim]\n"
        )

    # 2. Strategic Choke Points Table
    if sim_report.top_choke_points:
        choke_table = Table(
            title="[bold magenta]Strategic Remediation Choke Points (Betweenness Centrality)[/bold magenta]",
            border_style="magenta",
            show_header=True,
            header_style="bold magenta",
        )
        choke_table.add_column("Pivot Node ID", style="bold cyan")
        choke_table.add_column("Centrality Score", justify="right", style="purple")
        choke_table.add_column("Attack Paths Severed", justify="right", style="bold green")
        choke_table.add_column("Hardening Directive & Remediation", style="white")

        for node_id, count, centrality in sim_report.top_choke_points:
            rec = (
                sim_report.primary_choke_point_recommendation
                if node_id == sim_report.top_choke_points[0][0]
                else "Harden service authentication and network isolation."
            )
            choke_table.add_row(
                node_id,
                f"{centrality:.4f}",
                f"{count} paths",
                rec,
            )
        console.print(choke_table)

    # 3. Turnkey Remediation Patches Table
    if bundle.patches:
        patch_table = Table(
            title="[bold green]Turnkey Autonomous Remediation Artifacts[/bold green]",
            border_style="green",
            show_header=True,
            header_style="bold green",
        )
        patch_table.add_column("Script / Artifact", style="bold cyan")
        patch_table.add_column("Type", style="yellow")
        patch_table.add_column("Target Vulnerability", style="white")
        patch_table.add_column("Safety & Rollback", style="green")

        for p in bundle.patches:
            patch_table.add_row(
                p.file_name,
                p.patch_type.value.upper(),
                p.cve_id or p.title,
                "Pre-execution backup + automated rollback"
                if p.safe_rollback
                else "Hardening template",
            )
        if bundle.ansible_playbook:
            patch_table.add_row(
                "site_remediation.yml",
                "ANSIBLE",
                "Consolidated multi-host orchestration playbook",
                "Idempotent task execution across fleet",
            )
        console.print(patch_table)

    # 4. What-If Patch Simulation Results Panel (if invoked)
    if whatif:
        is_isolated = whatif.get("is_crown_jewels_isolated", False)
        status_color = "bold green" if is_isolated else "bold yellow"
        reduction_str = f"{whatif.get('risk_reduction_percentage', 0.0):.1f}%"

        wi_text = Text()
        wi_text.append(
            f"Target Under Simulation: {whatif.get('patched_target')}\n", style="bold white"
        )
        wi_text.append(f"Attack Surface Risk Reduction: {reduction_str}\n", style=status_color)
        wi_text.append(
            f"Adversary Paths Cut: {whatif.get('paths_severed')} of {whatif.get('initial_viable_paths')} initial routes\n",
            style="cyan",
        )
        wi_text.append(
            f"Residual Viable Paths: {whatif.get('residual_viable_paths')}\n",
            style="green" if is_isolated else "red",
        )
        if is_isolated:
            wi_text.append(
                "VERDICT: Crown Jewels and internal network fully protected. Adversary blocked!\n",
                style="bold green",
            )
        else:
            wi_text.append(
                "VERDICT: Threat actor retains secondary alternate routes. Additional perimeter choke point remediation advised.\n",
                style="bold yellow",
            )

        console.print(
            Panel(
                wi_text,
                title="[bold cyan]What-If Remediation Simulation Impact Assessment[/bold cyan]",
                border_style="green" if is_isolated else "yellow",
            )
        )
