"""
NetSpecter CLI Command: zerotrust (zta).
NIST SP 800-207 Zero Trust Architecture (ZTA) & Microsegmentation Suite:
Evaluates the 7 NIST tenets, 5 CISA Zero Trust pillars, computes graph blast radius index,
audits service mesh mTLS, and generates turnkey hardened ZTNA policies.
"""

from __future__ import annotations

from typing import Annotated

import typer
from rich.panel import Panel
from rich.table import Table

from netspecter.cli.ui import console, print_banner
from netspecter.zerotrust import (
    BlastRadiusEngine,
    ZeroTrustPolicyAuditor,
    ZeroTrustSpecterEngine,
)

app = typer.Typer(
    name="zta",
    help="NIST SP 800-207 Zero Trust Architecture (ZTA) & Microsegmentation Suite.",
    no_args_is_help=True,
)


@app.command("evaluate")
def evaluate_zta_command(
    target: Annotated[
        str,
        typer.Option("--target", "-t", help="Target enterprise domain or perimeter"),
    ] = "enterprise.corp",
) -> None:
    """Evaluate enterprise architecture against the 7 NIST SP 800-207 tenets & 5 CISA pillars."""
    print_banner()
    rep = ZeroTrustSpecterEngine.generate_demo_report(target=target)

    console.print(
        Panel(
            f"[bold white]Target Enterprise:[/bold white] {rep.target}\n"
            f"[bold green]Overall ZTA Maturity Level:[/bold green] [bold cyan]{rep.overall_maturity_level.value}[/bold cyan]\n"
            f"[bold green]Zero Trust Posture Score:[/bold green] [bold white]{rep.overall_score:.1f} / 100[/bold white]\n"
            f"[bold yellow]Blast Radius Index:[/bold yellow] {rep.blast_radius_summary.blast_radius_index if rep.blast_radius_summary else 0.0} "
            f"({rep.blast_radius_summary.containment_verdict if rep.blast_radius_summary else 'N/A'})\n"
            f"[bold yellow]Service Mesh mTLS Mode:[/bold yellow] {rep.service_mesh_audit.mtls_mode if rep.service_mesh_audit else 'N/A'}",
            title="[bold magenta]NIST SP 800-207 Zero Trust Evaluation[/bold magenta]",
            border_style="cyan",
        )
    )

    table = Table(
        title="[bold cyan]CISA 5 Pillars Maturity Breakdown[/bold cyan]",
        header_style="bold magenta",
        border_style="cyan",
    )
    table.add_column("Zero Trust Pillar", style="bold white", width=26)
    table.add_column("Maturity Score", justify="right", width=16)
    table.add_column("Status", style="bold", width=18)

    for pillar, score in rep.pillar_scores.items():
        status_color = "green" if score >= 80 else "yellow" if score >= 50 else "bold red"
        status_text = (
            "ADVANCED/OPTIMAL" if score >= 80 else "INITIAL" if score >= 50 else "TRADITIONAL"
        )
        table.add_row(
            pillar,
            f"{score:.1f}%",
            f"[{status_color}]{status_text}[/{status_color}]",
        )

    console.print(table)

    crit_table = Table(
        title="[bold cyan]NIST SP 800-207 Criteria Findings[/bold cyan]",
        header_style="bold magenta",
        border_style="cyan",
    )
    crit_table.add_column("Control ID", style="bold yellow", width=14)
    crit_table.add_column("Title", style="bold white", width=34)
    crit_table.add_column("Pillar", style="dim", width=16)
    crit_table.add_column("Result", style="bold", width=10)
    crit_table.add_column("Score", justify="right", width=8)
    crit_table.add_column("Evidence & Gaps", style="dim", width=42)

    for cr in rep.criteria_results:
        res_color = "green" if cr.passed else "bold red"
        crit_table.add_row(
            cr.control_id,
            cr.title,
            cr.pillar.value,
            f"[{res_color}]{'PASS' if cr.passed else 'FAIL'}[/{res_color}]",
            f"{cr.score:.0f}",
            cr.evidence[:40] + ("..." if len(cr.evidence) > 40 else ""),
        )

    console.print(crit_table)
    console.print(
        f"\n[bold green]✓[/bold green] [dim]Evaluation complete. Identified {len(rep.to_web_findings())} actionable Zero Trust findings.[/dim]\n"
    )


@app.command("blast-radius")
def blast_radius_command(
    entrypoint: Annotated[
        str,
        typer.Option(
            "--entrypoint", "-e", help="Initial compromised entrypoint workload ID or name"
        ),
    ] = "workload-web-frontend",
) -> None:
    """Simulate lateral movement and calculate quantitative Blast Radius Index."""
    print_banner()
    analysis = BlastRadiusEngine.analyze_blast_radius(entrypoint_id=entrypoint)

    console.print(
        Panel(
            f"[bold white]Compromised Entrypoint Workload:[/bold white] {analysis.entrypoint_node}\n"
            f"[bold red]Blast Radius Index:[/bold red] [bold yellow]{analysis.blast_radius_index:.2f}[/bold yellow] / 1.00\n"
            f"[bold white]Containment Verdict:[/bold white] [bold red]{analysis.containment_verdict}[/bold red]\n"
            f"[bold white]Reachable Workloads:[/bold white] {analysis.total_reachable_workloads} of {analysis.total_network_workloads}\n"
            f"[bold red]Crown Jewels Reached:[/bold red] {', '.join(analysis.crown_jewels_compromised) or 'None'}",
            title="[bold magenta]Microsegmentation Blast Radius Analysis[/bold magenta]",
            border_style="cyan",
        )
    )

    if analysis.critical_choke_points:
        console.print(
            "[bold cyan]Critical Choke Points (Deploying Policy Enforcement Point cuts >75% blast radius):[/bold cyan]"
        )
        for cp in analysis.critical_choke_points:
            console.print(f"  • [bold yellow]{cp}[/bold yellow]")

    table = Table(
        title="[bold cyan]Lateral Movement Trajectories[/bold cyan]",
        header_style="bold magenta",
        border_style="cyan",
    )
    table.add_column("Hops", justify="center", width=6)
    table.add_column("Target Workload", style="bold white", width=28)
    table.add_column("Crown Jewel?", style="bold", width=14)
    table.add_column("PEP Bypassed?", style="yellow", width=14)
    table.add_column("Lateral Path", style="dim", width=42)

    for p in analysis.lateral_paths:
        cj_str = "[bold red]YES[/bold red]" if p.reaches_crown_jewel else "[dim]No[/dim]"
        pep_str = "[yellow]BYPASSED[/yellow]" if p.bypassed_pep else "[green]ENFORCED[/green]"
        table.add_row(
            str(p.hops),
            p.target_node,
            cj_str,
            pep_str,
            " -> ".join(p.path_nodes),
        )

    console.print(table)
    console.print("")


@app.command("mesh-audit")
def mesh_audit_command() -> None:
    """Audit service mesh (Istio/Envoy) for permissive mTLS and default-deny policies."""
    print_banner()
    audit = ZeroTrustPolicyAuditor.audit_service_mesh()

    mtls_color = "green" if audit.mtls_mode == "STRICT" else "red"
    console.print(
        Panel(
            f"[bold white]Target Mesh:[/bold white] {audit.target_mesh}\n"
            f"[bold yellow]mTLS Mode:[/bold yellow] [{mtls_color}]{audit.mtls_mode}[/{mtls_color}]\n"
            f"[bold white]Default-Deny Layer 7 Authorization:[/bold white] {'[green]ENFORCED[/green]' if audit.has_default_deny_auth else '[bold red]MISSING[/bold red]'}\n"
            f"[bold white]SPIFFE Workload Identities:[/bold white] {'[green]VALIDATED[/green]' if audit.spiffe_identity_validated else '[yellow]UNVERIFIED[/yellow]'}",
            title="[bold magenta]Service Mesh Zero Trust Audit[/bold magenta]",
            border_style="cyan",
        )
    )

    if audit.flaws_detected:
        console.print("[bold red]Detected Service Mesh Flaws:[/bold red]")
        for f in audit.flaws_detected:
            console.print(f"  • [{f['severity']}] {f['flaw']}")
            console.print(f"    [dim]Remediation:[/dim] {f['remediation']}")

    console.print("\n[bold green]Turnkey Hardened Istio Manifest Snippet:[/bold green]")
    console.print(audit.hardened_policy_snippet)
    console.print("")


@app.command("generate-policy")
def generate_policy_command(
    service_name: Annotated[
        str,
        typer.Option("--service", "-s", help="Crown jewel database or service name"),
    ] = "payment-vault",
    allowed_app: Annotated[
        str,
        typer.Option("--allowed-app", "-a", help="Authorized caller microservice"),
    ] = "internal-auth-service",
    namespace: Annotated[
        str,
        typer.Option("--namespace", "-n", help="Kubernetes namespace"),
    ] = "production",
) -> None:
    """Generate hardened Kubernetes NetworkPolicy and Istio STRICT mTLS YAML."""
    snippet = ZeroTrustPolicyAuditor.generate_k8s_zero_trust_networkpolicy_yaml(
        service_name=service_name,
        allowed_app=allowed_app,
        namespace=namespace,
    )
    console.print(snippet)


@app.command("demo")
def demo_command() -> None:
    """Run full demonstration Zero Trust Architecture evaluation."""
    print_banner()
    rep = ZeroTrustSpecterEngine.generate_demo_report("enterprise-demo.corp")
    console.print(
        f"[bold green]✓[/bold green] Generated Zero Trust demonstration report for [bold cyan]{rep.target}[/bold cyan]:"
    )
    blast_idx = (
        f"{rep.blast_radius_summary.blast_radius_index:.2f}" if rep.blast_radius_summary else "0.00"
    )
    console.print(f"  • Blast Radius Index: [bold red]{blast_idx}[/bold red]")
    console.print(
        f"  • Actionable Web Findings: [bold white]{len(rep.to_web_findings())}[/bold white]\n"
    )
