"""
NetSpecter CLI Commands for Kubernetes & Cloud-Native Security Suite (KubeSpecter).
Provides commands for scanning K8s manifests, analyzing RBAC privilege escalation attack graphs,
auditing container escape risks, evaluating CIS Kubernetes Benchmark compliance,
and simulating multi-tenant NetworkPolicy isolation.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import typer
from rich.panel import Panel
from rich.table import Table

from netspecter.cli.ui import console, print_banner
from netspecter.core.models import RiskSeverity
from netspecter.k8s.engine import KubeSpecterEngine
from netspecter.k8s.models import K8sAuditReport

k8s_app = typer.Typer(
    name="k8s",
    help="Kubernetes Security Posture Management (KSPM), RBAC Attack Graph & Breakout Defense.",
    no_args_is_help=True,
)


@k8s_app.command("scan")
def scan_manifests_cmd(
    target_path: str = typer.Argument(
        ".",
        help="Path to Kubernetes YAML manifest file or directory containing manifests/Helm charts.",
    ),
    cluster_name: str = typer.Option(
        "k8s-cluster",
        "--name",
        "-n",
        help="Logical cluster identifier.",
    ),
    remediate: bool = typer.Option(
        True,
        "--remediate/--no-remediate",
        help="Generate hardened YAML policies (NetworkPolicy and PSS).",
    ),
) -> None:
    """Execute complete Kubernetes security audit across manifests or directories."""
    print_banner()
    console.print(
        f"[bold cyan]🛡️  KubeSpecter: Auditing Kubernetes Resources at:[/bold cyan] {target_path}\n"
    )

    engine = KubeSpecterEngine(cluster_name=cluster_name)
    path_obj = Path(target_path)
    if path_obj.is_file():
        with open(path_obj, encoding="utf-8") as f:
            engine.load_manifest_text(f.read())
    else:
        engine.load_directory(str(path_obj))

    report: K8sAuditReport = engine.generate_audit_report()
    _render_summary(report)
    _render_rbac_findings(report)
    _render_breakout_findings(report)
    _render_cis_scorecard(report)
    _render_network_isolation(report)

    if remediate and report.remediation_manifests:
        out_dir = Path("k8s_remediation_manifests")
        out_dir.mkdir(exist_ok=True)
        for fname, yml in report.remediation_manifests.items():
            (out_dir / fname).write_text(yml, encoding="utf-8")
        console.print(
            f"\n[bold green]✓ Synthesized {len(report.remediation_manifests)} auto-remediation manifests in '{out_dir}/'[/bold green]"
        )


@k8s_app.command("rbac")
def rbac_attack_graph_cmd(
    target_path: str = typer.Argument(
        ".",
        help="Path to YAML file or directory with Roles, ClusterRoles, and RoleBindings.",
    ),
) -> None:
    """Analyze RBAC privilege escalation vectors and output attack paths to cluster-admin."""
    print_banner()
    console.print(
        f"[bold cyan]🔍 Analyzing Kubernetes RBAC Attack Graph at:[/bold cyan] {target_path}\n"
    )

    engine = KubeSpecterEngine()
    path_obj = Path(target_path)
    if path_obj.is_file():
        with open(path_obj, encoding="utf-8") as f:
            engine.load_manifest_text(f.read())
    else:
        engine.load_directory(str(path_obj))

    paths = engine.rbac_engine.analyze_privilege_escalation()
    if not paths:
        console.print(
            "[bold green]✓ No RBAC privilege escalation vectors detected. Access is strictly scoped.[/bold green]"
        )
        return

    table = Table(title="🚨 Discovered RBAC Privilege Escalation Vectors", border_style="red")
    table.add_column("Severity", style="bold", width=10)
    table.add_column("Subject", style="cyan", width=24)
    table.add_column("Vector", style="magenta", width=28)
    table.add_column("Target Role", style="yellow", width=22)
    table.add_column("Description", style="white")

    for p in paths:
        sev_color = "red" if p.severity == RiskSeverity.CRITICAL else "orange3"
        table.add_row(
            f"[{sev_color}]{p.severity.value}[/{sev_color}]",
            f"{p.source_subject.kind}/{p.source_subject.name}",
            p.escalation_vector.value,
            p.target_role,
            p.description,
        )
    console.print(table)


@k8s_app.command("escape")
def container_escape_cmd(
    target_path: str = typer.Argument(
        ".",
        help="Path to YAML file or directory with Pods, Deployments, and DaemonSets.",
    ),
) -> None:
    """Audit workloads for container breakout vulnerabilities and host compromise vectors."""
    print_banner()
    console.print(
        f"[bold cyan]🔬 Auditing Workloads for Container Breakout Risks at:[/bold cyan] {target_path}\n"
    )

    engine = KubeSpecterEngine()
    path_obj = Path(target_path)
    if path_obj.is_file():
        with open(path_obj, encoding="utf-8") as f:
            engine.load_manifest_text(f.read())
    else:
        engine.load_directory(str(path_obj))

    risks = engine.workload_auditor.audit_all()
    if not risks:
        console.print(
            "[bold green]✓ All workloads adhere to Pod Security Standards. Zero escape vectors found.[/bold green]"
        )
        return

    table = Table(title="⚠️  Container Escape & Host Compromise Risks", border_style="yellow")
    table.add_column("Severity", style="bold", width=10)
    table.add_column("Workload", style="cyan", width=28)
    table.add_column("Escape Vector", style="magenta", width=28)
    table.add_column("PSS Level Violated", style="yellow", width=18)
    table.add_column("Impact & Mitigation", style="white")

    for r in risks:
        sev_color = "red" if r.severity in (RiskSeverity.CRITICAL, RiskSeverity.HIGH) else "yellow"
        table.add_row(
            f"[{sev_color}]{r.severity.value}[/{sev_color}]",
            f"{r.namespace}:{r.workload_kind}/{r.workload_name}",
            r.vector.value,
            r.pss_level_violated.value,
            f"{r.impact}\n[italic green]Mitigation:[/italic green] {r.mitigation}",
        )
    console.print(table)


@k8s_app.command("cis")
def cis_benchmark_cmd(
    target_path: str = typer.Argument(
        ".",
        help="Path to control plane manifests or kubelet config.",
    ),
) -> None:
    """Evaluate compliance against CIS Kubernetes Benchmark v1.8/v1.9."""
    print_banner()
    console.print(
        f"[bold cyan]📋 Evaluating CIS Kubernetes Benchmark at:[/bold cyan] {target_path}\n"
    )

    engine = KubeSpecterEngine()
    path_obj = Path(target_path)
    if path_obj.is_file():
        with open(path_obj, encoding="utf-8") as f:
            engine.load_manifest_text(f.read())
    else:
        engine.load_directory(str(path_obj))

    items = engine.cis_engine.evaluate_all()
    table = Table(title="CIS Kubernetes Benchmark Scorecard", border_style="blue")
    table.add_column("Status", style="bold", width=8)
    table.add_column("Rule ID", style="cyan", width=12)
    table.add_column("Section", style="magenta", width=24)
    table.add_column("Title", style="white")
    table.add_column("Actual Value", style="yellow", width=24)

    passed = 0
    for it in items:
        if it.status == "PASS":
            passed += 1
            status_txt = "[green]PASS[/green]"
        else:
            status_txt = "[red]FAIL[/red]"
        table.add_row(
            status_txt,
            it.id,
            it.section.value,
            it.title,
            it.actual_value,
        )
    console.print(table)
    rate = round((passed / len(items)) * 100.0, 1) if items else 100.0
    console.print(
        f"\n[bold]Total Rules:[/bold] {len(items)} | [bold green]Passed:[/bold green] {passed} | [bold red]Failed:[/bold red] {len(items) - passed} | [bold cyan]Compliance Rate:[/bold cyan] {rate}%"
    )


@k8s_app.command("live")
def live_probe_cmd(
    host: str = typer.Option("127.0.0.1", "--host", "-h", help="Target API server or node IP."),
    port: int = typer.Option(6443, "--port", "-p", help="API server port (e.g. 6443)."),
    token: str | None = typer.Option(
        None, "--token", "-t", help="Bearer token for authenticated probing."
    ),
    insecure: bool = typer.Option(
        False, "--insecure", "-k", help="Skip TLS certificate verification."
    ),
) -> None:
    """Active network probe of live Kubernetes cluster ports and unauthenticated endpoints."""
    print_banner()
    console.print(
        f"[bold cyan]🌐 Actively Probing Kubernetes Endpoints at:[/bold cyan] https://{host}:{port}\n"
    )

    engine = KubeSpecterEngine()
    findings = asyncio.run(
        engine.audit_live_cluster(
            target_host=host, api_port=port, token=token, verify_ssl=not insecure
        )
    )

    if not findings:
        console.print(
            "[bold green]✓ No publicly exposed diagnostic or unauthenticated endpoints found.[/bold green]"
        )
        return

    table = Table(title="Exposed Kubernetes Endpoints & Findings", border_style="red")
    table.add_column("Severity", style="bold", width=10)
    table.add_column("Title", style="cyan", width=36)
    table.add_column("Endpoint", style="magenta", width=30)
    table.add_column("Description", style="white")

    for f in findings:
        sev_color = "red" if f.severity in (RiskSeverity.CRITICAL, RiskSeverity.HIGH) else "yellow"
        table.add_row(
            f"[{sev_color}]{f.severity.value}[/{sev_color}]",
            f.title,
            f.endpoint or "-",
            f.description,
        )
    console.print(table)


def _render_summary(report: K8sAuditReport) -> None:
    risk_color = (
        "red"
        if report.overall_risk_score > 60
        else ("yellow" if report.overall_risk_score > 25 else "green")
    )
    crit_count = sum(1 for f in report.core_findings if f.severity == RiskSeverity.CRITICAL)
    high_count = sum(1 for f in report.core_findings if f.severity == RiskSeverity.HIGH)
    med_count = sum(1 for f in report.core_findings if f.severity == RiskSeverity.MEDIUM)
    low_count = sum(1 for f in report.core_findings if f.severity == RiskSeverity.LOW)

    summary_text = (
        f"Cluster: [bold]{report.cluster_name}[/bold] | "
        f"Namespaces: [bold]{report.total_namespaces_scanned}[/bold] | "
        f"Workloads: [bold]{report.total_workloads_scanned}[/bold] | "
        f"RBAC Bindings: [bold]{report.total_rbac_bindings_scanned}[/bold]\n"
        f"Overall Risk Score: [{risk_color}][bold]{report.overall_risk_score} / 100[/bold][/{risk_color}] | "
        f"CIS Benchmark Rate: [bold cyan]{report.cis_compliance_rate}%[/bold cyan] | "
        f"PSS Restricted Rate: [bold cyan]{report.pss_restricted_compliance_rate}%[/bold cyan]\n"
        f"Findings Breakdown: [red]Critical: {crit_count}[/red] | [orange3]High: {high_count}[/orange3] | [yellow]Medium: {med_count}[/yellow] | [blue]Low: {low_count}[/blue]"
    )
    console.print(
        Panel(
            summary_text,
            title="[bold green]KubeSpecter Cluster Audit Summary[/bold green]",
            border_style="green",
        )
    )


def _render_rbac_findings(report: K8sAuditReport) -> None:
    if not report.rbac_escalation_paths:
        return
    table = Table(
        title=f"🚨 RBAC Privilege Escalation Paths ({len(report.rbac_escalation_paths)})",
        border_style="red",
    )
    table.add_column("Severity", style="bold", width=10)
    table.add_column("Subject", style="cyan", width=24)
    table.add_column("Vector", style="magenta", width=28)
    table.add_column("Target", style="yellow", width=20)
    table.add_column("Remediation", style="white")

    for p in report.rbac_escalation_paths[:5]:
        sev_color = "red" if p.severity == RiskSeverity.CRITICAL else "orange3"
        table.add_row(
            f"[{sev_color}]{p.severity.value}[/{sev_color}]",
            f"{p.source_subject.kind}/{p.source_subject.name}",
            p.escalation_vector.value,
            p.target_role,
            p.remediation_guidance,
        )
    console.print(table)


def _render_breakout_findings(report: K8sAuditReport) -> None:
    if not report.container_breakout_risks:
        return
    table = Table(
        title=f"⚠️  Container Breakout Risks ({len(report.container_breakout_risks)})",
        border_style="yellow",
    )
    table.add_column("Severity", style="bold", width=10)
    table.add_column("Workload", style="cyan", width=26)
    table.add_column("Vector", style="magenta", width=26)
    table.add_column("Mitigation", style="white")

    for r in report.container_breakout_risks[:5]:
        sev_color = "red" if r.severity in (RiskSeverity.CRITICAL, RiskSeverity.HIGH) else "yellow"
        table.add_row(
            f"[{sev_color}]{r.severity.value}[/{sev_color}]",
            f"{r.namespace}:{r.workload_name}",
            r.vector.value,
            r.mitigation,
        )
    console.print(table)


def _render_cis_scorecard(report: K8sAuditReport) -> None:
    if not report.cis_benchmark_results:
        return
    failed = [c for c in report.cis_benchmark_results if c.status != "PASS"]
    if not failed:
        console.print("[bold green]✓ 100% CIS Kubernetes Benchmark Compliance passed.[/bold green]")
        return
    table = Table(title=f"📋 CIS Benchmark Violations ({len(failed)})", border_style="blue")
    table.add_column("Rule ID", style="cyan", width=12)
    table.add_column("Title", style="white")
    table.add_column("Severity", style="bold", width=10)
    table.add_column("Remediation", style="green")

    for f in failed[:5]:
        table.add_row(
            f.id,
            f.title,
            f.severity.value,
            f.remediation,
        )
    console.print(table)


def _render_network_isolation(report: K8sAuditReport) -> None:
    if not report.network_policy_audits:
        return
    table = Table(title="🌐 NetworkPolicy Multi-Tenant Isolation Matrix", border_style="cyan")
    table.add_column("Namespace", style="cyan", width=16)
    table.add_column("Default Deny Ingress", style="magenta", width=22)
    table.add_column("Default Deny Egress", style="magenta", width=22)
    table.add_column("Cloud Metadata Exposed", style="red", width=24)
    table.add_column("Isolation Score", style="bold yellow", width=16)

    for n in report.network_policy_audits:
        meta_txt = (
            "[red]YES (RISK)[/red]"
            if n.cloud_metadata_accessible
            else "[green]NO (BLOCKED)[/green]"
        )
        table.add_row(
            n.namespace,
            "[green]YES[/green]" if n.has_default_deny_ingress else "[red]NO[/red]",
            "[green]YES[/green]" if n.has_default_deny_egress else "[red]NO[/red]",
            meta_txt,
            f"{n.isolation_score}%",
        )
    console.print(table)
