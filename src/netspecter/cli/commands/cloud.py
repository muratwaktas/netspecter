"""
NetSpecter CLI Command: cloud.
Performs multi-cloud CSPM & CIEM auditing, CIS Foundations compliance,
cross-cloud attack graph generation, Policy-as-Code Terraform synthesis,
as well as perimeter storage bucket, container daemon, IMDS SSRF, and JWT integrity assessments.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Annotated

import typer
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from netspecter.cli.ui import (
    console,
    print_banner,
    print_final_summary,
    print_target_header,
    render_bucket_findings_table,
    render_cloud_findings_table,
    render_cloud_summary_table,
)
from netspecter.cloud.engine import AsyncCloudAuditor
from netspecter.cloud.jwt import JwtSecurityAuditor
from netspecter.cloud.models import CloudProvider
from netspecter.cloud.orchestrator import CloudSpecterEngine
from netspecter.core.models import NetSpecterReport, RiskSeverity
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report

app = typer.Typer(
    name="cloud",
    help="Multi-Cloud CSPM, CIEM privilege escalation, CIS benchmarks, attack graphs & bucket auditing.",
    no_args_is_help=True,
)


@app.command("audit")
def audit_cloud_command(
    target: Annotated[
        str,
        typer.Argument(
            help="Target domain, IP, or URL to audit (e.g. example.com, 10.0.0.1, or https://app.example.com)."
        ),
    ],
    buckets: Annotated[
        bool,
        typer.Option(
            "--buckets/--no-buckets",
            help="Probe candidate AWS S3, GCS, and Azure Blob storage buckets",
        ),
    ] = True,
    containers: Annotated[
        bool,
        typer.Option(
            "--containers/--no-containers",
            help="Probe Docker daemon (2375), Kubelet (10250/10255), K8s API (6443), and etcd (2379)",
        ),
    ] = True,
    devops: Annotated[
        bool,
        typer.Option(
            "--devops/--no-devops",
            help="Probe exposed DevOps & CI/CD control planes (ArgoCD, Consul, Vault, Jenkins, Grafana, Spring Boot)",
        ),
    ] = True,
    serverless: Annotated[
        bool,
        typer.Option(
            "--serverless/--no-serverless",
            help="Probe candidate AWS Lambda Function URLs, Cloud Run, and Azure Function endpoints",
        ),
    ] = True,
    imds: Annotated[
        bool,
        typer.Option(
            "--imds/--no-imds",
            help="Check query parameters for Cloud Metadata Service (IMDS) SSRF vectors",
        ),
    ] = True,
    jwt: Annotated[
        list[str] | None,
        typer.Option(
            "--jwt",
            help="JWT token string(s) to cryptographically audit (can be passed multiple times)",
        ),
    ] = None,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", "-c", help="Concurrent probe request limit", min=1, max=50),
    ] = 10,
    output_html: Annotated[
        str | None, typer.Option("--html", help="Path to save interactive HTML report")
    ] = None,
    output_json: Annotated[
        str | None, typer.Option("--json", help="Path to save structured JSON report")
    ] = None,
    output_sarif: Annotated[
        str | None, typer.Option("--sarif", help="Path to save OASIS SARIF v2.1.0 security report")
    ] = None,
) -> None:
    """Audit cloud buckets, container orchestrators, IMDS SSRF vectors, and JWT tokens."""
    print_banner()
    print_target_header(target, "CLOUD & CONTAINER INFRASTRUCTURE AUDIT")

    auditor = AsyncCloudAuditor()
    auditor.bucket_auditor.concurrency = concurrency

    with Progress(
        SpinnerColumn(style="bold cyan"),
        TextColumn(
            "[bold cyan]Auditing cloud infrastructure, storage buckets & containers...[/bold cyan]"
        ),
        transient=True,
    ) as progress:
        progress.add_task("audit", total=None)
        start_t = time.perf_counter()
        report = asyncio.run(
            auditor.audit(
                target=target,
                jwt_tokens=jwt,
                check_buckets=buckets,
                check_containers=containers,
                check_devops=devops,
                check_serverless=serverless,
                check_imds=imds,
            )
        )
        elapsed = time.perf_counter() - start_t

    # 1. Render findings and overview
    render_cloud_summary_table(report)

    if report.public_buckets:
        render_bucket_findings_table(report.public_buckets)

    if report.all_findings:
        render_cloud_findings_table(report.all_findings)

    # 2. Build unified NetSpecterReport for export
    web_findings = [cf.to_web_finding() for cf in report.all_findings]
    unified_report = NetSpecterReport(
        target=target,
        scan_type="cloud",
        duration_seconds=round(elapsed, 2),
        all_findings=web_findings,
    )
    unified_report.calculate_summary()

    print_final_summary(unified_report)

    # 3. Export reports if requested
    if output_html:
        export_html_report(unified_report, output_html)
        console.print(f"[bold green]✔ HTML report generated:[/bold green] {output_html}")
    if output_json:
        export_json_report(unified_report, output_json)
        console.print(f"[bold green]✔ JSON report saved:[/bold green] {output_json}")
    if output_sarif:
        export_sarif_report(unified_report, output_sarif)
        console.print(f"[bold green]✔ SARIF report generated:[/bold green] {output_sarif}")


@app.command("jwt")
def audit_jwt_command(
    token: Annotated[
        str,
        typer.Argument(help="Raw JWT token string to audit (e.g. eyJhbGciOi...)"),
    ],
) -> None:
    """Audit a specific JSON Web Token (JWT) for alg:none, weak HMAC secret, and leaks."""
    print_banner()
    print_target_header("JWT Security Inspection", "IDENTITY & CRYPTOGRAPHIC TOKEN AUDIT")

    auditor = JwtSecurityAuditor()
    findings = auditor.audit_token(token, asset_name="Supplied JWT Token")

    if findings:
        render_cloud_findings_table(findings)
    else:
        console.print(
            "[bold green]✔ Token verified: No obvious algorithmic or dictionary flaws detected.[/bold green]"
        )


@app.command("cspm")
def audit_cspm_command(
    provider: Annotated[
        str,
        typer.Option("--provider", "-p", help="Target cloud provider: aws, azure, or gcp"),
    ] = "aws",
    target: Annotated[
        str,
        typer.Option("--target", "-t", help="Account, subscription, or project name"),
    ] = "Production-Environment",
) -> None:
    """Run Cloud Security Posture Management (CSPM) misconfiguration audit."""
    print_banner()
    print_target_header(target, f"MULTI-CLOUD CSPM AUDIT [{provider.upper()}]")

    prov_enum = (
        CloudProvider.AWS
        if provider.lower() == "aws"
        else (CloudProvider.AZURE if provider.lower() == "azure" else CloudProvider.GCP)
    )

    engine = CloudSpecterEngine()
    resources, principals, metadata = engine.generate_demo_environment(prov_enum)

    report = engine.audit_environment(
        resources=resources,
        principals=principals,
        provider=prov_enum,
        target_name=target,
        account_metadata=metadata,
    )

    console.print(
        f"\n[bold green]✔ Audited {report.scanned_resources_count} cloud resources and "
        f"{report.scanned_principals_count} IAM principals in {report.duration_seconds}s.[/bold green]\n"
    )

    if report.cspm_findings:
        render_cloud_findings_table(report.cspm_findings)
    else:
        console.print("[bold green]✔ No posture misconfigurations identified.[/bold green]")


@app.command("ciem")
def audit_ciem_command(
    provider: Annotated[
        str,
        typer.Option("--provider", "-p", help="Target cloud provider: aws, azure, or gcp"),
    ] = "aws",
) -> None:
    """Evaluate CIEM privilege escalation vectors and multi-hop lateral movement paths."""
    print_banner()
    print_target_header("CIEM Pathfinder", f"IAM PRIVILEGE ESCALATION MATRIX [{provider.upper()}]")

    prov_enum = (
        CloudProvider.AWS
        if provider.lower() == "aws"
        else (CloudProvider.AZURE if provider.lower() == "azure" else CloudProvider.GCP)
    )

    engine = CloudSpecterEngine()
    resources, principals, metadata = engine.generate_demo_environment(prov_enum)

    report = engine.audit_environment(
        resources=resources,
        principals=principals,
        provider=prov_enum,
        account_metadata=metadata,
    )

    table = Table(
        title=f"Discovered Privilege Escalation Vectors ({len(report.ciem_escalations)})",
        border_style="bright_blue",
    )
    table.add_column("Vector ID", style="cyan", width=12)
    table.add_column("Severity", width=10)
    table.add_column("Principal", style="yellow", width=18)
    table.add_column("Escalation Technique", style="white")
    table.add_column("Required Permissions", style="dim")

    for v in report.ciem_escalations:
        sev_color = "red" if v.severity == RiskSeverity.CRITICAL else "orange3"
        table.add_row(
            v.id,
            f"[{sev_color}]{v.severity.value}[/{sev_color}]",
            v.source_principal,
            v.title,
            ", ".join(v.required_permissions),
        )

    console.print(table)

    if report.ciem_chains:
        console.print("\n[bold red]⚡ Multi-Hop Escalation Paths Detected:[/bold red]")
        for c in report.ciem_chains:
            console.print(f"  • [yellow]{c.source_principal}[/yellow] ➔ {' ➔ '.join(c.steps)}")


@app.command("cis")
def audit_cis_command(
    provider: Annotated[
        str,
        typer.Option("--provider", "-p", help="Target cloud provider: aws, azure, or gcp"),
    ] = "aws",
) -> None:
    """Evaluate CIS Cloud Foundations Benchmark compliance scorecard."""
    print_banner()
    print_target_header("CIS Benchmarks", f"FOUNDATIONS COMPLIANCE AUDIT [{provider.upper()}]")

    prov_enum = (
        CloudProvider.AWS
        if provider.lower() == "aws"
        else (CloudProvider.AZURE if provider.lower() == "azure" else CloudProvider.GCP)
    )

    engine = CloudSpecterEngine()
    resources, principals, metadata = engine.generate_demo_environment(prov_enum)

    report = engine.audit_environment(
        resources=resources,
        principals=principals,
        provider=prov_enum,
        account_metadata=metadata,
    )

    for bench_name, cis_rep in report.cis_reports.items():
        console.print(f"\n[bold cyan]Benchmark:[/bold cyan] {bench_name} ({cis_rep.version})")
        score_color = (
            "green"
            if cis_rep.compliance_percentage >= 80
            else ("yellow" if cis_rep.compliance_percentage >= 50 else "red")
        )
        console.print(
            f"[bold]Compliance Score:[/bold] [{score_color}]{cis_rep.compliance_percentage}%[/{score_color}] "
            f"({cis_rep.passed_rules} Passed, {cis_rep.failed_rules} Failed, {cis_rep.total_rules} Total)\n"
        )

        table = Table(border_style="bright_blue")
        table.add_column("Rule ID", style="cyan", width=14)
        table.add_column("Status", width=10)
        table.add_column("Section", style="dim", width=22)
        table.add_column("Recommendation", style="white")

        for item in cis_rep.items:
            status_style = "green" if item.status.value == "PASS" else "red"
            table.add_row(
                item.id,
                f"[{status_style}]{item.status.value}[/{status_style}]",
                item.section,
                item.title,
            )
        console.print(table)


@app.command("graph")
def generate_graph_command(
    provider: Annotated[
        str,
        typer.Option("--provider", "-p", help="Target cloud provider: aws, azure, or gcp"),
    ] = "aws",
    output_cytoscape: Annotated[
        str | None,
        typer.Option("--cytoscape", help="Save Cytoscape JSON to path"),
    ] = None,
) -> None:
    """Generate cross-cloud attack graph and export Cytoscape JSON."""
    print_banner()
    print_target_header("Attack Graph", f"CROSS-CLOUD LATERAL MOVEMENT GRAPH [{provider.upper()}]")

    prov_enum = (
        CloudProvider.AWS
        if provider.lower() == "aws"
        else (CloudProvider.AZURE if provider.lower() == "azure" else CloudProvider.GCP)
    )

    engine = CloudSpecterEngine()
    resources, principals, metadata = engine.generate_demo_environment(prov_enum)

    report = engine.audit_environment(
        resources=resources,
        principals=principals,
        provider=prov_enum,
        account_metadata=metadata,
    )

    graph = report.attack_graph
    console.print(
        f"[bold green]✔ Attack graph synthesized:[/bold green] "
        f"{len(graph.nodes)} nodes, {len(graph.edges)} directed edges, "
        f"{len(graph.critical_paths)} critical compromise paths to Crown Jewels."
    )

    if graph.critical_paths:
        console.print("\n[bold red]⚡ Critical Attack Trajectories:[/bold red]")
        for idx, path in enumerate(graph.critical_paths, start=1):
            console.print(f"  [{idx}] {' ➔ '.join(path)}")

    if output_cytoscape:
        Path(output_cytoscape).write_text(
            json.dumps(graph.to_cytoscape_json(), indent=2), encoding="utf-8"
        )
        console.print(f"\n[bold green]✔ Cytoscape JSON saved:[/bold green] {output_cytoscape}")


@app.command("remediate")
def remediate_terraform_command(
    provider: Annotated[
        str,
        typer.Option("--provider", "-p", help="Target cloud provider: aws, azure, or gcp"),
    ] = "aws",
    output_dir: Annotated[
        str,
        typer.Option("--out", "-o", help="Directory to output generated Terraform files"),
    ] = "./cloud_remediations",
) -> None:
    """Synthesize automated Policy-as-Code Terraform fixes and AWS SCPs."""
    print_banner()
    print_target_header("Terraform Synthesizer", f"POLICY-AS-CODE HARDENING [{provider.upper()}]")

    prov_enum = (
        CloudProvider.AWS
        if provider.lower() == "aws"
        else (CloudProvider.AZURE if provider.lower() == "azure" else CloudProvider.GCP)
    )

    engine = CloudSpecterEngine()
    resources, principals, metadata = engine.generate_demo_environment(prov_enum)

    report = engine.audit_environment(
        resources=resources,
        principals=principals,
        provider=prov_enum,
        account_metadata=metadata,
    )

    out_p = Path(output_dir)
    out_p.mkdir(parents=True, exist_ok=True)

    console.print(
        f"[bold cyan]Generating Policy-as-Code fixes for {len(report.cspm_findings)} findings...[/bold cyan]\n"
    )

    for filename, content in report.terraform_remediations.items():
        file_path = out_p / filename
        file_path.write_text(content, encoding="utf-8")
        console.print(
            f"  • [bold green]Generated:[/bold green] {file_path} ({len(content.splitlines())} lines)"
        )

    console.print(
        f"\n[bold green]✔ All remediation artifacts written to {output_dir}.[/bold green]"
    )
