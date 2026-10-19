"""
NetSpecter CLI Command: cloud.
Performs reconnaissance and vulnerability auditing on Amazon S3, Google Cloud Storage,
Azure Blob containers, exposed Docker / Kubernetes orchestrators, IMDS SSRF endpoints,
and JSON Web Token (JWT) integrity.
"""

from __future__ import annotations

import asyncio
import time
from typing import Annotated

import typer
from rich.progress import Progress, SpinnerColumn, TextColumn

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
from netspecter.core.models import NetSpecterReport
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report

app = typer.Typer(
    name="cloud",
    help="Audit cloud storage buckets (S3/GCS/Azure), Docker/K8s daemons, IMDS SSRF, and JWTs.",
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
