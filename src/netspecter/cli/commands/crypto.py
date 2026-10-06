"""
NetSpecter CLI Command: crypto (tls).
Performs deep TLS/SSL cryptographic configuration assessments, protocol suite deprecation
audits, cipher suite strength classification, and X.509 certificate PKI validation.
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
    render_findings_table,
    render_tls_audit_summary_table,
    render_tls_certificate_table,
    render_tls_ciphers_table,
)
from netspecter.core.models import NetSpecterReport
from netspecter.crypto.engine import AsyncTlsAuditor
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report

app = typer.Typer(
    name="crypto",
    help="Audit TLS/SSL protocol versions, cipher suite strength, and X.509 certificate PKI.",
    no_args_is_help=True,
)


@app.command("audit")
def audit_crypto_command(
    target: Annotated[
        str,
        typer.Argument(
            help="Target hostname, IP, or URL to audit (e.g. example.com, 10.0.0.1:8443, or https://api.corp.net)."
        ),
    ],
    port: Annotated[
        int | None,
        typer.Option(
            "--port", "-p", help="Target port override (defaults to 443)", min=1, max=65535
        ),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout", "-t", help="Handshake socket timeout in seconds", min=1.0, max=30.0
        ),
    ] = 4.0,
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
    """Audit TLS/SSL protocols, cipher suites, SWEET32/BEAST flaws, and X.509 certificate."""
    print_banner()
    print_target_header(target, "CRYPTOGRAPHIC & TLS PROTOCOL SUITE AUDIT")

    auditor = AsyncTlsAuditor(timeout=timeout)

    with Progress(
        SpinnerColumn(style="bold cyan"),
        TextColumn(
            "[bold cyan]Probing TLS protocols, cipher suites & certificate chain...[/bold cyan]"
        ),
        transient=True,
    ) as progress:
        progress.add_task("audit", total=None)
        start_t = time.perf_counter()
        report = asyncio.run(auditor.audit(target=target, port_override=port))
        elapsed = time.perf_counter() - start_t

    # 1. Render Cryptographic Assessment Tables
    render_tls_audit_summary_table(report)

    if report.ciphers:
        render_tls_ciphers_table(report.ciphers)

    if report.certificate:
        render_tls_certificate_table(report.certificate)

    # Convert to standard WebFindings for report export
    web_findings = [f.to_web_finding() for f in report.findings]
    if web_findings:
        render_findings_table(web_findings)

    # 2. Build unified NetSpecterReport
    unified_report = NetSpecterReport(
        target=f"{report.host}:{report.port}",
        scan_type="crypto",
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
