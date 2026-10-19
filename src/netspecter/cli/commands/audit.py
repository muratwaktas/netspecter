"""
NetSpecter CLI Command: audit.
Executes non-destructive OWASP web security audits against an HTTP/HTTPS endpoint.
"""

from __future__ import annotations

import asyncio
import time
from typing import Annotated

import typer
from rich.panel import Panel
from rich.text import Text

from netspecter.cli.ui import (
    console,
    print_banner,
    print_final_summary,
    print_target_header,
    render_findings_table,
)
from netspecter.core.models import NetSpecterReport
from netspecter.exploit.chaining import VulnerabilityChainingEngine
from netspecter.reporting.executive import export_executive_report
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report
from netspecter.web.engine import audit_web_target


def run_audit_command(
    url: Annotated[str, typer.Argument(help="Target web endpoint URL (e.g. https://example.com)")],
    no_disclosure: Annotated[
        bool, typer.Option("--no-disclosure", help="Skip checking for sensitive file paths")
    ] = False,
    no_cors: Annotated[
        bool, typer.Option("--no-cors", help="Skip CORS misconfiguration probes")
    ] = False,
    no_graphql: Annotated[
        bool,
        typer.Option("--no-graphql", help="Skip checking for GraphQL endpoints and introspection"),
    ] = False,
    no_crlf: Annotated[
        bool, typer.Option("--no-crlf", help="Skip CRLF injection and response splitting tests")
    ] = False,
    no_ssti: Annotated[
        bool, typer.Option("--no-ssti", help="Skip Server-Side Template Injection tests")
    ] = False,
    no_redirects: Annotated[
        bool, typer.Option("--no-redirects", help="Skip Open Redirect vulnerability tests")
    ] = False,
    no_standards: Annotated[
        bool,
        typer.Option(
            "--no-standards", help="Skip enterprise security standards compliance evaluation"
        ),
    ] = False,
    no_xss: Annotated[
        bool, typer.Option("--no-xss", help="Skip Cross-Site Scripting (Reflected & DOM XSS) tests")
    ] = False,
    no_sqli: Annotated[
        bool, typer.Option("--no-sqli", help="Skip Error-Based & Boolean-Blind SQL Injection tests")
    ] = False,
    no_cmdi: Annotated[
        bool, typer.Option("--no-cmdi", help="Skip OS Command Injection tests")
    ] = False,
    no_traversal: Annotated[
        bool,
        typer.Option("--no-traversal", help="Skip Path Traversal & Local File Inclusion tests"),
    ] = False,
    no_nosqli: Annotated[
        bool, typer.Option("--no-nosqli", help="Skip NoSQL Injection operator tests")
    ] = False,
    no_smuggling: Annotated[
        bool, typer.Option("--no-smuggling", help="Skip HTTP Request Smuggling desync tests")
    ] = False,
    no_cache: Annotated[
        bool, typer.Option("--no-cache", help="Skip Web Cache Poisoning & Deception tests")
    ] = False,
    no_websocket: Annotated[
        bool, typer.Option("--no-websocket", help="Skip WebSocket & CSWSH handshake tests")
    ] = False,
    no_idor: Annotated[
        bool, typer.Option("--no-idor", help="Skip Broken Object Level Authorization (IDOR) tests")
    ] = False,
    no_race: Annotated[
        bool, typer.Option("--no-race", help="Skip Concurrency Limit-Overrun (TOCTOU) race tests")
    ] = False,
    no_oauth: Annotated[
        bool, typer.Option("--no-oauth", help="Skip OAuth 2.0 & OIDC flow security tests")
    ] = False,
    timeout: Annotated[
        float, typer.Option("--timeout", "-t", help="HTTP request timeout in seconds")
    ] = 8.0,
    headers: Annotated[
        list[str] | None,
        typer.Option(
            "--header",
            "-H",
            help="Custom HTTP request header (e.g. -H 'Authorization: Bearer token')",
        ),
    ] = None,
    cookie: Annotated[
        str | None,
        typer.Option(
            "--cookie", "-C", help="Custom HTTP Cookie string (e.g. -C 'session=xyz; token=123')"
        ),
    ] = None,
    proxy: Annotated[
        str | None,
        typer.Option("--proxy", help="Upstream HTTP/SOCKS proxy (e.g. http://127.0.0.1:8080)"),
    ] = None,
    http2: Annotated[
        bool,
        typer.Option("--http2/--no-http2", help="Enable or disable HTTP/2 protocol multiplexing"),
    ] = True,
    retries: Annotated[
        int,
        typer.Option(
            "--retries", help="Max retry attempts on 429/503 and transient errors", min=0, max=10
        ),
    ] = 3,
    output_html: Annotated[
        str | None, typer.Option("--html", help="Path to save HTML report")
    ] = None,
    output_executive: Annotated[
        str | None,
        typer.Option("--executive", "-e", help="Path to save C-Level Executive HTML report"),
    ] = None,
    output_json: Annotated[
        str | None, typer.Option("--json", help="Path to save JSON report")
    ] = None,
    output_sarif: Annotated[
        str | None, typer.Option("--sarif", help="Path to save GitHub SARIF report")
    ] = None,
) -> None:
    """Audits a web application for OWASP Top 10 configuration flaws, headers, cookies, and TLS."""
    print_banner()
    print_target_header(url, "Web Security Audit")

    start_time = time.perf_counter()
    report = NetSpecterReport(target=url, scan_type="web_audit")

    with console.status(f"[bold cyan]Auditing web security posture for {url}...[/bold cyan]"):
        web_audit = asyncio.run(
            audit_web_target(
                target_url=url,
                check_disclosure=not no_disclosure,
                check_cors=not no_cors,
                check_graphql=not no_graphql,
                check_crlf=not no_crlf,
                check_ssti=not no_ssti,
                check_redirects=not no_redirects,
                check_standards=not no_standards,
                check_xss=not no_xss,
                check_sqli=not no_sqli,
                check_nosqli=not no_nosqli,
                check_cmdi=not no_cmdi,
                check_traversal=not no_traversal,
                check_smuggling=not no_smuggling,
                check_cache=not no_cache,
                check_websocket=not no_websocket,
                check_idor=not no_idor,
                check_race=not no_race,
                check_oauth=not no_oauth,
                timeout=timeout,
                headers=headers,
                cookies=cookie,
                proxy=proxy,
                http2=http2,
                retries=retries,
            )
        )

    report.web_audits = [web_audit]
    report.all_findings = list(web_audit.findings)

    # Correlate multi-stage exploit chains
    report.vulnerability_chains = VulnerabilityChainingEngine.correlate_findings(
        report.all_findings, report=report
    )

    report.duration_seconds = round(time.perf_counter() - start_time, 2)
    report.calculate_summary()

    # Display Tech Stack & Overview
    tech_str = ", ".join(web_audit.tech_stack) or "Standard Web Stack"
    meta_text = Text()
    meta_text.append(f"HTTP Status:     {web_audit.status_code}\n", style="bold green")
    meta_text.append(f"Server Banner:   {web_audit.server_banner or 'None'}\n", style="white")
    meta_text.append(f"Technologies:    {tech_str}\n", style="cyan")
    if web_audit.tls_audit:
        tls = web_audit.tls_audit
        meta_text.append(
            f"TLS Grade:       {tls.grade} ({tls.version or 'N/A'}, expires in {tls.days_left} days)\n",
            style="magenta",
        )

    console.print(
        Panel(meta_text, title="[bold cyan]TARGET WEB PROFILE[/bold cyan]", border_style="cyan")
    )
    console.print()

    # Display Findings Table
    render_findings_table(web_audit.findings)
    print_final_summary(report)

    # Export Reports
    if output_html:
        path = export_html_report(report, output_html)
        console.print(
            f"[bold green]✔ Technical HTML Report saved to: [cyan]{path}[/cyan][/bold green]"
        )

    if output_executive:
        exec_path = export_executive_report(report, output_executive)
        console.print(
            f"[bold green]✔ C-Level Executive Pentest Report saved to: [cyan]{exec_path}[/cyan][/bold green]"
        )

    if output_json:
        path = export_json_report(report, output_json)
        console.print(f"[bold green]✔ JSON Report saved to: [cyan]{path}[/cyan][/bold green]")

    if output_sarif:
        path = export_sarif_report(report, output_sarif)
        console.print(
            f"[bold green]✔ SARIF Report (GitHub Security) saved to: [cyan]{path}[/cyan][/bold green]"
        )
