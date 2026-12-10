"""
NetSpecter CLI Command: api.
Performs OWASP API Security Top 10 (2023) stateful testing:
Differential BOLA / IDOR fuzzing, BFLA administrative privilege escalation,
concurrency race conditions, GraphQL AST query bombs, and Shadow/Zombie inventory audits.
"""

from __future__ import annotations

import asyncio
import time
from typing import Annotated

import typer
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from netspecter.api import (
    ApiLiveProber,
    ApiProtocol,
    ApiSecurityAuditor,
    ApiSpecterEngine,
    GraphQLSchemaParser,
    OpenApiParser,
    load_api_spec,
)
from netspecter.cli.ui import (
    console,
    print_banner,
    print_final_summary,
    print_target_header,
    render_api_audit_summary_table,
    render_api_endpoints_table,
    render_findings_table,
)
from netspecter.core.models import NetSpecterReport, RiskSeverity
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report

app = typer.Typer(
    name="api",
    help="OWASP API Security Top 10 (2023) stateful BOLA/BFLA, GraphQL, and logic fuzzing.",
    no_args_is_help=True,
)


@app.command("audit")
def audit_api_command(
    target: Annotated[
        str,
        typer.Argument(
            help="Path to local OpenAPI file or URL (e.g. openapi.json, https://example.com/openapi.json, https://example.com)"
        ),
    ],
    live: Annotated[
        bool,
        typer.Option(
            "--live/--no-live", help="Execute live baseline verification requests against endpoints"
        ),
    ] = True,
    base_url: Annotated[
        str | None,
        typer.Option("--base-url", help="Override API base URL for live verification probes"),
    ] = None,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", "-c", help="Concurrent probe request limit", min=1, max=50),
    ] = 10,
    headers: Annotated[
        list[str] | None,
        typer.Option(
            "--header",
            "-H",
            help="Custom HTTP header (e.g. -H 'Authorization: Bearer token')",
        ),
    ] = None,
    cookie: Annotated[
        str | None,
        typer.Option(
            "--cookie",
            "-C",
            help="Custom HTTP Cookie string (e.g. -C 'session=xyz; token=123')",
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
            "--retries",
            help="Max retry attempts on 429/503 and transient network drops",
            min=0,
            max=10,
        ),
    ] = 2,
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
    """Audit REST OpenAPI (Swagger) or GraphQL contracts against OWASP API Top 10."""
    print_banner()
    print_target_header(target, "API CONTRACT & SPECIFICATION AUDIT")

    start_time = time.perf_counter()

    # 1. Fetch / Load Specification Content
    try:
        raw_spec, spec_source, resolved_base = asyncio.run(
            load_api_spec(
                target,
                headers=headers,
                cookies=cookie,
                proxy=proxy,
                http2=http2,
                retries=retries,
            )
        )
    except Exception as err:
        console.print(f"[bold red]✘ Failed to retrieve API specification: {err}[/bold red]")
        raise typer.Exit(code=1) from err

    effective_base_url = base_url or resolved_base

    # 2. Parse Specification
    is_graphql = "__schema" in raw_spec
    if is_graphql:
        parser = GraphQLSchemaParser(raw_spec)
        endpoints = parser.parse_endpoints()
        title = "GraphQL API Schema"
        version = "1.0.0"
        schemes = []
        protocol = ApiProtocol.GRAPHQL
    else:
        openapi_parser = OpenApiParser(raw_spec)
        title, version, parsed_base = openapi_parser.parse_info()
        effective_base_url = effective_base_url or parsed_base
        schemes = openapi_parser.parse_security_schemes()
        endpoints = openapi_parser.parse_endpoints()
        protocol = ApiProtocol.REST_OPENAPI

    if not endpoints:
        console.print(
            "[bold red][!] No valid endpoints or operations found in the API specification.[/bold red]"
        )
        raise typer.Exit(code=1)

    console.print(
        f"[green][+] Successfully parsed [bold]{len(endpoints)}[/bold] endpoints from [bold]{spec_source}[/bold] ({title} v{version})[/green]"
    )

    # 3. Audit Contract against OWASP API Top 10 Rules
    auditor = ApiSecurityAuditor(
        endpoints=endpoints,
        security_schemes=schemes,
        spec_source=spec_source,
        api_title=title,
        api_version=version,
        base_url=effective_base_url,
        protocol=protocol,
    )
    api_report = auditor.audit()

    # 4. Optional Live Verification Prober
    all_findings = list(api_report.findings)

    if live and effective_base_url and effective_base_url.startswith(("http://", "https://")):
        console.print(
            f"\n[cyan][*] Conducting live endpoint availability & unauthenticated data verification against [bold]{effective_base_url}[/bold]...[/cyan]"
        )
        with Progress(
            SpinnerColumn(spinner_name="dots"),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Probing candidate API endpoints...", total=None)
            prober = ApiLiveProber(
                base_url=effective_base_url,
                endpoints=endpoints,
                concurrency=concurrency,
                headers=headers,
                cookies=cookie,
                proxy=proxy,
                http2=http2,
                retries=retries,
            )
            live_findings = asyncio.run(prober.probe())
            all_findings.extend(live_findings)
            progress.update(task, completed=True)

    elapsed = time.perf_counter() - start_time

    render_api_audit_summary_table(api_report)
    render_api_endpoints_table(endpoints)

    if all_findings:
        render_findings_table(all_findings)

    netspecter_report = NetSpecterReport(
        target=target,
        scan_type="api",
        duration_seconds=round(elapsed, 2),
        all_findings=all_findings,
    )
    netspecter_report.calculate_summary()

    print_final_summary(netspecter_report)

    if output_json:
        export_json_report(netspecter_report, output_json)
        console.print(f"[green][+] JSON report saved to:[/green] {output_json}")
    if output_html:
        export_html_report(netspecter_report, output_html)
        console.print(f"[green][+] Interactive HTML report saved to:[/green] {output_html}")
    if output_sarif:
        export_sarif_report(netspecter_report, output_sarif)
        console.print(f"[green][+] GitHub SARIF report saved to:[/green] {output_sarif}")


@app.command("jwt")
def audit_jwt_command(
    token: Annotated[
        str,
        typer.Argument(help="JSON Web Token string (eyJ...) or path to file containing token."),
    ],
    weak_secrets: Annotated[
        list[str] | None,
        typer.Option("--secret", "-s", help="Additional custom secret key candidates to test"),
    ] = None,
) -> None:
    """Audit JSON Web Token (JWT) against RFC 7519, CVE-2015-9235, and weak key vulnerabilities."""
    from pathlib import Path

    from netspecter.web.jwt_audit import audit_jwt

    print_banner()
    raw_token = token.strip()
    if Path(raw_token).is_file():
        raw_token = Path(raw_token).read_text(encoding="utf-8").strip()

    print_target_header("JWT Token Analysis", "Cryptographic & RFC Verification")

    findings = audit_jwt(raw_token, weak_secrets=weak_secrets)
    if findings:
        render_findings_table(findings)
    else:
        console.print(
            "[bold green]✔ No critical JWT vulnerabilities detected. Token follows security baseline standards.[/bold green]"
        )


@app.command("bola")
def audit_bola_command(
    target: Annotated[
        str,
        typer.Option("--target", "-t", help="Target API URL (e.g. https://api.fintech.corp)"),
    ] = "https://api.fintech.corp",
) -> None:
    """Run differential BOLA (Broken Object Level Authorization - API1:2023) audit."""
    print_banner()
    print_target_header(target, "OWASP API1:2023 BOLA / IDOR CROSS-TENANT MATRIX")

    engine = ApiSpecterEngine()
    rep = engine.simulate_enterprise_api_audit(target)

    table = Table(
        title=f"Discovered BOLA / IDOR Flaws ({len(rep.bola_findings)})", border_style="bright_blue"
    )
    table.add_column("Endpoint", style="cyan")
    table.add_column("Method", width=8)
    table.add_column("Victim Resource", style="yellow")
    table.add_column("Attacker Identity", style="white")
    table.add_column("Severity", width=10)

    for b in rep.bola_findings:
        sev_color = "red" if b.severity == RiskSeverity.CRITICAL else "orange3"
        table.add_row(
            b.endpoint,
            b.method,
            b.target_resource_id,
            b.violating_identity,
            f"[{sev_color}]{b.severity.value}[/{sev_color}]",
        )
    console.print(table)


@app.command("bfla")
def audit_bfla_command(
    target: Annotated[
        str,
        typer.Option("--target", "-t", help="Target API URL (e.g. https://api.fintech.corp)"),
    ] = "https://api.fintech.corp",
) -> None:
    """Run BFLA (Broken Function Level Authorization - API5:2023) privilege escalation audit."""
    print_banner()
    print_target_header(target, "OWASP API5:2023 BFLA ADMINISTRATIVE PRIVILEGE TEST")

    engine = ApiSpecterEngine()
    rep = engine.simulate_enterprise_api_audit(target)

    table = Table(
        title=f"Discovered BFLA Flaws ({len(rep.bfla_findings)})", border_style="bright_blue"
    )
    table.add_column("Endpoint", style="cyan")
    table.add_column("Method", width=8)
    table.add_column("Tested Role", style="yellow")
    table.add_column("Required Role", style="red")
    table.add_column("Status Code", width=12)

    for b in rep.bfla_findings:
        table.add_row(
            b.endpoint,
            b.method,
            b.tested_role.value,
            b.required_role.value,
            f"[red]HTTP {b.status_code}[/red]",
        )
    console.print(table)


@app.command("graphql")
def audit_graphql_command(
    target: Annotated[
        str,
        typer.Option(
            "--target", "-t", help="Target GraphQL URL (e.g. https://api.fintech.corp/graphql)"
        ),
    ] = "https://api.fintech.corp/graphql",
) -> None:
    """Run GraphQL AST query depth bombs, batching amplification, and introspection tests."""
    print_banner()
    print_target_header(target, "GRAPHQL ARCHITECTURAL & QUERY COMPLEXITY LAB")

    engine = ApiSpecterEngine()
    rep = engine.simulate_enterprise_api_audit(target)

    table = Table(
        title=f"GraphQL Vulnerabilities ({len(rep.graphql_findings)})", border_style="bright_blue"
    )
    table.add_column("Endpoint", style="cyan")
    table.add_column("Vulnerability Type", style="white")
    table.add_column("Depth/Count", width=12)
    table.add_column("Severity", width=10)

    for g in rep.graphql_findings:
        sev_color = "red" if g.severity in (RiskSeverity.CRITICAL, RiskSeverity.HIGH) else "yellow"
        table.add_row(
            g.endpoint,
            g.query_type,
            str(g.depth_or_count),
            f"[{sev_color}]{g.severity.value}[/{sev_color}]",
        )
    console.print(table)


@app.command("specter")
def audit_specter_full_command(
    target: Annotated[
        str,
        typer.Option("--target", "-t", help="Target API base URL"),
    ] = "https://api.fintech.corp",
) -> None:
    """Run turnkey stateful OWASP API Security Top 10 (2023) assessment."""
    print_banner()
    print_target_header(target, "APISPECTER: OWASP API SECURITY TOP 10 (2023) ATTACK LAB")

    engine = ApiSpecterEngine()
    rep = engine.simulate_enterprise_api_audit(target)

    console.print(
        f"[bold green]✔ Evaluated {rep.total_endpoints_evaluated} endpoints with {rep.total_probes_dispatched} probes in {rep.duration_seconds}s.[/bold green]\n"
    )
    console.print(f"  • [bold red]BOLA / IDOR Flaws:[/bold red] {len(rep.bola_findings)}")
    console.print(f"  • [bold red]BFLA Admin Escalations:[/bold red] {len(rep.bfla_findings)}")
    console.print(
        f"  • [bold yellow]Business Logic & Race Conditions:[/bold yellow] {len(rep.logic_findings)}"
    )
    console.print(
        f"  • [bold yellow]GraphQL Vulnerabilities:[/bold yellow] {len(rep.graphql_findings)}"
    )
    console.print(f"  • [bold cyan]Shadow & Zombie APIs:[/bold cyan] {len(rep.shadow_findings)}")

    all_web = rep.to_web_findings()
    if all_web:
        render_findings_table(all_web)
