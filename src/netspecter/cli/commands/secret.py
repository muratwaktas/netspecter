"""
NetSpecter CLI Command: secret.
Audits web pages, JavaScript assets, API responses, and local files for exposed
cloud credentials, private keys, SaaS tokens, database URIs, and PII.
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
    render_secrets_table,
)
from netspecter.core.models import NetSpecterReport
from netspecter.crawler.engine import AsyncCrawlerEngine
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report
from netspecter.secrets.engine import AsyncSecretScanner

app = typer.Typer(
    name="secret",
    help="Hunt for exposed cloud keys, private certificates, SaaS tokens, database URIs, and PII.",
    no_args_is_help=True,
)


@app.command("scan")
def scan_secrets_command(
    target: Annotated[
        str,
        typer.Argument(
            help="Target URL (e.g. https://example.com) or path to local file/directory to inspect."
        ),
    ],
    crawl: Annotated[
        bool,
        typer.Option(
            "--crawl/--no-crawl",
            help="Crawl site to discover and scan all JavaScript assets and pages",
        ),
    ] = False,
    depth: Annotated[
        int,
        typer.Option("--depth", "-d", help="Max crawl depth when --crawl is enabled", min=1, max=5),
    ] = 2,
    max_urls: Annotated[
        int,
        typer.Option("--max-urls", "-m", help="Max URLs to crawl", min=1, max=100),
    ] = 25,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", "-c", help="Concurrent request limit", min=1, max=50),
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
            help="Custom HTTP Cookie string (e.g. -C 'session=xyz')",
        ),
    ] = None,
    proxy: Annotated[
        str | None,
        typer.Option("--proxy", help="Upstream HTTP/SOCKS proxy"),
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
    verify: Annotated[
        bool,
        typer.Option(
            "--verify/--no-verify",
            help="Perform active, non-destructive live API verification of discovered secrets against provider endpoints",
        ),
    ] = False,
    output_html: Annotated[
        str | None, typer.Option("--html", help="Path to save interactive HTML report")
    ] = None,
    output_json: Annotated[
        str | None, typer.Option("--json", help="Path to save structured JSON report")
    ] = None,
    output_sarif: Annotated[
        str | None, typer.Option("--sarif", help="Path to save GitHub SARIF report")
    ] = None,
) -> None:
    """Audit web pages, scripts, or local files for leaked credentials, private keys, and tokens."""
    print_banner()
    print_target_header(target, "High-Precision Secret & Credential Hunter")

    start_time = time.perf_counter()
    crawl_report = None

    # 1. Optional Crawler Phase (if target is a remote URL and --crawl is enabled)
    if crawl and target.startswith(("http://", "https://")):
        console.print(
            f"[bold cyan]🕷️ Crawling attack surface to discover endpoints and JavaScript bundles for {target}...[/bold cyan]"
        )
        with console.status("[cyan]Mapping scripts and sub-resources...[/cyan]"):
            crawler = AsyncCrawlerEngine(
                target_url=target,
                max_depth=depth,
                max_urls=max_urls,
                concurrency=concurrency,
                headers=headers,
                cookies=cookie,
                proxy=proxy,
                http2=http2,
                retries=retries,
            )
            crawl_report = asyncio.run(crawler.crawl())
            console.print(
                f"[green][+] Discovered [bold]{len(crawl_report.endpoints)}[/bold] assets for credential inspection.[/green]"
            )

    # 2. Secret Scanning Engine Execution
    audit_label = (
        "Auditing assets & actively verifying live credentials against cloud APIs..."
        if verify
        else "Auditing assets for exposed cloud credentials, private keys, and SaaS tokens..."
    )
    console.print(f"\n[cyan][*] {audit_label}[/cyan]")
    with Progress(
        SpinnerColumn(spinner_name="dots"),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task_msg = (
            "Evaluating signatures, Shannon entropy & live canary verifiers..."
            if verify
            else "Evaluating high-precision regex & Shannon entropy..."
        )
        task = progress.add_task(task_msg, total=None)
        scanner = AsyncSecretScanner(
            target=target,
            crawl_report=crawl_report,
            concurrency=concurrency,
            headers=headers,
            cookies=cookie,
            proxy=proxy,
            http2=http2,
            retries=retries,
            verify=verify,
        )
        report = asyncio.run(scanner.run())
        progress.update(task, completed=True)

    elapsed = time.perf_counter() - start_time

    # 3. Render Results
    render_secrets_table(report.findings)

    # Convert to standard WebFindings for report export
    web_findings = [f.to_web_finding() for f in report.findings]
    if web_findings:
        render_findings_table(web_findings)

    netspecter_report = NetSpecterReport(
        target=target,
        scan_type="secret",
        duration_seconds=round(elapsed, 2),
        all_findings=web_findings,
    )
    netspecter_report.calculate_summary()
    print_final_summary(netspecter_report)

    # 4. Export Reports
    if output_json:
        export_json_report(netspecter_report, output_json)
        console.print(f"[green][+] JSON report saved to:[/green] {output_json}")

    if output_html:
        export_html_report(netspecter_report, output_html)
        console.print(f"[green][+] Interactive HTML report saved to:[/green] {output_html}")

    if output_sarif:
        export_sarif_report(netspecter_report, output_sarif)
        console.print(f"[green][+] GitHub SARIF report saved to:[/green] {output_sarif}")


# Register hunt command as alias for scan
app.command("hunt", help="Hunt for exposed secrets with optional active live verification.")(
    scan_secrets_command
)
