"""NetSpecter CLI Command: crawl.

Performs asynchronous web attack surface mapping, endpoint discovery,
DOM form parsing with CSRF checks, and API/Swagger/GraphQL prober.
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
    render_crawl_table,
    render_findings_table,
)
from netspecter.core.models import NetSpecterReport
from netspecter.crawler.engine import AsyncCrawlerEngine
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report


def run_crawl_command(
    url: Annotated[str, typer.Argument(help="Target base URL (e.g. https://example.com)")],
    depth: Annotated[
        int, typer.Option("--depth", "-d", help="Maximum link traversal depth", min=1, max=5)
    ] = 2,
    max_urls: Annotated[
        int,
        typer.Option(
            "--max-urls", "-m", help="Maximum URLs to discover and fetch", min=1, max=1000
        ),
    ] = 50,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", "-c", help="Concurrent asynchronous workers", min=1, max=50),
    ] = 10,
    delay: Annotated[
        float, typer.Option("--delay", help="Rate limiting delay in seconds between requests")
    ] = 0.0,
    no_probe_apis: Annotated[
        bool,
        typer.Option(
            "--no-probe-apis", help="Disable active Swagger/OpenAPI and GraphQL schema probing"
        ),
    ] = False,
    no_robots: Annotated[
        bool, typer.Option("--no-robots", help="Disable parsing and auditing of robots.txt")
    ] = False,
    proxy: Annotated[
        str | None,
        typer.Option("--proxy", help="Upstream HTTP/HTTPS proxy (e.g. http://127.0.0.1:8080)"),
    ] = None,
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
    timeout: Annotated[
        float, typer.Option("--timeout", "-t", help="HTTP timeout in seconds")
    ] = 10.0,
    output_html: Annotated[
        str | None, typer.Option("--html", help="Path to save HTML report")
    ] = None,
    output_json: Annotated[
        str | None, typer.Option("--json", help="Path to save JSON report")
    ] = None,
    output_sarif: Annotated[
        str | None, typer.Option("--sarif", help="Path to save GitHub SARIF report")
    ] = None,
) -> None:
    """Discovers web endpoints, DOM forms, API routes, and audits form & parameter security."""
    print_banner()
    print_target_header(url, "Web Attack Surface Crawler & DOM Mapper")

    start_time = time.perf_counter()
    report = NetSpecterReport(target=url, scan_type="web_crawl")

    crawl_report = None
    all_findings = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}"),
        transient=True,
    ) as progress:
        task = progress.add_task(f"Crawling {url} (depth={depth}, max={max_urls})...", total=None)

        crawler = AsyncCrawlerEngine(
            target_url=url,
            max_depth=depth,
            max_urls=max_urls,
            concurrency=concurrency,
            rate_limit_delay=delay,
            timeout=timeout,
            proxy=proxy,
            probe_apis=not no_probe_apis,
            parse_robots=not no_robots,
            headers=headers,
            cookies=cookie,
            http2=http2,
            retries=retries,
        )

        try:
            crawl_report = asyncio.run(crawler.crawl())
            all_findings = list(crawl_report.findings)
        except Exception as e:
            console.print(f"[bold red]Crawler error: {e}[/bold red]")

        progress.remove_task(task)

    report.duration_seconds = round(time.perf_counter() - start_time, 2)

    if crawl_report:
        report.crawl_audit = crawl_report
        report.calculate_summary()

        render_crawl_table(crawl_report)

        if all_findings:
            render_findings_table(all_findings)
        else:
            console.print(
                "[bold green][OK] No high-risk form or endpoint vulnerabilities detected.[/bold green]"
            )

    print_final_summary(report)

    # Multi-format exports
    if output_html:
        export_html_report(report, output_html)
        console.print(f"[green]HTML report exported to: {output_html}[/green]")
    if output_json:
        export_json_report(report, output_json)
        console.print(f"[green]JSON report exported to: {output_json}[/green]")
    if output_sarif:
        export_sarif_report(report, output_sarif)
        console.print(f"[green]SARIF report exported to: {output_sarif}[/green]")
