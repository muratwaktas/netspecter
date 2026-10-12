"""
NetSpecter CLI Command: fuzz.
Executes active vulnerability probing (SQL Injection, Reflected XSS,
Path Traversal / LFI, and Open Redirects) against target URL parameters and DOM forms.
"""

from __future__ import annotations

import asyncio
import time
from typing import Annotated
from urllib.parse import urlparse

import typer
from rich.progress import Progress, SpinnerColumn, TextColumn

from netspecter.cli.ui import (
    console,
    print_banner,
    print_final_summary,
    print_target_header,
    render_findings_table,
    render_fuzz_results_table,
)
from netspecter.core.models import NetSpecterReport
from netspecter.crawler.engine import AsyncCrawlerEngine
from netspecter.fuzzer.engine import AsyncFuzzEngine
from netspecter.fuzzer.models import InjectionType
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report


def run_fuzz_command(
    url: Annotated[
        str,
        typer.Argument(
            help="Target URL to fuzz (e.g. https://example.com/item?id=1 or base site URL)"
        ),
    ],
    crawl: Annotated[
        bool,
        typer.Option(
            "--crawl/--no-crawl",
            help="Automatically crawl site to discover forms and parameterized endpoints before fuzzing",
        ),
    ] = True,
    max_depth: Annotated[
        int,
        typer.Option(
            "--max-depth", "-d", help="Crawler depth if crawling is enabled", min=1, max=5
        ),
    ] = 2,
    max_urls: Annotated[
        int,
        typer.Option("--max-urls", "-m", help="Max URLs to crawl before fuzzing", min=5, max=100),
    ] = 25,
    modules: Annotated[
        list[str] | None,
        typer.Option(
            "--modules",
            "-M",
            help="Enabled test modules (sqli, xss, lfi, open_redirect). Defaults to all.",
        ),
    ] = None,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", "-c", help="Concurrent request limit", min=1, max=50),
    ] = 10,
    delay: Annotated[
        float,
        typer.Option("--delay", help="Delay in seconds between requests", min=0.0),
    ] = 0.0,
    timeout: Annotated[
        float,
        typer.Option("--timeout", "-t", help="HTTP timeout in seconds", min=1.0),
    ] = 8.0,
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
    waf_evasion: Annotated[
        bool,
        typer.Option(
            "--waf-evasion",
            help="Enable active WAF/IPS evasion mutations (inline comments, double encoding, header spoofing)",
        ),
    ] = False,
    waf_profile: Annotated[
        str | None,
        typer.Option(
            "--waf-profile",
            help="Target WAF profile (cloudflare, aws, akamai, modsecurity, generic)",
        ),
    ] = None,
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
    """Audit web endpoints for SQLi, Reflected XSS, Path Traversal, and Open Redirects."""
    print_banner()
    print_target_header(url, "Active Web Vulnerability & Injection Fuzzer")

    # Resolve modules
    enabled_mods: list[InjectionType] = []
    if modules:
        flat_mods = [m.strip().lower() for item in modules for m in item.split(",") if m.strip()]
        for mod_str in flat_mods:
            if mod_str in ("sqli", "sql"):
                enabled_mods.append(InjectionType.SQLI)
            elif mod_str in ("xss", "cross-site"):
                enabled_mods.append(InjectionType.XSS)
            elif mod_str in ("lfi", "path", "traversal"):
                enabled_mods.append(InjectionType.LFI)
            elif mod_str in ("redirect", "open_redirect"):
                enabled_mods.append(InjectionType.OPEN_REDIRECT)
            elif mod_str in ("ssrf",):
                enabled_mods.append(InjectionType.SSRF)
    else:
        enabled_mods = list(InjectionType)

    start_time = time.perf_counter()
    crawl_report = None

    parsed_target = urlparse(url)
    has_params = bool(parsed_target.query)

    # 1. Automatic Crawling if requested and target has no direct query parameters
    if crawl and not has_params:
        console.print(
            "[cyan][*] Target has no inline query parameters. Crawling attack surface to discover forms and endpoints...[/cyan]"
        )
        with Progress(
            SpinnerColumn(spinner_name="dots"),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task(f"Mapping attack surface on {url}...", total=None)
            crawler = AsyncCrawlerEngine(
                target_url=url,
                max_depth=max_depth,
                max_urls=max_urls,
                concurrency=concurrency,
                timeout=timeout,
                probe_apis=False,
                parse_robots=True,
                headers=headers,
                cookies=cookie,
                proxy=proxy,
                http2=http2,
                retries=retries,
            )
            crawl_report = asyncio.run(crawler.crawl())
            progress.update(task, completed=True)

        forms_count = len(crawl_report.forms)
        ep_count = len([e for e in crawl_report.endpoints if e.parameters])
        console.print(
            f"[green][+] Discovered [bold]{forms_count}[/bold] forms and [bold]{ep_count}[/bold] parameterized endpoints for active audit.[/green]"
        )

    # 2. Execute Fuzzing Engine
    fuzz_engine = AsyncFuzzEngine(
        target_url=url,
        crawl_report=crawl_report,
        enabled_modules=enabled_mods,
        concurrency=concurrency,
        rate_limit_delay=delay,
        timeout=timeout,
        headers=headers,
        cookies=cookie,
        proxy=proxy,
        http2=http2,
        retries=retries,
        waf_evasion=waf_evasion,
        waf_profile=waf_profile,
    )

    targets = fuzz_engine.extract_injection_targets()
    if not targets:
        console.print(
            "[bold yellow][!] No query parameters or DOM forms found to fuzz. Provide a URL with parameters (e.g. ?id=1) or run with --crawl.[/bold yellow]"
        )
        raise typer.Exit(code=0)

    console.print(
        f"[cyan][*] Commencing active injection assessment on [bold]{len(targets)}[/bold] parameters across modules: {', '.join(m.value.upper() for m in enabled_mods)}...[/cyan]"
    )

    with Progress(
        SpinnerColumn(spinner_name="dots"),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task(f"Fuzzing {len(targets)} parameters for injections...", total=None)
        report = asyncio.run(fuzz_engine.run())
        progress.update(task, completed=True)

    elapsed = time.perf_counter() - start_time

    # Display proofs
    render_fuzz_results_table(report.vulnerabilities_found)

    # Display findings
    if report.findings:
        render_findings_table(report.findings)

    # Build top-level NetSpecterReport for exports
    netspecter_report = NetSpecterReport(
        target=url,
        scan_type="fuzz",
        scan_duration_seconds=round(elapsed, 2),
        crawl_audit=crawl_report,
        findings=report.findings,
    )
    netspecter_report.calculate_summary()

    print_final_summary(netspecter_report)

    # Export Reports
    if output_json:
        export_json_report(netspecter_report, output_json)
        console.print(f"[green][+] JSON report saved to:[/green] {output_json}")

    if output_html:
        export_html_report(netspecter_report, output_html)
        console.print(f"[green][+] Interactive HTML report saved to:[/green] {output_html}")

    if output_sarif:
        export_sarif_report(netspecter_report, output_sarif)
        console.print(f"[green][+] GitHub SARIF report saved to:[/green] {output_sarif}")
