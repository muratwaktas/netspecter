"""
NetSpecter CLI Command: template.
Executes declarative Nuclei-style YAML vulnerability, exposure,
and technology identification templates against target web endpoints.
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
    render_template_matches_table,
    render_templates_table,
)
from netspecter.core.models import NetSpecterReport
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report
from netspecter.templates.loader import TemplateLoader
from netspecter.templates.runner import TemplateEngine

app = typer.Typer(
    name="template",
    help="Declarative Nuclei-style YAML community vulnerability & security template scanner.",
    no_args_is_help=True,
)


@app.command("run")
def run_templates(
    target: Annotated[
        str,
        typer.Argument(help="Target base URL or hostname (e.g. https://example.com)"),
    ],
    templates_path: Annotated[
        str | None,
        typer.Option(
            "--templates",
            "-T",
            help="Custom template file or directory path (loads alongside built-ins)",
        ),
    ] = None,
    tags: Annotated[
        list[str] | None,
        typer.Option(
            "--tags",
            "-t",
            help="Filter templates by tag (e.g. -t exposure -t misconfig)",
        ),
    ] = None,
    severity: Annotated[
        list[str] | None,
        typer.Option(
            "--severity",
            "-s",
            help="Filter templates by severity (e.g. -s high -s critical)",
        ),
    ] = None,
    template_id: Annotated[
        list[str] | None,
        typer.Option(
            "--id",
            help="Execute only specific template IDs (e.g. --id env-file-disclosure)",
        ),
    ] = None,
    exclude_tags: Annotated[
        list[str] | None,
        typer.Option(
            "--exclude-tags",
            help="Exclude templates containing specified tags",
        ),
    ] = None,
    exclude_id: Annotated[
        list[str] | None,
        typer.Option(
            "--exclude-id",
            help="Exclude specific template IDs from execution",
        ),
    ] = None,
    no_builtin: Annotated[
        bool,
        typer.Option(
            "--no-builtin",
            help="Do not load built-in community templates (run only custom -T templates)",
        ),
    ] = False,
    concurrency: Annotated[
        int,
        typer.Option(
            "--concurrency",
            "-c",
            help="Concurrent template execution limit",
            min=1,
            max=100,
        ),
    ] = 10,
    delay: Annotated[
        float,
        typer.Option(
            "--delay",
            help="Rate limiting delay in seconds between requests",
            min=0.0,
        ),
    ] = 0.0,
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout",
            help="HTTP connection and read timeout in seconds",
        ),
    ] = 10.0,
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
        typer.Option(
            "--proxy",
            help="Upstream HTTP/SOCKS proxy (e.g. http://127.0.0.1:8080)",
        ),
    ] = None,
    http2: Annotated[
        bool,
        typer.Option(
            "--http2/--no-http2",
            help="Enable or disable HTTP/2 protocol multiplexing",
        ),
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
        str | None,
        typer.Option("--html", help="Path to save interactive HTML report"),
    ] = None,
    output_json: Annotated[
        str | None,
        typer.Option("--json", help="Path to save structured JSON report"),
    ] = None,
    output_sarif: Annotated[
        str | None,
        typer.Option("--sarif", help="Path to save GitHub SARIF report"),
    ] = None,
) -> None:
    """Execute YAML vulnerability and misconfiguration templates against a target."""
    print_banner()
    print_target_header(target, "YAML Security Template Scanner")

    # Load templates
    include_builtin = not no_builtin
    loaded_templates = TemplateLoader.load_templates(
        custom_path=templates_path,
        include_builtin=include_builtin,
    )

    if not loaded_templates:
        console.print(
            "[bold red][!] No valid templates found to execute. Check path or remove --no-builtin.[/bold red]"
        )
        raise typer.Exit(code=1)

    # Flatten any comma-separated tags or severities
    flat_tags: list[str] | None = None
    if tags:
        flat_tags = [t.strip() for item in tags for t in item.split(",") if t.strip()]

    flat_sevs: list[str] | None = None
    if severity:
        flat_sevs = [s.strip() for item in severity for s in item.split(",") if s.strip()]

    active_templates = TemplateLoader.filter_templates(
        loaded_templates,
        tags=flat_tags,
        severities=flat_sevs,
        ids=template_id,
        exclude_tags=exclude_tags,
        exclude_ids=exclude_id,
    )

    if not active_templates:
        console.print(
            f"[bold yellow][!] Filter criteria yielded 0 matching templates (out of {len(loaded_templates)} available).[/bold yellow]"
        )
        raise typer.Exit(code=0)

    console.print(
        f"[cyan][*] Loaded [bold]{len(active_templates)}[/bold] security templates for evaluation against [bold]{target}[/bold][/cyan]"
    )

    start_time = time.time()

    engine = TemplateEngine(
        base_url=target,
        templates=active_templates,
        concurrency=concurrency,
        rate_limit_delay=delay,
        timeout=timeout,
        headers=headers,
        cookies=cookie,
        proxy=proxy,
        http2=http2,
        retries=retries,
    )

    with Progress(
        SpinnerColumn(spinner_name="dots"),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task(
            f"Evaluating {len(active_templates)} community rules...", total=None
        )
        report = asyncio.run(engine.run())
        progress.update(task, completed=True)

    elapsed_time = time.time() - start_time

    # Display matches
    render_template_matches_table(report.matches)

    # Render findings table
    if report.findings:
        render_findings_table(report.findings)

    # Build top-level NetSpecterReport for exports & summary
    netspecter_report = NetSpecterReport(
        target=target,
        scan_type="template",
        scan_duration_seconds=round(elapsed_time, 2),
        web_audit=None,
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


@app.command("list")
def list_templates(
    templates_path: Annotated[
        str | None,
        typer.Option(
            "--templates",
            "-T",
            help="Custom template file or directory path",
        ),
    ] = None,
    tags: Annotated[
        list[str] | None,
        typer.Option(
            "--tags",
            "-t",
            help="Filter by tag (e.g. -t exposure)",
        ),
    ] = None,
    severity: Annotated[
        list[str] | None,
        typer.Option(
            "--severity",
            "-s",
            help="Filter by severity (e.g. -s critical)",
        ),
    ] = None,
    no_builtin: Annotated[
        bool,
        typer.Option(
            "--no-builtin",
            help="Do not list built-in community templates",
        ),
    ] = False,
) -> None:
    """List available vulnerability and security audit templates."""
    print_banner()

    loaded = TemplateLoader.load_templates(
        custom_path=templates_path,
        include_builtin=not no_builtin,
    )

    flat_tags = [t.strip() for item in tags for t in item.split(",")] if tags else None
    flat_sevs = [s.strip() for item in severity for s in item.split(",")] if severity else None

    filtered = TemplateLoader.filter_templates(
        loaded,
        tags=flat_tags,
        severities=flat_sevs,
    )

    render_templates_table(filtered)
