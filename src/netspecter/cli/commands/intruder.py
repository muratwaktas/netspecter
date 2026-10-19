"""
NetSpecter CLI Command: intruder.
High-throughput web intruder & fuzzing workbench supporting Sniper, Battering Ram,
Pitchfork, and Cluster Bomb attacks, differential anomaly detection, and timing side-channels.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated

import typer
from rich.panel import Panel
from rich.table import Table

from netspecter.cli.ui import console, print_banner
from netspecter.fuzzer.intruder.engine import IntruderEngine
from netspecter.fuzzer.intruder.models import (
    GrepRule,
    IntruderAttackMode,
    IntruderConfig,
    PayloadSetConfig,
    PayloadType,
)
from netspecter.fuzzer.intruder.payload_engine import BUILTIN_WORDLISTS

app = typer.Typer(
    help="NetSpecter Advanced Web Intruder, Fuzzing Workbench & Anomaly Detector.",
    no_args_is_help=True,
)


@app.command(name="wordlists", help="List available built-in red team offensive payload wordlists.")
def list_wordlists_command() -> None:
    """Displays all embedded red-team offensive payload dictionaries."""
    print_banner()
    table = Table(title="NetSpecter Built-In Offensive Payload Wordlists", border_style="cyan")
    table.add_column("Wordlist Identifier", style="bold yellow")
    table.add_column("Entries", style="bold cyan")
    table.add_column("Sample Payloads", style="white")

    for key, items in BUILTIN_WORDLISTS.items():
        sample = ", ".join(items[:2])
        if len(items) > 2:
            sample += ", ..."
        table.add_row(key, str(len(items)), sample[:60])

    console.print(table)


@app.command(name="run", help="Launch a high-throughput intruder fuzzing session.")
def run_intruder_command(
    target: Annotated[
        str,
        typer.Argument(
            help="Target URL with position markers (e.g. 'https://target.corp/api?id=§1§') or path to raw request file"
        ),
    ],
    mode: Annotated[
        str,
        typer.Option(
            "--mode",
            "-m",
            help="Attack mode: sniper, battering_ram, pitchfork, cluster_bomb",
        ),
    ] = "sniper",
    payloads: Annotated[
        list[str] | None,
        typer.Option("--payload", "-p", help="Inline payload values to test"),
    ] = None,
    wordlist: Annotated[
        str | None,
        typer.Option(
            "--wordlist",
            "-w",
            help="Custom wordlist file path or built-in ID (e.g., sqli_auth_bypass, lfi_traversal, xss_polyglots, ssti_polyglots, ssrf_imds, common_admin_paths)",
        ),
    ] = None,
    range_spec: Annotated[
        str | None,
        typer.Option(
            "--range",
            help="Number range format min:max:step (e.g. 1:100:1)",
        ),
    ] = None,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", "-c", help="Concurrent async HTTP workers", min=1, max=100),
    ] = 10,
    rate_limit: Annotated[
        float,
        typer.Option("--rate-limit", "-r", help="Max requests per second (0.0 = unlimited)"),
    ] = 0.0,
    jitter: Annotated[
        int,
        typer.Option("--jitter", help="Random jitter in milliseconds per request"),
    ] = 0,
    filter_status: Annotated[
        list[int] | None,
        typer.Option(
            "--filter-status", "-fs", help="Filter out responses matching these HTTP status codes"
        ),
    ] = None,
    anomalies_only: Annotated[
        bool,
        typer.Option("--anomalies-only", "-a", help="Only display anomalous or outlier responses"),
    ] = False,
    extract_regex: Annotated[
        list[str] | None,
        typer.Option(
            "--extract", "-e", help="Regular expression(s) to extract from response bodies"
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Export session results to CSV or JSON file"),
    ] = None,
) -> None:
    """Executes Burp Suite / Turbo Intruder-grade fuzzing session against target coordinates."""
    print_banner()

    # Determine template text (file or direct string)
    target_path = Path(target)
    if target_path.is_file():
        template_raw = target_path.read_text(encoding="utf-8")
        console.print(
            f"[bold cyan]📄 Loaded raw request template from: [bold white]{target_path.resolve()}[/bold white][/bold cyan]"
        )
    else:
        template_raw = target
        console.print(
            f"[bold cyan]🎯 Target Request Template: [bold white]{target}[/bold white][/bold cyan]"
        )

    # Resolve attack mode enum
    try:
        attack_mode_enum = IntruderAttackMode(mode.lower().replace("-", "_"))
    except ValueError:
        attack_mode_enum = IntruderAttackMode.SNIPER

    # Prepare payload set configuration
    payload_sets: list[PayloadSetConfig] = []

    if range_spec:
        parts = range_spec.split(":")
        r_min = int(parts[0]) if len(parts) > 0 else 1
        r_max = int(parts[1]) if len(parts) > 1 else 100
        r_step = int(parts[2]) if len(parts) > 2 else 1
        payload_sets.append(
            PayloadSetConfig(
                set_id=1,
                payload_type=PayloadType.NUMBERS,
                range_min=r_min,
                range_max=r_max,
                range_step=r_step,
            )
        )
    elif wordlist:
        payload_sets.append(
            PayloadSetConfig(
                set_id=1,
                payload_type=PayloadType.WORDLIST,
                wordlist_path=wordlist,
            )
        )
    elif payloads:
        payload_sets.append(
            PayloadSetConfig(
                set_id=1,
                payload_type=PayloadType.CUSTOM_LIST,
                items=payloads,
            )
        )
    else:
        # Default built-in quick test set
        payload_sets.append(
            PayloadSetConfig(
                set_id=1,
                payload_type=PayloadType.WORDLIST,
                wordlist_path="sqli_auth_bypass",
            )
        )

    # Grep extract rules
    grep_rules: list[GrepRule] = []
    if extract_regex:
        for idx, pattern in enumerate(extract_regex, start=1):
            grep_rules.append(GrepRule(name=f"extract_{idx}", regex=pattern))

    config = IntruderConfig(
        attack_mode=attack_mode_enum,
        template_raw=template_raw,
        payload_sets=payload_sets,
        concurrency=concurrency,
        rate_limit_rps=rate_limit,
        jitter_ms=jitter,
        grep_extract_rules=grep_rules,
    )

    engine = IntruderEngine(config)

    console.print(
        f"[bold yellow]⚡ Orchestration Mode:[/bold yellow] [bold white]{attack_mode_enum.value.upper()}[/bold white] | "
        f"[bold yellow]Workers:[/bold yellow] [bold cyan]{concurrency}[/bold cyan] | "
        f"[bold yellow]Rate Limit:[/bold yellow] [bold cyan]{rate_limit if rate_limit > 0 else 'Unlimited'} rps[/bold cyan]"
    )
    console.print("[dim cyan]Calibrating baseline statistical profile...[/dim cyan]\n")

    # Run async engine
    results = asyncio.run(engine.run())

    # Build results presentation table
    results_table = Table(
        title=f"NetSpecter Intruder Results: {engine.summary.target}",
        border_style="cyan",
        header_style="bold magenta",
    )
    results_table.add_column("Req #", style="bold white", width=6)
    results_table.add_column("Payloads", style="bold yellow")
    results_table.add_column("Status", style="bold white", width=8)
    results_table.add_column("Length", style="cyan", width=10)
    results_table.add_column("Words", style="white", width=8)
    results_table.add_column("RTT (ms)", style="green", width=10)
    results_table.add_column("Anomaly", style="bold red", width=8)
    results_table.add_column("Diagnostic Notes / Extractions", style="white")

    filter_statuses = set(filter_status) if filter_status else set()
    displayed_count = 0

    for r in results:
        if filter_statuses and r.status_code in filter_statuses:
            continue
        if anomalies_only and not r.is_anomaly:
            continue

        displayed_count += 1
        status_color = (
            "bold green"
            if r.status_code == 200
            else (
                "bold yellow"
                if r.status_code in (301, 302)
                else ("bold red" if r.status_code >= 500 else "dim white")
            )
        )
        anomaly_marker = "[bold red]★ ANOMALY[/bold red]" if r.is_anomaly else ""

        notes = list(r.anomaly_reasons)
        if r.extracted_tokens:
            for k, v in r.extracted_tokens.items():
                notes.append(f"{k}='{v}'")
        if r.error:
            notes.append(f"[bold red]Err: {r.error}[/bold red]")

        results_table.add_row(
            str(r.request_id),
            " | ".join(r.payload_values),
            f"[{status_color}]{r.status_code}[/{status_color}]",
            f"{r.response_length} B",
            str(r.word_count),
            f"{round(r.round_trip_ms, 1)}",
            anomaly_marker,
            "; ".join(notes),
        )

    console.print(results_table)

    # Summary Panel
    summary_text = (
        f"[bold white]Total Requests:[/bold white] [bold cyan]{engine.summary.completed_requests}[/bold cyan] / {engine.summary.total_payloads} | "
        f"[bold white]Anomalies Flagged:[/bold white] [bold red]{engine.summary.anomalies_count}[/bold red] | "
        f"[bold white]Baseline:[/bold white] [green]{engine.summary.baseline_status} ({engine.summary.baseline_length} B, {engine.summary.baseline_time_ms} ms)[/green] | "
        f"[bold white]Throughput:[/bold white] [yellow]{engine.summary.requests_per_second} req/s[/yellow]"
    )
    console.print(
        Panel(
            summary_text,
            title="[bold green]Intruder Session Summary[/bold green]",
            border_style="green",
        )
    )

    # Export if requested
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        if output.suffix.lower() == ".csv":
            output.write_text(engine.export_csv(), encoding="utf-8")
        else:
            output.write_text(engine.export_json(), encoding="utf-8")
        console.print(
            f"[bold green]✔ Results successfully saved to: [cyan]{output.resolve()}[/cyan][/bold green]"
        )
