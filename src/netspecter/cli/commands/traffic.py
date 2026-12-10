"""
NetSpecter CLI Command: traffic.
Layer 7 Web & API Traffic Testing Suite:
Time to First Byte (TTFB) waterfall, concurrent load resilience benchmarks,
anti-abuse rate-limit discovery, and HTTP/2 multiplexing analysis.
"""

from __future__ import annotations

import asyncio
from typing import Annotated

import typer
from rich.panel import Panel
from rich.table import Table

from netspecter.cli.ui import console, print_banner
from netspecter.traffic import (
    ConcurrencyRunner,
    RateLimitProbe,
    TrafficSpecterEngine,
    TTFBProfiler,
)
from netspecter.traffic.models import (
    ConcurrencyResult,
    LatencyBreakdown,
    RateLimitDiscoveryResult,
)

traffic_app = typer.Typer(
    name="traffic",
    help="⚡ Layer 7 Web & API Traffic Testing Suite (TTFB, Concurrency, Rate-Limit, HTTP/2).",
    no_args_is_help=True,
)
app = traffic_app


@traffic_app.command(name="run")
def run_traffic_command(
    target: Annotated[
        str, typer.Argument(help="Target URL or endpoint (e.g. https://example.com/api/v1)")
    ],
    concurrency: Annotated[
        int, typer.Option("--concurrency", "-c", help="Concurrency level for load benchmark")
    ] = 10,
    check_rate_limit: Annotated[
        bool, typer.Option("--rate-limit/--no-rate-limit", help="Probe WAF rate limiting")
    ] = True,
    check_http2: Annotated[
        bool, typer.Option("--http2/--no-http2", help="Probe HTTP/2 ALPN multiplexing")
    ] = True,
    simulate: Annotated[
        bool, typer.Option("--simulate", help="Run simulated demonstration audit")
    ] = False,
) -> None:
    """Execute complete Layer 7 traffic, resilience, and performance audit."""
    print_banner()
    console.print(f"[bold cyan]⚡ Running TrafficSpecter L7 Audit for: {target}[/bold cyan]\n")

    target_url = target if "://" in target else f"https://{target}"

    if simulate:
        report = TrafficSpecterEngine.simulate_enterprise_traffic_audit(target_url=target_url)
    else:
        engine = TrafficSpecterEngine()
        with console.status(
            "[cyan]Decomposing TTFB, benchmarking concurrency, and probing rate limits...[/cyan]"
        ):
            report = asyncio.run(
                engine.run_traffic_audit(
                    target_url=target_url,
                    concurrency_levels=[concurrency],
                    check_rate_limit=check_rate_limit,
                    check_http2=check_http2,
                )
            )

    # 1. Summary Card
    grade_color = (
        "green"
        if report.overall_performance_grade in ("A+", "A")
        else ("yellow" if report.overall_performance_grade == "B" else "red")
    )
    summary_text = (
        f"[bold]Target URL:[/bold] {report.target_url}\n"
        f"[bold]Overall Performance Grade:[/bold] [{grade_color} bold]{report.overall_performance_grade}[/{grade_color} bold]\n"
        f"[bold]Average TTFB:[/bold] [cyan]{report.avg_ttfb_ms:.1f}ms[/cyan] | "
        f"[bold]Peak Sustainable RPS:[/bold] [green]{report.peak_sustainable_rps:.1f} req/s[/green]\n"
        f"[bold]Vulnerabilities Identified:[/bold] {len(report.traffic_findings)}"
    )
    console.print(
        Panel(summary_text, title="[bold]L7 Traffic Audit Overview[/bold]", border_style="cyan")
    )

    # 2. TTFB Waterfall Table
    if report.ttfb_breakdown:
        tb = report.ttfb_breakdown
        t_table = Table(
            title="⏱️ Transaction Latency Breakdown (Waterfall)", header_style="bold magenta"
        )
        t_table.add_column("Stage", style="bold")
        t_table.add_column("Duration", justify="right")
        t_table.add_column("Share (%)", justify="right")
        t_table.add_column("Assessment")

        total = max(tb.total_time_ms, 0.001)
        stages = [
            ("DNS Lookup", tb.dns_lookup_ms, "Fast" if tb.dns_lookup_ms < 25 else "Slow DNS"),
            (
                "TCP Connection",
                tb.tcp_connect_ms,
                "Normal RTT" if tb.tcp_connect_ms < 60 else "Elevated RTT",
            ),
            (
                "TLS Handshake",
                tb.tls_handshake_ms,
                "Secure & Fast" if tb.tls_handshake_ms < 100 else "High TLS Overhead",
            ),
            (
                "Server TTFB",
                tb.ttfb_ms,
                "[green]Excellent[/green]"
                if tb.ttfb_ms < 200
                else (
                    "[yellow]Moderate[/yellow]"
                    if tb.ttfb_ms < 600
                    else "[red]Backend Bottleneck[/red]"
                ),
            ),
            ("Content Transfer", tb.content_transfer_ms, f"{tb.content_length} bytes transferred"),
        ]

        for name, dur, notes in stages:
            pct = round((dur / total) * 100.0, 1)
            t_table.add_row(name, f"{dur:.1f} ms", f"{pct}%", notes)

        t_table.add_row(
            "[bold]Total Request Time[/bold]",
            f"[bold]{tb.total_time_ms:.1f} ms[/bold]",
            "100.0%",
            f"[bold]HTTP Status: {tb.status_code}[/bold]",
        )
        console.print(t_table)
        console.print()

    # 3. Concurrency Benchmarks Table
    if report.concurrency_benchmarks:
        c_table = Table(title="🚀 Concurrency & Throughput Benchmarks", header_style="bold cyan")
        c_table.add_column("Concurrency", justify="center")
        c_table.add_column("Total Reqs", justify="right")
        c_table.add_column("RPS", justify="right", style="green")
        c_table.add_column("Avg Latency", justify="right")
        c_table.add_column("P50", justify="right")
        c_table.add_column("P95", justify="right")
        c_table.add_column("P99", justify="right")
        c_table.add_column("Errors", justify="right")

        for b in report.concurrency_benchmarks:
            err_style = "green" if b.error_rate_percent == 0 else "red"
            c_table.add_row(
                str(b.concurrency_level),
                str(b.total_requests),
                f"{b.requests_per_second:.1f}",
                f"{b.avg_latency_ms:.1f} ms",
                f"{b.p50_latency_ms:.1f} ms",
                f"{b.p95_latency_ms:.1f} ms",
                f"{b.p99_latency_ms:.1f} ms",
                f"[{err_style}]{b.error_rate_percent:.1f}%[/{err_style}]",
            )
        console.print(c_table)
        console.print()

    # 4. Rate-Limit Discovery
    if report.rate_limit_assessment:
        rl = report.rate_limit_assessment
        rl_style = "bold green" if rl.rate_limit_detected else "bold yellow"
        rl_panel = (
            f"[bold]Rate Limiting Active:[/bold] [{rl_style}]{rl.rate_limit_detected}[/{rl_style}]\n"
            f"[bold]Throttling Threshold:[/bold] {f'{rl.threshold_rps:.1f} req/s' if rl.threshold_rps else 'Not Enforced'}\n"
            f"[bold]Resilience Verdict:[/bold] {rl.resilience_verdict}\n"
            f"[bold]Detected Rate-Limit Headers:[/bold] {len(rl.rate_limit_headers)}"
        )
        console.print(
            Panel(
                rl_panel,
                title="[bold]WAF / Gateway Rate-Limit Assessment[/bold]",
                border_style="yellow",
            )
        )

    # 5. Security Findings
    if report.traffic_findings:
        console.print(
            f"\n[bold red]⚠️ Traffic Security Findings ({len(report.traffic_findings)}):[/bold red]"
        )
        for f in report.traffic_findings:
            console.print(
                f"  • [{f.severity.color}][{f.severity.value}][/{f.severity.color}] [bold]{f.title}[/bold] - {f.description[:90]}..."
            )


@traffic_app.command(name="ttfb")
def ttfb_command(
    target: Annotated[str, typer.Argument(help="Target URL (e.g. https://api.corp.local)")],
    simulate: Annotated[
        bool, typer.Option("--simulate", help="Run simulated demonstration timing")
    ] = False,
) -> None:
    """Measure detailed Time to First Byte (TTFB) waterfall timing."""
    print_banner()
    target_url = target if "://" in target else f"https://{target}"

    if simulate:
        tb = LatencyBreakdown(
            dns_lookup_ms=12.4,
            tcp_connect_ms=18.6,
            tls_handshake_ms=45.2,
            ttfb_ms=110.8,
            content_transfer_ms=25.0,
            total_time_ms=212.0,
            status_code=200,
        )
    else:
        profiler = TTFBProfiler()
        with console.status(f"[cyan]Measuring TTFB latency breakdown for {target_url}...[/cyan]"):
            tb = asyncio.run(profiler.measure(target_url))

    table = Table(title=f"⏱️ TTFB Waterfall: {target_url}", header_style="bold magenta")
    table.add_column("Phase", style="bold")
    table.add_column("Latency (ms)", justify="right")
    table.add_row("DNS Resolution", f"{tb.dns_lookup_ms:.1f}")
    table.add_row("TCP Handshake", f"{tb.tcp_connect_ms:.1f}")
    table.add_row("TLS Negotiation", f"{tb.tls_handshake_ms:.1f}")
    table.add_row("Time to First Byte (TTFB)", f"[bold cyan]{tb.ttfb_ms:.1f}[/bold cyan]")
    table.add_row("Content Transfer", f"{tb.content_transfer_ms:.1f}")
    table.add_row("[bold]Total Latency[/bold]", f"[bold green]{tb.total_time_ms:.1f}[/bold green]")
    console.print(table)


@traffic_app.command(name="ratelimit")
def ratelimit_command(
    target: Annotated[
        str, typer.Argument(help="Target endpoint to test for rate-limiting thresholds")
    ],
    simulate: Annotated[
        bool, typer.Option("--simulate", help="Run simulated rate limit probe")
    ] = False,
) -> None:
    """Detect WAF/Gateway rate-limiting and anti-abuse enforcement thresholds."""
    print_banner()
    target_url = target if "://" in target else f"https://{target}"

    if simulate:
        res = RateLimitDiscoveryResult(
            endpoint=target_url,
            rate_limit_detected=True,
            threshold_rps=25.0,
            status_code_on_limit=429,
            retry_after_seconds=60.0,
            rate_limit_headers={"Retry-After": "60", "X-RateLimit-Limit": "100"},
            resilience_verdict="PROTECTED_BY_WAF",
        )
    else:
        probe = RateLimitProbe()
        with console.status(
            f"[cyan]Evaluating rate-limiting thresholds for {target_url}...[/cyan]"
        ):
            res = asyncio.run(probe.evaluate_endpoint(target_url))

    console.print(f"\n[bold]Target:[/bold] {res.endpoint}")
    console.print(
        f"[bold]Rate Limiting Detected:[/bold] {'[green]YES[/green]' if res.rate_limit_detected else '[red]NO[/red]'}"
    )
    if res.threshold_rps:
        console.print(f"[bold]Threshold RPS:[/bold] [yellow]{res.threshold_rps:.1f} req/s[/yellow]")
    if res.rate_limit_headers:
        console.print("\n[bold]Rate Limit Headers Detected:[/bold]")
        for k, v in res.rate_limit_headers.items():
            console.print(f"  • [cyan]{k}[/cyan]: {v}")
    console.print(f"[bold]Verdict:[/bold] {res.resilience_verdict}")


@traffic_app.command(name="benchmark")
def benchmark_command(
    target: Annotated[str, typer.Argument(help="Target URL to benchmark under concurrency")],
    concurrency: Annotated[
        int, typer.Option("--concurrency", "-c", help="Number of concurrent workers")
    ] = 15,
    requests: Annotated[
        int, typer.Option("--requests", "-n", help="Total requests to dispatch")
    ] = 45,
    simulate: Annotated[
        bool, typer.Option("--simulate", help="Run simulated concurrency benchmark")
    ] = False,
) -> None:
    """Run concurrent load & throughput benchmark."""
    print_banner()
    target_url = target if "://" in target else f"https://{target}"

    if simulate:
        res = ConcurrencyResult(
            concurrency_level=concurrency,
            total_requests=requests,
            successful_requests=requests,
            duration_seconds=2.0,
            requests_per_second=22.5,
            avg_latency_ms=45.0,
            min_latency_ms=18.0,
            max_latency_ms=120.0,
            p50_latency_ms=42.0,
            p90_latency_ms=68.0,
            p95_latency_ms=84.0,
            p99_latency_ms=115.0,
            error_rate_percent=0.0,
        )
    else:
        runner = ConcurrencyRunner()
        with console.status(
            f"[cyan]Running benchmark with {concurrency} workers ({requests} total requests)...[/cyan]"
        ):
            res = asyncio.run(
                runner.benchmark(target_url, concurrency=concurrency, total_requests=requests)
            )

    table = Table(title=f"🚀 Throughput Benchmark: {target_url}", header_style="bold cyan")
    table.add_column("Metric", style="bold")
    table.add_column("Value", justify="right")
    table.add_row("Concurrency Level", str(res.concurrency_level))
    table.add_row("Total Requests", str(res.total_requests))
    table.add_row(
        "Throughput (RPS)", f"[bold green]{res.requests_per_second:.1f} req/s[/bold green]"
    )
    table.add_row("Average Latency", f"{res.avg_latency_ms:.1f} ms")
    table.add_row("P50 Latency", f"{res.p50_latency_ms:.1f} ms")
    table.add_row("P95 Latency", f"{res.p95_latency_ms:.1f} ms")
    table.add_row("P99 Latency", f"{res.p99_latency_ms:.1f} ms")
    table.add_row("Error Rate", f"{res.error_rate_percent:.1f}%")
    console.print(table)
