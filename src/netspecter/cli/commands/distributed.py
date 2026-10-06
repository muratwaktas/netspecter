"""
NetSpecter CLI Commands: cluster / distributed.
Orchestrates multi-agent distributed scanning campaigns, worker node daemons,
and master coordinators with real-time Rich dashboards.
"""

from __future__ import annotations

import asyncio
import signal
import sys
from typing import Annotated

import typer
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)

from netspecter.cli.ui import (
    console,
    print_banner,
    print_final_summary,
    print_target_header,
    render_cluster_nodes_table,
    render_cluster_tasks_table,
    render_distributed_job_summary,
    render_findings_table,
)
from netspecter.distributed.broker import create_broker
from netspecter.distributed.coordinator import DistributedCoordinator
from netspecter.distributed.models import (
    DistributedJobConfig,
    ShardingMode,
    TaskType,
    WorkerNode,
)
from netspecter.distributed.orchestrator import run_distributed_campaign
from netspecter.distributed.worker import DistributedWorker
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report

app = typer.Typer(
    name="cluster",
    help="Multi-Agent Distributed Scanning Engine & Worker Orchestration.",
    add_completion=False,
    no_args_is_help=True,
)


def _parse_task_types(raw_types: list[str] | None) -> list[TaskType]:
    """Map string representations to TaskType enums."""
    if not raw_types:
        return [TaskType.FULL_SCAN]

    mapping = {
        "full": TaskType.FULL_SCAN,
        "port": TaskType.PORT_SCAN,
        "ports": TaskType.PORT_SCAN,
        "web": TaskType.WEB_AUDIT,
        "crypto": TaskType.CRYPTO_AUDIT,
        "tls": TaskType.CRYPTO_AUDIT,
        "fuzz": TaskType.FUZZ_AUDIT,
        "secret": TaskType.SECRET_AUDIT,
        "secrets": TaskType.SECRET_AUDIT,
        "cloud": TaskType.CLOUD_AUDIT,
        "dns": TaskType.DNS_AUDIT,
        "waf": TaskType.WAF_AUDIT,
        "crawl": TaskType.CRAWL_AUDIT,
    }

    result = []
    for item in raw_types:
        cleaned = item.lower().strip()
        if cleaned in mapping:
            result.append(mapping[cleaned])
        else:
            try:
                result.append(TaskType(cleaned))
            except ValueError:
                console.print(
                    f"[bold yellow]Warning:[/bold yellow] Unknown task type '{item}', skipping."
                )
    return result or [TaskType.FULL_SCAN]


@app.command(name="run")
def run_cluster_campaign(
    targets: Annotated[
        list[str],
        typer.Argument(
            help="Target hosts, URLs, or domains (e.g. example.com test.local 10.0.0.1)"
        ),
    ],
    workers: Annotated[
        int, typer.Option("--workers", "-w", help="Number of worker nodes to orchestrate")
    ] = 3,
    concurrency: Annotated[
        int, typer.Option("--concurrency", "-c", help="Concurrent task slots per worker node")
    ] = 1,
    broker: Annotated[
        str,
        typer.Option(
            "--broker",
            "-b",
            help="Task broker URL (memory:// for in-process swarm, redis://host:port/db for Redis cluster)",
        ),
    ] = "memory://",
    tasks: Annotated[
        list[str] | None,
        typer.Option(
            "--task",
            "-t",
            help="Audit types: full, port, web, crypto, fuzz, secret, cloud, dns, waf, crawl",
        ),
    ] = None,
    sharding: Annotated[
        str,
        typer.Option(
            "--sharding",
            "-s",
            help="Target distribution mode: round_robin or domain_group",
        ),
    ] = "round_robin",
    ports: Annotated[
        str,
        typer.Option("--ports", "-p", help="Port profile for port scans: top20, top100, 80,443"),
    ] = "top20",
    timeout: Annotated[
        float, typer.Option("--timeout", help="Maximum execution timeout in seconds")
    ] = 180.0,
    output: Annotated[
        str | None, typer.Option("--output", "-o", help="Export aggregated JSON assessment report")
    ] = None,
    html: Annotated[
        str | None, typer.Option("--html", help="Export interactive HTML vulnerability report")
    ] = None,
    sarif: Annotated[
        str | None, typer.Option("--sarif", help="Export OASIS SARIF v2.1.0 code security report")
    ] = None,
):
    """
    Launch an autonomous multi-agent distributed scanning campaign.
    Partitions targets across worker agents and aggregates all findings.
    """
    print_banner()
    print_target_header(
        ", ".join(targets[:3]) + (f" (+{len(targets) - 3} more)" if len(targets) > 3 else ""),
        "cluster",
    )

    sharding_mode = (
        ShardingMode.DOMAIN_GROUP
        if sharding.lower() in ("domain", "domain_group")
        else ShardingMode.ROUND_ROBIN
    )
    parsed_tasks = _parse_task_types(tasks)

    console.print(
        f"[bold cyan][*][/bold cyan] Initializing cluster campaign across [bold white]{len(targets)}[/bold white] targets..."
    )
    console.print(
        f"    [dim]Nodes: [bold green]{workers}[/bold green] | Slots/Node: {concurrency} | Sharding: {sharding_mode.value} | Broker: {broker}[/dim]"
    )

    async def _execute():
        with Progress(
            SpinnerColumn(spinner_name="dots"),
            TextColumn("[bold cyan]{task.description}[/bold cyan]"),
            BarColumn(complete_style="green", finished_style="bold green"),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            console=console,
        ) as prog:
            task_bar = prog.add_task("Executing Distributed Scan...", total=1)

            def _progress_cb(completed: int, total: int, active_nodes: list[WorkerNode]):
                prog.update(task_bar, total=total, completed=completed)

            report = await run_distributed_campaign(
                targets=targets,
                task_types=parsed_tasks,
                workers_count=workers,
                concurrency_per_worker=concurrency,
                broker_url=broker,
                sharding_mode=sharding_mode,
                timeout_seconds=timeout,
                profile_params={"ports": ports},
                progress_callback=_progress_cb,
                spawn_local_workers=True,
            )

        return report

    try:
        report = asyncio.run(_execute())
    except KeyboardInterrupt:
        console.print("[bold red]\n[!] Campaign aborted by user.[/bold red]")
        sys.exit(130)

    # Render results
    render_cluster_nodes_table(report.participating_workers)
    render_cluster_tasks_table(report.tasks)
    render_distributed_job_summary(report)

    if report.all_findings:
        render_findings_table(report.all_findings)

    print_final_summary(report.aggregated_report)

    # Multi-format report export
    if output:
        export_json_report(report.aggregated_report, output)
        console.print(
            f"[bold green][✓][/bold green] JSON report exported to: [cyan]{output}[/cyan]"
        )
    if html:
        export_html_report(report.aggregated_report, html)
        console.print(f"[bold green][✓][/bold green] HTML report exported to: [cyan]{html}[/cyan]")
    if sarif:
        export_sarif_report(report.aggregated_report, sarif)
        console.print(
            f"[bold green][✓][/bold green] SARIF report exported to: [cyan]{sarif}[/cyan]"
        )


@app.command(name="master")
def run_cluster_master(
    targets: Annotated[
        list[str],
        typer.Argument(help="Target hosts, URLs, or domains to dispatch to external workers"),
    ],
    broker: Annotated[
        str,
        typer.Option(
            "--broker",
            "-b",
            help="Redis broker URL (e.g. redis://10.0.0.1:6379/0)",
        ),
    ] = "redis://localhost:6379/0",
    tasks: Annotated[
        list[str] | None,
        typer.Option(
            "--task",
            "-t",
            help="Audit types: full, port, web, crypto, fuzz, secret, cloud, dns, waf, crawl",
        ),
    ] = None,
    timeout: Annotated[
        float, typer.Option("--timeout", help="Maximum execution timeout in seconds")
    ] = 300.0,
    ports: Annotated[
        str, typer.Option("--ports", "-p", help="Port profile: top20, top100, 80,443")
    ] = "top20",
    output: Annotated[
        str | None, typer.Option("--output", "-o", help="Export aggregated JSON report")
    ] = None,
    html: Annotated[
        str | None, typer.Option("--html", help="Export interactive HTML report")
    ] = None,
):
    """
    Run Master Coordinator node.
    Enqueues tasks on remote broker and waits for external worker nodes to execute them.
    """
    print_banner()
    console.print(
        f"[bold cyan]🎯 NetSpecter Master Coordinator[/bold cyan] connected to [green]{broker}[/green]"
    )

    parsed_tasks = _parse_task_types(tasks)

    async def _execute():
        active_broker = create_broker(broker)
        await active_broker.connect()
        try:
            config = DistributedJobConfig(
                title="Remote Master Assessment Campaign",
                targets=targets,
                task_types=parsed_tasks,
                task_timeout_seconds=timeout,
                broker_url=broker,
                profile_params={"ports": ports},
            )
            coordinator = DistributedCoordinator(config=config, broker=active_broker)
            tasks_list = await coordinator.initialize_job()
            console.print(
                f"[green]✓[/green] Dispatched [bold white]{len(tasks_list)}[/bold white] tasks to broker queue."
            )

            with Progress(
                SpinnerColumn(),
                TextColumn("[bold cyan]Awaiting worker nodes... {task.description}[/bold cyan]"),
                BarColumn(),
                MofNCompleteColumn(),
                TimeElapsedColumn(),
                console=console,
            ) as prog:
                task_bar = prog.add_task("Progress", total=len(tasks_list))

                def _cb(completed: int, total: int, nodes: list[WorkerNode]):
                    prog.update(task_bar, total=total, completed=completed)

                report = await coordinator.wait_for_completion(progress_callback=_cb)
            return report
        finally:
            await active_broker.disconnect()

    report = asyncio.run(_execute())
    render_cluster_nodes_table(report.participating_workers)
    render_cluster_tasks_table(report.tasks)
    render_distributed_job_summary(report)

    if output:
        export_json_report(report.aggregated_report, output)
        console.print(f"[bold green][✓][/bold green] JSON report saved: [cyan]{output}[/cyan]")
    if html:
        export_html_report(report.aggregated_report, html)
        console.print(f"[bold green][✓][/bold green] HTML report saved: [cyan]{html}[/cyan]")


@app.command(name="worker")
def run_cluster_worker(
    broker: Annotated[
        str,
        typer.Option(
            "--broker",
            "-b",
            help="Redis broker URL (e.g. redis://10.0.0.1:6379/0)",
        ),
    ] = "redis://localhost:6379/0",
    worker_id: Annotated[
        str | None,
        typer.Option("--id", help="Explicit worker ID (default: auto-generated hostname)"),
    ] = None,
    concurrency: Annotated[
        int, typer.Option("--concurrency", "-c", help="Concurrent task execution slots")
    ] = 2,
    heartbeat: Annotated[
        float, typer.Option("--heartbeat", help="Heartbeat broadcast interval in seconds")
    ] = 3.0,
):
    """
    Launch a standalone Worker Node daemon.
    Continuously listens for tasks on the broker and executes audits.
    """
    print_banner()
    console.print(
        f"[bold cyan]⚙️ NetSpecter Worker Node[/bold cyan] connecting to [green]{broker}[/green]..."
    )

    async def _run_worker():
        active_broker = create_broker(broker)
        await active_broker.connect()
        worker = DistributedWorker(
            broker=active_broker,
            worker_id=worker_id,
            concurrency=concurrency,
            heartbeat_interval=heartbeat,
        )
        await worker.start()
        console.print(
            f"[bold green]✓[/bold green] Worker Node [bold cyan][{worker.worker_id}][/bold cyan] registered with {concurrency} slots. Listening for jobs (Press Ctrl+C to stop)..."
        )

        stop_event = asyncio.Event()

        # Handle signals if supported
        def _sig_handler():
            stop_event.set()

        try:
            loop = asyncio.get_running_loop()
            for s in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(s, _sig_handler)
                except (NotImplementedError, RuntimeError):
                    pass
        except Exception:
            pass

        try:
            while not stop_event.is_set():
                await asyncio.sleep(1.0)
        except (KeyboardInterrupt, asyncio.CancelledError):
            pass
        finally:
            console.print("\n[yellow]Shutting down worker node...[/yellow]")
            await worker.stop()
            await active_broker.disconnect()
            console.print("[green]Worker shutdown clean.[/green]")

    try:
        asyncio.run(_run_worker())
    except KeyboardInterrupt:
        console.print("[yellow]Worker stopped.[/yellow]")


@app.command(name="status")
def run_cluster_status(
    broker: Annotated[
        str,
        typer.Option(
            "--broker",
            "-b",
            help="Task broker URL to inspect",
        ),
    ] = "redis://localhost:6379/0",
):
    """
    Inspect active worker nodes and queue depth on a task broker.
    """
    print_banner()
    console.print(
        f"[bold cyan]🔍 NetSpecter Cluster Status Check[/bold cyan]: [green]{broker}[/green]"
    )

    async def _status():
        active_broker = create_broker(broker)
        await active_broker.connect()
        try:
            workers = await active_broker.get_active_workers()
            queue_size = await active_broker.get_queue_size()
            tasks = await active_broker.list_tasks()

            render_cluster_nodes_table(workers)
            console.print(
                f"\n[bold white]Cluster Metrics:[/bold white] Total Tasks: [cyan]{len(tasks)}[/cyan] | Pending in Queue: [yellow]{queue_size}[/yellow] | Active Workers: [green]{len(workers)}[/green]"
            )
        finally:
            await active_broker.disconnect()

    try:
        asyncio.run(_status())
    except Exception as e:
        console.print(f"[bold red]Error querying broker:[/bold red] {e}")
