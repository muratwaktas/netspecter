"""
NetSpecter CLI Command: dashboard.
Launches the Cyber Threat & Attack Surface Operations Center (SOC)
interactive web dashboard and WebSocket streaming server.
"""

from __future__ import annotations

import threading
import time
import webbrowser
from typing import Annotated

import typer
import uvicorn

from netspecter.cli.ui import console, print_banner
from netspecter.dashboard.app import create_dashboard_app

app = typer.Typer(
    name="dashboard",
    help="Launch interactive Web SOC Dashboard & Real-Time Telemetry Control Center.",
    no_args_is_help=False,
)


@app.callback(invoke_without_command=True)
def run_dashboard_command(
    ctx: typer.Context,
    host: Annotated[
        str,
        typer.Option(
            "--host",
            "-h",
            help="Network interface host to bind dashboard web server to.",
        ),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option(
            "--port",
            "-p",
            help="TCP port to listen on for HTTP & WebSockets.",
        ),
    ] = 8443,
    open_browser: Annotated[
        bool,
        typer.Option(
            "--open-browser/--no-browser",
            help="Automatically open web browser on startup.",
        ),
    ] = True,
    log_level: Annotated[
        str,
        typer.Option(
            "--log-level",
            help="Uvicorn server logging level (info, warning, error, debug).",
        ),
    ] = "info",
    reload: Annotated[
        bool,
        typer.Option(
            "--reload/--no-reload",
            help="Enable automatic reload on code change (development mode).",
        ),
    ] = False,
) -> None:
    """Launch NetSpecter Cyber Operations Center (Web Dashboard)."""
    if ctx.invoked_subcommand is not None:
        return

    print_banner()

    dash_url = f"http://{host}:{port}"
    api_docs_url = f"{dash_url}/docs"
    ws_url = f"ws://{host}:{port}/ws/dashboard"

    console.print(
        f"""
[bold green]╔══════════════════════════════════════════════════════════════════╗[/bold green]
[bold green]║[/bold green] [bold white]NetSpecter Cyber Threat & Attack Surface Operations Center[/bold white] [bold green]║[/bold green]
[bold green]╚══════════════════════════════════════════════════════════════════╝[/bold green]

  [bold cyan]● Web UI Interface:[/bold cyan]        [bold underline yellow]{dash_url}[/bold underline yellow]
  [bold cyan]● REST API OpenAPI Docs:[/bold cyan]  [dim]{api_docs_url}[/dim]
  [bold cyan]● WebSocket Real-Time:[/bold cyan]    [dim]{ws_url}[/dim]
  [bold cyan]● Bound Listener:[/bold cyan]         {host}:{port}
    """
    )

    if open_browser:

        def _open_delayed():
            time.sleep(1.2)
            try:
                webbrowser.open(dash_url)
            except Exception:
                pass

        threading.Thread(target=_open_delayed, daemon=True).start()

    fastapi_app = create_dashboard_app()
    uvicorn.run(
        fastapi_app,
        host=host,
        port=port,
        log_level=log_level.lower(),
        access_log=False,
    )
