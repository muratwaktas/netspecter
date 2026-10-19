"""
NetSpecter CLI Out-of-Band (OOB) Engine Command.
Manages Interactsh cloud sessions, embedded local listeners, blind payload generation,
and real-time callback interaction monitoring.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table

from netspecter.cli.ui import (
    console,
    print_banner,
    render_oob_findings,
    render_oob_interactions,
    render_oob_session,
)
from netspecter.oob.engine import AsyncOobEngine

oob_app = typer.Typer(
    name="oob",
    help="Out-of-Band (OOB) Vulnerability Engine (Interactsh & Local DNS/HTTP Callback Listener).",
    no_args_is_help=True,
)


@oob_app.command(name="listen")
def listen_oob_callbacks(
    mode: Annotated[
        str,
        typer.Option(
            "--mode",
            "-m",
            help="Listener mode: 'remote' (Interactsh cloud) or 'local' (embedded DNS/HTTP server)",
        ),
    ] = "remote",
    server: Annotated[
        str | None,
        typer.Option(
            "--server",
            "-s",
            help="Custom Interactsh server URL (default https://oast.fun)",
        ),
    ] = None,
    http_port: Annotated[
        int,
        typer.Option(
            "--http-port",
            help="Local HTTP listener port when mode=local",
        ),
    ] = 8888,
    dns_port: Annotated[
        int,
        typer.Option(
            "--dns-port",
            help="Local DNS listener UDP port when mode=local",
        ),
    ] = 5353,
    duration: Annotated[
        float,
        typer.Option(
            "--duration",
            "-d",
            help="Duration in seconds to listen for callbacks (0 for continuous until Ctrl+C)",
        ),
    ] = 30.0,
    output: Annotated[
        str | None,
        typer.Option(
            "--output",
            "-o",
            help="Path to save captured JSON interactions",
        ),
    ] = None,
) -> None:
    """Starts an Out-of-Band listener session and captures incoming DNS/HTTP callbacks."""
    print_banner()

    engine = AsyncOobEngine(
        mode=mode,
        interactsh_server=server,
        local_http_port=http_port,
        local_dns_port=dns_port,
    )

    async def _run_listener() -> None:
        session = await engine.start()
        render_oob_session(session)

        console.print(
            "\n[bold yellow]📡 Listening for incoming callbacks... Press Ctrl+C to stop.[/bold yellow]"
        )

        start = time.monotonic()
        try:
            while True:
                if duration > 0 and (time.monotonic() - start) >= duration:
                    break
                await asyncio.sleep(2.0)
        except (KeyboardInterrupt, asyncio.CancelledError):
            pass
        finally:
            await engine.stop()

    try:
        asyncio.run(_run_listener())
    except KeyboardInterrupt:
        pass

    # Render summary of captured events
    render_oob_interactions(engine._captured_interactions)
    render_oob_findings(engine.get_confirmed_findings())

    if output:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "session": engine.session.model_dump(mode="json") if engine.session else {},
            "interactions": [i.model_dump(mode="json") for i in engine._captured_interactions],
            "findings": [f.model_dump(mode="json") for f in engine.get_confirmed_findings()],
        }
        out_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        console.print(f"\n[bold green]Interactions saved to: {out_path}[/bold green]")


@oob_app.command(name="generate")
def generate_oob_payloads(
    vuln_type: Annotated[
        str,
        typer.Argument(
            help="Vulnerability class: 'blind_ssrf', 'blind_xxe', 'log4shell', 'blind_rce', or 'blind_sqli'",
        ),
    ],
    mode: Annotated[
        str,
        typer.Option(
            "--mode",
            "-m",
            help="Target listener mode: 'remote' or 'local'",
        ),
    ] = "remote",
    prefix: Annotated[
        str,
        typer.Option(
            "--prefix",
            "-p",
            help="Prefix for correlation token (e.g. ssrf01)",
        ),
    ] = "audit",
    domain: Annotated[
        str | None,
        typer.Option(
            "--domain",
            help="Custom domain override (e.g. custom.oast.live or 127.0.0.1.nip.io)",
        ),
    ] = None,
) -> None:
    """Generates protocol-specialized blind testing payloads with embedded correlation tokens."""
    print_banner()

    async def _async_gen() -> None:
        engine = AsyncOobEngine(mode=mode)
        await engine.start()
        try:
            token = engine.generate_token(prefix=prefix)
            payloads = engine.generate_payloads(vuln_type, token)

            table = Table(
                title=f"🎯 Generated Blind Payloads for {vuln_type.upper()}",
                border_style="cyan",
            )
            table.add_column("#", style="dim", width=4)
            table.add_column("Payload Template", style="bold white", overflow="fold")

            for idx, p in enumerate(payloads, 1):
                table.add_row(str(idx), p)

            console.print(
                f"\n[bold green]Correlation Token:[/bold green] [bold cyan]{token}[/bold cyan]"
            )
            console.print(
                f"[bold green]Callback Host:[/bold green]     [bold yellow]{engine.get_callback_host(token)}[/bold yellow]"
            )
            console.print(
                f"[bold green]Callback URL:[/bold green]      [bold magenta]{engine.get_callback_url(token)}[/bold magenta]\n"
            )
            console.print(table)
        finally:
            await engine.stop()

    asyncio.run(_async_gen())
