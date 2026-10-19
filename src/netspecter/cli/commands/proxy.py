"""
NetSpecter CLI MITM Proxy & Interceptor Command.
Starts the proxy listener, manages the Root CA, and executes Repeater queries.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated
from urllib.parse import urlparse

import typer

from netspecter.cli.ui import (
    console,
    print_banner,
    render_proxy_session,
)
from netspecter.proxy.engine import ProxyEngine
from netspecter.proxy.models import ProxyFlow, ProxyRequest

proxy_app = typer.Typer(
    name="proxy",
    help="Embedded HTTP/HTTPS MITM Proxy, Traffic Interceptor, and Repeater Suite.",
    no_args_is_help=True,
)


@proxy_app.command(name="start")
def start_proxy(
    host: Annotated[
        str,
        typer.Option("--host", "-h", help="Bind IP address for proxy listener"),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", "-p", help="Bind TCP port for proxy listener"),
    ] = 8080,
    ca_dir: Annotated[
        Path | None,
        typer.Option("--ca-dir", help="Directory where Root CA cert and key are stored"),
    ] = None,
    strip_security_headers: Annotated[
        bool,
        typer.Option(
            "--strip-security-headers",
            help="Automatically strips HSTS, CSP, and X-Frame-Options from all responses",
        ),
    ] = False,
    spoof_ip: Annotated[
        str | None,
        typer.Option(
            "--spoof-ip",
            help="Inject spoofed IP into X-Forwarded-For and X-Real-IP headers",
        ),
    ] = None,
    intercept: Annotated[
        bool,
        typer.Option(
            "--intercept",
            "-i",
            help="Start with manual interceptor queue enabled (pauses traffic)",
        ),
    ] = False,
) -> None:
    """Starts the asynchronous HTTP/HTTPS MITM proxy server."""
    print_banner()

    engine = ProxyEngine(
        listen_host=host,
        listen_port=port,
        ca_dir=ca_dir,
    )

    if strip_security_headers:
        engine.tamper.preset_strip_security_headers()
        console.print(
            "[dim yellow]Tamper preset active:[/dim yellow] Stripping HSTS, CSP, and X-Frame-Options"
        )

    if spoof_ip:
        engine.tamper.preset_spoof_client_ip(spoof_ip)
        console.print(
            f"[dim yellow]Tamper preset active:[/dim yellow] Spoofing client IP to {spoof_ip}"
        )

    if intercept:
        engine.tamper.enable_manual_intercept(True)
        console.print(
            "[bold red]Manual Interceptor active:[/bold red] In-flight requests will be paused"
        )

    render_proxy_session(
        host=host,
        port=port,
        ca_path=str(engine.ca.ca_cert_path),
        stats=engine.get_stats(),
    )

    console.print(
        "\n[bold green]Proxy is running! Configure your browser or OS proxy to:[/bold green]"
    )
    console.print(f"  HTTP/HTTPS Proxy: [bold cyan]{host}:{port}[/bold cyan]")
    console.print(f"  Trust CA Cert:    [bold cyan]{engine.ca.ca_cert_path}[/bold cyan]")
    console.print("\n[dim]Press Ctrl+C to terminate proxy server...[/dim]\n")

    # Real-time console flow logger
    def _flow_logger(flow: ProxyFlow) -> None:
        status_color = "green" if flow.status_code and flow.status_code < 400 else "red"
        tamper_badge = " [bold red][TAMPERED][/bold red]" if flow.is_tampered else ""
        console.print(
            f"[dim cyan]{flow.id}[/dim cyan] "
            f"[{status_color}]{flow.status_code or '-'}[/{status_color}] "
            f"[bold]{flow.method}[/bold] "
            f"{flow.url} "
            f"[dim]({flow.duration_ms:.1f}ms)[/dim]"
            f"{tamper_badge}"
        )

    engine.server.add_flow_listener(_flow_logger)

    async def _run() -> None:
        await engine.start()
        try:
            while True:
                await asyncio.sleep(1.0)
        except (KeyboardInterrupt, asyncio.CancelledError):
            pass
        finally:
            await engine.stop()

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        console.print("\n[yellow]Proxy listener stopped by user.[/yellow]")


@proxy_app.command(name="ca-export")
def export_ca(
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Path to write the exported CA certificate PEM"),
    ] = None,
    ca_dir: Annotated[
        Path | None,
        typer.Option("--ca-dir", help="Directory where Root CA is stored"),
    ] = None,
) -> None:
    """Exports or displays the NetSpecter Root CA certificate for browser trust store installation."""
    print_banner()
    engine = ProxyEngine(ca_dir=ca_dir)
    cert_pem = engine.ca.ca_cert_pem

    if output:
        output.write_text(cert_pem, encoding="ascii")
        console.print(
            f"[bold green]Root CA Certificate saved to:[/bold green] [cyan]{output.resolve()}[/cyan]"
        )
    else:
        console.print(
            f"[bold green]Root CA Certificate Path:[/bold green] [cyan]{engine.ca.ca_cert_path}[/cyan]\n"
        )
        console.print(cert_pem)


@proxy_app.command(name="repeat")
def repeat_request_cmd(
    url: Annotated[str, typer.Argument(help="Target URL to request")],
    method: Annotated[str, typer.Option("--method", "-X", help="HTTP method")] = "GET",
    headers: Annotated[
        list[str] | None,
        typer.Option("--header", "-H", help="HTTP Header in 'Key: Value' format"),
    ] = None,
    data: Annotated[str | None, typer.Option("--data", "-d", help="Request body data")] = None,
) -> None:
    """Repeats a customized HTTP request through the NetSpecter Repeater tool."""
    print_banner()

    hdr_dict: dict[str, str] = {}
    if headers:
        for h in headers:
            if ":" in h:
                k, v = h.split(":", 1)
                hdr_dict[k.strip()] = v.strip()

    engine = ProxyEngine()

    async def _send() -> None:
        parsed_host = urlparse(url).hostname or "localhost"
        base_req = ProxyRequest(url=url, host=parsed_host, method=method, headers=hdr_dict)
        resp = await engine.repeat_request(
            flow_id_or_request=base_req,
            method=method,
            url=url,
            headers=hdr_dict,
            body=data.encode("utf-8") if data else None,
        )
        status_style = "green" if resp.status_code < 400 else "red"
        console.print(
            f"\n[bold {status_style}]HTTP/1.1 {resp.status_code} {resp.reason}[/bold {status_style}]"
        )
        console.print(
            f"[dim]Duration: {resp.duration_ms:.1f}ms | Response Size: {len(resp.body)} bytes[/dim]\n"
        )

        for k, v in resp.headers.items():
            console.print(f"[bold cyan]{k}:[/bold cyan] {v}")
        console.print()
        console.print(resp.text_body()[:2000])

    asyncio.run(_send())
