"""
NetSpecter CLI Command: deception (canary, honeypot).
Active Cyber Deception Grid & Distributed Canary Defense Suite:
Deploys active canary tokens (AWS keys, DNS tripwires, DB HoneyRows, AD accounts),
forensic endpoint breadcrumbs, low-interaction honeypots, and SOAR automated containment.
"""

from __future__ import annotations

from typing import Annotated

import typer
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from netspecter.cli.ui import console, print_banner
from netspecter.deception import (
    CanaryTokenGenerator,
    DeceptionSpecterEngine,
    HoneypotListener,
)

app = typer.Typer(
    name="deception",
    help="Active Cyber Deception Grid & Distributed Canary Defense Suite.",
    no_args_is_help=True,
)


@app.command("grid")
def deception_grid_command(
    target: Annotated[
        str,
        typer.Option("--target", "-t", help="Target enterprise domain or environment"),
    ] = "internal.corp",
    callback_host: Annotated[
        str,
        typer.Option("--callback-host", "-c", help="Canary telemetry callback domain"),
    ] = "traps.netspecter.corp",
) -> None:
    """Compile and inspect the active Cyber Deception Grid for the target environment."""
    print_banner()
    rep = DeceptionSpecterEngine.build_deception_grid(
        target=target,
        callback_host=callback_host,
    )

    console.print(
        Panel(
            f"[bold white]Target Environment:[/bold white] {rep.target}\n"
            f"[bold green]Active Canary Tokens:[/bold green] {rep.total_canary_tokens}\n"
            f"[bold cyan]Planted Forensic Breadcrumbs:[/bold cyan] {rep.total_breadcrumbs}\n"
            f"[bold magenta]Decoy Honeypot Listeners:[/bold magenta] {rep.total_honeypots}\n"
            f"[bold yellow]Confirmed Attacker Triggers:[/bold yellow] {rep.total_triggers}\n"
            f"[bold white]Executive Summary:[/bold white] {rep.executive_summary}",
            title="[bold magenta]NetSpecter Cyber Deception Defense Grid[/bold magenta]",
            border_style="cyan",
        )
    )

    # Tokens Table
    table = Table(
        title="[bold cyan]Synthesized Canary Tokens (0% False-Positive Traps)[/bold cyan]",
        header_style="bold magenta",
        border_style="cyan",
    )
    table.add_column("Token ID", style="dim", width=18)
    table.add_column("Type", style="bold yellow", width=15)
    table.add_column("Trap Name", style="bold white", width=28)
    table.add_column("Decoy Value / Location", style="cyan", width=36)
    table.add_column("Status", width=12)

    for tok in rep.tokens:
        status = (
            "[bold red]TRIGGERED[/bold red]"
            if tok.is_triggered
            else "[bold green]ARMED[/bold green]"
        )
        table.add_row(
            tok.token_id,
            tok.canary_type.value,
            tok.name,
            f"{tok.decoy_value[:24]}... ({tok.intended_location[:16]}...)",
            status,
        )

    console.print(table)


@app.command("tokens")
def list_tokens_command(
    target: Annotated[
        str,
        typer.Option("--target", "-t", help="Target enterprise domain"),
    ] = "internal.corp",
) -> None:
    """List all deployed canary tokens with tracking details."""
    print_banner()
    rep = DeceptionSpecterEngine.build_deception_grid(target=target)

    table = Table(
        title="[bold cyan]Active Canary Tokens[/bold cyan]",
        header_style="bold magenta",
        border_style="cyan",
    )
    table.add_column("Token ID", style="dim")
    table.add_column("Type", style="bold yellow")
    table.add_column("Name", style="bold white")
    table.add_column("Callback URL", style="cyan")

    for tok in rep.tokens:
        table.add_row(tok.token_id, tok.canary_type.value, tok.name, tok.callback_url)

    console.print(table)


@app.command("create-token")
def create_token_command(
    token_type: Annotated[
        str,
        typer.Option("--type", "-k", help="Token type: aws, web, dns, db, ad, file, ssh"),
    ] = "aws",
    name: Annotated[
        str,
        typer.Option("--name", "-n", help="Descriptive trap name"),
    ] = "canary-token",
    callback_host: Annotated[
        str,
        typer.Option("--callback-host", "-c", help="Canary callback host"),
    ] = "traps.netspecter.corp",
) -> None:
    """Generate a single standalone decoy canary token."""
    print_banner()
    t_type = token_type.lower()

    if t_type == "aws":
        tok = CanaryTokenGenerator.create_aws_key(name=name, callback_host=callback_host)
        content_desc = (
            f"[bold green]AWS Access Key ID:[/bold green] {tok.decoy_value}\n"
            f"[bold green]AWS Secret Access Key:[/bold green] {tok.secret_value}\n"
            f"[bold yellow]Callback Telemetry URL:[/bold yellow] {tok.callback_url}"
        )
    elif t_type == "web":
        tok = CanaryTokenGenerator.create_web_endpoint(
            endpoint_path=f"/admin/{name}", callback_host=callback_host
        )
        content_desc = (
            f"[bold green]Decoy Web Endpoint:[/bold green] {tok.decoy_value}\n"
            f"[bold yellow]Callback Telemetry URL:[/bold yellow] {tok.callback_url}"
        )
    elif t_type == "dns":
        tok = CanaryTokenGenerator.create_dns_token(
            subdomain_prefix=name, callback_domain=callback_host
        )
        content_desc = (
            f"[bold green]Canary Subdomain:[/bold green] {tok.decoy_value}\n"
            f"[bold yellow]Callback Telemetry URL:[/bold yellow] {tok.callback_url}"
        )
    elif t_type == "db":
        tok, sql = CanaryTokenGenerator.create_database_record(
            table_name="users", callback_host=callback_host
        )
        content_desc = (
            f"[bold green]Decoy Customer Record:[/bold green] {tok.decoy_value}\n"
            f"[bold yellow]SQL INSERT Script:[/bold yellow]\n{sql}"
        )
    elif t_type == "ad":
        tok, ps = CanaryTokenGenerator.create_ad_honey_user(
            username=name, domain="corp.local", callback_host=callback_host
        )
        content_desc = (
            f"[bold green]AD Honey Account:[/bold green] {tok.decoy_value}\n"
            f"[bold yellow]PowerShell Creation Command:[/bold yellow]\n{ps}"
        )
    elif t_type == "file":
        tok, file_data = CanaryTokenGenerator.create_file_canary(
            filename=f"{name}.env", callback_host=callback_host
        )
        content_desc = (
            f"[bold green]Decoy Environment File:[/bold green] {tok.name}\n"
            f"[bold yellow]Content Preview:[/bold yellow]\n{file_data}"
        )
    else:
        tok, key_data = CanaryTokenGenerator.create_ssh_key_trap(key_name=name)
        content_desc = (
            f"[bold green]Decoy SSH Key:[/bold green] {tok.name}\n"
            f"[bold yellow]Key Preview:[/bold yellow]\n{key_data[:120]}..."
        )

    console.print(
        Panel(
            f"[bold white]Token ID:[/bold white] {tok.token_id}\n"
            f"[bold magenta]Canary Type:[/bold magenta] {tok.canary_type.value}\n"
            f"[bold white]Target Location:[/bold white] {tok.intended_location}\n\n"
            f"{content_desc}",
            title=f"[bold cyan]Generated Canary Token: {tok.name}[/bold cyan]",
            border_style="green",
        )
    )


@app.command("breadcrumbs")
def list_breadcrumbs_command(
    target: Annotated[
        str,
        typer.Option("--target", "-t", help="Target enterprise domain"),
    ] = "internal.corp",
) -> None:
    """List forensic endpoint breadcrumbs that lure adversaries to canary traps."""
    print_banner()
    rep = DeceptionSpecterEngine.build_deception_grid(target=target)

    table = Table(
        title="[bold cyan]Forensic Endpoint Breadcrumbs[/bold cyan]",
        header_style="bold magenta",
        border_style="cyan",
    )
    table.add_column("Breadcrumb ID", style="dim", width=14)
    table.add_column("Type", style="bold yellow", width=22)
    table.add_column("Target Path", style="bold white", width=26)
    table.add_column("Lure Description", style="cyan", width=45)

    for crumb in rep.breadcrumbs:
        table.add_row(
            crumb.breadcrumb_id,
            crumb.breadcrumb_type.value,
            crumb.target_path,
            crumb.description,
        )

    console.print(table)


@app.command("seed-script")
def seed_script_command(
    platform: Annotated[
        str,
        typer.Option("--platform", "-p", help="Operating system: linux or windows"),
    ] = "linux",
    target: Annotated[
        str,
        typer.Option("--target", "-t", help="Target enterprise domain"),
    ] = "internal.corp",
) -> None:
    """Generate a turnkey shell script to plant deception breadcrumbs across fleet endpoints."""
    print_banner()
    rep = DeceptionSpecterEngine.build_deception_grid(
        target=target,
        script_platform=platform,
    )

    lexer = "powershell" if platform.lower() in ("windows", "win") else "bash"
    syntax = Syntax(rep.deployment_script, lexer, theme="monokai", line_numbers=True)

    console.print(
        Panel(
            syntax,
            title=f"[bold green]Turnkey Endpoint Seeding Script ({platform.capitalize()})[/bold green]",
            border_style="green",
        )
    )


@app.command("honeypots")
def list_honeypots_command() -> None:
    """List low-interaction decoy honeypot listeners."""
    print_banner()
    honeypots = HoneypotListener.get_builtin_honeypot_services()

    table = Table(
        title="[bold cyan]Decoy Honeypot Service Listeners[/bold cyan]",
        header_style="bold magenta",
        border_style="cyan",
    )
    table.add_column("Service ID", style="dim")
    table.add_column("Decoy Service Name", style="bold white")
    table.add_column("Port", justify="right", style="bold yellow")
    table.add_column("Protocol", style="cyan")
    table.add_column("Fake Banner Signature", style="dim")

    for hp in honeypots:
        table.add_row(
            hp.service_id,
            hp.name,
            str(hp.port),
            hp.protocol,
            hp.fake_banner[:38],
        )

    console.print(table)


@app.command("simulate-trigger")
def simulate_trigger_command(
    token_name: Annotated[
        str,
        typer.Option("--token", "-k", help="Token name or identifier to trip"),
    ] = "prod-backup",
    source_ip: Annotated[
        str,
        typer.Option("--ip", "-i", help="Attacker source IP address"),
    ] = "198.51.100.44",
    user_agent: Annotated[
        str,
        typer.Option("--user-agent", "-u", help="Attacker user agent"),
    ] = "aws-cli/2.15.15 Python/3.11.8",
) -> None:
    """Simulate an attacker tripping a canary trap and trigger automated SOAR containment."""
    print_banner()
    rep = DeceptionSpecterEngine.build_deception_grid()

    event = DeceptionSpecterEngine.simulate_canary_trigger(
        report=rep,
        token_id_or_name=token_name,
        source_ip=source_ip,
        user_agent=user_agent,
        request_data=f"Attacker invoked {token_name} API credentials",
        auto_contain=True,
    )

    console.print(
        Panel(
            f"[bold red]ALERT STATUS: ACTIVE INTRUSION CONFIRMED (0.0% False Positive)[/bold red]\n\n"
            f"[bold white]Event ID:[/bold white] {event.event_id}\n"
            f"[bold yellow]Triggered Canary:[/bold yellow] {event.token_name} ({event.canary_type.value})\n"
            f"[bold red]Adversary Source IP:[/bold red] {event.source_ip}\n"
            f"[bold cyan]User-Agent:[/bold cyan] {event.user_agent or 'Unknown'}\n"
            f"[bold magenta]Request Telemetry:[/bold magenta] {event.request_data}\n"
            f"[bold green]Automated SOAR Quarantine Dispatched:[/bold green] {event.containment_dispatched}\n"
            f"[bold white]Containment Playbook:[/bold white] {event.containment_playbook_id}",
            title="[bold red]CANARY TRIPWIRE TRIPPED[/bold red]",
            border_style="red",
        )
    )


@app.command("demo")
def demo_deception_command(
    target: Annotated[
        str,
        typer.Option("--target", "-t", help="Target enterprise domain"),
    ] = "internal.corp",
) -> None:
    """Run an end-to-end interactive demo of DeceptionSpecter with simulated adversary breach."""
    print_banner()
    rep = DeceptionSpecterEngine.generate_demo_report(target=target)

    console.print(
        Panel(
            f"[bold white]Target Enterprise:[/bold white] {rep.target}\n"
            f"[bold green]Canary Traps Armed:[/bold green] {rep.total_canary_tokens}\n"
            f"[bold cyan]Planted Breadcrumbs:[/bold cyan] {rep.total_breadcrumbs}\n"
            f"[bold magenta]Honeypot Listeners:[/bold magenta] {rep.total_honeypots}\n"
            f"[bold red]Intrusions Detected (0% False-Positive):[/bold red] {rep.total_triggers}\n\n"
            f"[bold white]Executive Summary:[/bold white] {rep.executive_summary}",
            title="[bold magenta]DeceptionSpecter Grid Demonstration[/bold magenta]",
            border_style="cyan",
        )
    )

    table = Table(
        title="[bold red]Captured Intrusion Events & Automated SOAR Responses[/bold red]",
        header_style="bold magenta",
        border_style="red",
    )
    table.add_column("Event ID", style="dim", width=14)
    table.add_column("Compromised Token", style="bold white", width=28)
    table.add_column("Attacker IP", style="bold red", width=16)
    table.add_column("User Agent / Probe", style="cyan", width=34)
    table.add_column("SOAR Isolation", style="bold green", width=16)

    for tr in rep.triggers:
        table.add_row(
            tr.event_id,
            tr.token_name,
            tr.source_ip,
            (tr.user_agent or tr.request_data or "N/A")[:32],
            f"DISPATCHED ({tr.containment_playbook_id})",
        )

    console.print(table)
