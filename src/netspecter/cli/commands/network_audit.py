"""
NetSpecter CLI Network & Active Directory Audit Command.
Executes deep protocol-level security audits across SMB, LDAP, Kerberos, RDP, and SNMP services.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Annotated

import typer

from netspecter.audit.network.engine import AsyncNetworkAuditor
from netspecter.cli.ui import console, print_banner, render_network_audit_report

network_audit_app = typer.Typer(
    name="network",
    help="Enterprise Network & Active Directory Security Protocol Auditor (SMB, LDAP, Kerberos, RDP, SNMP).",
    no_args_is_help=True,
)


@network_audit_app.command(name="scan")
def scan_network_target(
    target: Annotated[
        str,
        typer.Argument(
            help="Target IP address, hostname, or CIDR subnet (e.g. 192.168.1.10 or 10.0.0.0/24)",
        ),
    ],
    protocols: Annotated[
        str,
        typer.Option(
            "--protocols",
            "-p",
            help="Comma-separated protocols to audit (smb,ldap,kerberos,rdp,snmp, or 'all')",
        ),
    ] = "all",
    realm: Annotated[
        str,
        typer.Option(
            "--realm",
            help="Target Active Directory Kerberos Realm (e.g. CORP.LOCAL)",
        ),
    ] = "CORP.LOCAL",
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout",
            "-t",
            help="Per-probe socket timeout in seconds",
        ),
    ] = 4.0,
    concurrency: Annotated[
        int,
        typer.Option(
            "--concurrency",
            "-c",
            help="Concurrent hosts to audit in CIDR subnet mode",
        ),
    ] = 20,
    output: Annotated[
        str | None,
        typer.Option(
            "--output",
            "-o",
            help="Path to save consolidated JSON audit report",
        ),
    ] = None,
) -> None:
    """Audits target enterprise services for critical configuration and protocol weaknesses."""
    print_banner()

    protos: list[str] | None = None
    if protocols.lower() != "all":
        protos = [p.strip().lower() for p in protocols.split(",")]

    auditor = AsyncNetworkAuditor(timeout=timeout, concurrency=concurrency)

    with console.status(f"[bold cyan]Auditing enterprise services on {target}...[/bold cyan]"):
        if "/" in target:
            reports = asyncio.run(
                auditor.audit_network(
                    target,
                    protocols=protos,
                    kerberos_realm=realm,
                )
            )
        else:
            single_rep = asyncio.run(
                auditor.audit_host(
                    target,
                    protocols=protos,
                    kerberos_realm=realm,
                )
            )
            reports = [single_rep]

    for rep in reports:
        render_network_audit_report(rep)

    if output:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        data = [r.model_dump(mode="json") for r in reports]
        out_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        console.print(f"\n[bold green]Report saved to: {out_path}[/bold green]")
