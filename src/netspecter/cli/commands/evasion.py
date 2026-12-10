"""
NetSpecter CLI Commands: Advanced EDR/AV Defense Evasion & Adversary Emulation Suite (SpecterEvasion).
"""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from netspecter.evasion.engine import SpecterEvasionEngine
from netspecter.evasion.models import EdrVendor, SyscallMethod

app = typer.Typer(
    name="evasion",
    help="EDR/AV Defense Evasion & Adversary Emulation: Direct Syscalls, Unhooking, AMSI, Injection & LOLBAS.",
    no_args_is_help=True,
)
console = Console()


@app.command(name="assess")
def assess_command(
    hostname: str = typer.Option("CORP-WKS-01", "--host", "-h", help="Target hostname to simulate"),
    edr: str = typer.Option(
        "mde", "--edr", "-e", help="Target EDR: mde, crowdstrike, sentinelone, generic"
    ),
    output: Path | None = typer.Option(None, "--output", "-o", help="JSON export destination path"),
) -> None:
    """Executes full Defense Evasion & EDR Telemetry assessment against target workstation."""
    vendor_map = {
        "mde": EdrVendor.MICROSOFT_DEFENDER_FOR_ENDPOINT,
        "crowdstrike": EdrVendor.CROWDSTRIKE_FALCON,
        "sentinelone": EdrVendor.SENTINELONE_SINGULARITY,
        "generic": EdrVendor.GENERIC_AV,
    }
    selected_edr = vendor_map.get(edr.lower(), EdrVendor.MICROSOFT_DEFENDER_FOR_ENDPOINT)

    console.print(
        f"[bold cyan][*] Initializing SpecterEvasion Assessment for {hostname} (EDR: {selected_edr.value})...[/bold cyan]"
    )
    engine = SpecterEvasionEngine(target_hostname=hostname, active_edr=selected_edr)
    report = engine.run_full_assessment()

    # 1. Summary Score Panel
    score_color = (
        "red"
        if report.overall_evasion_score >= 70.0
        else "yellow"
        if report.overall_evasion_score >= 40.0
        else "green"
    )
    panel_msg = (
        f"[bold]Target Hostname:[/bold] {report.target_hostname}\n"
        f"[bold]Operating System:[/bold] {report.os_build}\n"
        f"[bold]Active EDR Sensor:[/bold] {report.active_edr.value}\n"
        f"[bold]Adversary Evasion Score:[/bold] [{score_color}]{report.overall_evasion_score:.1f}% [/{score_color}] "
        f"({'High Stealth / Likely Undetected' if report.overall_evasion_score >= 70 else 'Moderate Stealth'})\n"
        f"[bold]Detected In-Memory Hooks:[/bold] {len(report.detected_hooks)}\n"
        f"[bold]Synthesized Syscall Stubs:[/bold] {len(report.synthesized_syscalls)}\n"
        f"[bold]LOLBAS Execution Vectors:[/bold] {len(report.tested_lolbas_vectors)}"
    )
    console.print(Panel(panel_msg, title="SpecterEvasion Scorecard", border_style="cyan"))

    # 2. Hooks & Syscalls Table
    table = Table(title="Synthesized Direct/Indirect Syscall Stubs", border_style="blue")
    table.add_column("Native API", style="bold white")
    table.add_column("SSN", style="cyan")
    table.add_column("Method", style="yellow")
    table.add_column("Hook Evasion", style="green")

    for stub in report.synthesized_syscalls[:6]:
        table.add_row(
            stub.api_name,
            stub.ssn_hex,
            stub.method.value,
            "EVADED" if stub.evades_userland_hooks else "BLOCKED",
        )
    console.print(table)

    # 3. EDR Vendors Comparison Table
    edr_table = Table(
        title="Multi-Vendor EDR Visibility & Evasion Probability", border_style="magenta"
    )
    edr_table.add_column("EDR Platform", style="bold white")
    edr_table.add_column("Kernel Callback", style="cyan")
    edr_table.add_column("Hook Dependency", style="yellow")
    edr_table.add_column("ETW-TI Reliance", style="blue")
    edr_table.add_column("Evasion Probability", style="bold green")

    for e in report.edr_evaluations:
        edr_table.add_row(
            e.vendor.value,
            f"{e.kernel_callback_visibility:.0f}%",
            f"{e.userland_hooking_dependency:.0f}%",
            f"{e.etw_ti_telemetry_reliance:.0f}%",
            f"{e.overall_evasion_probability:.1f}%",
        )
    console.print(edr_table)

    if output:
        output.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(
            f"[bold green][+] Full SpecterEvasion report exported to {output}[/bold green]"
        )


@app.command(name="syscalls")
def syscalls_command(
    api: str = typer.Option("NtAllocateVirtualMemory", "--api", "-a", help="Native NT API name"),
    method: str = typer.Option(
        "indirect", "--method", "-m", help="Syscall method: direct or indirect"
    ),
) -> None:
    """Synthesizes dynamic MASM assembly and shellcode stubs for native NT APIs."""
    engine = SpecterEvasionEngine()
    sys_method = (
        SyscallMethod.DIRECT_SYSCALL
        if method.lower() == "direct"
        else SyscallMethod.INDIRECT_SYSCALL
    )
    stub, hook = engine.syscall_engine.synthesize_stub(api_name=api, method=sys_method)

    console.print(
        f"[bold cyan][*] Synthesizing {sys_method.value.upper()} stub for {api}...[/bold cyan]"
    )
    console.print(f"[bold green][+] Resolved SSN: {stub.ssn_hex} ({stub.ssn})[/bold green]")
    console.print(Panel(stub.assembly_code, title=f"MASM Assembly ({api})", border_style="yellow"))
    console.print(f"[bold]Shellcode (Hex):[/bold] [dim]{stub.shellcode_hex}[/dim]")


@app.command(name="unhook")
def unhook_command(
    technique: str = typer.Option(
        "disk", "--technique", "-t", help="Unhooking technique: disk, knowndlls, perun"
    ),
) -> None:
    """Displays in-memory NTDLL hook restoration recipes (Disk, KnownDlls, Perun's Fart)."""
    engine = SpecterEvasionEngine()
    if technique.lower() == "knowndlls":
        plan = engine.unhooking_engine.generate_known_dlls_unhooking_plan()
    elif technique.lower() == "perun":
        plan = engine.unhooking_engine.generate_peruns_fart_plan()
    else:
        plan = engine.unhooking_engine.generate_disk_unhooking_plan()

    console.print(f"[bold cyan][*] Technique: {plan.technique.value}[/bold cyan]")
    console.print(Panel(plan.c_source_recipe, title="C Unhooking Harness", border_style="green"))


@app.command(name="lolbas")
def lolbas_command(
    category: str | None = typer.Option(
        None, "--category", "-c", help="Filter by category: download, execute, uac"
    ),
) -> None:
    """Queries signed Living-off-the-Land Microsoft binaries (LOLBAS) execution catalog."""
    engine = SpecterEvasionEngine()
    vectors = engine.lolbas_engine.get_all_vectors()
    if category:
        cat_lower = category.lower()
        vectors = [v for v in vectors if cat_lower in v.category.value.lower()]

    table = Table(
        title="Living-off-the-Land Binaries (LOLBAS) Execution Vectors", border_style="cyan"
    )
    table.add_column("Binary", style="bold white")
    table.add_column("Category", style="yellow")
    table.add_column("Syntax", style="dim")
    table.add_column("AppLocker Bypass", style="green")

    for v in vectors[:12]:
        table.add_row(
            v.binary_name,
            v.category.value.split(" / ")[0],
            v.command_syntax[:50] + "...",
            "YES" if v.evades_applocker else "NO",
        )
    console.print(table)


@app.command(name="harden")
def harden_command(
    output_dir: Path = typer.Option(
        Path("./evasion_hardening"), "--output-dir", "-d", help="Directory to save policies"
    ),
) -> None:
    """Synthesizes defensive ASR PowerShell scripts, Sysmon XML, and WDAC policies."""
    engine = SpecterEvasionEngine()
    playbooks = engine.remediation_synthesizer.generate_all_playbooks()
    output_dir.mkdir(parents=True, exist_ok=True)

    for filename, content in playbooks.items():
        dest = output_dir / filename
        dest.write_text(content, encoding="utf-8")
        console.print(f"[bold green][+] Generated Hardening Policy:[/bold green] {dest}")
