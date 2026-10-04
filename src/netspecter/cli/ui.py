"""
NetSpecter Rich Terminal UI.
Provides stylized cybersecurity banners, progress bars, tables, and colored metric panels.
Cross-platform safe for all terminal encodings (UTF-8, CP1252, CP1254).
"""

from __future__ import annotations

import sys
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from netspecter.core.models import HostFinding, NetSpecterReport, WebFinding

# Ensure UTF-8 output streams on Windows terminals to prevent CP1252/CP1254 charmap encode errors
if sys.platform == "win32":
    try:
        if sys.stdout and hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if sys.stderr and hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

console = Console()

BANNER = r"""
 [bold cyan] _   _      _   ____                  _             [/bold cyan]
 [bold cyan]| \ | | ___| |_/ ___| _ __   ___  ___| |_ ___ _ __  [/bold cyan]
 [bold cyan]|  \| |/ _ \ __\___ \| '_ \ / _ \/ __| __/ _ \ '__| [/bold cyan]
 [bold cyan]| |\  |  __/ |_ ___) | |_) |  __/ (__| ||  __/ |    [/bold cyan]
 [bold cyan]|_| \_|\___|\__|____/| .__/ \___|\___|\__\___|_|    [/bold cyan]
 [bold cyan]                     |_|                            [/bold cyan]
 [dim cyan]  [+] Network & Web Security Intelligence Suite v0.1.0 [+][/dim cyan]
"""


def print_banner() -> None:
    """Prints the styled ASCII cybersecurity logo."""
    console.print(BANNER)


def print_target_header(target: str, scan_type: str) -> None:
    """Displays a stylized mission target header panel."""
    content = Text()
    content.append("TARGET ACQUIRED: ", style="bold bright_white")
    content.append(target, style="bold cyan")
    content.append("\nPROFILE:         ", style="bold bright_white")
    content.append(scan_type.upper(), style="bold yellow")
    content.append("\nENGINE:          ", style="bold bright_white")
    content.append("AsyncIO Concurrency Kernel", style="green")

    panel = Panel(
        content,
        title="[bold cyan]MISSION SCOPE[/bold cyan]",
        border_style="cyan",
        expand=False,
    )
    console.print(panel)
    console.print()


def render_hosts_table(hosts: list[HostFinding]) -> None:
    """Renders a formatted table of discovered hosts and open ports."""
    table = Table(title="[+] Network Asset Discovery Results", border_style="cyan")
    table.add_column("IP Address", style="bold cyan")
    table.add_column("Hostname", style="white")
    table.add_column("MAC / Vendor", style="magenta")
    table.add_column("Latency", style="green")
    table.add_column("Open Ports", style="bold yellow")

    for h in hosts:
        open_p_str = ", ".join(str(p.port) for p in h.open_ports) or "[dim]None[/dim]"
        mac_vendor = f"{h.mac_address} ({h.vendor})" if h.mac_address else "-"
        table.add_row(
            h.ip,
            h.hostname or "-",
            mac_vendor,
            f"{h.latency_ms} ms",
            open_p_str,
        )

    console.print(table)


def render_ports_table(host: HostFinding) -> None:
    """Renders detailed port findings for a single target."""
    table = Table(
        title=f"[*] Port Scan Breakdown: [bold cyan]{host.ip}[/bold cyan]", border_style="cyan"
    )
    table.add_column("Port", style="bold cyan", justify="right")
    table.add_column("Proto", style="white")
    table.add_column("State", style="bold green")
    table.add_column("Service", style="bold yellow")
    table.add_column("Version / Product Banner", style="bright_white")
    table.add_column("Latency", style="dim green", justify="right")

    for p in host.ports:
        srv_name = p.service.name if p.service else "unknown"
        banner = p.service.product or p.service.banner or "-" if p.service else "-"
        # Truncate long banners for terminal
        banner_disp = banner[:55] + "..." if len(banner) > 55 else banner

        table.add_row(
            str(p.port),
            p.protocol.upper(),
            p.status.value.upper(),
            srv_name,
            banner_disp,
            f"{p.response_time_ms} ms",
        )

    console.print(table)


def render_findings_table(findings: list[WebFinding]) -> None:
    """Renders a table of vulnerabilities and configuration findings."""
    if not findings:
        console.print(
            "[bold green][OK] No vulnerabilities or configuration defects identified![/bold green]"
        )
        return

    table = Table(title="[!] Web Security Audit Findings", border_style="red")
    table.add_column("Severity", justify="center")
    table.add_column("Category", style="cyan")
    table.add_column("Finding Title", style="bold white")
    table.add_column("OWASP / CWE", style="dim yellow")
    table.add_column("Remediation", style="dim white")

    for f in findings:
        sev_text = Text(f.severity.value, style=f.severity.color)
        cwe_owasp = f"{f.cwe_id or ''}\n{f.owasp_tag or ''}".strip()
        rem_short = f.remediation[:60] + "..." if len(f.remediation) > 60 else f.remediation

        table.add_row(
            sev_text,
            f.category,
            f.title,
            cwe_owasp or "-",
            rem_short,
        )

    console.print(table)


def print_final_summary(report: NetSpecterReport) -> None:
    """Displays the final audit summary metric block."""
    report.calculate_summary()
    s = report.summary

    text = Text()
    text.append(f"Scan Finished in {report.duration_seconds:.2f}s\n\n", style="bold white")
    text.append(f"Hosts Up:         {s.hosts_up} / {s.total_hosts_probed}\n", style="cyan")
    text.append(f"Open Ports:       {s.open_ports_count}\n", style="yellow")
    text.append(f"CRITICAL:         {s.critical_findings}\n", style="bold red")
    text.append(f"HIGH:             {s.high_findings}\n", style="bright_red")
    text.append(f"MEDIUM:           {s.medium_findings}\n", style="yellow")
    text.append(f"LOW / INFO:       {s.low_findings + s.info_findings}\n", style="green")

    panel = Panel(
        text,
        title="[bold cyan]SECURITY AUDIT SUMMARY[/bold cyan]",
        border_style="cyan",
        expand=False,
    )
    console.print()
    console.print(panel)
