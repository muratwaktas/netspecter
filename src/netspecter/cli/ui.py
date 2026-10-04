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

from netspecter.core.models import (
    DnsAuditReport,
    HostFinding,
    NetSpecterReport,
    WafAuditReport,
    WebFinding,
)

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


def render_dns_table(dns_report: DnsAuditReport) -> None:
    """Renders formatted tables for DNS records, email security, and subdomains."""
    # 1. DNS Records Table
    rec_table = Table(
        title=f"[*] DNS Resource Records: [bold cyan]{dns_report.domain}[/bold cyan]",
        border_style="cyan",
    )
    rec_table.add_column("Type", style="bold yellow", justify="center")
    rec_table.add_column("Value / Destination", style="bright_white")
    rec_table.add_column("TTL", style="dim green", justify="right")

    for r in dns_report.records:
        rec_table.add_row(r.record_type, r.value, f"{r.ttl}s")

    console.print(rec_table)

    # 2. Email & Zone Transfer Overview Panel
    m = dns_report.mail_security
    mail_text = Text()
    mail_text.append("SPF Record:       ", style="bold white")
    mail_text.append(f"{m.spf_record or 'MISSING'}\n", style="green" if m.has_spf else "bold red")
    mail_text.append("DMARC Record:     ", style="bold white")
    mail_text.append(
        f"{m.dmarc_record or 'MISSING'}\n", style="green" if m.has_dmarc else "bold red"
    )
    mail_text.append("DMARC Policy:     ", style="bold white")
    mail_text.append(
        f"{m.dmarc_policy or 'NONE'}\n", style="yellow" if m.dmarc_policy == "none" else "green"
    )
    mail_text.append("Zone Transfer:    ", style="bold white")
    if dns_report.zone_transfer_vulnerable:
        mail_text.append(
            f"VULNERABLE (Leaked {dns_report.zone_transfer_records_count} records)\n",
            style="bold red",
        )
    else:
        mail_text.append("SECURE (AXFR Refused / Blocked)\n", style="bold green")

    console.print()
    console.print(
        Panel(
            mail_text,
            title="[bold cyan]DOMAIN & MAIL SECURITY HEALTH[/bold cyan]",
            border_style="cyan",
        )
    )

    # 3. Discovered Subdomains Table
    if dns_report.subdomains:
        sub_table = Table(
            title=f"📡 Discovered Subdomains ({len(dns_report.subdomains)} found)",
            border_style="cyan",
        )
        sub_table.add_column("Subdomain", style="bold cyan")
        sub_table.add_column("Resolved IP(s)", style="white")
        sub_table.add_column("CNAME", style="magenta")
        sub_table.add_column("Takeover Risk", justify="center")

        for s in dns_report.subdomains:
            ips_str = ", ".join(s.ips) or "-"
            cname_str = s.cname or "-"
            if s.is_takeover_vulnerable:
                risk_text = Text(f"VULNERABLE ({s.takeover_provider})", style="bold red")
            else:
                risk_text = Text("OK", style="green")

            sub_table.add_row(s.subdomain, ips_str, cname_str, risk_text)

        console.print()
        console.print(sub_table)


def render_waf_table(waf_report: WafAuditReport) -> None:
    """Renders formatted panels and tables for WAF/CDN detection and confidence scores."""
    status_text = Text()
    if waf_report.detected:
        status_text.append("STATUS:           ", style="bold white")
        status_text.append("WAF / CDN DETECTED\n", style="bold green")
        status_text.append("PRIMARY SHIELD:   ", style="bold white")
        status_text.append(f"{waf_report.primary_waf}\n", style="bold cyan")
        status_text.append("CHALLENGE PROBE:  ", style="bold white")
        status_text.append(
            f"{'ACTIVATED' if waf_report.supports_challenge else 'PASSTHROUGH'}\n",
            style="yellow" if waf_report.supports_challenge else "white",
        )
    else:
        status_text.append("STATUS:           ", style="bold white")
        status_text.append("DIRECT ORIGIN / NO WAF IDENTIFIED\n", style="bold yellow")
        status_text.append("RISK:             ", style="bold white")
        status_text.append(
            "Unprotected against Layer-7 DDoS and OWASP automated exploits\n", style="red"
        )

    console.print(
        Panel(
            status_text,
            title="[bold cyan]WAF & PERIMETER DEFENSE PROFILE[/bold cyan]",
            border_style="cyan",
        )
    )

    if waf_report.all_matches:
        waf_table = Table(title="🛡️ Identified WAF & CDN Providers", border_style="cyan")
        waf_table.add_column("Provider", style="bold cyan")
        waf_table.add_column("Category", style="yellow")
        waf_table.add_column("Confidence", justify="center")
        waf_table.add_column("Detection Evidence", style="dim white")

        for m in waf_report.all_matches:
            conf_style = "bold green" if m.confidence >= 80 else "yellow"
            conf_text = Text(f"{m.confidence}%", style=conf_style)

            evidence_parts = []
            if m.matched_headers:
                evidence_parts.append(f"Headers: {', '.join(m.matched_headers[:2])}")
            if m.matched_cookies:
                evidence_parts.append(f"Cookies: {', '.join(m.matched_cookies[:2])}")
            if m.matched_body:
                evidence_parts.append(f"Signatures: {', '.join(m.matched_body[:2])}")

            waf_table.add_row(m.provider, m.category, conf_text, " | ".join(evidence_parts))

        console.print()
        console.print(waf_table)
