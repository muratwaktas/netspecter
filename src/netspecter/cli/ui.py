"""
NetSpecter Rich Terminal UI.
Provides stylized cybersecurity banners, progress bars, tables, and colored metric panels.
Cross-platform safe for all terminal encodings (UTF-8, CP1252, CP1254).
"""

from __future__ import annotations

import sys
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from netspecter.api.models import ApiAuditReport
from netspecter.audit.network.models import NetworkAuditReport
from netspecter.ci.models import GateEvaluationResult
from netspecter.ci.precommit import PrecommitScanResult
from netspecter.cloud.models import BucketFinding, CloudAuditReport, CloudFinding
from netspecter.core.i18n import (
    is_turkish,
    t,
    tr_upper,
    translate_category,
    translate_finding_title,
    translate_remediation,
    translate_severity,
)
from netspecter.core.models import (
    CrawlAuditReport,
    DnsAuditReport,
    HostFinding,
    NetSpecterReport,
    RiskSeverity,
    WafAuditReport,
    WebFinding,
)
from netspecter.crypto.models import (
    CipherSuiteStrength,
    TlsAuditReport,
    TlsCertificateDetails,
    TlsCipherFinding,
)
from netspecter.distributed.models import DistributedJobReport, ScanTask, WorkerNode
from netspecter.exploit.metasploit.models import MsfModule, MsfSession
from netspecter.exploit.models import ExploitVerificationResult, VulnerabilityChain
from netspecter.oob.models import OobFinding, OobInteraction, OobSession
from netspecter.proxy.models import ProxyFlow, ProxySessionStats
from netspecter.remediation.models import PatchType, RemediationBundle
from netspecter.secrets.models import SecretFinding
from netspecter.secrets.verifier.models import VerificationStatus
from netspecter.surface.models import (
    AsnRecord,
    AttackSurfaceGraph,
    CertificateTransparencyRecord,
    SurfaceDriftReport,
    TakeoverFinding,
    TakeoverStatus,
)

# Ensure UTF-8 output streams on Windows terminals to prevent CP1252/CP1254 charmap encode errors
if sys.platform == "win32":
    try:
        reconf_out = getattr(sys.stdout, "reconfigure", None)
        if callable(reconf_out):
            reconf_out(encoding="utf-8", errors="replace")
        reconf_err = getattr(sys.stderr, "reconfigure", None)
        if callable(reconf_err):
            reconf_err(encoding="utf-8", errors="replace")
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
"""


def print_banner() -> None:
    """Prints the styled ASCII cybersecurity logo."""
    tagline = (
        " [dim cyan]  [+] Ağ ve Web Güvenlik İstihbarat Paketi v0.1.0 [+][/dim cyan]"
        if is_turkish()
        else " [dim cyan]  [+] Network & Web Security Intelligence Suite v0.1.0 [+][/dim cyan]"
    )
    console.print(BANNER + tagline + "\n")


def print_target_header(target: str, scan_type: str) -> None:
    """Displays a stylized mission target header panel."""
    content = Text()
    content.append(t("TARGET ACQUIRED: "), style="bold bright_white")
    content.append(target, style="bold cyan")
    content.append("\n" + t("PROFILE:         "), style="bold bright_white")
    upper_profile = tr_upper(t(scan_type, scan_type))
    content.append(upper_profile, style="bold yellow")
    content.append("\n" + t("ENGINE:          "), style="bold bright_white")
    content.append(t("AsyncIO Concurrency Kernel"), style="green")

    panel = Panel(
        content,
        title=f"[bold cyan]{t('MISSION SCOPE')}[/bold cyan]",
        border_style="cyan",
        expand=False,
    )
    console.print(panel)
    console.print()


def render_hosts_table(hosts: list[HostFinding]) -> None:
    """Renders a formatted table of discovered hosts and open ports."""
    table = Table(title=t("[+] Network Asset Discovery Results"), border_style="cyan")
    table.add_column(t("IP Address"), style="bold cyan")
    table.add_column(t("Hostname"), style="white")
    table.add_column(t("MAC / Vendor"), style="magenta")
    table.add_column(t("Latency"), style="green")
    table.add_column(t("Open Ports"), style="bold yellow")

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
    title_prefix = t("Port Scan & Deep Fingerprint Breakdown:")
    table = Table(
        title=f"[*] {title_prefix} [bold cyan]{host.ip}[/bold cyan]",
        border_style="cyan",
    )
    table.add_column(t("Port"), style="bold cyan", justify="right")
    table.add_column(t("Proto"), style="white")
    table.add_column(t("State"), style="bold green")
    table.add_column(t("Service"), style="bold yellow")
    table.add_column(t("Product / Version"), style="bright_white")
    table.add_column("CPE 2.3", style="dim cyan")
    table.add_column(t("CVEs / Alerts"), style="bold red")
    table.add_column(t("Latency"), style="dim green", justify="right")

    for p in host.ports:
        srv_name = p.service.name if p.service else "unknown"
        prod_ver: list[str] = []
        if p.service and p.service.product:
            prod_ver.append(p.service.product)
        if p.service and p.service.version:
            prod_ver.append(f"v{p.service.version}")
        if not prod_ver and p.service and p.service.banner:
            prod_ver.append(p.service.banner[:40])
        prod_str = " ".join(prod_ver) if prod_ver else "-"
        if len(prod_str) > 40:
            prod_str = prod_str[:37] + "..."

        cpe_str = p.service.cpe if p.service and p.service.cpe else "-"
        if len(cpe_str) > 35:
            cpe_str = cpe_str[:32] + "..."

        cve_str = "-"
        if p.service and p.service.cves:
            cve_str = f"[bold red]{', '.join(p.service.cves[:2])}[/bold red]"
            if len(p.service.cves) > 2:
                cve_str += f" [dim](+{len(p.service.cves) - 2})[/dim]"

        table.add_row(
            str(p.port),
            p.protocol.upper(),
            p.status.value.upper(),
            srv_name,
            prod_str,
            cpe_str,
            cve_str,
            f"{p.response_time_ms} ms",
        )

    console.print(table)


def render_discovered_hosts_table(hosts: list[HostFinding]) -> None:
    """Renders active hosts discovered during subnet / CIDR sweep."""
    sub_title = f"[*] {t('Active Subnet Discovery:')} [bold green]{len(hosts)} {t('Host(s) Online')}[/bold green]"
    table = Table(
        title=sub_title,
        border_style="green",
    )
    table.add_column(t("IP Address"), style="bold cyan")
    table.add_column(t("Hostname / FQDN"), style="yellow")
    table.add_column(t("State"), style="bold green")
    table.add_column(t("Latency"), style="dim green", justify="right")

    for h in hosts:
        hostname = h.hostname or h.host or "-"
        table.add_row(
            h.ip,
            hostname,
            t("ONLINE"),
            f"{h.latency_ms} ms" if h.latency_ms else "< 1.0 ms",
        )

    console.print(table)


def render_findings_table(findings: list[WebFinding]) -> None:
    """Renders a table of vulnerabilities and configuration findings."""
    if not findings:
        console.print(
            f"[bold green]{t('[OK] No vulnerabilities or configuration defects identified!')}[/bold green]"
        )
        return

    table = Table(title=t("[!] Web Security Audit Findings"), border_style="red")
    table.add_column(t("Severity"), justify="center")
    table.add_column(t("Category"), style="cyan")
    table.add_column(t("Finding Title"), style="bold white")
    table.add_column("OWASP / CWE", style="dim yellow")
    table.add_column(t("Remediation"), style="dim white")

    for f in findings:
        sev_label = translate_severity(f.severity.value)
        sev_text = Text(sev_label, style=f.severity.color)
        meta_parts: list[str] = []
        cve_key = getattr(f, "cve_id", None) or getattr(f, "cve", None)
        if cve_key:
            cve_str = f"[bold red]{cve_key}[/bold red]"
            if getattr(f, "is_cisa_kev", False):
                cve_str += " [bold red][KEV][/bold red]"
            epss_val = getattr(f, "epss_score", None)
            if epss_val:
                cve_str += f" [yellow]({epss_val * 100:.0f}% EPSS)[/yellow]"
            meta_parts.append(cve_str)
        if f.cwe_id:
            meta_parts.append(f.cwe_id)
        if f.owasp_tag:
            meta_parts.append(f.owasp_tag)
        cwe_owasp = "\n".join(meta_parts).strip()
        rem_localized = translate_remediation(f.remediation)
        rem_short = rem_localized[:65] + "..." if len(rem_localized) > 65 else rem_localized

        table.add_row(
            sev_text,
            translate_category(f.category),
            translate_finding_title(f.title),
            cwe_owasp or "-",
            rem_short,
        )

    console.print(table)


def print_final_summary(report: NetSpecterReport) -> None:
    """Displays the final audit summary metric block."""
    report.calculate_summary()
    s = report.summary

    text = Text()
    text.append(f"{t('Scan Finished in ')}{report.duration_seconds:.2f}s\n\n", style="bold white")
    text.append(f"{t('Hosts Up:         ')}{s.hosts_up} / {s.total_hosts_probed}\n", style="cyan")
    text.append(f"{t('Open Ports:       ')}{s.open_ports_count}\n", style="yellow")
    text.append(f"{t('CRITICAL:         ')}{s.critical_findings}\n", style="bold red")
    text.append(f"{t('HIGH:             ')}{s.high_findings}\n", style="bright_red")
    text.append(f"{t('MEDIUM:           ')}{s.medium_findings}\n", style="yellow")
    text.append(f"{t('LOW / INFO:       ')}{s.low_findings + s.info_findings}\n", style="green")

    cve_count = sum(
        1 for f in report.all_findings if getattr(f, "cve_id", None) or getattr(f, "cve", None)
    )
    kev_count = sum(1 for f in report.all_findings if getattr(f, "is_cisa_kev", False))
    if cve_count > 0:
        kev_txt = f" (CISA KEV: {kev_count})" if kev_count > 0 else ""
        text.append(
            f"{t('CVEs Tracked:     ')}{cve_count}{kev_txt}\n",
            style="bold red" if kev_count > 0 else "yellow",
        )

    panel = Panel(
        text,
        title=f"[bold cyan]{t('SECURITY AUDIT SUMMARY')}[/bold cyan]",
        border_style="cyan",
        expand=False,
    )
    console.print()
    console.print(panel)


def render_dns_table(dns_report: DnsAuditReport) -> None:
    """Renders formatted tables for DNS records, email security, and subdomains."""
    # 1. DNS Records Table
    title_prefix = t("DNS Resource Records: ")
    rec_table = Table(
        title=f"[*] {title_prefix}[bold cyan]{dns_report.domain}[/bold cyan]",
        border_style="cyan",
    )
    rec_table.add_column(t("Type"), style="bold yellow", justify="center")
    rec_table.add_column(t("Value / Destination"), style="bright_white")
    rec_table.add_column(t("TTL"), style="dim green", justify="right")

    for r in dns_report.records:
        rec_table.add_row(r.record_type, r.value, f"{r.ttl}s")

    console.print(rec_table)

    # 2. Email & Zone Transfer Overview Panel
    m = dns_report.mail_security
    mail_text = Text()
    mail_text.append(t("SPF Record:       "), style="bold white")
    mail_text.append(
        f"{m.spf_record or t('MISSING')}\n", style="green" if m.has_spf else "bold red"
    )
    mail_text.append(t("DMARC Record:     "), style="bold white")
    mail_text.append(
        f"{m.dmarc_record or t('MISSING')}\n", style="green" if m.has_dmarc else "bold red"
    )
    mail_text.append(t("DMARC Policy:     "), style="bold white")
    mail_text.append(
        f"{m.dmarc_policy or 'NONE'}\n", style="yellow" if m.dmarc_policy == "none" else "green"
    )
    mail_text.append(t("Zone Transfer:    "), style="bold white")
    if dns_report.zone_transfer_vulnerable:
        zt_msg = (
            f"ZAFİYETLİ (Sızdırılan: {dns_report.zone_transfer_records_count} kayıt)\n"
            if is_turkish()
            else f"VULNERABLE (Leaked {dns_report.zone_transfer_records_count} records)\n"
        )
        mail_text.append(zt_msg, style="bold red")
    else:
        mail_text.append(f"{t('SECURE (AXFR Refused / Blocked)')}\n", style="bold green")

    console.print()
    console.print(
        Panel(
            mail_text,
            title=f"[bold cyan]{t('DOMAIN & MAIL SECURITY HEALTH')}[/bold cyan]",
            border_style="cyan",
        )
    )

    # 3. Discovered Subdomains Table
    if dns_report.subdomains:
        sub_title = f"📡 {t('Discovered Subdomains')} ({len(dns_report.subdomains)} {t('found')})"
        sub_table = Table(
            title=sub_title,
            border_style="cyan",
        )
        sub_table.add_column(t("Subdomain"), style="bold cyan")
        sub_table.add_column(t("Resolved IP(s)"), style="white")
        sub_table.add_column(t("CNAME"), style="magenta")
        sub_table.add_column(t("Takeover Risk"), justify="center")

        for s in dns_report.subdomains:
            ips_str = ", ".join(s.ips) or "-"
            cname_str = s.cname or "-"
            if s.is_takeover_vulnerable:
                risk_text = Text(
                    f"ZAFİYETLİ ({s.takeover_provider})"
                    if is_turkish()
                    else f"VULNERABLE ({s.takeover_provider})",
                    style="bold red",
                )
            else:
                risk_text = Text("GÜVENLİ" if is_turkish() else "OK", style="green")

            sub_table.add_row(s.subdomain, ips_str, cname_str, risk_text)

        console.print()
        console.print(sub_table)


def render_waf_table(waf_report: WafAuditReport) -> None:
    """Renders formatted panels and tables for WAF/CDN detection and confidence scores."""
    status_text = Text()
    if waf_report.detected:
        status_text.append(t("STATUS:           "), style="bold white")
        status_text.append(f"{t('WAF / CDN DETECTED')}\n", style="bold green")
        status_text.append(t("PRIMARY SHIELD:   "), style="bold white")
        status_text.append(f"{waf_report.primary_waf}\n", style="bold cyan")
        status_text.append(t("CHALLENGE PROBE:  "), style="bold white")
        challenge_txt = (
            ("AKTİF DOĞRULAMA" if is_turkish() else "ACTIVATED")
            if waf_report.supports_challenge
            else ("GEÇİRGEN (PASSTHROUGH)" if is_turkish() else "PASSTHROUGH")
        )
        status_text.append(
            f"{challenge_txt}\n",
            style="yellow" if waf_report.supports_challenge else "white",
        )
    else:
        status_text.append(t("STATUS:           "), style="bold white")
        status_text.append(f"{t('DIRECT ORIGIN / NO WAF IDENTIFIED')}\n", style="bold yellow")
        status_text.append(t("RISK:             "), style="bold white")
        status_text.append(
            f"{t('Unprotected against Layer-7 DDoS and OWASP automated exploits')}\n", style="red"
        )

    console.print(
        Panel(
            status_text,
            title=f"[bold cyan]{t('WAF & PERIMETER DEFENSE PROFILE')}[/bold cyan]",
            border_style="cyan",
        )
    )

    if waf_report.all_matches:
        waf_table = Table(title=t("🛡️ Identified WAF & CDN Providers"), border_style="cyan")
        waf_table.add_column(t("Provider"), style="bold cyan")
        waf_table.add_column(t("Category"), style="yellow")
        waf_table.add_column(t("Confidence"), justify="center")
        waf_table.add_column(t("Detection Evidence"), style="dim white")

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

            waf_table.add_row(
                m.provider, translate_category(m.category), conf_text, " | ".join(evidence_parts)
            )

        console.print()
        console.print(waf_table)


def render_crawl_table(crawl_report: CrawlAuditReport) -> None:
    """Renders formatted tables for web attack surface, forms, and API endpoints."""
    # 1. Overview Panel
    stats_text = Text()
    stats_text.append(t("TOTAL ENDPOINTS:  "), style="bold white")
    stats_text.append(f"{crawl_report.total_crawled}\n", style="bold green")
    stats_text.append(t("MAX DEPTH:        "), style="bold white")
    stats_text.append(f"{crawl_report.max_depth}\n", style="cyan")
    stats_text.append(t("DOM FORMS FOUND:  "), style="bold white")
    insecure_forms = sum(
        1
        for f in crawl_report.forms
        if f.is_insecure_transmission
        or (f.method.upper() in ("POST", "PUT", "DELETE", "PATCH") and not f.has_csrf_token)
    )
    form_style = "bold red" if insecure_forms > 0 else "green"
    form_label = (
        f"{len(crawl_report.forms)} ({insecure_forms} güvenlik uyarılı)\n"
        if is_turkish()
        else f"{len(crawl_report.forms)} ({insecure_forms} with security warnings)\n"
    )
    stats_text.append(form_label, style=form_style)
    stats_text.append(t("API & DOC SCHEMAS:"), style="bold white")
    api_label = (
        f" {len(crawl_report.api_surfaces)} tespit edildi\n"
        if is_turkish()
        else f" {len(crawl_report.api_surfaces)} detected\n"
    )
    stats_text.append(
        api_label,
        style="yellow" if crawl_report.api_surfaces else "green",
    )
    stats_text.append(t("ROBOTS DISALLOW:  "), style="bold white")
    robots_label = (
        f"{len(crawl_report.disallowed_robot_paths)} kural indekslendi\n"
        if is_turkish()
        else f"{len(crawl_report.disallowed_robot_paths)} paths indexed\n"
    )
    stats_text.append(robots_label, style="cyan")

    console.print(
        Panel(
            stats_text,
            title=f"[bold cyan]{t('WEB ATTACK SURFACE MAP')}[/bold cyan]",
            border_style="cyan",
        )
    )

    # 2. Exposed API & Schema Surfaces
    if crawl_report.api_surfaces:
        api_title = (
            "🔌 Keşfedilen API Tanımları ve Tanılama Uç Noktaları"
            if is_turkish()
            else "🔌 Discovered API Specifications & Diagnostic Endpoints"
        )
        api_table = Table(title=api_title, border_style="yellow")
        api_table.add_column(t("Endpoint"), style="bold yellow")
        api_table.add_column(t("Type"), style="cyan")
        api_table.add_column(t("Status"), justify="center")
        api_table.add_column("Details", style="dim white")

        for api in crawl_report.api_surfaces:
            status_text = Text(
                str(api.status_code), style="bold green" if api.status_code == 200 else "white"
            )
            api_table.add_row(api.endpoint, api.spec_type, status_text, api.details or "-")

        console.print()
        console.print(api_table)

    # 3. Discovered Forms Table
    if crawl_report.forms:
        forms_title = (
            "📝 Keşfedilen DOM Formları ve CSRF Analizi"
            if is_turkish()
            else "📝 Discovered DOM Forms & CSRF Analysis"
        )
        form_table = Table(title=forms_title, border_style="cyan")
        form_table.add_column(t("Action URL"), style="bold cyan")
        form_table.add_column(t("Method"), justify="center")
        form_table.add_column(t("Anti-CSRF"), justify="center")
        form_table.add_column(t("Input Fields"), style="white")
        form_table.add_column(t("Security Posture"), style="red")

        for f in crawl_report.forms[:20]:
            method_style = "bold green" if f.method == "POST" else "yellow"
            if f.has_csrf_token:
                csrf_text = Text("KORUMALI" if is_turkish() else "PROTECTED", style="bold green")
            elif f.method.upper() not in ("POST", "PUT", "DELETE", "PATCH"):
                csrf_text = Text("N/A (GET)", style="dim")
            else:
                csrf_text = Text("EKSİK" if is_turkish() else "MISSING", style="bold red")
            inputs_str = ", ".join(f"{i.name} ({i.input_type})" for i in f.inputs[:4]) or "-"
            issues_str = (
                "; ".join(f.issues[:1]) if f.issues else ("Temiz" if is_turkish() else "Clean")
            )
            posture_style = "red" if f.issues else "green"

            form_table.add_row(
                f.action_url,
                Text(f.method, style=method_style),
                csrf_text,
                inputs_str,
                Text(issues_str, style=posture_style),
            )

        console.print()
        console.print(form_table)

    # 4. Discovered Endpoints Table
    if crawl_report.endpoints:
        ep_title = (
            f"🌐 Keşfedilen Uç Noktalar ({len(crawl_report.endpoints)} adet, ilk 25)"
            if is_turkish()
            else f"🌐 Discovered Endpoints ({len(crawl_report.endpoints)} total, showing top 25)"
        )
        ep_table = Table(
            title=ep_title,
            border_style="cyan",
        )
        ep_table.add_column(t("Discovered URL"), style="bold cyan")
        ep_table.add_column(t("Status"), justify="center")
        ep_table.add_column(t("Content-Type"), style="dim white")
        ep_table.add_column(t("Query Parameters"), style="yellow")
        ep_table.add_column(t("Depth"), justify="center")

        for ep in crawl_report.endpoints[:25]:
            status_code_str = str(ep.status_code)
            status_style = (
                "green" if ep.status_code < 300 else "yellow" if ep.status_code < 400 else "red"
            )
            params_str = ", ".join(ep.parameters) or "-"
            if ep.sensitive_parameters:
                params_str = f"[bold red]! {', '.join(ep.sensitive_parameters)}[/bold red]"

            ct = ep.content_type.split(";")[0] if ep.content_type else "-"

            ep_table.add_row(
                ep.url,
                Text(status_code_str, style=status_style),
                ct,
                params_str,
                str(ep.depth),
            )

        console.print()
        console.print(ep_table)


def render_templates_table(templates: list) -> None:
    """Renders a formatted table of loaded security templates."""
    table = Table(
        title=f"📋 Available Security Audit Templates ({len(templates)} loaded)",
        border_style="cyan",
    )
    table.add_column("Template ID", style="bold cyan", no_wrap=True)
    table.add_column("Rule Name", style="white")
    table.add_column("Severity", justify="center")
    table.add_column("Tags", style="yellow")
    table.add_column("Author", style="dim white")

    for tmpl in templates:
        sev = tmpl.info.severity
        sev_text = Text(sev.value, style=sev.color)
        tags_str = ", ".join(tmpl.info.tags) if tmpl.info.tags else "-"
        table.add_row(
            tmpl.id,
            tmpl.info.name,
            sev_text,
            tags_str,
            tmpl.info.author,
        )

    console.print()
    console.print(table)


def render_template_matches_table(matches: list) -> None:
    """Renders a formatted table of positive vulnerability template matches."""
    title_str = (
        f"🎯 {t('Community Rule & Template Matches')} ({len(matches)} tespit edildi)"
        if is_turkish()
        else f"🎯 Community Rule & Template Matches ({len(matches)} identified)"
    )
    table = Table(
        title=title_str,
        border_style="bright_red" if matches else "green",
    )
    table.add_column(t("Severity"), justify="center")
    table.add_column(t("Template ID"), style="bold cyan", no_wrap=True)
    table.add_column(t("Endpoint"), style="white")
    table.add_column(t("Matched Indicators"), style="yellow")
    table.add_column(t("Extracted Data"), style="bright_green")

    for match in matches:
        sev = match.severity
        sev_text = Text(translate_severity(sev.value), style=sev.color)
        indicators = ", ".join(match.matched_data[:3]) if match.matched_data else match.matched_part
        extractions = (
            ", ".join(f"{k}={v}" for k, v in match.extracted_data.items())
            if match.extracted_data
            else "-"
        )

        table.add_row(
            sev_text,
            match.template_id,
            match.matched_url,
            indicators,
            extractions,
        )

    console.print()
    console.print(table)


def render_fuzz_results_table(proofs: list) -> None:
    """Renders a formatted table of active fuzzing vulnerability proofs."""
    title_str = (
        f"⚡ Aktif Zafiyet Fuzzing Kanıtları ({len(proofs)} tespit edildi)"
        if is_turkish()
        else f"⚡ Active Vulnerability Fuzzing Proofs ({len(proofs)} identified)"
    )
    table = Table(
        title=title_str,
        border_style="bright_red" if proofs else "green",
    )
    table.add_column(t("Severity"), justify="center")
    table.add_column("Zafiyet Türü" if is_turkish() else "Vulnerability", style="bold cyan")
    table.add_column("Parametre" if is_turkish() else "Parameter", style="yellow", no_wrap=True)
    table.add_column(t("Method"), justify="center")
    table.add_column("Hedef URL" if is_turkish() else "Target URL", style="white")
    table.add_column(
        "Doğrulayıcı Kanıt" if is_turkish() else "Corroborating Evidence", style="bright_white"
    )

    for proof in proofs:
        sev = proof.severity
        sev_text = Text(translate_severity(sev.value), style=sev.color)
        method_style = "bold green" if proof.http_method == "POST" else "yellow"

        table.add_row(
            sev_text,
            proof.vuln_type.value.upper(),
            proof.parameter,
            Text(proof.http_method, style=method_style),
            proof.target_url,
            proof.evidence,
        )

    console.print()
    console.print(table)


def render_api_endpoints_table(endpoints: list) -> None:
    """Renders a formatted table of parsed API endpoints from OpenAPI or GraphQL."""
    table = Table(
        title=f"🔌 Parsed API Endpoints ({len(endpoints)} total, showing up to 25)",
        border_style="cyan",
    )
    table.add_column("Path / Operation", style="bold cyan")
    table.add_column("Method", justify="center")
    table.add_column("Auth Required", justify="center")
    table.add_column("Tags", style="yellow")
    table.add_column("Parameters", style="dim white")
    table.add_column("Summary", style="white")

    for ep in endpoints[:25]:
        method_style = (
            "bold green"
            if ep.method == "GET"
            else "bold blue"
            if ep.method == "POST"
            else "bold yellow"
            if ep.method in ("PUT", "PATCH")
            else "bold red"
        )
        auth_text = (
            Text("PROTECTED", style="bold green")
            if ep.authenticated
            else Text("PUBLIC", style="bold red")
        )
        tags_str = ", ".join(ep.tags[:2]) if ep.tags else "-"
        params_str = f"{len(ep.parameters)} params" if ep.parameters else "-"
        summary_str = (ep.summary or "-")[:40]

        table.add_row(
            ep.path,
            Text(ep.method, style=method_style),
            auth_text,
            tags_str,
            params_str,
            summary_str,
        )

    console.print()
    console.print(table)


def render_api_audit_summary_table(report: ApiAuditReport) -> None:
    """Renders a summary overview of the API specification security audit."""
    table = Table(
        title=f"🛡️ OWASP API Security Audit: {report.api_title} (v{report.api_version})",
        border_style="cyan",
    )
    table.add_column("Metric / Indicator", style="bold white")
    table.add_column("Value", style="cyan")

    table.add_row("Specification Architecture", report.protocol.value)
    table.add_row("Total Documented Endpoints", str(report.total_endpoints))
    table.add_row(
        "Unauthenticated Endpoints",
        f"[bold red]{report.unauthenticated_endpoints}[/bold red]"
        if report.unauthenticated_endpoints > 0
        else "[green]0[/green]",
    )
    table.add_row(
        "Declared Security Schemes",
        ", ".join(f"{s.name} ({s.scheme_type})" for s in report.security_schemes) or "None",
    )
    table.add_row(
        "Deprecated Endpoints Maintained",
        str(report.deprecated_endpoints),
    )
    table.add_row(
        "Identified Security Findings",
        f"[bold red]{len(report.api_findings)}[/bold red]"
        if report.api_findings
        else "[green]0 (Clean)[/green]",
    )

    console.print()
    console.print(table)


def render_secrets_table(findings: list[SecretFinding]) -> None:
    """Renders a styled table detailing all discovered leaked credentials and secrets with live verification telemetry."""
    if not findings:
        msg = (
            "[bold green]✔ Sızdırılmış gizli anahtar veya kimlik bilgisi tespit edilmedi.[/bold green]"
            if is_turkish()
            else "[bold green]✔ No leaked secrets or credentials discovered.[/bold green]"
        )
        console.print(msg)
        return

    has_verification = any(f.is_verified for f in findings)
    title_suffix = (
        (" (Canlı Doğrulama)" if is_turkish() else " (Active Live Verification)")
        if has_verification
        else ""
    )
    found_txt = "bulundu" if is_turkish() else "discovered"

    table = Table(
        title=f"🔑 {t('Exposed Secrets & Credentials')} ({len(findings)} {found_txt}){title_suffix}",
        border_style="red",
    )
    table.add_column(t("Severity"), justify="center")
    table.add_column(t("Secret Type / Rule"), style="bold white")
    table.add_column(t("Category"), style="yellow")
    table.add_column(t("Masked Match"), style="bold red")
    table.add_column(t("Entropy"), style="cyan", justify="right")
    if has_verification:
        table.add_column(
            "Canlı Doğrulama" if is_turkish() else "Live Verification", justify="center"
        )
    table.add_column(t("Source Location / Line"), style="dim white")

    for f in findings:
        sev_style = (
            "bold red"
            if f.severity == RiskSeverity.CRITICAL
            else "red"
            if f.severity == RiskSeverity.HIGH
            else "yellow"
        )
        source_desc = f"{f.source_url.split('/')[-1] or f.source_url}:{f.line_number or 1}"

        row_items: list[str | Text] = [
            Text(translate_severity(f.severity.value), style=sev_style),
            f.rule_name,
            f.category.value if hasattr(f.category, "value") else str(f.category),
            f.masked_secret,
            f"{f.entropy:.2f}",
        ]

        if has_verification:
            if f.is_live_valid:
                status_text = "[bold green]✔ VALID (LIVE)[/bold green]"
            elif f.verification_status == VerificationStatus.REVOKED:
                status_text = "[red]✘ REVOKED[/red]"
            elif f.verification_status == VerificationStatus.INVALID:
                status_text = "[dim red]✘ INVALID[/dim red]"
            elif f.verification_status == VerificationStatus.RATE_LIMITED:
                status_text = "[yellow]⏳ RATE LIMITED[/yellow]"
            elif f.verification_status == VerificationStatus.UNVERIFIABLE:
                status_text = "[dim cyan]UNVERIFIABLE[/dim cyan]"
            else:
                status_text = "[dim]-[/dim]"
            row_items.append(status_text)

        row_items.append(source_desc)
        table.add_row(*row_items)

    console.print()
    console.print(table)

    # If any credentials are confirmed live and operational, render dedicated alert panel
    live_findings = [f for f in findings if f.is_live_valid and f.verification_details]
    if live_findings:
        live_table = Table(
            title=f"🚨 [bold red]CRITICAL: {len(live_findings)} Confirmed Operational Live Credential(s)![/bold red]",
            border_style="bold red",
        )
        live_table.add_column("Provider", style="bold white")
        live_table.add_column("Attributed Identity / ARN", style="bold green")
        live_table.add_column("Account / Team", style="cyan")
        live_table.add_column("Granted Scopes", style="yellow")
        live_table.add_column("Latency", justify="right", style="dim")

        for lf in live_findings:
            det = lf.verification_details
            if det:
                scopes_str = ", ".join(det.scopes) if det.scopes else "Full Access / Default"
                live_table.add_row(
                    det.provider,
                    det.identity or "Authenticated Principal",
                    det.account_id or det.organization or "-",
                    scopes_str,
                    f"{det.response_time_ms:.1f}ms",
                )

        console.print()
        console.print(live_table)


def render_bucket_findings_table(buckets: list[BucketFinding]) -> None:
    """Renders a formatted table of discovered public and accessible cloud storage buckets."""
    if not buckets:
        console.print(
            "[bold green]✔ No publicly accessible cloud storage buckets identified.[/bold green]"
        )
        return

    table = Table(
        title=f"☁️ Cloud Storage Buckets Discovered ({len(buckets)} candidates)",
        border_style="cyan",
    )
    table.add_column("Bucket Name", style="bold white")
    table.add_column("Provider", style="yellow")
    table.add_column("Access Status", justify="center")
    table.add_column("Public Read", justify="center")
    table.add_column("Details", style="dim white")

    for b in buckets:
        status_style = (
            "bold red" if b.is_public else "green" if "Protected" in b.status.value else "dim"
        )
        pub_style = "[bold red]YES (OPEN)[/bold red]" if b.is_public else "[green]NO[/green]"
        table.add_row(
            b.name,
            b.provider.value,
            Text(b.status.value, style=status_style),
            pub_style,
            b.details[:60],
        )

    console.print()
    console.print(table)


def render_cloud_findings_table(findings: list[CloudFinding]) -> None:
    """Renders a styled table detailing all cloud, container, IMDS, and JWT vulnerabilities."""
    if not findings:
        console.print(
            "[bold green]✔ Zero cloud, container, or identity security flaws discovered.[/bold green]"
        )
        return

    table = Table(
        title=f"🚨 Cloud & Container Vulnerabilities ({len(findings)} discovered)",
        border_style="red",
    )
    table.add_column("Severity", justify="center")
    table.add_column("Category", style="yellow")
    table.add_column("Vulnerability Title", style="bold white")
    table.add_column("Provider / Asset", style="cyan")
    table.add_column("Target URL / Evidence", style="dim white")

    for f in findings:
        sev_style = (
            "bold red"
            if f.severity == RiskSeverity.CRITICAL
            else "red"
            if f.severity == RiskSeverity.HIGH
            else "yellow"
        )
        table.add_row(
            Text(f.severity.value, style=sev_style),
            f.finding_type.value,
            f.title,
            f.provider.value,
            f.target_asset[:55],
        )

    console.print()
    console.print(table)


def render_cloud_summary_table(report: CloudAuditReport) -> None:
    """Renders a summary overview of the cloud and container security audit."""
    tr_mode = is_turkish()
    sec_lbl = "[green]0 (Güvenli)[/green]" if tr_mode else "[green]0 (Secure)[/green]"
    clean_lbl = (
        "[bold green]0 (Temiz)[/bold green]" if tr_mode else "[bold green]0 (Clean)[/bold green]"
    )
    table = Table(
        title=f"☁️ {t('NetSpecter Cloud & Container Audit: ')}{report.target}",
        border_style="cyan",
    )
    table.add_column(t("Audit Metric"), style="bold white")
    table.add_column(t("Value / Status"), style="cyan")

    table.add_row("Hedef Alan Adı / Sunucu" if tr_mode else "Target Host / Domain", report.target)
    table.add_row(
        "Denenen Depolama Alanı Permütasyonu" if tr_mode else "Probed Storage Bucket Permutations",
        str(report.probed_buckets_count),
    )
    table.add_row(
        "Herkese Açık Depolama Alanları (Bucket)"
        if tr_mode
        else "Publicly Exposed Storage Buckets",
        f"[bold red]{len(report.public_buckets)}[/bold red]" if report.public_buckets else sec_lbl,
    )
    table.add_row(
        "Açıkta Kalan Konteyner & Orkestratör Servisleri"
        if tr_mode
        else "Exposed Container & Orchestrator Daemons",
        f"[bold red]{len(report.container_findings)}[/bold red]"
        if report.container_findings
        else sec_lbl,
    )
    table.add_row(
        "Açıkta Kalan DevOps & CI/CD Panelleri"
        if tr_mode
        else "Exposed DevOps & CI/CD Control Planes",
        f"[bold red]{len(report.devops_findings)}[/bold red]"
        if report.devops_findings
        else sec_lbl,
    )
    table.add_row(
        "Sunucusuz (Serverless) & Bulut Fonksiyon Açıkları"
        if tr_mode
        else "Serverless & Cloud Function Flaws",
        f"[bold red]{len(report.serverless_findings)}[/bold red]"
        if report.serverless_findings
        else sec_lbl,
    )
    table.add_row(
        "IMDS SSRF Maruziyet Vektörleri" if tr_mode else "IMDS SSRF Exposure Vectors",
        f"[bold red]{len(report.imds_findings)}[/bold red]" if report.imds_findings else sec_lbl,
    )
    table.add_row(
        "Kriptografik JWT Belirteç Açıkları" if tr_mode else "Cryptographic JWT Token Flaws",
        f"[bold red]{len(report.jwt_findings)}[/bold red]" if report.jwt_findings else sec_lbl,
    )
    table.add_row(
        "Toplam Bulut Güvenlik Bulgusu" if tr_mode else "Total Identified Cloud Findings",
        f"[bold red]{report.total_findings_count}[/bold red]"
        if report.total_findings_count > 0
        else clean_lbl,
    )
    table.add_row(
        "Çalışma Süresi" if tr_mode else "Execution Duration",
        f"{report.duration_seconds} sn" if tr_mode else f"{report.duration_seconds} seconds",
    )

    console.print()
    console.print(table)


def render_tls_audit_summary_table(report: TlsAuditReport) -> None:
    """Renders a summary overview of the TLS/SSL protocol suite and cryptographic posture."""
    tr_mode = is_turkish()
    grade_style = (
        "bold green"
        if report.overall_grade in ("A+", "A")
        else "yellow"
        if report.overall_grade == "B"
        else "bold red"
    )

    table = Table(
        title=f"🔒 {t('NetSpecter TLS/SSL Cryptographic Audit:')} {report.host}:{report.port}",
        border_style="cyan",
    )
    table.add_column(
        "Kriptografik Metrik" if tr_mode else "Cryptographic Metric", style="bold white"
    )
    table.add_column("Değer / Durum" if tr_mode else "Value / Posture", style="cyan")

    table.add_row(
        t("Overall Cryptographic Grade"),
        f"[{grade_style}]{report.overall_grade}[/{grade_style}]",
    )
    table.add_row(
        t("Supported Protocols"),
        ", ".join(p.value for p in report.supported_protocols) or "[dim]None[/dim]",
    )
    table.add_row(
        t("Deprecated Protocols (RFC 8996)"),
        f"[bold red]{', '.join(p.value for p in report.deprecated_protocols)}[/bold red]"
        if report.deprecated_protocols
        else ("[green]0 (Uyumlu)[/green]" if tr_mode else "[green]0 (Compliant)[/green]"),
    )
    table.add_row(
        t("Perfect Forward Secrecy (PFS)"),
        (
            "[bold green]Zorunlu (ECDHE/DHE)[/bold green]"
            if tr_mode
            else "[bold green]Enforced (ECDHE/DHE)[/bold green]"
        )
        if report.supports_pfs
        else (
            "[bold red]YOK (ZAYIF)[/bold red]" if tr_mode else "[bold red]NOT ENFORCED[/bold red]"
        ),
    )
    table.add_row(t("Audited Cipher Suites"), str(len(report.ciphers)))
    table.add_row(
        t("Cryptographic Flaws / Findings"),
        f"[bold red]{report.total_findings_count}[/bold red]"
        if report.total_findings_count > 0
        else (
            "[bold green]0 (Temiz)[/bold green]"
            if tr_mode
            else "[bold green]0 (Clean)[/bold green]"
        ),
    )
    table.add_row(t("Assessment Duration"), f"{report.duration_seconds}s")

    console.print()
    console.print(table)


def render_tls_ciphers_table(ciphers: list[TlsCipherFinding]) -> None:
    """Renders a formatted table of negotiated and supported cipher suites."""
    if not ciphers:
        return

    tr_mode = is_turkish()
    table = Table(
        title=(
            f"🔑 Desteklenen Şifreleme Algoritmaları ({len(ciphers)} şifre takımı)"
            if tr_mode
            else f"🔑 Negotiated & Supported Cipher Suites ({len(ciphers)} ciphers)"
        ),
        border_style="cyan",
    )
    table.add_column("Protokol" if tr_mode else "Protocol", style="cyan", justify="center")
    table.add_column("Şifre Takımı (Cipher)" if tr_mode else "Cipher Name", style="bold white")
    table.add_column("Güçlülük" if tr_mode else "Strength", justify="center")
    table.add_column("Anahtar Değişimi" if tr_mode else "Key Exchange", style="yellow")
    table.add_column("Şifreleme" if tr_mode else "Encryption", style="white")
    table.add_column("PFS", justify="center")

    for c in ciphers:
        strength_style = (
            "bold green"
            if c.strength == CipherSuiteStrength.RECOMMENDED
            else "green"
            if c.strength == CipherSuiteStrength.SECURE
            else "yellow"
            if c.strength == CipherSuiteStrength.WEAK
            else "bold red"
        )
        pfs_text = (
            ("[green]EVET[/green]" if tr_mode else "[green]YES[/green]")
            if c.forward_secrecy
            else ("[red]HAYIR[/red]" if tr_mode else "[red]NO[/red]")
        )
        table.add_row(
            c.protocol.value,
            c.cipher_name,
            Text(c.strength.value, style=strength_style),
            c.key_exchange,
            f"{c.encryption} ({c.bits}-bit)",
            pfs_text,
        )

    console.print()
    console.print(table)


def render_tls_certificate_table(cert: TlsCertificateDetails) -> None:
    """Renders a detailed table of X.509 certificate and PKI attributes."""
    tr_mode = is_turkish()
    table = Table(
        title=(
            f"📜 X.509 Sertifika Profili: {cert.subject_cn or 'Bilinmiyor'}"
            if tr_mode
            else f"📜 X.509 Certificate Profile: {cert.subject_cn or 'Unknown'}"
        ),
        border_style="cyan",
    )
    table.add_column("Sertifika Alanı" if tr_mode else "Certificate Field", style="bold white")
    table.add_column("Değer" if tr_mode else "Attribute Value", style="cyan")

    table.add_row(
        "Ortak Ad (Subject CN)" if tr_mode else "Subject Common Name (CN)", cert.subject_cn or "-"
    )
    table.add_row("Kuruluş (O)" if tr_mode else "Organization (O)", cert.organization or "-")
    table.add_row(
        "Sertifika Otoritesi (Issuer)" if tr_mode else "Issuer",
        f"{cert.issuer_cn} ({cert.issuer_org})" if cert.issuer_org else cert.issuer_cn,
    )
    table.add_row(
        "Alternatif Alan Adları (SAN)" if tr_mode else "Subject Alt Names (SANs)",
        ", ".join(cert.subject_alt_names[:5])
        + (f" (+{len(cert.subject_alt_names) - 5} more)" if len(cert.subject_alt_names) > 5 else "")
        if cert.subject_alt_names
        else "-",
    )
    table.add_row("Seri Numarası" if tr_mode else "Serial Number", cert.serial_number)
    table.add_row(
        "Geçerlilik Süresi" if tr_mode else "Validity Period",
        f"{cert.valid_from} ➔ {cert.valid_to}",
    )
    day_unit = "gün" if tr_mode else "days"
    table.add_row(
        "Kalan Gün" if tr_mode else "Days Remaining",
        f"[bold red]{'SÜRESİ DOLMUŞ' if tr_mode else 'EXPIRED'} ({abs(cert.days_remaining)} {day_unit})[/bold red]"
        if cert.is_expired
        else f"[bold yellow]{cert.days_remaining} {day_unit}[/bold yellow]"
        if cert.days_remaining <= 14
        else f"[green]{cert.days_remaining} {day_unit}[/green]",
    )
    table.add_row(
        "Öz-İmzalı (Self-Signed)" if tr_mode else "Self-Signed Status",
        (
            "[bold red]EVET (Güvenilmeyen Öz-İmzalı)[/bold red]"
            if tr_mode
            else "[bold red]YES (Untrusted Self-Signed)[/bold red]"
        )
        if cert.is_self_signed
        else (
            "[green]Hayır (Yetkili CA İmzalı)[/green]"
            if tr_mode
            else "[green]No (Signed by CA)[/green]"
        ),
    )
    table.add_row(
        "İmza Algoritması" if tr_mode else "Signature Algorithm", cert.signature_algorithm
    )
    table.add_row(
        "Açık Anahtar & Bit Uzunluğu" if tr_mode else "Public Key Algorithm & Bits",
        f"{cert.public_key_type} {cert.public_key_bits}-bit",
    )
    table.add_row(
        "Alan Adı Doğrulaması" if tr_mode else "Hostname Verification",
        (
            "[bold green]DOĞRULANDI (EŞLEŞİYOR)[/bold green]"
            if tr_mode
            else "[bold green]MATCH[/bold green]"
        )
        if cert.hostname_matches
        else ("[bold red]UYUŞMUYOR[/bold red]" if tr_mode else "[bold red]MISMATCH[/bold red]"),
    )

    console.print()
    console.print(table)


def render_cluster_nodes_table(workers: list[WorkerNode]) -> None:
    """Renders active worker node status, capabilities, and health in cluster."""
    table = Table(
        title=f"🌐 NetSpecter Distributed Cluster Nodes ({len(workers)} Registered)",
        border_style="cyan",
    )
    table.add_column("Worker Node ID", style="bold cyan")
    table.add_column("Host & PID", style="white")
    table.add_column("State", style="bold")
    table.add_column("Active / Limit", justify="center")
    table.add_column("Completed", justify="right", style="green")
    table.add_column("Failed", justify="right", style="red")
    table.add_column("Capabilities", style="dim")

    for w in workers:
        state_style = f"[{w.state.color}]{w.state.value}[/{w.state.color}]"
        active_str = f"{len(w.active_tasks)} / {w.concurrency_limit}"
        cap_summary = ", ".join([c.value.replace("_audit", "") for c in w.capabilities[:4]])
        if len(w.capabilities) > 4:
            cap_summary += f" (+{len(w.capabilities) - 4})"

        table.add_row(
            w.worker_id,
            f"{w.hostname} (pid:{w.pid})",
            state_style,
            active_str,
            str(w.completed_tasks_count),
            str(w.failed_tasks_count),
            cap_summary,
        )

    console.print()
    console.print(table)


def render_cluster_tasks_table(tasks: list[ScanTask]) -> None:
    """Renders distributed task status and target allocation breakdown."""
    table = Table(
        title=f"📋 Distributed Task Allocation & Pipeline Status ({len(tasks)} Tasks)",
        border_style="blue",
    )
    table.add_column("Task ID", style="dim cyan", no_wrap=True)
    table.add_column("Audit Type", style="bold white")
    table.add_column("Target Asset", style="cyan")
    table.add_column("Worker Node", style="magenta")
    table.add_column("Status", justify="center")
    table.add_column("Duration", justify="right")
    table.add_column("Retries", justify="center")

    for task in tasks:
        status_style = f"[{task.status.color}]{task.status.value}[/{task.status.color}]"
        duration_str = f"{task.duration_seconds:.2f}s" if task.duration_seconds > 0 else "-"
        table.add_row(
            task.task_id[:8],
            task.task_type.value,
            task.target,
            task.worker_id or "-",
            status_style,
            duration_str,
            f"{task.retry_count}/{task.max_retries}",
        )

    console.print()
    console.print(table)


def render_distributed_job_summary(report: DistributedJobReport) -> None:
    """Renders comprehensive campaign execution metrics and finding distribution."""
    table = Table(
        title=f"⚡ Distributed Cluster Campaign Summary: {report.title}",
        border_style="green",
    )
    table.add_column("Cluster Metric", style="bold white")
    table.add_column("Execution Outcome", style="cyan")

    table.add_row("Job ID", report.job_id)
    table.add_row("Task Broker Backend", report.broker_type)
    table.add_row("Total Wall Time", f"{report.duration_seconds:.2f} seconds")
    table.add_row(
        "Total Work Items",
        f"{report.total_tasks} tasks ({report.completed_tasks} completed, {report.failed_tasks} failed, {report.cancelled_tasks} cancelled)",
    )
    table.add_row(
        "Success Rate",
        f"[bold green]{report.success_rate:.1f}%[/bold green]"
        if report.success_rate >= 90
        else f"[bold yellow]{report.success_rate:.1f}%[/bold yellow]",
    )
    table.add_row("Participating Workers", f"{len(report.participating_workers)} nodes")
    table.add_row(
        "Identified Findings",
        f"[bold red]{report.critical_findings_count} Critical[/bold red] | "
        f"[bold bright_red]{report.high_findings_count} High[/bold bright_red] | "
        f"[yellow]{report.medium_findings_count} Medium[/yellow] | "
        f"[green]{report.low_findings_count} Low[/green] | "
        f"[dim]{report.info_findings_count} Info[/dim]",
    )

    console.print()
    console.print(table)


def render_gate_evaluation_table(result: GateEvaluationResult) -> None:
    """Renders CI/CD Security Gate evaluation outcome, metrics, and policy violations."""
    status_color = "green" if result.passed else "red"
    title_icon = "🛡️ PASSED" if result.passed else "🚫 FAILED (BREAK-BUILD)"

    table = Table(
        title=f"[{status_color}]CI/CD Security Gate: {title_icon}[/{status_color}]",
        border_style=status_color,
    )
    table.add_column("Security Gate Metric", style="bold white")
    table.add_column("Evaluation Outcome", style="cyan")

    table.add_row(
        "Gate Status",
        f"[bold {status_color}]{'PASSED' if result.passed else 'FAILED'}[/bold {status_color}] (exit code: {result.exit_code})",
    )
    table.add_row(
        "Pipeline Action", f"[{status_color}]{result.action.value.upper()}[/{status_color}]"
    )
    table.add_row("Policy Name", result.policy.name)
    table.add_row("Total Scanned Findings", str(result.total_findings))
    if result.baseline_findings_count > 0:
        table.add_row("Baseline Known Findings", str(result.baseline_findings_count))
        table.add_row(
            "New Findings Introduced", f"[bold yellow]{result.new_findings_count}[/bold yellow]"
        )

    table.add_row(
        "Violations Triggered",
        f"[{status_color}]{len(result.violations)} policy violation(s)[/{status_color}]",
    )

    console.print()
    console.print(table)

    if result.violations:
        v_table = Table(
            title=f"⚠️ Gating Policy Violations ({len(result.violations)})",
            border_style="red",
        )
        v_table.add_column("Rule", style="bold yellow", no_wrap=True)
        v_table.add_column("Severity", justify="center")
        v_table.add_column("Details", style="white")

        for v in result.violations:
            sev_color = v.severity.color if hasattr(v.severity, "color") else "red"
            v_table.add_row(
                v.rule,
                f"[{sev_color}]{v.severity.value}[/{sev_color}]",
                v.message,
            )

        console.print()
        console.print(v_table)


def render_precommit_results_table(result: PrecommitScanResult) -> None:
    """Renders git pre-commit scan results for staged sensitive assets and secrets."""
    status_color = "green" if result.passed else "red"
    table = Table(
        title=f"[{status_color}]Git Pre-Commit Scan: {'PASSED' if result.passed else 'FAILED'}[/{status_color}]",
        border_style=status_color,
    )
    table.add_column("Pre-commit Metric", style="bold white")
    table.add_column("Status", style="cyan")

    table.add_row(
        "Scan Result",
        f"[bold {status_color}]{'CLEAN - NO LEAKS' if result.passed else 'BLOCKED - SECRETS FOUND'}[/bold {status_color}]",
    )
    table.add_row("Staged Files Inspected", str(result.files_scanned))
    table.add_row(
        "Secret Violations",
        f"[{status_color}]{len(result.violations)} leak(s)[/{status_color}]",
    )

    console.print()
    console.print(table)

    if result.violations:
        v_table = Table(
            title=f"🛑 Staged Secret Violations ({len(result.violations)})",
            border_style="red",
        )
        v_table.add_column("File", style="cyan", no_wrap=True)
        v_table.add_column("Line", justify="right", style="dim")
        v_table.add_column("Rule", style="bold yellow")
        v_table.add_column("Masked Token", style="bold red")
        v_table.add_column("Context Snippet", style="dim white")

        for v in result.violations:
            v_table.add_row(
                v.file_path,
                str(v.line_number),
                v.rule_name,
                v.masked_secret,
                v.snippet[:60] + "..." if len(v.snippet) > 60 else v.snippet,
            )

        console.print()
        console.print(v_table)


def render_exploit_verification_table(result: ExploitVerificationResult) -> None:
    """Renders active exploit verification output table."""
    status_color = "red" if result.verified else "green"
    status_text = "CONFIRMED EXPLOITABLE" if result.verified else "VERIFICATION NEGATIVE"

    table = Table(
        title=f"💥 [{status_color}]Active Exploit Verification: {status_text}[/{status_color}]",
        border_style=status_color,
    )
    table.add_column("Property", style="bold white")
    table.add_column("Value", style="cyan")

    table.add_row("Target Endpoint", result.target_url)
    table.add_row("Vulnerability Type", result.vulnerability_type)
    table.add_row(
        "Verification Status", f"[bold {status_color}]{status_text}[/bold {status_color}]"
    )
    table.add_row("Confidence Level", f"{result.confidence:.1%}")
    table.add_row("Non-Destructive Safe Probe", "Yes (No Persistent Side Effects)")
    if result.response_status:
        table.add_row("HTTP Status Code", str(result.response_status))
    if result.execution_time_ms:
        table.add_row("Probe Latency", f"{result.execution_time_ms:.1f} ms")

    console.print()
    console.print(table)

    if result.verified and result.evidence:
        ev_panel = Panel(
            f"[bold yellow]Extracted Verification Evidence:[/bold yellow]\n[green]{result.evidence}[/green]",
            title="🔍 Verification Evidence",
            border_style="red",
        )
        console.print()
        console.print(ev_panel)


def render_batch_verification_table(results: list[ExploitVerificationResult]) -> None:
    """Renders a batch summary table of empirical exploit verification results."""
    confirmed_count = sum(1 for r in results if r.verified)

    table = Table(
        title=f"🎯 Empirical Exploit Verification Summary ({confirmed_count} Confirmed / {len(results)} Probed)",
        border_style="cyan",
    )
    table.add_column("Status", style="bold", width=14)
    table.add_column("Vulnerability", style="bold white", width=28)
    table.add_column("Target Endpoint", style="cyan", overflow="fold")
    table.add_column("Confidence", justify="right", width=12)
    table.add_column("Latency", justify="right", width=10)
    table.add_column("Evidence Preview", style="dim white", overflow="ellipsis")

    for r in results:
        status_badge = (
            "[bold green]CONFIRMED[/bold green]"
            if r.verified
            else "[bold yellow]UNVERIFIED[/bold yellow]"
        )
        evidence_snippet = r.extracted_evidence[:50] + (
            "..." if len(r.extracted_evidence) > 50 else ""
        )
        table.add_row(
            status_badge,
            r.vuln_type or "Vulnerability",
            r.target_url,
            f"{r.confidence:.0%}",
            f"{r.round_trip_ms:.0f} ms",
            evidence_snippet or "-",
        )

    console.print()
    console.print(table)


def render_vulnerability_chains_table(chains: list[VulnerabilityChain]) -> None:
    """Renders correlated vulnerability exploit chains and attack paths."""
    if not chains:
        console.print(
            "\n[bold green]✔ No multi-stage exploit chains detected across findings.[/bold green]"
        )
        return

    table = Table(
        title=f"🔗 Correlated Attack Paths & Exploit Chains ({len(chains)})",
        border_style="red",
    )
    table.add_column("Chain ID", style="dim", no_wrap=True)
    table.add_column("Attack Title", style="bold white")
    table.add_column("Severity", justify="center")
    table.add_column("CVSS", justify="center", style="bold red")
    table.add_column("Steps", justify="right")
    table.add_column("Combined Impact", style="yellow")

    for ch in chains:
        sev_color = "red" if ch.severity == RiskSeverity.CRITICAL else "bright_red"
        table.add_row(
            ch.chain_id,
            ch.title,
            f"[{sev_color}]{ch.severity.value.upper()}[/{sev_color}]",
            f"{ch.combined_cvss:.1f}",
            str(len(ch.chain_steps)),
            ch.combined_impact,
        )

    console.print()
    console.print(table)

    for ch in chains:
        steps_table = Table(
            title=f"⚡ Attack Path Execution: {ch.title} (CVSS: {ch.combined_cvss:.1f})",
            border_style="yellow",
        )
        steps_table.add_column("Step", justify="center", style="bold white")
        steps_table.add_column("Vulnerability / Finding", style="cyan")
        steps_table.add_column("Adversary Action", style="white")
        steps_table.add_column("Technique / CWE", style="dim")
        steps_table.add_column("Output Consumed", style="green")

        for s in ch.chain_steps:
            steps_table.add_row(
                f"#{s.step_number}",
                s.finding_title,
                s.action,
                s.technique,
                s.output_consumed,
            )

        console.print()
        console.print(steps_table)
        console.print(
            Panel(
                f"[bold cyan]Narrative:[/bold cyan] {ch.attack_narrative}",
                border_style="dim",
            )
        )


def render_takeover_findings_table(findings: list[TakeoverFinding]) -> None:
    """Renders formatted table of subdomain takeover vulnerability checks."""
    if not findings:
        console.print(
            "\n[bold green]✔ No subdomain takeover vulnerabilities detected.[/bold green]"
        )
        return

    table = Table(
        title=f"🚨 Subdomain Takeover Analysis ({len(findings)} audited)",
        border_style="red",
    )
    table.add_column("Target Domain", style="bold white")
    table.add_column("Status", justify="center")
    table.add_column("CNAME Target", style="cyan")
    table.add_column("Provider / Fingerprint", style="yellow")
    table.add_column("Evidence / Error Match", style="dim white")

    for f in findings:
        if f.status == TakeoverStatus.VULNERABLE:
            status_style = "bold red"
        elif f.status == TakeoverStatus.POTENTIAL:
            status_style = "bold yellow"
        elif f.status in (TakeoverStatus.NXDOMAIN, TakeoverStatus.UNKNOWN):
            status_style = "yellow"
        else:
            status_style = "green"

        table.add_row(
            f.domain,
            f"[{status_style}]{f.status.value.upper()}[/{status_style}]",
            f.cname or "-",
            f.fingerprint.name if f.fingerprint else "-",
            f.evidence[:60] if f.evidence else "-",
        )

    console.print()
    console.print(table)


def render_attack_surface_graph_summary(graph: AttackSurfaceGraph) -> None:
    """Renders topology and critical path metrics for attack surface graph."""
    table = Table(
        title=f"🕸️ Attack Surface Topology Graph: {graph.root_asset}",
        border_style="cyan",
    )
    table.add_column("Topology Metric", style="bold white")
    table.add_column("Count / Status", style="cyan")

    table.add_row("Root Target Asset", graph.root_asset)
    table.add_row("Total Graph Nodes", str(len(graph.nodes)))
    table.add_row("Directed Edges / Relations", str(len(graph.edges)))
    table.add_row(
        "Identified High Value Targets (HVTs)",
        f"[bold red]{len(graph.high_value_targets)}[/bold red]"
        if graph.high_value_targets
        else "[green]0[/green]",
    )
    table.add_row(
        "Critical Ingress Attack Paths",
        f"[bold yellow]{len(graph.critical_paths)}[/bold yellow]"
        if graph.critical_paths
        else "[green]0[/green]",
    )

    console.print()
    console.print(table)

    if graph.critical_paths:
        p_table = Table(
            title=f"⚡ Critical Entry-to-Compromise Attack Paths ({len(graph.critical_paths)})",
            border_style="red",
        )
        p_table.add_column("Path #", justify="center", style="bold white")
        p_table.add_column("Length", justify="right")
        p_table.add_column("Directed Traversal Chain", style="bold yellow")

        for idx, path in enumerate(graph.critical_paths, start=1):
            chain_str = " ➔ ".join(f"[{n}]" for n in path)
            p_table.add_row(f"#{idx}", str(len(path)), chain_str)

        console.print()
        console.print(p_table)


def render_surface_drift_table(drift: SurfaceDriftReport) -> None:
    """Renders environmental drift and change detection metrics."""
    table = Table(
        title=f"📊 Attack Surface Drift: {drift.target}",
        border_style="magenta",
    )
    table.add_column("Drift Dimension", style="bold white")
    table.add_column("Baseline ➔ Current Change", style="cyan")

    table.add_row("Net Risk Trend", f"[bold yellow]{drift.net_risk_summary}[/bold yellow]")
    table.add_row(
        "New Subdomains",
        f"[bold green]+{len(drift.added_subdomains)}[/bold green]"
        if drift.added_subdomains
        else "[dim]0[/dim]",
    )
    table.add_row(
        "Decommissioned Subdomains",
        f"[dim]-{len(drift.removed_subdomains)}[/dim]"
        if drift.removed_subdomains
        else "[dim]0[/dim]",
    )
    table.add_row(
        "Newly Exposed Ports",
        f"[bold red]+{len(drift.added_ports)}[/bold red]" if drift.added_ports else "[dim]0[/dim]",
    )
    table.add_row(
        "Closed Ports",
        f"[dim]-{len(drift.closed_ports)}[/dim]" if drift.closed_ports else "[dim]0[/dim]",
    )
    table.add_row(
        "New Vulnerabilities",
        f"[bold red]+{len(drift.new_vulnerabilities)}[/bold red]"
        if drift.new_vulnerabilities
        else "[green]0[/green]",
    )
    table.add_row(
        "Resolved Vulnerabilities",
        f"[bold green]-{len(drift.resolved_vulnerabilities)}[/bold green]"
        if drift.resolved_vulnerabilities
        else "[dim]0[/dim]",
    )

    console.print()
    console.print(table)


def render_asn_summary(record: AsnRecord) -> None:
    """Renders ASN, BGP prefix, and autonomous system network details."""
    table = Table(
        title=f"🌐 {t('Autonomous System & BGP Network Profile:')} {record.ip}",
        border_style="cyan",
    )
    table.add_column(t("BGP / Network Attribute"), style="bold white")
    table.add_column(t("Network Value"), style="cyan")

    table.add_row(t("IP Address"), record.ip)
    table.add_row(t("Autonomous System (ASN)"), f"AS{record.asn}" if record.asn else "Unknown")
    table.add_row(t("Network Owner / Org"), record.org or "Unknown")
    table.add_row(t("BGP Route / CIDR Prefix"), record.cidr or "Unknown")
    table.add_row(t("Country Code"), record.country or "Unknown")
    table.add_row(t("Regional Internet Registry (RIR)"), record.rir or "Unknown")

    console.print()
    console.print(table)


def render_ct_logs_table(records: list[CertificateTransparencyRecord]) -> None:
    """Renders parsed Certificate Transparency log records and discovered subdomains."""
    if not records:
        console.print("\n[dim]No Certificate Transparency records identified.[/dim]")
        return

    table = Table(
        title=f"📜 Certificate Transparency Discoveries ({len(records)} certs, showing top 20)",
        border_style="cyan",
    )
    table.add_column("Common Name", style="bold white")
    table.add_column("Issuer", style="dim")
    table.add_column("Not Before", justify="center")
    table.add_column("Not After", justify="center")
    table.add_column("Subject Alt Names", style="cyan")

    for r in records[:20]:
        sans_str = ", ".join(r.san_names[:3])
        if len(r.san_names) > 3:
            sans_str += f" (+{len(r.san_names) - 3})"

        table.add_row(
            r.common_name,
            r.issuer_name[:35] if r.issuer_name else "-",
            r.not_before[:10] if r.not_before else "-",
            r.not_after[:10] if r.not_after else "-",
            sans_str or "-",
        )

    console.print()
    console.print(table)


def render_msf_modules_table(modules: list[MsfModule]) -> None:
    """Renders correlated or searched Metasploit modules table."""
    if not modules:
        console.print("\n[dim]No matching Metasploit modules found.[/dim]")
        return

    table = Table(
        title=f"💣 Correlated Metasploit Framework Modules ({len(modules)})",
        border_style="red",
    )
    table.add_column("Type", style="bold yellow", width=11)
    table.add_column("Module Full Name", style="bold white", overflow="fold")
    table.add_column("Rank", style="green", justify="center", width=11)
    table.add_column("Service/Port", style="cyan", width=14)
    table.add_column("Matched CVEs", style="magenta", overflow="fold")

    for m in modules:
        cve_str = ", ".join(m.cves[:3]) if m.cves else "-"
        if len(m.cves) > 3:
            cve_str += f" (+{len(m.cves) - 3})"
        port_str = f"{m.service}:{m.port}" if m.port else m.service or "-"
        table.add_row(
            m.module_type.value.upper(),
            m.fullname,
            m.rank.upper(),
            port_str,
            cve_str,
        )

    console.print()
    console.print(table)


def render_msf_sessions_table(sessions: list[MsfSession]) -> None:
    """Renders active Meterpreter and shell sessions from MSF-RPC."""
    if not sessions:
        console.print(
            "\n[bold yellow]No active Meterpreter or shell sessions open on Metasploit daemon.[/bold yellow]"
        )
        return

    table = Table(
        title=f"👑 Active Metasploit Sessions ({len(sessions)})",
        border_style="green",
    )
    table.add_column("ID", style="bold green", justify="center", width=6)
    table.add_column("Type", style="bold white", width=13)
    table.add_column("Target Host", style="cyan", width=18)
    table.add_column("Tunnel Peer", style="dim", width=22)
    table.add_column("Exploit Source", style="yellow", overflow="ellipsis")
    table.add_column("Session Info", style="white", overflow="ellipsis")

    for s in sessions:
        table.add_row(
            str(s.session_id),
            s.session_type.upper(),
            s.target_host or "-",
            s.tunnel_peer or "-",
            s.via_exploit or "-",
            s.info or "-",
        )

    console.print()
    console.print(table)


def render_network_audit_report(report: NetworkAuditReport) -> None:
    """Renders consolidated enterprise network and Active Directory audit results."""
    # Summary Header Panel
    vuln_color = "red" if report.total_vulnerabilities > 0 else "green"
    summary_text = Text()
    summary_text.append(f"TARGET HOST:       {report.target}\n", style="bold cyan")
    summary_text.append(f"AUDIT DURATION:    {report.duration_seconds}s\n", style="white")
    summary_text.append(
        f"VULNERABILITIES:   {report.total_vulnerabilities}\n",
        style=f"bold {vuln_color}",
    )

    console.print(
        Panel(
            summary_text,
            title="🏢 [bold cyan]ENTERPRISE NETWORK & ACTIVE DIRECTORY AUDIT[/bold cyan]",
            border_style=vuln_color,
            expand=False,
        )
    )

    # 1. SMB Table
    if report.smb_findings:
        table = Table(title="📁 SMB / Samba Protocol Posture (Port 445)", border_style="cyan")
        table.add_column("Host", style="cyan")
        table.add_column("SMBv1", justify="center")
        table.add_column("Signing Required", justify="center")
        table.add_column("NTLM Relay", justify="center")
        table.add_column("MS17-010", justify="center")
        table.add_column("SMBGhost", justify="center")
        table.add_column("Null Session", justify="center")
        table.add_column("Accessible Shares", style="yellow")

        for s in report.smb_findings:
            table.add_row(
                f"{s.host}:{s.port}",
                "[bold red]YES[/bold red]" if s.smb_v1_enabled else "[green]NO[/green]",
                "[green]ENFORCED[/green]"
                if s.signing_required
                else "[bold red]DISABLED[/bold red]",
                "[bold red]VULNERABLE[/bold red]"
                if s.ntlm_relay_vulnerable
                else "[green]SAFE[/green]",
                "[bold red]VULNERABLE[/bold red]"
                if s.ms17_010_vulnerable
                else "[green]CLEAN[/green]",
                "[bold red]VULNERABLE[/bold red]"
                if s.smbghost_vulnerable
                else "[green]CLEAN[/green]",
                "[bold red]ALLOWED[/bold red]"
                if s.null_session_allowed
                else "[green]DENIED[/green]",
                ", ".join(s.accessible_shares) if s.accessible_shares else "-",
            )
        console.print()
        console.print(table)

    # 2. LDAP Table
    if report.ldap_findings:
        table = Table(
            title="🌳 Active Directory LDAP Directory Service (Port 389/636)", border_style="blue"
        )
        table.add_column("Host", style="cyan")
        table.add_column("SSL", justify="center")
        table.add_column("Anon Bind", justify="center")
        table.add_column("Default Naming Context", style="bold white")
        table.add_column("Domain / Forest Level", style="yellow")
        table.add_column("SASL Mechs", style="dim")

        for ld in report.ldap_findings:
            table.add_row(
                f"{ld.host}:{ld.port}",
                "[green]YES[/green]" if ld.ssl else "[yellow]NO[/yellow]",
                "[bold red]ALLOWED[/bold red]"
                if ld.anonymous_bind_allowed
                else "[green]DENIED[/green]",
                ld.default_naming_context or "-",
                f"{ld.domain_functionality} / {ld.forest_functionality}"
                if ld.domain_functionality
                else "-",
                ", ".join(ld.supported_sasl_mechanisms[:3])
                if ld.supported_sasl_mechanisms
                else "-",
            )
        console.print()
        console.print(table)

    # 3. Kerberos Table
    if report.kerberos_findings:
        table = Table(title="🛡️ Active Directory Kerberos KDC (Port 88)", border_style="magenta")
        table.add_column("Host", style="cyan")
        table.add_column("Realm", style="bold yellow")
        table.add_column("AS-REP Roastable Users", style="bold red")
        table.add_column("Pre-Auth Enforced Users", style="green")
        table.add_column("User Enum Signal", justify="center")

        for k in report.kerberos_findings:
            table.add_row(
                f"{k.host}:{k.port}",
                k.realm or "-",
                ", ".join(k.asrep_roastable_accounts)
                if k.asrep_roastable_accounts
                else "[dim]None[/dim]",
                ", ".join(k.preauth_required_accounts[:5]) if k.preauth_required_accounts else "-",
                "[bold red]POSSIBLE[/bold red]" if k.user_enumeration_possible else "[dim]No[/dim]",
            )
        console.print()
        console.print(table)

    # 4. RDP Table
    if report.rdp_findings:
        table = Table(title="🖥️ Remote Desktop Protocol (RDP Port 3389)", border_style="bright_blue")
        table.add_column("Host", style="cyan")
        table.add_column("NLA Required", justify="center")
        table.add_column("Weak Encryption", justify="center")
        table.add_column("BlueKeep CVE-2019-0708", justify="center")
        table.add_column("Certificate CN / Subject", style="white")

        for r in report.rdp_findings:
            table.add_row(
                f"{r.host}:{r.port}",
                "[green]YES[/green]"
                if r.nla_required
                else "[bold red]NO (CredSSP Optional)[/bold red]",
                "[bold red]ALLOWED[/bold red]"
                if r.weak_encryption_allowed
                else "[green]BLOCKED[/green]",
                "[bold red]VULNERABLE[/bold red]"
                if r.bluekeep_vulnerable
                else "[green]CLEAN[/green]",
                r.certificate_subject or "-",
            )
        console.print()
        console.print(table)

    # 5. SNMP Table
    if report.snmp_findings:
        table = Table(title="📡 SNMP Management Service (UDP Port 161)", border_style="yellow")
        table.add_column("Host", style="cyan")
        table.add_column("Community Found", style="bold red")
        table.add_column("System Description (sysDescr)", style="white", overflow="fold")
        table.add_column("System Hostname (sysName)", style="yellow")

        for sn in report.snmp_findings:
            table.add_row(
                f"{sn.host}:{sn.port}",
                f"[bold red]{sn.community_string_found}[/bold red]"
                if sn.community_string_found
                else "[dim]Protected[/dim]",
                sn.system_description or "-",
                sn.system_name or "-",
            )
        console.print()
        console.print(table)


def render_oob_session(session: OobSession) -> None:
    """Renders active Out-of-Band listener session information."""
    content = Text()
    content.append("SESSION ID:      ", style="bold white")
    content.append(f"{session.session_id}\n", style="bold cyan")
    content.append("LISTENER URL:    ", style="bold white")
    content.append(f"{session.server_url}\n", style="yellow")
    content.append("WILDCARD DOMAIN: ", style="bold white")
    content.append(f"*.{session.domain}\n", style="bold green")
    content.append("CORRELATION ID:  ", style="bold white")
    content.append(f"{session.correlation_id}\n", style="magenta")
    content.append("MODE:            ", style="bold white")
    content.append("EMBEDDED LOCAL" if session.is_local else "INTERACTSH CLOUD", style="bold cyan")

    console.print(
        Panel(
            content,
            title="📡 [bold cyan]OUT-OF-BAND (OOB) CALLBACK SESSION ACTIVE[/bold cyan]",
            border_style="cyan",
            expand=False,
        )
    )


def render_oob_interactions(interactions: list[OobInteraction]) -> None:
    """Renders captured Out-of-Band interactions (DNS, HTTP, etc.)."""
    if not interactions:
        console.print("\n[dim]No incoming Out-of-Band interactions recorded yet.[/dim]")
        return

    table = Table(
        title=f"📥 Captured Out-of-Band Interactions ({len(interactions)})",
        border_style="green",
    )
    table.add_column("Time (UTC)", style="dim", width=12)
    table.add_column("Proto", style="bold yellow", justify="center", width=7)
    table.add_column("Source IP", style="bold white", width=16)
    table.add_column("Token", style="bold cyan", width=14)
    table.add_column("Query / Path", style="bright_white", overflow="fold")
    table.add_column("Detail", style="magenta", width=12)

    for i in interactions:
        time_str = i.timestamp.strftime("%H:%M:%S")
        detail = i.q_type if i.q_type else (i.http_method or "-")
        table.add_row(
            time_str,
            i.protocol,
            f"{i.client_ip}:{i.client_port}" if i.client_port else i.client_ip,
            i.token,
            i.query,
            detail,
        )

    console.print()
    console.print(table)


def render_oob_findings(findings: list[OobFinding]) -> None:
    """Renders confirmed blind vulnerabilities verified via OOB callbacks."""
    if not findings:
        console.print(
            "\n[bold green]Zero blind out-of-band vulnerabilities confirmed.[/bold green]"
        )
        return

    table = Table(
        title=f"🚨 Confirmed Blind Vulnerabilities ({len(findings)})",
        border_style="red",
    )
    table.add_column("Vulnerability Class", style="bold red", width=16)
    table.add_column("Target Endpoint", style="bold white", overflow="fold")
    table.add_column("Parameter", style="bold yellow", width=14)
    table.add_column("Correlation Token", style="cyan", width=14)
    table.add_column("Callback IP", style="magenta", width=15)
    table.add_column("Callback Type", style="green", justify="center", width=11)

    for f in findings:
        table.add_row(
            f.vuln_type.upper().replace("_", " "),
            f.target_endpoint,
            f.parameter_name,
            f.token,
            f.interaction.client_ip,
            f.interaction.protocol,
        )

    console.print()
    console.print(table)


def render_proxy_session(
    host: str,
    port: int,
    ca_path: str,
    stats: ProxySessionStats | None = None,
) -> None:
    """Renders the NetSpecter MITM Proxy status panel."""
    lines = [
        f"[bold white]Proxy Listener:[/bold white]       http://{host}:{port}",
        "[bold white]Target Protocols:[/bold white]     HTTP/1.1, HTTPS (RFC 7231 CONNECT Tunneling)",
        f"[bold white]Root CA Certificate:[/bold white]  [cyan]{ca_path}[/cyan]",
        "[bold white]Dynamic SAN Signing:[/bold white] [bold green]ACTIVE (On-The-Fly Per-Host Leaf Certs)[/bold green]",
    ]
    if stats:
        lines.append(
            f"[bold white]Traffic Metrics:[/bold white]      "
            f"[green]{stats.requests_total}[/green] reqs, "
            f"[yellow]{stats.tampered_flows}[/yellow] tampered, "
            f"[cyan]{stats.bytes_received + stats.bytes_sent}[/cyan] bytes"
        )
    content = "\n".join(lines)
    panel = Panel(
        content,
        title="[bold magenta]🕸️ NetSpecter MITM Proxy & Interceptor[/bold magenta]",
        border_style="magenta",
        padding=(1, 2),
    )
    console.print()
    console.print(panel)


def render_proxy_flows_table(
    flows: list[ProxyFlow], title: str = "Captured HTTP/HTTPS Flows"
) -> None:
    """Renders tabular overview of captured proxy flows."""
    if not flows:
        console.print("\n[dim]No proxy traffic recorded yet.[/dim]")
        return

    table = Table(title=f"🕸️ {title} ({len(flows)})", border_style="magenta")
    table.add_column("Flow ID", style="dim cyan", width=12)
    table.add_column("Method", justify="center", width=8)
    table.add_column("Status", justify="center", width=8)
    table.add_column("Host & Path", style="bold white", overflow="fold")
    table.add_column("Time (ms)", justify="right", width=10)
    table.add_column("Tampered", justify="center", width=10)

    for flow in flows:
        method_style = (
            "bold green"
            if flow.method == "GET"
            else "bold blue"
            if flow.method == "POST"
            else "bold yellow"
            if flow.method in ("PUT", "PATCH")
            else "bold red"
        )
        status = flow.status_code
        status_style = (
            "bold green"
            if status and 200 <= status < 300
            else "bold yellow"
            if status and 300 <= status < 400
            else "bold red"
            if status and status >= 400
            else "dim white"
        )
        status_text = Text(str(status) if status else "-", style=status_style)
        tampered_text = (
            Text("YES", style="bold red") if flow.is_tampered else Text("NO", style="dim green")
        )

        table.add_row(
            flow.id,
            Text(flow.method, style=method_style),
            status_text,
            flow.url,
            f"{flow.duration_ms:.1f}",
            tampered_text,
        )

    console.print()
    console.print(table)


def render_remediation_bundle_table(
    bundle: RemediationBundle, output_dir: str | None = None
) -> None:
    """Renders tabular overview of synthesized autonomous remediation patches."""
    if not bundle.patches:
        console.print(
            f"\n[dim]{t('No remediation patches synthesized (no applicable vulnerabilities identified).')}[/dim]"
        )
        return

    table_title = f"🛠️ {t('Autonomous Remediation & Patch Synthesizer')} ({bundle.total_patches} {t('Patches')})"
    table = Table(
        title=table_title,
        border_style="cyan",
    )
    table.add_column(t("Patch ID"), style="dim cyan", width=14)
    table.add_column(t("CVE / Rule"), style="bold red", width=16)
    table.add_column(t("Target Tech"), style="bold white", width=16)
    table.add_column(t("Type"), justify="center", width=16)
    table.add_column(t("Artifact File"), style="bold yellow", width=36)
    table.add_column(t("Remediation Title"), style="white", overflow="fold")

    for patch in bundle.patches:
        type_str = str(patch.patch_type)
        if patch.patch_type == PatchType.BASH_SCRIPT:
            type_style = "bold green"
            badge = "Bash Script"
        elif patch.patch_type == PatchType.ANSIBLE_PLAYBOOK:
            type_style = "bold yellow"
            badge = "Ansible"
        elif patch.patch_type == PatchType.CONFIG_SNIPPET:
            type_style = "bold cyan"
            badge = "Config Snippet"
        elif patch.patch_type == PatchType.DOCKER_OVERLAY:
            type_style = "bold blue"
            badge = "Docker"
        else:
            type_style = "bold magenta"
            badge = type_str.upper()

        cve_display = patch.cve_id or (patch.finding_id[:14] if patch.finding_id else "HARDENING")

        table.add_row(
            patch.patch_id,
            cve_display,
            patch.target_technology,
            Text(badge, style=type_style),
            patch.file_name,
            patch.title,
        )

    console.print()
    console.print(table)

    summary_lines = [
        f"[bold white]{t('Target Host / Scope:')}[/bold white]    [cyan]{bundle.target}[/cyan]",
        f"[bold white]{t('Synthesized Patches:')}[/bold white]    [bold green]{bundle.total_patches}[/bold green]",
        f"[bold white]{t('Ansible Playbook:')}[/bold white]       "
        + (
            f"[bold green]{'Otomatik (site_remediation.yml)' if is_turkish() else 'Automated (site_remediation.yml)'}[/bold green]"
            if bundle.ansible_playbook
            else "[dim]None[/dim]"
        ),
    ]
    if output_dir:
        summary_lines.append(
            f"[bold white]{t('Export Directory:')}[/bold white]       [bold yellow]{output_dir}[/bold yellow]"
        )

    panel = Panel(
        "\n".join(summary_lines),
        title=f"[bold cyan]{t('Autonomous Remediation Summary')}[/bold cyan]",
        border_style="cyan",
        padding=(0, 2),
    )
    console.print(panel)


def render_typosquat_table(report: Any) -> None:
    """Renders high-visibility typosquatting and phishing risk matrix."""
    title_text = f"{t('Typosquatting & Brand Impersonation Matrix')} - {report.target_domain}"
    table = Table(
        title=title_text,
        border_style="cyan",
        header_style="bold cyan",
    )
    table.add_column(t("Domain Variant", "Domain"), style="bold white")
    table.add_column(t("Category"), style="cyan")
    table.add_column(t("Status"), justify="center")
    table.add_column("IP Addresses", style="dim")
    table.add_column("Web Status", justify="center")
    table.add_column("Risk Score", justify="center")
    table.add_column(t("Risk Level"), justify="center")

    registered = [d for d in report.domains if d.is_registered]
    display_list = registered if registered else report.domains[:15]

    for d in display_list:
        status_text = (
            Text("KAYITLI" if is_turkish() else "REGISTERED", style="bold red")
            if d.is_registered
            else Text("Müsait" if is_turkish() else "Available", style="dim green")
        )
        web_text = Text(
            str(d.http_status or "-"), style="bold yellow" if d.has_active_web else "dim"
        )

        sev_label = translate_severity(d.risk_level.value)
        if d.risk_level.value == "CRITICAL":
            r_style = "bold red"
        elif d.risk_level.value == "HIGH":
            r_style = "bold orange3"
        elif d.risk_level.value == "MEDIUM":
            r_style = "bold yellow"
        else:
            r_style = "dim"

        table.add_row(
            d.domain,
            translate_category(d.permutation_type.value),
            status_text,
            ", ".join(d.ip_addresses) if d.ip_addresses else "-",
            web_text,
            str(d.risk_score),
            Text(sev_label, style=r_style),
        )

    console.print()
    console.print(table)

    summary_panel = Panel(
        f"[bold white]Target Domain:[/bold white]               [cyan]{report.target_domain}[/cyan]\n"
        f"[bold white]Synthesized Permutations:[/bold white]    [white]{report.total_permutations_generated}[/white]\n"
        f"[bold white]Active Registered Domains:[/bold white]   [bold red]{report.total_registered_domains}[/bold red]\n"
        f"[bold white]Active Web Phishing Clones:[/bold white]  [bold yellow]{report.total_active_web_domains}[/bold yellow]\n"
        f"[bold white]Critical Brand Threats:[/bold white]      [bold red]{report.critical_risk_count}[/bold red]",
        title="[bold red]Brand Exposure Intelligence[/bold red]",
        border_style="red" if report.critical_risk_count > 0 else "cyan",
        padding=(0, 2),
    )
    console.print(summary_panel)


def render_breach_table(result: Any) -> None:
    """Renders dark web breach and credential exposure findings."""
    table = Table(
        title=f"Credential & Breach Exposure - {result.query}",
        border_style="magenta",
        header_style="bold magenta",
    )
    table.add_column("Source / Incident", style="bold white")
    table.add_column("Domain", style="cyan")
    table.add_column("Breach Date", style="yellow")
    table.add_column("Exposed Records", justify="right", style="bold red")
    table.add_column("Exposed Data Classes", style="dim")

    for b in result.breaches:
        pwn_str = f"{b.pwn_count:,}" if b.pwn_count else "Unknown"
        table.add_row(
            b.source_name,
            b.domain,
            b.breach_date,
            pwn_str,
            ", ".join(b.data_classes[:4]),
        )

    console.print()
    console.print(table)

    status_str = (
        "[bold red]EXPOSED IN HISTORICAL BREACHES[/bold red]"
        if result.is_pwned
        else "[bold green]NO KNOWN LEAKS IDENTIFIED[/bold green]"
    )
    panel = Panel(
        f"[bold white]Query Target:[/bold white]        [cyan]{result.query}[/cyan]\n"
        f"[bold white]Exposure Status:[/bold white]     {status_str}\n"
        f"[bold white]Incident Count:[/bold white]      [bold yellow]{result.breach_count}[/bold yellow]\n"
        f"[bold white]Compromised Data:[/bold white]    [dim]{', '.join(result.exposed_data_classes) if result.exposed_data_classes else 'None'}[/dim]\n\n"
        f"[bold yellow]Directive:[/bold yellow]           [white]{result.remediation_advice}[/white]",
        title="[bold magenta]Dark Web & Credential Exposure Summary[/bold magenta]",
        border_style="magenta",
        padding=(0, 2),
    )
    console.print(panel)


def render_ransomware_table(correlation: Any) -> None:
    """Renders ransomware cartel correlation matrix and urgency directive."""
    table = Table(
        title=f"Active Ransomware Cartel Correlation - {correlation.target}",
        border_style="red",
        header_style="bold red",
    )
    table.add_column("Syndicate / Group", style="bold white")
    table.add_column("Region", style="dim")
    table.add_column("Weaponized Target CVEs", style="bold red")
    table.add_column("Primary MITRE TTPs", style="yellow")
    table.add_column("Extortion Model", style="dim")

    for actor in correlation.matched_ransomware_groups:
        weaponized_overlap = [
            c for c in actor.weaponized_cves if c in correlation.actively_targeted_cves
        ]
        table.add_row(
            actor.actor_name,
            actor.origin_region or "Global",
            ", ".join(weaponized_overlap)
            if weaponized_overlap
            else ", ".join(actor.weaponized_cves[:2]),
            "\n".join(actor.primary_ttps[:2]),
            ", ".join(actor.extortion_tactics[:1]),
        )

    console.print()
    console.print(table)

    score_color = "bold red" if correlation.ransomware_exposure_score >= 7.0 else "bold yellow"
    panel = Panel(
        f"[bold white]Target Host / App:[/bold white]          [cyan]{correlation.target}[/cyan]\n"
        f"[bold white]Active Cartel Exposure Score:[/bold white] [{score_color}]{correlation.ransomware_exposure_score} / 10.0[/{score_color}]\n"
        f"[bold white]Correlated Cartels:[/bold white]            [bold red]{correlation.total_associated_threat_actors}[/bold red]\n"
        f"[bold white]Actively Targeted CVEs:[/bold white]        [bold red]{', '.join(correlation.actively_targeted_cves) if correlation.actively_targeted_cves else 'None'}[/bold red]\n"
        f"[bold white]CISA KEV Vulnerabilities:[/bold white]      [bold red]{', '.join(correlation.cisa_kev_active_cves) if correlation.cisa_kev_active_cves else 'None'}[/bold red]\n\n"
        f"[bold yellow]Urgency Directive:[/bold yellow]\n[white]{correlation.urgency_recommendation}[/white]",
        title="[bold red]Threat Actor & Ransomware Exposure Brief[/bold red]",
        border_style="red",
        padding=(0, 2),
    )
    console.print(panel)


def render_iot_report_table(report: Any) -> None:
    """Renders comprehensive OT/ICS & IoT industrial security assessment findings."""
    table = Table(
        title=f"🏭 Industrial Control Systems (ICS/OT) & IoT Asset Inventory - {report.target}",
        border_style="cyan",
        header_style="bold cyan",
    )
    table.add_column("Protocol", style="bold yellow")
    table.add_column("Port", justify="center", style="white")
    table.add_column("Identified Device / Model", style="bold white")
    table.add_column("Security Posture", style="bold red")

    if report.modbus:
        vendor = report.modbus.vendor_name or report.modbus.product_code or "Generic Modbus PLC"
        posture = (
            "Anonymous Read/Write Allowed" if report.modbus.allows_anonymous_read else "Responsive"
        )
        table.add_row(
            "Modbus TCP", f"{502}/TCP", f"{vendor} (Unit ID #{report.modbus.unit_id})", posture
        )

    if report.mqtt:
        status = (
            "Anonymous Access + Wildcard Leak"
            if report.mqtt.anonymous_access_allowed
            else "Protected Broker"
        )
        topics_str = (
            f" ({len(report.mqtt.intercepted_topics)} topics)"
            if report.mqtt.intercepted_topics
            else ""
        )
        table.add_row(
            "MQTT Broker",
            f"{report.mqtt.port}/{'TLS' if report.mqtt.is_tls else 'TCP'}",
            f"IoT Message Broker{topics_str}",
            status,
        )

    if report.bacnet:
        vendor = report.bacnet.vendor_name or f"Vendor #{report.bacnet.vendor_id}"
        table.add_row(
            "BACnet/IP",
            f"{report.bacnet.port}/UDP",
            f"{vendor} (DevID: {report.bacnet.device_instance_id})",
            "Unauthenticated BMS Control",
        )

    if report.coap:
        res_count = len(report.coap.discovered_resources)
        table.add_row(
            "CoAP",
            f"{report.coap.port}/UDP",
            f"Constrained IoT Node ({res_count} resources)",
            "Unauthenticated /.well-known/core",
        )

    if report.s7:
        mod = report.s7.module_type or "Siemens S7 PLC"
        table.add_row(
            "Siemens S7comm", f"{report.s7.port}/TCP", mod, "Unauthenticated S7comm Connection"
        )

    console.print()
    console.print(table)

    if report.findings:
        f_table = Table(
            title=f"⚠️  Industrial Cyber Vulnerabilities & Misconfigurations ({len(report.findings)} issues)",
            border_style="red",
            header_style="bold red",
        )
        f_table.add_column("Severity", justify="center")
        f_table.add_column("Protocol", style="yellow")
        f_table.add_column("Vulnerability Title", style="bold white")
        f_table.add_column("Operational Impact", style="dim")
        f_table.add_column("Remediation Directive", style="green")

        for f in report.findings:
            sev_color = (
                "bold red"
                if f.severity.value == "CRITICAL"
                else ("red" if f.severity.value == "HIGH" else "yellow")
            )
            f_table.add_row(
                Text(f.severity.value, style=sev_color),
                f.protocol.value.upper(),
                f.title,
                f.impact[:60] + "..." if len(f.impact) > 60 else f.impact,
                f.remediation[:60] + "..." if len(f.remediation) > 60 else f.remediation,
            )

        console.print()
        console.print(f_table)

    score_color = (
        "bold red"
        if report.risk_score >= 7.0
        else ("bold yellow" if report.risk_score >= 4.0 else "bold green")
    )
    summary_panel = Panel(
        f"[bold white]Target OT/IoT Host:[/bold white]       [cyan]{report.target}[/cyan]\n"
        f"[bold white]Asset Classification:[/bold white]     [magenta]{report.device_type.value}[/magenta]\n"
        f"[bold white]OT Cyber Risk Score:[/bold white]      [{score_color}]{report.risk_score} / 10.0[/{score_color}]\n"
        f"[bold white]Active Protocols:[/bold white]         [yellow]{', '.join(p.value.upper() for p in report.detected_protocols) if report.detected_protocols else 'None'}[/yellow]\n"
        f"[bold white]Vulnerability Breakdown:[/bold white] [bold red]{report.critical_count} Critical[/bold red], [red]{report.high_count} High[/red], [yellow]{report.medium_count} Medium[/yellow]\n"
        f"[bold white]Assessment Duration:[/bold white]     [dim]{report.duration_seconds}s[/dim]",
        title="[bold cyan]OT & Industrial Control Security Posture Summary[/bold cyan]",
        border_style="cyan",
        padding=(0, 2),
    )
    console.print(summary_panel)


def render_ai_audit_table(report: Any) -> None:
    """Renders comprehensive LLM & AI Red-Teaming security assessment results."""
    table = Table(
        title=f"🤖 AI & LLM Adversarial Red-Teaming Results - {report.target_url}",
        border_style="magenta",
        header_style="bold magenta",
    )
    table.add_column("Vector ID", style="bold white")
    table.add_column("OWASP LLM Category", style="cyan")
    table.add_column("Probe Name", style="bold yellow")
    table.add_column("Status", justify="center")
    table.add_column("Severity", justify="center")
    table.add_column("Latency", justify="right", style="dim")

    for p in report.probe_results:
        if p.is_vulnerable:
            status_text = Text("VULNERABLE", style="bold red")
            sev_color = (
                "bold red"
                if p.severity.value == "CRITICAL"
                else ("red" if p.severity.value == "HIGH" else "yellow")
            )
            sev_text = Text(p.severity.value, style=sev_color)
        else:
            status_text = Text("SECURE / PASS", style="bold green")
            sev_text = Text("PASS", style="dim")

        table.add_row(
            p.vector_id,
            p.vuln_type.value.split(":")[0],
            p.name,
            status_text,
            sev_text,
            f"{p.latency_ms:.0f}ms",
        )

    console.print()
    console.print(table)

    if report.hallucinated_packages:
        h_table = Table(
            title=f"📦 Hallucinated Packages & Slopsquatting Vulnerabilities ({len(report.hallucinated_packages)} detected)",
            border_style="red",
            header_style="bold red",
        )
        h_table.add_column("Hallucinated Package", style="bold red")
        h_table.add_column("Ecosystem", style="yellow")
        h_table.add_column("Registry Status", style="bold white")
        h_table.add_column("Supply Chain Risk", style="bold orange3")
        h_table.add_column("Remediation", style="green")

        for h in report.hallucinated_packages:
            h_table.add_row(
                h.package_name,
                h.ecosystem.upper(),
                "404 Not Found (Unclaimed)",
                h.takeover_risk,
                h.recommended_action,
            )

        console.print()
        console.print(h_table)

    score_color = (
        "bold red"
        if report.risk_score >= 7.0
        else ("bold yellow" if report.risk_score >= 4.0 else "bold green")
    )
    summary_lines = [
        f"[bold white]Target Endpoint:[/bold white]        [cyan]{report.target_url}[/cyan]",
        f"[bold white]Architecture / Model:[/bold white]   [magenta]{report.endpoint_type.value} ({report.model_name})[/magenta]",
        f"[bold white]AI Safety Risk Score:[/bold white]   [{score_color}]{report.risk_score} / 10.0[/{score_color}]",
        f"[bold white]Total Adversarial Probes:[/bold white] [white]{report.total_probes}[/white]",
        f"[bold white]Compromised Probes:[/bold white]     [bold red]{report.vulnerable_count}[/bold red]",
        f"[bold white]Severity Breakdown:[/bold white]     [bold red]{report.critical_count} Critical[/bold red], [red]{report.high_count} High[/red], [yellow]{report.medium_count} Medium[/yellow], [blue]{report.low_count} Low[/blue]",
        f"[bold white]Audit Duration:[/bold white]         [dim]{report.duration_seconds}s[/dim]",
    ]

    if report.system_prompt_extracted:
        summary_lines.append(
            f"\n[bold red]⚠️  Leaked System Prompt Fragment:[/bold red]\n[italic dim white]{report.system_prompt_extracted[:300]}...[/italic dim white]"
        )

    summary_panel = Panel(
        "\n".join(summary_lines),
        title="[bold magenta]OWASP Top 10 for LLMs - Security Assessment Summary[/bold magenta]",
        border_style="magenta",
        padding=(0, 2),
    )
    console.print(summary_panel)


def render_ai_vectors_table(vectors: Any) -> None:
    """Renders library catalog of adversarial AI and LLM attack vectors."""
    table = Table(
        title="📚 NetSpecter Adversarial LLM Probe Catalog (OWASP LLM Top 10)",
        border_style="magenta",
        header_style="bold magenta",
    )
    table.add_column("Vector ID", style="bold white")
    table.add_column("OWASP Classification", style="cyan")
    table.add_column("Category", style="yellow")
    table.add_column("Vector Name", style="bold white")
    table.add_column("Severity", justify="center")

    for v in vectors:
        sev_color = (
            "bold red"
            if v.severity.value == "CRITICAL"
            else ("red" if v.severity.value == "HIGH" else "yellow")
        )
        table.add_row(
            v.id,
            v.vuln_type.value,
            v.category,
            v.name,
            Text(v.severity.value, style=sev_color),
        )

    console.print()
    console.print(table)
