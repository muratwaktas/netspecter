"""
NetSpecter Main CLI Application Entry Point.
Built with Typer and Rich.
"""

from __future__ import annotations

import typer

from netspecter.cli.commands.ad import ad_app
from netspecter.cli.commands.ai import ai_app
from netspecter.cli.commands.api import app as api_app
from netspecter.cli.commands.audit import run_audit_command
from netspecter.cli.commands.auto import run_auto_command
from netspecter.cli.commands.bas import app as bas_app
from netspecter.cli.commands.c2 import app as c2_app
from netspecter.cli.commands.ci import app as ci_app
from netspecter.cli.commands.cloud import app as cloud_app
from netspecter.cli.commands.crawl import run_crawl_command
from netspecter.cli.commands.crypto import app as crypto_app
from netspecter.cli.commands.cve import app as cve_app
from netspecter.cli.commands.dashboard import app as dashboard_app
from netspecter.cli.commands.deception import app as deception_app
from netspecter.cli.commands.discover import run_discover_command
from netspecter.cli.commands.distributed import app as cluster_app
from netspecter.cli.commands.dns import run_dns_command
from netspecter.cli.commands.evasion import app as evasion_app
from netspecter.cli.commands.exploit import app as exploit_app
from netspecter.cli.commands.full import run_full_pipeline_command
from netspecter.cli.commands.fuzz import run_fuzz_command
from netspecter.cli.commands.intel import intel_app
from netspecter.cli.commands.intruder import app as intruder_app
from netspecter.cli.commands.iot import iot_app
from netspecter.cli.commands.k8s import k8s_app
from netspecter.cli.commands.network_audit import network_audit_app
from netspecter.cli.commands.oob import oob_app
from netspecter.cli.commands.payload import app as payload_app
from netspecter.cli.commands.proxy import proxy_app
from netspecter.cli.commands.remediate import run_remediate_command
from netspecter.cli.commands.report import app as report_app
from netspecter.cli.commands.scan import run_scan_command
from netspecter.cli.commands.secret import app as secret_app
from netspecter.cli.commands.simulate import run_simulate_command
from netspecter.cli.commands.soar import app as soar_app
from netspecter.cli.commands.supplychain import supplychain_app
from netspecter.cli.commands.surface import app as surface_app
from netspecter.cli.commands.template import app as template_app
from netspecter.cli.commands.traffic import traffic_app
from netspecter.cli.commands.waf import run_waf_command
from netspecter.cli.commands.zerotrust import app as zta_app
from netspecter.cli.ui import console, print_banner

app = typer.Typer(
    name="netspecter",
    help="NetSpecter: High-Performance Network & Web Security Intelligence Suite.",
    add_completion=False,
    no_args_is_help=True,
)


def version_callback(value: bool):
    if value:
        print_banner()
        console.print("[bold cyan]NetSpecter[/bold cyan] version [bold green]0.1.0[/bold green]")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        None,
        "--version",
        "-v",
        help="Display NetSpecter version and banner.",
        callback=version_callback,
        is_eager=True,
    ),
):
    """NetSpecter: Next-generation network discovery and web security audit engine."""


# Register commands
app.command(
    name="discover", help="Discover active network hosts using ICMP/TCP ping sweeps or ARP."
)(run_discover_command)
app.command(
    name="scan", help="Scan TCP ports, capture service banners, and detect operating systems."
)(run_scan_command)
app.command(
    name="dns",
    help="Perform DNS intelligence, SPF/DMARC checks, zone transfer tests, and subdomain recon.",
)(run_dns_command)
app.command(
    name="waf",
    help="Fingerprint Web Application Firewalls (Cloudflare, AWS WAF, Akamai, etc.) and CDN shields.",
)(run_waf_command)
app.command(
    name="crawl",
    help="Crawl web attack surface, map endpoints, extract forms, and probe Swagger/GraphQL APIs.",
)(run_crawl_command)
app.command(
    name="audit",
    help="Audit web applications for OWASP Top 10 configurations, headers, and cookies.",
)(run_audit_command)
app.command(
    name="fuzz",
    help="Active web vulnerability fuzzer for SQLi, Reflected XSS, LFI, and Open Redirects.",
)(run_fuzz_command)
app.add_typer(
    template_app,
    name="template",
    help="Execute declarative Nuclei-style YAML vulnerability & misconfiguration audit templates.",
)
app.add_typer(
    api_app,
    name="api",
    help="Audit REST OpenAPI (Swagger) & GraphQL contracts against OWASP API Security Top 10.",
)
app.add_typer(
    secret_app,
    name="secret",
    help="Hunt for exposed cloud keys, private certificates, SaaS tokens, database URIs, and PII.",
)
app.add_typer(
    cloud_app,
    name="cloud",
    help="Audit cloud storage buckets (S3/GCS/Azure), Docker/K8s daemons, IMDS SSRF, and JWTs.",
)
app.add_typer(
    crypto_app,
    name="crypto",
    help="Audit TLS/SSL protocol versions, cipher suite strength, and X.509 certificate PKI.",
)
app.add_typer(
    crypto_app,
    name="tls",
    help="Audit TLS/SSL protocol versions, cipher suite strength, and X.509 certificate PKI (alias).",
)
app.add_typer(
    cluster_app,
    name="cluster",
    help="Multi-Agent Distributed Scanning Engine & Worker Orchestration.",
)
app.add_typer(
    cluster_app,
    name="distributed",
    help="Multi-Agent Distributed Scanning Engine & Worker Orchestration (alias).",
)
app.add_typer(
    ci_app,
    name="ci",
    help="CI/CD DevSecOps automation: Security Gates, PR comments, SARIF, GitLab SAST, & Pre-commit.",
)
app.add_typer(
    exploit_app,
    name="exploit",
    help="Weaponized PoC Generation, Active Exploit Verification & Attack Path Chaining.",
)
app.add_typer(
    exploit_app,
    name="poc",
    help="Weaponized PoC Generation, Active Exploit Verification & Attack Path Chaining (alias).",
)
app.add_typer(
    surface_app,
    name="surface",
    help="External Attack Surface Management (EASM), Takeover Detection & Cyber Attack Graphs.",
)
app.add_typer(
    surface_app,
    name="easm",
    help="External Attack Surface Management (EASM), Takeover Detection & Cyber Attack Graphs (alias).",
)
app.add_typer(
    dashboard_app,
    name="dashboard",
    help="Launch interactive Web SOC Dashboard & Real-Time Telemetry Control Center.",
)
app.add_typer(
    dashboard_app,
    name="ui",
    help="Launch interactive Web SOC Dashboard & Real-Time Telemetry Control Center (alias).",
)
app.add_typer(
    network_audit_app,
    name="network",
    help="Enterprise Network Security Audit (SMB, LDAP, Kerberos, RDP, SNMP).",
)
app.add_typer(
    ad_app,
    name="ad",
    help="Active Directory Attack Graph, DACL Abuse, and BloodHound Suite.",
)
app.add_typer(
    ad_app,
    name="bloodhound",
    help="Active Directory Attack Graph, DACL Abuse, and BloodHound Suite (alias).",
)
app.add_typer(
    oob_app,
    name="oob",
    help="Out-of-Band (OOB) Vulnerability Engine (Interactsh & Local DNS/HTTP Callback Listener).",
)
app.add_typer(
    oob_app,
    name="interactsh",
    help="Interactsh Out-of-Band Callback Engine (alias).",
)
app.add_typer(
    proxy_app,
    name="proxy",
    help="Embedded HTTP/HTTPS MITM Proxy, Traffic Interceptor, and Repeater Suite.",
)
app.add_typer(
    report_app,
    name="report",
    help="Enterprise Executive Pentest Reporting & CVSS Analytics Suite.",
)
app.add_typer(
    intruder_app,
    name="intruder",
    help="Advanced Web Intruder, Fuzzing Workbench & Anomaly Detector.",
)
app.add_typer(
    c2_app,
    name="c2",
    help="C2 Beaconing, Adversary Emulation & Lateral Movement Simulation.",
)
app.add_typer(
    payload_app,
    name="payload",
    help="Weaponized Reverse Shells, Obfuscation & Live TCP Shell Listener.",
)
app.add_typer(
    payload_app,
    name="shell",
    help="Weaponized Reverse Shells, Obfuscation & Live TCP Shell Listener (alias).",
)
app.add_typer(
    cve_app,
    name="cve",
    help="Threat Intelligence, CVE Lookup, CISA KEV & EPSS Scoring.",
)
app.add_typer(
    bas_app,
    name="bas",
    help="Enterprise Breach and Attack Simulation (BAS) & MITRE ATT&CK Adversary Emulation.",
)
app.add_typer(
    intel_app,
    name="intel",
    help="Threat Intelligence, Brand Protection (Typosquatting) & Dark Web Breach Suite.",
)
app.add_typer(
    intel_app,
    name="osint",
    help="Threat Intelligence, Brand Protection (Typosquatting) & Dark Web Breach Suite (alias).",
)
app.add_typer(
    iot_app,
    name="iot",
    help="IoT, OT & Industrial Control Systems (ICS/SCADA, Modbus, MQTT, BACnet, CoAP, S7comm) Security Suite.",
)
app.add_typer(
    iot_app,
    name="ics",
    help="IoT, OT & Industrial Control Systems (ICS/SCADA, Modbus, MQTT, BACnet, CoAP, S7comm) Security Suite (alias).",
)
app.add_typer(
    iot_app,
    name="ot",
    help="IoT, OT & Industrial Control Systems (ICS/SCADA, Modbus, MQTT, BACnet, CoAP, S7comm) Security Suite (alias).",
)
app.add_typer(
    ai_app,
    name="ai",
    help="AI & Large Language Model (LLM) Security Suite: Red-Teaming, Prompt Injection & Slopsquatting.",
)
app.add_typer(
    ai_app,
    name="llm",
    help="AI & Large Language Model (LLM) Security Suite (alias).",
)
app.add_typer(
    ai_app,
    name="redteam",
    help="AI & Large Language Model (LLM) Security Suite (alias).",
)
app.add_typer(
    supplychain_app,
    name="supplychain",
    help="Software Supply Chain & CI/CD Security: PwnRequest, OIDC Cloud Overreach, and Dependency Confusion.",
)
app.add_typer(
    supplychain_app,
    name="cicd",
    help="Software Supply Chain & CI/CD Security (alias).",
)
app.add_typer(
    k8s_app,
    name="k8s",
    help="Kubernetes Security Posture Management (KSPM), RBAC Attack Graph & Breakout Defense.",
)
app.add_typer(
    k8s_app,
    name="kube",
    help="Kubernetes Security Posture Management (KSPM) (alias).",
)
app.add_typer(
    k8s_app,
    name="kubernetes",
    help="Kubernetes Security Posture Management (KSPM) (alias).",
)
app.add_typer(
    evasion_app,
    name="evasion",
    help="EDR/AV Defense Evasion, Direct Syscalls, Unhooking, AMSI/ETW Blinding, and LOLBAS Suite.",
)
app.add_typer(
    evasion_app,
    name="edr",
    help="EDR/AV Defense Evasion Suite (alias).",
)
app.add_typer(
    evasion_app,
    name="stealth",
    help="EDR/AV Defense Evasion Suite (alias).",
)
app.add_typer(
    soar_app,
    name="soar",
    help="Enterprise SIEM/SOAR & Purple Team automated incident containment suite.",
)
app.add_typer(
    soar_app,
    name="purple",
    help="Enterprise SIEM/SOAR & Purple Team automated incident containment suite (alias).",
)
app.add_typer(
    soar_app,
    name="ir",
    help="Enterprise SIEM/SOAR & Purple Team automated incident containment suite (alias).",
)
app.add_typer(
    zta_app,
    name="zta",
    help="NIST SP 800-207 Zero Trust Architecture (ZTA) & Microsegmentation Suite.",
)
app.add_typer(
    zta_app,
    name="zerotrust",
    help="NIST SP 800-207 Zero Trust Architecture (ZTA) & Microsegmentation Suite (alias).",
)
app.add_typer(
    zta_app,
    name="ztna",
    help="NIST SP 800-207 Zero Trust Architecture (ZTA) & Microsegmentation Suite (alias).",
)
app.add_typer(
    deception_app,
    name="deception",
    help="Active Cyber Deception Grid & Distributed Canary Defense Suite.",
)
app.add_typer(
    deception_app,
    name="canary",
    help="Active Cyber Deception Grid & Distributed Canary Defense Suite (alias).",
)
app.add_typer(
    deception_app,
    name="honeypot",
    help="Active Cyber Deception Grid & Distributed Canary Defense Suite (alias).",
)
app.add_typer(
    traffic_app,
    name="traffic",
    help="Layer 7 Web & API Traffic Testing Suite (TTFB, Concurrency, Rate-Limit, HTTP/2).",
)
app.add_typer(
    traffic_app,
    name="benchmark",
    help="Layer 7 Web & API Traffic Testing Suite (alias).",
)

app.command(
    name="remediate",
    help="Autonomous Remediation & Patch Synthesizer: IaC playbooks, drop-in configs & hardened bash scripts.",
)(run_remediate_command)
app.command(
    name="patch",
    help="Autonomous Remediation & Patch Synthesizer: IaC playbooks, drop-in configs & hardened bash scripts (alias).",
)(run_remediate_command)
app.command(
    name="full",
    help="Execute complete automated workflow: DNS -> WAF -> Crawl -> Host -> Ports -> Web Audits -> Report.",
)(run_full_pipeline_command)
app.command(
    name="auto",
    help="Autonomous security scanner: adaptive profiling, heuristic attack paths, and targeted exploits.",
)(run_auto_command)
app.command(
    name="simulate",
    help="Adversary multi-hop attack simulation, choke point discovery, What-If patch impact, and turnkey remediations.",
)(run_simulate_command)


def set_lang_command(
    language: str = typer.Argument("tr", help="Language code: 'tr' (Türkçe) or 'en' (English)"),
) -> None:
    """Set the default language for terminal UI, banners, tables, and reports."""
    from netspecter.core.i18n import set_language

    norm = "tr" if language.lower() in ("tr", "turkish", "turkce", "türkçe") else "en"
    set_language(norm, persist=True)
    if norm == "tr":
        console.print(
            "[bold green]✔ NetSpecter varsayılan dili Türkçe olarak ayarlandı.[/bold green]"
        )
        console.print(
            "[dim]Bundan sonraki tüm taramalar, tablolar ve raporlar Türkçe görüntülenecektir.[/dim]"
        )
    else:
        console.print("[bold green]✔ NetSpecter default language set to English.[/bold green]")
        console.print(
            "[dim]All subsequent scans, tables, and reports will be displayed in English.[/dim]"
        )


app.command(name="lang", help="Set default display language ('tr' or 'en').")(set_lang_command)
app.command(name="dil", help="Varsayılan görüntüleme dilini ayarla ('tr' veya 'en').")(
    set_lang_command
)


if __name__ == "__main__":
    app()
