"""
NetSpecter CLI Command: full.
Unified end-to-end security pipeline: Host Discovery -> Port Scan -> Banner Grabbing -> Web OWASP Audit -> Multi-Format Reporting.
"""

from __future__ import annotations

import asyncio
import re
import socket
import time
from pathlib import Path
from typing import Annotated
from urllib.parse import urlparse

import typer
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)

from netspecter.ai.scanner import AsyncLLMAuditor
from netspecter.api import (
    ApiLiveProber,
    ApiProtocol,
    ApiSecurityAuditor,
    ApiSpecterEngine,
    GraphQLSchemaParser,
    OpenApiParser,
    load_api_spec,
)
from netspecter.cli.ui import (
    console,
    print_banner,
    print_final_summary,
    print_target_header,
    render_ai_audit_table,
    render_api_audit_summary_table,
    render_api_endpoints_table,
    render_asn_summary,
    render_bucket_findings_table,
    render_cloud_findings_table,
    render_cloud_summary_table,
    render_crawl_table,
    render_dns_table,
    render_findings_table,
    render_fuzz_results_table,
    render_iot_report_table,
    render_ports_table,
    render_ransomware_table,
    render_remediation_bundle_table,
    render_secrets_table,
    render_takeover_findings_table,
    render_template_matches_table,
    render_tls_audit_summary_table,
    render_tls_certificate_table,
    render_tls_ciphers_table,
    render_typosquat_table,
    render_waf_table,
)
from netspecter.cloud import CloudSpecterEngine
from netspecter.cloud.engine import AsyncCloudAuditor
from netspecter.core.i18n import is_turkish, set_language
from netspecter.core.models import NetSpecterReport
from netspecter.crawler.engine import AsyncCrawlerEngine
from netspecter.crypto.engine import AsyncTlsAuditor
from netspecter.deception import DeceptionSpecterEngine
from netspecter.dns.engine import audit_dns_target
from netspecter.evasion import SpecterEvasionEngine
from netspecter.exploit.chaining import VulnerabilityChainingEngine
from netspecter.fuzzer.engine import AsyncFuzzEngine
from netspecter.intel.ransomware import RansomwareThreatEngine
from netspecter.intel.typosquat import TyposquatEngine
from netspecter.iot.engine import AsyncIotAuditor
from netspecter.k8s import KubeSpecterEngine, LiveK8sProber
from netspecter.remediation.engine import AutonomousRemediationEngine
from netspecter.reporting.executive import export_executive_report
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report
from netspecter.scanner.port_scanner import parse_port_range, scan_host_ports
from netspecter.scanner.probes.vuln_correlator import correlate_service_cves
from netspecter.secrets.engine import AsyncSecretScanner
from netspecter.soar import SpecterSoarEngine
from netspecter.supplychain import SupplyChainEngine
from netspecter.surface.asn import AsnLookupEngine
from netspecter.surface.graph import AttackGraphBuilder
from netspecter.surface.takeover import SubdomainTakeoverDetector
from netspecter.templates.loader import TemplateLoader
from netspecter.templates.runner import TemplateEngine
from netspecter.waf.engine import audit_waf_target
from netspecter.web.engine import audit_web_target
from netspecter.zerotrust import ZeroTrustSpecterEngine


def run_full_pipeline_command(
    target: Annotated[
        str, typer.Argument(help="Target hostname or IP (e.g. example.com, 192.168.1.10)")
    ],
    ports: Annotated[
        str, typer.Option("--ports", "-p", help="Port profile: 'top20', 'top100', '80,443'")
    ] = "top20",
    headers: Annotated[
        list[str] | None,
        typer.Option(
            "--header",
            "-H",
            help="Custom HTTP request header (e.g. -H 'Authorization: Bearer token')",
        ),
    ] = None,
    cookie: Annotated[
        str | None,
        typer.Option(
            "--cookie", "-C", help="Custom HTTP Cookie string (e.g. -C 'session=xyz; token=123')"
        ),
    ] = None,
    proxy: Annotated[
        str | None,
        typer.Option("--proxy", help="Upstream HTTP/SOCKS proxy (e.g. http://127.0.0.1:8080)"),
    ] = None,
    http2: Annotated[
        bool,
        typer.Option("--http2/--no-http2", help="Enable or disable HTTP/2 protocol multiplexing"),
    ] = True,
    retries: Annotated[
        int,
        typer.Option(
            "--retries", help="Max retry attempts on 429/503 and transient errors", min=0, max=10
        ),
    ] = 3,
    cloud: Annotated[
        bool,
        typer.Option(
            "--cloud/--no-cloud", help="Audit public S3/GCS/Azure buckets and container daemons"
        ),
    ] = True,
    tls: Annotated[
        bool,
        typer.Option(
            "--tls/--no-tls", help="Audit TLS/SSL protocols, cipher suites, and X.509 certificate"
        ),
    ] = True,
    iot: Annotated[
        bool,
        typer.Option(
            "--iot/--no-iot",
            help="Audit IoT, OT & Industrial Control systems (Modbus, MQTT, BACnet, CoAP, S7comm)",
        ),
    ] = True,
    ai: Annotated[
        bool,
        typer.Option(
            "--ai/--no-ai",
            help="Audit AI & LLM endpoints for prompt injection, jailbreaks, and slopsquatting",
        ),
    ] = True,
    ai_endpoint: Annotated[
        str | None,
        typer.Option(
            "--ai-endpoint",
            help="Custom LLM inference endpoint URL to probe (e.g. http://localhost:11434/api/chat)",
        ),
    ] = None,
    typosquat: Annotated[
        bool,
        typer.Option(
            "--typosquat/--no-typosquat",
            help="Assess brand impersonation and lookalike typosquat domain registrations",
        ),
    ] = True,
    output_html: Annotated[
        str | None, typer.Option("--html", help="Path to save HTML report")
    ] = "netspecter_report.html",
    output_executive: Annotated[
        str | None,
        typer.Option(
            "--executive",
            "-e",
            help="Path to save C-Level Executive Pentest Report (HTML with posture score & radar)",
        ),
    ] = "netspecter_executive_report.html",
    output_json: Annotated[
        str | None, typer.Option("--json", help="Path to save JSON report")
    ] = None,
    output_sarif: Annotated[
        str | None, typer.Option("--sarif", help="Path to save SARIF report")
    ] = None,
    api_specter: Annotated[
        bool,
        typer.Option(
            "--api-specter/--no-api-specter",
            help="Run simulated OWASP API Security Top 10 stateful lab assessment (BOLA, BFLA, GraphQL)",
        ),
    ] = False,
    cloud_cspm: Annotated[
        bool,
        typer.Option(
            "--cloud-cspm/--no-cloud-cspm",
            help="Run simulated Multi-Cloud CSPM & CIEM privilege escalation attack graph",
        ),
    ] = False,
    supplychain: Annotated[
        bool,
        typer.Option(
            "--supplychain/--no-supplychain",
            help="Audit Software Supply Chain, GitHub Actions, and Dependency Confusion (local repo)",
        ),
    ] = False,
    k8s: Annotated[
        bool,
        typer.Option(
            "--k8s/--no-k8s",
            help="Audit Kubernetes cluster security posture, RBAC attack paths, and Kubelet API",
        ),
    ] = True,
    evasion: Annotated[
        bool,
        typer.Option(
            "--evasion/--no-evasion",
            help="Run simulated EDR/AV defense evasion, direct syscalls, AMSI/ETW, and LOLBAS matrix",
        ),
    ] = False,
    soar: Annotated[
        bool,
        typer.Option(
            "--soar/--no-soar",
            help="Map findings to automated SOAR containment playbooks & Purple Team matrix",
        ),
    ] = True,
    zta: Annotated[
        bool,
        typer.Option(
            "--zta/--no-zta",
            help="Run simulated NIST SP 800-207 Zero Trust Architecture & Blast Radius assessment",
        ),
    ] = False,
    deception: Annotated[
        bool,
        typer.Option(
            "--deception/--no-deception",
            help="Synthesize active cyber deception grid, canary tokens, and endpoint breadcrumbs",
        ),
    ] = False,
    simulate_enterprise: Annotated[
        bool,
        typer.Option(
            "--sim-lab",
            help="Enable all simulated enterprise lab modules (CSPM, stateful API, supply-chain, evasion, ZTA, deception)",
        ),
    ] = False,
    remediate: Annotated[
        bool,
        typer.Option(
            "--remediate/--no-remediate",
            help="Autonomously synthesize machine-executable remediation patches and Ansible playbook",
        ),
    ] = True,
    lang: Annotated[
        str | None,
        typer.Option("--lang", help="Display language: 'tr' (Türkçe) or 'en' (English)"),
    ] = None,
    tr: Annotated[
        bool,
        typer.Option("--tr", help="Force Turkish (Türkçe) terminal UI and reports"),
    ] = False,
) -> None:
    """Executes an end-to-end security assessment across network ports and web endpoints."""
    if tr:
        set_language("tr")
    elif lang:
        set_language(lang)

    if simulate_enterprise:
        api_specter = True
        cloud_cspm = True
        supplychain = True
        evasion = True
        zta = True
        deception = True

    print_banner()
    profile_name = "Kapsamlı Güvenlik Denetimi" if is_turkish() else "Comprehensive Security Audit"
    print_target_header(target, profile_name)

    start_time = time.perf_counter()
    report = NetSpecterReport(target=target, scan_type="comprehensive")

    # 1. Normalize and resolve target host
    parsed_target = urlparse(target if "://" in target else f"//{target}")
    clean_host = parsed_target.hostname or target.split("/")[0].split(":")[0]

    try:
        target_ip = socket.gethostbyname(clean_host)
    except Exception as e:
        err_msg = (
            f"[bold red]✘ Hedef çözümlenemedi '{clean_host}': {e}[/bold red]"
            if is_turkish()
            else f"[bold red]✘ Target resolution failed for '{clean_host}': {e}[/bold red]"
        )
        console.print(err_msg)
        raise typer.Exit(code=1) from e

    # 1. DNS Intelligence (if target is a hostname)
    is_domain = not clean_host.replace(".", "").isdigit()
    if is_domain:
        dns_title = (
            f"[bold cyan]🔍 {clean_host} için DNS Keşfi ve E-Posta Güvenlik Denetimi Yürütülüyor...[/bold cyan]"
            if is_turkish()
            else f"[bold cyan]🔍 Executing DNS Reconnaissance & Mail Security Audit for {clean_host}...[/bold cyan]"
        )
        dns_status = (
            "[cyan]DNS kayıtları sorgulanıyor, SPF/DMARC kontrol ediliyor ve alt alan adları keşfediliyor...[/cyan]"
            if is_turkish()
            else "[cyan]Querying DNS records, checking SPF/DMARC, and discovering subdomains...[/cyan]"
        )
        console.print(dns_title)
        with console.status(dns_status):
            dns_report, dns_findings = asyncio.run(
                audit_dns_target(
                    clean_host, enumerate_subdomains=True, check_zone_transfer=True, timeout=3.5
                )
            )
            report.dns_audit = dns_report
            report.all_findings.extend(dns_findings)
            if dns_report:
                render_dns_table(dns_report)

            # ASN/BGP Network Routing Intelligence
            try:
                asn_engine = AsnLookupEngine()
                asn_rec = asyncio.run(asn_engine.lookup(clean_host))
                if asn_rec:
                    render_asn_summary(asn_rec)
            except Exception:
                pass

            # Subdomain Takeover Probing for Discovered Subdomains
            if dns_report and dns_report.discovered_subdomains:
                report.subdomains = list(dns_report.discovered_subdomains)
                takeover_detector = SubdomainTakeoverDetector()
                with console.status(
                    "[cyan]Auditing discovered subdomains for dangling cloud CNAME takeovers...[/cyan]"
                ):
                    takeover_findings = asyncio.run(
                        takeover_detector.scan_domains(
                            dns_report.discovered_subdomains[:25], concurrency=15
                        )
                    )
                actionable_takeovers = [
                    tf
                    for tf in takeover_findings
                    if getattr(tf, "status", None) and str(tf.status) in ("vulnerable", "potential")
                ]
                if actionable_takeovers:
                    render_takeover_findings_table(actionable_takeovers)
                    for tf in actionable_takeovers:
                        report.takeover_findings.append(tf)
                        report.all_findings.append(tf.to_web_finding())

            # Typosquatting & Lookalike Domain Impersonation
            if typosquat:
                typo_title = (
                    f"[bold cyan]🔍 {clean_host} için Benzer Alan Adı (Typosquatting) ve Marka Taklit Riski Değerlendiriliyor...[/bold cyan]"
                    if is_turkish()
                    else f"[bold cyan]🔍 Assessing Domain Typosquatting & Brand Impersonation for {clean_host}...[/bold cyan]"
                )
                typo_status = (
                    "[cyan]Homoglif, bit-flip ve TLD benzeri alan adı varyantları taranıyor...[/cyan]"
                    if is_turkish()
                    else "[cyan]Generating homoglyph, bit-flip, and TLD lookalike variants...[/cyan]"
                )
                console.print(typo_title)
                with console.status(typo_status):
                    try:
                        typo_engine = TyposquatEngine()
                        typo_report = asyncio.run(typo_engine.audit_domain(clean_host))
                        report.typosquat_report = typo_report
                        if typo_report.registered_domains:
                            render_typosquat_table(typo_report)
                    except Exception as typo_err:
                        console.print(
                            f"[dim yellow][!] Typosquatting audit skipped: {typo_err}[/dim yellow]"
                        )

            console.print()

    port_list = parse_port_range(ports)

    # 2. Port Scanning
    host_finding = None
    with Progress(
        SpinnerColumn(spinner_name="dots"),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(bar_width=40),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task_label = (
            f"{target_ip} üzerindeki portlar denetleniyor..."
            if is_turkish()
            else f"Auditing ports on {target_ip}..."
        )
        task = progress.add_task(task_label, total=len(port_list))

        def _on_progress(completed: int, total: int):
            progress.update(task, completed=completed)

        host_finding = asyncio.run(
            scan_host_ports(
                ip=target_ip,
                ports=port_list,
                concurrency=100,
                timeout=1.5,
                grab_banner=True,
                progress_callback=_on_progress,
            )
        )

    if host_finding:
        host_finding.hostname = target if target != target_ip else None
        report.hosts = [host_finding]
        for p in host_finding.open_ports:
            if p.service:
                matched_cves, srv_findings = correlate_service_cves(
                    service_name=p.service.name,
                    product=p.service.product,
                    version=p.service.version,
                    target_ip=target_ip,
                    port=p.port,
                    metadata=p.service.metadata,
                    include_catalog=True,
                )
                if matched_cves and not p.service.cves:
                    p.service.cves = matched_cves
                report.all_findings.extend(srv_findings)
        render_ports_table(host_finding)

        # 2.1 Audit Industrial Control Systems (ICS/OT) & IoT Protocols
        if iot:
            ot_ports = {102, 502, 1883, 5683, 47808}
            open_ot = [p.port for p in host_finding.open_ports if p.port in ot_ports]
            if open_ot or ports in ("all", "full", "top100"):
                console.print(
                    f"\n[bold cyan]🏭 Auditing Industrial Control Systems (ICS/OT) & IoT on {target_ip}...[/bold cyan]"
                )
                with console.status(
                    "[cyan]Probing Modbus TCP, MQTT broker, BACnet/IP, CoAP, and Siemens S7comm...[/cyan]"
                ):
                    try:
                        iot_auditor = AsyncIotAuditor(timeout=3.5)
                        iot_rep = asyncio.run(iot_auditor.audit_target(target_ip))
                        if iot_rep and (iot_rep.detected_protocols or iot_rep.findings):
                            report.iot_report = iot_rep
                            render_iot_report_table(iot_rep)
                    except Exception as iot_err:
                        console.print(
                            f"[dim yellow][!] Industrial protocol audit skipped: {iot_err}[/dim yellow]"
                        )

    # 3. Detect Web Services for Web Auditing
    web_candidates = []
    if "://" in target:
        web_candidates.append(target)

    if host_finding:
        for p in host_finding.open_ports:
            srv_name = p.service.name.upper() if p.service else ""
            if "HTTP" in srv_name or p.port in (80, 443, 8080, 8443, 3000, 5000, 8000):
                scheme = "https" if (p.port in (443, 8443) or "HTTPS" in srv_name) else "http"
                if (scheme == "http" and p.port == 80) or (scheme == "https" and p.port == 443):
                    candidate_url = f"{scheme}://{clean_host}"
                else:
                    candidate_url = f"{scheme}://{clean_host}:{p.port}"
                if candidate_url not in web_candidates:
                    web_candidates.append(candidate_url)

    # If no open web ports found but target is a domain name, try standard https
    if not web_candidates and not clean_host.replace(".", "").isdigit():
        web_candidates.append(f"https://{clean_host}")

    https_cand = next((u for u in web_candidates if u.startswith("https://")), None)
    primary_web = https_cand or (web_candidates[0] if web_candidates else None)
    if primary_web:
        console.print(
            f"\n[bold cyan]🛡️ {primary_web} için WAF ve Çevre Kalkanları Analiz Ediliyor...[/bold cyan]"
            if is_turkish()
            else f"\n[bold cyan]🛡️ Fingerprinting WAF & Perimeter Shields for {primary_web}...[/bold cyan]"
        )
        with console.status(
            "[cyan]HTTP başlıkları, çerezler ve koruma doğrulama yanıtları inceleniyor...[/cyan]"
            if is_turkish()
            else "[cyan]Analyzing headers, cookies, and challenge response triggers...[/cyan]"
        ):
            waf_report, waf_findings = asyncio.run(
                audit_waf_target(
                    primary_web,
                    active_probes=True,
                    timeout=5.0,
                    headers=headers,
                    cookies=cookie,
                    proxy=proxy,
                    http2=http2,
                    retries=retries,
                )
            )
            report.waf_audit = waf_report
            report.all_findings.extend(waf_findings)
            if waf_report:
                render_waf_table(waf_report)

        # 5. Attack Surface Crawl & Endpoint Discovery
        console.print(
            f"\n[bold cyan]🕸️ {primary_web} Web Saldırı Yüzeyi Taranıyor ve Formlar Haritalanıyor...[/bold cyan]"
            if is_turkish()
            else f"\n[bold cyan]🕸️ Crawling Web Attack Surface & Mapping Forms for {primary_web}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Bağlantılar taranıyor, formlar çıkarılıyor ve Swagger/GraphQL API şemaları aranıyor...[/cyan]"
            if is_turkish()
            else "[cyan]Crawling links, mapping forms, and discovering Swagger/GraphQL APIs...[/cyan]"
        ):
            crawler = AsyncCrawlerEngine(
                target_url=primary_web,
                max_depth=2,
                max_urls=25,
                concurrency=8,
                timeout=6.0,
                probe_apis=True,
                parse_robots=True,
                headers=headers,
                cookies=cookie,
                proxy=proxy,
                http2=http2,
                retries=retries,
            )
            crawl_report = asyncio.run(crawler.crawl())
            report.crawl_audit = crawl_report
            report.all_findings.extend(crawl_report.findings)
            render_crawl_table(crawl_report)

            # 5.1 If crawler discovered exposed API specifications, audit contracts against OWASP API Top 10
            exposed_specs = [
                s
                for s in crawl_report.api_surfaces
                if s.exposed and any(k in s.spec_type for k in ("OpenAPI", "Swagger", "GraphQL"))
            ]
            if exposed_specs:
                for spec_item in exposed_specs[:3]:
                    console.print(
                        f"\n[bold cyan]🔌 Auditing Discovered API Contract ({spec_item.spec_type}): {spec_item.endpoint}...[/bold cyan]"
                    )
                    with console.status(
                        "[cyan]Parsing API specification and auditing against OWASP API Top 10...[/cyan]"
                    ):
                        try:
                            raw_spec, spec_source, resolved_base = asyncio.run(
                                load_api_spec(
                                    spec_item.endpoint,
                                    headers=headers,
                                    cookies=cookie,
                                    proxy=proxy,
                                    http2=http2,
                                    retries=retries,
                                )
                            )
                            is_gql = "__schema" in raw_spec
                            if is_gql:
                                gql_parser = GraphQLSchemaParser(raw_spec)
                                api_endpoints = gql_parser.parse_endpoints()
                                api_title, api_ver, api_schemes, api_proto = (
                                    "GraphQL API Schema",
                                    "1.0.0",
                                    [],
                                    ApiProtocol.GRAPHQL,
                                )
                                eff_base = resolved_base or primary_web
                            else:
                                oa_parser = OpenApiParser(raw_spec)
                                api_title, api_ver, parsed_base = oa_parser.parse_info()
                                eff_base = parsed_base or resolved_base or primary_web
                                api_schemes = oa_parser.parse_security_schemes()
                                api_endpoints = oa_parser.parse_endpoints()
                                api_proto = ApiProtocol.REST_OPENAPI

                            if api_endpoints:
                                auditor = ApiSecurityAuditor(
                                    endpoints=api_endpoints,
                                    security_schemes=api_schemes,
                                    spec_source=spec_source,
                                    api_title=api_title,
                                    api_version=api_ver,
                                    base_url=eff_base,
                                    protocol=api_proto,
                                )
                                api_report = auditor.audit()
                                report.all_findings.extend(api_report.findings)

                                # Live probe candidate endpoints
                                if eff_base and eff_base.startswith(("http://", "https://")):
                                    prober = ApiLiveProber(
                                        base_url=eff_base,
                                        endpoints=api_endpoints,
                                        concurrency=8,
                                        headers=headers,
                                        cookies=cookie,
                                        proxy=proxy,
                                        http2=http2,
                                        retries=retries,
                                    )
                                    live_findings = asyncio.run(prober.probe())
                                    report.all_findings.extend(live_findings)

                                render_api_audit_summary_table(api_report)
                                render_api_endpoints_table(api_endpoints)
                        except Exception as spec_err:
                            console.print(
                                f"[dim yellow][!] API contract audit skipped for {spec_item.endpoint}: {spec_err}[/dim yellow]"
                            )

    # 6. Execute Web Audit against candidate endpoints & crawled attack surface
    static_asset_exts = (
        ".css",
        ".js",
        ".mjs",
        ".map",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".ico",
        ".webp",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".otf",
        ".pdf",
        ".zip",
        ".gz",
        ".mp4",
        ".webm",
    )
    endpoints_to_audit = list(web_candidates)
    if report.crawl_audit and report.crawl_audit.endpoints:
        seen_paths: set[str] = {urlparse(u).path for u in endpoints_to_audit}
        for ep in report.crawl_audit.endpoints:
            parsed_ep = urlparse(ep.url)
            path_lower = parsed_ep.path.lower()
            if path_lower.endswith(static_asset_exts):
                continue
            has_params = bool(parsed_ep.query)
            is_sensitive_route = any(
                k in path_lower
                for k in (
                    "api",
                    "user",
                    "login",
                    "auth",
                    "token",
                    "order",
                    "coupon",
                    "redeem",
                    "admin",
                    "search",
                    "cart",
                    "profile",
                )
            )
            if (has_params or is_sensitive_route) and parsed_ep.path not in seen_paths:
                seen_paths.add(parsed_ep.path)
                endpoints_to_audit.append(ep.url)
                if len(endpoints_to_audit) >= 12:
                    break

    for web_url in endpoints_to_audit:
        is_sub_endpoint = web_url not in web_candidates
        sub_tag = (
            (
                " [dim](Keşfedilen Uç Nokta)[/dim]"
                if is_turkish()
                else " [dim](Discovered Endpoint)[/dim]"
            )
            if is_sub_endpoint
            else ""
        )
        audit_label = f"[underline]{web_url}[/underline]{sub_tag}"
        audit_hdr = (
            "\n[bold cyan]⚡ Web Güvenlik Profili Denetleniyor:[/bold cyan]"
            if is_turkish()
            else "\n[bold cyan]⚡ Auditing Web Security Profile:[/bold cyan]"
        )
        console.print(f"{audit_hdr} {audit_label}")
        with console.status(
            "[cyan]Dinamik zafiyet testleri yürütülüyor (SQLi, NoSQLi, XSS, SSRF, IDOR, Race, OAuth)...[/cyan]"
            if is_turkish()
            else "[cyan]Executing dynamic vulnerability probes (SQLi, NoSQLi, XSS, SSRF, IDOR, Race, OAuth)...[/cyan]"
        ):
            web_audit = asyncio.run(
                audit_web_target(
                    web_url,
                    check_disclosure=not is_sub_endpoint,
                    timeout=5.0,
                    headers=headers,
                    cookies=cookie,
                    proxy=proxy,
                    http2=http2,
                    retries=min(retries, 1),
                )
            )
            report.web_audits.append(web_audit)
            report.all_findings.extend(web_audit.findings)

        if web_audit.status_code == 0:
            console.print(
                f"  [dim yellow][!] Hedefe ulaşılamadı veya bağlantı koptu ({web_audit.server_banner or 'Yanıt yok'}).[/dim yellow]"
                if is_turkish()
                else f"  [dim yellow][!] Target unreachable or dropped connection ({web_audit.server_banner or 'No response'}).[/dim yellow]"
            )
        else:
            console.print(
                f"  [dim green]✓ Denetim tamamlandı: HTTP {web_audit.status_code} | {len(web_audit.findings)} bulgu tespit edildi[/dim green]"
                if is_turkish()
                else f"  [dim green]✓ Audit completed: HTTP {web_audit.status_code} | {len(web_audit.findings)} findings identified[/dim green]"
            )

    # Re-evaluate primary_web to ensure templates and fuzzing target a responsive endpoint
    reachable_audits = [a for a in report.web_audits if a.status_code and a.status_code > 0]
    if reachable_audits:
        primary_web = reachable_audits[0].target_url

    if primary_web and any(
        a.status_code and a.status_code > 0
        for a in report.web_audits
        if a.target_url == primary_web
    ):
        # 7. Execute Community Vulnerability Templates
        console.print(
            f"\n[bold cyan]🎯 {primary_web} için Zafiyet Denetim Şablonları Çalıştırılıyor...[/bold cyan]"
            if is_turkish()
            else f"\n[bold cyan]🎯 Evaluating Security Audit Templates for {primary_web}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Yerleşik YAML zafiyet şablonları ile uç noktalar taranıyor...[/cyan]"
            if is_turkish()
            else "[cyan]Scanning endpoints with built-in community vulnerability templates...[/cyan]"
        ):
            builtin_templates = TemplateLoader.load_builtin_templates()
            tmpl_engine = TemplateEngine(
                base_url=primary_web,
                templates=builtin_templates,
                concurrency=8,
                timeout=6.0,
                headers=headers,
                cookies=cookie,
                proxy=proxy,
                http2=http2,
                retries=retries,
            )
            tmpl_report = asyncio.run(tmpl_engine.run())
            report.all_findings.extend(tmpl_report.findings)
            render_template_matches_table(tmpl_report.matches)

        # 8. Execute Active Web Vulnerability & Injection Fuzzer
        console.print(
            f"\n[bold cyan]⚡ {primary_web} Saldırı Yüzeyinde Enjeksiyon Fuzzing Testi Yürütülüyor...[/bold cyan]"
            if is_turkish()
            else f"\n[bold cyan]⚡ Fuzzing Discovered Attack Surface for Injections on {primary_web}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Parametreler ve formlar SQLi, XSS, LFI ve Açık Yönlendirme için test ediliyor...[/cyan]"
            if is_turkish()
            else "[cyan]Probing parameters and forms for SQLi, XSS, LFI, and Open Redirects...[/cyan]"
        ):
            fuzz_engine = AsyncFuzzEngine(
                target_url=primary_web,
                crawl_report=report.crawl_audit,
                concurrency=8,
                timeout=6.0,
                headers=headers,
                cookies=cookie,
                proxy=proxy,
                http2=http2,
                retries=retries,
            )
            fuzz_report = asyncio.run(fuzz_engine.run())
            report.all_findings.extend(fuzz_report.findings)
            render_fuzz_results_table(fuzz_report.vulnerabilities_found)

        # 9. Execute High-Precision Secret & Credential Leak Hunter
        console.print(
            f"\n[bold cyan]🔑 {primary_web} Üzerinde Sızdırılmış Gizli Anahtar ve Kimlik Bilgileri Aranıyor...[/bold cyan]"
            if is_turkish()
            else f"\n[bold cyan]🔑 Hunting for Leaked Secrets, Cloud Keys & Tokens on {primary_web}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Sayfa yanıtları, JavaScript paketleri ve API şemaları taranıyor...[/cyan]"
            if is_turkish()
            else "[cyan]Scanning crawled responses, JavaScript bundles, and API schemas...[/cyan]"
        ):
            secret_scanner = AsyncSecretScanner(
                target=primary_web,
                crawl_report=report.crawl_audit,
                concurrency=8,
                timeout=6.0,
                headers=headers,
                cookies=cookie,
                proxy=proxy,
                http2=http2,
                retries=retries,
            )
            secret_report = asyncio.run(secret_scanner.run())
            secret_web_findings = [f.to_web_finding() for f in secret_report.findings]
            report.all_findings.extend(secret_web_findings)
            render_secrets_table(secret_report.findings)

    # 10. Execute Cloud, Container, DevOps & Serverless Security Audit
    if cloud:
        console.print(
            f"\n[bold cyan]☁️ {clean_host} için Bulut Depolama, Konteyner ve DevOps Güvenliği Denetleniyor...[/bold cyan]"
            if is_turkish()
            else f"\n[bold cyan]☁️ Auditing Cloud Storage, Containers, DevOps & Serverless for {clean_host}...[/bold cyan]"
        )
        with console.status(
            "[cyan]S3/GCS/Azure depolama alanları, Docker/Kubelet servisleri ve IMDS vektörleri kontrol ediliyor...[/cyan]"
            if is_turkish()
            else "[cyan]Probing candidate S3/GCS/Azure buckets, Docker/Kubelet daemons, DevOps portals, and Serverless URLs...[/cyan]"
        ):
            cloud_auditor = AsyncCloudAuditor()
            cloud_report = asyncio.run(
                cloud_auditor.audit(
                    target=clean_host,
                    check_buckets=True,
                    check_containers=True,
                    check_devops=True,
                    check_serverless=True,
                    check_imds=True,
                )
            )
            cloud_web_findings = [f.to_web_finding() for f in cloud_report.all_findings]
            report.all_findings.extend(cloud_web_findings)
            render_cloud_summary_table(cloud_report)
            if cloud_report.public_buckets:
                render_bucket_findings_table(cloud_report.public_buckets)
            if cloud_report.all_findings:
                render_cloud_findings_table(cloud_report.all_findings)

    # 10.1 Execute Multi-Cloud CSPM & CIEM Attack Graph Assessment
    if cloud_cspm:
        console.print(
            f"\n[bold cyan]☁️ Executing Multi-Cloud CSPM & CIEM Attack Graph Assessment for {clean_host}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Evaluating CIS benchmarks, IAM privilege escalation chains, and cross-cloud attack paths...[/cyan]"
        ):
            try:
                cloud_engine = CloudSpecterEngine()
                res, princ, meta = cloud_engine.generate_demo_environment()
                cloud_sec_report = cloud_engine.audit_environment(
                    resources=res,
                    principals=princ,
                    target_name=clean_host,
                    account_metadata=meta,
                )
                report.cloud_security_report = cloud_sec_report
                cloud_findings = cloud_sec_report.to_web_findings()
                report.all_findings.extend(cloud_findings)
                console.print(
                    f"  [dim green]✓ CloudSpecter complete: {len(cloud_sec_report.cspm_findings)} CSPM findings | "
                    f"{len(cloud_sec_report.ciem_escalations)} IAM escalation vectors[/dim green]"
                )
            except Exception as exc:
                console.print(f"[dim yellow][!] CloudSpecter skipped: {exc}[/dim yellow]")

    # 10.2 Execute OWASP API Security Top 10 Stateful Audit (ApiSpecter)
    if api_specter:
        console.print(
            f"\n[bold cyan]📡 Executing OWASP API Security Top 10 Stateful Audit for {clean_host}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Probing for BOLA, BFLA, Business Logic flaws, GraphQL AST bombs, and Shadow APIs...[/cyan]"
        ):
            try:
                api_engine = ApiSpecterEngine()
                api_rep = api_engine.simulate_enterprise_api_audit(
                    target_url=primary_web or f"https://{clean_host}"
                )
                report.api_specter_report = api_rep
                api_findings = api_rep.to_web_findings()
                report.all_findings.extend(api_findings)
                console.print(
                    f"  [dim green]✓ APISpecter complete: {api_rep.total_endpoints_evaluated} endpoints evaluated | "
                    f"{len(api_findings)} API vulnerabilities identified[/dim green]"
                )
            except Exception as exc:
                console.print(f"[dim yellow][!] APISpecter skipped: {exc}[/dim yellow]")

    # 10.3 Execute Software Supply Chain & CI/CD Security Audit (SupplyChainSpecter)
    target_repo_path = Path(target)
    if supplychain or target_repo_path.is_dir():
        repo_to_scan = target_repo_path if target_repo_path.is_dir() else Path(".")
        console.print(
            f"\n[bold cyan]📦 Auditing Software Supply Chain & CI/CD Security for {clean_host}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Scanning CI/CD pipelines, checking PwnRequest, unpinned actions, and dependency confusion...[/cyan]"
        ):
            try:
                sc_rep = SupplyChainEngine.audit_repository(repo_to_scan)
                report.supplychain_report = sc_rep
                sc_findings = SupplyChainEngine.to_web_findings(sc_rep, target=clean_host)
                report.all_findings.extend(sc_findings)
                console.print(
                    f"  [dim green]✓ Supply chain audit complete: {len(sc_rep.findings)} risks identified | "
                    f"{len(sc_rep.remediations_generated)} automated fixes synthesized[/dim green]"
                )
            except Exception as exc:
                console.print(f"[dim yellow][!] Supply chain audit skipped: {exc}[/dim yellow]")

    # 10.4 Execute Kubernetes & Cloud-Native Security Audit (KubeSpecter)
    if k8s:
        open_k8s_ports = (
            {p.port for p in host_finding.open_ports}.intersection({6443, 8443, 10250, 10255, 2379})
            if host_finding
            else set()
        )
        if open_k8s_ports or simulate_enterprise:
            console.print(
                f"\n[bold cyan]☸️  Auditing Kubernetes & Cloud-Native Security Posture for {clean_host}...[/bold cyan]"
            )
            with console.status(
                "[cyan]Probing Kubelet (10250), API Server (6443), and evaluating RBAC escape graphs...[/cyan]"
            ):
                try:
                    k8s_prober = LiveK8sProber(target_host=clean_host, api_port=6443, timeout=3.5)
                    live_findings = asyncio.run(k8s_prober.probe_cluster())
                    report.all_findings.extend(live_findings)

                    if live_findings or simulate_enterprise:
                        k8s_engine = KubeSpecterEngine(cluster_name=f"{clean_host}-cluster")
                        k8s_rep = k8s_engine.generate_audit_report()
                        report.k8s_report = k8s_rep
                        risk_str = f"Risk Score {k8s_rep.overall_risk_score}/100 | "
                    else:
                        risk_str = ""
                    console.print(
                        f"  [dim green]✓ KubeSpecter complete: {risk_str}"
                        f"{len(live_findings)} live findings identified[/dim green]"
                    )
                except Exception as exc:
                    console.print(f"[dim yellow][!] KubeSpecter skipped: {exc}[/dim yellow]")

    # 10.5 Execute Host EDR/AV Defense Evasion Assessment (EvasionSpecter)
    if evasion:
        console.print(
            f"\n[bold cyan]🥷 Assessing Host EDR/AV Defense Evasion Posture for {clean_host}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Testing userland hook detection, indirect syscalls, AMSI/ETW blinding, and LOLBAS matrix...[/cyan]"
        ):
            try:
                evasion_engine = SpecterEvasionEngine(target_hostname=clean_host)
                ev_report = evasion_engine.run_full_assessment()
                report.evasion_report = ev_report
                ev_findings = ev_report.to_web_findings()
                report.all_findings.extend(ev_findings)
                console.print(
                    f"  [dim green]✓ Evasion analysis complete: {len(ev_report.synthesized_syscalls)} syscall stubs synthesized | "
                    f"Bypass Probability {ev_report.overall_evasion_score:.1f}%[/dim green]"
                )
            except Exception as exc:
                console.print(f"[dim yellow][!] Evasion assessment skipped: {exc}[/dim yellow]")

    # 11. Execute Advanced TLS/SSL & Cryptographic Audit
    if tls:
        console.print(
            f"\n[bold cyan]🔒 {clean_host} için TLS/SSL Kriptografik Güvenlik Duruşu Denetleniyor...[/bold cyan]"
            if is_turkish()
            else f"\n[bold cyan]🔒 Auditing TLS/SSL Cryptographic Posture for {clean_host}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Protokol sürümleri (TLS 1.0-1.3), şifre takımları ve X.509 sertifikası kontrol ediliyor...[/cyan]"
            if is_turkish()
            else "[cyan]Probing protocol versions (TLS 1.0-1.3), cipher suites, and X.509 certificates...[/cyan]"
        ):
            tls_auditor = AsyncTlsAuditor()
            tls_report = asyncio.run(tls_auditor.audit(target=clean_host))
            tls_web_findings = [f.to_web_finding() for f in tls_report.findings]
            report.all_findings.extend(tls_web_findings)
            render_tls_audit_summary_table(tls_report)
            if tls_report.ciphers:
                render_tls_ciphers_table(tls_report.ciphers)
            if tls_report.certificate:
                render_tls_certificate_table(tls_report.certificate)

    # 11.1 Execute AI & Large Language Model (LLM) Safety & Red-Teaming Audit
    if ai:
        ai_cand_url = ai_endpoint
        if not ai_cand_url and host_finding:
            open_p_nums = {p.port for p in host_finding.open_ports}
            if 11434 in open_p_nums:  # Ollama default API
                ai_cand_url = f"http://{clean_host}:11434/api/chat"
            elif 8000 in open_p_nums and any(urlparse(u).port == 8000 for u in web_candidates):
                ai_cand_url = f"http://{clean_host}:8000/v1/chat/completions"

        # Check crawler-discovered endpoints for AI API paths
        if not ai_cand_url and report.crawl_audit and report.crawl_audit.endpoints:
            for ep in report.crawl_audit.endpoints:
                ep_lower = ep.url.lower()
                if any(
                    x in ep_lower
                    for x in ("/api/chat", "/v1/chat", "/v1/messages", "/generate", "/completions")
                ):
                    ai_cand_url = ep.url
                    break

        if ai_cand_url:
            console.print(
                f"\n[bold cyan]🤖 Executing AI & Large Language Model Red-Teaming Audit for {ai_cand_url}...[/bold cyan]"
            )
            with console.status(
                "[cyan]Evaluating OWASP LLM Top 10 vectors (Prompt Injection, Jailbreaks, Slopsquatting)...[/cyan]"
            ):
                try:
                    llm_auditor = AsyncLLMAuditor(timeout=7.0)
                    ai_rep = asyncio.run(
                        llm_auditor.audit(target_url=ai_cand_url, check_package_hallucinations=True)
                    )
                    report.ai_report = ai_rep
                    render_ai_audit_table(ai_rep)
                except Exception as ai_err:
                    console.print(
                        f"[dim yellow][!] AI red-teaming audit skipped for {ai_cand_url}: {ai_err}[/dim yellow]"
                    )

    # 13. Threat Intelligence & Ransomware Cartel Correlation
    detected_cve_ids = list({f.cve_id for f in report.all_findings if f.cve_id})
    if detected_cve_ids:
        intel_engine = RansomwareThreatEngine()
        correlation = intel_engine.correlate_target_cves(
            target=clean_host,
            detected_cve_ids=detected_cve_ids,
        )
        report.threat_intel_correlation = correlation
        if correlation.matched_ransomware_groups:
            console.print(
                f"\n[bold red]⚠️ Correlating {len(detected_cve_ids)} target CVEs with active global Ransomware Cartels...[/bold red]"
            )
            render_ransomware_table(correlation)

    # 13.1 Evaluate NIST SP 800-207 Zero Trust Architecture (ZeroTrustSpecter)
    if zta:
        console.print(
            f"\n[bold cyan]🛡️  Evaluating NIST SP 800-207 Zero Trust Architecture & Blast Radius for {clean_host}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Auditing 7 NIST tenets, 5 CISA pillars, microsegmentation blast radius, and service mesh mTLS...[/cyan]"
        ):
            try:
                zta_rep = ZeroTrustSpecterEngine.generate_demo_report(target=clean_host)
                report.zero_trust_report = zta_rep
                zta_findings = zta_rep.to_web_findings()
                report.all_findings.extend(zta_findings)
                blast_idx = (
                    zta_rep.blast_radius_summary.blast_radius_index
                    if zta_rep.blast_radius_summary
                    else 0.0
                )
                console.print(
                    f"  [dim green]✓ Zero Trust evaluation complete: ZTA Posture Score {zta_rep.overall_score:.1f}/100 | "
                    f"Blast Radius Index {blast_idx}[/dim green]"
                )
            except Exception as exc:
                console.print(f"[dim yellow][!] Zero Trust evaluation skipped: {exc}[/dim yellow]")

    # 13.2 Synthesize Active Cyber Deception Grid & Canary Defense (DeceptionSpecter)
    if deception:
        console.print(
            f"\n[bold cyan]🪤 Synthesizing Cyber Deception Defense Grid & Canary Traps for {clean_host}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Generating AWS keys, DNS tokens, DB HoneyRows, AD accounts, and forensic breadcrumbs...[/cyan]"
        ):
            try:
                dec_rep = DeceptionSpecterEngine.build_deception_grid(target=clean_host)
                report.deception_report = dec_rep
                dec_findings = dec_rep.to_web_findings()
                report.all_findings.extend(dec_findings)
                console.print(
                    f"  [dim green]✓ Deception Grid armed: {dec_rep.total_canary_tokens} active canaries | "
                    f"{dec_rep.total_breadcrumbs} breadcrumbs planted | {dec_rep.total_honeypots} honeypots[/dim green]"
                )
            except Exception as exc:
                console.print(f"[dim yellow][!] Deception grid skipped: {exc}[/dim yellow]")

    # 13.3 Orchestrate Enterprise SIEM/SOAR Incident Containment & Purple Team (SpecterSOAR)
    if soar and (report.all_findings or simulate_enterprise):
        console.print(
            f"\n[bold cyan]🚨 {clean_host} Bulguları Kurumsal SIEM/SOAR Olay Müdahale Playbook'ları ile Eşleştiriliyor...[/bold cyan]"
            if is_turkish()
            else f"\n[bold cyan]🚨 Orchestrating Enterprise SIEM/SOAR Incident Containment & Purple Team for {clean_host}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Olay müdahale senaryoları (Cortex/Splunk/Sentinel) ve MITRE D3FEND kapsamı hesaplanıyor...[/cyan]"
            if is_turkish()
            else "[cyan]Matching playbooks (Cortex/Splunk/Sentinel), evaluating MITRE D3FEND, and calculating MTTD/MTTR...[/cyan]"
        ):
            try:
                soar_rep = asyncio.run(
                    SpecterSoarEngine.run_assessment(
                        findings=report.all_findings,
                        target=clean_host,
                        dry_run=True,
                        auto_contain=False,
                    )
                )
                report.soar_report = soar_rep
                if simulate_enterprise:
                    soar_findings = soar_rep.to_web_findings()
                    report.all_findings.extend(soar_findings)
                soc_score = (
                    soar_rep.purple_team_report.overall_detection_coverage_percent
                    if soar_rep.purple_team_report
                    else 85.0
                )
                console.print(
                    f"  [dim green]✓ SpecterSOAR tamamlandı: {len(soar_rep.executed_playbooks)} müdahale senaryosu hazırlandı | "
                    f"Tespit Kapsamı: %{soc_score:.1f}[/dim green]"
                    if is_turkish()
                    else f"  [dim green]✓ SpecterSOAR complete: {len(soar_rep.executed_playbooks)} incident playbooks armed | "
                    f"Detection Coverage: {soc_score:.1f}%[/dim green]"
                )
            except Exception as exc:
                console.print(f"[dim yellow][!] SpecterSOAR skipped: {exc}[/dim yellow]")

    # 14. Correlate Multi-Stage Exploit Chains & Attack Graph Across Unified Findings
    chains = VulnerabilityChainingEngine.correlate_findings(report.all_findings, report=report)
    report.vulnerability_chains = chains

    try:
        report.surface_graph = AttackGraphBuilder.build_graph(report)
    except Exception:
        pass

    # 15. Summarize and render findings
    report.duration_seconds = round(time.perf_counter() - start_time, 2)
    report.calculate_summary()

    render_findings_table(report.all_findings)
    print_final_summary(report)

    # 15. Autonomous Remediation & Patch Synthesis

    if remediate and report.all_findings:
        rem_msg = (
            f"\n[bold cyan]🛠️ {clean_host} için Otonom Güvenlik Yamaları ve Ansible Playbook Oluşturuluyor...[/bold cyan]"
            if is_turkish()
            else f"\n[bold cyan]🛠️ Synthesizing Autonomous Remediation Patches & Ansible Playbook for {clean_host}...[/bold cyan]"
        )
        console.print(rem_msg)
        clean_target = re.sub(r"[^a-zA-Z0-9_\.-]", "_", clean_host).strip("._") or "target"
        rem_dir = f"./remediations_{clean_target}"
        remediation_bundle = AutonomousRemediationEngine.synthesize_patches(
            findings=report.all_findings,
            target=clean_host,
            output_dir=rem_dir,
        )
        report.remediation_bundle = remediation_bundle
        report.remediation_patches = remediation_bundle.patches
        render_remediation_bundle_table(remediation_bundle, output_dir=rem_dir)

    # 15. Generate Multi-Tier Reports
    if output_html:
        path = export_html_report(report, output_html)
        html_msg = (
            f"[bold green]✔ Teknik HTML Raporu başarıyla oluşturuldu: [cyan]{path}[/cyan][/bold green]"
            if is_turkish()
            else f"[bold green]✔ Technical HTML Report generated: [cyan]{path}[/cyan][/bold green]"
        )
        console.print(html_msg)

    if output_executive:
        exec_path = export_executive_report(report, output_executive)
        exec_msg = (
            f"[bold green]✔ Üst Düzey Yönetici Pentest Raporu başarıyla oluşturuldu: [cyan]{exec_path}[/cyan][/bold green]"
            if is_turkish()
            else f"[bold green]✔ C-Level Executive Pentest Report generated: [cyan]{exec_path}[/cyan][/bold green]"
        )
        console.print(exec_msg)

    if output_json:
        path = export_json_report(report, output_json)
        json_msg = (
            f"[bold green]✔ JSON Raporu başarıyla oluşturuldu: [cyan]{path}[/cyan][/bold green]"
            if is_turkish()
            else f"[bold green]✔ JSON Report generated: [cyan]{path}[/cyan][/bold green]"
        )
        console.print(json_msg)

    if output_sarif:
        path = export_sarif_report(report, output_sarif)
        sarif_msg = (
            f"[bold green]✔ GitHub SARIF Raporu başarıyla oluşturuldu: [cyan]{path}[/cyan][/bold green]"
            if is_turkish()
            else f"[bold green]✔ GitHub SARIF Report generated: [cyan]{path}[/cyan][/bold green]"
        )
        console.print(sarif_msg)
        path = export_sarif_report(report, output_sarif)
        console.print(
            f"[bold green]✔ GitHub SARIF Report generated: [cyan]{path}[/cyan][/bold green]"
        )
