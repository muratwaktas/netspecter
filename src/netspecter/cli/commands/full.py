"""
NetSpecter CLI Command: full.
Unified end-to-end security pipeline: Host Discovery -> Port Scan -> Banner Grabbing -> Web OWASP Audit -> Multi-Format Reporting.
"""

from __future__ import annotations

import asyncio
import re
import socket
import time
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

from netspecter.api import (
    ApiLiveProber,
    ApiProtocol,
    ApiSecurityAuditor,
    GraphQLSchemaParser,
    OpenApiParser,
    load_api_spec,
)
from netspecter.cli.ui import (
    console,
    print_banner,
    print_final_summary,
    print_target_header,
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
    render_ports_table,
    render_ransomware_table,
    render_remediation_bundle_table,
    render_secrets_table,
    render_takeover_findings_table,
    render_template_matches_table,
    render_tls_audit_summary_table,
    render_tls_certificate_table,
    render_tls_ciphers_table,
    render_waf_table,
)
from netspecter.intel.ransomware import RansomwareThreatEngine

from netspecter.cloud.engine import AsyncCloudAuditor
from netspecter.core.models import NetSpecterReport
from netspecter.crawler.engine import AsyncCrawlerEngine
from netspecter.crypto.engine import AsyncTlsAuditor
from netspecter.dns.engine import audit_dns_target
from netspecter.exploit.chaining import VulnerabilityChainingEngine
from netspecter.fuzzer.engine import AsyncFuzzEngine
from netspecter.remediation.engine import AutonomousRemediationEngine
from netspecter.reporting.executive import export_executive_report
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report
from netspecter.scanner.port_scanner import parse_port_range, scan_host_ports
from netspecter.scanner.probes.vuln_correlator import correlate_service_cves
from netspecter.secrets.engine import AsyncSecretScanner
from netspecter.surface.asn import AsnLookupEngine
from netspecter.surface.graph import AttackGraphBuilder
from netspecter.surface.takeover import SubdomainTakeoverDetector
from netspecter.templates.loader import TemplateLoader
from netspecter.templates.runner import TemplateEngine
from netspecter.waf.engine import audit_waf_target
from netspecter.web.engine import audit_web_target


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
    remediate: Annotated[
        bool,
        typer.Option(
            "--remediate/--no-remediate",
            help="Autonomously synthesize machine-executable remediation patches and Ansible playbook",
        ),
    ] = True,
) -> None:
    """Executes an end-to-end security assessment across network ports and web endpoints."""
    print_banner()
    print_target_header(target, "Comprehensive Security Audit")

    start_time = time.perf_counter()
    report = NetSpecterReport(target=target, scan_type="comprehensive")

    # 1. Normalize and resolve target host
    parsed_target = urlparse(target if "://" in target else f"//{target}")
    clean_host = parsed_target.hostname or target.split("/")[0].split(":")[0]

    try:
        target_ip = socket.gethostbyname(clean_host)
    except Exception as e:
        console.print(f"[bold red]✘ Target resolution failed for '{clean_host}': {e}[/bold red]")
        raise typer.Exit(code=1) from e

    # 1. DNS Intelligence (if target is a hostname)
    is_domain = not clean_host.replace(".", "").isdigit()
    if is_domain:
        console.print(
            f"[bold cyan]🔍 Executing DNS Reconnaissance & Mail Security Audit for {clean_host}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Querying DNS records, checking SPF/DMARC, and discovering subdomains...[/cyan]"
        ):
            dns_report, dns_findings = asyncio.run(
                audit_dns_target(
                    clean_host, enumerate_subdomains=True, check_zone_transfer=True, timeout=3.5
                )
            )
            report.dns_audit = dns_report
            report.all_findings.extend(dns_findings)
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
        task = progress.add_task(f"Auditing ports on {target_ip}...", total=len(port_list))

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
            f"\n[bold cyan]🛡️ Fingerprinting WAF & Perimeter Shields for {primary_web}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Analyzing headers, cookies, and challenge response triggers...[/cyan]"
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
            render_waf_table(waf_report)

        # 5. Attack Surface Crawl & Endpoint Discovery
        console.print(
            f"\n[bold cyan]🕸️ Crawling Web Attack Surface & Mapping Forms for {primary_web}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Crawling links, mapping forms, and discovering Swagger/GraphQL APIs...[/cyan]"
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
    endpoints_to_audit = list(web_candidates)
    if report.crawl_audit and report.crawl_audit.endpoints:
        seen_paths: set[str] = {urlparse(u).path for u in endpoints_to_audit}
        for ep in report.crawl_audit.endpoints:
            parsed_ep = urlparse(ep.url)
            has_params = bool(parsed_ep.query)
            is_sensitive_route = any(
                k in parsed_ep.path.lower()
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
        audit_label = f"[underline]{web_url}[/underline]" + (
            " [dim](Discovered Endpoint)[/dim]" if is_sub_endpoint else ""
        )
        console.print(f"\n[bold cyan]⚡ Auditing Web Security Profile:[/bold cyan] {audit_label}")
        with console.status(
            "[cyan]Executing dynamic vulnerability probes (SQLi, NoSQLi, XSS, SSRF, IDOR, Race, OAuth)...[/cyan]"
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
                f"  [dim yellow][!] Target unreachable or dropped connection ({web_audit.server_banner or 'No response'}).[/dim yellow]"
            )
        else:
            console.print(
                f"  [dim green]✓ Audit completed: HTTP {web_audit.status_code} | {len(web_audit.findings)} findings identified[/dim green]"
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
            f"\n[bold cyan]🎯 Evaluating Security Audit Templates for {primary_web}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Scanning endpoints with built-in community vulnerability templates...[/cyan]"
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
            f"\n[bold cyan]⚡ Fuzzing Discovered Attack Surface for Injections on {primary_web}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Probing parameters and forms for SQLi, XSS, LFI, and Open Redirects...[/cyan]"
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
            f"\n[bold cyan]🔑 Hunting for Leaked Secrets, Cloud Keys & Tokens on {primary_web}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Scanning crawled responses, JavaScript bundles, and API schemas...[/cyan]"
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
            f"\n[bold cyan]☁️ Auditing Cloud Storage, Containers, DevOps & Serverless for {clean_host}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Probing candidate S3/GCS/Azure buckets, Docker/Kubelet daemons, DevOps portals, and Serverless URLs...[/cyan]"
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

    # 11. Execute Advanced TLS/SSL & Cryptographic Audit
    if tls:
        console.print(
            f"\n[bold cyan]🔒 Auditing TLS/SSL Cryptographic Posture for {clean_host}...[/bold cyan]"
        )
        with console.status(
            "[cyan]Probing protocol versions (TLS 1.0-1.3), cipher suites, and X.509 certificates...[/cyan]"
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

    # 12. Correlate Multi-Stage Exploit Chains & Attack Graph
    chains = VulnerabilityChainingEngine.correlate_findings(report.all_findings, report=report)
    report.vulnerability_chains = chains

    try:
        report.surface_graph = AttackGraphBuilder.build_graph(report)
    except Exception:
        pass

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

    # 14. Summarize and render findings
    report.duration_seconds = round(time.perf_counter() - start_time, 2)
    report.calculate_summary()

    render_findings_table(report.all_findings)
    print_final_summary(report)

    # 15. Autonomous Remediation & Patch Synthesis

    if remediate and report.all_findings:
        console.print(
            f"\n[bold cyan]🛠️ Synthesizing Autonomous Remediation Patches & Ansible Playbook for {clean_host}...[/bold cyan]"
        )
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
        console.print(
            f"[bold green]✔ Technical HTML Report generated: [cyan]{path}[/cyan][/bold green]"
        )

    if output_executive:
        exec_path = export_executive_report(report, output_executive)
        console.print(
            f"[bold green]✔ C-Level Executive Pentest Report generated: [cyan]{exec_path}[/cyan][/bold green]"
        )

    if output_json:
        path = export_json_report(report, output_json)
        console.print(f"[bold green]✔ JSON Report generated: [cyan]{path}[/cyan][/bold green]")

    if output_sarif:
        path = export_sarif_report(report, output_sarif)
        console.print(
            f"[bold green]✔ GitHub SARIF Report generated: [cyan]{path}[/cyan][/bold green]"
        )
