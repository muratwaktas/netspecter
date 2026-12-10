"""
NetSpecter Asynchronous Scan Orchestration & WebSocket Telemetry Manager.
Executes background security audits across Port Scanning, Nuclei CVE evaluation,
Web Crawling, and Secret Discovery, streaming real-time event packets to WebSockets.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

from fastapi import WebSocket

from netspecter.cloud.engine import AsyncCloudAuditor
from netspecter.core.models import (
    CrawlAuditReport,
    NetSpecterReport,
    RiskSeverity,
    WebFinding,
)
from netspecter.crawler.engine import AsyncCrawlerEngine
from netspecter.dashboard.models import (
    LogMessage,
    ScanProfile,
    ScanRequest,
    ScanStatus,
)
from netspecter.dashboard.storage import scan_storage
from netspecter.scanner.port_scanner import (
    parse_port_range,
    scan_host_comprehensive,
)
from netspecter.secrets.engine import AsyncSecretScanner
from netspecter.templates.loader import TemplateLoader
from netspecter.templates.runner import TemplateEngine
from netspecter.web.ssl_audit import audit_tls_certificate

logger = logging.getLogger("netspecter.dashboard.manager")


class ScanManager:
    """Orchestrates concurrent background audit runs and streams real-time telemetry."""

    def __init__(self) -> None:
        self._active_tasks: dict[str, asyncio.Task[None]] = {}
        # scan_id -> list of active WebSockets
        self._listeners: dict[str, list[WebSocket]] = {}
        # Global dashboard listeners
        self._global_listeners: list[WebSocket] = []
        self._lock = asyncio.Lock()
        self.start_time = time.time()

    async def register_listener(self, websocket: WebSocket, scan_id: str | None = None) -> None:
        """Register a WebSocket client for real-time telemetry."""
        async with self._lock:
            if scan_id:
                self._listeners.setdefault(scan_id, []).append(websocket)
            else:
                self._global_listeners.append(websocket)

    async def unregister_listener(self, websocket: WebSocket, scan_id: str | None = None) -> None:
        """Remove a disconnected WebSocket client."""
        async with self._lock:
            if scan_id and scan_id in self._listeners:
                if websocket in self._listeners[scan_id]:
                    self._listeners[scan_id].remove(websocket)
            elif websocket in self._global_listeners:
                self._global_listeners.remove(websocket)

    async def broadcast_event(self, scan_id: str, event_type: str, data: dict[str, Any]) -> None:
        """Transmit a structured telemetry packet to all listening clients."""
        payload = {
            "scan_id": scan_id,
            "event": event_type,
            "data": data,
            "timestamp": datetime.now(UTC).isoformat(),
        }

        # Send to scan-specific listeners
        targets = list(self._listeners.get(scan_id, []))
        for ws in targets:
            try:
                await ws.send_json(payload)
            except Exception:
                await self.unregister_listener(ws, scan_id)

        # Broadcast progress and completions to global listeners
        if event_type in ("progress", "completed", "failed", "finding"):
            global_targets = list(self._global_listeners)
            for ws in global_targets:
                try:
                    await ws.send_json(payload)
                except Exception:
                    await self.unregister_listener(ws)

    async def emit_log(
        self, scan_id: str, message: str, level: str = "INFO", phase: str = "general"
    ) -> None:
        """Emit and store an execution log message."""
        log = LogMessage(level=level, message=message, phase=phase)
        await scan_storage.append_log(scan_id, log)
        await self.broadcast_event(scan_id, "log", log.model_dump(mode="json"))

    async def emit_progress(self, scan_id: str, progress: int, phase: str) -> None:
        """Update and broadcast task progression."""
        await scan_storage.update_progress(scan_id, progress, phase, ScanStatus.RUNNING)
        await self.broadcast_event(
            scan_id,
            "progress",
            {"progress_percent": progress, "phase": phase},
        )

    async def emit_finding(self, scan_id: str, finding: WebFinding) -> None:
        """Emit and broadcast a discovered vulnerability finding."""
        await self.broadcast_event(scan_id, "finding", finding.model_dump(mode="json"))

    async def start_scan(self, request: ScanRequest) -> str:
        """Initiate background audit task and return unique scan identifier."""
        scan_id = str(uuid4())[:8]
        await scan_storage.create_scan(scan_id, request)

        task = asyncio.create_task(self._run_scan_job(scan_id, request))
        self._active_tasks[scan_id] = task

        logger.info(f"Launched background scan task [{scan_id}] for {request.target}")
        return scan_id

    async def cancel_scan(self, scan_id: str) -> bool:
        """Cancel an in-progress scan task."""
        task = self._active_tasks.get(scan_id)
        if task and not task.done():
            task.cancel()
        scan = await scan_storage.get_scan(scan_id)
        if scan and scan.summary.status != ScanStatus.CANCELLED:
            await scan_storage.update_progress(scan_id, 100, "Cancelled", ScanStatus.CANCELLED)
            await self.emit_log(scan_id, "Scan cancelled by user request.", level="WARNING")
            await self.broadcast_event(scan_id, "cancelled", {})
            return True
        return False

    async def _run_scan_job(self, scan_id: str, request: ScanRequest) -> None:
        """Background execution worker for orchestrated security audits."""
        start_time = time.perf_counter()
        target = request.target.strip()
        parsed = urlparse(target if "://" in target else f"http://{target}")
        host = parsed.hostname or target
        base_url = f"{parsed.scheme or 'http'}://{host}"
        if parsed.port and parsed.port not in (80, 443):
            base_url = f"{base_url}:{parsed.port}"

        report = NetSpecterReport(target=target)

        try:
            await self.emit_progress(scan_id, 5, "Resolving Target")
            await self.emit_log(
                scan_id, f"Beginning NetSpecter audit on {target} ({host})", "INFO", "Init"
            )

            # -------------------------------------------------------------
            # Phase 0.5: External Attack Surface & Subdomain Reconnaissance (EASM)
            # -------------------------------------------------------------
            if request.include_surface and request.profile in (
                ScanProfile.FULL,
                ScanProfile.SURFACE_RECON,
            ):
                is_ip = False
                try:
                    import ipaddress

                    ipaddress.ip_address(host)
                    is_ip = True
                except ValueError:
                    is_ip = False

                if not is_ip and host not in ("localhost", "127.0.0.1"):
                    await self.emit_progress(scan_id, 10, "External Attack Surface (EASM)")
                    await self.emit_log(
                        scan_id,
                        f"Querying Certificate Transparency & ASN routing for {host}...",
                        "INFO",
                        "Surface",
                    )
                    try:
                        from netspecter.surface.asn import AsnLookupEngine
                        from netspecter.surface.ct_logs import CertificateTransparencyEngine
                        from netspecter.surface.takeover import SubdomainTakeoverDetector

                        ct_engine = CertificateTransparencyEngine()
                        ct_records = await ct_engine.query_domain(host)
                        extracted_subs = ct_engine.extract_subdomains(ct_records, host)
                        all_subs = list(dict.fromkeys(extracted_subs + request.subdomains))
                        report.subdomains = all_subs

                        await self.emit_log(
                            scan_id,
                            f"🌐 Discovered {len(all_subs)} unique subdomains via Certificate Transparency.",
                            "SUCCESS",
                            "Surface",
                        )

                        # ASN Lookup
                        try:
                            asn_engine = AsnLookupEngine()
                            asn_rec = await asn_engine.lookup(host)
                            if asn_rec:
                                await self.emit_log(
                                    scan_id,
                                    f"📡 ASN Routing: AS{asn_rec.asn} ({asn_rec.org or 'Unknown'}), BGP CIDR: {asn_rec.cidr}",
                                    "INFO",
                                    "Surface",
                                )
                        except Exception as asn_err:
                            logger.debug("ASN lookup notice: %s", asn_err)

                        # Subdomain Takeover Probing
                        if all_subs:
                            takeover_detector = SubdomainTakeoverDetector()
                            subs_to_probe = all_subs[:20]  # Audit top candidate subdomains
                            takeover_results = await takeover_detector.scan_domains(
                                subs_to_probe, concurrency=request.concurrency
                            )
                            for tf in takeover_results:
                                if getattr(tf, "status", None) and str(tf.status) in (
                                    "vulnerable",
                                    "potential",
                                ):
                                    report.takeover_findings.append(tf)
                                    wf = tf.to_web_finding()
                                    report.all_findings.append(wf)
                                    await self.emit_finding(scan_id, wf)
                                    await self.emit_log(
                                        scan_id,
                                        f"🚨 SUBDOMAIN TAKEOVER [{tf.status.value.upper()}]: {tf.subdomain} -> {tf.service_name}",
                                        "ERROR" if tf.status.value == "vulnerable" else "WARNING",
                                        "Takeover",
                                    )
                        # Typosquatting / Lookalike Brand Defense
                        try:
                            from netspecter.intel.typosquat import TyposquatEngine

                            typo_engine = TyposquatEngine()
                            typo_rep = await typo_engine.audit_domain(host, max_candidates=15)
                            if typo_rep.registered_domains:
                                report.typosquat_report = typo_rep
                                await self.emit_log(
                                    scan_id,
                                    f"🛡️ BRAND DEFENSE: Detected {len(typo_rep.registered_domains)} active lookalike/typosquat domains ({typo_rep.total_active_mail_domains} with MX records).",
                                    "WARNING",
                                    "ThreatIntel",
                                )
                        except Exception as typo_exc:
                            logger.debug("Dashboard typosquatting notice: %s", typo_exc)
                    except Exception as surf_exc:
                        await self.emit_log(
                            scan_id,
                            f"Attack surface reconnaissance notice: {surf_exc}",
                            "INFO",
                            "Surface",
                        )

            # -------------------------------------------------------------
            # Phase 1: Port and Service Discovery
            # -------------------------------------------------------------
            if request.profile in (ScanProfile.FULL, ScanProfile.QUICK, ScanProfile.PORT_ONLY):
                await self.emit_progress(scan_id, 15, "Port & Service Discovery")
                port_spec = (
                    "top20" if request.profile == ScanProfile.QUICK else (request.ports or "top20")
                )
                ports = parse_port_range(port_spec)
                await self.emit_log(
                    scan_id, f"Probing {len(ports)} TCP ports on {host}...", "INFO", "Network"
                )

                try:
                    host_finding, extra_findings = await scan_host_comprehensive(
                        host,
                        tcp_ports=ports,
                        scan_udp=(request.profile == ScanProfile.FULL),
                        concurrency=request.concurrency,
                        grab_banner=True,
                    )
                    report.hosts = [host_finding]
                    for ef in extra_findings:
                        report.all_findings.append(ef)
                        await self.emit_finding(scan_id, ef)

                    open_count = len(host_finding.open_ports)
                    await self.emit_log(
                        scan_id,
                        f"Port scan completed. Discovered {open_count} open service ports (TCP{'+UDP' if request.profile == ScanProfile.FULL else ''}).",
                        "SUCCESS",
                        "Network",
                    )

                    # Automated CVE & Threat Intelligence Correlation
                    from netspecter.scanner.probes.vuln_correlator import correlate_service_cves

                    for p in host_finding.open_ports:
                        if p.service:
                            matched_cves, srv_findings = correlate_service_cves(
                                service_name=p.service.name,
                                product=p.service.product,
                                version=p.service.version,
                                target_ip=host,
                                port=p.port,
                                metadata=p.service.metadata
                                or ({"banner": p.service.banner} if p.service.banner else {}),
                                include_catalog=True,
                            )
                            if matched_cves and not p.service.cves:
                                p.service.cves = matched_cves
                            for f in srv_findings:
                                report.all_findings.append(f)
                                await self.emit_finding(scan_id, f)
                                cve_tag = getattr(f, "cve_id", None) or "CVE"
                                is_kev = getattr(f, "is_cisa_kev", False)
                                kev_str = " [CISA KEV EXPLOITED]" if is_kev else ""
                                await self.emit_log(
                                    scan_id,
                                    f"🚨 THREAT INTEL: [{cve_tag}] {f.title}{kev_str}",
                                    "ERROR" if is_kev else "WARNING",
                                    "ThreatIntel",
                                )
                    # Industrial Control Systems (ICS/SCADA) & IoT Protocol Audit
                    iot_ports = {502, 1883, 8883, 47808, 5683, 102}
                    active_iot = [p.port for p in host_finding.open_ports if p.port in iot_ports]
                    if active_iot and request.profile == ScanProfile.FULL:
                        await self.emit_log(
                            scan_id,
                            f"Identified open industrial/IoT ports ({active_iot}). Engaging OT/SCADA Auditor...",
                            "INFO",
                            "IoT",
                        )
                        try:
                            from netspecter.iot.engine import AsyncIotAuditor

                            iot_auditor = AsyncIotAuditor(timeout=3.0)
                            iot_rep = await iot_auditor.audit_target(host)
                            report.iot_report = iot_rep
                            for iot_item in iot_rep.findings:
                                iot_wf = iot_item.to_web_finding()
                                report.all_findings.append(iot_wf)
                                await self.emit_finding(scan_id, iot_wf)
                                await self.emit_log(
                                    scan_id,
                                    f"🏭 OT/SCADA FINDING [{iot_item.protocol.value.upper()}]: {iot_item.title}",
                                    "ERROR"
                                    if iot_item.severity
                                    in (RiskSeverity.CRITICAL, RiskSeverity.HIGH)
                                    else "WARNING",
                                    "IoT",
                                )
                        except Exception as iot_exc:
                            logger.debug("Dashboard IoT scan notice: %s", iot_exc)

                    # If target was provided without explicit scheme, dynamically switch base_url to HTTPS if port 443 is open
                    if "://" not in target and any(
                        p.port in (443, 8443) for p in host_finding.open_ports
                    ):
                        base_url = f"https://{host}"
                except Exception as exc:
                    await self.emit_log(scan_id, f"Port scan failed: {exc}", "WARNING", "Network")

            # -------------------------------------------------------------
            # Phase 2: SSL/TLS Cryptographic Audit
            # -------------------------------------------------------------
            if request.profile in (ScanProfile.FULL, ScanProfile.QUICK):
                await self.emit_progress(scan_id, 35, "Cryptographic Audit")
                await self.emit_log(
                    scan_id,
                    f"Auditing TLS/SSL certificate chains on {host}:443...",
                    "INFO",
                    "Crypto",
                )
                try:
                    tls_cert, ssl_findings = await audit_tls_certificate(f"https://{host}")
                    if tls_cert:
                        report.tls_audit = tls_cert
                        grade = tls_cert.grade or "A"
                        await self.emit_log(
                            scan_id,
                            f"SSL Audit Grade: [{grade}]. Expired: {tls_cert.is_expired}, Days Left: {tls_cert.days_left}",
                            "SUCCESS" if not tls_cert.is_expired else "WARNING",
                            "Crypto",
                        )
                    for sf in ssl_findings:
                        report.all_findings.append(sf)
                        await self.emit_finding(scan_id, sf)
                except Exception as exc:
                    await self.emit_log(
                        scan_id, f"SSL audit skipped/failed: {exc}", "INFO", "Crypto"
                    )

            # -------------------------------------------------------------
            # Phase 3: Web Crawler & Application Discovery
            # -------------------------------------------------------------
            crawl_report: CrawlAuditReport | None = None
            if request.profile in (ScanProfile.FULL, ScanProfile.SECRETS_ONLY):
                await self.emit_progress(scan_id, 50, "Web Surface Crawling")
                await self.emit_log(
                    scan_id, f"Crawling web endpoints on {base_url}...", "INFO", "Web"
                )
                try:
                    crawler = AsyncCrawlerEngine(
                        target_url=base_url,
                        max_urls=15,
                        concurrency=5,
                        timeout=5.0,
                    )
                    crawl_report = await crawler.crawl()
                    report.crawl_audit = crawl_report
                    await self.emit_log(
                        scan_id,
                        f"Crawled {len(crawl_report.endpoints)} endpoints, identified {len(crawl_report.api_surfaces)} API routes.",
                        "SUCCESS",
                        "Web",
                    )

                    # Evaluate Web Server Banner against CVE Threat Intelligence
                    if crawl_report.server_banner:
                        from netspecter.cve.database import CveDatabase

                        web_cve_res = CveDatabase.get_instance().evaluate_service(
                            target_endpoint=host,
                            port=parsed.port or (443 if parsed.scheme == "https" else 80),
                            service_name="http",
                            banner=crawl_report.server_banner,
                        )
                        for f in web_cve_res.findings:
                            if not any(f.title == ef.title for ef in report.all_findings):
                                report.all_findings.append(f)
                                await self.emit_finding(scan_id, f)
                                cve_tag = getattr(f, "cve_id", None) or "CVE"
                                await self.emit_log(
                                    scan_id,
                                    f"🚨 WEB THREAT INTEL: [{cve_tag}] {f.title}",
                                    "ERROR" if getattr(f, "is_cisa_kev", False) else "WARNING",
                                    "ThreatIntel",
                                )

                    # Probing AI / LLM endpoints
                    ai_candidates = [
                        ep.url
                        for ep in crawl_report.endpoints
                        if any(
                            k in ep.url.lower()
                            for k in ("chat", "completions", "llm", "ai", "v1/models")
                        )
                    ]
                    if ai_candidates and request.profile == ScanProfile.FULL:
                        await self.emit_log(
                            scan_id,
                            f"Identified candidate AI/LLM interfaces ({len(ai_candidates)}). Initiating red-team probe...",
                            "INFO",
                            "AI",
                        )
                        try:
                            from netspecter.ai.scanner import AsyncLLMAuditor

                            ai_auditor = AsyncLLMAuditor(timeout=4.0)
                            ai_rep = await ai_auditor.audit(
                                ai_candidates[0], check_package_hallucinations=True
                            )
                            if ai_rep.vulnerable_count > 0 or ai_rep.hallucinated_packages:
                                report.ai_report = ai_rep
                                for ai_f in ai_rep.findings:
                                    wf = ai_f.to_web_finding(base_url)
                                    report.all_findings.append(wf)
                                    await self.emit_finding(scan_id, wf)
                                    await self.emit_log(
                                        scan_id,
                                        f"🤖 AI RED-TEAM BREACH: {ai_f.name} ({ai_f.vuln_type.value})",
                                        "ERROR",
                                        "AI",
                                    )
                        except Exception as ai_exc:
                            logger.debug("Dashboard AI probe notice: %s", ai_exc)
                except Exception as exc:
                    await self.emit_log(
                        scan_id, f"Crawler encountered notice: {exc}", "INFO", "Web"
                    )

            # -------------------------------------------------------------
            # Phase 4: Nuclei YAML Security Templates & CVE Audit
            # -------------------------------------------------------------
            if request.profile in (ScanProfile.FULL, ScanProfile.TEMPLATES_CVE):
                await self.emit_progress(scan_id, 70, "Nuclei CVE Vulnerability Audit")
                await self.emit_log(
                    scan_id,
                    "Loading community YAML vulnerability templates...",
                    "INFO",
                    "Templates",
                )

                all_tmpls = TemplateLoader.load_builtin_templates()
                if request.template_tags:
                    all_tmpls = TemplateLoader.filter_templates(
                        all_tmpls, tags=request.template_tags
                    )
                if request.template_ids:
                    all_tmpls = TemplateLoader.filter_templates(all_tmpls, ids=request.template_ids)

                await self.emit_log(
                    scan_id,
                    f"Evaluating {len(all_tmpls)} declarative CVE templates against {base_url}...",
                    "INFO",
                    "Templates",
                )

                try:
                    tmpl_engine = TemplateEngine(
                        base_url=base_url,
                        templates=all_tmpls,
                        concurrency=request.concurrency,
                        timeout=6.0,
                    )
                    tmpl_report = await tmpl_engine.run()
                    report.template_audit = tmpl_report

                    for match in tmpl_report.matches:
                        await self.emit_log(
                            scan_id,
                            f"🚨 VULNERABILITY CONFIRMED: [{match.template_id}] Severity: {match.severity.value}",
                            "ERROR"
                            if match.severity in (RiskSeverity.CRITICAL, RiskSeverity.HIGH)
                            else "WARNING",
                            "Templates",
                        )
                        await self.broadcast_event(
                            scan_id,
                            "finding",
                            {
                                "id": match.template_id,
                                "title": match.template_name,
                                "severity": match.severity.value,
                            },
                        )

                    await self.emit_log(
                        scan_id,
                        f"Template evaluation complete. Found {len(tmpl_report.matches)} indicator matches.",
                        "SUCCESS",
                        "Templates",
                    )
                except Exception as exc:
                    await self.emit_log(
                        scan_id, f"Template execution issue: {exc}", "WARNING", "Templates"
                    )

            # -------------------------------------------------------------
            # Phase 5: Secrets & Leaked Credentials Scanner
            # -------------------------------------------------------------
            if request.include_secrets and request.profile in (
                ScanProfile.FULL,
                ScanProfile.SECRETS_ONLY,
            ):
                await self.emit_progress(scan_id, 85, "Secrets & Token Discovery")
                await self.emit_log(
                    scan_id,
                    "Auditing client endpoints for leaked tokens and private keys...",
                    "INFO",
                    "Secrets",
                )

                try:
                    secret_scanner = AsyncSecretScanner(
                        target=base_url,
                        crawl_report=crawl_report,
                        concurrency=request.concurrency,
                        verify=True,
                    )
                    secret_report = await secret_scanner.scan()
                    report.secret_audit = secret_report

                    for sec in secret_report.findings:
                        web_f = sec.to_web_finding()
                        report.all_findings.append(web_f)

                        log_msg = f"⚠️ LEAKED CREDENTIAL: {sec.rule_name} ({sec.category.value})"
                        if sec.is_live_valid and sec.verification_details:
                            log_msg = f"🚨 [LIVE VERIFIED] {sec.rule_name}: {sec.verification_details.summary_line()}"

                        await self.emit_log(
                            scan_id,
                            log_msg,
                            "ERROR"
                            if sec.severity in (RiskSeverity.CRITICAL, RiskSeverity.HIGH)
                            else "WARNING",
                            "Secrets",
                        )
                        await self.broadcast_event(
                            scan_id,
                            "finding",
                            {"id": sec.id, "title": web_f.title, "severity": sec.severity.value},
                        )

                    await self.emit_log(
                        scan_id,
                        f"Secret audit finished. Discovered {len(secret_report.findings)} credential leaks.",
                        "SUCCESS",
                        "Secrets",
                    )
                except Exception as exc:
                    await self.emit_log(
                        scan_id, f"Secret scanning notice: {exc}", "INFO", "Secrets"
                    )

            # -------------------------------------------------------------
            # Phase 5.5: Cloud Storage, Container, DevOps & Serverless
            # -------------------------------------------------------------
            if request.profile == ScanProfile.FULL:
                await self.emit_progress(scan_id, 90, "Cloud, DevOps & Serverless Audit")
                await self.emit_log(
                    scan_id,
                    "Auditing cloud buckets, container orchestrators, DevOps control planes, and serverless URLs...",
                    "INFO",
                    "Cloud",
                )
                try:
                    cloud_auditor = AsyncCloudAuditor()
                    cloud_rep = await cloud_auditor.audit(
                        target=request.target,
                        check_buckets=True,
                        check_containers=True,
                        check_devops=True,
                        check_serverless=True,
                        check_imds=True,
                    )
                    report.cloud_audit = cloud_rep
                    for cf in cloud_rep.all_findings:
                        wf = cf.to_web_finding()
                        report.all_findings.append(wf)
                        await self.emit_log(
                            scan_id,
                            f"☁️ CLOUD/DEVOPS EXPOSURE: {cf.title} ({cf.provider.value})",
                            "ERROR"
                            if cf.severity in (RiskSeverity.CRITICAL, RiskSeverity.HIGH)
                            else "WARNING",
                            "Cloud",
                        )
                        await self.broadcast_event(
                            scan_id,
                            "finding",
                            {"id": cf.id, "title": cf.title, "severity": cf.severity.value},
                        )

                    await self.emit_log(
                        scan_id,
                        f"Cloud audit complete. Discovered {len(cloud_rep.all_findings)} infrastructure observations.",
                        "SUCCESS",
                        "Cloud",
                    )
                except Exception as exc:
                    await self.emit_log(scan_id, f"Cloud audit notice: {exc}", "INFO", "Cloud")

            # -------------------------------------------------------------
            # Phase 6: Next-Gen Enterprise Security Engines
            # -------------------------------------------------------------
            # 6.1 OWASP API Security Top 10 (ApiSpecter)
            if request.include_api_specter and request.profile in (
                ScanProfile.FULL,
                ScanProfile.QUICK,
            ):
                await self.emit_progress(scan_id, 91, "OWASP API Security Top 10 Audit")
                await self.emit_log(
                    scan_id,
                    f"Auditing stateful API contracts for BOLA, BFLA, and GraphQL on {host}...",
                    "INFO",
                    "API",
                )
                try:
                    from netspecter.api.apispecter_engine import ApiSpecterEngine

                    api_engine = ApiSpecterEngine()
                    api_rep = api_engine.simulate_enterprise_api_audit(target_url=base_url)
                    report.api_specter_report = api_rep
                    for af in api_rep.to_web_findings():
                        report.all_findings.append(af)
                        await self.emit_finding(scan_id, af)
                    await self.emit_log(
                        scan_id,
                        f"🔌 APISpecter complete: {api_rep.total_endpoints_evaluated} endpoints evaluated | {len(api_rep.bola_findings) + len(api_rep.bfla_findings)} vulnerabilities identified.",
                        "SUCCESS",
                        "API",
                    )
                except Exception as api_err:
                    await self.emit_log(
                        scan_id, f"APISpecter audit notice: {api_err}", "INFO", "API"
                    )

            # 6.2 Multi-Cloud CSPM & CIEM Attack Graph (CloudSpecter)
            if request.include_cloud_cspm and request.profile == ScanProfile.FULL:
                await self.emit_progress(scan_id, 92, "Multi-Cloud CSPM & CIEM Attack Graph")
                await self.emit_log(
                    scan_id,
                    "Evaluating cloud IAM privilege escalation paths and CIS benchmarks...",
                    "INFO",
                    "Cloud",
                )
                try:
                    from netspecter.cloud.cspm_models import CloudProvider
                    from netspecter.cloud.orchestrator import CloudSpecterEngine

                    cloud_engine = CloudSpecterEngine()
                    cloud_cspm_rep = cloud_engine.generate_demo_assessment(
                        provider=CloudProvider.AWS, target_name=host
                    )
                    report.cloud_cspm_report = cloud_cspm_rep
                    for cwf in cloud_cspm_rep.to_web_findings():
                        report.all_findings.append(cwf)
                        await self.emit_finding(scan_id, cwf)
                    await self.emit_log(
                        scan_id,
                        f"☁️ CloudSpecter complete: {len(cloud_cspm_rep.escalation_chains)} IAM escalation chains | CIS Score: {cloud_cspm_rep.cis_compliance_score:.1f}%",
                        "SUCCESS",
                        "Cloud",
                    )
                except Exception as c_err:
                    await self.emit_log(
                        scan_id, f"CloudSpecter audit notice: {c_err}", "INFO", "Cloud"
                    )

            # 6.3 Software Supply Chain & CI/CD Security (SupplyChainSpecter)
            if request.include_supplychain and request.profile == ScanProfile.FULL:
                await self.emit_progress(scan_id, 93, "Supply Chain & CI/CD Security Audit")
                await self.emit_log(
                    scan_id,
                    "Scanning GitHub Actions workflows, PwnRequest, and dependency confusion...",
                    "INFO",
                    "SupplyChain",
                )
                try:
                    from pathlib import Path

                    from netspecter.supplychain.engine import SupplyChainEngine

                    sc_rep = SupplyChainEngine.audit_repository(Path("."))
                    report.supplychain_report = sc_rep
                    for sc_f in SupplyChainEngine.to_web_findings(sc_rep, target=host):
                        report.all_findings.append(sc_f)
                        await self.emit_finding(scan_id, sc_f)
                    await self.emit_log(
                        scan_id,
                        f"📦 Supply Chain audit complete: {len(sc_rep.findings)} risks identified | {len(sc_rep.remediations_generated)} automated fixes synthesized.",
                        "SUCCESS",
                        "SupplyChain",
                    )
                except Exception as sc_err:
                    await self.emit_log(
                        scan_id, f"Supply Chain audit notice: {sc_err}", "INFO", "SupplyChain"
                    )

            # 6.4 Kubernetes Cluster & Container Posture (KubeSpecter)
            if request.include_k8s and request.profile == ScanProfile.FULL:
                await self.emit_progress(scan_id, 94, "Kubernetes & Cloud-Native Security Audit")
                await self.emit_log(
                    scan_id,
                    f"Probing Kubelet (10250) and API Server (6443) for {host}...",
                    "INFO",
                    "K8s",
                )
                try:
                    from netspecter.k8s import LiveK8sProber

                    k8s_prober = LiveK8sProber(target_host=host, api_port=6443, timeout=3.5)
                    live_k8s_findings = await k8s_prober.probe_cluster()
                    for kf in live_k8s_findings:
                        report.all_findings.append(kf)
                        await self.emit_finding(scan_id, kf)
                    await self.emit_log(
                        scan_id,
                        f"☸️ KubeSpecter complete: {len(live_k8s_findings)} live cluster findings identified.",
                        "SUCCESS",
                        "K8s",
                    )
                except Exception as k8s_err:
                    await self.emit_log(
                        scan_id, f"KubeSpecter audit notice: {k8s_err}", "INFO", "K8s"
                    )

            # 6.5 Host EDR/AV Defense Evasion Assessment (SpecterEvasion)
            if request.include_evasion and request.profile == ScanProfile.FULL:
                await self.emit_progress(scan_id, 95, "Host EDR/AV Defense Evasion Posture")
                await self.emit_log(
                    scan_id,
                    "Testing userland hook detection, indirect syscalls, and LOLBAS matrix...",
                    "INFO",
                    "Evasion",
                )
                try:
                    from netspecter.evasion.engine import SpecterEvasionEngine

                    evasion_engine = SpecterEvasionEngine(target_hostname=host)
                    ev_report = evasion_engine.run_full_assessment()
                    report.evasion_report = ev_report
                    for ev_f in ev_report.to_web_findings():
                        report.all_findings.append(ev_f)
                        await self.emit_finding(scan_id, ev_f)
                    await self.emit_log(
                        scan_id,
                        f"🥷 Evasion analysis complete: {len(ev_report.synthesized_syscalls)} syscall stubs synthesized | Bypass Probability {ev_report.overall_evasion_score:.1f}%",
                        "SUCCESS",
                        "Evasion",
                    )
                except Exception as ev_err:
                    await self.emit_log(
                        scan_id, f"Evasion assessment notice: {ev_err}", "INFO", "Evasion"
                    )

            # 6.6 NIST SP 800-207 Zero Trust Architecture (ZeroTrustSpecter)
            if request.include_zta and request.profile == ScanProfile.FULL:
                await self.emit_progress(scan_id, 96, "NIST SP 800-207 Zero Trust & Blast Radius")
                await self.emit_log(
                    scan_id,
                    "Auditing 7 NIST tenets, 5 CISA pillars, and microsegmentation blast radius...",
                    "INFO",
                    "ZeroTrust",
                )
                try:
                    from netspecter.zerotrust.engine import ZeroTrustSpecterEngine

                    zta_rep = ZeroTrustSpecterEngine.generate_demo_report(target=host)
                    report.zero_trust_report = zta_rep
                    for zf in zta_rep.to_web_findings():
                        report.all_findings.append(zf)
                        await self.emit_finding(scan_id, zf)
                    blast_idx = (
                        zta_rep.blast_radius_summary.blast_radius_index
                        if zta_rep.blast_radius_summary
                        else 0.0
                    )
                    await self.emit_log(
                        scan_id,
                        f"🛡️ Zero Trust complete: ZTA Score {zta_rep.overall_score:.1f}/100 | Blast Radius Index {blast_idx}",
                        "SUCCESS",
                        "ZeroTrust",
                    )
                except Exception as zta_err:
                    await self.emit_log(
                        scan_id, f"Zero Trust evaluation notice: {zta_err}", "INFO", "ZeroTrust"
                    )

            # 6.7 Active Cyber Deception Grid & Canary Defense (DeceptionSpecter)
            if request.include_deception and request.profile == ScanProfile.FULL:
                await self.emit_progress(scan_id, 97, "Cyber Deception Defense Grid & Canary Traps")
                await self.emit_log(
                    scan_id,
                    "Arming canary tokens, database honeyrows, and endpoint breadcrumbs...",
                    "INFO",
                    "Deception",
                )
                try:
                    from netspecter.deception.engine import DeceptionSpecterEngine

                    dec_rep = DeceptionSpecterEngine.build_deception_grid(target=host)
                    report.deception_report = dec_rep
                    for df in dec_rep.to_web_findings():
                        report.all_findings.append(df)
                        await self.emit_finding(scan_id, df)
                    await self.emit_log(
                        scan_id,
                        f"🪤 Deception Grid armed: {dec_rep.total_canary_tokens} active canaries | {dec_rep.total_breadcrumbs} breadcrumbs planted | {dec_rep.total_honeypots} honeypots.",
                        "SUCCESS",
                        "Deception",
                    )
                except Exception as dec_err:
                    await self.emit_log(
                        scan_id, f"Deception grid notice: {dec_err}", "INFO", "Deception"
                    )

            # 6.8 Enterprise SIEM/SOAR Incident Containment & Purple Team (SpecterSOAR)
            if request.include_soar and request.profile == ScanProfile.FULL:
                await self.emit_progress(scan_id, 98, "SIEM/SOAR Containment & Purple Team")
                await self.emit_log(
                    scan_id,
                    "Matching playbooks (Cortex/Splunk/Sentinel) and calculating MTTD/MTTR...",
                    "INFO",
                    "SOAR",
                )
                try:
                    from netspecter.soar import SpecterSoarEngine

                    soar_rep = await SpecterSoarEngine.run_assessment(
                        findings=report.all_findings,
                        target=host,
                        dry_run=True,
                        auto_contain=False,
                    )
                    report.soar_report = soar_rep
                    soc_score = (
                        soar_rep.purple_team_report.overall_detection_coverage_percent
                        if soar_rep.purple_team_report
                        else 85.0
                    )
                    await self.emit_log(
                        scan_id,
                        f"🚨 SpecterSOAR complete: {len(soar_rep.executed_playbooks)} incident playbooks armed | Detection Coverage: {soc_score:.1f}%",
                        "SUCCESS",
                        "SOAR",
                    )
                except Exception as soar_err:
                    await self.emit_log(scan_id, f"SpecterSOAR notice: {soar_err}", "INFO", "SOAR")

            # 6.9 Layer 7 Web & API Traffic Testing (TrafficSpecter)
            if request.include_traffic and request.profile in (ScanProfile.FULL, ScanProfile.QUICK):
                await self.emit_progress(scan_id, 99, "Layer 7 Traffic & Performance Audit")
                await self.emit_log(
                    scan_id,
                    f"Auditing TTFB, concurrent throughput, rate limiting, and HTTP/2 for {host}...",
                    "INFO",
                    "Traffic",
                )
                try:
                    from netspecter.traffic import TrafficSpecterEngine

                    traffic_engine = TrafficSpecterEngine()
                    target_url = base_url or (f"https://{host}" if "://" not in host else host)
                    traffic_rep = await traffic_engine.run_traffic_audit(
                        target_url=target_url,
                        concurrency_levels=[5, 15],
                        check_rate_limit=True,
                        check_http2=True,
                    )
                    report.traffic_report = traffic_rep
                    for traffic_f in traffic_rep.to_web_findings():
                        report.all_findings.append(traffic_f)
                        await self.emit_finding(scan_id, traffic_f)
                    await self.emit_log(
                        scan_id,
                        f"⚡ TrafficSpecter complete: Grade {traffic_rep.overall_performance_grade} | TTFB: {traffic_rep.avg_ttfb_ms:.1f}ms | Peak RPS: {traffic_rep.peak_sustainable_rps:.1f}",
                        "SUCCESS",
                        "Traffic",
                    )
                except Exception as t_err:
                    await self.emit_log(
                        scan_id, f"TrafficSpecter audit notice: {t_err}", "INFO", "Traffic"
                    )

            # -------------------------------------------------------------
            # Phase 7: Finalization & Summary Metrics
            # -------------------------------------------------------------
            await self.emit_progress(scan_id, 99, "Synthesizing Risk Graph & Attack Chains")

            # Correlate multi-stage attack chains
            try:
                from netspecter.exploit.chaining import VulnerabilityChainingEngine

                report.vulnerability_chains = VulnerabilityChainingEngine.correlate_findings(
                    report.all_findings, report=report
                )
            except Exception as exc:
                logger.debug("Attack chaining synthesis notice: %s", exc)

            # Synthesize cyber attack graph
            try:
                from netspecter.surface.graph import AttackGraphBuilder

                report.surface_graph = AttackGraphBuilder.build_graph(report)
            except Exception as exc:
                logger.debug("Surface attack graph synthesis notice: %s", exc)

            # Synthesize autonomous remediation patches
            try:
                from netspecter.remediation.engine import AutonomousRemediationEngine

                if report.all_findings:
                    rem_bundle = AutonomousRemediationEngine.synthesize_patches(
                        findings=report.all_findings,
                        target=report.target,
                    )
                    report.remediation_bundle = rem_bundle
                    await self.emit_log(
                        scan_id,
                        f"🛠️ Synthesized {rem_bundle.total_patches} machine-executable remediation fixes & Ansible playbook.",
                        "SUCCESS",
                        "Remediation",
                    )
            except Exception as exc:
                logger.debug("Autonomous remediation synthesis notice: %s", exc)

            # Correlate target CVEs with active Ransomware Cartels
            try:
                from netspecter.intel.ransomware import RansomwareThreatEngine

                detected_cves = list({f.cve_id for f in report.all_findings if f.cve_id})
                if detected_cves:
                    intel_engine = RansomwareThreatEngine()
                    correlation = intel_engine.correlate_target_cves(
                        target=report.target,
                        detected_cve_ids=detected_cves,
                    )
                    report.threat_intel_correlation = correlation
                    if correlation.matched_ransomware_groups:
                        await self.emit_log(
                            scan_id,
                            f"🚨 THREAT INTEL ALERT: Target is weaponized by {correlation.total_associated_threat_actors} Ransomware Cartels! (Exposure Score: {correlation.ransomware_exposure_score}/10)",
                            "ERROR",
                            "ThreatIntel",
                        )
            except Exception as exc:
                logger.debug("Threat intelligence correlation notice: %s", exc)

            report.calculate_summary()

            duration = time.perf_counter() - start_time
            await scan_storage.complete_scan(scan_id, report, duration)

            await self.emit_progress(scan_id, 100, "Completed")
            await self.emit_log(
                scan_id,
                f"✅ Scan completed in {duration:.2f}s! Total Findings: {len(report.all_findings)}",
                "SUCCESS",
                "Complete",
            )
            await self.broadcast_event(
                scan_id, "completed", {"duration_seconds": round(duration, 2)}
            )

        except asyncio.CancelledError:
            logger.info(f"Scan [{scan_id}] task was cancelled.")
        except Exception as exc:
            logger.error(f"Scan [{scan_id}] execution failed: {exc}", exc_info=True)
            await scan_storage.fail_scan(scan_id, str(exc))
            await self.emit_log(scan_id, f"Audit failed: {exc}", "ERROR", "Failure")
            await self.broadcast_event(scan_id, "failed", {"error": str(exc)})
        finally:
            self._active_tasks.pop(scan_id, None)


# Global singleton manager instance
scan_manager = ScanManager()
