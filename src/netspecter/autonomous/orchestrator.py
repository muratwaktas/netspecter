"""
NetSpecter Autonomous Adaptive Security Orchestrator Kernel.
Drives end-to-end autonomous penetration testing and threat modeling workflows,
dynamically coordinating network probes, web security scanners, templates, and secret verifiers.
"""

from __future__ import annotations

import logging
import re
import socket
import time
from collections.abc import Callable
from urllib.parse import urlparse

import httpx

from netspecter.autonomous.decision_engine import DecisionEngine
from netspecter.autonomous.models import (
    AutonomousDecision,
    AutonomousPhase,
    DecisionSeverity,
    TargetContext,
)
from netspecter.cloud.engine import AsyncCloudAuditor
from netspecter.core.models import NetSpecterReport, WebFinding
from netspecter.crawler.engine import AsyncCrawlerEngine
from netspecter.crypto.engine import AsyncTlsAuditor
from netspecter.dns.engine import audit_dns_target
from netspecter.exploit.chaining import VulnerabilityChainingEngine
from netspecter.exploit.verifier import ExploitVerifier
from netspecter.scanner.port_scanner import parse_port_range, scan_host_ports
from netspecter.scanner.probes.vuln_correlator import correlate_service_cves
from netspecter.secrets.engine import AsyncSecretScanner
from netspecter.secrets.verifier.registry import get_default_registry
from netspecter.templates.loader import TemplateLoader
from netspecter.templates.runner import TemplateEngine
from netspecter.waf.engine import audit_waf_target
from netspecter.waf.mutator import WafPayloadMutator
from netspecter.web.disclosure import audit_information_disclosure
from netspecter.web.engine import audit_web_target

logger = logging.getLogger("netspecter.autonomous.orchestrator")


class AutonomousOrchestrator:
    """Master autonomous security orchestrator coordinating all NetSpecter intelligence systems."""

    def __init__(
        self,
        decision_engine: DecisionEngine | None = None,
        on_decision: Callable[[AutonomousDecision], None] | None = None,
        on_phase: Callable[[AutonomousPhase, str], None] | None = None,
        on_finding: Callable[[WebFinding], None] | None = None,
    ) -> None:
        self.decision_engine = decision_engine or DecisionEngine()
        self.on_decision = on_decision
        self.on_phase = on_phase
        self.on_finding = on_finding

    def _notify_decision(self, decision: AutonomousDecision) -> None:
        if self.on_decision:
            try:
                self.on_decision(decision)
            except Exception:
                pass

    def _notify_phase(self, phase: AutonomousPhase, desc: str) -> None:
        if self.on_phase:
            try:
                self.on_phase(phase, desc)
            except Exception:
                pass

    def _notify_finding(self, finding: WebFinding) -> None:
        if self.on_finding:
            try:
                self.on_finding(finding)
            except Exception:
                pass

    async def execute(
        self,
        target: str,
        concurrency: int = 150,
        timeout: float = 3.0,
        active_cloud_audit: bool = True,
        active_templates: bool = True,
    ) -> tuple[TargetContext, NetSpecterReport]:
        """
        Executes autonomous multi-phase security evaluation against target.
        Returns the finalized TargetContext and consolidated NetSpecterReport.
        """
        start_time = time.perf_counter()
        clean_target = target.strip()
        if clean_target.startswith(("http://", "https://")):
            parsed_u = urlparse(clean_target)
            clean_target = parsed_u.netloc.split(":")[0]

        context = TargetContext(raw_target=clean_target)
        report = NetSpecterReport(target=clean_target, scan_type="autonomous")

        # -------------------------------------------------------------
        # Phase 1: Target Profiling & DNS / Reverse IP Resolution
        # -------------------------------------------------------------
        self._notify_phase(
            AutonomousPhase.RECON_IP_DISCOVERY,
            f"Analyzing target '{clean_target}' and resolving network routing identity...",
        )
        init_decisions = self.decision_engine.evaluate_initial_target(clean_target, context)
        for d in init_decisions:
            self._notify_decision(d)

        # Resolve IP Address
        resolved_ip = ""
        try:
            resolved_ip = socket.gethostbyname(clean_target)
            context.resolved_ip = resolved_ip
        except Exception as e:
            logger.warning("DNS resolution failed for %s: %s", clean_target, e)
            context.resolved_ip = clean_target if context.is_ip_input else ""

        # If IP input, attempt Reverse DNS PTR lookup
        if context.is_ip_input and context.resolved_ip:
            try:
                host_info = socket.gethostbyaddr(context.resolved_ip)
                if host_info and host_info[0]:
                    ptr_hostname = host_info[0]
                    context.resolved_hostname = ptr_hostname
                    context.discovered_domains.append(ptr_hostname)
                    d_ptr = context.add_decision(
                        phase=AutonomousPhase.RECON_IP_DISCOVERY,
                        trigger=f"Reverse DNS (PTR) mapped {context.resolved_ip} to '{ptr_hostname}'",
                        action="Incorporate PTR hostname into target scope & web candidates",
                        reason="Reverse lookup identifies virtual hosts and organizational domain infrastructure",
                        severity=DecisionSeverity.NOTICE,
                    )
                    self._notify_decision(d_ptr)
            except Exception:
                pass
        else:
            context.discovered_domains.append(clean_target)

        # DNS Zone Transfer and Recon if domain is available
        primary_domain = context.discovered_domains[0] if context.discovered_domains else None
        if primary_domain and not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", primary_domain):
            try:
                dns_rep, dns_findings = await audit_dns_target(
                    primary_domain,
                    enumerate_subdomains=False,
                    check_zone_transfer=True,
                    timeout=timeout,
                )
                report.dns_audit = dns_rep
                for f in dns_findings:
                    context.all_findings.append(f)
                    self._notify_finding(f)
            except Exception as e:
                logger.debug("DNS recon error on %s: %s", primary_domain, e)

        # -------------------------------------------------------------
        # Phase 2: Adaptive Port Scan & Deep Protocol Fingerprinting
        # -------------------------------------------------------------
        self._notify_phase(
            AutonomousPhase.PORT_SERVICE_ENUM,
            f"Probing open ports on {context.resolved_ip} with deep ZGrab2/NSE handshakes...",
        )
        target_scan_ip = context.resolved_ip or clean_target
        ports_to_probe = parse_port_range("top100")

        host_finding = await scan_host_ports(
            ip=target_scan_ip,
            ports=ports_to_probe,
            concurrency=concurrency,
            timeout=timeout,
            grab_banner=True,
            deep_probe=True,
        )
        context.host_finding = host_finding
        context.open_ports = host_finding.open_ports
        report.hosts = [host_finding]

        for p in host_finding.open_ports:
            context.services[p.port] = p.service
            if p.service:
                matched_cves, srv_findings = correlate_service_cves(
                    service_name=p.service.name,
                    product=p.service.product,
                    version=p.service.version,
                    target_ip=target_scan_ip,
                    port=p.port,
                    metadata=p.service.metadata,
                    include_catalog=True,
                )
                if matched_cves and not p.service.cves:
                    p.service.cves = matched_cves
                for f in srv_findings:
                    context.all_findings.append(f)
                    self._notify_finding(f)

        # Evaluate open ports and deduce next targeted steps
        port_decisions = self.decision_engine.evaluate_open_services(context)
        for d in port_decisions:
            self._notify_decision(d)

        # Open port numbers set
        open_port_set = {p.port for p in context.open_ports}

        # Deep Enterprise Network & Active Directory Audit (SMB, LDAP, Kerberos, RDP, SNMP)
        enterprise_ports = {445, 139, 389, 636, 88, 3389, 161}
        if enterprise_ports.intersection(open_port_set):
            self._notify_phase(
                AutonomousPhase.PORT_SERVICE_ENUM,
                f"Engaging Deep Enterprise Network & Active Directory Auditor against {clean_target}...",
            )
            try:
                from netspecter.audit.network.engine import AsyncNetworkAuditor

                net_auditor = AsyncNetworkAuditor(timeout=timeout)
                net_rep = await net_auditor.audit_host(clean_target)
                for f in net_rep.to_web_findings():
                    context.all_findings.append(f)
                    self._notify_finding(f)
            except Exception as e:
                logger.debug("Network audit error: %s", e)

        # Industrial Control Systems (ICS) / SCADA & IoT Protocol Audit (Modbus, MQTT, BACnet, CoAP, S7)
        iot_ports = {502, 1883, 8883, 47808, 5683, 102}
        if iot_ports.intersection(open_port_set) or bool(context.ot_ports):
            self._notify_phase(
                AutonomousPhase.OT_SCADA_AUDIT,
                f"Detected industrial/IoT protocol ports. Engaging OT SCADA Auditor against {clean_target}...",
            )
            try:
                from netspecter.iot.engine import AsyncIotAuditor

                iot_engine = AsyncIotAuditor(timeout=timeout)
                iot_rep = await iot_engine.audit_target(clean_target)
                report.iot_report = iot_rep
                for item in iot_rep.findings:
                    iot_wf = item.to_web_finding()
                    context.all_findings.append(iot_wf)
                    self._notify_finding(iot_wf)
                d_iot = context.add_decision(
                    phase=AutonomousPhase.OT_SCADA_AUDIT,
                    trigger=f"Identified active OT/SCADA protocols: {', '.join(p.value for p in iot_rep.detected_protocols) or 'SCADA'}",
                    action=f"Conducted multi-protocol SCADA audit; Risk Score: {iot_rep.risk_score:.1f}/10.0 ({len(iot_rep.findings)} findings)",
                    reason="Unsegmented OT controllers and telemetry brokers are vulnerable to unauthenticated manipulation",
                    severity=DecisionSeverity.CRITICAL
                    if iot_rep.risk_score >= 7.0
                    else DecisionSeverity.TRIGGER,
                )
                self._notify_decision(d_iot)
            except Exception as e:
                logger.debug("IoT/OT audit error on %s: %s", clean_target, e)

        # -------------------------------------------------------------
        # Phase 3: Perimeter WAF, TLS & SAN Harvesting
        # -------------------------------------------------------------
        if context.primary_web_url:
            self._notify_phase(
                AutonomousPhase.PERIMETER_WAF_TLS,
                f"Auditing perimeter shields and TLS certificates on {context.primary_web_url}...",
            )

            # Audit TLS & Extract SANs if HTTPS
            if context.primary_web_url.startswith("https://"):
                try:
                    tls_auditor = AsyncTlsAuditor(timeout=timeout)
                    parsed_w = urlparse(context.primary_web_url)
                    host_for_tls = parsed_w.hostname or clean_target
                    tls_port = parsed_w.port or 443

                    tls_rep = await tls_auditor.audit(host_for_tls, port_override=tls_port)
                    report.tls_audit = tls_rep
                    if tls_rep and tls_rep.certificate and tls_rep.certificate.subject_alt_names:
                        san_decisions = self.decision_engine.evaluate_tls_sans(
                            tls_rep.certificate.subject_alt_names, context
                        )
                        for d in san_decisions:
                            self._notify_decision(d)
                except Exception as e:
                    logger.debug("TLS audit error on %s: %s", context.primary_web_url, e)

            # Audit WAF / Perimeter Shields
            try:
                waf_rep, waf_findings = await audit_waf_target(
                    context.primary_web_url,
                    active_probes=True,
                    timeout=timeout,
                )
                report.waf_audit = waf_rep
                if waf_rep.detected:
                    context.detected_waf = waf_rep.primary_waf
                    d_waf = context.add_decision(
                        phase=AutonomousPhase.PERIMETER_WAF_TLS,
                        trigger=f"WAF Shield Detected ({waf_rep.primary_waf or 'Generic'})",
                        action="Engage WAF Evasion Mutator & Obfuscation Heuristics (Comment insertion, Header spoofing, Unicode normalization)",
                        reason="Circumvents perimeter heuristic blocking to ensure true exploitability visibility",
                        severity=DecisionSeverity.NOTICE,
                    )
                    self._notify_decision(d_waf)
                for f in waf_findings:
                    context.all_findings.append(f)
                    self._notify_finding(f)
            except Exception as e:
                logger.debug("WAF audit error on %s: %s", context.primary_web_url, e)

        # -------------------------------------------------------------
        # Phase 4: Attack Surface Crawling & Tech Fingerprinting
        # -------------------------------------------------------------
        if context.primary_web_url:
            self._notify_phase(
                AutonomousPhase.ATTACK_SURFACE_CRAWL,
                f"Spidering endpoints and sensitive disclosures on {context.primary_web_url}...",
            )

            crawled_headers: dict[str, str] = {}
            body_sample = ""
            try:
                async with httpx.AsyncClient(verify=False, timeout=timeout) as client:
                    resp = await client.get(context.primary_web_url, follow_redirects=True)
                    crawled_headers = dict(resp.headers)
                    body_sample = resp.text[:4000]
            except Exception as e:
                logger.debug("Initial probe error on %s: %s", context.primary_web_url, e)

            try:
                crawler = AsyncCrawlerEngine(
                    target_url=context.primary_web_url,
                    max_depth=2,
                    max_urls=15,
                    concurrency=6,
                    timeout=timeout,
                    probe_apis=True,
                )
                crawl_rep = await crawler.crawl()
                report.crawl_audit = crawl_rep
                context.crawled_urls = [ep.url for ep in crawl_rep.endpoints]
                for f in crawl_rep.findings:
                    context.all_findings.append(f)
                    self._notify_finding(f)
            except Exception as e:
                logger.debug("Crawl error on %s: %s", context.primary_web_url, e)

            # Audit sensitive paths & disclosure files (.env, .git, robots.txt, etc.)
            disclosed_paths: list[str] = []
            try:
                async with httpx.AsyncClient(verify=False, timeout=timeout) as client:
                    disclosure_findings = await audit_information_disclosure(
                        client,
                        context.primary_web_url,
                    )
                for f in disclosure_findings:
                    context.all_findings.append(f)
                    self._notify_finding(f)
                    if f.endpoint:
                        disclosed_paths.append(f.endpoint)
                context.disclosed_files = disclosed_paths
            except Exception as e:
                logger.debug("Disclosure audit error on %s: %s", context.primary_web_url, e)

            # Deep Web Security & Injection Audit (Headers, CORS, XSS, SQLi, CMDi, LFI, SSTI, JWT)
            try:
                web_rep = await audit_web_target(
                    context.primary_web_url,
                    timeout=timeout,
                )
                report.web_audits.append(web_rep)
                for f in web_rep.findings:
                    context.all_findings.append(f)
                    self._notify_finding(f)
            except Exception as e:
                logger.debug("Deep web audit error on %s: %s", context.primary_web_url, e)

            # Technology Stack Evaluation
            tech_decisions = self.decision_engine.evaluate_tech_stack_and_crawl(
                headers=crawled_headers,
                disclosed_paths=disclosed_paths,
                body_sample=body_sample,
                context=context,
            )
            for d in tech_decisions:
                self._notify_decision(d)

            # Automated Web Threat Intelligence & CVE Evaluation
            try:
                from netspecter.cve.database import CveDatabase

                cve_db = CveDatabase.get_instance()
                server_hdr = crawled_headers.get("server") or crawled_headers.get("Server")
                x_powered = crawled_headers.get("x-powered-by") or crawled_headers.get(
                    "X-Powered-By"
                )
                parsed_w = urlparse(context.primary_web_url)
                target_port = parsed_w.port or (
                    443 if context.primary_web_url.startswith("https://") else 80
                )

                banners_to_eval = [b for b in [server_hdr, x_powered] if b]
                for b_text in banners_to_eval:
                    eval_res = cve_db.evaluate_service(
                        target_endpoint=clean_target,
                        port=target_port,
                        service_name="http",
                        banner=b_text,
                    )
                    if eval_res.cves:
                        d_cve = context.add_decision(
                            phase=AutonomousPhase.ATTACK_SURFACE_CRAWL,
                            trigger=f"Web server telemetry banner '{b_text}' matched threat intelligence catalog",
                            action=f"Correlate {len(eval_res.cves)} CVEs (Max CVSS: {eval_res.max_cvss:.1f}, Top EPSS: {eval_res.highest_epss * 100:.1f}%, CISA KEV: {eval_res.cisa_kev_count})",
                            reason="Public web servers exposing vulnerable versions are targets of automated exploitation campaigns",
                            severity=DecisionSeverity.CRITICAL
                            if eval_res.weaponized
                            else DecisionSeverity.TRIGGER,
                        )
                        self._notify_decision(d_cve)

                        for f in eval_res.findings:
                            if not any(f.title == ef.title for ef in context.all_findings):
                                context.all_findings.append(f)
                                self._notify_finding(f)
            except Exception as e:
                logger.debug(
                    "Autonomous CVE evaluation error on %s: %s", context.primary_web_url, e
                )

            # Autonomous AI / LLM Red-Teaming & Supply Chain Evaluation
            all_ai_candidates = list(context.ai_endpoints) + [
                u
                for u in getattr(context, "crawled_urls", [])
                if any(
                    k in u.lower()
                    for k in (
                        "/chat",
                        "/completion",
                        "/generate",
                        "/prompt",
                        "/llm",
                        "/predict",
                        "/ask",
                        "/v1/models",
                    )
                )
            ]
            has_ai_tech = any(
                k in t.lower()
                for t in context.detected_technologies
                for k in ("ai", "langchain", "ollama", "vllm", "openai", "gradio")
            )
            if all_ai_candidates or has_ai_tech:
                target_ai_url = (
                    all_ai_candidates[0]
                    if all_ai_candidates
                    else (
                        f"{context.primary_web_url.rstrip('/')}/v1/chat/completions"
                        if context.primary_web_url
                        else f"http://{clean_target}:11434/api/generate"
                    )
                )
                self._notify_phase(
                    AutonomousPhase.AI_MODEL_REDTEAM,
                    f"Engaging Autonomous AI Red-Team & LLM Jailbreak Assessment against {target_ai_url}...",
                )
                try:
                    from netspecter.ai.scanner import AsyncLLMAuditor

                    ai_auditor = AsyncLLMAuditor(timeout=timeout)
                    ai_rep = await ai_auditor.audit(
                        target_ai_url, check_package_hallucinations=True
                    )
                    if ai_rep.vulnerable_count > 0 or ai_rep.hallucinated_packages:
                        report.ai_report = ai_rep
                        for ai_finding in ai_rep.findings:
                            wf = ai_finding.to_web_finding(context.primary_web_url or target_ai_url)
                            context.all_findings.append(wf)
                            self._notify_finding(wf)
                        d_ai = context.add_decision(
                            phase=AutonomousPhase.AI_MODEL_REDTEAM,
                            trigger=f"AI/LLM Interface identified at {target_ai_url}",
                            action=f"Completed AI Red-Team Audit: {ai_rep.vulnerable_count} vector(s) breached, {len(ai_rep.hallucinated_packages)} slopsquatting package(s)",
                            reason="AI endpoints require adversarial guardrail testing to prevent system prompt extraction and supply chain takeover",
                            severity=DecisionSeverity.CRITICAL
                            if ai_rep.vulnerable_count > 0
                            else DecisionSeverity.TRIGGER,
                        )
                        self._notify_decision(d_ai)
                except Exception as e:
                    logger.debug("Autonomous AI red-teaming error: %s", e)

        # -------------------------------------------------------------
        # Phase 5: Context-Aware Targeted Vulnerability Probing (Nuclei Templates)
        # -------------------------------------------------------------
        if context.primary_web_url and active_templates:
            self._notify_phase(
                AutonomousPhase.TARGETED_VULN_AUDIT,
                "Selecting & firing targeted security templates matching identified technology stack...",
            )
            tags = self.decision_engine.select_vulnerability_templates(context)
            d_tpl = context.add_decision(
                phase=AutonomousPhase.TARGETED_VULN_AUDIT,
                trigger=f"Technology Profile: {', '.join(context.detected_technologies) or 'Standard Web'}",
                action=f"Filter and execute security templates matching tags: [{', '.join(tags)}]",
                reason="Targeted template execution prevents blind brute-forcing and focuses high-impact exploits",
                severity=DecisionSeverity.TRIGGER,
            )
            self._notify_decision(d_tpl)

            try:
                all_templates = TemplateLoader.load_builtin_templates()
                filtered = TemplateLoader.filter_templates(all_templates, tags=tags)
                if filtered:
                    headers_override: dict[str, str] | None = None
                    if context.detected_waf:
                        headers_override = WafPayloadMutator.generate_bypass_headers(
                            None, context.detected_waf
                        )

                    engine = TemplateEngine(
                        base_url=context.primary_web_url,
                        templates=filtered,
                        concurrency=8,
                        timeout=timeout,
                        headers=headers_override,
                    )
                    tpl_rep = await engine.run()
                    report.template_audit = tpl_rep
                    for f in tpl_rep.findings:
                        context.all_findings.append(f)
                        self._notify_finding(f)
            except Exception as e:
                logger.debug("Template engine error on %s: %s", context.primary_web_url, e)

        # -------------------------------------------------------------
        # Phase 6: Hunt & Live Verify Exposed Credentials
        # -------------------------------------------------------------
        self._notify_phase(
            AutonomousPhase.SECRET_LIVE_VERIFY,
            "Scanning attack surface artifacts for exposed API keys and verifying against live APIs...",
        )
        try:
            if context.primary_web_url:
                secret_scanner = AsyncSecretScanner(
                    target=context.primary_web_url,
                    crawl_report=report.crawl_audit,
                    concurrency=8,
                    timeout=timeout,
                )
                sec_rep = await secret_scanner.run()
                report.secret_report = sec_rep
                raw_findings = sec_rep.findings

                if raw_findings:
                    context.discovered_secrets = raw_findings
                    d_sec = context.add_decision(
                        phase=AutonomousPhase.SECRET_LIVE_VERIFY,
                        trigger=f"Identified {len(raw_findings)} potential secret token(s) across web responses",
                        action="Submit tokens to SecretVerifierRegistry for non-destructive live API validation",
                        reason="Live validation confirms real-world exploitation impact and eliminates false positives",
                        severity=DecisionSeverity.CRITICAL,
                    )
                    self._notify_decision(d_sec)

                    verifier_registry = get_default_registry()
                    verified = await verifier_registry.verify_findings_batch(raw_findings)
                    context.verified_secrets = verified

                    for s in verified:
                        f = s.to_web_finding()
                        context.all_findings.append(f)
                        self._notify_finding(f)
        except Exception as e:
            logger.debug("Secret hunting error on %s: %s", clean_target, e)

        # -------------------------------------------------------------
        # Phase 7: Multi-Cloud, Containers, DevOps & Serverless
        # -------------------------------------------------------------
        if active_cloud_audit:
            self._notify_phase(
                AutonomousPhase.CLOUD_BUCKET_AUDIT,
                "Auditing public cloud storage buckets, container daemons, DevOps portals & serverless URLs...",
            )
            brand_candidate = clean_target.split(".")[0] if "." in clean_target else clean_target
            if len(brand_candidate) >= 3 and not brand_candidate.isdigit():
                try:
                    cloud_auditor = AsyncCloudAuditor()
                    cloud_rep = await cloud_auditor.audit(
                        target=clean_target,
                        check_buckets=True,
                        check_containers=True,
                        check_devops=True,
                        check_serverless=True,
                        check_imds=True,
                    )
                    report.cloud_audit = cloud_rep
                    context.bucket_findings = cloud_rep.public_buckets
                    for cf in cloud_rep.all_findings:
                        wf = cf.to_web_finding()
                        context.all_findings.append(wf)
                        self._notify_finding(wf)
                except Exception as e:
                    logger.debug("Cloud infrastructure audit error on %s: %s", clean_target, e)

        # -------------------------------------------------------------
        # Phase 8: Consolidation, Attack Chaining & Executive Summary
        # -------------------------------------------------------------
        self._notify_phase(
            AutonomousPhase.CONSOLIDATION,
            "Compiling multi-vector assessment matrix and correlating attack chains...",
        )
        # Synthesize multi-stage offensive attack paths
        chains = VulnerabilityChainingEngine.correlate_findings(context.all_findings, report)
        report.vulnerability_chains = chains
        if chains:
            d_chain = context.add_decision(
                phase=AutonomousPhase.CONSOLIDATION,
                trigger=f"Correlated {len(chains)} multi-stage attack chain(s) from disparate findings",
                action=f"Synthesize Red-Team Exploit Narratives: {', '.join(c.title for c in chains[:2])}",
                reason="Multi-finding synergy proves compounding systemic risk and executive blast radius",
                severity=DecisionSeverity.CRITICAL,
            )
            self._notify_decision(d_chain)

        # Empirical Non-Destructive Exploit Verification
        confirmed_count = 0
        try:
            async with httpx.AsyncClient(verify=False, timeout=min(timeout, 6.0)) as v_client:
                for f in context.all_findings:
                    f_sev = getattr(f, "severity", None)
                    sev_str = getattr(f_sev, "value", str(f_sev)).lower()
                    if sev_str in ("critical", "high"):
                        v_res = await ExploitVerifier.verify_finding(
                            f, client=v_client, timeout=4.0
                        )
                        if v_res.verified:
                            confirmed_count += 1
            if confirmed_count > 0:
                d_ver = context.add_decision(
                    phase=AutonomousPhase.CONSOLIDATION,
                    trigger=f"Empirically validated {confirmed_count} high/critical finding(s) with benign non-destructive probes",
                    action="Attach reproducible Proof-of-Concepts (cURL, Python, Nuclei) and eliminate false-positive flags",
                    reason="Penetration testing standards require zero false-positive empirical verification",
                    severity=DecisionSeverity.CRITICAL,
                )
                self._notify_decision(d_ver)
        except Exception as e:
            logger.debug("Autonomous verification step error: %s", e)

        # Autonomous Threat Intelligence Prioritization
        kev_findings = [f for f in context.all_findings if getattr(f, "is_cisa_kev", False)]
        high_epss = [
            f
            for f in context.all_findings
            if getattr(f, "epss_score", 0.0) and getattr(f, "epss_score", 0.0) >= 0.10
        ]
        if kev_findings or high_epss:
            d_threat = context.add_decision(
                phase=AutonomousPhase.CONSOLIDATION,
                trigger=(
                    f"Threat Intelligence Alert: Identified {len(kev_findings)} CISA KEV active zero-day(s) "
                    f"and {len(high_epss)} weaponized exploit candidate(s) (EPSS >= 10%)"
                ),
                action="Elevate remediation priority to Critical Emergency Response Tier with CISA binding deadlines",
                reason="Actively exploited vulnerabilities present severe and immediate breach likelihood",
                severity=DecisionSeverity.CRITICAL,
            )
            self._notify_decision(d_threat)

        # Correlate Discovered CVEs with Global Ransomware Syndicates (LockBit, Akira, BlackCat, etc.)
        all_discovered_cves: list[str] = []
        for f in context.all_findings:
            cve_str = getattr(f, "cve_id", None) or getattr(f, "cve", None)
            if (
                cve_str
                and str(cve_str).upper().startswith("CVE-")
                and str(cve_str).upper() not in all_discovered_cves
            ):
                all_discovered_cves.append(str(cve_str).upper())

        if all_discovered_cves:
            try:
                from netspecter.intel.ransomware import RansomwareThreatEngine

                correlation = RansomwareThreatEngine().correlate_target_cves(
                    target=clean_target,
                    detected_cve_ids=all_discovered_cves,
                )
                report.threat_intel_correlation = correlation
                if correlation.matched_ransomware_groups:
                    d_ransom = context.add_decision(
                        phase=AutonomousPhase.CONSOLIDATION,
                        trigger=(
                            f"Ransomware Syndicate Correlation: {len(correlation.matched_ransomware_groups)} cartel(s) "
                            f"weaponize active target CVEs: {', '.join(correlation.actively_targeted_cves)}"
                        ),
                        action=f"Urgent Advisory: {correlation.urgency_recommendation}",
                        reason="Active ransomware campaigns represent immediate risk of complete enterprise encryption and extortion",
                        severity=DecisionSeverity.CRITICAL,
                    )
                    self._notify_decision(d_ransom)
            except Exception as e:
                logger.debug("Autonomous threat intel correlation error: %s", e)

        # Brand Protection & Typosquatting Reconnaissance
        if "." in clean_target and not clean_target.replace(".", "").isdigit():
            try:
                from netspecter.intel.typosquat import TyposquatEngine

                typo_engine = TyposquatEngine(concurrency=6, timeout=min(timeout, 2.0))
                typo_rep = await typo_engine.audit_domain(clean_target, max_candidates=15)
                report.typosquat_report = typo_rep
                if typo_rep.registered_domains:
                    d_typo = context.add_decision(
                        phase=AutonomousPhase.CONSOLIDATION,
                        trigger=f"Brand Protection Alert: Discovered {len(typo_rep.registered_domains)} actively registered lookalike domain(s)",
                        action=f"Flag {typo_rep.total_active_mail_domains} active mail exchanger(s) for brand defense triage",
                        reason="Adversaries register homoglyph lookalikes for spear-phishing and Business Email Compromise",
                        severity=DecisionSeverity.CRITICAL
                        if typo_rep.total_active_mail_domains > 0
                        else DecisionSeverity.TRIGGER,
                    )
                    self._notify_decision(d_typo)
            except Exception as e:
                logger.debug("Autonomous typosquatting error: %s", e)

        # Autonomous Remediation & Turnkey Patch Synthesis
        try:
            from netspecter.remediation.engine import AutonomousRemediationEngine

            rem_bundle = AutonomousRemediationEngine.synthesize_patches(
                context.all_findings,
                target=clean_target,
                output_dir="remediations",
            )
            report.remediation_bundle = rem_bundle
            report.remediation_patches = rem_bundle.patches
            if rem_bundle.patches:
                d_patch = context.add_decision(
                    phase=AutonomousPhase.CONSOLIDATION,
                    trigger=f"Synthesized {len(rem_bundle.patches)} machine-executable remediation patch(es) & Ansible playbook",
                    action=f"Export drop-in mitigation scripts to ./remediations/: {', '.join(p.file_name for p in rem_bundle.patches[:3])}",
                    reason="Autonomous penetration testing must provide immediate, turnkey engineering mitigations to collapse exploit chains",
                    severity=DecisionSeverity.CRITICAL,
                )
                self._notify_decision(d_patch)
        except Exception as e:
            logger.debug("Autonomous remediation synthesis error: %s", e)

        # -------------------------------------------------------------
        # Phase 9: Adversary Emulation & MITRE ATT&CK Posture Validation
        # -------------------------------------------------------------
        try:
            from netspecter.bas.engine import bas_engine

            findings_payload = [f.model_dump(mode="json") for f in context.all_findings]
            for h in report.hosts:
                for p in h.ports:
                    if p.service:
                        findings_payload.append(
                            {
                                "title": f"Open Service: {p.service.name} (Port {p.port})",
                                "severity": "MEDIUM" if p.port in (22, 3389, 445) else "INFO",
                                "description": p.service.product or "",
                            }
                        )

            bas_rep = bas_engine.simulate_adversary(
                target=clean_target,
                profile_id="full_spectrum",
                dry_run=True,
                target_findings=findings_payload,
            )
            report.bas_campaign = bas_rep
            d_bas = context.add_decision(
                phase=AutonomousPhase.CONSOLIDATION,
                trigger=f"Evaluated 14-Tactic MITRE ATT&CK Defense Posture across {bas_rep.total_techniques} TTPs",
                action=(
                    f"Postured Detection Score: {bas_rep.detection_posture_score:.1f}% | "
                    f"Prevention: {bas_rep.prevention_efficiency_score:.1f}% | "
                    f"Identified {bas_rep.blind_spot_count} Defense Blind Spot(s)"
                ),
                reason="Adversary emulation proves whether real-world threat actors can execute kill-chains unhindered",
                severity=DecisionSeverity.CRITICAL
                if bas_rep.blind_spot_count > 0
                else DecisionSeverity.TRIGGER,
            )
            self._notify_decision(d_bas)
        except Exception as e:
            logger.debug("Autonomous BAS emulation step error: %s", e)

        report.all_findings = list(context.all_findings)
        report.duration_seconds = round(time.perf_counter() - start_time, 2)
        report.calculate_summary()

        return context, report
