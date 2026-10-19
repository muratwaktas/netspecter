"""
NetSpecter Autonomous Decision Engine & Heuristic Reasoner.
Evaluates discovered target indicators, infers technology stacks,
and dynamically formulates targeted security audit workflows.
"""

from __future__ import annotations

import re

from netspecter.autonomous.models import (
    AutonomousDecision,
    AutonomousPhase,
    DecisionSeverity,
    TargetContext,
)


class DecisionEngine:
    """Heuristic rule-based reasoning engine for autonomous security auditing."""

    def evaluate_initial_target(
        self, target: str, context: TargetContext
    ) -> list[AutonomousDecision]:
        """Analyzes initial target input and decides first reconnaissance steps."""
        decisions: list[AutonomousDecision] = []

        is_ipv4 = bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", target.strip()))
        context.is_ip_input = is_ipv4

        if is_ipv4:
            d = context.add_decision(
                phase=AutonomousPhase.RECON_IP_DISCOVERY,
                trigger=f"Input is direct IP address '{target}'",
                action="Execute Reverse DNS (PTR) lookup & ASN attribution",
                reason="Direct IP target requires host identity and domain mapping to unlock web and DNS attack surface",
                severity=DecisionSeverity.INFO,
            )
            decisions.append(d)
        else:
            d = context.add_decision(
                phase=AutonomousPhase.RECON_IP_DISCOVERY,
                trigger=f"Input is hostname/domain '{target}'",
                action="Resolve A/AAAA DNS records & schedule subdomain discovery",
                reason="Domain target exposes perimeter DNS intelligence and email security boundaries (SPF/DMARC)",
                severity=DecisionSeverity.INFO,
            )
            decisions.append(d)

        # Plan adaptive port scanning
        d2 = context.add_decision(
            phase=AutonomousPhase.PORT_SERVICE_ENUM,
            trigger="Host identity registered",
            action="Launch adaptive multi-protocol port scanner with ZGrab2/NSE deep probes",
            reason="Service discovery with binary handshakes provides grounded software versions and CPE 2.3 fingerprints",
            severity=DecisionSeverity.TRIGGER,
        )
        decisions.append(d2)

        return decisions

    def evaluate_open_services(self, context: TargetContext) -> list[AutonomousDecision]:
        """Analyzes open ports and identified services to deduce next targeted actions."""
        decisions: list[AutonomousDecision] = []

        has_web = False
        has_tls = False

        for port_finding in context.open_ports:
            port = port_finding.port
            srv = port_finding.service
            srv_name = (srv.name if srv else "").lower()
            product = srv.product.lower() if (srv and srv.product) else ""

            # 1. Web Service Triggers (HTTP / HTTPS / Custom Web)
            if (
                port in (80, 443, 8080, 8443, 3000, 5000, 8000, 8888, 9000, 9090)
                or "http" in srv_name
            ):
                has_web = True
                scheme = (
                    "https"
                    if (port in (443, 8443) or "https" in srv_name or (srv and srv.ssl_enabled))
                    else "http"
                )
                web_url = (
                    f"{scheme}://{context.raw_target}:{port}"
                    if port not in (80, 443)
                    else f"{scheme}://{context.raw_target}"
                )
                if web_url not in context.web_candidates:
                    context.web_candidates.append(web_url)

                if srv and srv.ssl_enabled:
                    has_tls = True

            # 2. Redis Unauthenticated Datastore Trigger
            if port == 6379 or "redis" in srv_name or "redis" in product:
                d = context.add_decision(
                    phase=AutonomousPhase.TARGETED_VULN_AUDIT,
                    trigger=f"Port {port} running Redis In-Memory Datastore",
                    action="Schedule Unauthenticated Access & Memory Dump Audit (CWE-306)",
                    reason="Public Redis exposure frequently allows complete unauthenticated read/write access and remote code execution",
                    severity=DecisionSeverity.CRITICAL,
                )
                decisions.append(d)

            # 3. MongoDB Trigger
            if port in (27017, 27018) or "mongo" in srv_name or "mongo" in product:
                d = context.add_decision(
                    phase=AutonomousPhase.TARGETED_VULN_AUDIT,
                    trigger=f"Port {port} running MongoDB NoSQL Database",
                    action="Schedule Wire Protocol OP_MSG / OP_QUERY unauthenticated probe",
                    reason="Unrestricted MongoDB deployments expose collections and system admin databases",
                    severity=DecisionSeverity.CRITICAL,
                )
                decisions.append(d)

            # 4. SMB / CIFS Trigger
            if port in (445, 139) or "smb" in srv_name or "microsoft-ds" in srv_name:
                d = context.add_decision(
                    phase=AutonomousPhase.TARGETED_VULN_AUDIT,
                    trigger=f"Port {port} running SMB/CIFS Network File Sharing",
                    action="Schedule SMBv1 EternalBlue (MS17-010) & SMB Signing Requirement Audit",
                    reason="SMB services with SMBv1 enabled or signing disabled allow wormable RCE and NTLM relay attacks",
                    severity=DecisionSeverity.TRIGGER,
                )
                decisions.append(d)

            # 5. RDP Trigger
            if port == 3389 or "rdp" in srv_name or "ms-wbt-server" in srv_name:
                d = context.add_decision(
                    phase=AutonomousPhase.TARGETED_VULN_AUDIT,
                    trigger=f"Port {port} running Remote Desktop Protocol (RDP)",
                    action="Schedule RDP Network Level Authentication (NLA) & BlueKeep (CVE-2019-0708) Audit",
                    reason="Legacy RDP without NLA allows pre-authentication memory exploitation and password brute-forcing",
                    severity=DecisionSeverity.TRIGGER,
                )
                decisions.append(d)

        if has_web:
            https_cand = next((u for u in context.web_candidates if u.startswith("https://")), None)
            context.primary_web_url = https_cand or (
                context.web_candidates[0] if context.web_candidates else None
            )
            d_web = context.add_decision(
                phase=AutonomousPhase.PERIMETER_WAF_TLS,
                trigger=f"Discovered active web service(s): {', '.join(context.web_candidates)}",
                action="Deploy WAF fingerprinting shield inspection & attack surface crawler",
                reason="Web entrypoints require perimeter shield analysis and spidering to discover hidden assets",
                severity=DecisionSeverity.TRIGGER,
            )
            decisions.append(d_web)

        if has_tls:
            d_tls = context.add_decision(
                phase=AutonomousPhase.PERIMETER_WAF_TLS,
                trigger="Active TLS/SSL encryption detected on web perimeter",
                action="Audit TLS Cipher suites & harvest Subject Alternative Names (SANs) from X.509 cert",
                reason="Certificate SAN attributes frequently reveal unindexed internal domains and staging APIs",
                severity=DecisionSeverity.TRIGGER,
            )
            decisions.append(d_tls)

        return decisions

    def evaluate_tls_sans(
        self, san_domains: list[str], context: TargetContext
    ) -> list[AutonomousDecision]:
        """Harvests new domain attack surface from TLS certificate SANs."""
        decisions: list[AutonomousDecision] = []
        new_domains = [
            d for d in san_domains if d not in context.discovered_domains and not d.startswith("*")
        ]

        if new_domains:
            context.discovered_domains.extend(new_domains)
            d = context.add_decision(
                phase=AutonomousPhase.PERIMETER_WAF_TLS,
                trigger=f"X.509 Certificate contains {len(new_domains)} alternative domain(s): {', '.join(new_domains[:3])}",
                action="Expand target attack surface with newly discovered hostnames",
                reason="Subject Alternative Names expose microservices, admin portals, and external APIs sharing the certificate",
                severity=DecisionSeverity.NOTICE,
            )
            decisions.append(d)

        return decisions

    def evaluate_tech_stack_and_crawl(
        self,
        headers: dict[str, str],
        disclosed_paths: list[str],
        body_sample: str,
        context: TargetContext,
    ) -> list[AutonomousDecision]:
        """Infers technology frameworks and schedules context-aware vulnerability probes."""
        decisions: list[AutonomousDecision] = []
        techs: list[str] = list(context.detected_technologies)

        headers_str = " ".join(f"{k}: {v}" for k, v in headers.items()).lower()
        body_lower = body_sample.lower()

        # Spring Boot Detection
        if (
            "x-application-context" in headers_str
            or "whitelabel error page" in body_lower
            or any("actuator" in p for p in disclosed_paths)
        ):
            if "Spring Boot" not in techs:
                techs.append("Spring Boot")
                d = context.add_decision(
                    phase=AutonomousPhase.TECH_STACK_IDENT,
                    trigger="Spring Boot framework artifacts detected (Whitelabel / Actuator)",
                    action="Schedule Spring Actuator Exposure & Spring4Shell (CVE-2022-22965) Audit",
                    reason="Spring applications frequently expose actuator endpoints revealing heap dumps, env vars, and RCE vectors",
                    severity=DecisionSeverity.CRITICAL,
                )
                decisions.append(d)

        # WordPress Detection
        if "wp-content" in body_lower or "wp-includes" in body_lower or "wordpress" in headers_str:
            if "WordPress" not in techs:
                techs.append("WordPress")
                d = context.add_decision(
                    phase=AutonomousPhase.TECH_STACK_IDENT,
                    trigger="WordPress CMS signatures detected in HTML / assets",
                    action="Schedule WordPress User Enumeration (wp-json) & Plugin Vulnerability Audit",
                    reason="WordPress installations often run outdated third-party plugins with known SQLi/XSS vulnerabilities",
                    severity=DecisionSeverity.TRIGGER,
                )
                decisions.append(d)

        # PHP Detection
        if "php" in headers_str or "x-powered-by: php" in headers_str:
            if "PHP" not in techs:
                techs.append("PHP")

        # Apache Detection
        if "server: apache" in headers_str or "apache" in headers_str:
            if "Apache HTTP Server" not in techs:
                techs.append("Apache HTTP Server")

        # Nginx Detection
        if "server: nginx" in headers_str or "nginx" in headers_str:
            if "nginx" not in techs:
                techs.append("nginx")

        context.detected_technologies = techs

        # Disclosed sensitive paths triggers
        for path in disclosed_paths:
            if ".env" in path:
                d_env = context.add_decision(
                    phase=AutonomousPhase.SECRET_LIVE_VERIFY,
                    trigger="Exposed environment configuration file '.env' detected",
                    action="Extract cloud credentials and pass to Live Token Verifier",
                    reason=".env files leak database passwords, cloud tokens (AWS, Stripe, Slack) requiring active verification",
                    severity=DecisionSeverity.CRITICAL,
                )
                decisions.append(d_env)
                break
            elif ".git" in path:
                d_git = context.add_decision(
                    phase=AutonomousPhase.TARGETED_VULN_AUDIT,
                    trigger="Publicly accessible Git metadata directory '.git/HEAD' detected",
                    action="Flag critical repository source code exposure (CWE-538)",
                    reason="Exposed .git folders allow unauthenticated attackers to download entire application source code",
                    severity=DecisionSeverity.CRITICAL,
                )
                decisions.append(d_git)
                break
            elif "swagger" in path or "openapi" in path:
                d_api = context.add_decision(
                    phase=AutonomousPhase.TARGETED_VULN_AUDIT,
                    trigger="REST OpenAPI / Swagger contract definition found",
                    action="Launch OWASP API Security Top 10 contract audit",
                    reason="Public Swagger files expose undocumented backend endpoints and broken object-level authorization risks",
                    severity=DecisionSeverity.TRIGGER,
                )
                decisions.append(d_api)
                break

        return decisions

    def select_vulnerability_templates(self, context: TargetContext) -> list[str]:
        """Returns specific template IDs or tags matching the detected technology context."""
        tags: list[str] = ["cve", "misconfig", "exposure"]

        for tech in context.detected_technologies:
            tech_lower = tech.lower()
            if "spring" in tech_lower:
                tags.extend(["spring", "actuator", "cve-2022-22965"])
            elif "wordpress" in tech_lower:
                tags.extend(["wordpress", "wp"])
            elif "apache" in tech_lower:
                tags.extend(["apache", "cve-2021-41773"])
            elif "php" in tech_lower:
                tags.extend(["php"])

        return list(dict.fromkeys(tags))
