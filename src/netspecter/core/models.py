"""
NetSpecter Core Data Models.
Defines strongly-typed, validated Pydantic schemas for targets, hosts, ports,
services, web vulnerabilities, TLS metrics, and aggregated scan reports.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator


class RiskSeverity(StrEnum):
    """Normalized vulnerability and risk severity levels based on CVSS."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def color(self) -> str:
        colors = {
            RiskSeverity.INFO: "bright_cyan",
            RiskSeverity.LOW: "green",
            RiskSeverity.MEDIUM: "yellow",
            RiskSeverity.HIGH: "bright_red",
            RiskSeverity.CRITICAL: "bold red on white",
        }
        return colors.get(self, "white")

    @property
    def badge_class(self) -> str:
        return f"badge-{self.value.lower()}"

    @property
    def numeric_weight(self) -> int:
        weights = {
            RiskSeverity.INFO: 0,
            RiskSeverity.LOW: 1,
            RiskSeverity.MEDIUM: 2,
            RiskSeverity.HIGH: 3,
            RiskSeverity.CRITICAL: 4,
        }
        return weights.get(self, 0)


class PortStatus(StrEnum):
    """Port state definitions."""

    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


class ServiceInfo(BaseModel):
    """Identified service, banner, and protocol fingerprint information."""

    name: str = "unknown"
    port: int | None = None
    banner: str | None = None
    product: str | None = None
    version: str | None = None
    extra_info: str | None = None
    ssl_enabled: bool = False
    cpe: str | None = None
    os_family: str | None = None
    device_type: str | None = None
    tls_cert_subject: str | None = None
    tls_cert_issuer: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    cves: list[str] = Field(default_factory=list)

    def summary(self) -> str:
        """Formatted human-readable service summary."""
        parts = [self.name]
        if self.product:
            parts.append(self.product)
        if self.version:
            parts.append(f"v{self.version}")
        if self.ssl_enabled:
            parts.append("(TLS/SSL)")
        if self.cves:
            parts.append(f"[{len(self.cves)} CVEs]")
        return " ".join(parts)


class PortFinding(BaseModel):
    """Individual port probe result."""

    model_config = ConfigDict(extra="allow")

    port: int
    protocol: str = "tcp"
    status: PortStatus = PortStatus.OPEN
    state: str | None = None
    banner: str | None = None
    service: Any = Field(default_factory=ServiceInfo)
    response_time_ms: float = 0.0

    @model_validator(mode="before")
    @classmethod
    def normalize_port_finding(cls, data: Any) -> Any:
        if isinstance(data, dict):
            data = dict(data)
            if "state" in data and "status" not in data:
                state_val = str(data.pop("state")).lower()
                data["status"] = state_val
            if data.get("service") is None and "service" in data:
                data.pop("service")
            elif isinstance(data.get("service"), str):
                srv_name = data["service"]
                banner_val = data.pop("banner", None)
                data["service"] = ServiceInfo(name=srv_name, banner=banner_val)
            elif isinstance(data.get("service"), dict):
                data["service"] = ServiceInfo(**data["service"])
            elif "banner" in data:
                b_val = data.pop("banner")
                if isinstance(data.get("service"), ServiceInfo):
                    data["service"].banner = b_val
        return data


PortService = PortFinding


class PortScanReport(BaseModel):
    """Port scanning audit report."""

    model_config = ConfigDict(extra="allow", arbitrary_types_allowed=True)

    target: str = ""
    target_ip: str = ""
    open_ports: list[int] = Field(default_factory=list)
    services: list[PortFinding] = Field(default_factory=list)


class HostFinding(BaseModel):
    """Aggregated host discovery and port scan information."""

    model_config = ConfigDict(extra="allow")

    ip: str
    hostname: str | None = None
    host: str | None = None
    mac_address: str | None = None
    vendor: str | None = None
    is_up: bool = True
    latency_ms: float = 0.0
    os_match: str | None = None
    ports: list[PortFinding] = Field(default_factory=list)

    def __init__(
        self,
        ip: str,
        hostname: str | None = None,
        host: str | None = None,
        mac_address: str | None = None,
        vendor: str | None = None,
        is_up: bool = True,
        is_alive: bool | None = None,
        latency_ms: float = 0.0,
        os_match: str | None = None,
        os_guess: str | None = None,
        ports: list[PortFinding] | None = None,
        open_ports: list[Any] | None = None,
        **data: Any,
    ) -> None:
        if is_alive is not None:
            is_up = is_alive
        if os_guess is not None and os_match is None:
            os_match = os_guess
        if open_ports is not None and ports is None:
            ports = open_ports
        if host is not None and hostname is None:
            hostname = host
        super().__init__(
            ip=ip,
            hostname=hostname,
            host=host,
            mac_address=mac_address,
            vendor=vendor,
            is_up=is_up,
            latency_ms=latency_ms,
            os_match=os_match,
            ports=ports or [],
            **data,
        )

    @model_validator(mode="before")
    @classmethod
    def normalize_host_finding(cls, data: Any) -> Any:
        if isinstance(data, dict):
            data = dict(data)
            if "host" in data and not data.get("hostname"):
                data["hostname"] = data.pop("host")
            if "open_ports" in data and not data.get("ports"):
                data["ports"] = data.pop("open_ports")
            if "is_alive" in data and "is_up" not in data:
                data["is_up"] = data.pop("is_alive")
            if "os_guess" in data and not data.get("os_match"):
                data["os_match"] = data.pop("os_guess")
        return data

    @property
    def is_alive(self) -> bool:
        return self.is_up

    @property
    def os_guess(self) -> str | None:
        return self.os_match

    @property
    def open_ports(self) -> list[PortFinding]:
        return [p for p in self.ports if p.status == PortStatus.OPEN]


class SecurityHeaderAudit(BaseModel):
    """Audit result for an individual HTTP security header."""

    header_name: str
    expected: str
    present: bool
    actual_value: str | None = None
    severity: RiskSeverity = RiskSeverity.LOW
    description: str
    recommendation: str


class CookieAudit(BaseModel):
    """Audit result for browser cookie security attributes."""

    name: str
    domain: str | None = None
    path: str | None = None
    secure: bool = False
    httponly: bool = False
    samesite: str | None = None
    severity: RiskSeverity = RiskSeverity.INFO
    issues: list[str] = Field(default_factory=list)
    recommendation: str | None = None


class TlsCertificateInfo(BaseModel):
    """Parsed SSL/TLS Certificate and encryption attributes."""

    subject_cn: str | None = None
    subject_alt_names: list[str] = Field(default_factory=list)
    issuer: str | None = None
    version: str | None = None
    cipher_suite: str | None = None
    valid_from: datetime | None = None
    valid_to: datetime | None = None
    days_left: int | None = None
    is_expired: bool = False
    self_signed: bool = False
    grade: str = "A"
    issues: list[str] = Field(default_factory=list)


class WebFinding(BaseModel):
    """Web vulnerability or configuration finding."""

    model_config = ConfigDict(extra="allow")

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    category: str = "web"
    title: str
    severity: RiskSeverity
    endpoint: str = "/"
    parameter: str | None = None
    description: str = ""
    impact: str | None = None
    evidence: str | None = None
    remediation: str = "Review and remediate finding."
    owasp_tag: str | None = None
    cwe_id: str | None = None
    rule_id: str | None = None
    target_url: str | None = None
    url: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    owasp_category: str | None = None
    cve_id: str | None = None
    cve: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    is_cisa_kev: bool = False
    cisa_due_date: str | None = None
    poc_url: str | None = None
    poc_available: bool = False
    fixed_version: str | None = None
    deep_analysis: Any | None = Field(
        default=None,
        description="Detailed component location, RCA, attack scenario, and multi-language remediation playbook",
    )

    def get_deep_analysis(self) -> Any:
        """Lazily evaluates and caches the deep diagnostic artifact."""
        if self.deep_analysis is None:
            from netspecter.audit.deep_analyzer import DeepFindingAnalyzer

            self.deep_analysis = DeepFindingAnalyzer.analyze(self)
        elif isinstance(self.deep_analysis, dict):
            from netspecter.audit.deep_models import DeepFindingDiagnostic

            try:
                self.deep_analysis = DeepFindingDiagnostic.model_validate(self.deep_analysis)
            except Exception:
                from netspecter.audit.deep_analyzer import DeepFindingAnalyzer

                self.deep_analysis = DeepFindingAnalyzer.analyze(self)
        return self.deep_analysis

    @model_validator(mode="before")
    @classmethod
    def normalize_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            data = dict(data)
            url_val = data.get("url") or data.get("target_url")
            endpoint_val = data.get("endpoint")
            if url_val and (not endpoint_val or endpoint_val == "/"):
                data["endpoint"] = url_val
            elif not endpoint_val:
                data["endpoint"] = "/"
            if "owasp_category" in data and not data.get("owasp_tag"):
                data["owasp_tag"] = data["owasp_category"]
            if "cve" in data and not data.get("cve_id"):
                data["cve_id"] = data["cve"]
            elif "cve_id" in data and not data.get("cve"):
                data["cve"] = data["cve_id"]
            if "severity" in data and isinstance(data["severity"], str):
                data["severity"] = data["severity"].upper()
        return data


class WebAuditReport(BaseModel):
    """Comprehensive web security audit results for a target URL."""

    model_config = ConfigDict(extra="allow", arbitrary_types_allowed=True)

    target_url: str = ""
    status_code: int = 0
    server_banner: str | None = None
    tech_stack: list[str] = Field(default_factory=list)
    headers_audit: list[SecurityHeaderAudit] = Field(default_factory=list)
    cookies_audit: list[CookieAudit] = Field(default_factory=list)
    tls_audit: TlsCertificateInfo | None = None
    findings: list[WebFinding] = Field(default_factory=list)


class ScanSummary(BaseModel):
    """High-level metrics summarizing scan outcome."""

    total_hosts_probed: int = 0
    hosts_up: int = 0
    total_ports_scanned: int = 0
    open_ports_count: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    medium_findings: int = 0
    low_findings: int = 0
    info_findings: int = 0
    cve_count: int = 0
    cisa_kev_count: int = 0
    weaponized_epss_count: int = 0


class DnsRecord(BaseModel):
    """Individual DNS resource record."""

    record_type: str
    value: str
    ttl: int = 300


class EmailSecurityAudit(BaseModel):
    """Email spoofing prevention auditing (SPF & DMARC)."""

    has_spf: bool = False
    spf_record: str | None = None
    has_dmarc: bool = False
    dmarc_record: str | None = None
    dmarc_policy: str | None = None
    issues: list[str] = Field(default_factory=list)


class SubdomainFinding(BaseModel):
    """Discovered subdomain asset."""

    model_config = ConfigDict(extra="allow")

    subdomain: str
    ips: list[str] = Field(default_factory=list)
    cname: str | None = None
    is_takeover_vulnerable: bool = False
    takeover_provider: str | None = None

    @model_validator(mode="before")
    @classmethod
    def normalize_subdomain_finding(cls, data: Any) -> Any:
        if isinstance(data, str):
            return {"subdomain": data}
        return data

    def __hash__(self) -> int:
        return hash(self.subdomain)

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, SubdomainFinding):
            return self.subdomain == other.subdomain
        if isinstance(other, str):
            return self.subdomain == other
        return False

    def __str__(self) -> str:
        return self.subdomain

    def strip(self, *args: Any, **kwargs: Any) -> str:
        return self.subdomain.strip(*args, **kwargs)

    def lower(self) -> str:
        return self.subdomain.lower()

    def split(self, *args: Any, **kwargs: Any) -> list[str]:
        return self.subdomain.split(*args, **kwargs)


class DnsAuditReport(BaseModel):
    """Aggregated DNS reconnaissance and vulnerability audit report."""

    model_config = ConfigDict(extra="allow")

    domain: str
    records: list[DnsRecord] = Field(default_factory=list)
    nameservers: list[str] = Field(default_factory=list)
    mail_security: EmailSecurityAudit = Field(default_factory=EmailSecurityAudit)
    zone_transfer_vulnerable: bool = False
    zone_transfer_records_count: int = 0
    subdomains: list[Any] = Field(default_factory=list)
    spf_record: str | None = None
    dmarc_record: str | None = None
    mx_records: list[str] = Field(default_factory=list)
    txt_records: list[str] = Field(default_factory=list)
    spf_valid: bool = False
    dmarc_valid: bool = False

    @property
    def discovered_subdomains(self) -> list[str]:
        results: list[str] = []
        for s in self.subdomains:
            if isinstance(s, str):
                results.append(s)
            elif hasattr(s, "subdomain"):
                results.append(str(s.subdomain))
            elif isinstance(s, dict) and "subdomain" in s:
                results.append(str(s["subdomain"]))
        return results

    @model_validator(mode="before")
    @classmethod
    def normalize_dns_report(cls, data: Any) -> Any:
        if isinstance(data, dict):
            data = dict(data)
            subs = data.get("subdomains")
            if isinstance(subs, list):
                norm_subs = []
                for s in subs:
                    if isinstance(s, str):
                        norm_subs.append(SubdomainFinding(subdomain=s))
                    elif isinstance(s, dict):
                        norm_subs.append(SubdomainFinding(**s))
                    else:
                        norm_subs.append(s)
                data["subdomains"] = norm_subs
            spf = data.get("spf_record")
            dmarc = data.get("dmarc_record")
            if spf or dmarc:
                mail_sec = data.get("mail_security")
                if not mail_sec:
                    data["mail_security"] = {
                        "has_spf": bool(spf),
                        "spf_record": spf,
                        "has_dmarc": bool(dmarc),
                        "dmarc_record": dmarc,
                    }
                elif isinstance(mail_sec, dict):
                    if spf:
                        mail_sec["spf_record"] = spf
                        mail_sec["has_spf"] = True
                    if dmarc:
                        mail_sec["dmarc_record"] = dmarc
                        mail_sec["has_dmarc"] = True
        return data


class WafMatch(BaseModel):
    """Identified WAF or CDN provider match."""

    provider: str
    confidence: float = Field(default=0.0, ge=0.0, le=100.0)
    category: str = "WAF"  # WAF, CDN, Reverse Proxy
    matched_headers: list[str] = Field(default_factory=list)
    matched_cookies: list[str] = Field(default_factory=list)
    matched_body: list[str] = Field(default_factory=list)
    block_status_code: int | None = None


class WafAuditReport(BaseModel):
    """Comprehensive WAF and CDN detection results."""

    model_config = ConfigDict(extra="allow")

    target_url: str
    detected: bool = False
    primary_waf: str | None = None
    waf_name: str | None = None
    confidence: float = 0.0
    matched_signatures: list[str] = Field(default_factory=list)
    all_matches: list[WafMatch] = Field(default_factory=list)
    supports_challenge: bool = False
    evidence_summary: list[str] = Field(default_factory=list)


class FormInput(BaseModel):
    """Input field inside a web form."""

    name: str = ""
    input_type: str = "text"
    value: str | None = None
    is_sensitive: bool = False


class DiscoveredForm(BaseModel):
    """Parsed HTML form with automated security posture analysis."""

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    page_url: str
    action_url: str
    method: str = "GET"
    enctype: str = "application/x-www-form-urlencoded"
    has_csrf_token: bool = False
    csrf_token_field: str | None = None
    inputs: list[FormInput] = Field(default_factory=list)
    has_password_field: bool = False
    is_insecure_transmission: bool = False
    issues: list[str] = Field(default_factory=list)


class DiscoveredEndpoint(BaseModel):
    """Discovered web URL / endpoint with metadata."""

    url: str
    method: str = "GET"
    status_code: int = 0
    content_type: str | None = None
    content_length: int = 0
    title: str | None = None
    depth: int = 0
    source_url: str | None = None
    parameters: list[str] = Field(default_factory=list)
    sensitive_parameters: list[str] = Field(default_factory=list)


class ApiSpecFinding(BaseModel):
    """Exposed API specification, schema, or actuator endpoint."""

    endpoint: str
    spec_type: str  # Swagger UI, OpenAPI JSON, GraphQL Introspection, Spring Actuator
    status_code: int
    exposed: bool = False
    details: str | None = None


class CrawlAuditReport(BaseModel):
    """Comprehensive attack surface map generated by web crawler."""

    target_url: str
    base_domain: str
    max_depth: int = 2
    total_crawled: int = 0
    server_banner: str | None = None
    endpoints: list[DiscoveredEndpoint] = Field(default_factory=list)
    forms: list[DiscoveredForm] = Field(default_factory=list)
    api_surfaces: list[ApiSpecFinding] = Field(default_factory=list)
    disallowed_robot_paths: list[str] = Field(default_factory=list)
    findings: list[WebFinding] = Field(default_factory=list)


class NetSpecterReport(BaseModel):
    """Root container for all scan and audit activities."""

    model_config = ConfigDict(extra="allow", arbitrary_types_allowed=True)

    report_id: str = Field(default_factory=lambda: str(uuid4()))
    title: str = "NetSpecter Security Assessment Report"
    target: str = ""
    scan_type: str = "comprehensive"
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    duration_seconds: float = 0.0
    summary: ScanSummary = Field(default_factory=ScanSummary)
    hosts: list[HostFinding] = Field(default_factory=list)
    web_audits: list[Any] = Field(default_factory=list)
    dns_audit: DnsAuditReport | None = None
    dns_recon: DnsAuditReport | None = None
    port_scan: PortScanReport | None = None
    host_discovery: HostFinding | None = None
    waf_audit: WafAuditReport | None = None
    crawl_audit: CrawlAuditReport | None = None
    cloud_audit: Any | None = None
    tls_audit: Any | None = None
    secret_report: Any | None = None
    secret_audit: Any | None = None
    template_audit: Any | None = None
    template_report: Any | None = None
    crypto_audit: Any | None = None
    all_findings: list[WebFinding] = Field(default_factory=list)
    web_findings: list[WebFinding] = Field(default_factory=list)
    vulnerability_chains: list[Any] = Field(default_factory=list)
    remediation_bundle: Any | None = None
    remediation_patches: list[Any] = Field(default_factory=list)
    bas_campaign: Any | None = None
    bas_report: Any | None = None
    subdomains: list[str] = Field(default_factory=list)
    surface_graph: Any | None = None
    takeover_findings: list[Any] = Field(default_factory=list)
    threat_intel_correlation: Any | None = None
    typosquat_report: Any | None = None
    iot_report: Any | None = None
    ai_report: Any | None = None
    supplychain_report: Any | None = None
    k8s_report: Any | None = None
    evasion_report: Any | None = None
    cloud_security_report: Any | None = None
    cloud_cspm_report: Any | None = None
    api_specter_report: Any | None = None
    soar_report: Any | None = None
    zero_trust_report: Any | None = None
    deception_report: Any | None = None
    traffic_report: Any | None = None
    web_audit: Any | None = Field(default=None, exclude=True)

    crawl_report: Any | None = Field(default=None, exclude=True)
    scan_duration_seconds: float | None = Field(default=None, exclude=True)
    findings: list[Any] | None = Field(default=None, exclude=True)

    @property
    def created_at(self) -> datetime:
        return self.started_at

    @model_validator(mode="before")
    @classmethod
    def normalize_report(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "web_audit" in data:
                wa = data.pop("web_audit")
                if wa is not None:
                    data.setdefault("web_audits", []).append(wa)
                    if isinstance(wa, WebFinding):
                        data.setdefault("all_findings", []).append(wa)
                    elif isinstance(wa, dict) and "title" in wa and "severity" in wa:
                        data.setdefault("all_findings", []).append(wa)
            if "crawl_report" in data:
                cr = data.pop("crawl_report")
                if cr is not None and "crawl_audit" not in data:
                    data["crawl_audit"] = cr
            if "scan_duration_seconds" in data:
                sds = data.pop("scan_duration_seconds")
                if sds is not None and (
                    "duration_seconds" not in data or data.get("duration_seconds") == 0.0
                ):
                    data["duration_seconds"] = sds
            if "findings" in data:
                extra_findings = data.pop("findings")
                if extra_findings:
                    data.setdefault("all_findings", []).extend(extra_findings)
            if "dns_recon" in data and "dns_audit" not in data:
                data["dns_audit"] = data.get("dns_recon")
            if "dns_audit" in data and "dns_recon" not in data:
                data["dns_recon"] = data.get("dns_audit")
            if "port_scan" in data and "hosts" not in data:
                ps = data.get("port_scan")
                if isinstance(ps, dict):
                    data["hosts"] = [HostFinding(ip=ps.get("target_ip", "127.0.0.1"), is_up=True)]
                elif hasattr(ps, "target_ip"):
                    data["hosts"] = [
                        HostFinding(ip=getattr(ps, "target_ip", "127.0.0.1"), is_up=True)
                    ]
            if "host_discovery" in data and "hosts" not in data:
                hd = data.get("host_discovery")
                if isinstance(hd, HostFinding):
                    data["hosts"] = [hd]
            if "web_audits" in data:
                converted: list[Any] = []
                for item in data["web_audits"]:
                    if hasattr(item, "findings") and not isinstance(item, (dict, BaseModel)):
                        converted.append({"findings": getattr(item, "findings", [])})
                    else:
                        converted.append(item)
                data["web_audits"] = converted
        return data

    def calculate_summary(self) -> None:
        """Recalculate summary metrics from aggregated data."""
        self.summary.total_hosts_probed = len(self.hosts)
        self.summary.hosts_up = sum(1 for h in self.hosts if h.is_up)
        self.summary.total_ports_scanned = sum(len(h.ports) for h in self.hosts)
        self.summary.open_ports_count = sum(len(h.open_ports) for h in self.hosts)

        # Aggregate findings
        all_f: list[WebFinding] = list(self.all_findings)
        for web in self.web_audits:
            wf = getattr(web, "findings", None)
            if wf is None and isinstance(web, dict):
                wf = web.get("findings", [])
            for item in wf or []:
                parsed_finding: WebFinding | None = None
                if isinstance(item, WebFinding):
                    parsed_finding = item
                elif isinstance(item, dict):
                    try:
                        parsed_finding = WebFinding.model_validate(item)
                    except Exception:
                        continue
                if parsed_finding is not None and parsed_finding not in all_f:
                    all_f.append(parsed_finding)
        if self.crawl_audit:
            for item in self.crawl_audit.findings:
                parsed_cf: WebFinding | None = None
                if isinstance(item, WebFinding):
                    parsed_cf = item
                elif isinstance(item, dict):
                    try:
                        parsed_cf = WebFinding.model_validate(item)
                    except Exception:
                        continue
                if parsed_cf is not None and parsed_cf not in all_f:
                    all_f.append(parsed_cf)

        # Ingest IoT & Industrial Control System findings
        if self.iot_report:
            iot_findings = getattr(self.iot_report, "findings", []) or []
            for item in iot_findings:
                iot_wf: WebFinding | None = None
                if hasattr(item, "to_web_finding"):
                    iot_wf = item.to_web_finding()
                elif isinstance(item, dict):
                    try:
                        iot_wf = WebFinding.model_validate(item)
                    except Exception:
                        pass
                elif isinstance(item, WebFinding):
                    iot_wf = item
                if iot_wf is not None and iot_wf not in all_f:
                    all_f.append(iot_wf)

        # Ingest AI & Large Language Model Red-Teaming findings
        if self.ai_report:
            target_str = self.target or getattr(self.ai_report, "target_url", "")
            ai_findings = getattr(self.ai_report, "findings", []) or []
            for item in ai_findings:
                ai_wf: WebFinding | None = None
                if hasattr(item, "to_web_finding"):
                    ai_wf = item.to_web_finding(target_str)
                elif isinstance(item, dict):
                    try:
                        ai_wf = WebFinding.model_validate(item)
                    except Exception:
                        pass
                elif isinstance(item, WebFinding):
                    ai_wf = item
                if ai_wf is not None and ai_wf not in all_f:
                    all_f.append(ai_wf)

            # Ingest identified package hallucination / slopsquatting risks
            for pkg in getattr(self.ai_report, "hallucinated_packages", []) or []:
                pkg_name = getattr(pkg, "package_name", "unknown")
                pkg_eco = getattr(pkg, "ecosystem", "pypi")
                rec_act = getattr(pkg, "recommended_action", "Register placeholder package")
                pkg_f = WebFinding(
                    id=f"AI-SLOP-{pkg_name[:8].upper()}",
                    url=target_str,
                    endpoint=f"/ai-packages/{pkg_name}",
                    severity=RiskSeverity.HIGH,
                    title=f"[AI SUPPLY CHAIN] Package Hallucination: {pkg_name} ({pkg_eco})",
                    description=(
                        f"Model generated references to non-existent package '{pkg_name}' on {pkg_eco}. "
                        "Threat actors can exploit slopsquatting to execute arbitrary code."
                    ),
                    impact="Supply chain compromise via dependency hallucination / slopsquatting package takeover.",
                    remediation=rec_act,
                    owasp_tag="LLM05: Supply Chain Vulnerabilities",
                )
                if pkg_f not in all_f:
                    all_f.append(pkg_f)

        # Ingest Brand Defense & Typosquatting findings
        if self.typosquat_report:
            target_domain = (
                getattr(self.typosquat_report, "target_domain", "") or self.target or "target.corp"
            )
            for reg in getattr(self.typosquat_report, "registered_domains", []) or []:
                domain_name = getattr(reg, "domain", "unknown")
                p_type = getattr(reg, "permutation_type", "lookalike")
                p_type_val = getattr(p_type, "value", str(p_type))
                ips = getattr(reg, "ip_addresses", []) or []
                has_mail = getattr(reg, "has_active_mail", False)
                risk_lvl = getattr(reg, "risk_level", "HIGH")
                risk_lvl_val = getattr(risk_lvl, "value", str(risk_lvl)).upper()
                sev = (
                    RiskSeverity.CRITICAL
                    if (has_mail and risk_lvl_val in ("CRITICAL", "HIGH"))
                    else RiskSeverity.HIGH
                )
                clean_d = "".join(c for c in domain_name if c.isalnum())[:8].upper()
                typo_f = WebFinding(
                    id=f"INTEL-TYPO-{clean_d}",
                    url=f"https://{domain_name}",
                    endpoint=domain_name,
                    severity=sev,
                    title=f"[BRAND DEFENSE] Active Phishing/Lookalike Domain: {domain_name}",
                    description=(
                        f"Permuted domain '{domain_name}' ({p_type_val}) targeting '{target_domain}' is actively registered "
                        f"and resolves to {', '.join(ips) if ips else 'live DNS'}. Active Mail (MX): {has_mail}."
                    ),
                    impact=(
                        "Adversaries can launch high-credibility spear-phishing campaigns, Business Email Compromise (BEC), "
                        "and user credential harvesting impersonating corporate identity."
                    ),
                    remediation="Configure domain registrar brand monitoring, deploy strict DMARC enforcement, and initiate ICANN UDRP dispute procedures.",
                    owasp_tag="A01: Phishing & Brand Impersonation",
                )
                if typo_f not in all_f:
                    all_f.append(typo_f)

        # Ingest Threat Intelligence & Ransomware Syndicate Correlation findings
        if self.threat_intel_correlation:
            matched_groups = (
                getattr(self.threat_intel_correlation, "matched_ransomware_groups", []) or []
            )
            active_cves = getattr(self.threat_intel_correlation, "actively_targeted_cves", []) or []
            if matched_groups and active_cves:
                for group in matched_groups:
                    group_name = getattr(group, "actor_name", "Unknown Cartel")
                    weaponized = getattr(group, "weaponized_cves", []) or []
                    overlap = [c for c in weaponized if c in active_cves]
                    if not overlap:
                        overlap = weaponized[:3]
                    tactics = getattr(group, "extortion_tactics", []) or ["Double Extortion"]
                    actor_id = getattr(group, "actor_id", "CARTEL")
                    clean_id = "".join(c for c in actor_id.replace("ACTOR-", "") if c.isalnum())[
                        :8
                    ].upper()
                    threat_f = WebFinding(
                        id=f"INTEL-RANSOM-{clean_id}",
                        url=self.target or "https://target.corp",
                        endpoint=self.target or "Target Perimeter",
                        severity=RiskSeverity.CRITICAL,
                        title=f"[THREAT INTEL] Active Ransomware Syndicate Exploitation: {group_name}",
                        description=(
                            f"Syndicate '{group_name}' actively weaponizes CVEs ({', '.join(overlap)}) currently present on "
                            f"target perimeter. Tactics: {', '.join(tactics)}. Summary: {getattr(group, 'summary', '')}"
                        ),
                        impact=(
                            "Critical risk of unauthenticated extortion attack, network-wide file encryption, TOR leak site exposure, "
                            "and prolonged operational downtime."
                        ),
                        remediation="Emergency 24-48h patching SLA for weaponized CVEs, implement strict network segmentation, and enforce offline immutable backups.",
                        cve_id=overlap[0] if overlap else None,
                        owasp_tag="A06: Vulnerable and Outdated Components",
                    )
                    if threat_f not in all_f:
                        all_f.append(threat_f)

        # Ingest Software Supply Chain & CI/CD Pipeline findings
        if self.supplychain_report:
            target_str = self.target or getattr(
                self.supplychain_report, "target_path", "software-supply-chain"
            )
            sc_findings = getattr(self.supplychain_report, "findings", []) or []
            for item in sc_findings:
                sc_wf: WebFinding | None = None
                if hasattr(item, "to_web_finding"):
                    sc_wf = item.to_web_finding(target_str)
                elif isinstance(item, dict):
                    try:
                        sc_wf = WebFinding.model_validate(item)
                    except Exception:
                        pass
                elif isinstance(item, WebFinding):
                    sc_wf = item
                if sc_wf is not None and sc_wf not in all_f:
                    all_f.append(sc_wf)

        # Ingest Kubernetes & Cloud-Native Security Suite (KubeSpecter) findings
        if self.k8s_report:
            k8s_findings = getattr(self.k8s_report, "core_findings", []) or []
            for item in k8s_findings:
                k8s_wf: WebFinding | None = None
                if hasattr(item, "to_web_finding"):
                    k8s_wf = item.to_web_finding()
                elif isinstance(item, dict):
                    try:
                        k8s_wf = WebFinding.model_validate(item)
                    except Exception:
                        pass
                elif isinstance(item, WebFinding):
                    k8s_wf = item
                if k8s_wf is not None and k8s_wf not in all_f:
                    all_f.append(k8s_wf)

        # Ingest EDR/AV Defense Evasion & Adversary Emulation findings
        if self.evasion_report:
            ev_findings = getattr(self.evasion_report, "core_findings", []) or []
            if not ev_findings and hasattr(self.evasion_report, "to_web_findings"):
                ev_findings = self.evasion_report.to_web_findings()
            for item in ev_findings:
                ev_wf: WebFinding | None = None
                if hasattr(item, "to_web_finding"):
                    ev_wf = item.to_web_finding()
                elif isinstance(item, dict):
                    try:
                        ev_wf = WebFinding.model_validate(item)
                    except Exception:
                        pass
                elif isinstance(item, WebFinding):
                    ev_wf = item
                if ev_wf is not None and ev_wf not in all_f:
                    all_f.append(ev_wf)

        # Ingest Multi-Cloud CSPM & CIEM (CloudSpecter) findings
        if self.cloud_security_report:
            cloud_findings = getattr(self.cloud_security_report, "cspm_findings", []) or []
            ciem_findings = getattr(self.cloud_security_report, "ciem_escalations", []) or []
            if hasattr(self.cloud_security_report, "to_web_findings"):
                combined_cloud = self.cloud_security_report.to_web_findings()
                for cwf in combined_cloud:
                    if cwf not in all_f:
                        all_f.append(cwf)
            else:
                for item in cloud_findings:
                    if hasattr(item, "to_web_finding"):
                        cwf = item.to_web_finding()
                        if cwf not in all_f:
                            all_f.append(cwf)
                for item in ciem_findings:
                    if hasattr(item, "to_cloud_finding"):
                        cwf = item.to_cloud_finding().to_web_finding()
                        if cwf not in all_f:
                            all_f.append(cwf)

        # Ingest OWASP API Top 10 Stateful (APISpecter) findings
        if self.api_specter_report:
            if hasattr(self.api_specter_report, "to_web_findings"):
                for awf in self.api_specter_report.to_web_findings():
                    if awf not in all_f:
                        all_f.append(awf)

        # Ingest SOAR & Purple Team defensive gap findings
        if self.soar_report:
            if hasattr(self.soar_report, "to_web_findings"):
                for swf in self.soar_report.to_web_findings():
                    if swf not in all_f:
                        all_f.append(swf)

        # Ingest Zero Trust Architecture & Microsegmentation findings
        if self.zero_trust_report:
            if hasattr(self.zero_trust_report, "to_web_findings"):
                for zwf in self.zero_trust_report.to_web_findings():
                    if zwf not in all_f:
                        all_f.append(zwf)

        # Ingest Active Cyber Deception Grid findings
        if self.deception_report:
            if hasattr(self.deception_report, "to_web_findings"):
                for dwf in self.deception_report.to_web_findings():
                    if dwf not in all_f:
                        all_f.append(dwf)

        self.all_findings = all_f

        self.summary.critical_findings = sum(
            1 for f in all_f if f.severity == RiskSeverity.CRITICAL
        )
        self.summary.high_findings = sum(1 for f in all_f if f.severity == RiskSeverity.HIGH)
        self.summary.medium_findings = sum(1 for f in all_f if f.severity == RiskSeverity.MEDIUM)
        self.summary.low_findings = sum(1 for f in all_f if f.severity == RiskSeverity.LOW)
        self.summary.info_findings = sum(1 for f in all_f if f.severity == RiskSeverity.INFO)
        self.summary.cve_count = sum(
            1 for f in all_f if getattr(f, "cve_id", None) or getattr(f, "cve", None)
        )
        self.summary.cisa_kev_count = sum(1 for f in all_f if getattr(f, "is_cisa_kev", False))
        self.summary.weaponized_epss_count = sum(
            1
            for f in all_f
            if getattr(f, "epss_score", 0.0) and getattr(f, "epss_score", 0.0) >= 0.10
        )
