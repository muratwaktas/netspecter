"""
NetSpecter Core Data Models.
Defines strongly-typed, validated Pydantic schemas for targets, hosts, ports,
services, web vulnerabilities, TLS metrics, and aggregated scan reports.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, Field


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
    """Identified service and banner information."""

    name: str = "unknown"
    banner: str | None = None
    product: str | None = None
    version: str | None = None
    extra_info: str | None = None
    ssl_enabled: bool = False


class PortFinding(BaseModel):
    """Individual port probe result."""

    port: int
    protocol: str = "tcp"
    status: PortStatus = PortStatus.OPEN
    service: ServiceInfo = Field(default_factory=ServiceInfo)
    response_time_ms: float = 0.0


class HostFinding(BaseModel):
    """Aggregated host discovery and port scan information."""

    ip: str
    hostname: str | None = None
    mac_address: str | None = None
    vendor: str | None = None
    is_up: bool = True
    latency_ms: float = 0.0
    os_match: str | None = None
    ports: list[PortFinding] = Field(default_factory=list)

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

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    category: str
    title: str
    severity: RiskSeverity
    endpoint: str
    description: str
    evidence: str | None = None
    remediation: str
    owasp_tag: str | None = None
    cwe_id: str | None = None


class WebAuditReport(BaseModel):
    """Comprehensive web security audit results for a target URL."""

    target_url: str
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

    subdomain: str
    ips: list[str] = Field(default_factory=list)
    cname: str | None = None
    is_takeover_vulnerable: bool = False
    takeover_provider: str | None = None


class DnsAuditReport(BaseModel):
    """Aggregated DNS reconnaissance and vulnerability audit report."""

    domain: str
    records: list[DnsRecord] = Field(default_factory=list)
    nameservers: list[str] = Field(default_factory=list)
    mail_security: EmailSecurityAudit = Field(default_factory=EmailSecurityAudit)
    zone_transfer_vulnerable: bool = False
    zone_transfer_records_count: int = 0
    subdomains: list[SubdomainFinding] = Field(default_factory=list)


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

    target_url: str
    detected: bool = False
    primary_waf: str | None = None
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
    endpoints: list[DiscoveredEndpoint] = Field(default_factory=list)
    forms: list[DiscoveredForm] = Field(default_factory=list)
    api_surfaces: list[ApiSpecFinding] = Field(default_factory=list)
    disallowed_robot_paths: list[str] = Field(default_factory=list)
    findings: list[WebFinding] = Field(default_factory=list)


class NetSpecterReport(BaseModel):
    """Root container for all scan and audit activities."""

    report_id: str = Field(default_factory=lambda: str(uuid4()))
    title: str = "NetSpecter Security Assessment Report"
    target: str
    scan_type: str = "comprehensive"
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    duration_seconds: float = 0.0
    summary: ScanSummary = Field(default_factory=ScanSummary)
    hosts: list[HostFinding] = Field(default_factory=list)
    web_audits: list[WebAuditReport] = Field(default_factory=list)
    dns_audit: DnsAuditReport | None = None
    waf_audit: WafAuditReport | None = None
    crawl_audit: CrawlAuditReport | None = None
    all_findings: list[WebFinding] = Field(default_factory=list)

    def calculate_summary(self) -> None:
        """Recalculate summary metrics from aggregated data."""
        self.summary.total_hosts_probed = len(self.hosts)
        self.summary.hosts_up = sum(1 for h in self.hosts if h.is_up)
        self.summary.total_ports_scanned = sum(len(h.ports) for h in self.hosts)
        self.summary.open_ports_count = sum(len(h.open_ports) for h in self.hosts)

        # Aggregate findings
        all_f = list(self.all_findings)
        for web in self.web_audits:
            for f in web.findings:
                if f not in all_f:
                    all_f.append(f)
        if self.crawl_audit:
            for f in self.crawl_audit.findings:
                if f not in all_f:
                    all_f.append(f)
        self.all_findings = all_f

        self.summary.critical_findings = sum(
            1 for f in all_f if f.severity == RiskSeverity.CRITICAL
        )
        self.summary.high_findings = sum(1 for f in all_f if f.severity == RiskSeverity.HIGH)
        self.summary.medium_findings = sum(1 for f in all_f if f.severity == RiskSeverity.MEDIUM)
        self.summary.low_findings = sum(1 for f in all_f if f.severity == RiskSeverity.LOW)
        self.summary.info_findings = sum(1 for f in all_f if f.severity == RiskSeverity.INFO)
