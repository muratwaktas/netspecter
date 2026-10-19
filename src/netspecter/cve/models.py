"""
NetSpecter CVE & Threat Intelligence Models.
Defines Common Platform Enumeration (CPE), Common Vulnerabilities and Exposures (CVE),
Exploit Prediction Scoring System (EPSS), and CISA KEV data structures.
"""

from __future__ import annotations

from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field

from netspecter.core.models import RiskSeverity, WebFinding


@dataclass(frozen=True)
class CpeIdentifier:
    """Standardized Common Platform Enumeration (CPE 2.3) identifier."""

    part: str  # 'a' for application, 'o' for OS, 'h' for hardware
    vendor: str
    product: str
    version: str | None = None
    update: str | None = None
    edition: str | None = None
    language: str | None = None

    def to_uri(self) -> str:
        """Serialize to CPE 2.3 formatted string."""
        v = self.version or "*"
        u = self.update or "*"
        e = self.edition or "*"
        lang = self.language or "*"
        return f"cpe:2.3:{self.part}:{self.vendor}:{self.product}:{v}:{u}:{e}:{lang}:*:*:*:*"


class CveRecord(BaseModel):
    """Rich vulnerability record with CVSS, EPSS, CISA KEV, and exploit intelligence."""

    model_config = ConfigDict(extra="allow")

    cve_id: str
    title: str
    description: str
    severity: RiskSeverity = RiskSeverity.HIGH
    cvss_score: float = 7.5
    cvss_vector: str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    cwe_id: str = "CWE-20"
    owasp_tag: str = "A06:2021-Vulnerable and Outdated Components"

    # Targeted product and version constraints
    vendor: str
    product: str
    version_expression: str  # e.g. ">=8.5p1, <9.8p1" or "<=2.4.50" or "==8.1.0-dev"
    fixed_version: str | None = None

    # Threat Intelligence & Weaponization Metrics
    epss_score: float = 0.0  # 0.0 to 1.0 probability of exploitation in next 30 days
    epss_percentile: float = 0.0  # e.g. 0.95 = higher risk than 95% of all CVEs
    is_cisa_kev: bool = False  # Listed in CISA Known Exploited Vulnerabilities catalog
    cisa_action: str | None = None
    cisa_due_date: str | None = None
    poc_available: bool = False
    poc_sources: list[str] = Field(default_factory=list)  # Metasploit, ExploitDB, GitHub, Nuclei

    # Remediation
    remediation: str = "Apply official vendor security patch immediately."
    references: list[str] = Field(default_factory=list)

    def to_web_finding(self, target_endpoint: str, port: int, detected_version: str) -> WebFinding:
        """Converts CVE record into a standardized NetSpecter WebFinding."""
        kev_badge = " [CISA KEV ALERT: ACTIVELY EXPLOITED IN THE WILD]" if self.is_cisa_kev else ""
        epss_badge = (
            f" [EPSS: {self.epss_score * 100:.1f}% ({self.epss_percentile * 100:.1f}th pct)]"
            if self.epss_score > 0
            else ""
        )

        finding_title = f"{self.title} ({self.cve_id}){kev_badge}{epss_badge} on Port {port}"

        evidence_parts = [
            f"Target Endpoint: {target_endpoint}:{port}",
            f"Detected Product: {self.vendor}/{self.product} v{detected_version}",
            f"Vulnerability Constraint: {self.version_expression}",
            f"CVSS v3.1 Base Score: {self.cvss_score} ({self.severity.value})",
        ]
        if self.is_cisa_kev:
            evidence_parts.append(
                f"CISA KEV Status: Confirmed in Active Weaponization Catalog (Due: {self.cisa_due_date or 'Immediate'})"
            )
        if self.epss_score > 0:
            evidence_parts.append(
                f"EPSS Probability: {self.epss_score:.4f} (Ranks in top {100 - (self.epss_percentile * 100):.1f}% most weaponized CVEs)"
            )
        if self.poc_sources:
            evidence_parts.append(f"Public Exploit PoCs: {', '.join(self.poc_sources)}")

        return WebFinding(
            category=f"Known CVE - {self.severity.value.capitalize()}",
            title=finding_title,
            severity=self.severity,
            endpoint=f"{target_endpoint}:{port}",
            description=self.description,
            evidence="\n".join(evidence_parts),
            remediation=self.remediation
            + (f" Upgrade to {self.fixed_version} or newer." if self.fixed_version else ""),
            cwe_id=self.cwe_id,
            owasp_tag=self.owasp_tag,
            cvss_score=self.cvss_score,
            cvss_vector=self.cvss_vector,
            cve_id=self.cve_id,
            epss_score=self.epss_score,
            epss_percentile=self.epss_percentile,
            is_cisa_kev=self.is_cisa_kev,
            cisa_due_date=self.cisa_due_date,
            poc_url=self.references[0] if self.references else None,
        )


class CveLookupResult(BaseModel):
    """Aggregated CVE evaluation result for a probed service."""

    model_config = ConfigDict(extra="allow")

    vendor: str
    product: str
    version: str
    cpe: str | None = None
    cves: list[CveRecord] = Field(default_factory=list)
    max_cvss: float = 0.0
    highest_epss: float = 0.0
    cisa_kev_count: int = 0
    weaponized: bool = False
    findings: list[WebFinding] = Field(default_factory=list)


class CveCatalogStats(BaseModel):
    """Threat intelligence repository statistics."""

    total_cves: int = 0
    cisa_kev_count: int = 0
    high_epss_count: int = 0  # EPSS > 0.10 (10% threshold)
    critical_severity_count: int = 0
    high_severity_count: int = 0
    vendors_covered: int = 0
    products_covered: int = 0
    last_synced: str | None = None
