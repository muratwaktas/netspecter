"""
NetSpecter Secret & Credential Scanner Models.
Defines strongly-typed Pydantic v2 data representations for detected secrets,
cryptographic keys, SaaS tokens, database URIs, and PII.
"""

from __future__ import annotations

from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, Field

from netspecter.core.models import RiskSeverity, WebFinding
from netspecter.secrets.verifier.models import VerificationResult, VerificationStatus


class SecretCategory(StrEnum):
    """Categorization for detected sensitive credentials."""

    CLOUD_PROVIDER = "Cloud Provider Key"
    CLOUD_CREDENTIAL = "Cloud Provider Key"
    VCS_TOKEN = "VCS & Developer Token"
    PAYMENT_SAAS = "Payment & SaaS API Key"
    DATABASE_URI = "Database Connection String"
    PRIVATE_KEY = "Cryptographic Private Key"
    AUTH_TOKEN = "Authentication Token / JWT"
    PII = "Personally Identifiable Information (PII)"


class SecretFinding(BaseModel):
    """Individual high-confidence secret or credential leak discovered during assessment."""

    model_config = {"extra": "allow"}

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    rule_name: str
    category: SecretCategory
    severity: RiskSeverity
    source_url: str
    raw_secret: str
    masked_secret: str
    entropy: float = 0.0
    line_number: int | None = None
    context_snippet: str = ""
    description: str = "Hardcoded sensitive credential or secret key discovered."
    remediation: str = "Revoke exposed credentials immediately and purge from git history."
    cwe_id: str = "CWE-798"

    # Active Live Verification attributes
    is_verified: bool = False
    verification_status: VerificationStatus | None = None
    verification_details: VerificationResult | None = None

    @property
    def is_live_valid(self) -> bool:
        """Whether this secret has been actively tested and confirmed operational."""
        return self.is_verified and self.verification_status == VerificationStatus.VALID

    def to_web_finding(self) -> WebFinding:
        """Convert secret finding to standard NetSpecter WebFinding with live verification badges."""
        filename = self.source_url.split("/")[-1] or self.source_url
        effective_severity = RiskSeverity.CRITICAL if self.is_live_valid else self.severity

        if self.is_live_valid:
            title = f"[VERIFIED LIVE] Exposed {self.rule_name} in {filename}"
        elif self.is_verified and self.verification_status:
            title = f"[{self.verification_status.badge}] Exposed {self.rule_name} in {filename}"
        else:
            title = f"Exposed {self.rule_name} in {filename}"

        evidence_lines = [
            f"Masked Match: {self.masked_secret} | Shannon Entropy: {self.entropy:.2f}",
        ]
        if self.verification_details:
            evidence_lines.append(f"Live Verification: {self.verification_details.summary_line()}")
        if self.context_snippet:
            evidence_lines.append(f"Snippet: {self.context_snippet}")

        return WebFinding(
            id=self.id,
            category=f"Secret Leak - {self.category.value}",
            title=title,
            severity=effective_severity,
            endpoint=self.source_url,
            description=self.description,
            evidence="\n".join(evidence_lines),
            remediation=self.remediation,
            owasp_tag="A05:2021-Security Misconfiguration",
            cwe_id=self.cwe_id,
        )


class SecretScanReport(BaseModel):
    """Aggregated assessment results for secret and credential hunting."""

    target: str
    total_scanned_items: int = 0
    findings: list[SecretFinding] = Field(default_factory=list)
    duration_seconds: float = 0.0

    @property
    def total_findings(self) -> int:
        """Total count of verified secret findings."""
        return len(self.findings)
