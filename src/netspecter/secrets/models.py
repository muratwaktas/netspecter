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

    def to_web_finding(self) -> WebFinding:
        """Convert secret finding to standard NetSpecter WebFinding."""
        return WebFinding(
            id=self.id,
            category=f"Secret Leak - {self.category.value}",
            title=f"Exposed {self.rule_name} in {self.source_url.split('/')[-1] or self.source_url}",
            severity=self.severity,
            endpoint=self.source_url,
            description=self.description,
            evidence=f"Masked Match: {self.masked_secret} | Shannon Entropy: {self.entropy:.2f}\nSnippet: {self.context_snippet}",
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
