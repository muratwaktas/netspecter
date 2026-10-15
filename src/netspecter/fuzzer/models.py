"""
NetSpecter Active Web Vulnerability & Injection Fuzzer Models.
Defines strongly-typed Pydantic schemas for injection points, vulnerability proofs,
test targets, and aggregated fuzzing assessment reports.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, Field

from netspecter.core.models import RiskSeverity, WebFinding


class InjectionType(StrEnum):
    """Categorized active vulnerability test modules."""

    SQLI = "sqli"
    XSS = "xss"
    LFI = "lfi"
    CMDI = "cmdi"
    OPEN_REDIRECT = "open_redirect"
    SSRF = "ssrf"


class InjectionTarget(BaseModel):
    """Target endpoint parameter or DOM form field designated for fuzzing."""

    url: str
    method: str = "GET"
    param_name: str
    original_value: str = ""
    is_form: bool = False
    form_action: str | None = None
    form_inputs: dict[str, str] = Field(default_factory=dict)


class VulnerabilityProof(BaseModel):
    """Corroborated cryptographic or heuristic evidence of an exploitable vulnerability."""

    vuln_type: InjectionType
    target_url: str
    parameter: str
    payload_sent: str
    evidence: str
    severity: RiskSeverity
    confidence: str = "HIGH"
    http_method: str = "GET"
    status_code: int = 200
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def to_web_finding(self) -> WebFinding:
        """Convert vulnerability proof into standard NetSpecter WebFinding."""
        category_map = {
            InjectionType.SQLI: ("A03:2021-Injection", "CWE-89", "SQL Injection (SQLi)"),
            InjectionType.XSS: (
                "A03:2021-Injection",
                "CWE-79",
                "Reflected Cross-Site Scripting (XSS)",
            ),
            InjectionType.LFI: (
                "A01:2021-Broken Access Control",
                "CWE-22",
                "Path Traversal / Local File Inclusion (LFI)",
            ),
            InjectionType.CMDI: (
                "A03:2021-Injection",
                "CWE-78",
                "OS Command Injection (CMDi)",
            ),
            InjectionType.OPEN_REDIRECT: (
                "A01:2021-Broken Access Control",
                "CWE-601",
                "Unvalidated Open Redirect",
            ),
            InjectionType.SSRF: (
                "A10:2021-Server-Side Request Forgery",
                "CWE-918",
                "Server-Side Request Forgery (SSRF)",
            ),
        }

        owasp_tag, cwe_id, title_prefix = category_map.get(
            self.vuln_type,
            ("A03:2021-Injection", "CWE-20", "Input Validation Flaw"),
        )

        remediation_map = {
            InjectionType.SQLI: (
                "Use parameterized SQL queries (Prepared Statements) or an ORM with automatic escaping. "
                "Never concatenate untrusted user inputs directly into database queries."
            ),
            InjectionType.XSS: (
                "Implement context-aware HTML entity encoding on all user reflection points. "
                "Enforce a strict Content-Security-Policy (CSP) with script-src nonces."
            ),
            InjectionType.LFI: (
                "Validate input filenames against a strict allowlist. Avoid direct filesystem path concatenation, "
                "and resolve canonical absolute paths ensuring they remain confined to the base document directory."
            ),
            InjectionType.CMDI: (
                "Avoid invoking shell interpreters or system commands with user-supplied arguments. "
                "Use safe platform APIs or parameter arrays without shell evaluation (e.g. subprocess with shell=False)."
            ),
            InjectionType.OPEN_REDIRECT: (
                "Validate target redirect URLs against an internal allowlist of approved domains. "
                "Avoid using user-controlled parameters directly in HTTP 3xx Location headers."
            ),
            InjectionType.SSRF: (
                "Restrict outgoing server requests using a strict domain and IP allowlist. "
                "Block connections to private RFC 1918 subnets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) "
                "and cloud metadata services (169.254.169.254)."
            ),
        }

        remediation = remediation_map.get(
            self.vuln_type, "Sanitize and validate user-supplied parameters."
        )

        return WebFinding(
            id=str(uuid4())[:8],
            category=f"Active Fuzzing - {self.vuln_type.value.upper()}",
            title=f"{title_prefix} in parameter '{self.parameter}'",
            severity=self.severity,
            endpoint=self.target_url,
            description=(
                f"Active security probing detected a {title_prefix} vulnerability in parameter '{self.parameter}' "
                f"via HTTP {self.http_method}. The application failed to sanitize untrusted input."
            ),
            evidence=(
                f"Parameter: {self.parameter} | "
                f"Payload: {self.payload_sent} | "
                f"Evidence: {self.evidence}"
            ),
            remediation=remediation,
            owasp_tag=owasp_tag,
            cwe_id=cwe_id,
        )


class FuzzReport(BaseModel):
    """Comprehensive outcome report of active parameter vulnerability fuzzing."""

    target: str
    parameters_tested: int = 0
    requests_sent: int = 0
    vulnerabilities_found: list[VulnerabilityProof] = Field(default_factory=list)
    duration_seconds: float = 0.0
    findings: list[WebFinding] = Field(default_factory=list)
    start_time: datetime = Field(default_factory=lambda: datetime.now(UTC))
    end_time: datetime = Field(default_factory=lambda: datetime.now(UTC))
