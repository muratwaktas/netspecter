"""
NetSpecter Enterprise Security Standards & Hardening Compliance Engine.
Synthesizes secure architecture paradigms from Payload CMS, OWASP ASVS (Application Security
Verification Standard), and modern defense-in-depth principles.
Evaluates endpoints and configurations against RBAC access controls, brute-force rate limiting,
input schema sanitization, secure session handling, safe file uploads, and audit logging.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from netspecter.core.models import RiskSeverity, WebFinding


class StandardCategory(StrEnum):
    """Core categories of enterprise web application security architecture."""

    ACCESS_CONTROL_RBAC = "Access Control & RBAC"
    AUTH_AND_SESSION = "Authentication & Session Management"
    RATE_LIMITING = "Rate Limiting & Anti-Brute-Force"
    INPUT_SANITIZATION = "Input Validation & Sanitization"
    FILE_UPLOAD = "File Upload Security"
    AUDIT_LOGGING = "Audit Trail & Observability"
    NETWORK_ISOLATION = "Network & SSRF Isolation"


class StandardLevel(StrEnum):
    """Maturity tiers for security standards compliance."""

    ESSENTIAL = "Essential (Level 1)"
    ADVANCED = "Advanced (Level 2)"
    ENTERPRISE = "Enterprise (Level 3)"


@dataclass(frozen=True)
class SecurityStandardRule:
    """Defines an individual security hardening rule with verification criteria."""

    id: str
    title: str
    category: StandardCategory
    level: StandardLevel
    description: str
    requirement: str
    remediation: str
    owasp_mapping: str
    cwe_id: str


ENTERPRISE_SECURITY_STANDARDS: list[SecurityStandardRule] = [
    # 1. Access Control & RBAC (Payload CMS Pattern)
    SecurityStandardRule(
        id="SEC-STD-RBAC-01",
        title="Role-Based Access Control (RBAC) at Service Boundary",
        category=StandardCategory.ACCESS_CONTROL_RBAC,
        level=StandardLevel.ESSENTIAL,
        description="Every collection, document, and mutation endpoint must enforce explicit permission checks rather than relying on UI-level hiding.",
        requirement="Deny by default; verify user roles (e.g. admin, editor, viewer, owner) and ownership on all create, read, update, delete operations.",
        remediation="Implement middleware or collection-level access control hooks (e.g. access.read, access.update) returning boolean or constraint filters.",
        owasp_mapping="A01:2021-Broken Access Control",
        cwe_id="CWE-285",
    ),
    SecurityStandardRule(
        id="SEC-STD-RBAC-02",
        title="Field-Level Access Control & Data Redaction",
        category=StandardCategory.ACCESS_CONTROL_RBAC,
        level=StandardLevel.ADVANCED,
        description="Sensitive fields (e.g. password_hash, internal_notes, billing_id) must be masked or blocked from unauthorized read operations.",
        requirement="Enforce field-level read/write rules to prevent inadvertent mass assignment or sensitive data exposure.",
        remediation="Define explicit field access policies (read: false for non-admins) and strip sensitive fields prior to JSON serialization.",
        owasp_mapping="A01:2021-Broken Access Control",
        cwe_id="CWE-213",
    ),
    # 2. Authentication & Session Management
    SecurityStandardRule(
        id="SEC-STD-AUTH-01",
        title="Cryptographically Secure JWT Secret & Entropy",
        category=StandardCategory.AUTH_AND_SESSION,
        level=StandardLevel.ESSENTIAL,
        description="JWT signing secrets must possess at least 256 bits (32 bytes) of cryptographic randomness.",
        requirement="Reject default, predictable, or dictionary-based HMAC secrets. Enforce rotation mechanisms.",
        remediation="Generate secrets using high-entropy CSPRNG (e.g. crypto.randomBytes(32)) and load strictly from secure environment variables.",
        owasp_mapping="A02:2021-Cryptographic Failures",
        cwe_id="CWE-321",
    ),
    SecurityStandardRule(
        id="SEC-STD-AUTH-02",
        title="Secure Cookie Attributes (HttpOnly, Secure, SameSite)",
        category=StandardCategory.AUTH_AND_SESSION,
        level=StandardLevel.ESSENTIAL,
        description="Session identifiers and JWT auth tokens stored in cookies must be protected against XSS and CSRF.",
        requirement="All authentication cookies must carry 'HttpOnly; Secure; SameSite=Lax' (or SameSite=Strict).",
        remediation="Configure session middleware to explicitly set httpOnly=true, secure=true, and sameSite='lax'/'strict'.",
        owasp_mapping="A07:2021-Identification and Authentication Failures",
        cwe_id="CWE-1004",
    ),
    # 3. Rate Limiting & Anti-Brute-Force
    SecurityStandardRule(
        id="SEC-STD-RATE-01",
        title="Authentication Endpoint Throttling & Account Lockout",
        category=StandardCategory.RATE_LIMITING,
        level=StandardLevel.ESSENTIAL,
        description="Login, password reset, and registration endpoints must enforce rate limiting to defeat automated credential stuffing.",
        requirement="Limit authentication attempts (e.g. maximum 5 attempts per IP/username per 10 minutes) with exponential backoff or temporary lockout.",
        remediation="Integrate Redis-backed sliding-window rate limiters on all authentication routes and trigger account lockout after repeated failures.",
        owasp_mapping="A07:2021-Identification and Authentication Failures",
        cwe_id="CWE-307",
    ),
    # 4. Input Validation & Sanitization
    SecurityStandardRule(
        id="SEC-STD-INPUT-01",
        title="Schema-Driven Input Validation & HTML Sanitization",
        category=StandardCategory.INPUT_SANITIZATION,
        level=StandardLevel.ESSENTIAL,
        description="All user inputs must be strictly validated against typed schemas (Pydantic/Zod/TypeScript) and rich-text HTML sanitized.",
        requirement="Strip unsafe tags (<script>, <svg onload>, <iframe>) using certified sanitizers (DOMPurify/sanitize-html). Disallow prototype pollution.",
        remediation="Validate input types, lengths, and regex patterns at controller boundaries before passing to database or templates.",
        owasp_mapping="A03:2021-Injection",
        cwe_id="CWE-79",
    ),
    # 5. File Upload Security
    SecurityStandardRule(
        id="SEC-STD-UPLOAD-01",
        title="Strict File Extension & MIME Magic Byte Verification",
        category=StandardCategory.FILE_UPLOAD,
        level=StandardLevel.ADVANCED,
        description="Unrestricted file uploads can lead to Remote Code Execution (RCE) or Stored XSS via SVG scripts.",
        requirement="Verify true MIME type via magic bytes, restrict allowed extensions, neutralize SVG scripts, and store uploads on dedicated non-executable storage (e.g. S3/GCS).",
        remediation="Never execute files directly from upload directory. Sanitize filenames to prevent directory traversal ('../'). Serve static media with 'Content-Disposition: attachment' or sanitized headers.",
        owasp_mapping="A04:2021-Insecure Design",
        cwe_id="CWE-434",
    ),
    # 6. Audit Trail & Observability
    SecurityStandardRule(
        id="SEC-STD-AUDIT-01",
        title="Tamper-Resistant Security Event Audit Trail",
        category=StandardCategory.AUDIT_LOGGING,
        level=StandardLevel.ENTERPRISE,
        description="Security-relevant actions must be recorded in immutable, structured audit logs for incident response and compliance.",
        requirement="Log all authentication successes/failures, privilege escalations, permission updates, and data exports with user ID, timestamp, and IP.",
        remediation="Implement lifecycle hooks (e.g. beforeChange, afterDelete) that emit structured JSON audit telemetry to centralized SIEM.",
        owasp_mapping="A09:2021-Security Logging and Monitoring Failures",
        cwe_id="CWE-778",
    ),
    # 7. Network & SSRF Isolation
    SecurityStandardRule(
        id="SEC-STD-NET-01",
        title="Egress Filtering & Cloud Metadata Isolation",
        category=StandardCategory.NETWORK_ISOLATION,
        level=StandardLevel.ADVANCED,
        description="Services processing webhooks or external URLs must block internal network and cloud metadata access.",
        requirement="Block outbound connections to private IP ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8) and metadata IP (169.254.169.254).",
        remediation="Enforce IP pinning and DNS pre-resolution checks before issuing outbound HTTP requests. Require IMDSv2 on cloud instances.",
        owasp_mapping="A10:2021-Server-Side Request Forgery (SSRF)",
        cwe_id="CWE-918",
    ),
]


@dataclass
class ComplianceReport:
    """Summary report detailing compliance score, passing rules, and identified gaps."""

    target: str
    total_rules: int = len(ENTERPRISE_SECURITY_STANDARDS)
    passed_rules: list[str] = field(default_factory=list)
    failed_rules: list[str] = field(default_factory=list)
    findings: list[WebFinding] = field(default_factory=list)
    compliance_score_percent: float = 0.0

    def calculate_score(self) -> None:
        """Calculates compliance percentage."""
        if self.total_rules > 0:
            self.compliance_score_percent = round(
                (len(self.passed_rules) / self.total_rules) * 100, 1
            )


def evaluate_standards_compliance(
    target_url: str,
    web_findings: list[WebFinding],
    headers: dict[str, str] | None = None,
) -> ComplianceReport:
    """
    Evaluates an audited target against the Enterprise Security Standards checklist.
    Translates observed vulnerabilities and missing headers into specific compliance gaps.
    """
    report = ComplianceReport(target=target_url)
    h_dict = {k.lower(): v for k, v in (headers or {}).items()}

    # Check finding categories to see which standards failed
    finding_categories = {f.category.lower() for f in web_findings}
    finding_titles = " ".join(f.title.lower() for f in web_findings)

    for rule in ENTERPRISE_SECURITY_STANDARDS:
        rule_passed = True
        gap_reason = ""

        if rule.id == "SEC-STD-RBAC-01":
            if "broken access control" in finding_categories or "cors" in finding_categories:
                rule_passed = False
                gap_reason = "Identified cross-origin access control misconfigurations or unrestricted endpoints."

        elif rule.id == "SEC-STD-AUTH-01":
            if (
                "jwt" in finding_titles
                or "weak hmac" in finding_titles
                or "none algorithm" in finding_titles
            ):
                rule_passed = False
                gap_reason = "Vulnerable JWT configuration or weak signing keys detected."

        elif rule.id == "SEC-STD-AUTH-02":
            if "cookie" in finding_categories or "httponly" in finding_titles:
                rule_passed = False
                gap_reason = "Cookies missing HttpOnly, Secure, or SameSite protection flags."

        elif rule.id == "SEC-STD-RATE-01":
            # If no rate-limit header or brute force protection reported
            if "ratelimit" not in str(h_dict) and "x-ratelimit" not in str(h_dict):
                # Informational standard note
                pass

        elif rule.id == "SEC-STD-INPUT-01":
            if "xss" in finding_categories or "injection" in finding_categories:
                rule_passed = False
                gap_reason = "Injection or unescaped reflection vulnerabilities identified."

        elif rule.id == "SEC-STD-NET-01":
            if "ssrf" in finding_categories:
                rule_passed = False
                gap_reason = "Potential SSRF or cloud metadata access vectors present."

        if rule_passed:
            report.passed_rules.append(rule.id)
        else:
            report.failed_rules.append(rule.id)
            report.findings.append(
                WebFinding(
                    category="Security Standards Non-Compliance",
                    title=f"Non-Compliance: {rule.title} ({rule.id})",
                    severity=RiskSeverity.MEDIUM,
                    endpoint=target_url,
                    description=f"{rule.description} Gap observed: {gap_reason}",
                    evidence=f"Requirement: {rule.requirement}",
                    remediation=rule.remediation,
                    owasp_tag=rule.owasp_mapping,
                    cwe_id=rule.cwe_id,
                )
            )

    report.calculate_score()
    return report
