"""
NetSpecter Cookie Security Flags Auditor.
Analyzes Set-Cookie headers for missing Secure, HttpOnly, and SameSite attributes.
"""

from __future__ import annotations

import httpx

from netspecter.core.models import CookieAudit, RiskSeverity, WebFinding


def audit_cookies(
    response: httpx.Response, endpoint: str
) -> tuple[list[CookieAudit], list[WebFinding]]:
    """
    Audits all Set-Cookie directives sent in response.
    Returns (list of cookie audit records, list of web findings).
    """
    cookie_audits: list[CookieAudit] = []
    findings: list[WebFinding] = []

    # Parse cookies from headers directly to inspect raw attributes
    raw_cookie_headers = response.headers.get_list("set-cookie")

    is_https = str(response.url).startswith("https://")

    for raw in raw_cookie_headers:
        parts = [p.strip() for p in raw.split(";")]
        if not parts:
            continue

        name_val = parts[0].split("=", 1)
        cookie_name = name_val[0]

        has_secure = any(p.lower() == "secure" for p in parts)
        has_httponly = any(p.lower() == "httponly" for p in parts)

        samesite_val = None
        domain_val = None
        path_val = None

        for p in parts:
            p_lower = p.lower()
            if p_lower.startswith("samesite="):
                samesite_val = p.split("=", 1)[1].strip()
            elif p_lower.startswith("domain="):
                domain_val = p.split("=", 1)[1].strip()
            elif p_lower.startswith("path="):
                path_val = p.split("=", 1)[1].strip()

        issues: list[str] = []
        severity = RiskSeverity.INFO

        if is_https and not has_secure:
            issues.append("Missing 'Secure' flag")
            severity = RiskSeverity.MEDIUM

        if not has_httponly:
            issues.append("Missing 'HttpOnly' flag")
            if severity.numeric_weight < RiskSeverity.MEDIUM.numeric_weight:
                severity = RiskSeverity.MEDIUM

        if not samesite_val or samesite_val.lower() == "none":
            if not samesite_val:
                issues.append("Missing 'SameSite' attribute")
            elif samesite_val.lower() == "none" and not has_secure:
                issues.append("'SameSite=None' without 'Secure' flag")

            if severity.numeric_weight < RiskSeverity.LOW.numeric_weight:
                severity = RiskSeverity.LOW

        # RFC 6265bis Cookie Prefix Enforcement
        if cookie_name.startswith("__Host-"):
            if not has_secure:
                issues.append("RFC 6265bis __Host- prefix violation: Missing 'Secure' attribute")
            if domain_val:
                issues.append(
                    f"RFC 6265bis __Host- prefix violation: 'Domain={domain_val}' cannot be specified"
                )
            if path_val != "/":
                issues.append(
                    "RFC 6265bis __Host- prefix violation: 'Path=/' must be explicitly set"
                )
        elif cookie_name.startswith("__Secure-"):
            if not has_secure:
                issues.append("RFC 6265bis __Secure- prefix violation: Missing 'Secure' attribute")

        # Check for sensitive cookie keywords
        sensitive_keywords = ("session", "token", "auth", "jwt", "sid", "key")
        is_sensitive = any(kw in cookie_name.lower() for kw in sensitive_keywords)

        audit_entry = CookieAudit(
            name=cookie_name,
            secure=has_secure,
            httponly=has_httponly,
            samesite=samesite_val,
            severity=severity,
            issues=issues,
            recommendation=(
                "Ensure cookies specify 'Secure', 'HttpOnly', and 'SameSite=Lax' or 'SameSite=Strict'. "
                "For sensitive session cookies, consider utilizing RFC 6265bis '__Host-' prefixes."
            ),
        )
        cookie_audits.append(audit_entry)

        if issues:
            desc_prefix = "Sensitive session cookie" if is_sensitive else "The cookie"
            findings.append(
                WebFinding(
                    category="Session & Cookie Security",
                    title=f"Insecure Cookie Flags: '{cookie_name}'",
                    severity=severity,
                    endpoint=endpoint,
                    description=(
                        f"{desc_prefix} '{cookie_name}' is set with insecure attributes ({', '.join(issues)}). "
                        "Missing HttpOnly permits client script access (XSS token theft), while missing Secure allows plaintext transmission."
                    ),
                    evidence=f"Set-Cookie: {raw[:150]}",
                    remediation="Add '; Secure; HttpOnly; SameSite=Lax' to the Set-Cookie response header.",
                    owasp_tag="A07:2021-Identification and Authentication Failures",
                    cwe_id="CWE-614",
                )
            )

    return cookie_audits, findings
