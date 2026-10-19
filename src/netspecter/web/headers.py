"""
NetSpecter HTTP Security Headers & Disclosure Auditor.
Audits web responses for essential OWASP security headers and information leaks.
"""

from __future__ import annotations

import httpx

from netspecter.core.models import RiskSeverity, SecurityHeaderAudit, WebFinding

SECURITY_HEADER_SPECIFICATIONS = [
    {
        "name": "Strict-Transport-Security",
        "expected": "max-age=31536000; includeSubDomains; preload",
        "severity": RiskSeverity.MEDIUM,
        "description": "Enforces secure HTTPS connections and protects against SSL stripping.",
        "recommendation": "Configure 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'.",
        "cwe_id": "CWE-319",
        "owasp_tag": "A05:2021-Security Misconfiguration",
    },
    {
        "name": "Content-Security-Policy",
        "expected": "default-src 'self' ...",
        "severity": RiskSeverity.HIGH,
        "description": "Restricts allowed resources, preventing Cross-Site Scripting (XSS) and data injection.",
        "recommendation": "Define a restrictive Content-Security-Policy disallowing 'unsafe-inline' and 'unsafe-eval'.",
        "cwe_id": "CWE-1021",
        "owasp_tag": "A03:2021-Injection",
    },
    {
        "name": "X-Frame-Options",
        "expected": "DENY or SAMEORIGIN",
        "severity": RiskSeverity.MEDIUM,
        "description": "Protects against Clickjacking by controlling whether the site can be embedded in an iframe.",
        "recommendation": "Set 'X-Frame-Options: DENY' or 'X-Frame-Options: SAMEORIGIN'.",
        "cwe_id": "CWE-1021",
        "owasp_tag": "A05:2021-Security Misconfiguration",
    },
    {
        "name": "X-Content-Type-Options",
        "expected": "nosniff",
        "severity": RiskSeverity.LOW,
        "description": "Prevents MIME-type sniffing, mitigating malicious file execution disguised as images or text.",
        "recommendation": "Set 'X-Content-Type-Options: nosniff'.",
        "cwe_id": "CWE-79",
        "owasp_tag": "A05:2021-Security Misconfiguration",
    },
    {
        "name": "Referrer-Policy",
        "expected": "strict-origin-when-cross-origin or no-referrer",
        "severity": RiskSeverity.LOW,
        "description": "Controls how much referrer information (paths, query parameters) is leaked in requests.",
        "recommendation": "Set 'Referrer-Policy: strict-origin-when-cross-origin'.",
        "cwe_id": "CWE-200",
        "owasp_tag": "A01:2021-Broken Access Control",
    },
    {
        "name": "Permissions-Policy",
        "expected": "camera=(), microphone=(), geolocation=()",
        "severity": RiskSeverity.LOW,
        "description": "Restricts browser features and APIs (camera, microphone, geolocation) in documents and iframes.",
        "recommendation": "Implement a Permissions-Policy header disabling unused browser capabilities.",
        "cwe_id": "CWE-16",
        "owasp_tag": "A05:2021-Security Misconfiguration",
    },
]

SECURITY_HEADERS = SECURITY_HEADER_SPECIFICATIONS

DISCLOSURE_HEADERS = [
    ("Server", RiskSeverity.LOW, "Server software and version information disclosure."),
    (
        "X-Powered-By",
        RiskSeverity.LOW,
        "Backend runtime framework disclosure (e.g., PHP, Express, ASP.NET).",
    ),
    ("X-AspNet-Version", RiskSeverity.LOW, "ASP.NET runtime version disclosure."),
    ("X-AspNetMvc-Version", RiskSeverity.LOW, "ASP.NET MVC framework version disclosure."),
    ("X-Generator", RiskSeverity.INFO, "CMS or site generator disclosure."),
    ("X-Runtime", RiskSeverity.INFO, "Application server processing duration disclosure."),
    ("Via", RiskSeverity.INFO, "Intermediate proxy or gateway software disclosure."),
]


def audit_security_headers(
    response: httpx.Response, endpoint: str
) -> tuple[list[SecurityHeaderAudit], list[WebFinding]]:
    """
    Audits HTTP headers for missing protections, weak policies, and information disclosure.
    Returns (list of header audit entries, list of vulnerability findings).
    """
    header_audits: list[SecurityHeaderAudit] = []
    findings: list[WebFinding] = []
    resp_headers = {k.lower(): v for k, v in response.headers.items()}
    is_https = str(response.url).startswith("https://")

    # Check for missing or weak security headers
    for spec in SECURITY_HEADER_SPECIFICATIONS:
        header_key = str(spec["name"]).lower()
        val = resp_headers.get(header_key)
        present = val is not None
        spec_sev: RiskSeverity = (
            spec["severity"]
            if isinstance(spec["severity"], RiskSeverity)
            else RiskSeverity(str(spec["severity"]))
        )

        header_audits.append(
            SecurityHeaderAudit(
                header_name=spec["name"],
                expected=spec["expected"],
                present=present,
                actual_value=val,
                severity=spec_sev if not present else RiskSeverity.INFO,
                description=spec["description"],
                recommendation=spec["recommendation"],
            )
        )

        if not present:
            # If target is HTTP (not HTTPS), HSTS absence is expected, but flag if HTTPS
            if spec["name"] == "Strict-Transport-Security" and not is_https:
                continue

            findings.append(
                WebFinding(
                    category="Security Headers",
                    title=f"Missing Security Header: {spec['name']}",
                    severity=spec_sev,
                    endpoint=endpoint,
                    description=spec["description"],
                    evidence=f"Header '{spec['name']}' was not present in the HTTP response.",
                    remediation=spec["recommendation"],
                    owasp_tag=spec["owasp_tag"],
                    cwe_id=spec["cwe_id"],
                )
            )
        else:
            # 1. Deep Content-Security-Policy (CSP) Injection & Bypass Inspection
            if spec["name"] == "Content-Security-Policy" and val:
                val_lower = val.lower()
                csp_issues = []
                if "'unsafe-inline'" in val_lower:
                    csp_issues.append("contains 'unsafe-inline' (allows inline script execution)")
                if "'unsafe-eval'" in val_lower:
                    csp_issues.append(
                        "contains 'unsafe-eval' (allows eval and dynamic code execution)"
                    )
                if "data:" in val_lower and (
                    "script-src" in val_lower or "default-src" in val_lower
                ):
                    csp_issues.append("allows 'data:' scheme in script context")
                if " *" in val_lower or "default-src *" in val_lower or "script-src *" in val_lower:
                    csp_issues.append("contains wildcard script/default source (*)")

                if csp_issues:
                    findings.append(
                        WebFinding(
                            category="Security Headers",
                            title="Weak Content-Security-Policy (CSP) Directives",
                            severity=RiskSeverity.MEDIUM,
                            endpoint=endpoint,
                            description=(
                                f"The Content-Security-Policy header contains risky directives: {'; '.join(csp_issues)}. "
                                "This significantly weakens protection against Cross-Site Scripting (XSS) and code injection."
                            ),
                            evidence=f"CSP: {val[:250]}...",
                            remediation="Adopt a strict CSP disallowing 'unsafe-inline'/'unsafe-eval', specify nonces or hashes, and include frame-ancestors 'self' and base-uri 'self'.",
                            owasp_tag="A03:2021-Injection",
                            cwe_id="CWE-1021",
                        )
                    )

            # 2. Deep Strict-Transport-Security (HSTS) Inspection
            if spec["name"] == "Strict-Transport-Security" and val and is_https:
                val_lower = val.lower()
                hsts_issues = []
                # Check max-age
                if "max-age=" in val_lower:
                    try:
                        max_age_part = val_lower.split("max-age=")[1].split(";")[0].strip()
                        max_age_val = int(max_age_part)
                        if max_age_val == 0:
                            hsts_issues.append("max-age=0 explicitly disables HSTS protection")
                        elif max_age_val < 86400:
                            hsts_issues.append(f"max-age is too short ({max_age_val}s < 1 day)")
                    except Exception:
                        hsts_issues.append("invalid max-age directive")

                if hsts_issues:
                    findings.append(
                        WebFinding(
                            category="Security Headers",
                            title="Suboptimal Strict-Transport-Security (HSTS) Configuration",
                            severity=RiskSeverity.LOW,
                            endpoint=endpoint,
                            description=(
                                f"HSTS header is deployed but has dangerous configuration: {'; '.join(hsts_issues)}. "
                                "Connections may easily fall back to unencrypted HTTP."
                            ),
                            evidence=f"HSTS: {val}",
                            remediation="Configure 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'.",
                            owasp_tag="A05:2021-Security Misconfiguration",
                            cwe_id="CWE-319",
                        )
                    )

    # Check for Information Disclosure headers
    for header_name, sev, desc in DISCLOSURE_HEADERS:
        val = resp_headers.get(header_name.lower())
        if val:
            findings.append(
                WebFinding(
                    category="Information Disclosure",
                    title=f"Sensitive Banner Disclosure: {header_name}",
                    severity=sev,
                    endpoint=endpoint,
                    description=f"{desc} Disclosing technology versions assists attackers in reconnaissance.",
                    evidence=f"{header_name}: {val}",
                    remediation=f"Configure the web server or reverse proxy to strip or sanitize the '{header_name}' header.",
                    owasp_tag="A05:2021-Security Misconfiguration",
                    cwe_id="CWE-200",
                )
            )

    return header_audits, findings
