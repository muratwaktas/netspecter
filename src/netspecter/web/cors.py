"""
NetSpecter CORS (Cross-Origin Resource Sharing) Misconfiguration Auditor.
Tests endpoints for insecure origin reflection, wildcard allowances with credentials,
and null origin acceptance.
"""

from __future__ import annotations

import httpx

from netspecter.core.models import RiskSeverity, WebFinding


async def audit_cors(
    client: httpx.AsyncClient,
    target_url: str,
) -> list[WebFinding]:
    """
    Audits CORS configurations by issuing preflight and origin probes.
    """
    findings: list[WebFinding] = []
    attacker_origin = "https://untrusted-security-auditor.example"

    try:
        # Probe 1: Arbitrary Origin Reflection
        headers = {"Origin": attacker_origin}
        resp = await client.get(target_url, headers=headers, timeout=3.0)

        allow_origin = resp.headers.get("access-control-allow-origin")
        allow_cred = resp.headers.get("access-control-allow-credentials", "").lower() == "true"

        if allow_origin == attacker_origin and allow_cred:
            findings.append(
                WebFinding(
                    category="CORS Misconfiguration",
                    title="Critical CORS Misconfiguration: Arbitrary Origin Reflected with Credentials",
                    severity=RiskSeverity.HIGH,
                    endpoint=target_url,
                    description=(
                        "The server reflects arbitrary Origin headers in 'Access-Control-Allow-Origin' "
                        "and enables 'Access-Control-Allow-Credentials: true'. This allows external third-party sites "
                        "to perform authenticated cross-origin requests and read sensitive user data."
                    ),
                    evidence=f"Origin sent: {attacker_origin} -> Response: Access-Control-Allow-Origin: {allow_origin}, Access-Control-Allow-Credentials: true",
                    remediation="Maintain a strict, hardcoded whitelist of trusted origins. Never dynamically reflect untrusted origins with credentials enabled.",
                    owasp_tag="A01:2021-Broken Access Control",
                    cwe_id="CWE-346",
                )
            )
        elif allow_origin == "*" and allow_cred:
            findings.append(
                WebFinding(
                    category="CORS Misconfiguration",
                    title="Invalid CORS Configuration: Wildcard Origin with Credentials",
                    severity=RiskSeverity.MEDIUM,
                    endpoint=target_url,
                    description="The server specifies 'Access-Control-Allow-Origin: *' alongside 'Access-Control-Allow-Credentials: true'. While modern browsers reject this, it indicates flawed access control logic.",
                    evidence="Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true",
                    remediation="Do not combine wildcard origin with credential allowance.",
                    owasp_tag="A05:2021-Security Misconfiguration",
                    cwe_id="CWE-346",
                )
            )

        # Probe 2: Null Origin Trust
        null_headers = {"Origin": "null"}
        null_resp = await client.get(target_url, headers=null_headers, timeout=3.0)
        null_allow = null_resp.headers.get("access-control-allow-origin")
        null_cred = null_resp.headers.get("access-control-allow-credentials", "").lower() == "true"

        if null_allow == "null" and null_cred:
            findings.append(
                WebFinding(
                    category="CORS Misconfiguration",
                    title="CORS Misconfiguration: 'null' Origin Trusted with Credentials",
                    severity=RiskSeverity.HIGH,
                    endpoint=target_url,
                    description="The server trusts 'null' origin with credentials. Sandboxed iframes and local file URIs generate 'null' origins, facilitating cross-origin data theft.",
                    evidence="Access-Control-Allow-Origin: null with credentials",
                    remediation="Remove 'null' from trusted origin lists in CORS policy.",
                    owasp_tag="A01:2021-Broken Access Control",
                    cwe_id="CWE-346",
                )
            )

    except Exception:
        pass

    return findings
