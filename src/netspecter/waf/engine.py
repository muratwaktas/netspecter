"""
NetSpecter Integrated WAF & CDN Intelligence Engine.
Coordinates passive telemetry capture, benign provocation probes, and origin disclosure auditing.
"""

from __future__ import annotations

from netspecter.core.models import RiskSeverity, WafAuditReport, WebFinding
from netspecter.waf.detector import evaluate_all_wafs
from netspecter.web.client import get_async_http_client

ORIGIN_LEAK_HEADERS = [
    "x-origin-ip",
    "x-real-ip",
    "x-forwarded-server",
    "x-backend-server",
    "x-server-ip",
    "x-upstream-ip",
]


async def audit_waf_target(
    target_url: str,
    active_probes: bool = True,
    timeout: float = 6.0,
    headers: list[str] | dict[str, str] | None = None,
    cookies: list[str] | str | dict[str, str] | None = None,
    proxy: str | None = None,
    http2: bool = True,
    retries: int = 3,
) -> tuple[WafAuditReport, list[WebFinding]]:
    """
    Fingerprints Web Application Firewalls and CDNs protecting target_url.
    Supports authenticated auditing, HTTP/2, custom proxies, and resilient retry.
    Returns (WafAuditReport, list of WebFinding).
    """
    if not target_url.startswith(("http://", "https://")):
        target_url = f"https://{target_url}"

    report = WafAuditReport(target_url=target_url)
    findings: list[WebFinding] = []

    async with get_async_http_client(
        verify_ssl=False,
        timeout=timeout,
        proxy=proxy,
        http2=http2,
        headers=headers,
        cookies=cookies,
        max_retries=retries,
    ) as client:
        # 1. Baseline Request
        baseline_resp = None
        try:
            baseline_resp = await client.get(target_url)
        except Exception as e:
            report.evidence_summary.append(f"Baseline connection failed: {e}")
            return report, findings

        # 2. Benign Provocation Probes (triggers standard WAF regexes without harm)
        probe_resp = None
        if active_probes:
            probe_url = (
                f"{target_url}{'&' if '?' in target_url else '?'}"
                "netspecter_waf_probe=<script>alert(1)</script>&test=../../etc/passwd"
            )
            try:
                probe_resp = await client.get(probe_url)
                if probe_resp.status_code in (403, 406, 429, 503, 999):
                    report.supports_challenge = True
                    report.evidence_summary.append(
                        f"Provocation probe triggered HTTP {probe_resp.status_code} block/challenge"
                    )
            except Exception:
                pass

        # 3. Evaluate Signatures
        matches = evaluate_all_wafs(baseline_resp, probe_resp)
        report.all_matches = matches

        if matches:
            report.detected = True
            report.primary_waf = f"{matches[0].provider} ({matches[0].confidence}%)"

            for m in matches:
                evidence_items = []
                if m.matched_headers:
                    evidence_items.append(f"Headers: {', '.join(m.matched_headers)}")
                if m.matched_cookies:
                    evidence_items.append(f"Cookies: {', '.join(m.matched_cookies)}")
                if m.matched_body:
                    evidence_items.append(f"Signatures: {', '.join(m.matched_body)}")

                report.evidence_summary.append(f"{m.provider}: {' | '.join(evidence_items)}")

            # Create Informational Finding for security inventory
            findings.append(
                WebFinding(
                    category="WAF & Edge Infrastructure",
                    title=f"WAF / CDN Detected: {matches[0].provider}",
                    severity=RiskSeverity.INFO,
                    endpoint=target_url,
                    description=(
                        f"Target endpoint is fronted by {matches[0].provider} ({matches[0].category}) "
                        f"with {matches[0].confidence}% detection confidence."
                    ),
                    evidence="; ".join(report.evidence_summary[:3]),
                    remediation="Ensure WAF managed rule groups (OWASP Top 10, bot protection) are kept updated.",
                    owasp_tag="A05:2021-Security Misconfiguration",
                    cwe_id="CWE-1008",
                )
            )
        else:
            report.detected = False
            report.primary_waf = "None Identified (Direct Origin or Custom Edge)"
            findings.append(
                WebFinding(
                    category="WAF & Edge Infrastructure",
                    title="No Web Application Firewall (WAF) Detected",
                    severity=RiskSeverity.LOW,
                    endpoint=target_url,
                    description=(
                        "No recognized Web Application Firewall or CDN shield was identified protecting this web application. "
                        "Without a WAF, the origin web server directly processes malicious payloads, bots, and Layer-7 DDoS traffic."
                    ),
                    evidence="No standard WAF headers, cookies, or block response pages detected.",
                    remediation="Deploy a cloud-based WAF (Cloudflare, AWS WAF, Akamai) or an edge reverse proxy with ModSecurity CRS.",
                    owasp_tag="A05:2021-Security Misconfiguration",
                    cwe_id="CWE-1008",
                )
            )

        # 4. Check for Origin Server IP / Hostname Leakage
        resp_headers = {k.lower(): v for k, v in baseline_resp.headers.items()}
        for leak_h in ORIGIN_LEAK_HEADERS:
            if leak_h in resp_headers:
                leak_val = resp_headers[leak_h]
                findings.append(
                    WebFinding(
                        category="Information Disclosure",
                        title=f"Origin Server Disclosed via Header: {leak_h}",
                        severity=RiskSeverity.MEDIUM,
                        endpoint=target_url,
                        description=(
                            f"The header '{leak_h}: {leak_val}' leaks internal origin server routing. "
                            "Attackers can use the real origin IP to bypass WAF protections entirely."
                        ),
                        evidence=f"{leak_h}: {leak_val}",
                        remediation=f"Configure the CDN / reverse proxy to strip '{leak_h}' before sending responses to clients.",
                        owasp_tag="A05:2021-Security Misconfiguration",
                        cwe_id="CWE-200",
                    )
                )

    return report, findings
