"""
NetSpecter Context-Aware Cross-Site Scripting (XSS) Auditor.
Performs active parameter reflection analysis, contextual breakout testing (HTML, Attribute, Script),
and DOM-based source-to-sink static dataflow analysis inspired by Burp Suite and OWASP ASVS.
"""

from __future__ import annotations

import re
import uuid
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

# Dangerous DOM execution sinks and controllable input sources
DOM_SOURCES_REGEX = re.compile(
    r"(?:location\.(?:search|hash|href|pathname)|document\.(?:URL|documentURI|referrer)|window\.name)",
    re.IGNORECASE,
)
DOM_SINKS_REGEX = re.compile(
    r"(?:eval\s*\(|setTimeout\s*\(|setInterval\s*\(|document\.write(?:ln)?\s*\(|\.innerHTML\s*=|\.outerHTML\s*=|\$\.html\s*\(|location\.href\s*=)",
    re.IGNORECASE,
)


def detect_dom_xss(html_content: str, endpoint: str) -> list[WebFinding]:
    """
    Statically analyzes inline JavaScript scripts for dangerous DOM sources flowing into execution sinks.
    """
    findings: list[WebFinding] = []

    # Extract script blocks
    script_blocks = re.findall(r"<script(?:\s+[^>]*)?>(.*?)</script>", html_content, re.DOTALL | re.IGNORECASE)
    for idx, script in enumerate(script_blocks):
        has_source = DOM_SOURCES_REGEX.search(script)
        has_sink = DOM_SINKS_REGEX.search(script)

        if has_source and has_sink:
            source_match = has_source.group(0)
            sink_match = has_sink.group(0)
            findings.append(
                WebFinding(
                    category="Cross-Site Scripting (XSS)",
                    title="Potential Client-Side DOM-Based XSS (DOM XSS)",
                    severity=RiskSeverity.MEDIUM,
                    endpoint=endpoint,
                    parameter=source_match,
                    description=(
                        f"A client-side script block directly reads user-controllable input from '{source_match}' "
                        f"and references an active DOM execution sink '{sink_match}'. If untrusted input reaches "
                        "this sink without sanitization (e.g. DOMPurify), an attacker can execute arbitrary JavaScript in the victim's browser."
                    ),
                    evidence=f"Source: {source_match} | Sink: {sink_match} in script block #{idx + 1}",
                    remediation=(
                        "Avoid passing controllable DOM sources directly into execution sinks. "
                        "Use textContent instead of innerHTML, or sanitize content with DOMPurify."
                    ),
                    owasp_tag="A03:2021-Injection",
                    cwe_id="CWE-79",
                )
            )
            # Flag once per page to avoid redundant noise
            break

    return findings


async def audit_reflected_xss(
    client: httpx.AsyncClient,
    target_url: str,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Performs active context-aware reflection and escaping tests on query parameters.
    Uses non-destructive, benign canary identifiers.
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

    # Resolve target parameters
    target_params: dict[str, str] = {}
    if parsed.query:
        qs_dict = parse_qs(parsed.query)
        target_params = {k: v[0] for k, v in qs_dict.items() if v}
    if params:
        target_params.update(params)

    if not target_params:
        return findings

    for param_name, _orig_val in target_params.items():
        canary_id = uuid.uuid4().hex[:8]
        canary_base = f"nsxss_{canary_id}"

        # 1. Baseline reflection check with innocuous token
        test_params = dict(target_params)
        test_params[param_name] = canary_base
        new_query = urlencode(test_params)
        probe_url = urlunparse(parsed._replace(query=new_query))

        try:
            resp = await client.get(probe_url, timeout=4.0)
            if canary_base not in resp.text:
                continue  # Parameter is not reflected in response

            # 2. Context Breakout Probing
            # Probe with HTML special characters: <, >, ", '
            breakout_payload = f"{canary_base}<xss_tag>\"'\\"
            test_params[param_name] = breakout_payload
            breakout_query = urlencode(test_params)
            breakout_url = urlunparse(parsed._replace(query=breakout_query))

            resp_breakout = await client.get(breakout_url, timeout=4.0)
            body = resp_breakout.text

            unencoded_elements: list[str] = []
            if f"{canary_base}<xss_tag>" in body:
                unencoded_elements.append("Raw HTML tags (<xss_tag>)")
            if f'{canary_base}<xss_tag>"' in body or f'{canary_base}"' in body:
                unencoded_elements.append('Unescaped double-quotes (")')
            if f"{canary_base}<xss_tag>\"'" in body or f"{canary_base}'" in body:
                unencoded_elements.append("Unescaped single-quotes (')")

            if unencoded_elements:
                findings.append(
                    WebFinding(
                        category="Cross-Site Scripting (XSS)",
                        title=f"Reflected Cross-Site Scripting (XSS) in Parameter '{param_name}'",
                        severity=RiskSeverity.HIGH,
                        endpoint=probe_url,
                        parameter=param_name,
                        description=(
                            f"The parameter '{param_name}' reflects user-supplied data without adequate context-aware "
                            f"HTML entity encoding. The response allowed: {', '.join(unencoded_elements)}. "
                            "An attacker can craft a malicious URL executing arbitrary scripts within the victim's session context."
                        ),
                        evidence=f"Reflected payload in response body without encoding: {breakout_payload[:80]}",
                        remediation=(
                            "Apply contextual output encoding (e.g. OWASP Java Encoder, html.escape, or framework template auto-escaping). "
                            "Implement a strict Content-Security-Policy (CSP) disallowing 'unsafe-inline'."
                        ),
                        owasp_tag="A03:2021-Injection",
                        cwe_id="CWE-79",
                    )
                )

        except Exception:
            continue

    return findings


async def audit_xss(
    client: httpx.AsyncClient,
    target_url: str,
    response_body: str | None = None,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Coordinates comprehensive Cross-Site Scripting (XSS) auditing:
    1. Active reflected parameter injection tests.
    2. DOM-based XSS dataflow inspection.
    """
    findings: list[WebFinding] = []

    # 1. Reflected XSS
    refl_findings = await audit_reflected_xss(client, target_url, params=params)
    findings.extend(refl_findings)

    # 2. DOM XSS
    if response_body:
        dom_findings = detect_dom_xss(response_body, target_url)
        findings.extend(dom_findings)

    return findings
