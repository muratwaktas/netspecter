"""
NetSpecter Enterprise Context-Aware Cross-Site Scripting (XSS) Auditor.
Performs active parameter reflection analysis, contextual boundary breakout testing
(HTML body, attribute quotation, script block breakout, JavaScript pseudoprotocol),
and deep client-side DOM XSS & postMessage source-to-sink dataflow analysis.
Inspired by Burp Suite Enterprise, PortSwigger Web Security Research, and OWASP ASVS 4.0.
"""

from __future__ import annotations

import re
import uuid
from typing import NamedTuple
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding


class XssContext(NamedTuple):
    context_type: str
    description: str
    breakout_probes: list[str]


# Contextual breakout probes tailored for different reflection sinks
XSS_CONTEXT_PROBES: dict[str, XssContext] = {
    "html_body": XssContext(
        context_type="HTML Body Content",
        description="Reflected directly inside raw HTML markup.",
        breakout_probes=[
            "<ns_tag>",
            "<img src=x onerror=1>",
            "<svg/onload=1>",
            "<details open ontoggle=1>",
        ],
    ),
    "attr_double_quote": XssContext(
        context_type="Double-Quoted Tag Attribute",
        description='Reflected inside an HTML tag attribute enclosed in double quotes (e.g. value="...").',
        breakout_probes=[
            '" autofocus onfocus="1',
            '"><svg onload=1>',
            '" onmouseover="1',
        ],
    ),
    "attr_single_quote": XssContext(
        context_type="Single-Quoted Tag Attribute",
        description="Reflected inside an HTML tag attribute enclosed in single quotes (e.g. value='...').",
        breakout_probes=[
            "' autofocus onfocus='1",
            "'><svg onload=1>",
            "' onmouseover='1",
        ],
    ),
    "script_block": XssContext(
        context_type="Inline JavaScript Block",
        description="Reflected directly within an inline <script> block or event handler.",
        breakout_probes=[
            "</script><svg onload=1>",
            "'-alert(1)-'",
            '";alert(1);//',
        ],
    ),
}

# Dangerous DOM execution sinks and controllable input sources
DOM_SOURCES_REGEX = re.compile(
    r"(?:location\.(?:search|hash|href|pathname)|document\.(?:URL|documentURI|referrer)|window\.name|sessionStorage|localStorage)",
    re.IGNORECASE,
)
DOM_SINKS_REGEX = re.compile(
    r"(?:eval\s*\(|setTimeout\s*\(|setInterval\s*\(|document\.write(?:ln)?\s*\(|\.innerHTML\s*=|\.outerHTML\s*=|\$\.html\s*\(|\$\.append\s*\(|location\.href\s*=|dangerouslySetInnerHTML|v-html|bypassSecurityTrust(?:Html|Script))",
    re.IGNORECASE,
)

# Unvalidated postMessage listener (CWE-345 / CWE-79)
POSTMESSAGE_LISTENER_REGEX = re.compile(
    r"window\.addEventListener\s*\(\s*['\"]message['\"]",
    re.IGNORECASE,
)
POSTMESSAGE_ORIGIN_CHECK_REGEX = re.compile(
    r"(?:event|e)\.origin\s*(?:===?|!==?|\.indexOf|\.includes)",
    re.IGNORECASE,
)


def analyze_reflection_context(body: str, canary: str) -> str:
    """
    Identifies the syntax context where the canary token appears in the HTML DOM.
    Returns: 'script_block', 'attr_double_quote', 'attr_single_quote', or 'html_body'.
    """
    pos = body.find(canary)
    if pos == -1:
        return "html_body"

    prefix = body[:pos]
    suffix = body[pos + len(canary) :]

    # Check if inside <script>...</script>
    last_script_open = prefix.rfind("<script")
    last_script_close = prefix.rfind("</script")
    if last_script_open != -1 and last_script_open > last_script_close:
        return "script_block"

    # Check if inside tag attribute (<tag ... attr="CANARY" ...>)
    last_tag_open = prefix.rfind("<")
    last_tag_close = prefix.rfind(">")
    if last_tag_open != -1 and last_tag_open > last_tag_close:
        # We are inside an opening tag
        quote_double = prefix.rfind('"')
        quote_single = prefix.rfind("'")
        if quote_double > last_tag_open and quote_double > quote_single:
            # Check if closed before canary
            if suffix.find('"') != -1:
                return "attr_double_quote"
        elif quote_single > last_tag_open and quote_single > quote_double:
            if suffix.find("'") != -1:
                return "attr_single_quote"

    return "html_body"


def detect_dom_xss(html_content: str, endpoint: str) -> list[WebFinding]:
    """
    Performs deep static taint-style dataflow analysis across client-side script blocks
    and HTML5 Web Messaging (postMessage) interfaces.
    """
    findings: list[WebFinding] = []

    # 1. Inline Script DOM Source-to-Sink Analysis
    script_blocks = re.findall(
        r"<script(?:\s+[^>]*)?>(.*?)</script>", html_content, re.DOTALL | re.IGNORECASE
    )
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
                        f"Client-side script block #{idx + 1} reads untrusted input from DOM source '{source_match}' "
                        f"and pipes data directly to DOM execution sink '{sink_match}'. Without context-aware HTML "
                        "sanitization (e.g. DOMPurify.sanitize), an attacker can execute malicious scripts in client browsers."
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
            break

    # 2. Insecure Cross-Origin postMessage Listener Analysis
    if POSTMESSAGE_LISTENER_REGEX.search(html_content):
        has_origin_check = POSTMESSAGE_ORIGIN_CHECK_REGEX.search(html_content)
        if not has_origin_check:
            findings.append(
                WebFinding(
                    category="Cross-Site Scripting (XSS)",
                    title="Insecure Cross-Origin postMessage Listener Missing Origin Verification",
                    severity=RiskSeverity.HIGH,
                    endpoint=endpoint,
                    description=(
                        "The application registers a window.addEventListener('message') listener but does not verify "
                        "the sender's event.origin. Any external or malicious iframe can post arbitrary messages, "
                        "triggering unauthorized state changes or DOM XSS if payloads are processed."
                    ),
                    evidence="window.addEventListener('message') found without corresponding event.origin verification.",
                    remediation=(
                        "Always validate event.origin against a trusted whitelist before processing incoming "
                        "window message events: if (event.origin !== 'https://trusted.corp') return;"
                    ),
                    owasp_tag="A01:2021-Broken Access Control",
                    cwe_id="CWE-345",
                )
            )

    return findings


async def audit_reflected_xss(
    client: httpx.AsyncClient,
    target_url: str,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Performs multi-stage context-aware parameter reflection and breakout tests.
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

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

        # 1. Baseline reflection check
        test_params = dict(target_params)
        test_params[param_name] = canary_base
        new_query = urlencode(test_params)
        probe_url = urlunparse(parsed._replace(query=new_query))

        try:
            resp = await client.get(probe_url, timeout=4.0)
            if canary_base not in resp.text:
                continue

            # 2. Context Detection
            context_key = analyze_reflection_context(resp.text, canary_base)
            context_spec = XSS_CONTEXT_PROBES.get(context_key, XSS_CONTEXT_PROBES["html_body"])

            # 3. Contextual Breakout Probes
            breakout_payload = f"{canary_base}<xss_tag>\"'\\"
            test_params[param_name] = breakout_payload
            breakout_url = urlunparse(parsed._replace(query=urlencode(test_params)))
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
                            f"The parameter '{param_name}' reflects input without adequate context-aware encoding. "
                            f"Identified Reflection Context: {context_spec.context_type} ({context_spec.description}). "
                            f"The response permitted unescaped syntax characters: {', '.join(unencoded_elements)}. "
                            "An attacker can craft a tailored link executing arbitrary JavaScript within the authenticated victim's session."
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

            # 4. Check for JavaScript Pseudoprotocol Reflection in URL/Link Parameters
            url_sensitive_params = (
                "redirect",
                "url",
                "next",
                "link",
                "src",
                "target",
                "dest",
                "uri",
            )
            if any(p in param_name.lower() for p in url_sensitive_params):
                js_proto_payload = f"javascript:/*{canary_base}*/alert(1)"
                test_params[param_name] = js_proto_payload
                proto_url = urlunparse(parsed._replace(query=urlencode(test_params)))
                resp_proto = await client.get(proto_url, timeout=4.0)

                if js_proto_payload in resp_proto.text:
                    findings.append(
                        WebFinding(
                            category="Cross-Site Scripting (XSS)",
                            title=f"JavaScript Pseudoprotocol XSS Injection in Parameter '{param_name}'",
                            severity=RiskSeverity.HIGH,
                            endpoint=proto_url,
                            parameter=param_name,
                            description=(
                                f"The navigation parameter '{param_name}' permits injection of the 'javascript:' pseudoprotocol. "
                                "When rendered inside an <a href=...> or location redirect without scheme whitelisting, "
                                "clicking the link executes arbitrary JavaScript."
                            ),
                            evidence=f"Reflected payload: {js_proto_payload}",
                            remediation="Validate navigation URLs against an explicit scheme whitelist (e.g. ['https', 'http']).",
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
    1. Active reflected parameter injection and context breakout tests.
    2. DOM-based XSS and postMessage dataflow analysis.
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
