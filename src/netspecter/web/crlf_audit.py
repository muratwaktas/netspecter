"""
NetSpecter CRLF Injection & HTTP Response Splitting Auditor.
Inspired by PayloadsAllTheThings CRLF Injection methodologies.
Tests query parameters and path segments for Carriage Return (\\r / %0d)
and Line Feed (\\n / %0a) header injection and response splitting vulnerabilities.
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

CRLF_CANARY_HEADER = "x-netspecter-canary"
CRLF_CANARY_VALUE = "injected"

CRLF_PROBES = [
    # Standard URL encoded CRLF
    (
        f"%0d%0a{CRLF_CANARY_HEADER}:%20{CRLF_CANARY_VALUE}",
        "Standard URL-encoded CRLF (%0d%0a)",
    ),
    # Double URL encoded CRLF
    (
        f"%250d%250a{CRLF_CANARY_HEADER}:%20{CRLF_CANARY_VALUE}",
        "Double URL-encoded CRLF (%250d%250a)",
    ),
    # Raw newline / line feed
    (
        f"%0a{CRLF_CANARY_HEADER}:%20{CRLF_CANARY_VALUE}",
        "Raw Line-feed only (%0a)",
    ),
    # Unicode / UTF-8 normalization bypass
    (
        f"%E5%98%8A%E5%98%8D{CRLF_CANARY_HEADER}:%20{CRLF_CANARY_VALUE}",
        "Unicode Overlong CRLF Normalization",
    ),
]


async def audit_crlf_injection(
    client: httpx.AsyncClient,
    target_url: str,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Audits a web endpoint for CRLF header injection and HTTP response splitting.
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

    current_params: dict[str, list[str]] = parse_qs(parsed.query)
    if params:
        for k, v in params.items():
            current_params[k] = [v]

    # If no query params exist, test with candidate redirect/header parameters
    if not current_params:
        current_params = {"redirect": ["https://example.com"], "url": ["https://example.com"]}

    for param_name in current_params:
        for probe_payload, technique_desc in CRLF_PROBES:
            test_params = dict(current_params)
            test_params[param_name] = [probe_payload]

            # Construct mutated URL
            query_str = urlencode({k: v[0] for k, v in test_params.items()}, safe="%:")
            mutated_url = urlunparse(
                (
                    parsed.scheme,
                    parsed.netloc,
                    parsed.path,
                    parsed.params,
                    query_str,
                    parsed.fragment,
                )
            )

            try:
                # Issue request without following redirects automatically so we can inspect Location header
                resp = await client.get(mutated_url, timeout=3.5, follow_redirects=False)

                # Check if injected canary header was accepted and reflected into HTTP headers
                headers_lower = {k.lower(): v.lower() for k, v in resp.headers.items()}
                if (
                    CRLF_CANARY_HEADER in headers_lower
                    and CRLF_CANARY_VALUE in headers_lower[CRLF_CANARY_HEADER]
                ):
                    findings.append(
                        WebFinding(
                            category="CRLF Injection / HTTP Response Splitting",
                            title=f"CRLF Header Injection Vulnerability in '{param_name}' ({technique_desc})",
                            severity=RiskSeverity.HIGH,
                            endpoint=target_url,
                            description=(
                                f"Input parameter '{param_name}' allowed carriage return and line feed characters "
                                f"to break header boundaries and inject a new HTTP header '{CRLF_CANARY_HEADER}'. "
                                "This permits HTTP Response Splitting, session fixation via Set-Cookie injection, "
                                "cache poisoning, and cross-site scripting (XSS)."
                            ),
                            evidence=(
                                f"Probe: {param_name}={probe_payload} -> Response contained header "
                                f"'{CRLF_CANARY_HEADER}: {resp.headers.get(CRLF_CANARY_HEADER)}'"
                            ),
                            remediation=(
                                "Strictly sanitize all user inputs used in HTTP response headers (e.g. Location, Set-Cookie). "
                                "Strip or reject any CR ('\\r') or LF ('\\n') characters before header generation."
                            ),
                            owasp_tag="A03:2021-Injection",
                            cwe_id="CWE-113",
                        )
                    )
                    break
            except Exception:
                continue

    return findings
