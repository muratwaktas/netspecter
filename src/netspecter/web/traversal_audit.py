"""
NetSpecter Path Traversal & Local File Inclusion (LFI) Auditor.
Tests parameters for directory traversal sequences (standard, URL-encoded, double-encoded)
and validates file inclusion against known operating system signature artifacts.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

TRAVERSAL_PAYLOADS = [
    # Linux / Unix
    ("../../../../etc/passwd", re.compile(r"root:[x*]?:0:0:", re.IGNORECASE)),
    ("..%2f..%2f..%2f..%2fetc%2fpasswd", re.compile(r"root:[x*]?:0:0:", re.IGNORECASE)),
    ("..%252f..%252f..%252f..%252fetc%252fpasswd", re.compile(r"root:[x*]?:0:0:", re.IGNORECASE)),
    # Windows
    (r"..\..\..\..\windows\win.ini", re.compile(r"\[(?:fonts|extensions|files)\]", re.IGNORECASE)),
    ("c:/windows/win.ini", re.compile(r"\[(?:fonts|extensions|files)\]", re.IGNORECASE)),
]


async def audit_path_traversal(
    client: httpx.AsyncClient,
    target_url: str,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Actively checks query parameters for directory traversal and arbitrary file inclusion.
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

    for param_name in target_params.keys():
        for payload, regex in TRAVERSAL_PAYLOADS:
            test_params = dict(target_params)
            test_params[param_name] = payload
            probe_url = urlunparse(parsed._replace(query=urlencode(test_params)))

            try:
                resp = await client.get(probe_url, timeout=4.0)
                if resp.status_code == 200 and regex.search(resp.text):
                    match_sample = regex.search(resp.text).group(0)  # type: ignore[union-attr]
                    findings.append(
                        WebFinding(
                            category="Path Traversal",
                            title=f"Path Traversal / Local File Inclusion in Parameter '{param_name}'",
                            severity=RiskSeverity.CRITICAL,
                            endpoint=probe_url,
                            parameter=param_name,
                            description=(
                                f"The parameter '{param_name}' allowed directory traversal to system files using "
                                f"the payload '{payload}'. The response included authenticated system file signatures "
                                f"('{match_sample}'). Attackers can read arbitrary server files, source code, and configuration secrets."
                            ),
                            evidence=f"Payload: {payload} | File signature match: {match_sample}",
                            remediation=(
                                "Validate user input against a strict whitelist of permitted files or identifiers. "
                                "Use Path.resolve() / os.path.realpath() and verify that the canonical path resides "
                                "within the designated root directory."
                            ),
                            owasp_tag="A01:2021-Broken Access Control",
                            cwe_id="CWE-22",
                        )
                    )
                    return findings
            except Exception:
                continue

    return findings
