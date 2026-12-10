"""
NetSpecter Open Redirect Auditor & Safe URL Redirection Engine.
Provides RFC-compliant URL validation and active detection of unvalidated
redirection vulnerabilities based on PayloadsAllTheThings and OWASP guidance.
"""

from __future__ import annotations

import urllib.parse
from urllib.parse import urlparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

COMMON_REDIRECT_PARAMS = [
    "redirect",
    "url",
    "next",
    "return_to",
    "returnUrl",
    "r",
    "dest",
    "destination",
    "target",
    "continue",
    "goto",
    "out",
    "view",
    "forward",
]

DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file"}

# Harmless canary domain used exclusively for non-destructive detection
CANARY_HOST = "canary.netspecter.internal"
CANARY_URL = f"https://{CANARY_HOST}/test"


def is_safe_redirect_url(
    target_url: str,
    allowed_hosts: list[str] | set[str] | None = None,
    allow_relative: bool = True,
) -> tuple[bool, str]:
    """
    Validates whether a URL is safe for redirection.
    Guards against protocol-relative URLs, backslash evasions, dangerous schemes,
    unanchored host suffixes, and control character injection.

    Returns:
        (is_safe, reason)
    """
    if not target_url or not isinstance(target_url, str):
        return False, "Empty or non-string redirect target."

    clean_url = target_url.strip()

    # Reject null bytes and control characters
    if any(ord(c) < 32 or ord(c) == 127 for c in clean_url):
        return False, "URL contains illegal control characters or null bytes."

    # Reject backslash evasions: /\\, /\, \\, or %5c
    if clean_url.startswith(("//", "/\\", "\\\\", "\\/")) or "\\\\" in clean_url:
        return False, "Protocol-relative or backslash-prefixed evasion detected."

    lower_url = clean_url.lower()

    # Reject URL-encoded backslash or control characters
    if "%5c" in lower_url or "%00" in lower_url or "%0d" in lower_url or "%0a" in lower_url:
        return False, "Encoded backslash (%5c) or line break injection detected."

    # Parse URL
    try:
        parsed = urlparse(clean_url)
    except Exception as exc:
        return False, f"Malformed URL syntax: {exc}"

    # Check scheme
    scheme = (parsed.scheme or "").lower()
    if scheme in DANGEROUS_SCHEMES:
        return False, f"Dangerous URI scheme '{scheme}:' is strictly prohibited."

    # Handle relative URLs
    if not parsed.netloc:
        if not allow_relative:
            return False, "Relative redirects are disallowed by policy."
        # Verify relative URL starts with single slash and not followed by backslash or another slash
        if clean_url.startswith("/") and not clean_url.startswith(("//", "/\\")):
            return True, "Safe relative path redirection."
        if not clean_url.startswith("/"):
            # Could be a relative path without leading slash (e.g. 'dashboard/home')
            if ":" in clean_url.split("/", 1)[0]:
                return False, "Disallowed scheme-like relative path."
            return True, "Safe relative path redirection."
        return False, "Unrecognized relative path format."

    # Absolute URL check
    if scheme not in ("http", "https"):
        return False, f"Unsupported redirect scheme '{scheme}'. Only HTTP and HTTPS are permitted."

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return False, "Target URL missing valid hostname."

    # Check against whitelist if provided
    if allowed_hosts:
        normalized_allowed = {h.lower().strip() for h in allowed_hosts if h}
        # Exact match or subdomain match
        is_allowed = False
        for allowed in normalized_allowed:
            if hostname == allowed:
                is_allowed = True
                break
            if allowed.startswith("*.") and hostname.endswith(allowed[1:]):
                is_allowed = True
                break
            if hostname.endswith("." + allowed):
                is_allowed = True
                break

        if not is_allowed:
            return False, f"Destination hostname '{hostname}' is not in allowed hosts whitelist."

    return True, f"Valid destination: {hostname}"


async def audit_open_redirect(
    client: httpx.AsyncClient,
    base_url: str,
    params: list[str] | None = None,
) -> list[WebFinding]:
    """
    Actively audits query parameters for unvalidated open redirects.
    Uses benign canary destinations to verify if external redirection occurs.
    """
    findings: list[WebFinding] = []
    test_params = params or COMMON_REDIRECT_PARAMS[:8]

    # Test vectors targeting different parser weaknesses
    test_vectors = [
        f"https://{CANARY_HOST}",
        f"//{CANARY_HOST}",
        f"/\\{CANARY_HOST}",
    ]

    parsed_base = urlparse(base_url)
    base_query = urllib.parse.parse_qs(parsed_base.query)

    for param in test_params:
        for vector in test_vectors:
            query_copy = dict(base_query)
            query_copy[param] = [vector]
            new_query = urllib.parse.urlencode(query_copy, doseq=True)
            test_url = urllib.parse.urlunparse(parsed_base._replace(query=new_query))

            try:
                # Do not follow redirects automatically so we can inspect Location header
                resp = await client.get(test_url, follow_redirects=False, timeout=3.0)
                if resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("location", "").strip()
                    norm_loc = location.replace("\\", "/")
                    loc_host = (urlparse(norm_loc).hostname or "").lower()
                    if loc_host == CANARY_HOST or loc_host.endswith(f".{CANARY_HOST}"):
                        findings.append(
                            WebFinding(
                                category="Open Redirect",
                                title=f"Open Redirect via Parameter '{param}'",
                                severity=RiskSeverity.MEDIUM,
                                endpoint=test_url,
                                description=(
                                    f"The parameter '{param}' accepts unvalidated external destinations and redirected "
                                    f"the client to '{location}'. Attackers can exploit this for convincing phishing attacks "
                                    "or OAuth token theft."
                                ),
                                evidence=f"HTTP {resp.status_code} Redirect -> Location: {location}",
                                remediation=(
                                    "Validate all redirect targets against a strict whitelist of permitted hosts or "
                                    "restrict redirection strictly to relative paths starting with a single '/'."
                                ),
                                owasp_tag="A01:2021-Broken Access Control",
                                cwe_id="CWE-601",
                            )
                        )
                        # Avoid duplicate findings on same parameter
                        break
            except Exception:
                pass

    return findings
