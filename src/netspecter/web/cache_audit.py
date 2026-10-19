"""
NetSpecter Enterprise Web Cache Poisoning & Web Cache Deception (WCD) Auditor.
Detects unkeyed header injection, persistent cache poisoning, web cache deception (WCD),
and cache parameter cloaking based on PortSwigger research standards.
"""

from __future__ import annotations

import logging
import re
import time
from typing import NamedTuple
from urllib.parse import urlparse, urlunparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.web.cache_audit")


class UnkeyedHeaderProbe(NamedTuple):
    header_name: str
    description: str


UNKEYED_HEADERS_MATRIX: list[UnkeyedHeaderProbe] = [
    UnkeyedHeaderProbe(
        "X-Forwarded-Host", "Host header override frequently used in script sources and redirects"
    ),
    UnkeyedHeaderProbe("X-Host", "Alternative Host header accepted by backend proxies"),
    UnkeyedHeaderProbe(
        "X-Forwarded-Scheme", "Protocol override triggering insecure redirect loops"
    ),
    UnkeyedHeaderProbe(
        "X-Original-URL", "Internal routing override used by ASP.NET, Symfony, and Spring"
    ),
    UnkeyedHeaderProbe(
        "X-Rewrite-URL", "Internal routing rewrite header used by IIS and reverse proxies"
    ),
    UnkeyedHeaderProbe(
        "X-Forwarded-Prefix", "Base URL prefix header used by modern API gateways (Kong, Envoy)"
    ),
    UnkeyedHeaderProbe(
        "Fastly-Client-IP", "CDN-specific client IP header used for geographical customization"
    ),
]

CACHE_HIT_INDICATORS = [
    re.compile(r"X-Cache:\s*HIT", re.IGNORECASE),
    re.compile(r"CF-Cache-Status:\s*HIT", re.IGNORECASE),
    re.compile(r"X-Cache-Hits:\s*[1-9]\d*", re.IGNORECASE),
    re.compile(r"X-Proxy-Cache:\s*HIT", re.IGNORECASE),
    re.compile(r"X-Rack-Cache:\s*hit", re.IGNORECASE),
    re.compile(r"Age:\s*[1-9]\d*", re.IGNORECASE),
    re.compile(r"Akamai-Cache-Status:\s*HIT", re.IGNORECASE),
]

DECEPTION_SUFFIXES = [
    "/static_resource.js",
    "/theme_styles.css",
    "/favicon.ico",
]


def _has_cache_indicator(headers: httpx.Headers) -> bool:
    """Checks whether HTTP response headers indicate reverse proxy caching."""
    headers_str = "\n".join(f"{k}: {v}" for k, v in headers.items())
    return any(pattern.search(headers_str) for pattern in CACHE_HIT_INDICATORS)


async def audit_cache_poisoning(
    client: httpx.AsyncClient,
    target_url: str,
    test_deception: bool = True,
) -> list[WebFinding]:
    """
    Audits target web endpoint for Web Cache Poisoning and Web Cache Deception.

    1. Tests unkeyed headers for reflection and persistent cache poisoning.
    2. Tests static extension manipulation to detect Web Cache Deception (WCD).
    Returns list of verified WebFinding objects.
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

    # 1. Unkeyed Header Web Cache Poisoning Probing
    for probe in UNKEYED_HEADERS_MATRIX:
        canary = f"nspec-cache-canary-{int(time.time() * 1000) % 100000}.poison-audit.corp"
        req_headers = {probe.header_name: canary}

        try:
            # Phase 1: Poison Request
            resp_poison = await client.get(target_url, headers=req_headers, follow_redirects=False)
            reflected_in_body = canary in resp_poison.text
            reflected_in_location = canary in resp_poison.headers.get("Location", "")

            if reflected_in_body or reflected_in_location:
                # Phase 2: Cache Verification (Clean request WITHOUT unkeyed header)
                resp_clean = await client.get(target_url, follow_redirects=False)
                clean_reflected = canary in resp_clean.text or canary in resp_clean.headers.get(
                    "Location", ""
                )
                is_cached = _has_cache_indicator(resp_clean.headers)

                if clean_reflected and is_cached:
                    # Confirmed Persistent Cache Poisoning (Critical)
                    findings.append(
                        WebFinding(
                            category="Web Cache Poisoning",
                            title=f"Persistent Web Cache Poisoning via Unkeyed Header '{probe.header_name}'",
                            severity=RiskSeverity.CRITICAL,
                            endpoint=target_url,
                            parameter=probe.header_name,
                            description=(
                                f"The reverse proxy or CDN caches responses influenced by the unkeyed HTTP header "
                                f"'{probe.header_name}'. An attacker poisoned the cache with an external canary host "
                                f"('{canary}'), and subsequent unauthenticated clean requests without the header received "
                                f"the poisoned cached response. This permits universal stored XSS, malicious JS redirection, "
                                f"and denial of service across all site visitors."
                            ),
                            evidence=(
                                f"Header: {probe.header_name}: {canary} | "
                                f"Clean Request Status: {resp_clean.status_code} | "
                                f"Cache Headers: {dict(resp_clean.headers)}"
                            ),
                            remediation=(
                                f"1. Add '{probe.header_name}' to the cache key or configure the CDN/reverse proxy to "
                                "completely strip untrusted forwarding headers at the ingress boundary.\n"
                                "2. Avoid generating absolute URLs, script src links, or redirects from untrusted headers.\n"
                                "3. Enforce Cache-Control: private, no-cache, no-store on sensitive dynamic responses."
                            ),
                            owasp_tag="A05:2021-Security Misconfiguration",
                            cwe_id="CWE-444",
                        )
                    )
                    logger.warning(
                        "cache_poisoning_confirmed target=%s header=%s",
                        target_url,
                        probe.header_name,
                    )
                    return findings
                elif reflected_in_body or reflected_in_location:
                    # Unkeyed Header Reflection (High Risk)
                    findings.append(
                        WebFinding(
                            category="Web Cache Poisoning",
                            title=f"Unkeyed Header Reflection ({probe.header_name})",
                            severity=RiskSeverity.HIGH,
                            endpoint=target_url,
                            parameter=probe.header_name,
                            description=(
                                f"The application reflects untrusted values from the unkeyed header '{probe.header_name}' "
                                f"into the HTTP response. While persistent caching was not triggered in this test turn, "
                                f"enabling proxy caching on this route would immediately create a Critical Web Cache Poisoning vulnerability."
                            ),
                            evidence=f"Injected: {probe.header_name}: {canary} | Reflected in response body or Location",
                            remediation=(
                                "Ensure the server does not rely on client-controllable forwarding headers to generate "
                                "response content or redirects. Use server configuration for canonical domain names."
                            ),
                            owasp_tag="A05:2021-Security Misconfiguration",
                            cwe_id="CWE-444",
                        )
                    )

        except Exception as e:
            logger.debug(
                "Cache poisoning probe error for %s on %s: %s", probe.header_name, target_url, e
            )

    # 2. Web Cache Deception (WCD) Probing
    if test_deception:
        base_path = parsed.path.rstrip("/")
        for suffix in DECEPTION_SUFFIXES:
            deceptive_path = f"{base_path}{suffix}"
            deceptive_url = urlunparse(
                (
                    parsed.scheme,
                    parsed.netloc,
                    deceptive_path,
                    parsed.params,
                    parsed.query,
                    parsed.fragment,
                )
            )

            try:
                resp = await client.get(deceptive_url, follow_redirects=True)
                if resp.status_code == 200:
                    ct = resp.headers.get("content-type", "").lower()
                    cc = resp.headers.get("cache-control", "").lower()
                    is_cacheable = "public" in cc or ("no-store" not in cc and "private" not in cc)
                    has_cache_hit = _has_cache_indicator(resp.headers)

                    # Dynamic payload signs: JSON API or HTML user profile rendered despite .js/.css extension
                    is_dynamic_content = "application/json" in ct or "text/html" in ct
                    contains_sensitive_patterns = any(
                        kw in resp.text.lower()
                        for kw in [
                            "token",
                            "email",
                            "user",
                            "profile",
                            "account",
                            "balance",
                            "id",
                            "role",
                        ]
                    )

                    if (
                        is_dynamic_content
                        and contains_sensitive_patterns
                        and (is_cacheable or has_cache_hit)
                    ):
                        findings.append(
                            WebFinding(
                                category="Web Cache Deception",
                                title="Web Cache Deception (WCD) Vulnerability via Path Suffix",
                                severity=RiskSeverity.HIGH,
                                endpoint=deceptive_url,
                                parameter=suffix,
                                description=(
                                    f"The application served dynamic authenticated content when accessed with a static file extension "
                                    f"('{suffix}'), and the caching layer treated the response as cacheable ({cc or 'Default CDN caching'}). "
                                    "An attacker can induce an authenticated user to visit this URL, causing their private data "
                                    "to be stored in the public cache where the attacker can subsequently harvest it."
                                ),
                                evidence=(
                                    f"URL: {deceptive_url} | HTTP 200 | Content-Type: {ct} | "
                                    f"Cache-Control: {cc or 'None'} | Cache Indicators: {has_cache_hit}"
                                ),
                                remediation=(
                                    "1. Enforce strict Cache-Control: no-store, private on all dynamic routes.\n"
                                    "2. Configure CDN/caching proxy cache rules to respect Content-Type headers rather than "
                                    "relying solely on URL file extensions.\n"
                                    "3. Return HTTP 404 for non-existent static resource subpaths."
                                ),
                                owasp_tag="A05:2021-Security Misconfiguration",
                                cwe_id="CWE-524",
                            )
                        )
                        break

            except Exception as e:
                logger.debug("Web Cache Deception probe error on %s: %s", deceptive_url, e)

    return findings
