"""
NetSpecter Subdomain Takeover Auditor.
Detects dangling CNAME records pointing to decommissioned or unclaimed cloud services
(GitHub Pages, AWS S3, Heroku, Azure, Shopify, etc.).
"""

from __future__ import annotations

from typing import Any

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

# Provider CNAME domain suffixes and their signature unclaimed response texts
TAKEOVER_SIGNATURES = [
    {
        "provider": "GitHub Pages",
        "cname_suffix": "github.io",
        "signatures": [
            "There isn't a GitHub Pages site here.",
            "For root URLs (like http://example.com/)",
        ],
    },
    {
        "provider": "Amazon S3",
        "cname_suffix": "s3.amazonaws.com",
        "signatures": ["The specified bucket does not exist", "NoSuchBucket"],
    },
    {
        "provider": "Heroku",
        "cname_suffix": "herokuapp.com",
        "signatures": ["No such app", "There's nothing here, yet."],
    },
    {
        "provider": "Microsoft Azure",
        "cname_suffix": "azurewebsites.net",
        "signatures": ["404 Web Site not found", "app not found"],
    },
    {
        "provider": "Shopify",
        "cname_suffix": "myshopify.com",
        "signatures": ["Sorry, this shop is currently unavailable"],
    },
    {
        "provider": "WordPress",
        "cname_suffix": "wordpress.com",
        "signatures": ["Do you want to register"],
    },
    {
        "provider": "Surge.sh",
        "cname_suffix": "surge.sh",
        "signatures": ["project not found"],
    },
]


async def audit_subdomain_takeover(
    client: httpx.AsyncClient,
    subdomain: str,
    cname: str,
) -> tuple[bool, str | None, WebFinding | None]:
    """
    Checks if a subdomain's CNAME matches a cloud provider and verifies
    whether the remote resource is unclaimed / abandoned.
    """
    cname_lower = cname.lower().rstrip(".")

    matched_provider: str | None = None
    matched_spec: dict[str, Any] | None = None
    for spec in TAKEOVER_SIGNATURES:
        suffix = spec.get("cname_suffix", "")
        suffix_target = tuple(suffix) if isinstance(suffix, (list, tuple)) else str(suffix)
        if cname_lower.endswith(suffix_target):
            matched_provider = str(spec["provider"])
            matched_spec = spec
            break

    if not matched_provider or not matched_spec:
        return False, None, None

    # Probe HTTP/HTTPS to check for the provider's unclaimed response signature
    for scheme in ("https", "http"):
        url = f"{scheme}://{subdomain}"
        try:
            resp = await client.get(url, timeout=4.0)
            text = resp.text
            sigs = matched_spec.get("signatures", [])
            for sig in sigs:
                if str(sig).lower() in text.lower():
                    finding = WebFinding(
                        category="Subdomain Takeover",
                        title=f"Critical Subdomain Takeover Vulnerability: {subdomain} ({matched_provider})",
                        severity=RiskSeverity.CRITICAL,
                        endpoint=url,
                        description=(
                            f"The subdomain '{subdomain}' has a CNAME pointing to '{cname}' ({matched_provider}), "
                            f"but the associated {matched_provider} resource appears deleted or unclaimed. "
                            "An attacker can register this resource on the cloud provider and take complete control "
                            "over the subdomain, intercepting cookies and hosting phishing content."
                        ),
                        evidence=f"CNAME: {cname} | Provider response contained: '{sig}'",
                        remediation=f"Delete the dangling CNAME DNS record for '{subdomain}' or claim the {matched_provider} resource.",
                        owasp_tag="A05:2021-Security Misconfiguration",
                        cwe_id="CWE-284",
                    )
                    return True, matched_provider, finding
        except Exception:
            continue

    return False, matched_provider, None
