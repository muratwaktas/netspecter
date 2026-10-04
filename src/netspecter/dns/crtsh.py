"""
NetSpecter Passive Subdomain Enumeration via Certificate Transparency (crt.sh).
Discovers valid historical and current subdomains without sending traffic to the target.
"""

from __future__ import annotations

from netspecter.web.client import get_async_http_client


async def query_crtsh_subdomains(domain: str, timeout: float = 10.0) -> list[str]:
    """
    Queries crt.sh JSON API to passively extract subdomains listed in public TLS certificates.
    """
    subdomains: set[str] = set()
    url = f"https://crt.sh/?q=%.{domain}&output=json"

    try:
        async with get_async_http_client(verify_ssl=False, timeout=timeout) as client:
            resp = await client.get(url)
            if resp.status_code == 200:
                data = resp.json()
                for entry in data:
                    name_value = entry.get("name_value", "")
                    for raw_name in name_value.split("\n"):
                        clean_name = raw_name.strip().lower()
                        # Strip wildcard prefix
                        if clean_name.startswith("*."):
                            clean_name = clean_name[2:]
                        if clean_name.endswith(domain) and clean_name != domain:
                            subdomains.add(clean_name)
    except Exception:
        # Fallback or silent fail if crt.sh is slow/offline
        pass

    return sorted(subdomains)
