"""
NetSpecter DNS Zone Transfer (AXFR) Auditor.
Tests domain nameservers for unauthorized full zone transfer disclosure.
"""

from __future__ import annotations

import asyncio

import dns.query
import dns.resolver
import dns.zone

from netspecter.core.models import RiskSeverity, WebFinding


def test_single_nameserver_axfr(domain: str, ns_ip: str, timeout: float = 3.0) -> list[str] | None:
    """Synchronously attempts an AXFR zone transfer against a specific nameserver IP."""
    try:
        zone = dns.zone.from_xfr(dns.query.xfr(ns_ip, domain, timeout=timeout, lifetime=timeout))
        records = []
        for name, _node in zone.nodes.items():
            records.append(f"{name}.{domain}")
        return records
    except Exception:
        return None


async def audit_dns_zone_transfer(
    domain: str,
    nameservers: list[str],
    timeout: float = 3.0,
) -> tuple[bool, int, list[WebFinding]]:
    """
    Asynchronously tests all authoritative nameservers for AXFR zone transfer vulnerability.
    Returns (is_vulnerable, record_count, findings).
    """
    findings: list[WebFinding] = []
    is_vuln = False
    leaked_count = 0
    loop = asyncio.get_running_loop()

    for ns in nameservers:
        try:
            # Resolve NS hostname to IP
            res = await loop.run_in_executor(None, dns.resolver.resolve, ns, "A")
            for ip_rdata in res:
                ns_ip = ip_rdata.to_text()
                records = await loop.run_in_executor(
                    None, test_single_nameserver_axfr, domain, ns_ip, timeout
                )

                if records:
                    is_vuln = True
                    leaked_count = len(records)
                    findings.append(
                        WebFinding(
                            category="DNS Misconfiguration",
                            title=f"Critical DNS Zone Transfer (AXFR) Enabled on {ns} ({ns_ip})",
                            severity=RiskSeverity.HIGH,
                            endpoint=f"dns://{ns_ip}:53",
                            description=(
                                f"Authoritative nameserver '{ns}' ({ns_ip}) allowed an unauthorized AXFR zone transfer. "
                                f"This disclosed {len(records)} internal and external DNS records, exposing full network topology."
                            ),
                            evidence=f"Leaked sample: {', '.join(records[:5])}...",
                            remediation=(
                                "Restrict AXFR zone transfers to authorized secondary nameservers only. "
                                "In BIND: 'allow-transfer { none; };' or specify authorized IP addresses."
                            ),
                            owasp_tag="A05:2021-Security Misconfiguration",
                            cwe_id="CWE-200",
                        )
                    )
                    break
        except Exception:
            continue

        if is_vuln:
            break

    return is_vuln, leaked_count, findings
