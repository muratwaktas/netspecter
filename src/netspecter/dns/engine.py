"""
NetSpecter Integrated DNS Reconnaissance & Intelligence Engine.
Coordinates full DNS record resolution, mail security auditing, zone transfer tests,
passive certificate transparency discovery, and subdomain takeover verification.
"""

from __future__ import annotations

import asyncio
from urllib.parse import urlparse

import dns.asyncresolver
import dns.resolver

from netspecter.core.models import DnsAuditReport, SubdomainFinding, WebFinding
from netspecter.dns.crtsh import query_crtsh_subdomains
from netspecter.dns.records import audit_email_security, query_dns_records
from netspecter.dns.takeover import audit_subdomain_takeover
from netspecter.dns.zone_transfer import audit_dns_zone_transfer
from netspecter.web.client import get_async_http_client


def normalize_domain(target: str) -> str:
    """Extracts a clean, stripped domain name from a URL or raw string."""
    target = target.strip().lower()
    if target.startswith(("http://", "https://")):
        parsed = urlparse(target)
        target = parsed.hostname or target
    # Strip trailing dots or port numbers
    if ":" in target:
        target = target.split(":")[0]
    return target.rstrip(".")


async def audit_dns_target(
    target: str,
    enumerate_subdomains: bool = True,
    check_zone_transfer: bool = True,
    timeout: float = 4.0,
) -> tuple[DnsAuditReport, list[WebFinding]]:
    """
    Executes a comprehensive, asynchronous DNS security and reconnaissance audit.
    """
    domain = normalize_domain(target)
    all_findings: list[WebFinding] = []

    report = DnsAuditReport(domain=domain)

    # 1. Resolve standard DNS records
    records = await query_dns_records(domain, timeout=timeout)
    report.records = records

    # Extract nameservers
    nameservers = [r.value.rstrip(".") for r in records if r.record_type == "NS"]
    report.nameservers = nameservers

    # 2. Audit Email Security (SPF & DMARC)
    mail_audit, mail_findings = await audit_email_security(domain, records, timeout=timeout)
    report.mail_security = mail_audit
    all_findings.extend(mail_findings)

    # 3. Audit DNS Zone Transfer (AXFR)
    if check_zone_transfer and nameservers:
        is_vuln, count, axfr_findings = await audit_dns_zone_transfer(
            domain, nameservers, timeout=timeout
        )
        report.zone_transfer_vulnerable = is_vuln
        report.zone_transfer_records_count = count
        all_findings.extend(axfr_findings)

    # 4. Passive Subdomain Discovery (crt.sh) & Takeover Checks
    subdomain_names: list[str] = []
    if enumerate_subdomains:
        subdomain_names = await query_crtsh_subdomains(domain, timeout=8.0)

    # Resolve discovered subdomains
    if subdomain_names:
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = 2.0
        resolver.lifetime = 2.0

        sem = asyncio.Semaphore(30)
        async with get_async_http_client(verify_ssl=False, timeout=3.0) as client:

            async def _check_subdomain(sub: str) -> SubdomainFinding:
                async with sem:
                    finding = SubdomainFinding(subdomain=sub)
                    # Resolve A records
                    try:
                        ans = await resolver.resolve(sub, "A")
                        finding.ips = [r.to_text() for r in ans]
                    except Exception:
                        pass

                    # Resolve CNAME records
                    try:
                        cname_ans = await resolver.resolve(sub, "CNAME")
                        for c in cname_ans:
                            finding.cname = c.to_text().rstrip(".")
                            break
                    except Exception:
                        pass

                    # If CNAME exists, audit for takeover
                    if finding.cname:
                        is_takeover, provider, t_finding = await audit_subdomain_takeover(
                            client, sub, finding.cname
                        )
                        if is_takeover:
                            finding.is_takeover_vulnerable = True
                            finding.takeover_provider = provider
                            if t_finding:
                                all_findings.append(t_finding)

                    return finding

            tasks = [_check_subdomain(s) for s in subdomain_names[:50]]  # Cap at top 50 for speed
            sub_results = await asyncio.gather(*tasks)
            report.subdomains = list(sub_results)

    return report, all_findings
