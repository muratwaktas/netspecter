"""
NetSpecter DNS Records & Email Security (SPF/DMARC) Auditor.
Resolves DNS resource records and audits domain email authentication posture.
"""

from __future__ import annotations

import asyncio

import dns.asyncresolver
import dns.exception
import dns.resolver

from netspecter.core.models import DnsRecord, EmailSecurityAudit, RiskSeverity, WebFinding

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]


async def query_dns_records(domain: str, timeout: float = 3.0) -> list[DnsRecord]:
    """Resolves standard DNS record types for a given domain."""
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    records: list[DnsRecord] = []

    async def _query_type(rtype: str):
        try:
            answers = await resolver.resolve(domain, rtype)
            for rdata in answers:
                records.append(
                    DnsRecord(
                        record_type=rtype,
                        value=rdata.to_text().strip('"'),
                        ttl=answers.ttl if isinstance(answers.ttl, int) else 300,
                    )
                )
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ):
            pass
        except Exception:
            pass

    tasks = [_query_type(rtype) for rtype in RECORD_TYPES]
    await asyncio.gather(*tasks)
    return records


async def audit_email_security(
    domain: str,
    records: list[DnsRecord],
    timeout: float = 3.0,
) -> tuple[EmailSecurityAudit, list[WebFinding]]:
    """
    Audits SPF (Sender Policy Framework) and DMARC records to detect
    email spoofing, CEO fraud, and phishing vulnerabilities.
    """
    audit = EmailSecurityAudit()
    findings: list[WebFinding] = []

    # 1. Inspect TXT records for SPF
    spf_record = None
    for r in records:
        if r.record_type == "TXT" and r.value.startswith("v=spf1"):
            spf_record = r.value
            break

    if spf_record:
        audit.has_spf = True
        audit.spf_record = spf_record
        if "+all" in spf_record:
            audit.issues.append("SPF contains '+all' (permits entire internet to send mail)")
            findings.append(
                WebFinding(
                    category="Email Authentication",
                    title="Critical SPF Misconfiguration: +all Permitted",
                    severity=RiskSeverity.HIGH,
                    endpoint=f"dns://{domain}",
                    description=f"The SPF record for {domain} specifies '+all', authorizing any server on the internet to send email spoofing this domain.",
                    evidence=f"SPF: {spf_record}",
                    remediation="Change '+all' to '~all' (SoftFail) or '-all' (HardFail) in your SPF TXT record.",
                    owasp_tag="A05:2021-Security Misconfiguration",
                    cwe_id="CWE-345",
                )
            )
        elif "?all" in spf_record:
            audit.issues.append("SPF uses '?all' (Neutral - provides no anti-spoofing enforcement)")
    else:
        audit.has_spf = False
        audit.issues.append("Missing SPF record")
        findings.append(
            WebFinding(
                category="Email Authentication",
                title="Missing SPF Record (Email Spoofing Risk)",
                severity=RiskSeverity.MEDIUM,
                endpoint=f"dns://{domain}",
                description=f"Domain {domain} lacks an SPF record. Attackers can forge emails from this domain to conduct phishing attacks.",
                evidence="No TXT record starting with 'v=spf1' was found.",
                remediation="Publish a valid SPF record (e.g. 'v=spf1 mx -all') as a DNS TXT record.",
                owasp_tag="A05:2021-Security Misconfiguration",
                cwe_id="CWE-345",
            )
        )

    # 2. Query _dmarc.<domain>
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    dmarc_domain = f"_dmarc.{domain}"

    try:
        answers = await resolver.resolve(dmarc_domain, "TXT")
        for rdata in answers:
            txt_val = rdata.to_text().strip('"')
            if txt_val.startswith("v=DMARC1"):
                audit.has_dmarc = True
                audit.dmarc_record = txt_val

                # Parse policy (p=none, p=quarantine, p=reject)
                for part in txt_val.split(";"):
                    part = part.strip()
                    if part.startswith("p="):
                        audit.dmarc_policy = part.split("=")[1].strip()
                break
    except Exception:
        audit.has_dmarc = False

    if not audit.has_dmarc:
        audit.issues.append("Missing DMARC record")
        findings.append(
            WebFinding(
                category="Email Authentication",
                title="Missing DMARC Record (Domain Impersonation Risk)",
                severity=RiskSeverity.MEDIUM,
                endpoint=f"dns://{dmarc_domain}",
                description=f"Domain {domain} does not have a DMARC policy. Mail servers cannot verify genuine senders or report unauthorized spoofing.",
                evidence="No TXT record found at _dmarc." + domain,
                remediation="Deploy a DMARC policy TXT record at _dmarc."
                + domain
                + " (e.g. 'v=DMARC1; p=quarantine; rua=mailto:dmarc@"
                + domain
                + "').",
                owasp_tag="A05:2021-Security Misconfiguration",
                cwe_id="CWE-345",
            )
        )
    elif audit.dmarc_policy == "none":
        audit.issues.append("DMARC policy set to 'p=none' (monitoring only, no enforcement)")
        findings.append(
            WebFinding(
                category="Email Authentication",
                title="Weak DMARC Policy (p=none)",
                severity=RiskSeverity.LOW,
                endpoint=f"dns://{dmarc_domain}",
                description=f"DMARC policy for {domain} is 'p=none', which logs reports but does not block spoofed emails from reaching inboxes.",
                evidence=f"DMARC: {audit.dmarc_record}",
                remediation="Transition DMARC policy from 'p=none' to 'p=quarantine' or 'p=reject'.",
                owasp_tag="A05:2021-Security Misconfiguration",
                cwe_id="CWE-345",
            )
        )

    return audit, findings
