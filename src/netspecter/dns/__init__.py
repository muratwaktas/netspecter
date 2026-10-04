"""
NetSpecter DNS Intelligence & Reconnaissance Package.
"""

from netspecter.dns.crtsh import query_crtsh_subdomains
from netspecter.dns.engine import audit_dns_target, normalize_domain
from netspecter.dns.records import audit_email_security, query_dns_records
from netspecter.dns.takeover import audit_subdomain_takeover
from netspecter.dns.zone_transfer import audit_dns_zone_transfer

__all__ = [
    "audit_dns_target",
    "audit_dns_zone_transfer",
    "audit_email_security",
    "audit_subdomain_takeover",
    "normalize_domain",
    "query_crtsh_subdomains",
    "query_dns_records",
]
