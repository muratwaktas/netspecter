"""
NetSpecter Common Platform Enumeration (CPE 2.3) Synthesizer.
Transforms identified service software products and version strings into
standardized NIST CPE 2.3 identifiers for vulnerability and CVE matching.
"""

from __future__ import annotations

import re

# Well-known mapping of product substrings to (vendor, product_cpe_name)
KNOWN_CPE_ENTRIES: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"(?i)openssh"), "openbsd", "openssh"),
    (re.compile(r"(?i)dropbear"), "dropbear_ssh_project", "dropbear_ssh"),
    (re.compile(r"(?i)nginx"), "f5", "nginx"),
    (re.compile(r"(?i)apache(?:\s+httpd|\s+http\s+server)?"), "apache", "http_server"),
    (re.compile(r"(?i)microsoft-iis"), "microsoft", "internet_information_services"),
    (re.compile(r"(?i)caddy"), "caddyserver", "caddy"),
    (re.compile(r"(?i)lighttpd"), "lighttpd", "lighttpd"),
    (re.compile(r"(?i)tomcat"), "apache", "tomcat"),
    (re.compile(r"(?i)mariadb"), "mariadb", "mariadb"),
    (re.compile(r"(?i)mysql"), "oracle", "mysql"),
    (re.compile(r"(?i)postgres(?:ql)?"), "postgresql", "postgresql"),
    (re.compile(r"(?i)redis"), "redis", "redis"),
    (re.compile(r"(?i)mongodb"), "mongodb", "mongodb"),
    (re.compile(r"(?i)vsftpd"), "beasts", "vsftpd"),
    (re.compile(r"(?i)proftpd"), "proftpd", "proftpd"),
    (re.compile(r"(?i)pure-ftpd"), "pureftpd", "pure-ftpd"),
    (re.compile(r"(?i)filezilla"), "filezilla-project", "filezilla_server"),
    (re.compile(r"(?i)postfix"), "postfix", "postfix"),
    (re.compile(r"(?i)exim"), "exim", "exim"),
    (re.compile(r"(?i)sendmail"), "sendmail", "sendmail"),
    (re.compile(r"(?i)samba"), "samba", "samba"),
    (re.compile(r"(?i)docker"), "docker", "docker"),
    (re.compile(r"(?i)elasticsearch"), "elastic", "elasticsearch"),
    (re.compile(r"(?i)memcached"), "memcached", "memcached"),
    (re.compile(r"(?i)bind"), "isc", "bind"),
    (re.compile(r"(?i)rabbitmq"), "vmware", "rabbitmq"),
]


def generate_cpe_23(product: str | None, version: str | None) -> str | None:
    """
    Constructs a standard CPE 2.3 URI for an identified service product and version.
    Example: 'cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*'
    """
    if not product:
        return None

    clean_version = version.strip() if version else "*"
    # Sanitize version string for CPE format
    clean_version = re.sub(r"[^\w\.\-\+]", "_", clean_version) if clean_version != "*" else "*"

    for pattern, vendor, prod_name in KNOWN_CPE_ENTRIES:
        if pattern.search(product):
            return f"cpe:2.3:a:{vendor}:{prod_name}:{clean_version}:*:*:*:*:*:*:*"

    # Generic fallback
    vendor = re.sub(r"[^\w]", "_", product.lower().split()[0])
    prod = re.sub(r"[^\w]", "_", product.lower())
    return f"cpe:2.3:a:{vendor}:{prod}:{clean_version}:*:*:*:*:*:*:*"
