"""
NetSpecter Known Port and Service Signatures.
Provides mappings for standard services and protocol definitions.
"""

from __future__ import annotations

# Port to default common service name
WELL_KNOWN_PORTS: dict[int, tuple[str, bool]] = {
    # (service_name, is_tls_default)
    21: ("FTP", False),
    22: ("SSH", False),
    23: ("Telnet", False),
    25: ("SMTP", False),
    53: ("DNS", False),
    80: ("HTTP", False),
    88: ("Kerberos", False),
    110: ("POP3", False),
    123: ("NTP", False),
    135: ("MSRPC", False),
    139: ("NetBIOS-SSN", False),
    143: ("IMAP", False),
    389: ("LDAP", False),
    443: ("HTTPS", True),
    445: ("SMB", False),
    465: ("SMTPS", True),
    587: ("SMTP-Submission", False),
    636: ("LDAPS", True),
    993: ("IMAPS", True),
    995: ("POP3S", True),
    1433: ("MSSQL", False),
    1521: ("Oracle-DB", False),
    2049: ("NFS", False),
    2082: ("cPanel", False),
    2083: ("cPanel-SSL", True),
    2181: ("ZooKeeper", False),
    2222: ("SSH-Alt", False),
    2375: ("Docker-REST", False),
    2376: ("Docker-REST-SSL", True),
    3000: ("Node/React Dev Server", False),
    3306: ("MySQL", False),
    3389: ("RDP", False),
    5000: ("Flask/Upnp", False),
    5432: ("PostgreSQL", False),
    5672: ("RabbitMQ", False),
    5900: ("VNC", False),
    6379: ("Redis", False),
    8000: ("HTTP-Alt", False),
    8080: ("HTTP-Proxy/Tomcat", False),
    8443: ("HTTPS-Alt", True),
    8888: ("Jupyter/HTTP-Alt", False),
    9000: ("PHP-FPM/SonarQube", False),
    9090: ("Prometheus", False),
    9200: ("Elasticsearch", False),
    11211: ("Memcached", False),
    27017: ("MongoDB", False),
}


def get_default_service(port: int) -> tuple[str, bool]:
    """Returns (service_name, is_tls) for a given port."""
    return WELL_KNOWN_PORTS.get(port, ("unknown", False))
