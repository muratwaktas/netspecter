"""
NetSpecter SSRF (Server-Side Request Forgery) Safe Validator & URL Normalizer.
Inspired by PayloadsAllTheThings SSRF evasion vectors and OWASP defensive standards.
Detects cloud metadata endpoints, IP obfuscations (hex, octal, dword, IPv6 mapped),
private/loopback ranges, and dangerous URI schemes.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

from netspecter.core.models import RiskSeverity, WebFinding

# Dangerous URL schemes that should never be fetched by standard web fetchers
DANGEROUS_SCHEMES = frozenset(
    {
        "file",
        "gopher",
        "dict",
        "ldap",
        "ldaps",
        "tftp",
        "jar",
        "netdoc",
        "php",
        "expect",
    }
)

# Known Cloud Metadata hostnames and IP addresses
CLOUD_METADATA_IPS = frozenset(
    {
        "169.254.169.254",  # AWS IMDSv1/v2, Azure, DigitalOcean, OpenStack
        "100.100.100.200",  # Alibaba Cloud
        "192.0.0.192",  # Oracle Cloud
        "fd00:ec2::254",  # AWS IPv6 IMDS
    }
)

CLOUD_METADATA_HOSTNAMES = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "metadata.nic",
        "kubernetes.default.svc",
        "kubernetes.default",
    }
)

# Public DNS rebinding services mapping to localhost or private IPs
DNS_REBINDING_DOMAINS_REGEX = re.compile(
    r"(?:^|\.)(?:nip\.io|sslip\.io|xip\.io|localtest\.me|vcap\.me|burpcollaborator\.net)$",
    re.IGNORECASE,
)


def parse_obfuscated_ipv4(host: str) -> str | None:
    """
    Attempts to decode obfuscated IPv4 representations (dword, hex, octal, mixed).
    Returns canonical dotted-decimal string if valid, otherwise None.
    """
    cleaned = host.strip().lower()

    # 1. Decimal / Dword IP (e.g. 2130706433 -> 127.0.0.1)
    if cleaned.isdigit():
        try:
            val = int(cleaned)
            if 0 <= val <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(val))
        except Exception:
            pass

    # 2. Hex single integer (e.g. 0x7f000001 -> 127.0.0.1)
    if cleaned.startswith("0x") and "." not in cleaned:
        try:
            val = int(cleaned, 16)
            if 0 <= val <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(val))
        except Exception:
            pass

    # 3. Dotted notation with octal, hex, or short parts (e.g. 0177.0.0.1, 0x7f.0.0.1, 127.1)
    parts = cleaned.split(".")
    if 1 <= len(parts) <= 4:
        parsed_parts: list[int] = []
        for p in parts:
            try:
                if p.startswith("0x"):
                    parsed_parts.append(int(p, 16))
                elif p.startswith("0") and len(p) > 1 and all(c in "01234567" for c in p):
                    parsed_parts.append(int(p, 8))
                elif p.isdigit():
                    parsed_parts.append(int(p, 10))
                else:
                    return None
            except Exception:
                return None

        # Reconstruct IP according to standard inet_aton rules
        try:
            if len(parsed_parts) == 4:
                if all(0 <= x <= 255 for x in parsed_parts):
                    return ".".join(str(x) for x in parsed_parts)
            elif len(parsed_parts) == 2:
                # 127.1 -> 127.0.0.1 (part 0 is byte 1, part 1 is 24-bit value)
                if 0 <= parsed_parts[0] <= 255 and 0 <= parsed_parts[1] <= 0xFFFFFF:
                    val = (parsed_parts[0] << 24) | parsed_parts[1]
                    return str(ipaddress.IPv4Address(val))
            elif len(parsed_parts) == 1:
                if 0 <= parsed_parts[0] <= 0xFFFFFFFF:
                    return str(ipaddress.IPv4Address(parsed_parts[0]))
        except Exception:
            pass

    return None


def is_ip_private_or_reserved(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> tuple[bool, str]:
    """
    Evaluates whether an IP address belongs to loopback, private RFC1918, link-local,
    multicast, or cloud metadata ranges.
    """
    ip_str = str(ip_obj)
    if ip_str in CLOUD_METADATA_IPS:
        return True, f"Cloud Instance Metadata IP ({ip_str})"
    if ip_obj.is_loopback:
        return True, "Loopback address (127.0.0.0/8 or ::1)"
    if ip_obj.is_private:
        return True, "Private RFC1918 / Unique Local address"
    if ip_obj.is_link_local:
        return True, "Link-Local address (169.254.0.0/16 or fe80::/10)"
    if ip_obj.is_multicast:
        return True, "Multicast address"
    if ip_obj.is_reserved:
        return True, "IETF Reserved address"
    if ip_obj.is_unspecified:
        return True, "Unspecified 0.0.0.0 address"

    return False, ""


def check_ssrf_safety(
    target_url: str,
    resolve_dns: bool = False,
) -> tuple[bool, str, RiskSeverity | None]:
    """
    Validates a URL against SSRF and Cloud Metadata exfiltration risks.
    Returns: (is_safe, reason, severity_if_unsafe)
    """
    try:
        parsed = urlparse(target_url.strip())
    except Exception as e:
        return False, f"Malformed URL: {e}", RiskSeverity.MEDIUM

    scheme = (parsed.scheme or "").lower()
    if not scheme:
        return False, "Missing URL scheme", RiskSeverity.LOW

    # 1. Scheme Check
    if scheme in DANGEROUS_SCHEMES:
        return (
            False,
            f"Dangerous URI scheme '{scheme}://' can access local filesystem or internal protocols.",
            RiskSeverity.CRITICAL,
        )

    if scheme not in ("http", "https"):
        return False, f"Unsupported/untrusted protocol scheme '{scheme}'", RiskSeverity.MEDIUM

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return False, "URL contains no destination host", RiskSeverity.LOW

    # 2. Known Cloud Metadata Hostnames
    if hostname in CLOUD_METADATA_HOSTNAMES or any(
        hostname.endswith(f".{m}") for m in CLOUD_METADATA_HOSTNAMES
    ):
        return (
            False,
            f"Target host '{hostname}' references internal cloud metadata infrastructure.",
            RiskSeverity.CRITICAL,
        )

    # 3. DNS Rebinding Wildcard Domains
    if DNS_REBINDING_DOMAINS_REGEX.search(hostname):
        return (
            False,
            f"Target host '{hostname}' utilizes a public DNS rebinding service commonly exploited to bypass SSRF filters.",
            RiskSeverity.HIGH,
        )

    # 4. Check for direct IPv4 / IPv6 addresses or obfuscations
    canonical_ip = parse_obfuscated_ipv4(hostname)
    ip_to_test = canonical_ip or hostname

    try:
        # Strip brackets if IPv6
        clean_ip = ip_to_test.strip("[]")
        ip_obj = ipaddress.ip_address(clean_ip)
        is_blocked, block_reason = is_ip_private_or_reserved(ip_obj)
        if is_blocked:
            severity = (
                RiskSeverity.CRITICAL
                if "Metadata" in block_reason or "Loopback" in block_reason
                else RiskSeverity.HIGH
            )
            return False, f"Destination resolves to forbidden address: {block_reason}", severity
    except ValueError:
        # Not a raw IP literal
        pass

    # 5. Optional DNS Resolution Check (resolves domain to ensure no private IP resolution)
    if resolve_dns:
        try:
            addr_info = socket.getaddrinfo(hostname, None)
            for item in addr_info:
                sockaddr = item[4]
                resolved_ip_str = sockaddr[0]
                resolved_obj = ipaddress.ip_address(resolved_ip_str)
                is_blocked, block_reason = is_ip_private_or_reserved(resolved_obj)
                if is_blocked:
                    return (
                        False,
                        f"Hostname '{hostname}' resolves to private/reserved IP {resolved_ip_str} ({block_reason}).",
                        RiskSeverity.HIGH,
                    )
        except Exception:
            # If domain cannot be resolved, DNS error
            pass

    return True, "URL is safe from SSRF restrictions", None


def audit_ssrf_parameters(
    endpoint: str,
    params: dict[str, str],
) -> list[WebFinding]:
    """
    Audits query/form parameters to identify potential SSRF vulnerabilities
    where user input directs external network requests.
    """
    findings: list[WebFinding] = []
    ssrf_param_names = {
        "url",
        "target",
        "fetch",
        "dest",
        "redirect",
        "uri",
        "feed",
        "webhook",
        "callback",
        "proxy",
        "host",
        "api_url",
        "site",
        "link",
    }

    for param_name, param_val in params.items():
        if param_name.lower() in ssrf_param_names and param_val.startswith(("http://", "https://")):
            is_safe, reason, severity = check_ssrf_safety(param_val)
            if not is_safe and severity:
                findings.append(
                    WebFinding(
                        category="Server-Side Request Forgery (SSRF)",
                        title=f"Potential SSRF Vector Detected in '{param_name}' Parameter",
                        severity=severity,
                        endpoint=endpoint,
                        description=(
                            f"Parameter '{param_name}' contains value '{param_val}' which violates SSRF security boundaries: {reason}"
                        ),
                        evidence=f"Parameter: {param_name}={param_val} | Reason: {reason}",
                        remediation=(
                            "Implement strict server-side URL validation. Disallow requests to private IP ranges "
                            "(RFC 1918), loopback interfaces, and cloud metadata IPs (169.254.169.254). "
                            "Pin resolved IPs prior to HTTP connection establishment to prevent DNS rebinding."
                        ),
                        owasp_tag="A10:2021-Server-Side Request Forgery (SSRF)",
                        cwe_id="CWE-918",
                    )
                )

    return findings
