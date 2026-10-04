"""
NetSpecter OS Fingerprinting Heuristics.
Infers target operating systems using TCP/IP stack characteristics such as
Initial TTL (Time to Live) values and open port profiles.
"""

from __future__ import annotations


def guess_os_by_ttl(ttl: int) -> str:
    """
    Estimates the host OS based on the received IP TTL value:
    - Linux / Android / macOS / FreeBSD: typically initial TTL 64
    - Windows: typically initial TTL 128
    - Network Infrastructure (Cisco, routers): typically initial TTL 255
    """
    if ttl <= 64:
        hops = 64 - ttl
        return f"Linux / Unix / macOS (approx. {hops} network hops away)"
    elif ttl <= 128:
        hops = 128 - ttl
        return f"Microsoft Windows (approx. {hops} network hops away)"
    elif ttl <= 255:
        hops = 255 - ttl
        return f"Network Equipment / Cisco / Solaris (approx. {hops} network hops away)"
    return "Unknown OS"


def guess_os_by_ports(open_ports: list[int]) -> str | None:
    """
    Infers OS based on signature port combinations:
    - Windows: 135, 139, 445, 3389
    - Linux: 22, 111, 2049, no SMB
    """
    port_set = set(open_ports)
    if {135, 445}.issubset(port_set) or 3389 in port_set:
        return "Microsoft Windows Server/Workstation"
    if 22 in port_set and not ({135, 445}.intersection(port_set)):
        return "Linux / Unix Server"
    return None
