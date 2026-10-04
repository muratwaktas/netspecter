"""
NetSpecter Local Network ARP Discovery.
Performs layer-2 ARP resolution to detect active devices, retrieve MAC addresses,
and identify hardware vendors. Includes graceful fallback to system ARP table.
"""

from __future__ import annotations

import asyncio
import re
import subprocess

from netspecter.core.models import HostFinding
from netspecter.discovery.vendor import lookup_mac_vendor


def get_system_arp_table() -> dict[str, str]:
    """
    Parses OS system ARP cache (Windows: `arp -a`, Linux: `ip neigh` or `arp -an`).
    Returns mapping of IP -> MAC address.
    """
    arp_map: dict[str, str] = {}
    try:
        output = subprocess.check_output(["arp", "-a"], text=True, stderr=subprocess.DEVNULL)
        # Windows / Linux standard pattern: IP address ... MAC address
        pattern = re.compile(
            r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+([0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})"
        )
        for match in pattern.finditer(output):
            ip, mac = match.groups()
            cleaned_mac = mac.replace("-", ":").upper()
            # Skip broadcast and multicast MACs
            if cleaned_mac not in ("FF:FF:FF:FF:FF:FF", "01:00:5E:00:00:00"):
                arp_map[ip] = cleaned_mac
    except Exception:
        pass

    return arp_map


async def arp_discover_subnet(cidr: str, timeout: float = 2.0) -> list[HostFinding]:
    """
    Scans a local subnet using ARP requests via Scapy.
    Falls back to system ARP cache inspection if Scapy does not have raw socket rights.
    """
    hosts: list[HostFinding] = []
    scapy_success = False

    try:
        from scapy.layers.l2 import ARP, Ether
        from scapy.sendrecv import srp

        loop = asyncio.get_running_loop()

        def _scapy_arp_scan():
            arp_req = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr)
            answered, _ = srp(arp_req, timeout=timeout, verbose=0)
            results = []
            for _, rcv in answered:
                results.append((rcv.psrc, rcv.hwsrc))
            return results

        scapy_results = await loop.run_in_executor(None, _scapy_arp_scan)
        for ip, mac in scapy_results:
            mac_clean = mac.upper()
            vendor = lookup_mac_vendor(mac_clean)
            hosts.append(
                HostFinding(
                    ip=ip,
                    mac_address=mac_clean,
                    vendor=vendor,
                    is_up=True,
                )
            )
        scapy_success = True
    except Exception:
        scapy_success = False

    # If Scapy could not run (e.g. unprivileged user or missing Npcap driver), use system ARP cache
    if not scapy_success or len(hosts) == 0:
        arp_cache = get_system_arp_table()
        for ip, mac in arp_cache.items():
            vendor = lookup_mac_vendor(mac)
            hosts.append(
                HostFinding(
                    ip=ip,
                    mac_address=mac,
                    vendor=vendor,
                    is_up=True,
                )
            )

    return hosts
