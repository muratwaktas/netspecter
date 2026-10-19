"""
NetSpecter Asynchronous High-Performance UDP Port & Service Scanner.
Discovers and fingerprints UDP perimeter services (DNS, NTP, SNMP, NetBIOS, SSDP,
Memcached, OpenVPN, IKE/IPsec, and mDNS) using asynchronous datagram sockets.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from typing import Any

from netspecter.core.models import (
    HostFinding,
    PortFinding,
    PortStatus,
    RiskSeverity,
    ServiceInfo,
    WebFinding,
)

logger = logging.getLogger("netspecter.scanner.udp")

# Common enterprise UDP ports and their tailored probe payloads
UDP_PROBES: dict[int, dict[str, Any]] = {
    53: {
        "service": "dns",
        "description": "Domain Name System (DNS)",
        # Standard DNS query for root '.' (A record)
        "payload": b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01",
    },
    123: {
        "service": "ntp",
        "description": "Network Time Protocol (NTP)",
        # Mode 3 (Client) request, version 4
        "payload": b"\x23" + b"\x00" * 47,
    },
    137: {
        "service": "netbios-ns",
        "description": "NetBIOS Name Service",
        # Node Status Request for wildcard '*'
        "payload": b"\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01",
    },
    161: {
        "service": "snmp",
        "description": "Simple Network Management Protocol (SNMP)",
        # SNMPv1 GetRequest for sysDescr.0 (1.3.6.1.2.1.1.1.0) with community 'public'
        "payload": b"\x30\x26\x02\x01\x00\x04\x06public\xa0\x19\x02\x04\x12\x34\x56\x78\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00",
    },
    500: {
        "service": "isakmp",
        "description": "IPsec IKE / ISAKMP VPN Gateway",
        # ISAKMP header proposing Security Association (SA)
        "payload": (
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x01\x10\x02\x00\x00\x00\x00\x00\x00\x00\x00\x28\x00\x00\x00\x0c"
            b"\x00\x00\x00\x01\x00\x00\x00\x01"
        ),
    },
    1194: {
        "service": "openvpn",
        "description": "OpenVPN Access Server",
        # OpenVPN HARD_RESET_CLIENT_V2 packet
        "payload": b"\x38\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    },
    1900: {
        "service": "ssdp",
        "description": "Simple Service Discovery Protocol (SSDP / UPnP)",
        # M-SEARCH discover request
        "payload": (
            b"M-SEARCH * HTTP/1.1\r\n"
            b"HOST: 239.255.255.250:1900\r\n"
            b'MAN: "ssdp:discover"\r\n'
            b"MX: 2\r\n"
            b"ST: ssdp:all\r\n\r\n"
        ),
    },
    5353: {
        "service": "mdns",
        "description": "Multicast DNS (Bonjour / Avahi)",
        # PTR query for _services._dns-sd._udp.local
        "payload": b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01",
    },
    11211: {
        "service": "memcached",
        "description": "Memcached UDP Amplification Vector",
        # Memcached UDP request header (8 bytes) + 'stats\r\n'
        "payload": b"\x00\x00\x00\x00\x00\x01\x00\x00stats\r\n",
    },
}

TOP_UDP_PORTS = list(UDP_PROBES.keys())


class _UDPClientProtocol(asyncio.DatagramProtocol):
    """Internal protocol class for asynchronous datagram I/O."""

    def __init__(self, message: bytes, on_response: asyncio.Future[bytes]) -> None:
        self.message = message
        self.on_response = on_response
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        if isinstance(transport, asyncio.DatagramTransport):
            self.transport = transport
            self.transport.sendto(self.message)

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self.on_response.done():
            self.on_response.set_result(data)
        if self.transport:
            self.transport.close()

    def error_received(self, exc: Exception) -> None:
        if not self.on_response.done():
            self.on_response.set_exception(exc)

    def connection_lost(self, exc: Exception | None) -> None:
        if not self.on_response.done():
            self.on_response.cancel()


def parse_udp_response(port: int, raw_data: bytes) -> tuple[ServiceInfo, list[WebFinding]]:
    """
    Parses binary/text datagram responses and extracts service version and security findings.
    """
    srv = ServiceInfo(name=UDP_PROBES.get(port, {}).get("service", f"udp-{port}"))
    findings: list[WebFinding] = []

    if port == 53:  # DNS
        srv.name = "dns"
        srv.product = "Domain Name Server"
        if len(raw_data) >= 12:
            flags = int.from_bytes(raw_data[2:4], byteorder="big")
            # If recursion available flag (bit 7) is set, open resolver risk
            ra = bool(flags & 0x0080)
            if ra:
                findings.append(
                    WebFinding(
                        id=f"udp-dns-recursion-{port}",
                        title="Open DNS Resolver (UDP Recursion Allowed)",
                        severity=RiskSeverity.MEDIUM,
                        description="DNS server responds to recursive queries from external hosts, posing a DDoS amplification risk.",
                        endpoint=f":{port}/udp",
                    )
                )

    elif port == 123:  # NTP
        srv.name = "ntp"
        srv.product = "Network Time Protocol Daemon"
        if len(raw_data) >= 48:
            stratum = raw_data[1]
            precision = raw_data[3]
            srv.metadata["stratum"] = stratum
            srv.metadata["precision"] = precision
            # Check monlist reflection risk
            findings.append(
                WebFinding(
                    id=f"udp-ntp-exposed-{port}",
                    title="Exposed NTP Service (UDP/123)",
                    severity=RiskSeverity.LOW,
                    description=f"NTP daemon active on stratum {stratum}. Verify monlist query disablement to prevent DDoS amplification.",
                    endpoint=f":{port}/udp",
                )
            )

    elif port == 137:  # NetBIOS Name Service
        srv.name = "netbios-ns"
        srv.product = "Microsoft Windows NetBIOS Name Service"
        if len(raw_data) >= 56:
            # Extract names from node status
            num_names = raw_data[56] if len(raw_data) > 56 else 0
            srv.metadata["num_netbios_names"] = num_names
            findings.append(
                WebFinding(
                    id=f"udp-netbios-exposed-{port}",
                    title="Exposed NetBIOS Name Service (UDP/137)",
                    severity=RiskSeverity.MEDIUM,
                    description="Windows NetBIOS service publicly accessible, allowing unauthenticated domain and hostname reconnaissance.",
                    endpoint=f":{port}/udp",
                )
            )

    elif port == 161:  # SNMP
        srv.name = "snmp"
        srv.product = "SNMP Agent"
        # Look for printable strings in SNMP response
        printable = "".join(chr(b) for b in raw_data if 32 <= b <= 126)
        if printable:
            srv.banner = printable[:120]
            srv.metadata["sysDescr"] = printable
        findings.append(
            WebFinding(
                id=f"udp-snmp-public-{port}",
                title="SNMP Agent Responding with Default Community 'public'",
                severity=RiskSeverity.HIGH,
                description="SNMP daemon allows unauthorized read access via default 'public' community string, leaking system architecture.",
                endpoint=f":{port}/udp",
            )
        )

    elif port == 1900:  # SSDP
        srv.name = "ssdp"
        srv.product = "UPnP / SSDP Service"
        text = raw_data.decode("utf-8", errors="ignore")
        srv.banner = text.split("\r\n")[0]
        findings.append(
            WebFinding(
                id=f"udp-ssdp-reflection-{port}",
                title="Exposed UPnP / SSDP Discovery Endpoint (UDP/1900)",
                severity=RiskSeverity.MEDIUM,
                description="SSDP endpoint accessible from public network, vulnerable to UPnP device enumeration and DDoS reflection.",
                endpoint=f":{port}/udp",
            )
        )

    elif port == 11211:  # Memcached
        srv.name = "memcached"
        srv.product = "Memcached Cache Server"
        text = raw_data.decode("utf-8", errors="ignore")
        srv.banner = text[:100]
        findings.append(
            WebFinding(
                id=f"udp-memcached-amplification-{port}",
                title="Critical Memcached UDP Amplification Vector (CVE-2018-1000115)",
                severity=RiskSeverity.CRITICAL,
                description="Memcached server responds to UDP queries without authentication with factor >10,000x amplification ratio.",
                endpoint=f":{port}/udp",
            )
        )

    elif port in (500, 1194):
        srv.name = "vpn"
        srv.product = "IPsec / OpenVPN Gateway"

    return srv, findings


async def scan_single_udp_port(
    ip: str,
    port: int,
    timeout: float = 2.0,
) -> tuple[PortFinding | None, list[WebFinding]]:
    """
    Sends a tailored protocol probe to a single UDP port.
    Returns (PortFinding, list[WebFinding]) if response is received, otherwise (None, []).
    """
    probe_meta = UDP_PROBES.get(port)
    payload = probe_meta["payload"] if probe_meta else b"\x00" * 4

    loop = asyncio.get_running_loop()
    on_response: asyncio.Future[bytes] = loop.create_future()
    start_time = time.perf_counter()

    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UDPClientProtocol(payload, on_response),
            remote_addr=(ip, port),
        )

        try:
            raw_data = await asyncio.wait_for(on_response, timeout=timeout)
            elapsed_ms = (time.perf_counter() - start_time) * 1000

            srv, findings = parse_udp_response(port, raw_data)

            port_finding = PortFinding(
                port=port,
                protocol="udp",
                status=PortStatus.OPEN,
                service=srv,
                response_time_ms=round(elapsed_ms, 2),
            )
            return port_finding, findings

        except TimeoutError:
            return None, []
        finally:
            transport.close()

    except OSError:
        return None, []


async def scan_host_udp_ports(
    ip: str,
    ports: list[int] | None = None,
    timeout: float = 2.0,
    concurrency: int = 20,
    progress_callback: Callable[[int, int], None] | None = None,
) -> tuple[HostFinding, list[WebFinding]]:
    """
    Scans candidate UDP ports against a target IP with concurrency control.
    """
    target_ports = sorted(set(ports if ports is not None else TOP_UDP_PORTS))
    host = HostFinding(ip=ip, is_up=True)
    all_findings: list[WebFinding] = []
    sem = asyncio.Semaphore(concurrency)
    completed = 0
    total = len(target_ports)

    async def _worker(p: int) -> None:
        nonlocal completed
        async with sem:
            port_finding, findings = await scan_single_udp_port(ip, p, timeout=timeout)
            completed += 1
            if progress_callback:
                progress_callback(completed, total)

            if port_finding:
                host.ports.append(port_finding)
                all_findings.extend(findings)

    tasks = [_worker(p) for p in target_ports]
    await asyncio.gather(*tasks)

    # Sort ports in ascending order
    host.ports.sort(key=lambda x: x.port)
    return host, all_findings
