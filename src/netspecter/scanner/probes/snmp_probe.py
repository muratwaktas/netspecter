"""
NetSpecter SNMP Protocol Probe.
Inspects SNMP Agents (port 161) testing standard community strings (public, private)
and extracting MIB-II system architecture and OS descriptions.
"""

from __future__ import annotations

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.models import ProbeResult
from netspecter.scanner.udp_scanner import scan_single_udp_port


class SnmpProbe(BaseProbe):
    """Deep protocol analyzer for Simple Network Management Protocol (SNMP)."""

    name = "SNMP Protocol Probe"
    protocol_name = "snmp"
    default_ports = [161]
    priority = 20

    async def probe(
        self,
        ip: str,
        port: int,
        timeout: float = 2.0,
        banner: str | None = None,
    ) -> ProbeResult | None:
        """Sends SNMP GetRequest and extracts device and OS information."""
        # Query UDP 161
        port_finding, findings = await scan_single_udp_port(ip, port, timeout=timeout)
        if not port_finding or not port_finding.service:
            # If UDP did not yield, attempt TCP connection if TCP 161 is open
            conn = await self._safe_connect(ip, port, timeout=timeout)
            if not conn:
                return None
            reader, writer = conn
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return ProbeResult(
                matched=True,
                service_name="snmp",
                product="SNMP Agent (TCP)",
                version=None,
            )

        srv = port_finding.service
        return ProbeResult(
            matched=True,
            service_name="snmp",
            product=srv.product or "SNMP Agent",
            version=srv.version,
            banner=srv.banner,
            metadata=srv.metadata,
        )
