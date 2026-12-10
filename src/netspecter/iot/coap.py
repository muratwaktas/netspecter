"""
NetSpecter CoAP (Constrained Application Protocol) IoT Security Auditor.
Probes UDP Port 5683 for unauthenticated resource discovery (/.well-known/core),
exposed sensor endpoints, and actuator manipulation capabilities.
"""

from __future__ import annotations

import asyncio
import logging
import re

from netspecter.core.models import RiskSeverity
from netspecter.iot.models import (
    CoapDeviceInfo,
    IotDeviceType,
    IotFinding,
    IotProtocol,
)

logger = logging.getLogger(__name__)


class CoapAuditor:
    """Audit CoAP IoT nodes for unauthenticated endpoint discovery and control."""

    DEFAULT_PORT = 5683

    def __init__(self, timeout: float = 3.0) -> None:
        self.timeout = timeout

    @staticmethod
    def build_discovery_packet(msg_id: int = 0x1234) -> bytes:
        """
        Build CoAP Confirmable (CON) GET request to /.well-known/core (RFC 7252 / RFC 6690).
        """
        # Header (4 bytes): Ver=1 (01), Type=CON (00), TokenLen=0 -> 0x40. Code=GET (0x01). MsgID (2 bytes).
        header = bytes([0x40, 0x01, (msg_id >> 8) & 0xFF, msg_id & 0xFF])
        # Options:
        # Option 11 (Uri-Path): Delta=11, Len=11 -> 0xBB + ".well-known"
        opt1 = bytes([0xBB]) + b".well-known"
        # Option 11 (Uri-Path, second segment): Delta=0, Len=4 -> 0x04 + "core"
        opt2 = bytes([0x04]) + b"core"
        return header + opt1 + opt2

    @classmethod
    def parse_link_format(cls, payload: str) -> list[str]:
        """
        Extract resource paths from CoRE Link-Format string (RFC 6690).
        Example: </sensors/temp>;rt="temperature",</actuator/relay>
        """
        return re.findall(r"<([^>]+)>", payload)

    async def probe(
        self, host: str, port: int = DEFAULT_PORT
    ) -> tuple[CoapDeviceInfo | None, list[IotFinding]]:
        """Probe CoAP server with resource discovery request."""
        findings: list[IotFinding] = []
        packet = self.build_discovery_packet()

        loop = asyncio.get_running_loop()

        class CoapProtocol(asyncio.DatagramProtocol):
            def __init__(self) -> None:
                self.received_data: bytes | None = None
                self.transport: asyncio.DatagramTransport | None = None

            def connection_made(self, transport: asyncio.BaseTransport) -> None:
                if isinstance(transport, asyncio.DatagramTransport):
                    self.transport = transport
                    transport.sendto(packet)

            def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
                self.received_data = data

        transport, protocol = None, None
        try:
            transport, protocol = await loop.create_datagram_endpoint(
                lambda: CoapProtocol(), remote_addr=(host, port)
            )
            await asyncio.sleep(self.timeout)
        except Exception as exc:
            logger.debug("CoAP probe failed for %s:%d: %s", host, port, exc)
            return None, findings
        finally:
            if transport:
                transport.close()

        if protocol and protocol.received_data:
            raw = protocol.received_data
            # CoAP response code is byte 1 (e.g. 0x45 for 2.05 Content)
            # Find payload marker (0xFF)
            payload_str = ""
            if b"\xff" in raw:
                parts = raw.split(b"\xff", 1)
                if len(parts) > 1:
                    payload_str = parts[1].decode("utf-8", errors="ignore").strip()

            resources = self.parse_link_format(payload_str) if payload_str else []
            actuators = [
                r
                for r in resources
                if any(
                    w in r.lower()
                    for w in (
                        "actuator",
                        "switch",
                        "relay",
                        "valve",
                        "lock",
                        "control",
                        "set",
                        "write",
                    )
                )
            ]

            device_info = CoapDeviceInfo(
                port=port,
                is_dtls=False,
                discovered_resources=resources,
                exposed_actuators=actuators,
                sample_responses={"/.well-known/core": payload_str[:200]},
            )

            res_summary = ", ".join(resources[:5]) if resources else "No enumerated links"
            has_actuators = len(actuators) > 0

            findings.append(
                IotFinding(
                    target=host,
                    port=port,
                    protocol=IotProtocol.COAP,
                    device_type=IotDeviceType.SMART_SENSOR,
                    severity=RiskSeverity.HIGH if has_actuators else RiskSeverity.MEDIUM,
                    title=f"CoAP IoT Node Permitting Unauthenticated Discovery & Access ({len(resources)} Resources)",
                    description=(
                        f"The CoAP server on {host}:{port} responded to unauthenticated /.well-known/core resource discovery. "
                        f"Discovered {len(resources)} endpoints: [{res_summary}]. "
                        + (
                            f"CRITICAL: Found exposed actuator control endpoints: {actuators}."
                            if has_actuators
                            else ""
                        )
                    ),
                    impact=(
                        "Arbitrary state inspection, sensor reading theft, and potential unauthorized actuation "
                        "of physical micro-controllers, relays, or switches."
                    ),
                    remediation=(
                        "Enable Datagram Transport Layer Security (DTLS) on port 5684 with Pre-Shared Key (PSK) or PKI certificates. "
                        "Require CoAP OSCORE (Object Security for Constrained RESTful Environments / RFC 8613) for end-to-end security."
                    ),
                    evidence={
                        "port": port,
                        "resources_count": len(resources),
                        "resources": resources[:15],
                        "actuators": actuators,
                        "raw_payload_preview": payload_str[:150],
                    },
                )
            )

            return device_info, findings

        return None, findings
