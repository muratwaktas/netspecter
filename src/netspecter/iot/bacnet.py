"""
NetSpecter BACnet/IP Building Automation & HVAC Security Auditor.
Probes Port 47808 (UDP) for unauthenticated Smart Building controllers,
HVAC systems, lighting controllers, and physical access infrastructure.
"""

from __future__ import annotations

import asyncio
import logging
import struct

from netspecter.core.models import RiskSeverity
from netspecter.iot.models import (
    BacnetDeviceInfo,
    IotDeviceType,
    IotFinding,
    IotProtocol,
)

logger = logging.getLogger(__name__)

# Common BACnet Vendor ID mapping (ANSI/ASHRAE Standard 135)
BACNET_VENDORS = {
    1: "NexSys",
    2: "Carrier Corporation",
    5: "Trane",
    7: "Johnson Controls, Inc.",
    15: "Siemens Industry, Inc.",
    24: "Honeywell International",
    36: "Schneider Electric",
    42: "Automated Logic Corporation",
    64: "Delta Controls",
    124: "Distech Controls",
    142: "Daikin Applied",
    188: "Alerton / Honeywell",
    245: "Reliable Controls Corporation",
    399: "Mitsubishi Electric",
}


class BacnetAuditor:
    """Audit BACnet/IP building automation and physical infrastructure controllers."""

    DEFAULT_PORT = 47808  # 0xBAC0

    def __init__(self, timeout: float = 3.0) -> None:
        self.timeout = timeout

    @staticmethod
    def build_whois_packet() -> bytes:
        """
        Build standard BACnet/IP Who-Is broadcast/unicast packet.
        BVLC (4 bytes) + NPDU (2 bytes) + APDU (2 bytes).
        """
        # BVLC Type: 0x81 (BACnet/IP), Func: 0x0A (Original-Unicast-NPDU), Length: 12
        bvlc = bytes([0x81, 0x0A, 0x00, 0x0C])
        # NPDU: Version: 0x01, Control: 0x20 (Dest Specifier present), DNET: 0xFFFF (broadcast), DLEN: 0, HopCount: 0xFF
        npdu = bytes([0x01, 0x20, 0xFF, 0xFF, 0x00, 0xFF])
        # APDU: Unconfirmed Request (0x10), Service Choice: 0x08 (Who-Is)
        apdu = bytes([0x10, 0x08])
        return bvlc + npdu + apdu

    @classmethod
    def parse_iam_response(cls, data: bytes) -> BacnetDeviceInfo:
        """
        Parse BACnet I-Am response packet to extract Device Instance and Vendor ID.
        """
        info = BacnetDeviceInfo()
        if len(data) < 14 or data[0] != 0x81:
            return info

        try:
            # Skip BVLC header (typically 4 bytes)
            offset = 4
            if offset >= len(data):
                return info

            # Skip NPDU: Check control byte
            _npdu_ver = data[offset]
            npdu_ctrl = data[offset + 1]
            offset += 2

            # If DNET is present (bit 5)
            if npdu_ctrl & 0x20:
                offset += 4  # DNET (2), DLEN (1), HopCount (1)
            # If SNET is present (bit 3)
            if npdu_ctrl & 0x08:
                offset += 3  # SNET (2), SLEN (1)

            if offset >= len(data):
                return info

            # APDU: Unconfirmed Request (0x10), Service Choice: 0x00 (I-Am)
            _apdu_type = data[offset]
            service_choice = data[offset + 1] if offset + 1 < len(data) else None
            offset += 2

            if service_choice == 0x00 and offset < len(data):
                # Tag 0: ObjectIdentifier (Device, Instance Number)
                _tag0 = data[offset]
                offset += 1
                if offset + 4 <= len(data):
                    obj_id = struct.unpack(">I", data[offset : offset + 4])[0]
                    # Lower 22 bits are device instance
                    device_instance = obj_id & 0x3FFFFF
                    info.device_instance_id = device_instance
                    offset += 4

                # Tag 1: Max APDU Length
                if offset + 2 <= len(data):
                    offset += 2

                # Tag 2: Segmentation Supported
                if offset + 1 <= len(data):
                    offset += 1

                # Tag 3: Vendor Identifier (Unsigned Int)
                if offset + 1 < len(data):
                    _tag3 = data[offset]
                    offset += 1
                    # Extract vendor id bytes
                    if offset + 2 <= len(data):
                        vendor_id = struct.unpack(">H", data[offset : offset + 2])[0]
                        info.vendor_id = vendor_id
                        info.vendor_name = BACNET_VENDORS.get(vendor_id, f"Vendor ID #{vendor_id}")
        except Exception as exc:
            logger.debug("Error decoding BACnet I-Am packet: %s", exc)

        return info

    async def probe(
        self, host: str, port: int = DEFAULT_PORT
    ) -> tuple[BacnetDeviceInfo | None, list[IotFinding]]:
        """Probe BACnet/IP controller with Who-Is unicast packet over UDP."""
        findings: list[IotFinding] = []
        packet = self.build_whois_packet()

        loop = asyncio.get_running_loop()

        class BacnetProtocol(asyncio.DatagramProtocol):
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
                lambda: BacnetProtocol(), remote_addr=(host, port)
            )
            await asyncio.sleep(self.timeout)
        except Exception as exc:
            logger.debug("BACnet probe failed for %s:%d: %s", host, port, exc)
            return None, findings
        finally:
            if transport:
                transport.close()

        if protocol and protocol.received_data:
            device_info = self.parse_iam_response(protocol.received_data)
            device_info.port = port
            device_info.unauthenticated_control_risk = True

            vendor_title = f" ({device_info.vendor_name})" if device_info.vendor_name else ""
            findings.append(
                IotFinding(
                    target=host,
                    port=port,
                    protocol=IotProtocol.BACNET_IP,
                    device_type=IotDeviceType.SMART_BUILDING_CONTROLLER,
                    severity=RiskSeverity.HIGH,
                    title=f"BACnet/IP Smart Building & HVAC Controller Exposed{vendor_title}",
                    description=(
                        f"The BACnet/IP service on UDP port {port} responded to unauthenticated Who-Is discovery queries. "
                        f"BACnet/IP historically lacks native cryptographic authorization, allowing unauthenticated attackers "
                        f"to reconfigure device objects, read temperature/air-handler sensors, override physical thermostat setpoints, "
                        f"or tamper with facility lighting and alarm zones."
                    ),
                    impact=(
                        "Physical facility disruption, environmental climate manipulation (overheating server rooms), "
                        "and potential physical entry tampering."
                    ),
                    remediation=(
                        "Implement BACnet Secure Connect (BACnet/SC - Addendum 135-2020bj) with TLS and X.509 mutual certificate authentication. "
                        "Segment building management networks into dedicated OT VLANs isolated from corporate IT and the Internet."
                    ),
                    evidence={
                        "port": port,
                        "device_instance": device_info.device_instance_id,
                        "vendor_id": device_info.vendor_id,
                        "vendor_name": device_info.vendor_name,
                        "raw_bytes_len": len(protocol.received_data),
                    },
                )
            )
            return device_info, findings

        return None, findings
