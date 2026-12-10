"""
NetSpecter Siemens S7 Industrial Controller Security Auditor.
Probes Port 102 (ISO-on-TCP / RFC 1006) for unauthenticated S7comm PLC communication,
module identification, and CPU control exposure.
"""

from __future__ import annotations

import asyncio
import logging
import struct

from netspecter.core.models import RiskSeverity
from netspecter.iot.models import (
    IotDeviceType,
    IotFinding,
    IotProtocol,
    S7DeviceInfo,
)

logger = logging.getLogger(__name__)


class S7commAuditor:
    """Audit Siemens S7-300, S7-400, S7-1200, and S7-1500 industrial PLCs."""

    DEFAULT_PORT = 102

    def __init__(self, timeout: float = 3.5) -> None:
        self.timeout = timeout

    @staticmethod
    def build_cotp_connection_request(rack: int = 0, slot: int = 2) -> bytes:
        """
        Build ISO-on-TCP (RFC 1006) + COTP Connection Request (CR).
        Destination TSAP: rack/slot (e.g., Rack 0, Slot 2 -> 0x0102).
        """
        # COTP CR packet (18 bytes payload)
        # Calling TSAP (0xC1 0x02 0x01 0x00), Called TSAP (0xC2 0x02 0x01, slot/rack), TPDU Size (0xC0 0x01 0x09)
        dst_tsap_byte = (rack << 5) | (slot & 0x1F)
        cotp = bytes(
            [
                0x11,  # COTP Length
                0xE0,  # PDU Type: CR (Connection Request)
                0x00,
                0x00,  # Destination Ref
                0x00,
                0x01,  # Source Ref
                0x00,  # Class / Option
                0xC1,
                0x02,
                0x01,
                0x00,  # Parameter: Calling TSAP
                0xC2,
                0x02,
                0x01,
                dst_tsap_byte,  # Parameter: Called TSAP (rack/slot)
                0xC0,
                0x01,
                0x09,  # Parameter: TPDU Size (512)
            ]
        )
        # TPKT Header (4 bytes): Version=3, Reserved=0, Length=4 + len(cotp)
        tpkt = struct.pack(">BBH", 0x03, 0x00, 4 + len(cotp))
        return tpkt + cotp

    @staticmethod
    def build_s7_setup_communication() -> bytes:
        """
        Build S7comm Setup Communication (Job 0x01, Function 0xF0).
        """
        # S7 Header (10 bytes) + Parameter (8 bytes) = 18 bytes
        s7_pdu = bytes(
            [
                0x32,  # Protocol ID (S7comm)
                0x01,  # Message Type: Job
                0x00,
                0x00,  # Reserved
                0x00,
                0x01,  # PDU Reference
                0x00,
                0x08,  # Parameter Length (8 bytes)
                0x00,
                0x00,  # Data Length (0 bytes)
                # Parameter: Setup Communication (0xF0)
                0xF0,  # Function: Setup Comm
                0x00,  # Reserved
                0x00,
                0x01,  # Max AMQ Calling
                0x00,
                0x01,  # Max AMQ Called
                0x01,
                0xE0,  # PDU Length (480)
            ]
        )
        # COTP DT (Data Transfer): Length=2, PDU Type=0xF0, EOT=0x80
        cotp_dt = bytes([0x02, 0xF0, 0x80])
        # TPKT
        tpkt = struct.pack(">BBH", 0x03, 0x00, 4 + len(cotp_dt) + len(s7_pdu))
        return tpkt + cotp_dt + s7_pdu

    @classmethod
    def parse_s7_response(cls, data: bytes) -> dict[str, str]:
        """Parse S7comm response bytes to extract system & module details."""
        info: dict[str, str] = {}
        if len(data) < 7:
            return info

        # Look for S7comm protocol ID (0x32)
        idx = data.find(b"\x32")
        if idx != -1 and idx + 10 <= len(data):
            msg_type = data[idx + 1]
            if msg_type in (0x02, 0x03):  # Ack_Data
                info["s7_connected"] = "true"
                # Search for printable ASCII strings (like 6ES7, CPU, Siemens)
                ascii_parts = []
                current_chunk = bytearray()
                for b in data[idx + 10 :]:
                    if 32 <= b <= 126:
                        current_chunk.append(b)
                    else:
                        if len(current_chunk) >= 4:
                            ascii_parts.append(current_chunk.decode("ascii", errors="ignore"))
                        current_chunk = bytearray()
                if len(current_chunk) >= 4:
                    ascii_parts.append(current_chunk.decode("ascii", errors="ignore"))

                for part in ascii_parts:
                    if "6ES7" in part or "CPU" in part:
                        info["module_type"] = part
                    elif "Siemens" in part or "SIMATIC" in part:
                        info["system_name"] = part

        return info

    async def probe(
        self, host: str, port: int = DEFAULT_PORT, rack: int = 0, slot: int = 2
    ) -> tuple[S7DeviceInfo | None, list[IotFinding]]:
        """Connect to ISO-on-TCP and probe Siemens S7comm controller."""
        device_info: S7DeviceInfo | None = None
        findings: list[IotFinding] = []

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=self.timeout
            )
        except Exception as exc:
            logger.debug("S7comm connection to %s:%d failed: %s", host, port, exc)
            return None, findings

        try:
            # 1. Send COTP Connection Request
            writer.write(self.build_cotp_connection_request(rack=rack, slot=slot))
            await writer.drain()

            cc_resp = await asyncio.wait_for(reader.read(128), timeout=self.timeout)
            # Check for COTP CC (Connection Confirm = 0xD0)
            if not cc_resp or len(cc_resp) < 6 or cc_resp[5] != 0xD0:
                return device_info, findings

            # 2. Send S7 Setup Communication
            writer.write(self.build_s7_setup_communication())
            await writer.drain()

            s7_resp = await asyncio.wait_for(reader.read(512), timeout=self.timeout)
            parsed = self.parse_s7_response(s7_resp) if s7_resp else {}

            device_info = S7DeviceInfo(
                port=port,
                module_type=parsed.get("module_type", "Siemens S7 PLC"),
                system_name=parsed.get("system_name"),
                allows_unauthenticated_s7comm=True,
            )

            findings.append(
                IotFinding(
                    target=host,
                    port=port,
                    protocol=IotProtocol.S7COMM,
                    device_type=IotDeviceType.PLC,
                    severity=RiskSeverity.CRITICAL,
                    title=f"Siemens S7 Industrial PLC Exposed via S7comm ({device_info.module_type})",
                    description=(
                        f"The Siemens S7 PLC on {host}:{port} completed ISO-on-TCP COTP negotiation and S7comm Setup Communication "
                        f"without cryptographic authentication. "
                        f"Legacy S7comm permits arbitrary read and write operations into PLC data blocks (DB), inputs (I), outputs (Q), "
                        f"and operational state switching (PLC STOP command) without a password."
                    ),
                    impact=(
                        "Physical machinery shutdown (emergency halt), tampering with safety interlocks, "
                        "modification of setpoint logic, and potential catastrophic industrial equipment destruction."
                    ),
                    remediation=(
                        "Configure S7-1200/1500 'Access Level' password protection (Read/Write/HMI security levels in TIA Portal). "
                        "Migrate to S7comm Plus with TLS encryption. "
                        "Strictly isolate port 102 traffic within an industrial firewall and enforce OT network microsegmentation."
                    ),
                    evidence={
                        "port": port,
                        "rack": rack,
                        "slot": slot,
                        "module_type": device_info.module_type,
                        "system_name": device_info.system_name,
                        "allows_unauthenticated": True,
                    },
                )
            )

        except Exception as exc:
            logger.debug("Error probing S7comm on %s:%d: %s", host, port, exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

        return device_info, findings
