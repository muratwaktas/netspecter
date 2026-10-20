"""
NetSpecter Modbus TCP Industrial Security Auditor.
Probes PLC & SCADA controllers on Port 502 for unauthenticated control and device identification.
"""

from __future__ import annotations

import asyncio
import logging
import struct
from typing import Tuple

from netspecter.core.models import RiskSeverity
from netspecter.iot.models import (
    IotDeviceType,
    IotFinding,
    IotProtocol,
    ModbusDeviceInfo,
)

logger = logging.getLogger(__name__)


class ModbusAuditor:
    """Audit Modbus TCP PLCs, RTUs, and Industrial Controllers."""

    DEFAULT_PORT = 502

    def __init__(self, timeout: float = 3.0) -> None:
        self.timeout = timeout

    @staticmethod
    def build_read_device_id_packet(unit_id: int = 1, trans_id: int = 1) -> bytes:
        """
        Build Modbus TCP Function 43 (0x2B) / MEI 14 (0x0E): Read Device Identification.
        MBAP (7 bytes) + PDU (4 bytes).
        """
        # PDU: Function Code (0x2B), MEI Type (0x0E), Read Device ID code (0x01 = basic), Object ID (0x00)
        pdu = bytes([0x2B, 0x0E, 0x01, 0x00])
        # MBAP: Trans ID (2 bytes), Proto ID (2 bytes = 0), Length (2 bytes = 1 + len(pdu)), Unit ID (1 byte)
        mbap = struct.pack(">HHHB", trans_id, 0, len(pdu) + 1, unit_id)
        return mbap + pdu

    @staticmethod
    def build_read_holding_registers_packet(
        unit_id: int = 1, start_reg: int = 0, count: int = 2, trans_id: int = 2
    ) -> bytes:
        """
        Build Modbus TCP Function 03: Read Holding Registers.
        """
        pdu = struct.pack(">BHH", 0x03, start_reg, count)
        mbap = struct.pack(">HHHB", trans_id, 0, len(pdu) + 1, unit_id)
        return mbap + pdu

    @staticmethod
    def build_read_coils_packet(
        unit_id: int = 1, start_coil: int = 0, count: int = 8, trans_id: int = 3
    ) -> bytes:
        """
        Build Modbus TCP Function 01: Read Coils.
        """
        pdu = struct.pack(">BHH", 0x01, start_coil, count)
        mbap = struct.pack(">HHHB", trans_id, 0, len(pdu) + 1, unit_id)
        return mbap + pdu

    @classmethod
    def parse_device_id_response(cls, response: bytes) -> dict[str, str]:
        """
        Parse Modbus MEI response objects (VendorName=0, ProductCode=1, Revision=2).
        """
        info: dict[str, str] = {}
        if len(response) < 14:
            return info

        # Check function code
        fc = response[7]
        if fc != 0x2B:
            return info

        try:
            # response[8] = MEI type (0x0E)
            # response[9] = Read Device ID code
            # response[10] = Conformity level
            # response[11] = More follows
            # response[12] = Next object ID
            # response[13] = Number of objects
            num_objects = response[13]
            offset = 14
            for _ in range(num_objects):
                if offset + 2 > len(response):
                    break
                obj_id = response[offset]
                obj_len = response[offset + 1]
                offset += 2
                if offset + obj_len > len(response):
                    break
                val = response[offset : offset + obj_len].decode("utf-8", errors="ignore").strip()
                offset += obj_len

                if obj_id == 0:
                    info["vendor_name"] = val
                elif obj_id == 1:
                    info["product_code"] = val
                elif obj_id == 2:
                    info["revision_number"] = val
                elif obj_id == 3:
                    info["user_application_name"] = val
                elif obj_id == 4:
                    info["device_name"] = val
                elif obj_id == 5:
                    info["model_name"] = val
        except Exception as exc:
            logger.debug("Failed parsing Modbus Device ID response: %s", exc)

        return info

    async def probe(
        self, host: str, port: int = DEFAULT_PORT, unit_id: int = 1
    ) -> Tuple[ModbusDeviceInfo | None, list[IotFinding]]:
        """Connect to Modbus TCP and audit identity and open register access."""
        device_info: ModbusDeviceInfo | None = None
        findings: list[IotFinding] = []

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=self.timeout
            )
        except Exception as exc:
            logger.debug("Modbus connection to %s:%d failed: %s", host, port, exc)
            return None, findings

        try:
            # 1. Query Device Identification (FC 43)
            writer.write(self.build_read_device_id_packet(unit_id=unit_id))
            await writer.drain()

            raw_resp = await asyncio.wait_for(reader.read(1024), timeout=self.timeout)
            parsed_id = self.parse_device_id_response(raw_resp) if raw_resp else {}

            device_info = ModbusDeviceInfo(
                unit_id=unit_id,
                vendor_name=parsed_id.get("vendor_name"),
                product_code=parsed_id.get("product_code"),
                revision_number=parsed_id.get("revision_number"),
                device_name=parsed_id.get("device_name"),
                model_name=parsed_id.get("model_name"),
                user_application_name=parsed_id.get("user_application_name"),
            )

            # 2. Query Holding Registers (FC 03) to check anonymous read access
            writer.write(self.build_read_holding_registers_packet(unit_id=unit_id))
            await writer.drain()
            reg_resp = await asyncio.wait_for(reader.read(1024), timeout=self.timeout)

            if reg_resp and len(reg_resp) >= 9 and reg_resp[7] == 0x03:
                device_info.allows_anonymous_read = True
                byte_count = reg_resp[8]
                values = []
                for i in range(0, byte_count, 2):
                    if 9 + i + 2 <= len(reg_resp):
                        val = struct.unpack(">H", reg_resp[9 + i : 9 + i + 2])[0]
                        values.append(val)
                device_info.accessible_registers = values

            # 3. Query Coils (FC 01)
            writer.write(self.build_read_coils_packet(unit_id=unit_id))
            await writer.drain()
            coil_resp = await asyncio.wait_for(reader.read(1024), timeout=self.timeout)
            if coil_resp and len(coil_resp) >= 9 and coil_resp[7] == 0x01:
                device_info.allows_anonymous_read = True
                device_info.accessible_coils = list(coil_resp[9:])

            # Generate security findings
            if raw_resp or device_info.allows_anonymous_read:
                vendor_desc = f" ({device_info.vendor_name})" if device_info.vendor_name else ""
                findings.append(
                    IotFinding(
                        target=host,
                        port=port,
                        protocol=IotProtocol.MODBUS_TCP,
                        device_type=IotDeviceType.PLC,
                        severity=RiskSeverity.HIGH,
                        title=f"Modbus TCP Industrial Controller Exposed Without Authentication{vendor_desc}",
                        description=(
                            f"The Modbus TCP service on {host}:{port} answered queries without any authentication. "
                            f"Modbus TCP lacks native cryptographic encryption and session authorization, "
                            f"allowing arbitrary network adversaries to read sensor states, override actuator setpoints, "
                            f"or manipulate physical machinery."
                        ),
                        impact=(
                            "Complete operational disruption, unauthorized manipulation of physical processes "
                            "(temperature, pressure, speed, valves), equipment damage, and sensor spoofing."
                        ),
                        remediation=(
                            "Isolate the Modbus TCP controller in a restricted Operational Technology (OT) VLAN (Purdue Level 1/2). "
                            "Block public WAN and enterprise IT access using a stateful industrial firewall or unidirection data diode. "
                            "Deploy Modbus TCP Security (TLS encapsulation / IEC 62443 standard) or an industrial VPN."
                        ),
                        evidence={
                            "unit_id": unit_id,
                            "vendor": device_info.vendor_name,
                            "product_code": device_info.product_code,
                            "revision": device_info.revision_number,
                            "anonymous_read": device_info.allows_anonymous_read,
                            "sample_registers": device_info.accessible_registers[:5],
                        },
                    )
                )

        except Exception as exc:
            logger.debug("Error during Modbus audit of %s:%d: %s", host, port, exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

        return device_info, findings
