"""
NetSpecter Remote Desktop Protocol (RDP) Probe.
Sends X.224 Connection Request (CR) with RDP Negotiation Request (MS-RDPBCGR)
to identify Terminal Services / Remote Desktop, evaluate SSL/TLS support,
and detect whether Network Level Authentication (NLA) is enforced or missing.
"""

from __future__ import annotations

import asyncio
import struct
from typing import Any

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.cpe import generate_cpe_23
from netspecter.scanner.probes.models import ProbeResult


class RdpProbe(BaseProbe):
    """Deep protocol probe for RDP (TCP 3389)."""

    name = "RDP Protocol Probe"
    protocol_name = "rdp"
    default_ports = [3389]
    priority = 20

    async def probe(
        self,
        ip: str,
        port: int,
        timeout: float = 2.0,
        banner: str | None = None,
    ) -> ProbeResult | None:
        conn = await self._safe_connect(ip, port, timeout=timeout)
        if not conn:
            return None

        reader, writer = conn
        try:
            # TPKT (4 bytes) + X.224 CR (7 bytes) + RDP_NEG_REQ (8 bytes, requests SSL and HYBRID/NLA)
            # requestedProtocols: 0x00000003 = PROTOCOL_SSL (1) | PROTOCOL_HYBRID (2)
            neg_req = (
                b"\x03\x00\x00\x13"  # TPKT header (v3, len=19)
                b"\x0e\xe0\x00\x00\x00\x00\x00"  # X.224 Connection Request
                b"\x01\x00\x08\x00\x03\x00\x00\x00"  # RDP_NEG_REQ (type=1, len=8, proto=3)
            )

            writer.write(neg_req)
            await asyncio.wait_for(writer.drain(), timeout=timeout)

            response = await asyncio.wait_for(reader.read(128), timeout=timeout)
            writer.close()
            await writer.wait_closed()

            if len(response) < 11:
                return None

            # Verify TPKT header (0x03, 0x00)
            if response[0] != 0x03 or response[1] != 0x00:
                return None

            tpkt_len = struct.unpack("!H", response[2:4])[0]
            if tpkt_len > len(response):
                return None

            # Verify X.224 Connection Confirm (PDU type 0xd0)
            pdu_type = response[5]
            if pdu_type != 0xD0:
                return None

            # Parse RDP Negotiation Response if present (after X.224 header, usually at offset 11)
            nla_supported = False
            ssl_enabled = False
            security_protocol = "Standard RDP"

            if len(response) >= 19:
                neg_type = response[11]
                if neg_type == 0x02:  # RDP_NEG_RSP
                    selected_proto = struct.unpack("<I", response[15:19])[0]
                    if selected_proto & 0x02:  # PROTOCOL_HYBRID (CredSSP / NLA)
                        nla_supported = True
                        ssl_enabled = True
                        security_protocol = "CredSSP / NLA"
                    elif selected_proto & 0x01:  # PROTOCOL_SSL
                        ssl_enabled = True
                        nla_supported = False
                        security_protocol = "TLS / SSL (No NLA)"
                    elif selected_proto == 0x00:
                        nla_supported = False
                        ssl_enabled = False
                        security_protocol = "Legacy RDP (No NLA)"
                elif neg_type == 0x03:  # RDP_NEG_FAILURE
                    failure_code = (
                        struct.unpack("<I", response[15:19])[0] if len(response) >= 19 else 0
                    )
                    if failure_code == 5:  # HYBRID_REQUIRED_BY_SERVER
                        nla_supported = True
                        ssl_enabled = True
                        security_protocol = "NLA Enforced by Server"
                    elif failure_code == 1:  # SSL_REQUIRED_BY_SERVER
                        ssl_enabled = True
                        security_protocol = "SSL Required"

            metadata: dict[str, Any] = {
                "nla_supported": nla_supported,
                "security_protocol": security_protocol,
                "ssl_enabled": ssl_enabled,
            }

            cpe = generate_cpe_23("Microsoft Remote Desktop", None)

            return ProbeResult(
                matched=True,
                service_name="ms-wbt-server",
                product="Microsoft Remote Desktop (RDP)",
                version=None,
                banner=f"Microsoft RDP ({security_protocol})",
                extra_info=f"Security: {security_protocol}, NLA: {'Enabled' if nla_supported else 'Disabled'}",
                cpe=cpe,
                ssl_enabled=ssl_enabled,
                os_family="Windows",
                metadata=metadata,
                confidence=0.95,
            )
        except Exception:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return None
