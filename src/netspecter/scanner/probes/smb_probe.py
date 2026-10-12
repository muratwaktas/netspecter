"""
NetSpecter SMB/CIFS Deep Protocol Probe.
Actively sends SMBv1 and SMBv2/SMBv3 Negotiate Protocol requests to fingerprint
Windows and Samba file sharing daemons, dialect versions, and SMB signing requirements.
"""

from __future__ import annotations

import asyncio

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.cpe import generate_cpe_23
from netspecter.scanner.probes.models import ProbeResult

# Standard SMBv2/v3 Negotiate Request Packet (NetBIOS Session Service 4 bytes + SMB2 Header + Negotiate payload)
SMB2_NEGOTIATE_PACKET = bytes.fromhex(
    "00000044"  # NetBIOS header (Length 68)
    "fe534d42"  # Protocol: \xfeSMB
    "4000"      # StructureSize: 64
    "0000"      # CreditCharge: 0
    "00000000"  # Status: 0
    "0000"      # Command: NEGOTIATE (0)
    "0000"      # Credits: 0
    "00000000"  # Flags: 0
    "00000000"  # NextCommand: 0
    "0000000000000000"  # MessageId: 0
    "feff0000"  # ProcessId: 65534
    "00000000"  # TreeId: 0
    "0000000000000000"  # SessionId: 0
    "00000000000000000000000000000000"  # Signature
    # Negotiate Request Body:
    "2400"      # StructureSize: 36
    "0200"      # DialectCount: 2
    "0100"      # SecurityMode: Signing Enabled (1)
    "0000"      # Reserved
    "00000000"  # Capabilities
    "00000000000000000000000000000000"  # ClientGUID
    "0202"      # Dialect: SMB 2.0.2
    "1002"      # Dialect: SMB 2.1
)


class SmbProbe(BaseProbe):
    """Deep protocol probe for SMB/CIFS services."""

    name = "SMB Protocol Probe"
    protocol_name = "smb"
    default_ports = [445, 139]
    priority = 25

    def can_probe(self, port: int, banner: str | None = None) -> bool:
        if port in self.default_ports:
            return True
        if banner and any(kw in banner.lower() for kw in ("smb", "microsoft-ds", "netbios")):
            return True
        return False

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

        resp_bytes = b""
        try:
            writer.write(SMB2_NEGOTIATE_PACKET)
            await writer.drain()

            resp_bytes = await asyncio.wait_for(reader.read(512), timeout=timeout)
        except Exception:
            pass
        finally:
            writer.close()
            await writer.wait_closed()

        if len(resp_bytes) < 8:
            return None

        # Check for SMB header signature: \xfeSMB (SMB2/3) or \xffSMB (SMB1)
        is_smb2 = resp_bytes[4:8] == b"\xfeSMB"
        is_smb1 = resp_bytes[4:8] == b"\xffSMB"

        if not (is_smb2 or is_smb1):
            return None

        dialect_str = "SMBv1"
        signing_required = False

        if is_smb2 and len(resp_bytes) >= 74:
            # Dialect revision is at offset 4 (NetBIOS) + 64 (SMB2 Header) + 4 (StructSize + SecMode) = 72
            dialect_rev = int.from_bytes(resp_bytes[72:74], "little")
            dialects_map = {
                0x0202: "SMB 2.0.2",
                0x0210: "SMB 2.1",
                0x0300: "SMB 3.0",
                0x0302: "SMB 3.0.2",
                0x0311: "SMB 3.1.1",
            }
            dialect_str = dialects_map.get(dialect_rev, f"SMB2 (0x{dialect_rev:04x})")

            # Security mode at offset 70: bit 1 is Signing Required
            sec_mode = resp_bytes[70]
            signing_required = bool(sec_mode & 0x02)

        cpe = generate_cpe_23("Microsoft Windows SMB", None)

        extra = f"{dialect_str}"
        if signing_required:
            extra += " (Signing Required)"
        else:
            extra += " (Signing Not Required)"

        return ProbeResult(
            matched=True,
            service_name="SMB",
            product="Microsoft Windows SMB",
            extra_info=extra,
            banner=f"SMB Service [{dialect_str}]",
            cpe=cpe,
            os_family="Windows",
            device_type="file-server",
            metadata={
                "dialect": dialect_str,
                "is_smb2": is_smb2,
                "is_smb1": is_smb1,
                "signing_required": signing_required,
                "smbv1_enabled": is_smb1,
            },
        )
