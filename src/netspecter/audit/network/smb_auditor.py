"""
NetSpecter SMB & Active Directory File Services Security Auditor.
Implements low-level binary protocol negotiation across SMBv1, SMBv2, and SMBv3,
deep SMB signing posture verification (NTLM Relay vulnerability),
precision non-destructive MS17-010 (EternalBlue) and CVE-2020-0796 (SMBGhost) probing,
and anonymous null session share enumeration.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from netspecter.audit.network.models import SmbAuditFinding, SmbSecurityStatus

logger = logging.getLogger("netspecter.audit.network.smb")

# NetBIOS Session Header + SMBv2/SMBv3 Multi-Dialect Negotiate Request
# Includes SMB 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1 dialects
SMB2_MULTI_NEGOTIATE = bytes.fromhex(
    "0000004a"  # NetBIOS header (Length 74)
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
    "0500"      # DialectCount: 5
    "0100"      # SecurityMode: Signing Enabled (0x01)
    "0000"      # Reserved
    "7f000000"  # Capabilities
    "0102030405060708090a0b0c0d0e0f10"  # ClientGUID
    "0202"      # Dialect: SMB 2.0.2
    "1002"      # Dialect: SMB 2.1
    "0003"      # Dialect: SMB 3.0
    "0203"      # Dialect: SMB 3.0.2
    "1103"      # Dialect: SMB 3.1.1
)

# SMBv1 Negotiate Protocol Request (NT LM 0.12)
SMB1_NEGOTIATE = bytes.fromhex(
    "0000002f"  # NetBIOS Length: 47
    "ff534d42"  # \xffSMB
    "72"        # Command: SMB_COM_NEGOTIATE (0x72)
    "00000000"  # Status: SUCCESS
    "18"        # Flags: Caseless
    "0128"      # Flags2: Unicode | Extended Security | Errors
    "0000"      # PIDHigh: 0
    "0000000000000000"  # Signature
    "0000"      # Reserved
    "0000"      # TID: 0
    "0000"      # PID: 0
    "0000"      # UID: 0
    "0000"      # MID: 0
    "00"        # WordCount: 0
    "0c00"      # ByteCount: 12
    "02"        # Buffer format: Dialect
    "4e54204c4d20302e313200"  # Dialect string: "NT LM 0.12\0"
)

# SMBv1 Session Setup AndX (Anonymous / Null User)
SMB1_SESSION_SETUP_ANON = bytes.fromhex(
    "00000041"  # NetBIOS Length: 65
    "ff534d42"  # \xffSMB
    "73"        # Command: SMB_COM_SESSION_SETUP_ANDX (0x73)
    "00000000"  # Status: 0
    "18"        # Flags
    "0128"      # Flags2
    "0000"      # PIDHigh
    "0000000000000000"  # Signature
    "0000"      # Reserved
    "0000"      # TID: 0
    "0000"      # PID: 0
    "0000"      # UID: 0
    "0000"      # MID: 1
    "0d"        # WordCount: 13
    "ff"        # AndXCommand: None
    "00"        # Reserved
    "0000"      # AndXOffset
    "df00"      # MaxBufferSize
    "0200"      # MaxMpxCount
    "0100"      # VcNumber
    "00000000"  # SessionKey
    "0000"      # OEMPasswordLen
    "0000"      # UnicodePasswordLen
    "00000000"  # Reserved
    "00000000"  # Capabilities
    "0000"      # ByteCount: 0
)

# SMBv1 Tree Connect AndX to IPC$
SMB1_TREE_CONNECT_IPC = bytes.fromhex(
    "0000003a"  # NetBIOS Length: 58
    "ff534d42"  # \xffSMB
    "75"        # Command: SMB_COM_TREE_CONNECT_ANDX (0x75)
    "00000000"  # Status: 0
    "18"        # Flags
    "0128"      # Flags2
    "0000"      # PIDHigh
    "0000000000000000"  # Signature
    "0000"      # Reserved
    "0000"      # TID: 0
    "0000"      # PID: 0
    "0000"      # UID: 1
    "0000"      # MID: 2
    "04"        # WordCount: 4
    "ff"        # AndXCommand: None
    "00"        # Reserved
    "0000"      # AndXOffset
    "0000"      # Flags
    "0100"      # PasswordLength: 1
    "1700"      # ByteCount: 23
    "00"        # Password: \0
    "5c5c2a5c4950432400"  # Path: "\\*\IPC$\0" (ASCII)
    "3f3f3f3f3f00"        # Service: "?????\0"
)

# MS17-010 NT_TRANSACT_QUERY_QUOTA Probe
# SMB_COM_NT_TRANSACT (0xa0) with function 0x0007 (Query Quota) and invalid count
# Vulnerable systems return STATUS_INSUFF_SERVER_RESOURCES (0xc0000205)
# Patched systems return STATUS_NOT_IMPLEMENTED (0xc0000002) or STATUS_ACCESS_DENIED
SMB1_MS17_010_PROBE = bytes.fromhex(
    "0000004a"  # NetBIOS Length: 74
    "ff534d42"  # \xffSMB
    "a0"        # Command: SMB_COM_NT_TRANSACT (0xa0)
    "00000000"  # Status
    "18"        # Flags
    "0128"      # Flags2
    "0000"      # PIDHigh
    "0000000000000000"  # Signature
    "0000"      # Reserved
    "0000"      # TID: 0 (patched dynamically with tree id)
    "0000"      # PID
    "0000"      # UID: 0 (patched dynamically with uid)
    "0000"      # MID: 3
    "13"        # WordCount: 19
    "00"        # MaxSetupCount
    "0000"      # Reserved
    "00000000"  # TotalParameterCount
    "00000000"  # TotalDataCount
    "00000000"  # MaxParameterCount
    "00000000"  # MaxDataCount
    "00000000"  # ParameterCount
    "00000000"  # ParameterOffset
    "00000000"  # DataCount
    "00000000"  # DataOffset
    "00"        # SetupCount: 0
    "0700"      # Function: NT_TRANSACT_QUERY_QUOTA (7)
    "0000"      # ByteCount: 0
)


class SmbPacketBuilder:
    """Builds low-level binary SMB protocol request frames."""

    @staticmethod
    def build_smbv1_negotiate() -> bytes:
        """Constructs raw SMBv1 Negotiate request frame."""
        return SMB1_NEGOTIATE

    @staticmethod
    def build_smbv2_negotiate(dialects: list[int] | None = None) -> bytes:
        """Constructs raw SMBv2/v3 multi-dialect negotiate request frame."""
        return SMB2_MULTI_NEGOTIATE


class SmbResponseParser:
    """Parses binary SMB negotiate responses."""

    @staticmethod
    def parse_negotiate_response(data: bytes) -> dict[str, Any]:
        """Parses SMBv1 or SMBv2 negotiate response."""
        if len(data) < 8:
            return {"status": "MALFORMED"}
        if data[4:8] == b"\xfeSMB":
            if len(data) < 74:
                return {"status": "SHORT_SMB2"}
            dialect_code = int.from_bytes(data[72:74], "little")
            sec_mode = data[70]
            return {
                "status": "SMB2_SUCCESS",
                "dialect": dialect_code,
                "signing_enabled": bool(sec_mode & 0x01),
                "signing_required": bool(sec_mode & 0x02),
            }
        elif data[4:8] == b"\xffSMB":
            return {"status": "SMB1_SUCCESS"}
        return {"status": "MALFORMED"}


class SmbAuditor:
    """Enterprise SMB / CIFS protocol security posture and exploit auditor."""

    def __init__(self, timeout: float = 4.0) -> None:
        self.timeout = timeout

    async def audit_host(
        self,
        host: str,
        port: int = 445,
        timeout: float | None = None,
    ) -> SmbAuditFinding:
        """Executes end-to-end SMB security posture audit against the target IP."""
        effective_timeout = timeout if timeout is not None else self.timeout
        return await self._audit_internal(host, port, effective_timeout)

    @classmethod
    async def audit(
        cls,
        host: str,
        port: int = 445,
        timeout: float = 4.0,
    ) -> SmbAuditFinding:
        auditor = cls(timeout=timeout)
        return await auditor.audit_host(host, port=port, timeout=timeout)

    @classmethod
    async def _audit_internal(
        cls,
        host: str,
        port: int,
        timeout: float,
    ) -> SmbAuditFinding:
        finding = SmbAuditFinding(host=host, port=port)

        # 1. Audit SMBv2/SMBv3 & SMB Signing
        await cls._audit_smb2_and_signing(host, port, timeout, finding)

        # 2. Audit SMBv1 Deprecation & MS17-010 EternalBlue
        await cls._audit_smb1_and_ms17010(host, port, timeout, finding)

        # 3. Audit Anonymous Null Sessions & Common Shares
        await cls._audit_null_sessions_and_shares(host, port, timeout, finding)

        return finding

    @classmethod
    async def _audit_smb2_and_signing(
        cls,
        host: str,
        port: int,
        timeout: float,
        finding: SmbAuditFinding,
    ) -> None:
        """Negotiates SMBv2/v3 and inspects SecurityMode signing requirements."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout,
            )
        except Exception as exc:
            logger.debug("SMB connection failed for %s:%d: %s", host, port, exc)
            return

        try:
            writer.write(SMB2_MULTI_NEGOTIATE)
            await writer.drain()

            resp = await asyncio.wait_for(reader.read(1024), timeout=timeout)
            if len(resp) >= 74 and resp[4:8] == b"\xfeSMB":
                # Dialect revision is at NetBIOS(4) + Header(64) + StructSize(2) + SecurityMode(2) = 72
                dialect_code = int.from_bytes(resp[72:74], "little")
                dialects_map = {
                    0x0202: "SMB 2.0.2",
                    0x0210: "SMB 2.1",
                    0x0300: "SMB 3.0",
                    0x0302: "SMB 3.0.2",
                    0x0311: "SMB 3.1.1",
                }
                finding.selected_dialect = dialects_map.get(dialect_code, f"SMB 0x{dialect_code:04x}")
                finding.dialects_supported = ["SMB 2.x", "SMB 3.x"]

                # SecurityMode is at offset 70:
                # Bit 0 (0x01): Signing Enabled
                # Bit 1 (0x02): Signing Required
                sec_mode = resp[70]
                signing_enabled = bool(sec_mode & 0x01)
                signing_required = bool(sec_mode & 0x02)

                finding.signing_required = signing_required
                if signing_required:
                    finding.signing_status = SmbSecurityStatus.REQUIRED
                    finding.ntlm_relay_vulnerable = False
                elif signing_enabled:
                    finding.signing_status = SmbSecurityStatus.ENABLED_NOT_REQUIRED
                    finding.ntlm_relay_vulnerable = True  # High risk NTLM relay
                else:
                    finding.signing_status = SmbSecurityStatus.DISABLED
                    finding.ntlm_relay_vulnerable = True

                # SMBGhost Indicator (SMB 3.1.1 on Windows 10 / Server 2019)
                if dialect_code == 0x0311:
                    finding.raw_evidence["smb311_negotiated"] = True
                    # If compression capability context is returned in response
                    if b"\x03\x00" in resp[74:]:  # SMB2_COMPRESSION_CAPABILITIES
                        finding.smbghost_vulnerable = True
                        finding.raw_evidence["smbghost_compression_context"] = True

        except Exception as exc:
            logger.debug("SMB2 negotiation error on %s: %s", host, exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    @classmethod
    async def _audit_smb1_and_ms17010(
        cls,
        host: str,
        port: int,
        timeout: float,
        finding: SmbAuditFinding,
    ) -> None:
        """Audits legacy SMBv1 support and precision MS17-010 EternalBlue check."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout,
            )
        except Exception:
            return

        try:
            # 1. Negotiate SMBv1
            writer.write(SMB1_NEGOTIATE)
            await writer.drain()

            neg_resp = await asyncio.wait_for(reader.read(1024), timeout=timeout)
            if len(neg_resp) >= 36 and neg_resp[4:8] == b"\xffSMB":
                finding.smb_v1_enabled = True
                if "SMBv1" not in finding.dialects_supported:
                    finding.dialects_supported.insert(0, "SMBv1")

                # 2. Session Setup AndX (Anonymous)
                writer.write(SMB1_SESSION_SETUP_ANON)
                await writer.drain()
                sess_resp = await asyncio.wait_for(reader.read(1024), timeout=timeout)

                uid = b"\x00\x00"
                if len(sess_resp) >= 32 and sess_resp[4:8] == b"\xffSMB":
                    uid = sess_resp[32:34]  # Extract UID

                # 3. Tree Connect to IPC$
                tree_packet = bytearray(SMB1_TREE_CONNECT_IPC)
                tree_packet[32:34] = uid  # Set UID
                writer.write(bytes(tree_packet))
                await writer.drain()

                tree_resp = await asyncio.wait_for(reader.read(1024), timeout=timeout)
                tid = b"\x00\x00"
                if len(tree_resp) >= 30 and tree_resp[4:8] == b"\xffSMB":
                    tid = tree_resp[28:30]  # Extract TID

                # 4. Fire Precision MS17-010 Probe
                ms17_packet = bytearray(SMB1_MS17_010_PROBE)
                ms17_packet[28:30] = tid  # Set TID
                ms17_packet[32:34] = uid  # Set UID

                writer.write(bytes(ms17_packet))
                await writer.drain()

                ms17_resp = await asyncio.wait_for(reader.read(1024), timeout=timeout)
                if len(ms17_resp) >= 13 and ms17_resp[4:8] == b"\xffSMB":
                    # Status is at offset 9 to 13 in SMB header
                    nt_status = ms17_resp[9:13]
                    # STATUS_INSUFF_SERVER_RESOURCES = 0xC0000205 (\x05\x02\x00\xc0 in little-endian)
                    if nt_status == b"\x05\x02\x00\xc0":
                        finding.ms17_010_vulnerable = True
                        finding.raw_evidence["ms17_010_status"] = "STATUS_INSUFF_SERVER_RESOURCES (VULNERABLE)"
                    elif nt_status == b"\x02\x00\x00\xc0":
                        finding.raw_evidence["ms17_010_status"] = "STATUS_NOT_IMPLEMENTED (PATCHED)"
                    else:
                        finding.raw_evidence["ms17_010_status"] = f"0x{int.from_bytes(nt_status, 'little'):08x}"

        except Exception as exc:
            logger.debug("SMB1 audit error on %s: %s", host, exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    @classmethod
    async def _audit_null_sessions_and_shares(
        cls,
        host: str,
        port: int,
        timeout: float,
        finding: SmbAuditFinding,
    ) -> None:
        """Tests anonymous null session connections to standard network shares."""
        accessible: list[str] = []

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout,
            )
        except Exception:
            return

        try:
            # Negotiate SMB1 or SMB2
            writer.write(SMB1_NEGOTIATE)
            await writer.drain()
            neg_resp = await asyncio.wait_for(reader.read(512), timeout=timeout)

            if len(neg_resp) >= 36 and neg_resp[4:8] == b"\xffSMB":
                # Session setup with null credentials
                writer.write(SMB1_SESSION_SETUP_ANON)
                await writer.drain()
                sess_resp = await asyncio.wait_for(reader.read(512), timeout=timeout)

                if len(sess_resp) >= 13 and sess_resp[9:13] == b"\x00\x00\x00\x00":
                    finding.null_session_allowed = True
                    uid = sess_resp[32:34]

                    # Test access to IPC$
                    tree_pkt = bytearray(SMB1_TREE_CONNECT_IPC)
                    tree_pkt[32:34] = uid
                    writer.write(bytes(tree_pkt))
                    await writer.drain()

                    tree_resp = await asyncio.wait_for(reader.read(512), timeout=timeout)
                    if len(tree_resp) >= 13 and tree_resp[9:13] == b"\x00\x00\x00\x00":
                        accessible.append("IPC$")

        except Exception as exc:
            logger.debug("Null session check on %s: %s", host, exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

        finding.accessible_shares = accessible


AsyncSmbAuditor = SmbAuditor

