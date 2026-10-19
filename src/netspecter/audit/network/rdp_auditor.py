"""
NetSpecter Remote Desktop Protocol (RDP) Security Auditor.
Performs native TPKT / X.224 COTP and MS-RDPBCGR negotiation probing on TCP Port 3389.
Identifies Network Level Authentication (NLA / CredSSP) posture, TLS cipher profiles,
certificate CN/SAN identity disclosure, and legacy pre-auth vulnerability surfaces (BlueKeep).
"""

from __future__ import annotations

import asyncio
import logging
import ssl
import struct
from typing import Any

from netspecter.audit.network.models import RdpAuditFinding

logger = logging.getLogger("netspecter.audit.network.rdp")

# MS-RDPBCGR Protocol Constants
TYPE_RDP_NEG_REQ = 0x01
TYPE_RDP_NEG_RSP = 0x02
TYPE_RDP_NEG_FAILURE = 0x03

PROTOCOL_RDP = 0x00000000
PROTOCOL_SSL = 0x00000001
PROTOCOL_HYBRID = 0x00000002  # CredSSP / NLA
PROTOCOL_HYBRID_EX = 0x00000008

# Negotiation Failure Codes
SSL_REQUIRED_BY_SERVER = 0x00000001
SSL_NOT_ALLOWED_BY_SERVER = 0x00000002
SSL_CERT_NOT_ON_SERVER = 0x00000003
INCONSISTENT_FLAGS = 0x00000004
HYBRID_REQUIRED_BY_SERVER = 0x00000005  # NLA strictly enforced
SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER = 0x00000006


class RdpPacketBuilder:
    """Builds standard TPKT and X.224 COTP packets for RDP connection negotiation."""

    @staticmethod
    def build_connection_request(
        requested_protocols: int,
        cookie: str = "mstshash=NetSpecter",
    ) -> bytes:
        """
        Builds a standard X.224 Connection Request (CR) containing RDP_NEG_REQ.
        [TPKT Header (4B)] + [X.224 COTP (variable)] + [RDP_NEG_REQ (8B)]
        """
        # RDP Negotiation Request: Type (1B), Flags (1B), Length (2B LE), requestedProtocols (4B LE)
        rdp_neg_req = struct.pack("<BBHI", TYPE_RDP_NEG_REQ, 0x00, 8, requested_protocols)

        # Cookie string followed by CR LF (\r\n)
        cookie_bytes = f"Cookie: {cookie}\r\n".encode("ascii")

        # COTP payload: cookie + rdp_neg_req
        cotp_data = cookie_bytes + rdp_neg_req

        # COTP Header: Length Indicator (LI), PDU Type (0xE0 = CR), DST-REF (0x0000), SRC-REF (0x1234), CLASS (0x00)
        cotp_hdr = struct.pack(">BBHHB", len(cotp_data) + 6, 0xE0, 0x0000, 0x1234, 0x00)

        # Full body
        body = cotp_hdr + cotp_data

        # TPKT Header: Version (0x03), Reserved (0x00), Length (2B BE)
        tpkt_hdr = struct.pack(">BBH", 0x03, 0x00, len(body) + 4)

        return tpkt_hdr + body


class RdpResponseParser:
    """Parses RDP connection negotiation response packets."""

    @staticmethod
    def parse_negotiation_response(data: bytes) -> dict[str, Any]:
        """
        Parses TPKT + COTP CC + RDP_NEG_RSP / RDP_NEG_FAILURE.
        """
        if len(data) < 11:
            return {"status": "MALFORMED", "raw": data.hex()}

        # Verify TPKT Version
        tpkt_ver, _, tpkt_len = struct.unpack(">BBH", data[:4])
        if tpkt_ver != 0x03:
            return {"status": "INVALID_TPKT", "raw": data.hex()}

        # COTP CC is usually at offset 4: LI (1B), PDU Type (1B, 0xD0 = CC)
        cotp_pdu_type = data[5]
        if cotp_pdu_type != 0xD0:
            return {"status": "NOT_COTP_CC", "pdu_type": cotp_pdu_type, "raw": data.hex()}

        # Look for RDP negotiation structure (Type byte at data[11])
        # Sometimes there are variable COTP headers, search for 0x02 or 0x03
        for offset in range(7, len(data) - 7):
            msg_type = data[offset]
            if msg_type == TYPE_RDP_NEG_RSP:
                # Type (1B), Flags (1B), Length (2B LE), selectedProtocol (4B LE)
                _, flags, length, selected_protocol = struct.unpack(
                    "<BBHI", data[offset : offset + 8]
                )
                return {
                    "status": "NEG_RSP",
                    "flags": flags,
                    "selected_protocol": selected_protocol,
                    "nla_selected": bool(selected_protocol & PROTOCOL_HYBRID),
                    "ssl_selected": bool(selected_protocol & PROTOCOL_SSL),
                    "rdp_legacy_selected": selected_protocol == PROTOCOL_RDP,
                }
            elif msg_type == TYPE_RDP_NEG_FAILURE:
                _, flags, length, failure_code = struct.unpack("<BBHI", data[offset : offset + 8])
                return {
                    "status": "NEG_FAILURE",
                    "failure_code": failure_code,
                    "nla_strictly_required": failure_code == HYBRID_REQUIRED_BY_SERVER,
                    "ssl_required": failure_code == SSL_REQUIRED_BY_SERVER,
                }

        return {"status": "NO_RDP_NEG_DATA", "raw": data.hex()}


class AsyncRdpAuditor:
    """
    Asynchronous RDP Security Posture & Vulnerability Auditor.
    Assesses NLA enforcement, SSL/TLS certificates, and weak encryption.
    """

    def __init__(self, timeout: float = 5.0) -> None:
        self.timeout = timeout

    async def audit_host(
        self,
        host: str,
        port: int = 3389,
    ) -> RdpAuditFinding:
        """Audits target RDP endpoint."""
        finding = RdpAuditFinding(host=host, port=port)

        logger.info("rdp_audit_started host=%s port=%d", host, port)

        # Step 1: Probe with HYBRID (NLA) + SSL requested
        probe_hybrid = RdpPacketBuilder.build_connection_request(
            requested_protocols=PROTOCOL_HYBRID | PROTOCOL_SSL | PROTOCOL_HYBRID_EX,
        )
        resp_hybrid = await self._send_packet(host, port, probe_hybrid)

        if not resp_hybrid:
            logger.debug("rdp_no_response host=%s port=%d", host, port)
            return finding

        parsed_hybrid = RdpResponseParser.parse_negotiation_response(resp_hybrid)
        finding.raw_evidence["probe_hybrid"] = parsed_hybrid

        if parsed_hybrid.get("status") == "NEG_RSP":
            selected = parsed_hybrid.get("selected_protocol", 0)
            finding.nla_supported = bool(selected & PROTOCOL_HYBRID)
            finding.ssl_supported = bool(selected & PROTOCOL_SSL)
            finding.rdp_encryption_supported = selected == PROTOCOL_RDP

        # Step 2: Probe with Legacy RDP ONLY (0x00000000) to see if server rejects or allows connection without NLA
        probe_legacy = RdpPacketBuilder.build_connection_request(
            requested_protocols=PROTOCOL_RDP,
        )
        resp_legacy = await self._send_packet(host, port, probe_legacy)

        if resp_legacy:
            parsed_legacy = RdpResponseParser.parse_negotiation_response(resp_legacy)
            finding.raw_evidence["probe_legacy"] = parsed_legacy

            if parsed_legacy.get("status") == "NEG_FAILURE":
                code = parsed_legacy.get("failure_code")
                if code == HYBRID_REQUIRED_BY_SERVER:
                    # Server rejected legacy request because HYBRID (NLA) is mandatory!
                    finding.nla_required = True
                    finding.weak_encryption_allowed = False
                elif code == SSL_REQUIRED_BY_SERVER:
                    # SSL is required, but NLA might still be optional
                    finding.nla_required = False
                    finding.weak_encryption_allowed = True
            elif parsed_legacy.get("status") == "NEG_RSP":
                # Server accepted legacy RDP without NLA!
                finding.nla_required = False
                finding.weak_encryption_allowed = True
                finding.rdp_encryption_supported = True

        # If NLA is not required and probe_hybrid did not select HYBRID
        if not finding.nla_required:
            finding.weak_encryption_allowed = True

        # Step 3: Attempt TLS handshake to extract SSL Certificate metadata (Host name disclosure)
        cert_info = await self._probe_tls_certificate(host, port)
        if cert_info:
            finding.certificate_subject = cert_info.get("subject", "")
            finding.raw_evidence["ssl_certificate"] = cert_info

            # Check if OS can be inferred from CN
            cn = cert_info.get("subject", "").lower()
            if "win-7" in cn or "2008r2" in cn or "win7" in cn:
                finding.os_indication = "Windows 7 / Server 2008 R2"
                if not finding.nla_required:
                    # Indicative of potential BlueKeep (CVE-2019-0708)
                    finding.bluekeep_vulnerable = True

        return finding

    async def _send_packet(self, host: str, port: int, payload: bytes) -> bytes | None:
        """Sends raw TCP payload and reads response."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self.timeout,
            )
            try:
                writer.write(payload)
                await writer.drain()
                resp = await asyncio.wait_for(reader.read(4096), timeout=self.timeout)
                return resp
            finally:
                writer.close()
                await writer.wait_closed()
        except Exception:
            return None

    async def _probe_tls_certificate(self, host: str, port: int) -> dict[str, Any] | None:
        """Attempts STARTTLS-style or direct TLS probe after sending RDP SSL negotiation."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self.timeout,
            )
            try:
                # 1. Send RDP negotiation with PROTOCOL_SSL
                probe = RdpPacketBuilder.build_connection_request(requested_protocols=PROTOCOL_SSL)
                writer.write(probe)
                await writer.drain()

                neg_rsp = await asyncio.wait_for(reader.read(4096), timeout=self.timeout)
                if not neg_rsp:
                    return None

                parsed = RdpResponseParser.parse_negotiation_response(neg_rsp)
                if parsed.get("status") != "NEG_RSP":
                    return None

                # 2. Upgrade current socket to TLS
                ssl_ctx = ssl.create_default_context()
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE

                # Asyncio wrap connection upgrade
                sock = writer.get_extra_info("socket")
                if sock is None:
                    return None

                loop = asyncio.get_running_loop()
                tls_sock = await loop.run_in_executor(
                    None,
                    lambda: ssl_ctx.wrap_socket(sock, server_hostname=host),
                )
                try:
                    cert = tls_sock.getpeercert() or {}
                    cipher = tls_sock.cipher()
                    # Also try binary der cert for subject parsing
                    der = tls_sock.getpeercert(binary_form=True)
                    subject_str = ""
                    if der:
                        # Extract simple printable strings from DER
                        subject_str = f"DER({len(der)} bytes)"
                    if cert and isinstance(cert, dict) and "subject" in cert:
                        raw_sub = cert["subject"]
                        if isinstance(raw_sub, (list, tuple)):
                            parts: list[str] = []
                            for rdn in raw_sub:
                                if isinstance(rdn, (list, tuple)):
                                    for item in rdn:
                                        if isinstance(item, (list, tuple)) and len(item) == 2:
                                            parts.append(f"{item[0]}={item[1]}")
                            if parts:
                                subject_str = ", ".join(parts)

                    return {
                        "subject": subject_str,
                        "cipher": cipher,
                        "tls_version": tls_sock.version(),
                    }
                finally:
                    tls_sock.close()

            finally:
                pass
        except Exception:
            return None
