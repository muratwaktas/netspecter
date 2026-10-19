"""
NetSpecter SNMP Protocol Auditor & Information Disclosure Scanner.
Performs pure ASN.1 BER UDP probing against SNMPv1 and SNMPv2c services (UDP Port 161).
Tests common community strings (public, private, manager, internal) and extracts
critical reconnaissance telemetry: sysDescr, sysName, sysUpTime, and network topology.
"""

from __future__ import annotations

import asyncio
import logging
import os
import struct
from typing import Any

from netspecter.audit.network.models import SnmpAuditFinding

logger = logging.getLogger("netspecter.audit.network.snmp")

# Standard OIDs (RFC 1213 MIB-II)
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_CONTACT = "1.3.6.1.2.1.1.4.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_SYS_LOCATION = "1.3.6.1.2.1.1.6.0"

DEFAULT_COMMUNITIES = [
    "public",
    "private",
    "community",
    "manager",
    "admin",
    "default",
    "snmp",
    "cisco",
    "internal",
    "network",
    "monitor",
]


class SnmpAsn1Builder:
    """Pure-Python ASN.1 BER encoder for SNMPv1 / SNMPv2c GetRequest messages."""

    @staticmethod
    def encode_len(length: int) -> bytes:
        """Encodes ASN.1 BER length octets."""
        if length < 0x80:
            return bytes([length])
        elif length <= 0xFF:
            return bytes([0x81, length])
        elif length <= 0xFFFF:
            return bytes([0x82, (length >> 8) & 0xFF, length & 0xFF])
        else:
            return bytes([0x83, (length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF])

    @classmethod
    def tag(cls, tag_byte: int, content: bytes) -> bytes:
        """Wraps content with tag and length."""
        return bytes([tag_byte]) + cls.encode_len(len(content)) + content

    @classmethod
    def encode_integer(cls, val: int) -> bytes:
        """Encodes INTEGER (0x02)."""
        if val == 0:
            return b"\x02\x01\x00"
        b_list = []
        n = abs(val)
        while n > 0:
            b_list.append(n & 0xFF)
            n >>= 8
        if b_list[-1] & 0x80:
            b_list.append(0)
        b_list.reverse()
        raw = bytes(b_list)
        return cls.tag(0x02, raw)

    @classmethod
    def encode_octet_string(cls, val: str | bytes) -> bytes:
        """Encodes OCTET STRING (0x04)."""
        raw = val.encode("utf-8") if isinstance(val, str) else val
        return cls.tag(0x04, raw)

    @classmethod
    def encode_oid(cls, oid_str: str) -> bytes:
        """Encodes OBJECT IDENTIFIER (0x06)."""
        parts = [int(p) for p in oid_str.strip(".").split(".")]
        if len(parts) < 2:
            return b"\x06\x01\x00"

        # First byte: 40 * X + Y
        first_byte = 40 * parts[0] + parts[1]
        raw_parts = [bytes([first_byte])]

        for val in parts[2:]:
            if val < 0x80:
                raw_parts.append(bytes([val]))
            else:
                # 7-bit chunks with MSB continuation bit
                chunks = []
                while val > 0:
                    chunks.append(val & 0x7F)
                    val >>= 7
                chunks.reverse()
                enc = bytearray()
                for i, c in enumerate(chunks):
                    if i < len(chunks) - 1:
                        enc.append(c | 0x80)
                    else:
                        enc.append(c)
                raw_parts.append(bytes(enc))

        encoded_oid = b"".join(raw_parts)
        return cls.tag(0x06, encoded_oid)

    @classmethod
    def build_get_request(
        cls,
        community: str,
        oids: list[str],
        version: int = 1,  # 0 = SNMPv1, 1 = SNMPv2c
        request_id: int | None = None,
    ) -> bytes:
        """
        Builds raw SNMP GetRequest PDU.
        SEQUENCE {
          version INTEGER,
          community OCTET STRING,
          GetRequest-PDU [0] SEQUENCE {
            request-id INTEGER,
            error-status INTEGER 0,
            error-index INTEGER 0,
            variable-bindings SEQUENCE OF VarBind
          }
        }
        """
        req_id: int = (
            request_id
            if request_id is not None
            else int(struct.unpack(">I", os.urandom(4))[0] & 0x7FFFFFFF)
        )

        # VarBindList: SEQUENCE OF VarBind (VarBind = SEQUENCE { OID, NULL 0x05 0x00 })
        var_binds = []
        for oid in oids:
            oid_enc = cls.encode_oid(oid)
            null_val = b"\x05\x00"  # NULL
            var_bind = cls.tag(0x30, oid_enc + null_val)
            var_binds.append(var_bind)

        var_bind_list = cls.tag(0x30, b"".join(var_binds))

        # GetRequest PDU (Context-specific constructed [0] = 0xA0)
        pdu_body = (
            cls.encode_integer(req_id)
            + cls.encode_integer(0)  # error-status
            + cls.encode_integer(0)  # error-index
            + var_bind_list
        )
        get_pdu = cls.tag(0xA0, pdu_body)

        # Full SNMP Message (SEQUENCE 0x30)
        msg_body = cls.encode_integer(version) + cls.encode_octet_string(community) + get_pdu
        return cls.tag(0x30, msg_body)


class SnmpResponseParser:
    """Parses raw SNMP GetResponse packets and decodes string/integer values."""

    @staticmethod
    def parse_response(data: bytes) -> dict[str, Any]:
        """Parses SNMP GetResponse packet."""
        if len(data) < 8 or data[0] != 0x30:
            return {"valid": False}

        results: dict[str, Any] = {"valid": True, "values": {}}

        # Locate GetResponse PDU (0xA2)
        idx = 0
        limit = len(data)
        pdu_offset = -1

        while idx < limit:
            if data[idx] == 0xA2:
                pdu_offset = idx
                break
            idx += 1

        if pdu_offset == -1:
            return {"valid": False}

        # Scan for OCTET STRINGs (0x04) in VarBind
        # Common printable strings in responses
        idx = pdu_offset
        strings_found = []
        while idx < limit - 2:
            if data[idx] == 0x04:
                str_len = data[idx + 1]
                if idx + 2 + str_len <= limit and str_len > 0:
                    val_bytes = data[idx + 2 : idx + 2 + str_len]
                    try:
                        decoded = val_bytes.decode("utf-8", errors="ignore")
                        if all(c.isprintable() or c in "\r\n\t" for c in decoded):
                            strings_found.append(decoded)
                    except Exception:
                        pass
                    idx += 2 + str_len
                    continue
            idx += 1

        results["strings"] = strings_found
        return results


class AsyncSnmpAuditor:
    """
    High-speed asynchronous SNMP auditor.
    Probes UDP port 161 for default/weak community strings and extracts MIB-II system information.
    """

    def __init__(self, timeout: float = 2.5) -> None:
        self.timeout = timeout

    async def audit_host(
        self,
        host: str,
        port: int = 161,
        communities: list[str] | None = None,
    ) -> SnmpAuditFinding:
        """Audits target SNMP daemon."""
        finding = SnmpAuditFinding(host=host, port=port)
        community_list = communities or DEFAULT_COMMUNITIES

        logger.info(
            "snmp_audit_started host=%s port=%d communities_count=%d",
            host,
            port,
            len(community_list),
        )

        for comm in community_list:
            try:
                # Send GetRequest for sysDescr, sysName, sysUpTime
                req_bytes = SnmpAsn1Builder.build_get_request(
                    community=comm,
                    oids=[OID_SYS_DESCR, OID_SYS_NAME, OID_SYS_UPTIME],
                    version=1,  # SNMPv2c
                )
                resp = await self._send_udp(host, port, req_bytes)

                if not resp:
                    # Retry with SNMPv1 (version 0)
                    req_bytes_v1 = SnmpAsn1Builder.build_get_request(
                        community=comm,
                        oids=[OID_SYS_DESCR, OID_SYS_NAME],
                        version=0,
                    )
                    resp = await self._send_udp(host, port, req_bytes_v1)

                if resp and len(resp) > 10 and resp[0] == 0x30:
                    parsed = SnmpResponseParser.parse_response(resp)
                    if parsed.get("valid"):
                        logger.warning(
                            "snmp_community_found host=%s port=%d community=%s", host, port, comm
                        )
                        finding.is_vulnerable = True
                        finding.community_string_found = comm

                        strings = parsed.get("strings", [])
                        if strings:
                            finding.system_description = strings[0]
                            if len(strings) > 1:
                                finding.system_name = strings[1]
                        break

            except Exception as e:
                logger.debug("snmp_probe_failed host=%s community=%s error=%s", host, comm, e)
                continue

        return finding

    async def _send_udp(self, host: str, port: int, payload: bytes) -> bytes | None:
        """Asynchronously sends UDP datagram and waits for response."""
        loop = asyncio.get_running_loop()
        on_con_lost = loop.create_future()

        class UdpClientProtocol(asyncio.DatagramProtocol):
            def __init__(self, message: bytes) -> None:
                self.message = message
                self.data: bytes | None = None
                self.transport: asyncio.DatagramTransport | None = None

            def connection_made(self, transport: asyncio.DatagramTransport) -> None:  # type: ignore[override]
                self.transport = transport
                self.transport.sendto(self.message)

            def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
                self.data = data
                if self.transport:
                    self.transport.close()

            def error_received(self, exc: Exception) -> None:
                if self.transport:
                    self.transport.close()

            def connection_lost(self, exc: Exception | None) -> None:
                if not on_con_lost.done():
                    on_con_lost.set_result(True)

        try:
            transport, protocol = await loop.create_datagram_endpoint(
                lambda: UdpClientProtocol(payload),
                remote_addr=(host, port),
            )
            try:
                await asyncio.wait_for(on_con_lost, timeout=min(self.timeout, 1.0))
                return protocol.data
            finally:
                transport.close()
        except Exception:
            return None
