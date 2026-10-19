"""
NetSpecter Kerberos Protocol Auditor & Active Directory Security Analyzer.
Performs pure ASN.1 DER low-level network probing against Kerberos KDC (Port 88 TCP/UDP).
Detects AS-REP Roasting (CVE-free AD misconfiguration), User Enumeration via KDC_ERR codes,
and Kerberos realm identification without requiring domain admin credentials.
"""

from __future__ import annotations

import asyncio
import logging
import os
import struct
from typing import Any

from netspecter.audit.network.models import KerberosAuditFinding

logger = logging.getLogger("netspecter.audit.network.kerberos")


# Standard Kerberos Error Codes (RFC 4120)
KDC_ERR_NONE = 0
KDC_ERR_NAME_EXP = 1
KDC_ERR_SERVICE_EXP = 2
KDC_ERR_BAD_PVNO = 3
KDC_ERR_C_OLD_MAST_KVNO = 4
KDC_ERR_S_OLD_MAST_KVNO = 5
KDC_ERR_C_PRINCIPAL_UNKNOWN = 6  # User does not exist (Enumeration signal)
KDC_ERR_S_PRINCIPAL_UNKNOWN = 7
KDC_ERR_PRINCIPAL_NOT_UNIQUE = 8
KDC_ERR_NULL_KEY = 9
KDC_ERR_CANNOT_POSTDATE = 10
KDC_ERR_NEVER_VALID = 11
KDC_ERR_POLICY = 12
KDC_ERR_BADOPTION = 13
KDC_ERR_ETYPE_NOSUPP = 14
KDC_ERR_SUMTYPE_NOSUPP = 15
KDC_ERR_PADATA_TYPE_NOSUPP = 16
KDC_ERR_TRTYPE_NOSUPP = 17
KDC_ERR_CLIENT_REVOKED = 18  # User disabled or locked
KDC_ERR_SERVICE_REVOKED = 19
KDC_ERR_TGT_REVOKED = 20
KDC_ERR_CLIENT_NOTYET = 21
KDC_ERR_SERVICE_NOTYET = 22
KDC_ERR_KEY_EXPIRED = 23
KDC_ERR_PREAUTH_FAILED = 24
KDC_ERR_PREAUTH_REQUIRED = 25  # User exists, pre-auth enforced (Enumeration signal)
KDC_ERR_SERVER_NOMATCH = 26
KDC_ERR_MUST_USE_USER2USER = 27
KDC_ERR_PATH_NOT_ACCEPTED = 28
KDC_ERR_SVC_UNAVAILABLE = 29

# Kerberos Encryption Types
KERB_ETYPE_RC4_HMAC = 23
KERB_ETYPE_AES128_CTS_HMAC_SHA1 = 17
KERB_ETYPE_AES256_CTS_HMAC_SHA1 = 18

DEFAULT_USER_WORDLIST = [
    "administrator",
    "guest",
    "krbtgt",
    "admin",
    "backup",
    "sqlservice",
    "svc_sql",
    "svc_backup",
    "svc_admin",
    "service",
    "iis_user",
    "test",
    "user",
    "scanner",
    "deploy",
    "jenkins",
    "gitlab",
]


class KerberosAsn1Builder:
    """Pure-Python ASN.1 DER encoder for Kerberos KDC AS-REQ messages."""

    @staticmethod
    def encode_len(length: int) -> bytes:
        """DER length octet encoding."""
        if length < 0x80:
            return bytes([length])
        elif length <= 0xFF:
            return bytes([0x81, length])
        elif length <= 0xFFFF:
            return bytes([0x82, (length >> 8) & 0xFF, length & 0xFF])
        else:
            return bytes(
                [
                    0x83,
                    (length >> 16) & 0xFF,
                    (length >> 8) & 0xFF,
                    length & 0xFF,
                ]
            )

    @classmethod
    def tag(cls, tag_num: int, content: bytes, constructed: bool = True) -> bytes:
        """Encodes ASN.1 tag and length."""
        tag_byte = tag_num
        if constructed:
            tag_byte |= 0x20
        return bytes([tag_byte]) + cls.encode_len(len(content)) + content

    @classmethod
    def context_tag(cls, tag_num: int, content: bytes) -> bytes:
        """Encodes [tag_num] context-specific constructed tag (0xA0 | tag_num)."""
        tag_byte = 0xA0 | (tag_num & 0x1F)
        return bytes([tag_byte]) + cls.encode_len(len(content)) + content

    @classmethod
    def encode_integer(cls, val: int) -> bytes:
        """DER integer encoding."""
        if val == 0:
            return b"\x02\x01\x00"
        neg = val < 0
        b_list = []
        n = abs(val)
        while n > 0:
            b_list.append(n & 0xFF)
            n >>= 8
        if not b_list:
            b_list.append(0)
        # Check high bit for sign
        if not neg and (b_list[-1] & 0x80):
            b_list.append(0)
        b_list.reverse()
        raw = bytes(b_list)
        return cls.tag(0x02, raw, constructed=False)

    @classmethod
    def encode_general_string(cls, text: str) -> bytes:
        """DER GeneralString (0x1B)."""
        raw = text.encode("utf-8")
        return bytes([0x1B]) + cls.encode_len(len(raw)) + raw

    @classmethod
    def encode_principal_name(cls, name_type: int, components: list[str]) -> bytes:
        """Encodes Kerberos PrincipalName SEQUENCE."""
        type_field = cls.context_tag(0, cls.encode_integer(name_type))
        comp_seq = b"".join(cls.encode_general_string(c) for c in components)
        comp_field = cls.context_tag(1, cls.tag(0x10, comp_seq, constructed=True))
        return cls.tag(0x10, type_field + comp_field, constructed=True)

    @classmethod
    def build_as_req(
        cls,
        username: str,
        realm: str,
        etypes: list[int] | None = None,
    ) -> bytes:
        """
        Builds raw ASN.1 DER Kerberos AS-REQ without pre-authentication (RFC 4120).
        If user has 'Do not require Kerberos preauthentication' set, KDC replies with AS-REP.
        Otherwise KDC replies with KRB-ERROR (error-code 25: KDC_ERR_PREAUTH_REQUIRED).
        """
        if etypes is None:
            # Request RC4-HMAC first for easy cracking if roastable, along with AES
            etypes = [
                KERB_ETYPE_RC4_HMAC,
                KERB_ETYPE_AES256_CTS_HMAC_SHA1,
                KERB_ETYPE_AES128_CTS_HMAC_SHA1,
            ]

        # 1. KDC-OPTIONS: BIT STRING 32 bits (0x40810010: forwardable, renewable, canonicalize)
        # Unused bits byte = 0
        kdc_options_raw = bytes([0x00, 0x40, 0x81, 0x00, 0x10])
        kdc_options = cls.context_tag(0, cls.tag(0x03, kdc_options_raw, constructed=False))

        # 2. CNAME: PrincipalName (NT-PRINCIPAL = 1)
        cname = cls.context_tag(1, cls.encode_principal_name(1, [username]))

        # 3. REALM: GeneralString
        realm_tag = cls.context_tag(2, cls.encode_general_string(realm.upper()))

        # 4. SNAME: PrincipalName (NT-SRV-INST = 2) for krbtgt/REALM
        sname = cls.context_tag(3, cls.encode_principal_name(2, ["krbtgt", realm.upper()]))

        # 5. TILL: KerberosTime GeneralizedTime "20370913024805Z"
        till_raw = b"20370913024805Z"
        till = cls.context_tag(5, bytes([0x18]) + cls.encode_len(len(till_raw)) + till_raw)

        # 6. RTIME (optional renewal)
        rtime = cls.context_tag(6, bytes([0x18]) + cls.encode_len(len(till_raw)) + till_raw)

        # 7. NONCE: Random 32-bit integer
        nonce_val = struct.unpack(">I", os.urandom(4))[0] & 0x7FFFFFFF
        nonce = cls.context_tag(7, cls.encode_integer(nonce_val))

        # 8. ETYPE: SEQUENCE OF INTEGER
        etypes_seq = b"".join(cls.encode_integer(e) for e in etypes)
        etype_tag = cls.context_tag(8, cls.tag(0x10, etypes_seq, constructed=True))

        # Combine KDC-REQ-BODY (SEQUENCE)
        req_body = cls.tag(
            0x10, kdc_options + cname + realm_tag + sname + till + rtime + nonce + etype_tag
        )

        # PVNO [1] INTEGER 5
        pvno = cls.context_tag(1, cls.encode_integer(5))

        # MSG-TYPE [2] INTEGER 10 (AS-REQ)
        msg_type = cls.context_tag(2, cls.encode_integer(10))

        # REQ-BODY [4]
        body_field = cls.context_tag(4, req_body)

        # AS-REQ SEQUENCE
        as_req_seq = cls.tag(0x10, pvno + msg_type + body_field)

        # [APPLICATION 10] = 0x6A
        as_req_app = bytes([0x6A]) + cls.encode_len(len(as_req_seq)) + as_req_seq
        return as_req_app


class KerberosResponseParser:
    """Parses raw ASN.1 DER Kerberos responses (AS-REP or KRB-ERROR)."""

    @staticmethod
    def parse_response(data: bytes) -> dict[str, Any]:
        """
        Parses response byte buffer.
        Returns:
            {
                "msg_type": "AS-REP" | "KRB-ERROR" | "UNKNOWN",
                "app_tag": int,
                "error_code": int | None,
                "error_name": str | None,
                "realm": str | None,
                "sname": str | None,
                "is_roastable": bool,
                "raw_hex": str
            }
        """
        if len(data) < 4:
            return {"msg_type": "UNKNOWN", "raw_hex": data.hex()}

        # Check top application tag
        tag = data[0]
        # 0x6B = [APPLICATION 11] -> AS-REP (Roastable ticket returned!)
        if tag == 0x6B:
            return {
                "msg_type": "AS-REP",
                "app_tag": 11,
                "error_code": None,
                "error_name": "TICKETS_ISSUED",
                "is_roastable": True,
                "description": "AS-REP returned directly without pre-authentication (AS-REP Roastable!)",
                "raw_hex": data[:64].hex(),
            }

        # 0x7E = [APPLICATION 30] -> KRB-ERROR
        if tag == 0x7E:
            error_code, realm = KerberosResponseParser._extract_krb_error(data)
            error_names = {
                KDC_ERR_C_PRINCIPAL_UNKNOWN: "KDC_ERR_C_PRINCIPAL_UNKNOWN (User does not exist)",
                KDC_ERR_PREAUTH_REQUIRED: "KDC_ERR_PREAUTH_REQUIRED (User exists, preauth required)",
                KDC_ERR_CLIENT_REVOKED: "KDC_ERR_CLIENT_REVOKED (Account disabled/locked)",
                KDC_ERR_KEY_EXPIRED: "KDC_ERR_KEY_EXPIRED (Password expired)",
                KDC_ERR_ETYPE_NOSUPP: "KDC_ERR_ETYPE_NOSUPP (Encryption type unsupported)",
                KDC_ERR_SVC_UNAVAILABLE: "KDC_ERR_SVC_UNAVAILABLE (KDC service unavailable)",
            }
            return {
                "msg_type": "KRB-ERROR",
                "app_tag": 30,
                "error_code": error_code,
                "error_name": error_names.get(error_code or -1, f"KDC_ERROR_{error_code}"),
                "realm": realm,
                "is_roastable": False,
                "raw_hex": data[:64].hex(),
            }

        return {"msg_type": "UNKNOWN", "app_tag": tag, "raw_hex": data[:32].hex()}

    @staticmethod
    def _extract_krb_error(data: bytes) -> tuple[int | None, str | None]:
        """Scans DER bytes for error-code [6] INTEGER and realm [9] GeneralString."""
        error_code = None
        realm = None

        # Robust TLV scanner
        idx = 0
        limit = len(data)

        while idx < limit - 4:
            b = data[idx]
            # [6] error-code tag = 0xA6
            if b == 0xA6:
                length = data[idx + 1]
                sub = data[idx + 2 : idx + 2 + length]
                # Inside should be INTEGER 0x02
                if len(sub) >= 3 and sub[0] == 0x02:
                    int_len = sub[1]
                    err_bytes = sub[2 : 2 + int_len]
                    if int_len == 1:
                        error_code = err_bytes[0]
                    elif int_len == 2:
                        error_code = struct.unpack(">H", err_bytes)[0]
                    elif int_len == 4:
                        error_code = struct.unpack(">I", err_bytes)[0]

            # [9] realm tag = 0xA9
            if b == 0xA9:
                length = data[idx + 1]
                sub = data[idx + 2 : idx + 2 + length]
                # Inside should be GeneralString 0x1B
                if len(sub) >= 2 and sub[0] == 0x1B:
                    str_len = sub[1]
                    try:
                        realm = sub[2 : 2 + str_len].decode("utf-8", errors="ignore")
                    except Exception:
                        pass
            idx += 1

        return error_code, realm


class AsyncKerberosAuditor:
    """
    High-performance asynchronous Kerberos KDC auditor.
    Connects to TCP/UDP Port 88, crafts valid ASN.1 AS-REQs, detects AS-REP roasting
    and discovers AD users via KDC response differential analysis.
    """

    def __init__(self, timeout: float = 5.0) -> None:
        self.timeout = timeout

    async def audit_host(
        self,
        host: str,
        port: int = 88,
        realm: str = "CORP.LOCAL",
        user_list: list[str] | None = None,
        use_tcp: bool = True,
    ) -> KerberosAuditFinding:
        """Audits target Kerberos KDC."""
        users_to_test = user_list or DEFAULT_USER_WORDLIST
        finding = KerberosAuditFinding(
            host=host,
            port=port,
            realm=realm,
        )

        logger.info(
            "kerberos_audit_started host=%s port=%d realm=%s user_count=%d",
            host,
            port,
            realm,
            len(users_to_test),
        )

        roastable: list[str] = []
        preauth_req: list[str] = []
        discovered_realm: str | None = None
        user_enum_possible = False

        for user in users_to_test:
            try:
                resp = await self._send_as_req(host, port, user, realm, use_tcp=use_tcp)
                if not resp:
                    continue

                parsed = KerberosResponseParser.parse_response(resp)
                if parsed.get("realm") and not discovered_realm:
                    discovered_realm = parsed["realm"]

                msg_type = parsed.get("msg_type")
                err_code = parsed.get("error_code")

                if msg_type == "AS-REP":
                    logger.warning("kerberos_asrep_roastable_found user=%s host=%s", user, host)
                    roastable.append(user)
                elif msg_type == "KRB-ERROR":
                    if err_code == KDC_ERR_PREAUTH_REQUIRED:
                        preauth_req.append(user)
                        user_enum_possible = True
                    elif err_code == KDC_ERR_C_PRINCIPAL_UNKNOWN:
                        user_enum_possible = True
                    elif err_code == KDC_ERR_CLIENT_REVOKED:
                        preauth_req.append(f"{user}(disabled)")
                        user_enum_possible = True

            except Exception as e:
                logger.debug("kerberos_probe_failed user=%s error=%s", user, e)
                continue

        if discovered_realm:
            finding.realm = discovered_realm
        finding.asrep_roastable_accounts = roastable
        finding.preauth_required_accounts = preauth_req
        finding.user_enumeration_possible = user_enum_possible
        finding.raw_evidence = {
            "roastable_count": len(roastable),
            "preauth_req_count": len(preauth_req),
            "tested_users": len(users_to_test),
            "transport": "TCP" if use_tcp else "UDP",
        }

        return finding

    async def _send_as_req(
        self,
        host: str,
        port: int,
        username: str,
        realm: str,
        use_tcp: bool = True,
    ) -> bytes | None:
        """Sends AS-REQ via TCP or UDP."""
        req_bytes = KerberosAsn1Builder.build_as_req(username, realm)

        if use_tcp:
            return await self._send_tcp(host, port, req_bytes)
        else:
            return await self._send_udp(host, port, req_bytes)

    async def _send_tcp(self, host: str, port: int, payload: bytes) -> bytes | None:
        """TCP Kerberos: RFC 4120 4-byte big-endian prefix + ASN.1 DER."""
        framed = struct.pack(">I", len(payload)) + payload
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self.timeout,
            )
            try:
                writer.write(framed)
                await writer.drain()

                # Read 4 bytes length
                len_bytes = await asyncio.wait_for(reader.readexactly(4), timeout=self.timeout)
                resp_len = struct.unpack(">I", len_bytes)[0]
                if resp_len > 65536:
                    return None
                resp_data = await asyncio.wait_for(
                    reader.readexactly(resp_len), timeout=self.timeout
                )
                return resp_data
            finally:
                writer.close()
                await writer.wait_closed()
        except Exception:
            return None

    async def _send_udp(self, host: str, port: int, payload: bytes) -> bytes | None:
        """UDP Kerberos RFC 4120."""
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
                await asyncio.wait_for(on_con_lost, timeout=self.timeout)
                return protocol.data
            finally:
                transport.close()
        except Exception:
            return None
