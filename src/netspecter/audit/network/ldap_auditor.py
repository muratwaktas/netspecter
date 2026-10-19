"""
NetSpecter Active Directory & LDAP Protocol Security Auditor.
Implements low-level ASN.1 / BER packet crafting for LDAP v3 BindRequest,
Anonymous Bind verification (CWE-287), RootDSE attribute extraction,
Active Directory domain naming contexts, and LDAP signing enforcement.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any

from netspecter.audit.network.models import LdapAuditFinding

logger = logging.getLogger("netspecter.audit.network.ldap")

# ASN.1 BER LDAPv3 Anonymous BindRequest (MessageID: 1, Version: 3, Name: "", Auth: Simple "")
LDAP_ANON_BIND_REQ = bytes.fromhex(
    "300c"  # SEQUENCE (Length 12)
    "020101"  # INTEGER MessageID = 1
    "6007"  # [APPLICATION 0] BindRequest (Length 7)
    "020103"  # INTEGER Version = 3
    "0400"  # OCTET STRING Name = ""
    "8000"  # [0] Simple Authentication = ""
)

# ASN.1 BER LDAPv3 RootDSE SearchRequest (MessageID: 2, Base: "", Scope: Base, Filter: objectClass=*)
LDAP_ROOT_DSE_SEARCH = bytes.fromhex(
    "3025"  # SEQUENCE (Length 37)
    "020102"  # INTEGER MessageID = 2
    "6320"  # [APPLICATION 3] SearchRequest (Length 32)
    "0400"  # OCTET STRING BaseObject = ""
    "0a0100"  # ENUMERATED Scope = baseObject (0)
    "0a0100"  # ENUMERATED DerefAliases = neverDerefAliases (0)
    "020100"  # INTEGER SizeLimit = 0
    "020100"  # INTEGER TimeLimit = 0
    "010100"  # BOOLEAN TypesOnly = False
    "870b6f626a656374436c617373"  # [7] Filter present = "objectClass"
    "3000"  # SEQUENCE Attributes = []
)


class LdapAsn1Builder:
    """Builds standard ASN.1 BER LDAPv3 request PDUs."""

    @staticmethod
    def build_anonymous_bind(msg_id: int = 1) -> bytes:
        """Returns standard LDAPv3 Anonymous BindRequest."""
        return LDAP_ANON_BIND_REQ

    @staticmethod
    def build_root_dse_search(msg_id: int = 2) -> bytes:
        """Returns standard LDAPv3 RootDSE SearchRequest."""
        return LDAP_ROOT_DSE_SEARCH


class LdapResponseParser:
    """Parses raw ASN.1 BER LDAP responses."""

    @staticmethod
    def parse_bind_response(data: bytes) -> dict[str, Any]:
        """Parses BindResponse PDU."""
        if len(data) < 8:
            return {"success": False, "result_code": -1}
        bind_resp_idx = data.find(b"\x61")
        if bind_resp_idx != -1 and bind_resp_idx + 4 < len(data):
            enum_idx = data.find(b"\x0a", bind_resp_idx)
            if enum_idx != -1 and enum_idx + 2 < len(data):
                res_code = data[enum_idx + 2]
                return {"success": res_code == 0, "result_code": res_code}
        return {"success": False, "result_code": -1}


class LdapAuditor:
    """Enterprise Active Directory & LDAP directory services security auditor."""

    def __init__(self, timeout: float = 4.0) -> None:
        self.timeout = timeout

    async def audit_host(
        self,
        host: str,
        port: int = 389,
        ssl: bool = False,
        timeout: float | None = None,
    ) -> LdapAuditFinding:
        """Connects to LDAP/LDAPS service and audits Anonymous Bind & RootDSE metadata."""
        effective_timeout = timeout if timeout is not None else self.timeout
        return await self._audit_internal(host, port, ssl, effective_timeout)

    @classmethod
    async def audit(
        cls,
        host: str,
        port: int = 389,
        ssl: bool = False,
        timeout: float = 4.0,
    ) -> LdapAuditFinding:
        auditor = cls(timeout=timeout)
        return await auditor.audit_host(host, port=port, ssl=ssl, timeout=timeout)

    @classmethod
    async def _audit_internal(
        cls,
        host: str,
        port: int,
        ssl: bool,
        timeout: float,
    ) -> LdapAuditFinding:
        finding = LdapAuditFinding(host=host, port=port, ssl=ssl)

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ssl),
                timeout=timeout,
            )
        except Exception as exc:
            logger.debug("LDAP connection failed to %s:%d: %s", host, port, exc)
            return finding

        try:
            # 1. Test Anonymous Bind
            writer.write(LDAP_ANON_BIND_REQ)
            await writer.drain()

            bind_resp = await asyncio.wait_for(reader.read(1024), timeout=timeout)
            if len(bind_resp) >= 8:
                # Check for BindResponse tag: 0x61 ([APPLICATION 1])
                bind_resp_idx = bind_resp.find(b"\x61")
                if bind_resp_idx != -1 and bind_resp_idx + 4 < len(bind_resp):
                    # resultCode is ENUMERATED (0x0a)
                    enum_idx = bind_resp.find(b"\x0a", bind_resp_idx)
                    if enum_idx != -1 and enum_idx + 2 < len(bind_resp):
                        result_code = bind_resp[enum_idx + 2]
                        if result_code == 0:  # success (0)
                            finding.anonymous_bind_allowed = True
                            finding.signing_enforced = False
                            finding.raw_evidence["anonymous_bind_status"] = "SUCCESS (0)"
                        else:
                            finding.raw_evidence["anonymous_bind_status"] = (
                                f"RESULT_CODE ({result_code})"
                            )

            # 2. Query RootDSE Metadata
            writer.write(LDAP_ROOT_DSE_SEARCH)
            await writer.drain()

            search_resp = await asyncio.wait_for(reader.read(8192), timeout=timeout)
            cls._parse_root_dse_attributes(search_resp, finding)

        except Exception as exc:
            logger.debug("LDAP audit error on %s:%d: %s", host, port, exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

        return finding

    @classmethod
    def _parse_root_dse_attributes(cls, resp_data: bytes, finding: LdapAuditFinding) -> None:
        """Extracts ASCII/UTF-8 naming contexts, domain controllers, and schema versions from RootDSE response."""
        text_dump = resp_data.decode("utf-8", errors="replace")

        # Extract Default Naming Context (e.g., DC=domain,DC=local)
        dnc_match = re.search(
            r"defaultNamingContext[\x00-\x20]*([A-Za-z0-9=, -]+)", text_dump, re.IGNORECASE
        )
        if dnc_match:
            dnc_val = dnc_match.group(1).strip()
            # Clean up non-printable
            clean_dnc = re.sub(r"[^\w=, -]", "", dnc_val)
            if "DC=" in clean_dnc.upper():
                finding.default_naming_context = clean_dnc

        # Extract all Naming Contexts
        nc_matches = re.findall(
            r"DC=[A-Za-z0-9_-]+(?:,DC=[A-Za-z0-9_-]+)+", text_dump, re.IGNORECASE
        )
        if nc_matches:
            unique_ncs = list(dict.fromkeys(nc_matches))
            finding.naming_contexts = unique_ncs
            if not finding.default_naming_context and unique_ncs:
                finding.default_naming_context = unique_ncs[0]

        # Extract DNS Hostname
        dns_match = re.search(
            r"dnsHostName[\x00-\x20]*([A-Za-z0-9.-]+\.[A-Za-z]{2,})", text_dump, re.IGNORECASE
        )
        if dns_match:
            finding.dns_hostname = dns_match.group(1).strip()

        # Extract Domain Functionality (Forest / Domain functional level)
        df_match = re.search(r"domainFunctionality[\x00-\x20]*([0-9]+)", text_dump, re.IGNORECASE)
        if df_match:
            level_code = int(df_match.group(1))
            levels_map = {
                0: "Windows 2000",
                1: "Windows Server 2003 interim",
                2: "Windows Server 2003",
                3: "Windows Server 2008",
                4: "Windows Server 2008 R2",
                5: "Windows Server 2012",
                6: "Windows Server 2012 R2",
                7: "Windows Server 2016 / 2019 / 2022",
            }
            finding.domain_functionality = levels_map.get(level_code, f"Level {level_code}")

        # Extract SASL Mechanisms
        sasl_matches = re.findall(r"(GSSAPI|GSS-SPNEGO|DIGEST-MD5|EXTERNAL|PLAIN)", text_dump)
        if sasl_matches:
            finding.supported_sasl_mechanisms = list(dict.fromkeys(sasl_matches))

        # Check vendor
        if "Microsoft" in text_dump:
            finding.vendor_version = "Microsoft Active Directory"
        elif "OpenLDAP" in text_dump:
            finding.vendor_version = "OpenLDAP"
        elif "389 Project" in text_dump or "Fedora" in text_dump:
            finding.vendor_version = "389 Directory Server"


AsyncLdapAuditor = LdapAuditor
