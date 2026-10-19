"""
NetSpecter LDAP & Active Directory Protocol Probe.
Queries Directory Services (ports 389, 636, 3268, 3269) for RootDSE attributes,
identifying Active Directory Domain Controllers, domain names, and anonymous binding.
"""

from __future__ import annotations

import asyncio
import re
import ssl
from typing import Any

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.models import ProbeResult


class LdapProbe(BaseProbe):
    """Deep protocol analyzer for LDAP & Active Directory Global Catalog."""

    name = "LDAP & Active Directory Probe"
    protocol_name = "ldap"
    default_ports = [389, 636, 3268, 3269]
    priority = 25

    # ASN.1 BER RootDSE Search Request:
    # Message ID: 1, ProtocolOp: searchRequest, baseObject: "", scope: base(0), deref: never(0)
    ROOTDSE_SEARCH_REQ = (
        b"\x30\x25\x02\x01\x01\x63\x20\x04\x00\x0a\x01\x00\x0a\x01\x00\x02"
        b"\x01\x00\x02\x01\x00\x01\x01\x00\x87\x0bobjectClass\x30\x00"
    )

    async def probe(
        self,
        ip: str,
        port: int,
        timeout: float = 2.5,
        banner: str | None = None,
    ) -> ProbeResult | None:
        """Sends RootDSE search query and extracts directory naming contexts and OS hints."""
        is_ssl = port in (636, 3269)
        ssl_ctx: ssl.SSLContext | None = None
        if is_ssl:
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

        conn = await self._safe_connect(ip, port, timeout=timeout, ssl_ctx=ssl_ctx)
        if not conn:
            return None

        reader, writer = conn
        try:
            writer.write(self.ROOTDSE_SEARCH_REQ)
            await writer.drain()

            data = await asyncio.wait_for(reader.read(4096), timeout=timeout)
            if not data or len(data) < 10:
                return None

            # Look for LDAP response tag 0x64 (searchResEntry) or printable directory strings
            text = data.decode("utf-8", errors="ignore")
            is_ldap = (
                b"\x64" in data[:10]
                or "namingContexts" in text
                or "DC=" in text
                or "ldap" in text.lower()
            )

            if not is_ldap:
                return None

            product = (
                "Microsoft Active Directory LDAP"
                if "DC=" in text or "dnsHostName" in text
                else "OpenLDAP / Directory Server"
            )
            domain_match = re.search(
                r"DC=([a-zA-Z0-9_\-]+),DC=([a-zA-Z0-9_\-]+)", text, re.IGNORECASE
            )
            domain_name = (
                f"{domain_match.group(1)}.{domain_match.group(2)}" if domain_match else None
            )

            extra: dict[str, Any] = {
                "anonymous_bind_allowed": True,
                "anonymous_bind": True,
                "is_active_directory": "DC=" in text,
            }
            if domain_name:
                extra["domain_name"] = domain_name

            return ProbeResult(
                matched=True,
                service_name="ldap" if not is_ssl else "ldaps",
                product=product,
                version=None,
                banner=text[:150] if text else None,
                ssl_enabled=is_ssl,
                os_family="windows" if "DC=" in text else None,
                metadata=extra,
            )

        except Exception:
            return None
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
