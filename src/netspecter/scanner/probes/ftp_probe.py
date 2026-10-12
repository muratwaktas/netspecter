"""
NetSpecter FTP Deep Protocol Probe.
Actively grabs FTP 220 greeting banners and queries FEAT and SYST commands
to fingerprint FTP daemons (vsftpd, ProFTPD, Pure-FTPd, FileZilla) and TLS extensions.
"""

from __future__ import annotations

import asyncio
import re

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.cpe import generate_cpe_23
from netspecter.scanner.probes.models import ProbeResult

FTP_VERSION_REGEX = re.compile(
    r"(vsftpd|proftpd|pure-ftpd|filezilla|microsoft\s+ftp)\s*(?:server\s*)?v?([0-9\.]+)?",
    re.IGNORECASE,
)


class FtpProbe(BaseProbe):
    """Deep probe for File Transfer Protocol (FTP) servers."""

    name = "FTP Protocol Probe"
    protocol_name = "ftp"
    default_ports = [21, 2121]
    priority = 25

    def can_probe(self, port: int, banner: str | None = None) -> bool:
        if port in self.default_ports:
            return True
        if banner and any(kw in banner.lower() for kw in ("ftp", "220 ")):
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

        greeting = ""
        feat_resp = ""
        syst_resp = ""

        try:
            line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            greeting = line.decode("utf-8", errors="replace").strip()

            if greeting.startswith("220"):
                # Query SYST
                writer.write(b"SYST\r\n")
                await writer.drain()
                syst_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
                syst_resp = syst_line.decode("utf-8", errors="replace").strip()

                # Query FEAT
                writer.write(b"FEAT\r\n")
                await writer.drain()
                feat_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
                feat_resp = feat_line.decode("utf-8", errors="replace").strip()

                # Send QUIT
                writer.write(b"QUIT\r\n")
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            await writer.wait_closed()

        if not greeting or not greeting.startswith("220"):
            return None

        clean_greeting = greeting.replace("220", "").strip(" -()")
        product = "FTP Service"
        version = None

        m = FTP_VERSION_REGEX.search(greeting)
        if m:
            raw_p = m.group(1)
            product = "vsftpd" if raw_p.lower() == "vsftpd" else raw_p.title()
            version = m.group(2)
        elif "vsftpd" in greeting.lower():
            product = "vsftpd"
            vm = re.search(r"vsftpd\s+([\d\.]+)", greeting, re.I)
            version = vm.group(1) if vm else None
        elif "proftpd" in greeting.lower():
            product = "ProFTPD"
            vm = re.search(r"proftpd\s+([\d\.]+)", greeting, re.I)
            version = vm.group(1) if vm else None

        cpe = generate_cpe_23(product, version)

        extra_parts = []
        if version:
            extra_parts.append(f"v{version}")
        if "215" in syst_resp:
            syst_clean = syst_resp.replace("215", "").strip()
            extra_parts.append(f"Syst: {syst_clean}")
        auth_tls = "AUTH TLS" in feat_resp or "TLS" in feat_resp
        if auth_tls:
            extra_parts.append("AUTH TLS Supported")

        return ProbeResult(
            matched=True,
            service_name="FTP",
            product=product,
            version=version,
            extra_info=" | ".join(extra_parts) if extra_parts else clean_greeting[:60],
            banner=clean_greeting[:120],
            cpe=cpe,
            metadata={
                "greeting": greeting,
                "syst": syst_resp,
                "feat": feat_resp,
                "auth_tls_supported": auth_tls,
            },
        )
