"""
NetSpecter SMTP / ESMTP Protocol Probe.
Interacts with Mail Transfer Agents (Postfix, Exim, Sendmail, Exchange)
to inspect 220 banners, query EHLO capabilities, and detect STARTTLS encryption.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.cpe import generate_cpe_23
from netspecter.scanner.probes.models import ProbeResult


class SmtpProbe(BaseProbe):
    """Deep protocol probe for SMTP / ESMTP mail servers."""

    name = "SMTP Protocol Probe"
    protocol_name = "smtp"
    default_ports = [25, 465, 587, 2525]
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
            # Read initial greeting line (220 ...)
            greeting = ""
            try:
                raw_greeting = await asyncio.wait_for(reader.readline(), timeout=timeout)
                greeting = raw_greeting.decode("utf-8", errors="replace").strip()
            except Exception:
                pass

            if not greeting and banner:
                greeting = banner.strip()

            if (
                not greeting.startswith("220")
                and "esmtp" not in greeting.lower()
                and "smtp" not in greeting.lower()
            ):
                # Not a standard SMTP server
                writer.close()
                await writer.wait_closed()
                return None

            # Send EHLO command to enumerate ESMTP extensions
            capabilities: list[str] = []
            ehlo_response = ""
            try:
                writer.write(b"EHLO netspecter.local\r\n")
                await asyncio.wait_for(writer.drain(), timeout=timeout)

                # Read multiline response (250- ... 250 ...)
                while True:
                    line_raw = await asyncio.wait_for(reader.readline(), timeout=timeout)
                    if not line_raw:
                        break
                    line = line_raw.decode("utf-8", errors="replace").strip()
                    ehlo_response += line + "\n"
                    if len(line) >= 4 and line[:3] == "250":
                        cap = line[4:].strip()
                        if cap:
                            capabilities.append(cap)
                        if line[3] == " ":
                            # Last line of 250 response
                            break
                    elif not line.startswith("250"):
                        break
            except Exception:
                pass
            finally:
                try:
                    writer.write(b"QUIT\r\n")
                    await asyncio.wait_for(writer.drain(), timeout=0.5)
                except Exception:
                    pass
                writer.close()
                await writer.wait_closed()

            product, version, os_family = self._extract_software(greeting)
            if not product:
                product, version, os_family = self._extract_software(ehlo_response)

            starttls_supported = any("STARTTLS" in cap.upper() for cap in capabilities)
            auth_mechanisms = [cap for cap in capabilities if cap.upper().startswith("AUTH")]

            metadata: dict[str, Any] = {
                "greeting": greeting,
                "capabilities": capabilities,
                "starttls_supported": starttls_supported,
                "auth_mechanisms": auth_mechanisms,
            }

            cpe = generate_cpe_23(product, version)

            return ProbeResult(
                matched=True,
                service_name="smtp" if port != 465 else "smtps",
                product=product,
                version=version,
                banner=greeting,
                extra_info=f"Capabilities: {', '.join(capabilities[:4])}" if capabilities else None,
                cpe=cpe,
                ssl_enabled=port == 465 or starttls_supported,
                os_family=os_family,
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

    def _extract_software(self, greeting: str) -> tuple[str | None, str | None, str | None]:
        """Infers MTA vendor, version and underlying operating system."""
        greeting_lower = greeting.lower()
        product: str | None = None
        version: str | None = None
        os_family: str | None = None

        if "postfix" in greeting_lower:
            product = "Postfix"
            m = re.search(r"postfix(?:\s+v?|\/)(\d+[\.\w\-]+)", greeting, re.IGNORECASE)
            if m:
                version = m.group(1)
        elif "exim" in greeting_lower:
            product = "Exim"
            m = re.search(r"exim(?:\s+v?|\/)(\d+[\.\w\-]+)", greeting, re.IGNORECASE)
            if m:
                version = m.group(1)
        elif "sendmail" in greeting_lower:
            product = "Sendmail"
            m = re.search(r"sendmail(?:\s+v?|\/)(\d+[\.\w\-]+)", greeting, re.IGNORECASE)
            if m:
                version = m.group(1)
        elif "microsoft esmtp" in greeting_lower or "exchange" in greeting_lower:
            product = "Microsoft Exchange"
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", greeting)
            if m:
                version = m.group(1)
            os_family = "Windows"
        elif "haraka" in greeting_lower:
            product = "Haraka"
        elif "courier" in greeting_lower:
            product = "Courier Mail Server"

        if "ubuntu" in greeting_lower:
            os_family = "Linux (Ubuntu)"
        elif "debian" in greeting_lower:
            os_family = "Linux (Debian)"
        elif "centos" in greeting_lower or "rhel" in greeting_lower:
            os_family = "Linux (RHEL/CentOS)"

        return product, version, os_family
