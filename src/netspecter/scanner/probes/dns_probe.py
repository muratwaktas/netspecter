"""
NetSpecter DNS Protocol Probe.
Queries DNS servers over TCP port 53 with 'version.bind' CHAOS TXT and standard IN queries
to identify DNS daemon software (ISC BIND, PowerDNS, dnsmasq, CoreDNS) and extract version banners.
"""

from __future__ import annotations

import asyncio
import struct
from typing import Any

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.cpe import generate_cpe_23
from netspecter.scanner.probes.models import ProbeResult


class DnsProbe(BaseProbe):
    """Deep protocol probe for DNS servers (TCP 53)."""

    name = "DNS Protocol Probe"
    protocol_name = "dns"
    default_ports = [53, 5353]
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
            # Construct TCP DNS Query for version.bind (CHAOS TXT)
            # RFC 1035: Header (12 bytes) + Question
            tx_id = 0x1337
            flags = 0x0100  # Standard query, RD=1
            qdcount = 1
            ancount = 0
            nscount = 0
            arcount = 0
            header = struct.pack("!HHHHHH", tx_id, flags, qdcount, ancount, nscount, arcount)

            # Name: \x07version\x04bind\x00
            qname = b"\x07version\x04bind\x00"
            qtype = 16  # TXT
            qclass = 3  # CHAOS
            question = qname + struct.pack("!HH", qtype, qclass)

            dns_msg = header + question
            tcp_packet = struct.pack("!H", len(dns_msg)) + dns_msg

            writer.write(tcp_packet)
            await asyncio.wait_for(writer.drain(), timeout=timeout)

            # Read 2-byte response length
            len_bytes = await asyncio.wait_for(reader.read(2), timeout=timeout)
            if len(len_bytes) < 2:
                writer.close()
                await writer.wait_closed()
                return None

            resp_len = struct.unpack("!H", len_bytes)[0]
            if resp_len < 12 or resp_len > 4096:
                writer.close()
                await writer.wait_closed()
                return None

            resp_body = await asyncio.wait_for(reader.read(resp_len), timeout=timeout)
            writer.close()
            await writer.wait_closed()

            if len(resp_body) < 12:
                return None

            # Verify DNS Header
            resp_id, resp_flags, _, resp_ancount, _, _ = struct.unpack("!HHHHHH", resp_body[:12])
            is_response = bool(resp_flags & 0x8000)

            if resp_id != tx_id or not is_response:
                return None

            # Service is definitely DNS
            version_str: str | None = None
            product: str = "DNS Server"

            # Search response payload for readable TXT string in answer section (past 12-byte header)
            txt_candidates = [
                s.strip()
                for s in resp_body[12:].decode("latin1", errors="ignore").split("\x00")
                if len(s.strip()) > 3
                and any(c.isdigit() for c in s)
                and not s.startswith("version")
            ]
            if txt_candidates:
                version_str = txt_candidates[0]

            if version_str:
                if "powerdns" in version_str.lower():
                    product = "PowerDNS"
                elif "dnsmasq" in version_str.lower():
                    product = "dnsmasq"
                elif "coredns" in version_str.lower():
                    product = "CoreDNS"
                else:
                    product = "ISC BIND"

            metadata: dict[str, Any] = {
                "answers_count": resp_ancount,
                "version_bind_raw": version_str,
                "recursion_available": bool(resp_flags & 0x0080),
            }

            cpe = generate_cpe_23(product, version_str)

            return ProbeResult(
                matched=True,
                service_name="dns",
                product=product,
                version=version_str,
                banner=f"{product} {version_str or ''}".strip(),
                extra_info=f"Version.bind: {version_str}"
                if version_str
                else "Standard DNS Responder",
                cpe=cpe,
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
