"""
NetSpecter PostgreSQL Deep Protocol Probe.
Sends native PostgreSQL SSLRequest and StartupMessage negotiation packets to confirm
PostgreSQL database engine instances, SSL negotiation capabilities, and authentication state.
"""

from __future__ import annotations

import asyncio

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.cpe import generate_cpe_23
from netspecter.scanner.probes.models import ProbeResult


class PostgresProbe(BaseProbe):
    """Deep protocol probe for PostgreSQL database servers."""

    name = "PostgreSQL Protocol Probe"
    protocol_name = "postgresql"
    default_ports = [5432, 5433]
    priority = 25

    def can_probe(self, port: int, banner: str | None = None) -> bool:
        if port in self.default_ports:
            return True
        if banner and any(kw in banner.lower() for kw in ("postgres", "pgsql")):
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

        ssl_supported = False
        server_reply = b""
        reply_1 = b""

        try:
            # 1. Send PostgreSQL SSLRequest (8 bytes: length 8, code 80877103)
            ssl_req = b"\x00\x00\x00\x08\x04\xd2\x16\x2f"
            writer.write(ssl_req)
            await writer.drain()

            reply_1 = await asyncio.wait_for(reader.read(1), timeout=timeout)
            if reply_1 in (b"S", b"N"):
                ssl_supported = (reply_1 == b"S")

                # 2. Send StartupMessage (Protocol 3.0, user='netspecter', database='postgres')
                params = b"user\x00netspecter\x00database\x00postgres\x00\x00"
                length = 8 + len(params)
                startup_pkt = length.to_bytes(4, "big") + b"\x00\x03\x00\x00" + params
                writer.write(startup_pkt)
                await writer.drain()

                server_reply = await asyncio.wait_for(reader.read(512), timeout=timeout)
        except Exception:
            pass
        finally:
            writer.close()
            await writer.wait_closed()

        # Check if server replied with PostgreSQL ErrorResponse ('E') or Authentication request ('R')
        if not server_reply and reply_1 not in (b"S", b"N"):
            return None

        # Parse ErrorResponse fields if available: 'S' Severity, 'C' Code, 'M' Message
        error_msg = None
        sqlstate = None
        if server_reply.startswith(b"E"):
            text = server_reply[5:].decode("utf-8", errors="replace")
            parts = text.split("\x00")
            for part in parts:
                if len(part) >= 2:
                    field_type = part[0]
                    field_val = part[1:]
                    if field_type == "M":
                        error_msg = field_val
                    elif field_type == "C":
                        sqlstate = field_val

        cpe = generate_cpe_23("PostgreSQL", None)
        extra = "SSL Supported" if ssl_supported else "Plaintext Only"
        if sqlstate:
            extra += f" (SQLSTATE {sqlstate})"

        return ProbeResult(
            matched=True,
            service_name="PostgreSQL",
            product="PostgreSQL",
            extra_info=extra,
            banner=f"PostgreSQL Database Server ({error_msg or 'Active'})",
            cpe=cpe,
            ssl_enabled=ssl_supported,
            metadata={
                "ssl_supported": ssl_supported,
                "sqlstate": sqlstate,
                "error_message": error_msg,
                "protocol_version": "3.0",
            },
        )
