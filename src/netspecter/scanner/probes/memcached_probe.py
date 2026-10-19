"""
NetSpecter Memcached Protocol Probe.
Queries Memcached servers on port 11211 (TCP/UDP) with 'stats' commands,
extracting cache metrics, memory utilization, daemon version, and detecting unauthenticated exposure.
"""

from __future__ import annotations

import asyncio
import re

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.models import ProbeResult


class MemcachedProbe(BaseProbe):
    """Deep protocol analyzer for Memcached memory caching daemon."""

    name = "Memcached Protocol Probe"
    protocol_name = "memcached"
    default_ports = [11211]
    priority = 22

    async def probe(
        self,
        ip: str,
        port: int,
        timeout: float = 2.0,
        banner: str | None = None,
    ) -> ProbeResult | None:
        """Sends 'stats' command and parses Memcached server metrics."""
        conn = await self._safe_connect(ip, port, timeout=timeout)
        if not conn:
            return None

        reader, writer = conn
        try:
            writer.write(b"stats\r\n")
            await writer.drain()

            raw_data = await asyncio.wait_for(reader.read(2048), timeout=timeout)
            text = raw_data.decode("utf-8", errors="ignore")

            if "STAT version" not in text and "STAT pid" not in text:
                return None

            version_match = re.search(r"STAT\s+version\s+([0-9\.\-_a-zA-Z]+)", text)
            version = version_match.group(1) if version_match else None

            uptime_match = re.search(r"STAT\s+uptime\s+(\d+)", text)
            uptime = int(uptime_match.group(1)) if uptime_match else None

            bytes_match = re.search(r"STAT\s+bytes\s+(\d+)", text)
            total_bytes = int(bytes_match.group(1)) if bytes_match else None

            extra = {
                "unauthenticated_access": True,
                "uptime_seconds": uptime,
                "bytes_stored": total_bytes,
                "is_amplification_vector": True,
            }

            return ProbeResult(
                matched=True,
                service_name="memcached",
                product="Memcached In-Memory Cache",
                version=version,
                banner=text[:120].replace("\r\n", " | "),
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
