"""
NetSpecter MySQL & MariaDB Protocol Probe.
Decodes binary MySQL Protocol Version 10 handshake initialization packets to extract
exact database engine variants (MySQL, MariaDB, Percona), version numbers, and connection IDs.
"""

from __future__ import annotations

import asyncio
import re

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.cpe import generate_cpe_23
from netspecter.scanner.probes.models import ProbeResult


class MysqlProbe(BaseProbe):
    """Deep protocol probe for MySQL and MariaDB database instances."""

    name = "MySQL Protocol Probe"
    protocol_name = "mysql"
    default_ports = [3306, 3307]
    priority = 25

    def can_probe(self, port: int, banner: str | None = None) -> bool:
        if port in self.default_ports:
            return True
        if banner and any(kw in banner.lower() for kw in ("mysql", "mariadb")):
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

        packet = b""
        try:
            # Read first handshake packet (header + payload)
            packet = await asyncio.wait_for(reader.read(512), timeout=timeout)
        except Exception:
            pass
        finally:
            writer.close()
            await writer.wait_closed()

        if len(packet) < 5:
            return None

        # Packet header: 3 bytes length, 1 byte sequence (must be 0x00)
        seq_num = packet[3]
        proto_ver = packet[4]

        # Protocol version must be 10 (0x0a) for MySQL / MariaDB
        if proto_ver != 0x0A or seq_num != 0x00:
            return None

        # Extract null-terminated version string starting at index 5
        null_idx = packet.find(b"\x00", 5)
        if null_idx == -1:
            return None

        version_bytes = packet[5:null_idx]
        raw_version_str = version_bytes.decode("utf-8", errors="replace").strip()

        # Thread ID (4 bytes little-endian)
        thread_id = None
        if len(packet) >= null_idx + 5:
            thread_id = int.from_bytes(packet[null_idx + 1 : null_idx + 5], "little")

        # Determine product: MariaDB vs MySQL
        is_mariadb = "mariadb" in raw_version_str.lower()
        product = "MariaDB" if is_mariadb else "MySQL"

        # Parse numeric version: e.g. '8.0.35' or '10.11.6'
        ver_match = re.search(r"(\d+\.\d+\.\d+)", raw_version_str)
        clean_version = ver_match.group(1) if ver_match else raw_version_str.split("-")[0]

        cpe = generate_cpe_23(product, clean_version)

        extra = f"id #{thread_id}" if thread_id else "Handshake v10"

        return ProbeResult(
            matched=True,
            service_name="MySQL",
            product=product,
            version=clean_version,
            extra_info=extra,
            banner=f"{product} {raw_version_str}",
            cpe=cpe,
            metadata={
                "raw_version": raw_version_str,
                "thread_id": thread_id,
                "protocol_version": proto_ver,
                "is_mariadb": is_mariadb,
            },
        )
