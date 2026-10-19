"""
NetSpecter VNC / RFB (Remote Framebuffer) Protocol Probe.
Conducts RFC 6143 handshake with VNC servers to determine RFB protocol version,
enumerate supported authentication mechanisms, and flag unauthenticated desktop access.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.cpe import generate_cpe_23
from netspecter.scanner.probes.models import ProbeResult


class VncProbe(BaseProbe):
    """Deep protocol probe for VNC / RFB servers."""

    name = "VNC Protocol Probe"
    protocol_name = "vnc"
    default_ports = [5900, 5901, 5902, 5903, 5904, 5905]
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
            # 1. Read 12-byte RFB greeting: "RFB 003.008\n"
            greeting = ""
            raw_greet = await asyncio.wait_for(reader.read(12), timeout=timeout)
            greeting = raw_greet.decode("latin1", errors="replace")

            if not greeting.startswith("RFB "):
                writer.close()
                await writer.wait_closed()
                return None

            # Extract RFB major/minor version
            version_match = re.search(r"RFB (\d{3})\.(\d{3})", greeting)
            major = int(version_match.group(1)) if version_match else 3
            minor = int(version_match.group(2)) if version_match else 8

            # Respond with same RFB version to initiate security negotiation
            client_version_msg = f"RFB {major:03d}.{minor:03d}\n".encode("latin1")
            writer.write(client_version_msg)
            await asyncio.wait_for(writer.drain(), timeout=timeout)

            # 2. Read Security Types
            sec_types: list[int] = []
            no_auth_available = False

            if minor >= 7:
                # 1 byte count followed by count bytes
                count_bytes = await asyncio.wait_for(reader.read(1), timeout=timeout)
                if count_bytes:
                    num_types = count_bytes[0]
                    if 0 < num_types < 50:
                        type_bytes = await asyncio.wait_for(reader.read(num_types), timeout=timeout)
                        sec_types = list(type_bytes)
            elif minor == 3:
                # 4-byte big endian integer
                sec_type_bytes = await asyncio.wait_for(reader.read(4), timeout=timeout)
                if len(sec_type_bytes) == 4:
                    sec_types = [int.from_bytes(sec_type_bytes, byteorder="big")]

            writer.close()
            await writer.wait_closed()

            # Security type 1 = None (No authentication required)
            if 1 in sec_types:
                no_auth_available = True

            sec_names = {
                1: "None (Unauthenticated)",
                2: "VNC Authentication",
                16: "Tight",
                18: "TLS",
                19: "VeNCrypt",
                129: "Apple Remote Desktop",
            }
            readable_types = [sec_names.get(t, f"Type {t}") for t in sec_types]

            metadata: dict[str, Any] = {
                "rfb_version": f"{major}.{minor}",
                "security_types": sec_types,
                "readable_security_types": readable_types,
                "unauthenticated_access": no_auth_available,
            }

            cpe = generate_cpe_23("VNC", f"{major}.{minor}")

            return ProbeResult(
                matched=True,
                service_name="vnc",
                product="VNC / RFB Server",
                version=f"RFB {major}.{minor}",
                banner=greeting.strip(),
                extra_info=f"Auth: {', '.join(readable_types)}"
                if readable_types
                else "Auth: Standard",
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
