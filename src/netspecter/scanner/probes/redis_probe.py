"""
NetSpecter Redis Protocol Probe.
Actively sends Redis RESP protocol PING and INFO commands to fingerprint Redis instances,
extract server version strings, host OS metrics, and detect unauthenticated access exposures.
"""

from __future__ import annotations

import asyncio
import re

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.cpe import generate_cpe_23
from netspecter.scanner.probes.models import ProbeResult


class RedisProbe(BaseProbe):
    """Deep probe for Redis in-memory key-value datastores."""

    name = "Redis Protocol Probe"
    protocol_name = "redis"
    default_ports = [6379, 6380, 16379]
    priority = 25

    def can_probe(self, port: int, banner: str | None = None) -> bool:
        if port in self.default_ports:
            return True
        if banner and any(kw in banner for kw in ("redis", "-ERR", "-NOAUTH")):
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

        raw_resp = b""
        try:
            writer.write(b"PING\r\nINFO server\r\n")
            await writer.drain()

            raw_resp = await asyncio.wait_for(reader.read(2048), timeout=timeout)
        except Exception:
            pass
        finally:
            writer.close()
            await writer.wait_closed()

        text = raw_resp.decode("utf-8", errors="replace")
        if not text:
            return None

        is_redis = "+PONG" in text or "-NOAUTH" in text or "redis_version" in text or "-ERR" in text
        if not is_redis:
            return None

        auth_required = "-NOAUTH" in text
        version = None
        os_info = None

        ver_match = re.search(r"redis_version:([0-9\.]+)", text)
        if ver_match:
            version = ver_match.group(1)

        os_match = re.search(r"os:([^\r\n]+)", text)
        if os_match:
            os_info = os_match.group(1).strip()

        cpe = generate_cpe_23("Redis", version)

        extra_parts = []
        if version:
            extra_parts.append(f"v{version}")
        if auth_required:
            extra_parts.append("AUTH Required")
        else:
            extra_parts.append("Open / No Password")
        if os_info:
            extra_parts.append(f"OS: {os_info[:30]}")

        return ProbeResult(
            matched=True,
            service_name="Redis",
            product="Redis",
            version=version,
            extra_info=" | ".join(extra_parts),
            banner=text[:150].strip(),
            cpe=cpe,
            os_family=os_info,
            metadata={
                "auth_required": auth_required,
                "unauthenticated_access": not auth_required,
                "redis_version": version,
                "os": os_info,
            },
        )
