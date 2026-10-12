"""
NetSpecter Abstract Protocol Probe Base Interface.
Defines execution harness and socket communication primitives for deep protocol analyzers.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
from abc import ABC, abstractmethod

from netspecter.scanner.probes.models import ProbeResult

logger = logging.getLogger("netspecter.scanner.probes")


class BaseProbe(ABC):
    """Abstract base class for all protocol-specific probes."""

    name: str = "Generic Probe"
    protocol_name: str = "unknown"
    default_ports: list[int] = []
    priority: int = 50

    def can_probe(self, port: int, banner: str | None = None) -> bool:
        """Determines if this probe is appropriate for the target port or preliminary banner."""
        if port in self.default_ports:
            return True
        return False

    @abstractmethod
    async def probe(
        self,
        ip: str,
        port: int,
        timeout: float = 2.0,
        banner: str | None = None,
    ) -> ProbeResult | None:
        """
        Interacts with the open service port and returns structured probe telemetry.
        Returns None or ProbeResult(matched=False) if the service does not match.
        """
        raise NotImplementedError

    async def _safe_connect(
        self,
        ip: str,
        port: int,
        timeout: float = 2.0,
        ssl_ctx: ssl.SSLContext | None = None,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter] | None:
        """Helper to safely open an asynchronous TCP socket connection."""
        try:
            connect_fut = asyncio.open_connection(ip, port, ssl=ssl_ctx)
            reader, writer = await asyncio.wait_for(connect_fut, timeout=timeout)
            return reader, writer
        except Exception:
            return None
