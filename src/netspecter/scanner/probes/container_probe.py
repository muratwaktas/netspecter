"""
NetSpecter Container & Kubernetes Orchestrator API Probe.
Probes exposed Docker Daemon REST APIs (ports 2375, 2376) and Kubernetes Kubelet endpoints (ports 10250, 10255),
detecting unauthenticated container engine access and remote root compromise risks.
"""

from __future__ import annotations

import asyncio
import re
import ssl

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.models import ProbeResult


class ContainerProbe(BaseProbe):
    """Deep protocol analyzer for Docker Engine & Kubernetes Kubelet APIs."""

    name = "Docker & Kubernetes Container API Probe"
    protocol_name = "container_api"
    default_ports = [2375, 2376, 10250, 10255]
    priority = 24

    async def probe(
        self,
        ip: str,
        port: int,
        timeout: float = 2.5,
        banner: str | None = None,
    ) -> ProbeResult | None:
        """Sends HTTP request for /version or /pods to probe container engine status."""
        is_ssl = port in (2376, 10250)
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
            req_path = "/version" if port in (2375, 2376) else "/pods"
            http_req = (
                f"GET {req_path} HTTP/1.1\r\n"
                f"Host: {ip}:{port}\r\n"
                f"User-Agent: NetSpecter-Container-Audit/1.0\r\n"
                f"Accept: application/json\r\n"
                f"Connection: close\r\n\r\n"
            ).encode()

            writer.write(http_req)
            await writer.drain()

            raw_data = await asyncio.wait_for(reader.read(4096), timeout=timeout)
            text = raw_data.decode("utf-8", errors="ignore")

            if (
                "Docker" not in text
                and "ApiVersion" not in text
                and "kubelet" not in text.lower()
                and "PodList" not in text
            ):
                return None

            product = (
                "Docker Daemon REST API"
                if "Docker" in text or "ApiVersion" in text
                else "Kubernetes Kubelet API"
            )
            version = None

            # Try parsing Docker version from JSON body
            m = re.search(r'"Version":\s*"([^"]+)"', text)
            if m:
                version = m.group(1)

            os_match = re.search(r'"Os":\s*"([^"]+)"', text)
            os_name = os_match.group(1) if os_match else None

            extra = {
                "unauthenticated_api_exposed": True,
                "api_endpoint": req_path,
                "os": os_name,
                "is_critical_remote_takeover": True,
            }

            return ProbeResult(
                matched=True,
                service_name="docker" if "Docker" in product else "kubelet",
                product=product,
                version=version,
                banner=text.split("\r\n\r\n")[0] if "\r\n\r\n" in text else text[:100],
                ssl_enabled=is_ssl,
                os_family=os_name or "linux",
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
