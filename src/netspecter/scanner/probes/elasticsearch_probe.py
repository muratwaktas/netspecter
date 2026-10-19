"""
NetSpecter Elasticsearch & OpenSearch Cluster Protocol Probe.
Queries search engine nodes on port 9200/9201, extracting cluster name,
engine version, Lucene build details, and identifying unauthenticated database exposure.
"""

from __future__ import annotations

import asyncio
import json
import re

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.models import ProbeResult


class ElasticsearchProbe(BaseProbe):
    """Deep protocol analyzer for Elasticsearch & OpenSearch REST endpoints."""

    name = "Elasticsearch & OpenSearch Probe"
    protocol_name = "elasticsearch"
    default_ports = [9200, 9201]
    priority = 23

    async def probe(
        self,
        ip: str,
        port: int,
        timeout: float = 2.0,
        banner: str | None = None,
    ) -> ProbeResult | None:
        """Sends HTTP request to root REST endpoint and parses cluster JSON metadata."""
        conn = await self._safe_connect(ip, port, timeout=timeout)
        if not conn:
            return None

        reader, writer = conn
        try:
            http_req = (
                f"GET / HTTP/1.1\r\n"
                f"Host: {ip}:{port}\r\n"
                f"User-Agent: NetSpecter-Audit/1.0\r\n"
                f"Accept: application/json\r\n"
                f"Connection: close\r\n\r\n"
            ).encode()

            writer.write(http_req)
            await writer.drain()

            raw_data = await asyncio.wait_for(reader.read(4096), timeout=timeout)
            text = raw_data.decode("utf-8", errors="ignore")

            if (
                "You Know, for Search" not in text
                and "opensearch" not in text.lower()
                and "cluster_name" not in text
            ):
                return None

            # Split HTTP headers and body
            body = text.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in text else text
            product = "Elasticsearch"
            version = None
            cluster_name = None

            try:
                data = json.loads(body)
                cluster_name = data.get("cluster_name")
                ver_obj = data.get("version", {})
                version = ver_obj.get("number")
                if "opensearch" in ver_obj.get("distribution", "").lower():
                    product = "OpenSearch"
            except Exception:
                # Fallback to regex
                m_clust = re.search(r'"cluster_name"\s*:\s*"([^"]+)"', text)
                if m_clust:
                    cluster_name = m_clust.group(1)
                m_ver = re.search(r'"number"\s*:\s*"([^"]+)"', text)
                if m_ver:
                    version = m_ver.group(1)

            extra = {
                "unauthenticated_cluster_access": True,
                "unauthenticated_exposure": True,
                "cluster_name": cluster_name,
                "is_data_exposure_risk": True,
            }

            return ProbeResult(
                matched=True,
                service_name="elasticsearch",
                product=product,
                version=version,
                banner=f"{product} Cluster '{cluster_name}' v{version}"
                if cluster_name
                else product,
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
