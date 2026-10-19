"""
NetSpecter HTTP/HTTPS Deep Protocol Probe.
Actively interacts with web services using HTTP/1.1 requests to extract Server banners,
application frameworks, HTML page titles, WAF signatures, and security headers.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.cpe import generate_cpe_23
from netspecter.scanner.probes.models import ProbeResult

SERVER_VERSION_REGEX = re.compile(
    r"^([A-Za-z0-9_\-\.\+]+)(?:/([\d\.\-\+a-zA-Z_]+))?", re.IGNORECASE
)
TITLE_REGEX = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


class HttpProbe(BaseProbe):
    """Deep probe for HTTP and HTTPS web services."""

    name = "HTTP Protocol Probe"
    protocol_name = "http"
    default_ports = [80, 8080, 8000, 8888, 3000, 5000, 9000, 9090, 8081, 8088]
    priority = 10

    def can_probe(self, port: int, banner: str | None = None) -> bool:
        if port in self.default_ports:
            return True
        if banner and any(kw in banner for kw in ("HTTP/", "html", "Server:", "<html>")):
            return True
        return False

    async def probe(
        self,
        ip: str,
        port: int,
        timeout: float = 2.5,
        banner: str | None = None,
    ) -> ProbeResult | None:
        conn = await self._safe_connect(ip, port, timeout=timeout)
        if not conn:
            return None
        reader, writer = conn

        req = (
            f"GET / HTTP/1.1\r\n"
            f"Host: {ip}:{port}\r\n"
            f"User-Agent: NetSpecter/1.0 (+https://github.com/netspecter)\r\n"
            f"Accept: text/html,application/xhtml+xml,*/*\r\n"
            f"Connection: close\r\n\r\n"
        )

        raw_resp = b""
        try:
            writer.write(req.encode("utf-8"))
            await writer.drain()

            raw_resp = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        except Exception:
            pass
        finally:
            writer.close()
            await writer.wait_closed()

        if not raw_resp or b"HTTP/" not in raw_resp:
            return None

        text = raw_resp.decode("utf-8", errors="replace")
        header_part = text.split("\r\n\r\n")[0] if "\r\n\r\n" in text else text[:1000]
        body_part = text.split("\r\n\r\n")[1] if "\r\n\r\n" in text else ""

        # Parse status line: HTTP/1.1 200 OK
        status_line = header_part.splitlines()[0] if header_part.splitlines() else "HTTP/1.1"
        status_code = None
        status_m = re.search(r"HTTP/\d\.\d\s+(\d{3})", status_line)
        if status_m:
            status_code = int(status_m.group(1))

        # Parse headers
        headers: dict[str, str] = {}
        for line in header_part.splitlines()[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        server_header = headers.get("server")
        powered_by = headers.get("x-powered-by")
        title_match = TITLE_REGEX.search(body_part)
        html_title = title_match.group(1).strip() if title_match else None

        product = None
        version = None
        if server_header:
            first_token = server_header.split()[0]
            m = SERVER_VERSION_REGEX.match(first_token)
            if m:
                product = m.group(1)
                version = m.group(2)
            else:
                product = server_header.split("/")[0]

        cpe = generate_cpe_23(product, version)

        # WAF/CDN Detection
        waf_detected = None
        if "cloudflare" in (server_header or "").lower() or "cf-ray" in headers:
            waf_detected = "Cloudflare"
        elif "cloudfront" in (server_header or "").lower() or "x-amz-cf-id" in headers:
            waf_detected = "AWS CloudFront"
        elif "akamai" in (server_header or "").lower():
            waf_detected = "Akamai"

        metadata: dict[str, Any] = {
            "status_code": status_code,
            "status_line": status_line,
            "server_header": server_header,
            "x_powered_by": powered_by,
            "html_title": html_title,
            "waf_cdn": waf_detected,
            "content_type": headers.get("content-type"),
            "content_length": headers.get("content-length"),
            "hsts_enabled": "strict-transport-security" in headers,
        }

        extra_parts = []
        if status_code:
            extra_parts.append(f"HTTP {status_code}")
        if html_title:
            extra_parts.append(f"Title: '{html_title[:40]}'")
        if waf_detected:
            extra_parts.append(f"CDN: {waf_detected}")

        return ProbeResult(
            matched=True,
            service_name="HTTP",
            product=product or "HTTP Web Server",
            version=version,
            extra_info=" | ".join(extra_parts) if extra_parts else status_line,
            banner=header_part[:200],
            cpe=cpe,
            metadata=metadata,
        )
