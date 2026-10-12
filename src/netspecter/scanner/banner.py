"""
NetSpecter Service Banner Grabber & Fingerprinting Engine.
Actively interacts with open TCP sockets to extract service identifiers,
protocol version strings, and application banners.
"""

from __future__ import annotations

import asyncio
import re
import ssl

from netspecter.core.models import ServiceInfo, WebFinding
from netspecter.scanner.probes.registry import get_default_probe_registry
from netspecter.scanner.signatures import get_default_service


async def grab_generic_banner(ip: str, port: int, timeout: float = 2.0) -> str | None:
    """Connects to a raw socket, waits for a greeting banner or sends a blank newline."""
    try:
        connect_fut = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(connect_fut, timeout=timeout)

        # Wait briefly for passive banner (e.g., SSH, FTP, SMTP send banner immediately)
        banner_bytes = b""
        try:
            banner_bytes = await asyncio.wait_for(reader.read(1024), timeout=timeout / 2)
        except TimeoutError:
            # If nothing received passively, send probe (Enter or HTTP GET)
            writer.write(b"\r\n\r\n")
            await writer.drain()
            try:
                banner_bytes = await asyncio.wait_for(reader.read(1024), timeout=timeout / 2)
            except TimeoutError:
                pass

        writer.close()
        await writer.wait_closed()

        if banner_bytes:
            return banner_bytes.decode("utf-8", errors="replace").strip()
    except Exception:
        pass
    return None


async def grab_http_banner(
    ip: str, port: int, use_tls: bool = False, timeout: float = 2.5
) -> ServiceInfo:
    """Probes an HTTP/HTTPS port using raw HTTP/1.1 request to capture Server and Powered-By headers."""
    service_name = "HTTPS" if use_tls else "HTTP"
    info = ServiceInfo(name=service_name, ssl_enabled=use_tls)

    try:
        ssl_ctx = None
        if use_tls:
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

        connect_fut = asyncio.open_connection(ip, port, ssl=ssl_ctx)
        reader, writer = await asyncio.wait_for(connect_fut, timeout=timeout)

        req = (
            f"HEAD / HTTP/1.1\r\n"
            f"Host: {ip}\r\n"
            f"User-Agent: NetSpecter/0.1.0\r\n"
            f"Connection: close\r\n\r\n"
        )
        writer.write(req.encode())
        await writer.drain()

        raw_resp = await asyncio.wait_for(reader.read(2048), timeout=timeout)
        writer.close()
        await writer.wait_closed()

        text = raw_resp.decode("utf-8", errors="replace")
        info.banner = text.split("\r\n\r\n")[0] if "\r\n\r\n" in text else text[:250]

        # Extract Server: header
        server_match = re.search(r"^Server:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
        if server_match:
            info.product = server_match.group(1).strip()

        # Extract X-Powered-By: header
        powered_match = re.search(r"^X-Powered-By:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
        if powered_match:
            info.extra_info = f"Powered-By: {powered_match.group(1).strip()}"

    except Exception:
        # If TLS failed on an HTTPS candidate, try non-TLS or keep default
        pass

    return info


async def identify_service(
    ip: str,
    port: int,
    timeout: float = 2.0,
    deep_probe: bool = True,
) -> ServiceInfo:
    """
    Identifies the service running on an open port by combining deep protocol
    probing, well-known signatures, and raw banner grabbing.
    """
    info, _ = await identify_service_with_findings(
        ip=ip, port=port, timeout=timeout, deep_probe=deep_probe
    )
    return info


async def identify_service_with_findings(
    ip: str,
    port: int,
    timeout: float = 2.0,
    deep_probe: bool = True,
) -> tuple[ServiceInfo, list[WebFinding]]:
    """
    Identifies the service running on an open port and extracts any high-confidence
    vulnerabilities or CVE correlations.
    """
    if deep_probe:
        registry = get_default_probe_registry()
        return await registry.probe_service(ip, port, timeout=timeout)

    default_name, is_tls_default = get_default_service(port)
    info = ServiceInfo(name=default_name, ssl_enabled=is_tls_default)

    # Web services (80, 443, 8080, 8443, 3000, 5000, 8000, etc.)
    if port in (80, 8080, 8000, 8888, 3000, 5000):
        http_info = await grab_http_banner(ip, port, use_tls=False, timeout=timeout)
        if http_info.banner:
            return http_info, []
    elif port in (443, 8443):
        https_info = await grab_http_banner(ip, port, use_tls=True, timeout=timeout)
        if https_info.banner:
            return https_info, []

    # Generic or protocol banner grabbing (SSH, FTP, SMTP, Redis, MySQL, etc.)
    banner = await grab_generic_banner(ip, port, timeout=timeout)
    if not banner:
        return info, []

    info.banner = banner[:300]

    # Fingerprint common protocols
    if banner.startswith("SSH-"):
        info.name = "SSH"
        info.product = banner.split()[0]
        match = re.match(r"SSH-[\d.]+-([^\s]+)", banner)
        if match:
            info.version = match.group(1)
    elif "FTP" in banner or banner.startswith("220 ") and "ftp" in banner.lower():
        info.name = "FTP"
        info.product = banner.replace("220 ", "").strip()
    elif (
        "SMTP" in banner
        or banner.startswith("220 ")
        and ("mail" in banner.lower() or "smtp" in banner.lower())
    ):
        info.name = "SMTP"
        info.product = banner.replace("220 ", "").strip()
    elif "mysql" in banner.lower() or "mariadb" in banner.lower():
        info.name = "MySQL/MariaDB"
        info.product = banner.strip()
    elif "redis" in banner.lower() or "-ERR" in banner:
        info.name = "Redis"
        info.product = "Redis In-Memory Datastore"

    return info, []
