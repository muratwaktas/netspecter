"""
NetSpecter Asynchronous Port Scanner.
High-throughput, non-blocking TCP connect scanner featuring banner grabbing,
latency tracking, and progress events.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable

from netspecter.core.config import settings
from netspecter.core.models import HostFinding, PortFinding, PortStatus, ServiceInfo, WebFinding
from netspecter.scanner.banner import identify_service
from netspecter.scanner.os_detect import guess_os_by_ports
from netspecter.scanner.udp_scanner import TOP_UDP_PORTS, scan_host_udp_ports


def parse_port_range(port_spec: str) -> list[int]:
    """
    Parses complex port specifications:
    - 'top20' / 'top-20' -> settings.top_20_ports
    - 'top100' / 'top-100' -> settings.top_100_ports
    - '80,443,8080'
    - '1-1024'
    - '22,80-90,443'
    """
    spec = port_spec.lower().strip()
    if spec in ("top20", "top-20"):
        return sorted(set(settings.top_20_ports))
    if spec in ("top100", "top-100"):
        return sorted(set(settings.top_100_ports))
    if spec in ("all", "1-65535"):
        return list(range(1, 65536))

    ports: set[int] = set()
    for token in spec.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            start_str, end_str = token.split("-")
            start, end = int(start_str), int(end_str)
            if start > end:
                start, end = end, start
            for p in range(max(1, start), min(65535, end) + 1):
                ports.add(p)
        else:
            p = int(token)
            if 1 <= p <= 65535:
                ports.add(p)

    return sorted(ports)


async def scan_single_port(
    ip: str,
    port: int,
    timeout: float = 1.5,
    grab_banner: bool = True,
    deep_probe: bool = True,
) -> PortFinding | None:
    """
    Probes a single TCP port using asyncio.open_connection.
    If open, grabs banner and runs deep protocol probes returning PortFinding; otherwise None.
    """
    start_time = time.perf_counter()
    try:
        connect_fut = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(connect_fut, timeout=timeout)
        elapsed_ms = (time.perf_counter() - start_time) * 1000

        writer.close()
        await writer.wait_closed()

        service = (
            await identify_service(ip, port, timeout=timeout, deep_probe=deep_probe)
            if grab_banner
            else None
        )

        return PortFinding(
            port=port,
            protocol="tcp",
            status=PortStatus.OPEN,
            service=service if service is not None else ServiceInfo(),
            response_time_ms=round(elapsed_ms, 2),
        )
    except (TimeoutError, ConnectionRefusedError, OSError):
        return None


async def scan_host_ports(
    ip: str,
    ports: list[int],
    concurrency: int = 200,
    timeout: float = 1.5,
    grab_banner: bool = True,
    deep_probe: bool = True,
    progress_callback: Callable[[int, int], None] | None = None,
) -> HostFinding:
    """
    Scans a list of ports on the specified target IP with concurrency control.
    """
    host = HostFinding(ip=ip, is_up=True)
    sem = asyncio.Semaphore(concurrency)
    completed_count = 0
    total_ports = len(ports)

    async def _worker(p: int) -> PortFinding | None:
        nonlocal completed_count
        async with sem:
            res = await scan_single_port(
                ip, p, timeout=timeout, grab_banner=grab_banner, deep_probe=deep_probe
            )
            completed_count += 1
            if progress_callback:
                progress_callback(completed_count, total_ports)
            return res

    tasks = [_worker(p) for p in ports]
    results = await asyncio.gather(*tasks, return_exceptions=False)

    open_ports = [r for r in results if r is not None]
    open_ports.sort(key=lambda x: x.port)
    host.ports = open_ports

    # Infer OS from deep probes if identified, otherwise fallback to port heuristics
    detected_os = None
    for p in open_ports:
        if p.service and p.service.os_family:
            detected_os = p.service.os_family
            break
    host.os_match = detected_os or guess_os_by_ports([p.port for p in open_ports])

    return host


async def scan_host_comprehensive(
    ip: str,
    tcp_ports: list[int] | None = None,
    udp_ports: list[int] | None = None,
    scan_udp: bool = False,
    concurrency: int = 150,
    timeout: float = 1.5,
    grab_banner: bool = True,
    deep_probe: bool = True,
    progress_callback: Callable[[int, int], None] | None = None,
) -> tuple[HostFinding, list[WebFinding]]:
    """
    Performs comprehensive port scanning across TCP and optionally UDP protocols,
    aggregating discovered services, OS fingerprints, and protocol-specific findings.
    """
    active_tcp_ports = tcp_ports if tcp_ports is not None else sorted(set(settings.top_100_ports))
    host = await scan_host_ports(
        ip=ip,
        ports=active_tcp_ports,
        concurrency=concurrency,
        timeout=timeout,
        grab_banner=grab_banner,
        deep_probe=deep_probe,
        progress_callback=progress_callback,
    )

    all_findings: list[WebFinding] = []
    if scan_udp:
        udp_candidates = udp_ports if udp_ports is not None else TOP_UDP_PORTS
        udp_host, udp_findings = await scan_host_udp_ports(
            ip=ip,
            ports=udp_candidates,
            timeout=timeout,
            concurrency=min(30, concurrency),
        )
        # Merge UDP ports into host findings
        host.ports.extend(udp_host.ports)
        all_findings.extend(udp_findings)

    return host, all_findings
