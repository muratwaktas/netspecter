"""
NetSpecter Host Discovery & Ping Sweeper.
Performs high-performance asynchronous host discovery across single IPs,
CIDR ranges (e.g., 192.168.1.0/24), and hostnames.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
from collections.abc import AsyncGenerator

from netspecter.core.models import HostFinding


def parse_target_network(target: str) -> list[str]:
    """
    Parses various target formats into a list of IPv4 strings:
    - Single IP: '192.168.1.1'
    - CIDR block: '192.168.1.0/28'
    - Hostname: 'example.com' (resolved to IP)
    - IP Range: '192.168.1.1-192.168.1.10'
    """
    target = target.strip()

    # Range format: 192.168.1.1-192.168.1.10
    if "-" in target and not target.startswith("-"):
        parts = target.split("-")
        if len(parts) == 2:
            start_ip = ipaddress.IPv4Address(parts[0].strip())
            # Support either full IP or just ending octet (e.g. 192.168.1.1-50)
            if "." in parts[1]:
                end_ip = ipaddress.IPv4Address(parts[1].strip())
            else:
                octets = str(start_ip).split(".")
                octets[3] = parts[1].strip()
                end_ip = ipaddress.IPv4Address(".".join(octets))

            return [str(ipaddress.IPv4Address(ip)) for ip in range(int(start_ip), int(end_ip) + 1)]

    # CIDR format: 192.168.1.0/24
    if "/" in target:
        net = ipaddress.ip_network(target, strict=False)
        # Avoid exploding huge ranges unintentionally
        if net.num_addresses > 1024:
            raise ValueError(
                f"CIDR range too large ({net.num_addresses} hosts). Max allowed is /22 (1024 hosts)."
            )
        # Return all usable host addresses (skip net & broadcast for /24 or larger)
        if net.prefixlen <= 30:
            return [str(ip) for ip in net.hosts()]
        return [str(ip) for ip in net]

    # Hostname or Single IP
    try:
        ipaddress.IPv4Address(target)
        return [target]
    except ValueError:
        # Resolve hostname
        try:
            resolved_ip = socket.gethostbyname(target)
            return [resolved_ip]
        except socket.gaierror as e:
            raise ValueError(f"Could not resolve hostname '{target}': {e}") from e


async def check_host_live(
    ip: str,
    probe_ports: list[int] | None = None,
    timeout: float = 1.0,
) -> tuple[bool, float, str | None]:
    """
    Asynchronously probes an IP to determine if it is responsive.
    Attempts quick TCP handshakes across high-frequency ports (80, 443, 22, 445, 135).
    Returns (is_up, latency_ms, hostname).
    """
    if probe_ports is None:
        probe_ports = [80, 443, 22, 445, 135, 8080, 53]

    start_time = time.perf_counter()
    is_live = False

    async def _probe_port(port: int) -> bool:
        try:
            connect_fut = asyncio.open_connection(ip, port)
            reader, writer = await asyncio.wait_for(connect_fut, timeout=timeout)
            writer.close()
            await writer.wait_closed()
            return True
        except (TimeoutError, ConnectionRefusedError, OSError):
            # Note: ConnectionRefusedError still implies the host IP is active and rejecting the port!
            return False

    tasks = [_probe_port(p) for p in probe_ports]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    elapsed_ms = (time.perf_counter() - start_time) * 1000

    # If any port answered or if we can establish connectivity
    if any(res is True for res in results):
        is_live = True
    else:
        # Fallback check: attempt a basic connection where connection refused indicates active host
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setblocking(False)
            s.settimeout(timeout)
            # Try port 80; if errno is ECONNREFUSED (10061 on Windows), host is UP!
            loop = asyncio.get_running_loop()
            res = await loop.run_in_executor(None, s.connect_ex, (ip, 80))
            s.close()
            # 0 = open, 10061/111 = ECONNREFUSED (host is alive and replied with RST)
            if res in (0, 10061, 111):
                is_live = True
        except Exception:
            pass

    # Reverse DNS lookup
    hostname = None
    if is_live:
        try:
            loop = asyncio.get_running_loop()
            host_info = await loop.run_in_executor(None, socket.gethostbyaddr, ip)
            hostname = host_info[0]
        except Exception:
            hostname = None

    return is_live, round(elapsed_ms, 2), hostname


async def discover_hosts(
    target: str,
    concurrency: int = 50,
    timeout: float = 1.0,
) -> AsyncGenerator[HostFinding, None]:
    """
    Discovers all live hosts in the target specification.
    Yields HostFinding objects as they respond.
    """
    ip_list = parse_target_network(target)
    sem = asyncio.Semaphore(concurrency)

    async def _worker(ip: str) -> HostFinding | None:
        async with sem:
            is_up, latency, hostname = await check_host_live(ip, timeout=timeout)
            if is_up:
                return HostFinding(
                    ip=ip,
                    hostname=hostname,
                    is_up=True,
                    latency_ms=latency,
                )
            return None

    tasks = [asyncio.create_task(_worker(ip)) for ip in ip_list]
    for task in asyncio.as_completed(tasks):
        res = await task
        if res is not None:
            yield res
