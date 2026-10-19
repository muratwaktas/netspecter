"""
NetSpecter Subnet Sweeper & Host Discovery Engine.
Provides asynchronous CIDR subnet expansion, IP range parsing, and high-throughput
TCP SYN/connect-ack host discovery with reverse DNS resolution.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import time
from collections.abc import Callable

from netspecter.core.models import HostFinding

logger = logging.getLogger("netspecter.scanner.subnet")

# Default high-yield ports for host discovery (syn/ack/rst presence indicates active host)
DEFAULT_DISCOVERY_PORTS: list[int] = [80, 443, 22, 445, 135, 8080, 3389, 21, 53]


def expand_targets(target_spec: str, max_hosts: int = 4096) -> list[str]:
    """
    Expands diverse target specifications into individual IP addresses:
    - Single IP: '192.168.1.10'
    - Hostname: 'example.com'
    - CIDR notation: '192.168.1.0/24', '10.0.0.0/28'
    - Hyphenated IP range: '192.168.1.1-192.168.1.50' or '192.168.1.1-50'
    - Comma-delimited combinations: '192.168.1.1, 10.0.0.0/30'
    """
    targets: list[str] = []
    tokens = [t.strip() for t in target_spec.split(",") if t.strip()]

    for token in tokens:
        # Check for CIDR notation
        if "/" in token:
            try:
                network = ipaddress.ip_network(token, strict=False)
                # Use network.hosts() if available to skip network & broadcast
                hosts_iter = list(network.hosts()) if network.num_addresses > 2 else list(network)
                for ip in hosts_iter:
                    targets.append(str(ip))
                    if len(targets) >= max_hosts:
                        logger.warning(
                            "Target expansion reached safety limit of %d hosts", max_hosts
                        )
                        return targets
                continue
            except ValueError:
                pass

        # Check for range notation: '192.168.1.10-50' or '192.168.1.10-192.168.1.50'
        if "-" in token:
            parts = token.split("-", 1)
            start_str, end_str = parts[0].strip(), parts[1].strip()
            try:
                start_ip = ipaddress.ip_address(start_str)
                if "." in end_str or ":" in end_str:
                    end_ip = ipaddress.ip_address(end_str)
                else:
                    # Suffix notation like 192.168.1.10-50
                    if isinstance(start_ip, ipaddress.IPv4Address):
                        octets = start_str.split(".")
                        end_ip = ipaddress.ip_address(
                            f"{octets[0]}.{octets[1]}.{octets[2]}.{end_str}"
                        )
                    else:
                        end_ip = ipaddress.ip_address(end_str)

                start_int = int(start_ip)
                end_int = int(end_ip)
                if start_int > end_int:
                    start_int, end_int = end_int, start_int

                for ip_int in range(start_int, end_int + 1):
                    targets.append(str(ipaddress.ip_address(ip_int)))
                    if len(targets) >= max_hosts:
                        logger.warning(
                            "Target expansion reached safety limit of %d hosts", max_hosts
                        )
                        return targets
                continue
            except (ValueError, IndexError):
                pass

        # Fallback: single IP or domain
        targets.append(token)
        if len(targets) >= max_hosts:
            break

    return targets


async def _reverse_dns(ip: str, timeout: float = 1.0) -> str | None:
    """Non-blocking reverse DNS hostname lookup."""
    loop = asyncio.get_running_loop()
    try:
        return await asyncio.wait_for(
            loop.run_in_executor(None, lambda: socket.gethostbyaddr(ip)[0]),
            timeout=timeout,
        )
    except Exception:
        return None


async def probe_host_alive(
    ip: str,
    ports: list[int] | None = None,
    timeout: float = 1.0,
    resolve_hostname: bool = True,
) -> HostFinding | None:
    """
    Checks if a host is alive by probing common discovery ports.
    If ANY port connects (SYN-ACK) or explicitly refuses (RST), the host is alive.
    """
    discovery_ports = ports or DEFAULT_DISCOVERY_PORTS

    for port in discovery_ports:
        port_start = time.perf_counter()
        try:
            connect_fut = asyncio.open_connection(ip, port)
            reader, writer = await asyncio.wait_for(connect_fut, timeout=timeout)
            elapsed_ms = (time.perf_counter() - port_start) * 1000

            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

            hostname = await _reverse_dns(ip) if resolve_hostname else None
            return HostFinding(
                ip=ip,
                hostname=hostname,
                is_up=True,
                latency_ms=round(elapsed_ms, 2),
            )

        except ConnectionRefusedError:
            # Receiving RST packet from host kernel proves host IP is active and reachable!
            elapsed_ms = (time.perf_counter() - port_start) * 1000
            hostname = await _reverse_dns(ip) if resolve_hostname else None
            return HostFinding(
                ip=ip,
                hostname=hostname,
                is_up=True,
                latency_ms=round(elapsed_ms, 2),
            )

        except (TimeoutError, OSError):
            # Port timed out or unreachable, try next candidate discovery port
            continue

    return None


async def sweep_subnet(
    target_spec: str,
    ports: list[int] | None = None,
    timeout: float = 1.0,
    concurrency: int = 100,
    max_hosts: int = 4096,
    resolve_hostname: bool = True,
    progress_callback: Callable[[int, int], None] | None = None,
) -> list[HostFinding]:
    """
    Sweeps a subnet or IP range and discovers active hosts concurrently.
    """
    all_ips = expand_targets(target_spec, max_hosts=max_hosts)
    if not all_ips:
        return []

    alive_hosts: list[HostFinding] = []
    sem = asyncio.Semaphore(concurrency)
    completed = 0
    total = len(all_ips)

    async def _worker(ip: str) -> None:
        nonlocal completed
        async with sem:
            host = await probe_host_alive(
                ip,
                ports=ports,
                timeout=timeout,
                resolve_hostname=resolve_hostname,
            )
            completed += 1
            if progress_callback:
                progress_callback(completed, total)

            if host is not None:
                alive_hosts.append(host)

    tasks = [_worker(ip) for ip in all_ips]
    await asyncio.gather(*tasks)

    # Sort hosts by IP address
    def _ip_sort_key(h: HostFinding) -> int:
        try:
            return int(ipaddress.ip_address(h.ip))
        except ValueError:
            return 0

    alive_hosts.sort(key=_ip_sort_key)
    return alive_hosts
