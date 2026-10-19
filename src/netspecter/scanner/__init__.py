"""
NetSpecter Scanner Package.
"""

from netspecter.scanner.banner import grab_generic_banner, grab_http_banner, identify_service
from netspecter.scanner.os_detect import guess_os_by_ports, guess_os_by_ttl
from netspecter.scanner.port_scanner import (
    parse_port_range,
    scan_host_comprehensive,
    scan_host_ports,
    scan_single_port,
)
from netspecter.scanner.signatures import WELL_KNOWN_PORTS, get_default_service
from netspecter.scanner.subnet_sweeper import expand_targets, probe_host_alive, sweep_subnet
from netspecter.scanner.udp_scanner import TOP_UDP_PORTS, scan_host_udp_ports, scan_single_udp_port

__all__ = [
    "TOP_UDP_PORTS",
    "WELL_KNOWN_PORTS",
    "expand_targets",
    "get_default_service",
    "grab_generic_banner",
    "grab_http_banner",
    "guess_os_by_ports",
    "guess_os_by_ttl",
    "identify_service",
    "parse_port_range",
    "probe_host_alive",
    "scan_host_comprehensive",
    "scan_host_ports",
    "scan_host_udp_ports",
    "scan_single_port",
    "scan_single_udp_port",
    "sweep_subnet",
]
