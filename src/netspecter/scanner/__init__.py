"""
NetSpecter Scanner Package.
"""

from netspecter.scanner.banner import grab_generic_banner, grab_http_banner, identify_service
from netspecter.scanner.os_detect import guess_os_by_ports, guess_os_by_ttl
from netspecter.scanner.port_scanner import parse_port_range, scan_host_ports, scan_single_port
from netspecter.scanner.signatures import WELL_KNOWN_PORTS, get_default_service

__all__ = [
    "WELL_KNOWN_PORTS",
    "get_default_service",
    "grab_generic_banner",
    "grab_http_banner",
    "guess_os_by_ports",
    "guess_os_by_ttl",
    "identify_service",
    "parse_port_range",
    "scan_host_ports",
    "scan_single_port",
]
