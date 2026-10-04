"""
Tests for Port Parsing, Service Signatures, and OS Fingerprinting.
"""

from netspecter.scanner.os_detect import guess_os_by_ports, guess_os_by_ttl
from netspecter.scanner.port_scanner import parse_port_range
from netspecter.scanner.signatures import get_default_service


def test_parse_port_range_presets():
    top20 = parse_port_range("top20")
    assert len(top20) == 20
    assert 80 in top20
    assert 443 in top20
    assert 22 in top20

    top100 = parse_port_range("top-100")
    assert len(top100) > 80
    assert 3306 in top100


def test_parse_port_range_custom_tokens():
    ports = parse_port_range("80, 443, 8080-8083")
    assert ports == [80, 443, 8080, 8081, 8082, 8083]


def test_get_default_service():
    name, is_tls = get_default_service(443)
    assert name == "HTTPS"
    assert is_tls is True

    name2, is_tls2 = get_default_service(22)
    assert name2 == "SSH"
    assert is_tls2 is False


def test_os_detection_heuristics():
    assert "Linux" in guess_os_by_ttl(64)
    assert "Windows" in guess_os_by_ttl(128)
    assert "Cisco" in guess_os_by_ttl(255)

    assert "Windows" in (guess_os_by_ports([135, 445, 80]) or "")
    assert "Linux" in (guess_os_by_ports([22, 80, 443]) or "")
