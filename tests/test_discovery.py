"""
Tests for Network Discovery and Target Range Parsing.
"""

import pytest

from netspecter.discovery.ping import parse_target_network
from netspecter.discovery.vendor import lookup_mac_vendor


def test_parse_target_network_single_ip():
    res = parse_target_network("192.168.1.1")
    assert res == ["192.168.1.1"]


def test_parse_target_network_cidr():
    res = parse_target_network("192.168.1.0/29")
    # /29 has 8 addresses (6 usable host IPs)
    assert len(res) == 6
    assert "192.168.1.1" in res
    assert "192.168.1.6" in res


def test_parse_target_network_range():
    res = parse_target_network("10.0.0.1-5")
    assert res == ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"]


def test_parse_target_network_too_large():
    with pytest.raises(ValueError, match="too large"):
        parse_target_network("10.0.0.0/16")


def test_lookup_mac_vendor():
    assert "Raspberry Pi" in lookup_mac_vendor("b8:27:eb:11:22:33")
    assert "VMware" in lookup_mac_vendor("00-05-69-AA-BB-CC")
    assert "Apple" in lookup_mac_vendor("00:26:08:12:34:56")
    assert lookup_mac_vendor("AA:BB:CC:DD:EE:FF") == "Unknown / Unregistered"
    assert lookup_mac_vendor(None) == "Unknown"
