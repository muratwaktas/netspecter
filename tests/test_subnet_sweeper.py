"""
Tests for NetSpecter Subnet Sweeper & Host Discovery.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from netspecter.scanner.subnet_sweeper import (
    expand_targets,
    probe_host_alive,
    sweep_subnet,
)


def test_expand_targets_single_ip() -> None:
    targets = expand_targets("192.168.1.15")
    assert targets == ["192.168.1.15"]


def test_expand_targets_cidr() -> None:
    targets = expand_targets("192.168.1.0/29")
    # /29 has 8 addresses, hosts() returns 6 (.1 to .6)
    assert len(targets) == 6
    assert "192.168.1.1" in targets
    assert "192.168.1.6" in targets


def test_expand_targets_range() -> None:
    targets = expand_targets("10.0.0.1-10.0.0.5")
    assert targets == ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"]

    targets_short = expand_targets("192.168.1.10-14")
    assert targets_short == [
        "192.168.1.10",
        "192.168.1.11",
        "192.168.1.12",
        "192.168.1.13",
        "192.168.1.14",
    ]


def test_expand_targets_comma_combination() -> None:
    targets = expand_targets("192.168.1.1, 10.0.0.1-2")
    assert targets == ["192.168.1.1", "10.0.0.1", "10.0.0.2"]


@pytest.mark.asyncio
async def test_probe_host_alive_success() -> None:
    mock_reader = AsyncMock()
    mock_writer = MagicMock()
    mock_writer.wait_closed = AsyncMock()

    with patch("asyncio.open_connection", return_value=(mock_reader, mock_writer)):
        with patch("netspecter.scanner.subnet_sweeper._reverse_dns", return_value="router.local"):
            host = await probe_host_alive("192.168.1.1", ports=[80], timeout=0.5)
            assert host is not None
            assert host.ip == "192.168.1.1"
            assert host.is_up is True
            assert host.hostname == "router.local"
            assert host.latency_ms >= 0.0


@pytest.mark.asyncio
async def test_probe_host_alive_connection_refused_is_alive() -> None:
    # Receiving RST / ConnectionRefusedError confirms host IP is alive on network
    with patch("asyncio.open_connection", side_effect=ConnectionRefusedError("Connection refused")):
        host = await probe_host_alive(
            "192.168.1.1", ports=[80], timeout=0.5, resolve_hostname=False
        )
        assert host is not None
        assert host.ip == "192.168.1.1"
        assert host.is_up is True


@pytest.mark.asyncio
async def test_probe_host_alive_timeout_is_dead() -> None:
    with patch("asyncio.open_connection", side_effect=TimeoutError()):
        host = await probe_host_alive("192.168.1.99", ports=[80, 443], timeout=0.1)
        assert host is None


@pytest.mark.asyncio
async def test_sweep_subnet_orchestration() -> None:
    fake_host = MagicMock()
    fake_host.ip = "192.168.1.1"
    fake_host.is_up = True

    with patch(
        "netspecter.scanner.subnet_sweeper.probe_host_alive", new=AsyncMock(return_value=fake_host)
    ):
        alive = await sweep_subnet("192.168.1.1-2", timeout=0.2, concurrency=5)
        assert len(alive) == 2
