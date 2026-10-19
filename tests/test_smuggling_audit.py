"""
Tests for NetSpecter Enterprise HTTP Request Smuggling (HRS) Auditor.
Validates CL.TE, TE.CL, and TE.TE differential timing detection and mock socket mechanics.
"""

from __future__ import annotations

import asyncio

import pytest

from netspecter.core.models import RiskSeverity
from netspecter.web.smuggling_audit import (
    _build_cl_te_payload,
    _build_te_cl_payload,
    _build_te_te_space_payload,
    audit_request_smuggling,
)


class MockSocketStream:
    """Mock socket pair simulating front-end and back-end proxy delays."""

    def __init__(
        self, delay: float = 0.0, response_data: bytes = b"HTTP/1.1 200 OK\r\n\r\n"
    ) -> None:
        self.delay = delay
        self.response_data = response_data
        self.written_data = b""

    def write(self, data: bytes) -> None:
        self.written_data += data

    async def drain(self) -> None:
        pass

    async def read(self, n: int = 4096) -> bytes:
        if self.delay > 0:
            await asyncio.sleep(self.delay)
        return self.response_data

    def close(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass


def test_payload_construction() -> None:
    cl_te = _build_cl_te_payload("target.corp", "/")
    assert b"Content-Length: 4" in cl_te
    assert b"Transfer-Encoding: chunked" in cl_te
    assert b"1\r\nZ\r\nQ" in cl_te

    te_cl = _build_te_cl_payload("target.corp", "/api")
    assert b"Content-Length: 6" in te_cl
    assert b"Transfer-Encoding: chunked" in te_cl
    assert b"0\r\n\r\nX" in te_cl

    te_te = _build_te_te_space_payload("target.corp", "/")
    assert b"Transfer-Encoding : chunked" in te_te


@pytest.mark.asyncio
async def test_cl_te_differential_timing_detection() -> None:
    async def mock_connect(
        host: str, port: int, use_ssl: bool, timeout: float
    ) -> tuple[MockSocketStream, MockSocketStream]:
        stream = MockSocketStream(response_data=b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

        # When reading, if stream receives CL.TE probe, introduce differential delay
        original_write = stream.write

        def _delayed_write(data: bytes) -> None:
            original_write(data)
            if b"Content-Length: 4" in data and b"1\r\nZ\r\nQ" in data:
                # Backend desync blocks waiting for subsequent chunks
                stream.delay = 0.35

        stream.write = _delayed_write  # type: ignore[assignment]
        return stream, stream

    findings = await audit_request_smuggling(
        target_url="https://app.corp.internal/admin",
        timeout=1.0,
        differential_threshold=0.25,
        custom_connect=mock_connect,
    )

    assert len(findings) == 1
    f = findings[0]
    assert f.severity == RiskSeverity.CRITICAL
    assert "CL.TE" in f.title
    assert f.parameter == "CL.TE"
    assert f.cwe_id == "CWE-444"
    assert "Latency Differential" in (f.evidence or "")


@pytest.mark.asyncio
async def test_te_cl_differential_timing_detection() -> None:
    async def mock_connect(
        host: str, port: int, use_ssl: bool, timeout: float
    ) -> tuple[MockSocketStream, MockSocketStream]:
        stream = MockSocketStream(response_data=b"HTTP/1.1 200 OK\r\n\r\n")
        original_write = stream.write

        def _delayed_write(data: bytes) -> None:
            original_write(data)
            if b"Content-Length: 6" in data and b"0\r\n\r\nX" in data:
                stream.delay = 0.35

        stream.write = _delayed_write  # type: ignore[assignment]
        return stream, stream

    findings = await audit_request_smuggling(
        target_url="http://gateway.corp.internal/",
        timeout=1.0,
        differential_threshold=0.25,
        custom_connect=mock_connect,
    )

    assert len(findings) == 1
    f = findings[0]
    assert f.severity == RiskSeverity.CRITICAL
    assert "TE.CL" in f.title
    assert f.parameter == "TE.CL"


@pytest.mark.asyncio
async def test_smuggling_safe_server_no_differential() -> None:
    async def mock_connect(
        host: str, port: int, use_ssl: bool, timeout: float
    ) -> tuple[MockSocketStream, MockSocketStream]:
        # Fast normal HTTP/1.1 response without any backend hangs
        stream = MockSocketStream(
            delay=0.01, response_data=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
        )
        return stream, stream

    findings = await audit_request_smuggling(
        target_url="https://hardened.corp.internal/",
        timeout=1.0,
        differential_threshold=0.3,
        custom_connect=mock_connect,
    )

    assert findings == []
