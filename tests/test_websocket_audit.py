"""
Comprehensive Unit Tests for NetSpecter WebSocket Security Auditor.
Validates RFC 6455 handshake verification, Cross-Site WebSocket Hijacking (CSWSH),
insecure transport detection, and origin validation enforcement.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from netspecter.core.models import RiskSeverity
from netspecter.web.websocket_audit import (
    _is_valid_ws_handshake,
    audit_websocket_endpoint,
    compute_websocket_accept,
    generate_websocket_key,
)


def test_rfc6455_key_and_accept_computation():
    key = generate_websocket_key()
    assert len(key) == 24  # 16 bytes base64 encoded
    assert key.endswith("==")

    # Standard RFC 6455 test vector
    test_key = "dGhlIHNhbXBsZSBub25jZQ=="
    expected_accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    computed = compute_websocket_accept(test_key)
    assert computed == expected_accept


def test_is_valid_ws_handshake():
    # 1. Status 101
    resp_101 = MagicMock(spec=httpx.Response)
    resp_101.status_code = 101
    resp_101.headers = httpx.Headers({"Connection": "Upgrade", "Upgrade": "websocket"})
    assert _is_valid_ws_handshake(resp_101, "test-key") is True

    # 2. Status 200 with matching Sec-WebSocket-Accept
    key = "dGhlIHNhbXBsZSBub25jZQ=="
    accept = compute_websocket_accept(key)
    resp_200 = MagicMock(spec=httpx.Response)
    resp_200.status_code = 200
    resp_200.headers = httpx.Headers({"Sec-WebSocket-Accept": accept})
    assert _is_valid_ws_handshake(resp_200, key) is True

    # 3. Non-WS response (404 Not Found)
    resp_404 = MagicMock(spec=httpx.Response)
    resp_404.status_code = 404
    resp_404.headers = httpx.Headers({})
    assert _is_valid_ws_handshake(resp_404, key) is False


@pytest.mark.asyncio
async def test_audit_websocket_cswsh_detected():
    """Server accepts 101 Switching Protocols for both legit and untrusted Origin."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    def side_effect(url, headers=None, **kwargs):
        headers = headers or {}
        key = headers.get("Sec-WebSocket-Key", "")
        accept = compute_websocket_accept(key)

        resp = MagicMock(spec=httpx.Response)
        # Server accepts all origins without validation
        resp.status_code = 101
        resp.headers = httpx.Headers(
            {
                "Connection": "Upgrade",
                "Upgrade": "websocket",
                "Sec-WebSocket-Accept": accept,
            }
        )
        return resp

    mock_client.get = AsyncMock(side_effect=side_effect)

    findings = await audit_websocket_endpoint(
        client=mock_client,
        target_url="https://target.corp/ws",
        custom_paths=[""],
    )

    cswsh_findings = [
        f
        for f in findings
        if "cswsh" in f.title.lower() or "cross-site websocket hijacking" in f.title.lower()
    ]
    assert len(cswsh_findings) == 1
    f = cswsh_findings[0]
    assert f.severity == RiskSeverity.HIGH
    assert f.cwe_id == "CWE-1385"
    assert "evil-attacker.corp" in (f.evidence or "")
    assert "https://target.corp/ws" in f.endpoint


@pytest.mark.asyncio
async def test_audit_websocket_origin_enforced_safe():
    """Server accepts legit origin with 101, but rejects evil origin with 403 Forbidden."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    def side_effect(url, headers=None, **kwargs):
        headers = headers or {}
        origin = headers.get("Origin", "")
        key = headers.get("Sec-WebSocket-Key", "")
        version = headers.get("Sec-WebSocket-Version", "")

        resp = MagicMock(spec=httpx.Response)
        if origin == "https://target.corp" and version == "13":
            resp.status_code = 101
            resp.headers = httpx.Headers(
                {
                    "Connection": "Upgrade",
                    "Upgrade": "websocket",
                    "Sec-WebSocket-Accept": compute_websocket_accept(key),
                }
            )
        elif version != "13":
            resp.status_code = 426
            resp.headers = httpx.Headers({"Sec-WebSocket-Version": "13"})
        else:
            # Rejects unauthorized origin
            resp.status_code = 403
            resp.headers = httpx.Headers({})
        return resp

    mock_client.get = AsyncMock(side_effect=side_effect)

    findings = await audit_websocket_endpoint(
        client=mock_client,
        target_url="https://target.corp/ws",
        custom_paths=[""],
    )

    # CSWSH must not be reported when Origin validation is properly enforced
    cswsh_findings = [f for f in findings if "cswsh" in f.title.lower()]
    assert len(cswsh_findings) == 0


@pytest.mark.asyncio
async def test_audit_websocket_insecure_transport():
    """Unencrypted ws:// or http:// endpoint accepts WebSocket upgrades over public internet."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    def side_effect(url, headers=None, **kwargs):
        headers = headers or {}
        key = headers.get("Sec-WebSocket-Key", "")
        origin = headers.get("Origin", "")

        resp = MagicMock(spec=httpx.Response)
        if origin == "http://public-target.corp":
            resp.status_code = 101
            resp.headers = httpx.Headers(
                {
                    "Connection": "Upgrade",
                    "Upgrade": "websocket",
                    "Sec-WebSocket-Accept": compute_websocket_accept(key),
                }
            )
        else:
            resp.status_code = 403
            resp.headers = httpx.Headers({})
        return resp

    mock_client.get = AsyncMock(side_effect=side_effect)

    findings = await audit_websocket_endpoint(
        client=mock_client,
        target_url="http://public-target.corp/ws",
        custom_paths=[""],
    )

    transport_findings = [
        f for f in findings if "insecure plaintext" in f.title.lower() or "ws://" in f.title.lower()
    ]
    assert len(transport_findings) == 1
    tf = transport_findings[0]
    assert tf.severity == RiskSeverity.MEDIUM
    assert tf.cwe_id == "CWE-319"


@pytest.mark.asyncio
async def test_audit_websocket_resilient_to_connection_errors():
    """Network errors or non-responsive servers must be handled gracefully."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)
    mock_client.get = AsyncMock(side_effect=httpx.ConnectError("Connection refused"))

    findings = await audit_websocket_endpoint(
        client=mock_client,
        target_url="https://target.corp",
        custom_paths=["/ws", "/websocket"],
    )

    assert findings == []
