"""Unit tests for NetSpecter Resilient HTTP Engine, Auth, Retries, and HTTP/2."""

from __future__ import annotations

import httpx
import pytest

from netspecter.core.http import (
    ResilientAsyncClient,
    create_http_client,
    parse_cookies,
    parse_headers,
)


def test_parse_headers():
    """Verify header parsing from lists and dictionaries."""
    # List format
    raw_list = [
        "Authorization: Bearer my-token-123",
        "X-Custom-Header: audit-mode",
        "InvalidHeaderNoColon",
    ]
    parsed = parse_headers(raw_list)
    assert parsed["Authorization"] == "Bearer my-token-123"
    assert parsed["X-Custom-Header"] == "audit-mode"
    assert parsed["InvalidHeaderNoColon"] == ""

    # Header with multiple colons
    complex_list = ["X-Redirect-URL: https://example.com:8443/callback"]
    parsed_complex = parse_headers(complex_list)
    assert parsed_complex["X-Redirect-URL"] == "https://example.com:8443/callback"

    # Dict format
    assert parse_headers({"User-Agent": "CustomAgent"}) == {"User-Agent": "CustomAgent"}
    assert parse_headers(None) == {}


def test_parse_cookies():
    """Verify cookie parsing from strings, lists, and dictionaries."""
    # Semicolon delimited string
    cookie_str = "session=xyz987; token=jwt-secret-token; auth=true"
    parsed = parse_cookies(cookie_str)
    assert parsed["session"] == "xyz987"
    assert parsed["token"] == "jwt-secret-token"
    assert parsed["auth"] == "true"

    # List of cookies
    cookie_list = ["session=abc123", "admin=1"]
    parsed_list = parse_cookies(cookie_list)
    assert parsed_list["session"] == "abc123"
    assert parsed_list["admin"] == "1"

    # None and Dict
    assert parse_cookies({"key": "val"}) == {"key": "val"}
    assert parse_cookies(None) == {}


@pytest.mark.asyncio
async def test_resilient_client_retry_on_429_rate_limit():
    """Verify exponential backoff retry when server throttles with 429."""
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        if call_count < 3:
            return httpx.Response(429, headers={"Retry-After": "0.05"}, text="Too Many Requests")
        return httpx.Response(200, text="Success after backoff")

    transport = httpx.MockTransport(handler)

    client = ResilientAsyncClient(
        transport=transport,
        max_retries=3,
        backoff_factor=0.01,
    )
    async with client:
        response = await client.get("https://example.com/api/test")
        assert response.status_code == 200
        assert response.text == "Success after backoff"
        assert call_count == 3


@pytest.mark.asyncio
async def test_resilient_client_retry_on_503_unavailable():
    """Verify retry when server momentarily fails with 503."""
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return httpx.Response(503, text="Service Unavailable")
        return httpx.Response(200, text="Restored")

    transport = httpx.MockTransport(handler)

    client = ResilientAsyncClient(
        transport=transport,
        max_retries=2,
        backoff_factor=0.01,
    )
    async with client:
        response = await client.get("https://example.com/service")
        assert response.status_code == 200
        assert response.text == "Restored"
        assert call_count == 2


@pytest.mark.asyncio
async def test_resilient_client_retry_on_network_timeout():
    """Verify retry when request encounters transient connection timeouts."""
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise httpx.ConnectTimeout("Connection timed out")
        return httpx.Response(200, text="Connected")

    transport = httpx.MockTransport(handler)

    client = ResilientAsyncClient(
        transport=transport,
        max_retries=2,
        backoff_factor=0.01,
    )
    async with client:
        response = await client.get("https://example.com/timeout-test")
        assert response.status_code == 200
        assert response.text == "Connected"
        assert call_count == 2


def test_create_http_client_factory():
    """Verify factory properly configures headers, cookies, HTTP/2, and limits."""
    client = create_http_client(
        headers=["Authorization: Bearer secret_token", "X-Auditor: NetSpecter"],
        cookies="session_id=12345; logged_in=true",
        timeout=15.0,
        http2=True,
        max_retries=4,
    )
    assert client.headers["authorization"] == "Bearer secret_token"
    assert client.headers["x-auditor"] == "NetSpecter"
    assert client.cookies.get("session_id") == "12345"
    assert client.cookies.get("logged_in") == "true"
    assert client.max_retries == 4


@pytest.mark.asyncio
async def test_resilient_client_max_timeout_retries_capped():
    """Verify timeout retries are capped at max_timeout_retries even if max_retries is higher."""
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        raise httpx.ConnectTimeout("Connection timed out repeatedly")

    transport = httpx.MockTransport(handler)

    client = ResilientAsyncClient(
        transport=transport,
        max_retries=5,
        max_timeout_retries=1,
        backoff_factor=0.01,
    )
    async with client:
        with pytest.raises(httpx.ConnectTimeout):
            await client.get("https://example.com/dead-host")

        # Initial attempt + exactly 1 retry = 2 attempts total (not 6)
        assert call_count == 2

