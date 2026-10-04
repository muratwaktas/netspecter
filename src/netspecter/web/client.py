"""
NetSpecter HTTP Client Engine.
Provides an asynchronous, configured httpx.AsyncClient with security headers,
redirect policies, and connection pooling.
"""

from __future__ import annotations

import httpx

from netspecter.core.config import settings


def get_async_http_client(
    verify_ssl: bool = False,
    follow_redirects: bool = True,
    timeout: float | None = None,
) -> httpx.AsyncClient:
    """Creates a configured asynchronous HTTP client."""
    headers = {
        "User-Agent": settings.user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
    }
    client_timeout = httpx.Timeout(timeout or settings.http_timeout)

    return httpx.AsyncClient(
        headers=headers,
        verify=verify_ssl,
        follow_redirects=follow_redirects,
        timeout=client_timeout,
        limits=httpx.Limits(max_keepalive_connections=20, max_connections=50),
    )
