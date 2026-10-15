"""
NetSpecter HTTP Client Engine.
Provides configured asynchronous clients with resilient transport,
HTTP/2 multiplexing, and retry policies.
"""

from __future__ import annotations

from netspecter.core.http import ResilientAsyncClient, create_http_client


def get_async_http_client(
    verify_ssl: bool = False,
    follow_redirects: bool = True,
    timeout: float | None = None,
    proxy: str | None = None,
    http2: bool = True,
    headers: list[str] | dict[str, str] | None = None,
    cookies: list[str] | str | dict[str, str] | None = None,
    max_retries: int = 3,
    max_timeout_retries: int = 1,
) -> ResilientAsyncClient:
    """Creates a configured resilient asynchronous HTTP client."""
    return create_http_client(
        verify_ssl=verify_ssl,
        follow_redirects=follow_redirects,
        timeout=timeout,
        proxy=proxy,
        http2=http2,
        headers=headers,
        cookies=cookies,
        max_retries=max_retries,
        max_timeout_retries=max_timeout_retries,
    )
