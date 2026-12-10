"""NetSpecter Enterprise Resilient HTTP Client Engine.

Provides an asynchronous HTTP client equipped with:
- HTTP/2 multiplexing support (via h2)
- Transparent exponential backoff with full jitter on 429 (Rate Limit) and 503 (Unavailable)
- Automatic retry on transient network errors (ConnectTimeout, ReadTimeout, ConnectError)
- Authenticated auditing support with custom headers (-H) and cookies (-C)
- Upstream proxy routing (Burp Suite, OWASP ZAP, Tor, SOCKS5)
"""

from __future__ import annotations

import asyncio
import random
from typing import Any
from urllib.parse import unquote

import httpx
from pydantic import BaseModel, Field

from netspecter.core.config import settings
from netspecter.core.logger import get_logger

logger = get_logger("core.http")


def parse_headers(raw_headers: list[str] | dict[str, str] | None) -> dict[str, str]:
    """Parse header inputs into a normalized key-value mapping.

    Supports:
        - list of strings: ["Authorization: Bearer token123", "X-Custom: val"]
        - dictionary: {"Authorization": "Bearer token123"}
    """
    if not raw_headers:
        return {}
    if isinstance(raw_headers, dict):
        return {str(k).strip(): str(v).strip() for k, v in raw_headers.items()}

    headers: dict[str, str] = {}
    for item in raw_headers:
        if not item or not item.strip():
            continue
        if ":" in item:
            name, _, value = item.partition(":")
            headers[name.strip()] = value.strip()
        else:
            headers[item.strip()] = ""
    return headers


def parse_cookies(raw_cookies: list[str] | str | dict[str, str] | None) -> dict[str, str]:
    """Parse cookie inputs into a normalized key-value mapping.

    Supports:
        - semicolon-delimited string: "session=xyz123; role=admin"
        - list of strings: ["session=xyz123", "auth=true"]
        - dictionary: {"session": "xyz123"}
    """
    if not raw_cookies:
        return {}
    if isinstance(raw_cookies, dict):
        return {str(k).strip(): str(v).strip() for k, v in raw_cookies.items()}

    cookies: dict[str, str] = {}
    items = [raw_cookies] if isinstance(raw_cookies, str) else raw_cookies

    for item in items:
        if not item or not item.strip():
            continue
        for chunk in item.split(";"):
            chunk = chunk.strip()
            if "=" in chunk:
                name, _, value = chunk.partition("=")
                cookies[name.strip()] = unquote(value.strip())
    return cookies


class HttpOptions(BaseModel):
    """Configuration options for the resilient HTTP client."""

    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)
    proxy: str | None = None
    timeout: float = 10.0
    http2: bool = True
    verify_ssl: bool = False
    follow_redirects: bool = True
    max_retries: int = 3
    backoff_factor: float = 0.5
    max_connections: int = 100
    max_keepalive_connections: int = 25
    user_agent: str | None = None


class ResilientAsyncClient(httpx.AsyncClient):
    """An asynchronous HTTP client with built-in retry and rate-limit backoff."""

    def __init__(
        self,
        *args: Any,
        max_retries: int = 3,
        backoff_factor: float = 0.5,
        retry_status_codes: tuple[int, ...] = (429, 503),
        max_timeout_retries: int = 1,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.max_retries = max(0, max_retries)
        self.backoff_factor = backoff_factor
        self.retry_status_codes = retry_status_codes
        self.max_timeout_retries = max(0, max_timeout_retries)

    async def send(
        self,
        request: httpx.Request,
        *args: Any,
        **kwargs: Any,
    ) -> httpx.Response:
        """Send an HTTP request with automatic exponential backoff on 429/503 and network errors."""
        # Pre-buffer request content so re-transmissions succeed across retries
        try:
            await request.aread()
        except Exception:
            pass

        attempt = 0
        while True:
            attempt += 1
            try:
                response = await super().send(request, *args, **kwargs)

                # Check for rate-limiting (429) or transient server outage (503)
                if response.status_code in self.retry_status_codes and attempt <= self.max_retries:
                    retry_after = response.headers.get("Retry-After")
                    retry_delay: float
                    if retry_after:
                        try:
                            retry_delay = float(retry_after)
                        except (ValueError, TypeError):
                            jitter = random.uniform(0.1, 0.35)
                            retry_delay = min(
                                self.backoff_factor * (2 ** (attempt - 1)) + jitter, 10.0
                            )
                    else:
                        jitter = random.uniform(0.1, 0.35)
                        retry_delay = min(self.backoff_factor * (2 ** (attempt - 1)) + jitter, 10.0)

                    logger.debug(
                        f"Target returned HTTP {response.status_code} for {request.url}. "
                        f"Backoff retrying in {retry_delay:.2f}s (attempt {attempt}/{self.max_retries})..."
                    )
                    await response.aclose()
                    await asyncio.sleep(retry_delay)
                    continue

                return response

            except (
                httpx.ConnectError,
                httpx.ConnectTimeout,
                httpx.ReadTimeout,
                httpx.WriteTimeout,
                httpx.PoolTimeout,
                httpx.RemoteProtocolError,
            ) as exc:
                is_timeout = isinstance(
                    exc,
                    (
                        httpx.ConnectTimeout,
                        httpx.ReadTimeout,
                        httpx.WriteTimeout,
                        httpx.PoolTimeout,
                    ),
                )
                effective_retries = (
                    min(self.max_retries, self.max_timeout_retries)
                    if is_timeout
                    else self.max_retries
                )
                if attempt <= effective_retries:
                    jitter = random.uniform(0.1, 0.35)
                    exc_delay: float = min(
                        self.backoff_factor * (2 ** (attempt - 1)) + jitter, 10.0
                    )
                    logger.debug(
                        f"Transient network glitch ({type(exc).__name__}) contacting {request.url}. "
                        f"Retrying in {exc_delay:.2f}s (attempt {attempt}/{effective_retries})..."
                    )
                    await asyncio.sleep(exc_delay)
                    continue
                # All retry attempts exhausted, re-raise original error
                raise


def create_http_client(
    options: HttpOptions | None = None,
    verify_ssl: bool = False,
    follow_redirects: bool = True,
    timeout: float | None = None,
    proxy: str | None = None,
    http2: bool = True,
    headers: list[str] | dict[str, str] | None = None,
    cookies: list[str] | str | dict[str, str] | None = None,
    max_retries: int = 3,
    backoff_factor: float = 0.5,
    max_timeout_retries: int = 1,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ResilientAsyncClient:
    """Factory creating a fully configured ResilientAsyncClient."""
    opts = options or HttpOptions()

    # Merge individual arguments over options if provided
    final_verify = verify_ssl if options is None else opts.verify_ssl
    final_redirects = follow_redirects if options is None else opts.follow_redirects
    final_timeout = timeout or opts.timeout or settings.http_timeout
    final_proxy = proxy or opts.proxy
    final_http2 = http2 if options is None else opts.http2
    final_retries = max_retries if options is None else opts.max_retries
    final_backoff = backoff_factor if options is None else opts.backoff_factor

    # Parse and combine headers
    parsed_headers = parse_headers(headers)
    all_headers = {
        "User-Agent": opts.user_agent or settings.user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
    }
    all_headers.update(opts.headers)
    all_headers.update(parsed_headers)

    # Parse and combine cookies
    parsed_cookies = parse_cookies(cookies)
    all_cookies = dict(opts.cookies)
    all_cookies.update(parsed_cookies)

    client_timeout = httpx.Timeout(final_timeout)
    client_limits = httpx.Limits(
        max_keepalive_connections=opts.max_keepalive_connections,
        max_connections=opts.max_connections,
    )

    client_kwargs: dict[str, Any] = {
        "headers": all_headers,
        "cookies": all_cookies if all_cookies else None,
        "timeout": client_timeout,
        "limits": client_limits,
        "max_retries": final_retries,
        "backoff_factor": final_backoff,
        "max_timeout_retries": max_timeout_retries,
    }

    if transport is not None:
        client_kwargs["transport"] = transport
        client_kwargs["trust_env"] = False
    else:
        client_kwargs["verify"] = final_verify
        client_kwargs["follow_redirects"] = final_redirects
        client_kwargs["proxy"] = final_proxy
        client_kwargs["http2"] = final_http2
        client_kwargs["trust_env"] = bool(final_proxy)

    return ResilientAsyncClient(**client_kwargs)
