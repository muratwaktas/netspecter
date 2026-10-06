"""
NetSpecter API Specification Loader.
Handles loading and auto-discovering OpenAPI, Swagger, and GraphQL specifications
from local file paths, direct remote URLs, or target base origins.
"""

from __future__ import annotations

import logging
from pathlib import Path

from netspecter.core.http import create_http_client

logger = logging.getLogger("netspecter.api.loader")

COMMON_SPEC_PATHS = [
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/v2/api-docs",
    "/api-docs",
    "/swagger/v1/swagger.json",
    "/docs/openapi.json",
]


async def load_api_spec(
    target: str,
    headers: list[str] | dict[str, str] | None = None,
    cookies: list[str] | str | dict[str, str] | None = None,
    proxy: str | None = None,
    http2: bool = True,
    retries: int = 2,
    timeout: float = 10.0,
) -> tuple[str, str, str | None]:
    """
    Load specification content from a local file, direct spec URL, or auto-probed endpoints.

    Args:
        target: File path, direct URL to spec, or target base origin (e.g. https://example.com).
        headers: Optional custom HTTP headers.
        cookies: Optional custom HTTP cookies.
        proxy: Optional HTTP/SOCKS proxy.
        http2: Whether to enable HTTP/2.
        retries: Max retries on transient errors.
        timeout: Request timeout in seconds.

    Returns:
        tuple[raw_content, source_description, resolved_base_url]

    Raises:
        ValueError: If specification cannot be loaded or discovered.
    """
    # 1. Local file path check
    p = Path(target)
    if p.is_file():
        with open(p, encoding="utf-8") as f:
            return f.read(), str(p.resolve()), None

    # 2. Remote URL fetch
    client = create_http_client(
        proxy=proxy,
        http2=http2,
        headers=headers,
        cookies=cookies,
        max_retries=retries,
        timeout=timeout,
    )

    clean_target = target if target.startswith(("http://", "https://")) else f"https://{target}"

    async with client:
        # Check if URL directly points to JSON/YAML spec
        try:
            resp = await client.get(clean_target, follow_redirects=True)
            if resp.status_code == 200:
                ct = resp.headers.get("content-type", "").lower()
                text = resp.text
                if (
                    "json" in ct
                    or "yaml" in ct
                    or '"openapi"' in text
                    or '"swagger"' in text
                    or "openapi:" in text
                    or "swagger:" in text
                    or "__schema" in text
                ):
                    resolved_base = clean_target.rsplit("/", 1)[0]
                    return text, clean_target, resolved_base
        except Exception as e:
            logger.debug("Direct fetch error on %s: %s", clean_target, e)

        # Try common spec paths if base domain was passed
        base_origin = clean_target.rstrip("/")
        for path in COMMON_SPEC_PATHS:
            test_url = f"{base_origin}{path}"
            try:
                probe_resp = await client.get(test_url, follow_redirects=True)
                if probe_resp.status_code == 200:
                    text = probe_resp.text
                    if '"openapi"' in text or '"swagger"' in text or "openapi:" in text:
                        logger.info("Discovered active OpenAPI specification at: %s", test_url)
                        return text, test_url, base_origin
            except Exception:
                continue

    raise ValueError(
        f"Could not load or discover an OpenAPI/Swagger/GraphQL specification from '{target}'."
    )
