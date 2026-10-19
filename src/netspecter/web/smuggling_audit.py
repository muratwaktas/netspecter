"""
NetSpecter Enterprise HTTP Request Smuggling (HRS) & HTTP Desync Auditor.
Performs raw TCP/TLS socket-level differential timing audits against front-end / back-end proxies.
Tests CL.TE, TE.CL, and TE.TE Transfer-Encoding obfuscations based on PortSwigger research standards.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
import time
from collections.abc import Callable
from typing import Any, NamedTuple
from urllib.parse import urlparse

from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.web.smuggling_audit")


class SmugglingVector(NamedTuple):
    name: str
    vector_type: str  # "CL.TE", "TE.CL", "TE.TE"
    description: str
    payload_builder: Callable[[str, str], bytes]


def _build_cl_te_payload(host: str, path: str) -> bytes:
    """
    Constructs a differential timing CL.TE probe.
    Front-end sees Content-Length: 4 and forwards '1\\r\\nZ'.
    Back-end sees Transfer-Encoding: chunked and blocks waiting for next chunk or '0\\r\\n\\r\\n'.
    """
    request = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetSpecter/Enterprise\r\n"
        "Accept: */*\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: 4\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "1\r\n"
        "Z\r\n"
        "Q"
    )
    return request.encode("latin-1")


def _build_te_cl_payload(host: str, path: str) -> bytes:
    """
    Constructs a differential timing TE.CL probe.
    Front-end sees Transfer-Encoding: chunked and forwards terminating chunk.
    Back-end sees Content-Length: 6 and blocks waiting for remaining body bytes.
    """
    request = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetSpecter/Enterprise\r\n"
        "Accept: */*\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: 6\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "0\r\n"
        "\r\n"
        "X"
    )
    return request.encode("latin-1")


def _build_te_te_space_payload(host: str, path: str) -> bytes:
    """TE.TE Obfuscation: Space before colon 'Transfer-Encoding : chunked'."""
    request = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetSpecter/Enterprise\r\n"
        "Content-Length: 4\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Transfer-Encoding : chunked\r\n"
        "\r\n"
        "1\r\n"
        "Z\r\n"
        "Q"
    )
    return request.encode("latin-1")


def _build_te_te_tab_payload(host: str, path: str) -> bytes:
    """TE.TE Obfuscation: Tab character in Transfer-Encoding header."""
    request = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetSpecter/Enterprise\r\n"
        "Content-Length: 4\r\n"
        "Transfer-Encoding:\tchunked\r\n"
        "\r\n"
        "1\r\n"
        "Z\r\n"
        "Q"
    )
    return request.encode("latin-1")


def _build_te_te_dual_payload(host: str, path: str) -> bytes:
    """TE.TE Obfuscation: Duplicate Transfer-Encoding with conflicting identity token."""
    request = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetSpecter/Enterprise\r\n"
        "Content-Length: 4\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Transfer-encoding: identity\r\n"
        "\r\n"
        "1\r\n"
        "Z\r\n"
        "Q"
    )
    return request.encode("latin-1")


SMUGGLING_VECTORS: list[SmugglingVector] = [
    SmugglingVector(
        name="CL.TE HTTP Desync (Front-end CL, Back-end TE)",
        vector_type="CL.TE",
        description=(
            "Front-end reverse proxy prioritizes Content-Length while back-end application server "
            "prioritizes Transfer-Encoding. An attacker can smuggle arbitrary HTTP requests through the front-end boundary."
        ),
        payload_builder=_build_cl_te_payload,
    ),
    SmugglingVector(
        name="TE.CL HTTP Desync (Front-end TE, Back-end CL)",
        vector_type="TE.CL",
        description=(
            "Front-end reverse proxy prioritizes Transfer-Encoding while back-end application server "
            "prioritizes Content-Length. Permits request queue hijacking, credential interception, and cache poisoning."
        ),
        payload_builder=_build_te_cl_payload,
    ),
    SmugglingVector(
        name="TE.TE Obfuscation (Space Delimiter)",
        vector_type="TE.TE",
        description=(
            "Front-end and back-end handle whitespace before header colon differently ('Transfer-Encoding : chunked'). "
            "Causes one proxy layer to discard chunked framing and desynchronize request pipelining."
        ),
        payload_builder=_build_te_te_space_payload,
    ),
    SmugglingVector(
        name="TE.TE Obfuscation (Horizontal Tab)",
        vector_type="TE.TE",
        description=(
            "Proxies handle horizontal tab characters in Transfer-Encoding value differently ('Transfer-Encoding:\\tchunked'). "
            "Allows bypass of front-end WAF inspection and unauthorized back-end access."
        ),
        payload_builder=_build_te_te_tab_payload,
    ),
    SmugglingVector(
        name="TE.TE Obfuscation (Conflicting Identity Header)",
        vector_type="TE.TE",
        description=(
            "Duplicate Transfer-Encoding headers with conflicting 'identity' parameter bypass normalization "
            "and create desynchronization between proxy layers."
        ),
        payload_builder=_build_te_te_dual_payload,
    ),
]


async def _send_raw_http(
    host: str,
    port: int,
    use_ssl: bool,
    raw_payload: bytes,
    timeout: float,
    custom_connect: Any = None,
) -> tuple[float, bytes, int | None]:
    """
    Transmits raw HTTP/1.1 bytes directly over TCP/TLS socket and measures exact latency.
    Returns (elapsed_seconds, response_bytes, status_code).
    """
    start_time = time.perf_counter()
    reader: asyncio.StreamReader | None = None
    writer: asyncio.StreamWriter | None = None

    try:
        if custom_connect is not None:
            reader, writer = await custom_connect(host, port, use_ssl, timeout)
        else:
            ssl_ctx: ssl.SSLContext | None = None
            if use_ssl:
                ssl_ctx = ssl.create_default_context()
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE

            connect_coro = asyncio.open_connection(host, port, ssl=ssl_ctx)
            reader, writer = await asyncio.wait_for(connect_coro, timeout=timeout)

        if reader is None or writer is None:
            elapsed = time.perf_counter() - start_time
            return elapsed, b"", None

        writer.write(raw_payload)
        await writer.drain()

        # Read available response
        raw_response = b""
        try:
            read_coro = reader.read(4096)
            raw_response = await asyncio.wait_for(read_coro, timeout=timeout)
        except TimeoutError:
            pass

        elapsed = time.perf_counter() - start_time

        # Extract HTTP status code if received
        status_code: int | None = None
        if raw_response.startswith(b"HTTP/"):
            parts = raw_response.split(b" ", 2)
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])

        return elapsed, raw_response, status_code

    except TimeoutError:
        elapsed = time.perf_counter() - start_time
        return elapsed, b"", None
    except Exception as e:
        logger.debug("Raw socket error connecting to %s:%d: %s", host, port, e)
        elapsed = time.perf_counter() - start_time
        return elapsed, b"", None
    finally:
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=1.5)
            except Exception:
                pass


async def audit_request_smuggling(
    target_url: str,
    timeout: float = 4.0,
    differential_threshold: float = 2.5,
    custom_connect: Any = None,
) -> list[WebFinding]:
    """
    Executes non-destructive differential timing HTTP Request Smuggling audit.

    Measures baseline latency and tests CL.TE, TE.CL, and TE.TE desynchronization vectors.
    Flags confirmed request smuggling vulnerabilities with detailed RFC violations and remediation.
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

    host = parsed.hostname
    if not host:
        return findings

    use_ssl = parsed.scheme.lower() == "https"
    port = parsed.port or (443 if use_ssl else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    # 1. Baseline Request Latency
    baseline_payload = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetSpecter/Enterprise\r\n"
        "Accept: */*\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: 0\r\n"
        "\r\n"
    ).encode("latin-1")

    base_elapsed, base_resp, _ = await _send_raw_http(
        host=host,
        port=port,
        use_ssl=use_ssl,
        raw_payload=baseline_payload,
        timeout=timeout,
        custom_connect=custom_connect,
    )

    # If target is completely unreachable on raw socket, exit safely
    if not base_resp and base_elapsed >= timeout:
        return findings

    # 2. Iterate Desync Probing Vectors
    for vector in SMUGGLING_VECTORS:
        probe_bytes = vector.payload_builder(host, path)
        probe_elapsed, _, probe_status = await _send_raw_http(
            host=host,
            port=port,
            use_ssl=use_ssl,
            raw_payload=probe_bytes,
            timeout=timeout,
            custom_connect=custom_connect,
        )

        time_difference = probe_elapsed - base_elapsed

        # Differential Timing Criteria:
        # Probe takes significantly longer than baseline (>= differential_threshold seconds)
        # indicating backend thread or socket blocked waiting for boundary bytes
        if time_difference >= differential_threshold or (
            probe_elapsed >= timeout and base_elapsed < 1.0
        ):
            logger.warning(
                "request_smuggling_detected target=%s vector=%s delay=%.2fs",
                target_url,
                vector.vector_type,
                time_difference,
            )
            findings.append(
                WebFinding(
                    category="HTTP Request Smuggling",
                    title=f"HTTP Request Smuggling Desynchronization ({vector.vector_type})",
                    severity=RiskSeverity.CRITICAL,
                    endpoint=target_url,
                    parameter=vector.vector_type,
                    description=(
                        f"The server architecture is vulnerable to HTTP Request Smuggling via {vector.name}. "
                        f"{vector.description} The desynchronization timing differential was {time_difference:.2f}s "
                        f"(Baseline: {base_elapsed:.2f}s vs Probe: {probe_elapsed:.2f}s)."
                    ),
                    evidence=(
                        f"Vector: {vector.name} | Type: {vector.vector_type} | "
                        f"Latency Differential: {time_difference:.2f}s | "
                        f"Status: {probe_status if probe_status is not None else 'Socket Timeout'}"
                    ),
                    remediation=(
                        "1. Configure the front-end proxy and back-end server to exclusively use HTTP/2 end-to-end.\n"
                        "2. Normalize ambiguous HTTP/1.1 requests before routing (e.g. drop requests with both "
                        "Content-Length and Transfer-Encoding headers).\n"
                        "3. Reject requests with malformed or obfuscated Transfer-Encoding headers.\n"
                        "4. Ensure both front-end and back-end servers use the exact same HTTP parser engine."
                    ),
                    owasp_tag="A05:2021-Security Misconfiguration",
                    cwe_id="CWE-444",
                )
            )
            # Once a primary smuggling desync is confirmed, return to avoid redundant socket hangs
            return findings

    return findings
