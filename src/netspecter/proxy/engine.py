"""
NetSpecter Proxy Engine & Pentest Interceptor Coordinator.
Manages the MITM server, session history ring buffer, Repeater re-sender,
Intruder fuzzer bridge, and PoC generator integration.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from pathlib import Path

import httpx

from netspecter.proxy.ca import CertificateAuthority
from netspecter.proxy.models import (
    ProxyFlow,
    ProxyRequest,
    ProxyResponse,
    ProxySessionStats,
)
from netspecter.proxy.server import MitmProxyServer
from netspecter.proxy.tamper import TamperEngine

logger = logging.getLogger("netspecter.proxy.engine")


class ProxyEngine:
    """
    Central orchestration engine for the NetSpecter MITM Proxy and Interceptor suite.
    """

    def __init__(
        self,
        listen_host: str = "127.0.0.1",
        listen_port: int = 8080,
        ca_dir: str | Path | None = None,
        max_history: int = 2500,
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.max_history = max_history

        # Core subsystems
        self.ca = CertificateAuthority(ca_dir=ca_dir)
        self.tamper = TamperEngine()
        self.server = MitmProxyServer(
            ca=self.ca,
            tamper_engine=self.tamper,
            listen_host=self.listen_host,
            listen_port=self.listen_port,
        )

        # Flow history storage
        self._history: deque[ProxyFlow] = deque(maxlen=self.max_history)
        self._history_by_id: dict[str, ProxyFlow] = {}

        # Subscribe flow capture
        self.server.add_flow_listener(self._record_flow)

    @property
    def is_running(self) -> bool:
        return self.server.is_running

    @property
    def history(self) -> list[ProxyFlow]:
        return list(self._history)

    def _record_flow(self, flow: ProxyFlow) -> None:
        """Internal callback storing flow in history buffer."""
        self._history.append(flow)
        self._history_by_id[flow.id] = flow
        logger.debug(
            "recorded_flow id=%s method=%s url=%s status=%s ms=%.1f",
            flow.id,
            flow.method,
            flow.url,
            flow.status_code,
            flow.duration_ms,
        )

    async def start(self, host: str | None = None, port: int | None = None) -> None:
        """Starts the proxy server asynchronously."""
        if host:
            self.listen_host = host
            self.server.listen_host = host
        if port:
            self.listen_port = port
            self.server.listen_port = port
        await self.server.start()

    async def stop(self) -> None:
        """Stops the proxy server."""
        await self.server.stop()

    def get_flow(self, flow_id: str) -> ProxyFlow | None:
        """Fetches a captured flow by its unique ID."""
        return self._history_by_id.get(flow_id)

    def clear_history(self) -> None:
        """Clears captured flow memory buffer."""
        self._history.clear()
        self._history_by_id.clear()

    def get_session_stats(self) -> ProxySessionStats:
        """Returns runtime session statistics."""
        return self.server.stats

    def search_flows(
        self,
        keyword: str | None = None,
        method: str | None = None,
        status_code: int | None = None,
        host: str | None = None,
        tampered_only: bool = False,
    ) -> list[ProxyFlow]:
        """Filters recorded flows by multiple search criteria."""
        results: list[ProxyFlow] = []
        for flow in self._history:
            if tampered_only and not flow.is_tampered:
                continue
            if method and flow.method.upper() != method.upper():
                continue
            if status_code and flow.status_code != status_code:
                continue
            if host and host.lower() not in flow.request.host.lower():
                continue
            if keyword:
                kw = keyword.lower()
                in_url = kw in flow.url.lower()
                in_req_body = kw in flow.request.text_body().lower()
                in_resp_body = (
                    kw in flow.response.text_body().lower() if flow.response else False
                )
                if not (in_url or in_req_body or in_resp_body):
                    continue
            results.append(flow)
        return results

    # ---------------------------------------------------------
    # Repeater Tool: Resends and modifies requests on demand
    # ---------------------------------------------------------
    async def repeat_request(
        self,
        flow_id_or_request: str | ProxyRequest,
        method: str | None = None,
        url: str | None = None,
        headers: dict[str, str] | None = None,
        body: bytes | str | None = None,
        timeout: float = 15.0,
    ) -> ProxyResponse:
        """
        Executes a Repeater-style request modification and replay.
        Returns the freshly acquired upstream ProxyResponse.
        """
        if isinstance(flow_id_or_request, str):
            flow = self.get_flow(flow_id_or_request)
            if not flow:
                raise ValueError(f"Flow ID '{flow_id_or_request}' not found in proxy history.")
            base_req = flow.request
        else:
            base_req = flow_id_or_request

        target_method = method or base_req.method
        target_url = url or base_req.url
        target_headers = dict(headers if headers is not None else base_req.headers)

        if isinstance(body, str):
            target_body = body.encode("utf-8")
        elif isinstance(body, bytes):
            target_body = body
        else:
            target_body = base_req.body

        start_ts = time.time()
        async with httpx.AsyncClient(verify=False, timeout=timeout) as client:
            resp = await client.request(
                method=target_method,
                url=target_url,
                headers=target_headers,
                content=target_body if target_body else None,
            )
            duration_ms = (time.time() - start_ts) * 1000.0

            proxy_resp = ProxyResponse(
                request_id=base_req.id,
                status_code=resp.status_code,
                reason=resp.reason_phrase or "OK",
                headers=dict(resp.headers),
                body=resp.content,
                duration_ms=duration_ms,
                is_tls=target_url.startswith("https"),
            )

        logger.info(
            "repeated_request method=%s url=%s status=%d duration=%.1fms",
            target_method,
            target_url,
            proxy_resp.status_code,
            duration_ms,
        )
        return proxy_resp

    # ---------------------------------------------------------
    # Intruder / Fuzzer Tool: Iterates wordlist over payload marker
    # ---------------------------------------------------------
    async def intrude_payload(
        self,
        flow_id: str,
        payload_marker: str,
        wordlist: list[str],
        concurrency: int = 5,
    ) -> list[tuple[str, int, int, float]]:
        """
        Substitutes payload_marker in request body or headers with each word in wordlist.
        Returns list of (payload, status_code, length, duration_ms).
        """
        flow = self.get_flow(flow_id)
        if not flow:
            raise ValueError(f"Flow ID '{flow_id}' not found.")

        sem = asyncio.Semaphore(concurrency)
        results: list[tuple[str, int, int, float]] = []

        async def _test_payload(word: str) -> None:
            async with sem:
                # Replace in URL
                sub_url = flow.request.url.replace(payload_marker, word)
                # Replace in Body
                body_str = flow.request.text_body().replace(payload_marker, word)
                # Replace in Headers
                sub_headers = {
                    k: v.replace(payload_marker, word)
                    for k, v in flow.request.headers.items()
                }

                try:
                    resp = await self.repeat_request(
                        flow.request,
                        url=sub_url,
                        headers=sub_headers,
                        body=body_str,
                    )
                    results.append((word, resp.status_code, len(resp.body), resp.duration_ms))
                except Exception as e:
                    logger.debug("intruder_error word=%s error=%s", word, e)
                    results.append((word, 0, 0, 0.0))

        tasks = [_test_payload(w) for w in wordlist]
        await asyncio.gather(*tasks)
        return results

    def get_stats(self) -> ProxySessionStats:
        """Returns aggregated session statistics."""
        stats = self.server.stats
        stats.intercepted_queue_size = len(self.tamper.get_pending_intercepts())
        if self.server._start_time > 0:
            stats.uptime_seconds = time.time() - self.server._start_time
        return stats
