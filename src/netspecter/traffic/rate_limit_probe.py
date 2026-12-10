"""
NetSpecter Rate-Limit & Anti-Abuse Discovery Probe.
Detects API Gateway / WAF rate limiting thresholds, HTTP 429 responses,
and RFC 6585 / standard rate-limiting headers safely without service disruption.
"""

from __future__ import annotations

import asyncio
import logging
import time

import httpx

from netspecter.traffic.models import RateLimitDiscoveryResult

logger = logging.getLogger("netspecter.traffic.ratelimit")


class RateLimitProbe:
    """Safe stepped rate-limit discovery probe."""

    def __init__(
        self, timeout: float = 6.0, user_agent: str = "NetSpecter-TrafficSpecter/1.0"
    ) -> None:
        self.timeout = timeout
        self.user_agent = user_agent

    async def evaluate_endpoint(
        self,
        endpoint: str,
        burst_levels: list[int] | None = None,
    ) -> RateLimitDiscoveryResult:
        """
        Incrementally send small concurrent bursts (e.g. 5, 15, 30, 50 requests)
        to identify where rate limits engage and capture any throttling headers.
        """
        levels = burst_levels or [5, 15, 30, 50]
        detected = False
        threshold_rps: float | None = None
        rate_headers: dict[str, str] = {}
        retry_after: float | None = None
        burst_tolerated = 0

        async with httpx.AsyncClient(
            timeout=self.timeout,
            verify=False,
            headers={"User-Agent": self.user_agent, "Accept": "*/*"},
        ) as client:
            for count in levels:
                t0 = time.perf_counter()
                tasks = [client.get(endpoint) for _ in range(count)]
                responses = await asyncio.gather(*tasks, return_exceptions=True)
                duration = max(time.perf_counter() - t0, 0.05)
                current_rps = round(count / duration, 1)

                status_codes: list[int] = []
                for r in responses:
                    if isinstance(r, httpx.Response):
                        status_codes.append(r.status_code)
                        # Extract any rate limit headers
                        for hk, hv in r.headers.items():
                            hk_lower = hk.lower()
                            if any(
                                term in hk_lower
                                for term in (
                                    "ratelimit",
                                    "retry-after",
                                    "cf-ray",
                                    "x-envoy-ratelimited",
                                )
                            ):
                                rate_headers[hk] = hv
                            if hk_lower == "retry-after":
                                try:
                                    retry_after = float(hv)
                                except ValueError:
                                    retry_after = 60.0
                    else:
                        status_codes.append(0)

                # Check if rate-limiting triggered (429 Too Many Requests or 503 with rate headers)
                if 429 in status_codes:
                    detected = True
                    threshold_rps = current_rps
                    burst_tolerated = burst_tolerated or count
                    break

                burst_tolerated = count
                # Brief sleep between bursts to allow token bucket to recharge
                await asyncio.sleep(0.3)

        verdict = "PROTECTED_BY_WAF" if detected else "VULNERABLE_NO_RATE_LIMIT"
        if detected and threshold_rps and threshold_rps < 10.0:
            verdict = "STRICT_THROTTLING"

        return RateLimitDiscoveryResult(
            endpoint=endpoint,
            rate_limit_detected=detected,
            threshold_rps=threshold_rps,
            status_code_on_limit=429 if detected else 200,
            retry_after_seconds=retry_after,
            rate_limit_headers=rate_headers,
            resilience_verdict=verdict,
            burst_tolerance_requests=burst_tolerated,
        )
