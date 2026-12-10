"""
NetSpecter Concurrency & Throughput Resilience Runner.
Executes bounded asynchronous concurrent workloads to measure RPS,
latency percentiles (P50, P90, P95, P99), and error distribution.
"""

from __future__ import annotations

import asyncio
import logging
import statistics
import time

import httpx

from netspecter.traffic.models import ConcurrencyResult

logger = logging.getLogger("netspecter.traffic.concurrency")


class ConcurrencyRunner:
    """Bounded, safe concurrent request load tester."""

    def __init__(
        self,
        timeout: float = 8.0,
        user_agent: str = "NetSpecter-TrafficSpecter/1.0",
    ) -> None:
        self.timeout = timeout
        self.user_agent = user_agent

    async def benchmark(
        self,
        url: str,
        concurrency: int = 10,
        total_requests: int = 50,
    ) -> ConcurrencyResult:
        """
        Run a controlled batch of concurrent HTTP requests and calculate performance metrics.
        """
        latencies_ms: list[float] = []
        status_counts = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "429": 0, "err": 0}

        semaphore = asyncio.Semaphore(concurrency)
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(self.timeout),
            verify=False,
            headers={"User-Agent": self.user_agent, "Accept": "*/*"},
        ) as client:

            async def worker() -> None:
                async with semaphore:
                    t_start = time.perf_counter()
                    try:
                        resp = await client.get(url)
                        lat_ms = (time.perf_counter() - t_start) * 1000.0
                        latencies_ms.append(lat_ms)
                        code = resp.status_code

                        if code == 429:
                            status_counts["429"] += 1
                        elif 200 <= code < 300:
                            status_counts["2xx"] += 1
                        elif 300 <= code < 400:
                            status_counts["3xx"] += 1
                        elif 400 <= code < 500:
                            status_counts["4xx"] += 1
                        elif code >= 500:
                            status_counts["5xx"] += 1
                    except Exception as exc:
                        lat_ms = (time.perf_counter() - t_start) * 1000.0
                        latencies_ms.append(lat_ms)
                        status_counts["err"] += 1
                        logger.debug(f"Request error in concurrency worker: {exc}")

            start_time = time.perf_counter()
            tasks = [worker() for _ in range(total_requests)]
            await asyncio.gather(*tasks)
            duration = max(time.perf_counter() - start_time, 0.001)

        total_done = len(latencies_ms) or 1
        sorted_lats = sorted(latencies_ms) if latencies_ms else [0.0]

        def percentile(data: list[float], p: float) -> float:
            if not data:
                return 0.0
            k = (len(data) - 1) * p
            f = int(k)
            c = f + 1
            if c < len(data):
                return round(data[f] + (k - f) * (data[c] - data[f]), 2)
            return round(data[f], 2)

        avg_lat = round(statistics.mean(sorted_lats), 2)
        min_lat = round(min(sorted_lats), 2)
        max_lat = round(max(sorted_lats), 2)
        p50 = percentile(sorted_lats, 0.50)
        p90 = percentile(sorted_lats, 0.90)
        p95 = percentile(sorted_lats, 0.95)
        p99 = percentile(sorted_lats, 0.99)

        rps = round(total_done / duration, 2)
        failed_count = status_counts["5xx"] + status_counts["err"]
        error_rate = round((failed_count / total_done) * 100.0, 2)

        return ConcurrencyResult(
            concurrency_level=concurrency,
            total_requests=total_done,
            successful_requests=status_counts["2xx"],
            redirect_requests=status_counts["3xx"],
            client_errors=status_counts["4xx"],
            server_errors=status_counts["5xx"],
            throttled_requests=status_counts["429"],
            duration_seconds=round(duration, 3),
            requests_per_second=rps,
            avg_latency_ms=avg_lat,
            min_latency_ms=min_lat,
            max_latency_ms=max_lat,
            p50_latency_ms=p50,
            p90_latency_ms=p90,
            p95_latency_ms=p95,
            p99_latency_ms=p99,
            error_rate_percent=error_rate,
        )
