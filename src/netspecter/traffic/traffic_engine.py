"""
NetSpecter Master Layer 7 Web & API Traffic Testing Engine ("TrafficSpecter").
Orchestrates TTFB latency waterfall decomposition, concurrent load resilience benchmarks,
anti-abuse rate-limit threshold discovery, and HTTP/2 stream multiplexing analysis.
"""

from __future__ import annotations

import logging

from netspecter.core.models import RiskSeverity, WebFinding
from netspecter.traffic.concurrency_runner import ConcurrencyRunner
from netspecter.traffic.http2_evaluator import Http2Evaluator
from netspecter.traffic.models import (
    ConcurrencyResult,
    Http2MultiplexingResult,
    L7TrafficReport,
    LatencyBreakdown,
    RateLimitDiscoveryResult,
)
from netspecter.traffic.rate_limit_probe import RateLimitProbe
from netspecter.traffic.ttfb_profiler import TTFBProfiler

logger = logging.getLogger("netspecter.traffic.engine")


class TrafficSpecterEngine:
    """Master Layer 7 Web & API Traffic Security & Performance Testing Engine."""

    def __init__(
        self,
        ttfb_profiler: TTFBProfiler | None = None,
        concurrency_runner: ConcurrencyRunner | None = None,
        rate_limit_probe: RateLimitProbe | None = None,
        http2_evaluator: Http2Evaluator | None = None,
    ) -> None:
        self.ttfb_profiler = ttfb_profiler or TTFBProfiler()
        self.concurrency_runner = concurrency_runner or ConcurrencyRunner()
        self.rate_limit_probe = rate_limit_probe or RateLimitProbe()
        self.http2_evaluator = http2_evaluator or Http2Evaluator()

    async def run_traffic_audit(
        self,
        target_url: str,
        concurrency_levels: list[int] | None = None,
        check_rate_limit: bool = True,
        check_http2: bool = True,
    ) -> L7TrafficReport:
        """
        Execute comprehensive Layer 7 traffic and resilience testing against target URL.
        """
        logger.info(f"Starting TrafficSpecter audit for target: {target_url}")
        levels = concurrency_levels or [5, 15]

        # 1. TTFB & Latency Waterfall Profiling
        ttfb_data = await self.ttfb_profiler.measure(target_url)

        # 2. Concurrency Resilience Benchmarks
        benchmarks: list[ConcurrencyResult] = []
        for lvl in levels:
            reqs = lvl * 3
            res = await self.concurrency_runner.benchmark(
                target_url, concurrency=lvl, total_requests=reqs
            )
            benchmarks.append(res)

        # 3. Rate-Limit & Anti-Abuse Discovery
        rate_limit_res: RateLimitDiscoveryResult | None = None
        if check_rate_limit:
            rate_limit_res = await self.rate_limit_probe.evaluate_endpoint(target_url)

        # 4. HTTP/2 Multiplexing Assessment
        http2_res: Http2MultiplexingResult | None = None
        if check_http2:
            http2_res = await self.http2_evaluator.evaluate(target_url)

        # 5. Synthesize Security Findings & Recommendations
        findings: list[WebFinding] = []
        recommendations: list[str] = []

        # TTFB Vulnerability Check
        if ttfb_data.ttfb_ms > 1000.0:
            findings.append(
                WebFinding(
                    title=f"Excessive Time To First Byte (TTFB: {ttfb_data.ttfb_ms:.1f}ms)",
                    severity=RiskSeverity.LOW,
                    category="Performance & Availability",
                    description=(
                        f"Target server took {ttfb_data.ttfb_ms:.1f}ms to respond to the initial byte. "
                        "High TTFB indicates backend database contention, missing reverse-proxy caching, or unoptimized application handlers."
                    ),
                    endpoint=target_url,
                    evidence=f"DNS: {ttfb_data.dns_lookup_ms}ms | TCP: {ttfb_data.tcp_connect_ms}ms | TLS: {ttfb_data.tls_handshake_ms}ms | TTFB: {ttfb_data.ttfb_ms}ms",
                    remediation="Deploy CDN edge caching, tune database queries, and enable bytecode/opcode acceleration.",
                    cwe_id="CWE-400",
                )
            )
            recommendations.append(
                "Optimize server backend execution and leverage edge CDN caching to lower TTFB below 300ms."
            )

        # Rate Limit Vulnerability Check (CWE-770)
        if rate_limit_res and not rate_limit_res.rate_limit_detected:
            findings.append(
                WebFinding(
                    title="Missing API & Web Application Rate Limiting (CWE-770)",
                    severity=RiskSeverity.MEDIUM,
                    category="API-Security",
                    description=(
                        f"Endpoint '{target_url}' accepted rapid concurrent request bursts without enforcing "
                        "HTTP 429 Too Many Requests or standard RFC 6585 rate-limiting controls. This exposes the service to credential stuffing, DoS, and automated scraping."
                    ),
                    endpoint=target_url,
                    evidence=f"Sent {rate_limit_res.burst_tolerance_requests} concurrent requests without throttling.",
                    remediation="Enforce Token Bucket or Leaky Bucket rate limiting via reverse proxy (Nginx, Cloudflare, Envoy, or API Gateway).",
                    cwe_id="CWE-770",
                )
            )
            recommendations.append(
                "Implement adaptive rate-limiting (e.g. 60 requests/minute per client IP) on sensitive endpoints."
            )

        # HTTP/2 Check
        if http2_res and not http2_res.http2_supported:
            findings.append(
                WebFinding(
                    title="Absence of HTTP/2 Modern Transport Protocol",
                    severity=RiskSeverity.INFO,
                    category="Network-Transport",
                    description=(
                        f"The service at '{target_url}' only supports HTTP/1.1 without HTTP/2 ALPN negotiation. "
                        "This introduces head-of-line blocking and increases connection latency under concurrent asset loading."
                    ),
                    endpoint=target_url,
                    evidence="ALPN negotiated protocol: http/1.1",
                    remediation="Enable HTTP/2 and ALPN support in your web server or ingress load balancer.",
                    cwe_id="CWE-16",
                )
            )
            recommendations.append(
                "Upgrade web server to support HTTP/2 and HTTP/3 (QUIC) for multiplexed streaming."
            )

        # High Error Rate Check
        for b in benchmarks:
            if b.error_rate_percent > 10.0:
                findings.append(
                    WebFinding(
                        title=f"Elevated Server Failure Rate Under Concurrency ({b.error_rate_percent:.1f}%)",
                        severity=RiskSeverity.HIGH,
                        category="Resilience",
                        description=(
                            f"At concurrency level {b.concurrency_level}, {b.error_rate_percent:.1f}% of requests resulted in "
                            f"server failures (HTTP 5xx / socket drops). Service fails to sustain concurrent access."
                        ),
                        endpoint=target_url,
                        evidence=f"Concurrency: {b.concurrency_level} workers | 5xx Errors: {b.server_errors} | Avg Latency: {b.avg_latency_ms}ms",
                        remediation="Increase connection pool limits, implement circuit breaking, and autoscale worker instances.",
                        cwe_id="CWE-400",
                    )
                )
                recommendations.append(
                    "Configure autoscaling and horizontal pod autoscalers to absorb concurrent request spikes."
                )
                break

        report = L7TrafficReport(
            target_url=target_url,
            ttfb_breakdown=ttfb_data,
            concurrency_benchmarks=benchmarks,
            rate_limit_assessment=rate_limit_res,
            http2_assessment=http2_res,
            traffic_findings=findings,
            recommendations=recommendations,
        )
        report.calculate_grade()
        return report

    @classmethod
    def simulate_enterprise_traffic_audit(
        cls, target_url: str = "https://corp-portal.local"
    ) -> L7TrafficReport:
        """
        Synthesize realistic demo data for dashboard rendering and offline evaluations.
        """
        ttfb = LatencyBreakdown(
            dns_lookup_ms=14.2,
            tcp_connect_ms=28.5,
            tls_handshake_ms=64.1,
            ttfb_ms=142.8,
            content_transfer_ms=18.4,
            total_time_ms=268.0,
            http_version="HTTP/2",
            status_code=200,
            server_header="envoy-proxy/1.28",
            content_length=48210,
        )

        b5 = ConcurrencyResult(
            concurrency_level=5,
            total_requests=25,
            successful_requests=25,
            redirect_requests=0,
            client_errors=0,
            server_errors=0,
            throttled_requests=0,
            duration_seconds=0.78,
            requests_per_second=32.1,
            avg_latency_ms=155.0,
            min_latency_ms=110.0,
            max_latency_ms=240.0,
            p50_latency_ms=148.0,
            p90_latency_ms=210.0,
            p95_latency_ms=225.0,
            p99_latency_ms=238.0,
            error_rate_percent=0.0,
        )

        b15 = ConcurrencyResult(
            concurrency_level=15,
            total_requests=75,
            successful_requests=72,
            redirect_requests=0,
            client_errors=0,
            server_errors=0,
            throttled_requests=3,
            duration_seconds=1.42,
            requests_per_second=52.8,
            avg_latency_ms=210.0,
            min_latency_ms=125.0,
            max_latency_ms=480.0,
            p50_latency_ms=195.0,
            p90_latency_ms=340.0,
            p95_latency_ms=410.0,
            p99_latency_ms=475.0,
            error_rate_percent=0.0,
        )

        rate_limit = RateLimitDiscoveryResult(
            endpoint=target_url,
            rate_limit_detected=True,
            threshold_rps=48.5,
            status_code_on_limit=429,
            retry_after_seconds=30.0,
            rate_limit_headers={
                "x-ratelimit-limit": "100",
                "x-ratelimit-remaining": "0",
                "retry-after": "30",
                "cf-ray": "8d3e1a2f9b0c-FRA",
            },
            resilience_verdict="PROTECTED_BY_WAF",
            burst_tolerance_requests=60,
        )

        h2 = Http2MultiplexingResult(
            http2_supported=True,
            alpn_protocol="h2",
            multiplexing_effective=True,
            sequential_h1_time_ms=850.0,
            concurrent_h2_time_ms=310.0,
            performance_gain_percent=63.5,
            connection_reused=True,
        )

        findings = [
            WebFinding(
                title="WAF Throttling Engagement at 48.5 RPS",
                severity=RiskSeverity.INFO,
                category="API-Resilience",
                description="Cloudflare/Envoy rate limiting actively engaged at 48.5 RPS, responding with HTTP 429 and Retry-After: 30s.",
                endpoint=target_url,
                evidence="HTTP 429 Too Many Requests | x-ratelimit-limit: 100",
                remediation="Ensure client API consumers implement exponential backoff based on Retry-After headers.",
                cwe_id="CWE-770",
            )
        ]

        report = L7TrafficReport(
            target_url=target_url,
            ttfb_breakdown=ttfb,
            concurrency_benchmarks=[b5, b15],
            rate_limit_assessment=rate_limit,
            http2_assessment=h2,
            overall_performance_grade="A",
            peak_sustainable_rps=52.8,
            avg_ttfb_ms=142.8,
            traffic_findings=findings,
            recommendations=[
                "Client integrations should respect Retry-After header during peak hours.",
                "Maintain HTTP/2 multiplexing across mobile and single-page applications.",
            ],
        )
        report.calculate_grade()
        return report
