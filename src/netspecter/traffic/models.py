"""
NetSpecter Layer 7 Web & API Traffic Testing Models ("TrafficSpecter").
Defines data structures for TTFB latency waterfall, concurrent throughput benchmarks,
WAF/Gateway rate-limit discovery, and HTTP/2 multiplexing evaluations.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from netspecter.core.models import WebFinding


class TrafficTestType(StrEnum):
    """Category of Layer 7 web/API traffic assessment."""

    TTFB_WATERFALL = "ttfb_waterfall"
    CONCURRENCY_BENCHMARK = "concurrency_benchmark"
    RATE_LIMIT_DISCOVERY = "rate_limit_discovery"
    HTTP2_MULTIPLEXING = "http2_multiplexing"
    FULL_L7_PROFILE = "full_l7_profile"


class LatencyBreakdown(BaseModel):
    """Precise millisecond timing waterfall for individual HTTP/S transactions."""

    dns_lookup_ms: float = 0.0
    tcp_connect_ms: float = 0.0
    tls_handshake_ms: float = 0.0
    ttfb_ms: float = 0.0  # Time To First Byte
    content_transfer_ms: float = 0.0
    total_time_ms: float = 0.0
    http_version: str = "HTTP/1.1"
    status_code: int = 200
    server_header: str | None = None
    content_length: int = 0


class ConcurrencyResult(BaseModel):
    """Throughput, percentile latency, and error distribution under concurrent load."""

    concurrency_level: int
    total_requests: int
    successful_requests: int  # 2xx
    redirect_requests: int = 0  # 3xx
    client_errors: int = 0  # 4xx (excluding 429)
    server_errors: int = 0  # 5xx
    throttled_requests: int = 0  # 429 Too Many Requests
    duration_seconds: float
    requests_per_second: float
    avg_latency_ms: float
    min_latency_ms: float
    max_latency_ms: float
    p50_latency_ms: float
    p90_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    error_rate_percent: float


class RateLimitDiscoveryResult(BaseModel):
    """Detection of API Gateway / WAF rate limiting and anti-abuse policies."""

    endpoint: str
    rate_limit_detected: bool = False
    threshold_rps: float | None = None
    status_code_on_limit: int = 429
    retry_after_seconds: float | None = None
    rate_limit_headers: dict[str, str] = Field(default_factory=dict)
    resilience_verdict: str = (
        "VULNERABLE_NO_RATE_LIMIT"  # PROTECTED_BY_WAF, VULNERABLE_NO_RATE_LIMIT, STRICT_THROTTLING
    )
    burst_tolerance_requests: int = 0


class Http2MultiplexingResult(BaseModel):
    """Evaluation of HTTP/2 protocol support and stream multiplexing efficiency."""

    http2_supported: bool = False
    alpn_protocol: str = "http/1.1"
    multiplexing_effective: bool = False
    sequential_h1_time_ms: float = 0.0
    concurrent_h2_time_ms: float = 0.0
    performance_gain_percent: float = 0.0
    connection_reused: bool = False


class L7TrafficReport(BaseModel):
    """Master Layer 7 Web & API Traffic, Performance, and Resilience Audit Report."""

    model_config = ConfigDict(extra="allow")

    report_id: str = Field(default_factory=lambda: str(uuid4()))
    target_url: str
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    ttfb_breakdown: LatencyBreakdown | None = None
    concurrency_benchmarks: list[ConcurrencyResult] = Field(default_factory=list)
    rate_limit_assessment: RateLimitDiscoveryResult | None = None
    http2_assessment: Http2MultiplexingResult | None = None
    overall_performance_grade: str = "A"  # A+, A, B, C, D, F
    peak_sustainable_rps: float = 0.0
    avg_ttfb_ms: float = 0.0
    traffic_findings: list[WebFinding] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)

    def calculate_grade(self) -> None:
        """Derive an enterprise performance and resilience grade based on measured metrics."""
        score = 100.0

        if self.ttfb_breakdown:
            ttfb = self.ttfb_breakdown.ttfb_ms
            self.avg_ttfb_ms = ttfb
            if ttfb > 1200.0:
                score -= 30.0
            elif ttfb > 600.0:
                score -= 15.0
            elif ttfb > 300.0:
                score -= 5.0

        if self.rate_limit_assessment and not self.rate_limit_assessment.rate_limit_detected:
            # Sensitive or public endpoints missing rate limits lose safety points
            score -= 15.0

        if self.http2_assessment and not self.http2_assessment.http2_supported:
            score -= 10.0

        if self.concurrency_benchmarks:
            max_err = max(b.error_rate_percent for b in self.concurrency_benchmarks)
            if max_err > 15.0:
                score -= 25.0
            elif max_err > 5.0:
                score -= 10.0

            self.peak_sustainable_rps = max(
                (
                    b.requests_per_second
                    for b in self.concurrency_benchmarks
                    if b.error_rate_percent < 5.0
                ),
                default=0.0,
            )

        if score >= 95.0:
            self.overall_performance_grade = "A+"
        elif score >= 85.0:
            self.overall_performance_grade = "A"
        elif score >= 75.0:
            self.overall_performance_grade = "B"
        elif score >= 60.0:
            self.overall_performance_grade = "C"
        elif score >= 45.0:
            self.overall_performance_grade = "D"
        else:
            self.overall_performance_grade = "F"

    def to_web_findings(self) -> list[WebFinding]:
        """Expose synthesized traffic vulnerabilities as standard NetSpecter WebFindings."""
        return list(self.traffic_findings)
