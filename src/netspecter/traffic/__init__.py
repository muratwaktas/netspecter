"""
NetSpecter Layer 7 Web & API Traffic Testing Suite ("TrafficSpecter").
Provides TTFB latency waterfall decomposition, concurrent load resilience benchmarks,
anti-abuse rate-limit threshold discovery, and HTTP/2 stream multiplexing analysis.
"""

from __future__ import annotations

from netspecter.traffic.concurrency_runner import ConcurrencyRunner
from netspecter.traffic.http2_evaluator import Http2Evaluator
from netspecter.traffic.models import (
    ConcurrencyResult,
    Http2MultiplexingResult,
    L7TrafficReport,
    LatencyBreakdown,
    RateLimitDiscoveryResult,
    TrafficTestType,
)
from netspecter.traffic.rate_limit_probe import RateLimitProbe
from netspecter.traffic.traffic_engine import TrafficSpecterEngine
from netspecter.traffic.ttfb_profiler import TTFBProfiler

__all__ = [
    "ConcurrencyResult",
    "ConcurrencyRunner",
    "Http2Evaluator",
    "Http2MultiplexingResult",
    "L7TrafficReport",
    "LatencyBreakdown",
    "RateLimitDiscoveryResult",
    "RateLimitProbe",
    "TrafficSpecterEngine",
    "TrafficTestType",
    "TTFBProfiler",
]
