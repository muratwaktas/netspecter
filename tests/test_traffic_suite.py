"""
NetSpecter TrafficSpecter: Layer 7 Web & API Traffic Testing Suite.
Validates latency profiling (TTFB waterfall), concurrent load resilience,
WAF/Gateway rate-limit discovery, HTTP/2 multiplexing, CLI commands,
and Dashboard REST API endpoints.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from starlette.testclient import TestClient
from typer.testing import CliRunner

from netspecter.cli.commands.traffic import app as traffic_cli_app
from netspecter.cli.main import app as main_cli_app
from netspecter.dashboard.app import create_app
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
from netspecter.traffic.traffic_engine import TrafficSpecterEngine
from netspecter.traffic.ttfb_profiler import TTFBProfiler

runner = CliRunner()


@pytest.fixture
def test_client() -> TestClient:
    app = create_app()
    return TestClient(app)


# ==========================================
# 1. Models & Dataclass Tests
# ==========================================


def test_traffic_models_instantiation_and_serialization() -> None:
    """Validate L7 traffic models creation, calculation, and serialization."""
    ttfb = LatencyBreakdown(
        dns_lookup_ms=12.4,
        tcp_connect_ms=18.6,
        tls_handshake_ms=45.2,
        ttfb_ms=110.8,
        content_transfer_ms=25.0,
        total_time_ms=212.0,
        status_code=200,
        http_version="HTTP/2",
    )
    assert ttfb.total_time_ms == 212.0
    assert ttfb.status_code == 200

    conc = ConcurrencyResult(
        concurrency_level=10,
        total_requests=100,
        successful_requests=98,
        duration_seconds=3.5,
        requests_per_second=28.57,
        avg_latency_ms=50.0,
        min_latency_ms=20.0,
        max_latency_ms=160.0,
        p50_latency_ms=45.0,
        p90_latency_ms=75.0,
        p95_latency_ms=92.0,
        p99_latency_ms=140.0,
        error_rate_percent=2.0,
    )
    assert conc.requests_per_second > 28.0
    assert conc.p99_latency_ms == 140.0

    rl = RateLimitDiscoveryResult(
        endpoint="https://api.corp.test",
        rate_limit_detected=True,
        threshold_rps=25.0,
        status_code_on_limit=429,
        retry_after_seconds=60.0,
        rate_limit_headers={"Retry-After": "60", "X-RateLimit-Limit": "100"},
        resilience_verdict="PROTECTED_BY_WAF",
    )
    assert rl.rate_limit_detected is True
    assert rl.threshold_rps == 25.0
    assert "Retry-After" in rl.rate_limit_headers

    h2 = Http2MultiplexingResult(
        http2_supported=True,
        alpn_protocol="h2",
        multiplexing_effective=True,
        sequential_h1_time_ms=500.0,
        concurrent_h2_time_ms=160.0,
        performance_gain_percent=68.0,
    )
    assert h2.performance_gain_percent == 68.0
    assert h2.http2_supported is True

    report = L7TrafficReport(
        target_url="https://api.corp.test",
        ttfb_breakdown=ttfb,
        concurrency_benchmarks=[conc],
        rate_limit_assessment=rl,
        http2_assessment=h2,
        overall_performance_grade="A",
        recommendations=["Enable CDN edge caching"],
    )
    assert report.overall_performance_grade == "A"
    assert len(report.recommendations) == 1
    report_dict = report.model_dump()
    assert report_dict["target_url"] == "https://api.corp.test"
    assert report_dict["ttfb_breakdown"]["ttfb_ms"] == 110.8
    assert report_dict["concurrency_benchmarks"][0]["requests_per_second"] == 28.57
    assert report_dict["rate_limit_assessment"]["rate_limit_detected"] is True
    assert report_dict["http2_assessment"]["http2_supported"] is True


# ==========================================
# 2. TTFB Profiler Unit Tests
# ==========================================


@pytest.mark.asyncio
async def test_ttfb_profiler_measure_mocked() -> None:
    """Test TTFB profiler with mocked socket connection and HTTP get."""
    profiler = TTFBProfiler(timeout=5.0)

    with patch("httpx.AsyncClient.get") as mock_get:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.http_version = "HTTP/2"
        mock_resp.content = b"OK"
        mock_resp.headers = {"server": "nginx"}
        mock_get.return_value = mock_resp

        result = await profiler.measure("https://api.example.com/test")
        assert result.status_code == 200
        assert result.http_version == "HTTP/2"
        assert result.total_time_ms >= 0


@pytest.mark.asyncio
async def test_ttfb_profiler_invalid_url() -> None:
    """Test TTFB profiler handling of invalid or non-resolvable target."""
    profiler = TTFBProfiler(timeout=0.2)
    # When httpx fails, profiler catches and returns status_code=0
    with patch("httpx.AsyncClient.get", side_effect=httpx.ConnectError("Failed")):
        result = await profiler.measure("https://invalid-host-unresolvable.local")
        assert result.status_code == 0
        assert result.total_time_ms > 0


# ==========================================
# 3. Concurrency Runner Unit Tests
# ==========================================


@pytest.mark.asyncio
async def test_concurrency_runner_benchmarking() -> None:
    """Test ConcurrencyRunner calculating percentiles, RPS, and error rates."""
    runner = ConcurrencyRunner(timeout=2.0)

    call_count = 0

    async def mock_get(url: str, **kwargs: Any) -> MagicMock:
        nonlocal call_count
        call_count += 1
        await asyncio.sleep(0.005)
        resp = MagicMock()
        resp.status_code = 500 if call_count % 10 == 0 else 200
        return resp

    with patch("httpx.AsyncClient.get", side_effect=mock_get):
        result = await runner.benchmark(
            url="https://api.example.com/health",
            concurrency=5,
            total_requests=20,
        )

        assert result.total_requests == 20
        assert result.concurrency_level == 5
        assert result.successful_requests > 0
        assert result.requests_per_second > 0
        assert result.p50_latency_ms > 0
        assert result.p95_latency_ms >= result.p50_latency_ms
        assert result.p99_latency_ms >= result.p95_latency_ms


# ==========================================
# 4. Rate Limit Probe Unit Tests
# ==========================================


@pytest.mark.asyncio
async def test_rate_limit_probe_detection() -> None:
    """Test RateLimitProbe detecting HTTP 429 and rate-limiting headers."""
    probe = RateLimitProbe(timeout=2.0)

    # Mock responses: return 200 for 5 requests, 429 when count is 15
    async def mock_get(url: str, **kwargs: Any) -> MagicMock:
        resp = MagicMock(spec=httpx.Response)
        resp.status_code = 429
        resp.headers = {
            "Retry-After": "30",
            "X-RateLimit-Limit": "100",
            "X-RateLimit-Remaining": "0",
        }
        return resp

    with patch("httpx.AsyncClient.get", side_effect=mock_get):
        result = await probe.evaluate_endpoint("https://api.example.com/login", burst_levels=[5])
        assert result.rate_limit_detected is True
        assert result.status_code_on_limit == 429
        assert "Retry-After" in result.rate_limit_headers


@pytest.mark.asyncio
async def test_rate_limit_probe_no_limiting() -> None:
    """Test RateLimitProbe when target does not enforce rate limiting."""
    probe = RateLimitProbe(timeout=2.0)

    async def mock_get(url: str, **kwargs: Any) -> MagicMock:
        resp = MagicMock(spec=httpx.Response)
        resp.status_code = 200
        resp.headers = {}
        return resp

    with patch("httpx.AsyncClient.get", side_effect=mock_get):
        result = await probe.evaluate_endpoint(
            "https://api.example.com/unprotected", burst_levels=[5]
        )
        assert result.rate_limit_detected is False
        assert result.threshold_rps is None


# ==========================================
# 5. HTTP/2 Evaluator Unit Tests
# ==========================================


@pytest.mark.asyncio
async def test_http2_evaluator_supported() -> None:
    """Test HTTP/2 evaluator negotiation and multiplexing speedup."""
    evaluator = Http2Evaluator(timeout=2.0)

    async def mock_get(url: str, **kwargs: Any) -> MagicMock:
        resp = MagicMock()
        resp.status_code = 200
        resp.http_version = "HTTP/2"
        return resp

    with patch("httpx.AsyncClient.get", side_effect=mock_get):
        result = await evaluator.evaluate("https://api.example.com/v1", probe_count=3)
        assert result.http2_supported is True
        assert result.alpn_protocol == "h2"


# ==========================================
# 6. TrafficSpecter Engine Tests
# ==========================================


def test_traffic_engine_simulation() -> None:
    """Test TrafficSpecterEngine simulated enterprise audit."""
    engine = TrafficSpecterEngine()
    report = engine.simulate_enterprise_traffic_audit(
        "https://bank-portal.corp.fintech/api/v1/health"
    )

    assert report.target_url == "https://bank-portal.corp.fintech/api/v1/health"
    assert report.ttfb_breakdown is not None
    assert report.ttfb_breakdown.ttfb_ms > 0
    assert len(report.concurrency_benchmarks) > 0
    assert report.rate_limit_assessment is not None
    assert report.rate_limit_assessment.rate_limit_detected is True
    assert report.http2_assessment is not None
    assert report.http2_assessment.http2_supported is True
    assert len(report.traffic_findings) > 0
    assert len(report.recommendations) > 0
    assert report.overall_performance_grade in ["A+", "A", "B", "C", "D", "F"]


@pytest.mark.asyncio
async def test_traffic_engine_orchestration() -> None:
    """Test TrafficSpecterEngine orchestrating all 4 sub-modules."""
    engine = TrafficSpecterEngine()

    mock_ttfb = LatencyBreakdown(
        dns_lookup_ms=5.0,
        tcp_connect_ms=10.0,
        tls_handshake_ms=20.0,
        ttfb_ms=80.0,
        total_time_ms=120.0,
    )
    mock_conc = ConcurrencyResult(
        concurrency_level=10,
        total_requests=50,
        successful_requests=50,
        duration_seconds=2.0,
        requests_per_second=25.0,
        avg_latency_ms=40.0,
        min_latency_ms=20.0,
        max_latency_ms=90.0,
        p50_latency_ms=40.0,
        p90_latency_ms=65.0,
        p95_latency_ms=75.0,
        p99_latency_ms=90.0,
        error_rate_percent=0.0,
    )
    mock_rl = RateLimitDiscoveryResult(
        endpoint="https://unprotected.api.corp",
        rate_limit_detected=False,
        threshold_rps=None,
        status_code_on_limit=200,
        rate_limit_headers={},
        resilience_verdict="VULNERABLE_NO_RATE_LIMIT",
    )
    mock_h2 = Http2MultiplexingResult(
        http2_supported=False,
        alpn_protocol="http/1.1",
        sequential_h1_time_ms=400.0,
        concurrent_h2_time_ms=400.0,
        performance_gain_percent=0.0,
    )

    with patch.object(engine.ttfb_profiler, "measure", AsyncMock(return_value=mock_ttfb)):
        with patch.object(
            engine.concurrency_runner, "benchmark", AsyncMock(return_value=mock_conc)
        ):
            with patch.object(
                engine.rate_limit_probe, "evaluate_endpoint", AsyncMock(return_value=mock_rl)
            ):
                with patch.object(
                    engine.http2_evaluator, "evaluate", AsyncMock(return_value=mock_h2)
                ):
                    report = await engine.run_traffic_audit(
                        target_url="https://unprotected.api.corp",
                        concurrency_levels=[10],
                        check_rate_limit=True,
                        check_http2=True,
                    )

                    assert report.target_url == "https://unprotected.api.corp"
                    assert report.ttfb_breakdown is not None
                    assert report.ttfb_breakdown.ttfb_ms == 80.0
                    finding_titles = [f.title for f in report.traffic_findings]
                    assert any("Rate Limiting" in t for t in finding_titles)
                    assert any("HTTP/2" in t for t in finding_titles)


# ==========================================
# 7. CLI Commands Tests
# ==========================================


def test_traffic_cli_help() -> None:
    """Verify traffic CLI commands help messages."""
    res = runner.invoke(traffic_cli_app, ["--help"])
    assert res.exit_code == 0
    assert "run" in res.stdout
    assert "ttfb" in res.stdout
    assert "ratelimit" in res.stdout
    assert "benchmark" in res.stdout


def test_traffic_cli_simulate_run() -> None:
    """Test netspecter traffic run with --simulate flag."""
    res = runner.invoke(traffic_cli_app, ["run", "https://api.fintech.corp", "--simulate"])
    assert res.exit_code == 0
    assert "L7 Traffic Audit Overview" in res.stdout
    assert "Latency Breakdown" in res.stdout


def test_traffic_cli_simulate_ttfb() -> None:
    """Test netspecter traffic ttfb command."""
    res = runner.invoke(traffic_cli_app, ["ttfb", "https://api.fintech.corp", "--simulate"])
    assert res.exit_code == 0
    assert "TTFB Waterfall" in res.stdout


def test_traffic_cli_simulate_ratelimit() -> None:
    """Test netspecter traffic ratelimit command."""
    res = runner.invoke(traffic_cli_app, ["ratelimit", "https://api.fintech.corp", "--simulate"])
    assert res.exit_code == 0
    assert "Rate Limiting Detected" in res.stdout


def test_traffic_cli_simulate_benchmark() -> None:
    """Test netspecter traffic benchmark command."""
    res = runner.invoke(traffic_cli_app, ["benchmark", "https://api.fintech.corp", "--simulate"])
    assert res.exit_code == 0
    assert "Throughput Benchmark" in res.stdout


def test_main_cli_benchmark_shortcut() -> None:
    """Test netspecter benchmark top-level shortcut."""
    res = runner.invoke(main_cli_app, ["benchmark", "--help"])
    assert res.exit_code == 0
    assert "Layer 7 concurrency" in res.stdout or "benchmark" in res.stdout


# ==========================================
# 8. Dashboard REST API Routes Tests
# ==========================================


def test_api_traffic_demo(test_client: TestClient) -> None:
    """Test GET /api/traffic/demo endpoint."""
    res = test_client.get("/api/traffic/demo")
    assert res.status_code == 200
    data = res.json()
    assert "report" in data
    report = data["report"]
    assert "target_url" in report
    assert "ttfb_breakdown" in report
    assert "concurrency_benchmarks" in report
    assert "rate_limit_assessment" in report
    assert "http2_assessment" in report
    assert "overall_performance_grade" in report


def test_api_traffic_test_live(test_client: TestClient) -> None:
    """Test POST /api/traffic/test endpoint."""
    payload = {
        "target": "https://api.fintech.corp/v1/health",
        "concurrency": 5,
    }
    with patch(
        "netspecter.traffic.TrafficSpecterEngine.run_traffic_audit",
        AsyncMock(
            return_value=TrafficSpecterEngine.simulate_enterprise_traffic_audit(
                "https://api.fintech.corp"
            )
        ),
    ):
        res = test_client.post("/api/traffic/test", json=payload)
        assert res.status_code == 200
        data = res.json()
        assert "report" in data
        assert data["report"]["target_url"] == "https://api.fintech.corp"


def test_api_traffic_report_demo_scan(test_client: TestClient) -> None:
    """Test GET /api/traffic/report/{scan_id} with demo scan."""
    test_client.post("/api/demo/activate")
    res = test_client.get("/api/traffic/report/demo-fintech-soc-audit")
    assert res.status_code == 200
    data = res.json()
    assert "report" in data
    assert "target_url" in data["report"]


def test_api_traffic_report_not_found(test_client: TestClient) -> None:
    """Test GET /api/traffic/report/{scan_id} with unknown scan."""
    res = test_client.get("/api/traffic/report/non-existent-scan-9999")
    assert res.status_code == 404
