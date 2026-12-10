"""
NetSpecter Dashboard REST API Routes: Traffic & Performance.
Provides interactive endpoints for Time to First Byte (TTFB) waterfall,
concurrency benchmarks, rate-limit threshold testing, and HTTP/2 diagnostics.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from netspecter.dashboard.storage import scan_storage
from netspecter.traffic import TrafficSpecterEngine

logger = logging.getLogger("netspecter.dashboard.traffic_routes")

traffic_router = APIRouter()


class TrafficTestRequest(BaseModel):
    """Payload for triggering an on-demand L7 traffic audit."""

    target_url: str = Field(
        default="", description="Target web or API endpoint (e.g. https://target.local/api)"
    )
    target: str | None = Field(default=None, description="Alias for target_url")
    concurrency_level: int = Field(default=10, ge=1, le=50, description="Concurrent worker count")
    concurrency: int | None = Field(default=None, description="Alias for concurrency_level")
    check_rate_limit: bool = Field(default=True, description="Evaluate WAF/Gateway rate-limiting")
    check_http2: bool = Field(default=True, description="Probe HTTP/2 ALPN multiplexing")


@traffic_router.post("/test", response_model=dict[str, Any])
async def trigger_traffic_test(request: TrafficTestRequest) -> dict[str, Any]:
    """Execute live Layer 7 web and API traffic performance and resilience test."""
    raw_target = request.target or request.target_url or "https://localhost"
    target = raw_target.strip()
    if not target.startswith("http://") and not target.startswith("https://"):
        target = f"https://{target}"

    conc = request.concurrency or request.concurrency_level or 10

    engine = TrafficSpecterEngine()
    try:
        report = await engine.run_traffic_audit(
            target_url=target,
            concurrency_levels=[conc],
            check_rate_limit=request.check_rate_limit,
            check_http2=request.check_http2,
        )
        report_data = report.model_dump()
        return {
            "status": "success",
            "report": report_data,
            **report_data,
        }
    except Exception as exc:
        logger.error(f"Traffic test error: {exc}")
        raise HTTPException(
            status_code=500, detail=f"Failed to execute traffic test: {exc}"
        ) from exc


@traffic_router.get("/report/{scan_id}", response_model=dict[str, Any])
async def get_traffic_report(scan_id: str) -> dict[str, Any]:
    """Retrieve L7 traffic assessment report for an active or completed scan."""
    scan_detail = await scan_storage.get_scan(scan_id)
    if not scan_detail:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")

    traffic_rep = scan_detail.report_data.get("traffic_report")
    if not traffic_rep:
        # Fallback to simulated enterprise traffic audit if not yet available
        target = (
            scan_detail.target or scan_detail.request.target or "https://bank-portal.corp.fintech"
        )
        sim_report = TrafficSpecterEngine.simulate_enterprise_traffic_audit(target_url=target)
        sim_data = sim_report.model_dump()
        return {"scan_id": scan_id, "status": "simulated", "report": sim_data, **sim_data}

    report_dict = traffic_rep.model_dump() if hasattr(traffic_rep, "model_dump") else traffic_rep
    return {"scan_id": scan_id, "status": "completed", "report": report_dict, **report_dict}


@traffic_router.get("/demo", response_model=dict[str, Any])
async def get_demo_traffic_report(
    target: str = Query(default="https://bank-portal.corp.fintech"),
) -> dict[str, Any]:
    """Return synthesized demonstration traffic dataset for UI visualization."""
    sim = TrafficSpecterEngine.simulate_enterprise_traffic_audit(target_url=target)
    sim_data = sim.model_dump()
    return {"status": "success", "report": sim_data, **sim_data}
