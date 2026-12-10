"""
NetSpecter Web Dashboard & Real-Time Security Operations Center (SOC) Application.
FastAPI-powered backend hosting REST management endpoints, WebSocket telemetry feeds,
and the interactive cyber reconnaissance single-page application.
"""

from __future__ import annotations

import hmac
import logging
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from netspecter.autonomous.attack_simulator import AttackSimulator
from netspecter.core.models import NetSpecterReport
from netspecter.dashboard.ad_routes import ad_router
from netspecter.dashboard.ai_redteam_routes import ai_redteam_router
from netspecter.dashboard.ai_routes import router as ai_router
from netspecter.dashboard.api_routes import api_router as apispecter_router
from netspecter.dashboard.attack_routes import attack_router
from netspecter.dashboard.bas_routes import bas_router
from netspecter.dashboard.c2_routes import c2_router
from netspecter.dashboard.cloud_routes import cloud_router
from netspecter.dashboard.cve_routes import cve_router
from netspecter.dashboard.deception_routes import deception_router
from netspecter.dashboard.evasion_routes import router as evasion_router
from netspecter.dashboard.intel_routes import router as intel_router
from netspecter.dashboard.intruder_routes import intruder_router
from netspecter.dashboard.iot_routes import router as iot_router
from netspecter.dashboard.k8s_routes import k8s_router
from netspecter.dashboard.manager import scan_manager
from netspecter.dashboard.models import (
    ScanDetail,
    ScanRequest,
    ScanStatus,
    SystemHealth,
)
from netspecter.dashboard.payload_routes import payload_router
from netspecter.dashboard.proxy_routes import proxy_router
from netspecter.dashboard.remediation_routes import remediation_router
from netspecter.dashboard.soar_routes import soar_router
from netspecter.dashboard.standards_routes import standards_router
from netspecter.dashboard.storage import scan_storage
from netspecter.dashboard.supplychain_routes import supplychain_router
from netspecter.dashboard.surface_routes import surface_router
from netspecter.dashboard.traffic_routes import traffic_router
from netspecter.dashboard.zerotrust_routes import zerotrust_router
from netspecter.exploit.attack_graph import AttackGraph
from netspecter.reporting.executive import (
    generate_executive_report,
    generate_executive_summary_dict,
)
from netspecter.reporting.html_reporter import generate_html_report
from netspecter.reporting.json_reporter import generate_json_report
from netspecter.reporting.sarif_reporter import generate_sarif_report
from netspecter.templates.loader import TemplateLoader

logger = logging.getLogger("netspecter.dashboard.app")

STATIC_DIR = Path(__file__).parent / "static"


def create_app(storage_dir: Path | str | None = None) -> FastAPI:
    """Create and configure the NetSpecter dashboard FastAPI instance."""
    if storage_dir:
        scan_storage.storage_dir = Path(storage_dir)
        scan_storage.storage_dir.mkdir(parents=True, exist_ok=True)
        scan_storage.clear()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        """Ensure dashboard has turnkey enterprise assessment data loaded on startup if empty."""
        try:
            existing_scans = await scan_storage.list_scans()
            if not existing_scans:
                from netspecter.dashboard.demo_data import create_enterprise_demo_scan

                detail, _ = create_enterprise_demo_scan()
                await scan_storage.save_scan(detail)
                logger.info("Preloaded enterprise demonstration scan on startup.")
        except Exception as exc:
            logger.debug("Startup demo data preload notice: %s", exc)
        yield

    app = FastAPI(
        title="NetSpecter Security Dashboard",
        description="Real-Time Network Discovery, Attack Surface Intelligence, and Vulnerability Operations Center",
        version="0.1.0",
        lifespan=lifespan,
    )

    # Enable hardened CORS (defaults to localhost origins; configurable via NETSPECTER_CORS_ORIGINS)
    raw_origins = os.getenv("NETSPECTER_CORS_ORIGINS", "")
    allowed_origins = (
        [o.strip() for o in raw_origins.split(",") if o.strip()]
        if raw_origins.strip()
        else [
            "http://127.0.0.1:8443",
            "http://localhost:8443",
            "http://127.0.0.1:8000",
            "http://localhost:8000",
            "http://127.0.0.1:3000",
            "http://localhost:3000",
        ]
    )
    allow_creds = "*" not in allowed_origins
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=allow_creds,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def api_token_guard(request: Request, call_next: Any) -> Response:
        """Enforces Bearer / X-API-Key authentication on /api/* when NETSPECTER_API_TOKEN is configured."""
        required_token = os.getenv("NETSPECTER_API_TOKEN", "").strip()
        if (
            required_token
            and request.url.path.startswith("/api/")
            and request.url.path != "/api/system/health"
        ):
            if request.method == "OPTIONS":
                return await call_next(request)
            auth_header = request.headers.get("Authorization", "")
            bearer = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
            api_key = request.headers.get("X-API-Key", "").strip()
            provided = bearer or api_key
            if not provided or not hmac.compare_digest(provided, required_token):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Unauthorized: valid NETSPECTER_API_TOKEN required."},
                )
        return await call_next(request)

    # Mount Proxy, Active Directory, Intruder & C2 Routers
    app.include_router(proxy_router)
    app.include_router(ad_router)
    app.include_router(intruder_router)
    app.include_router(c2_router)
    app.include_router(payload_router)
    app.include_router(standards_router)
    app.include_router(cve_router)
    app.include_router(attack_router)
    app.include_router(bas_router)
    app.include_router(remediation_router)
    app.include_router(surface_router)
    app.include_router(intel_router)
    app.include_router(iot_router)
    app.include_router(ai_router)
    app.include_router(ai_redteam_router)
    app.include_router(supplychain_router)
    app.include_router(k8s_router)
    app.include_router(evasion_router)
    app.include_router(cloud_router)
    app.include_router(apispecter_router)
    app.include_router(soar_router)
    app.include_router(zerotrust_router)
    app.include_router(deception_router)
    app.include_router(traffic_router, prefix="/api/traffic", tags=["Traffic"])

    # -------------------------------------------------------------------------
    # REST API Endpoints
    # -------------------------------------------------------------------------

    @app.get("/api/system/health", response_model=SystemHealth)
    async def get_system_health() -> SystemHealth:
        """Return operational server telemetry and active workload metrics."""
        scans = await scan_storage.list_scans()
        active = len(scan_manager._active_tasks)
        completed = sum(1 for s in scans if s.status == ScanStatus.COMPLETED)
        templates = len(TemplateLoader.load_builtin_templates())
        uptime = time.time() - scan_manager.start_time

        return SystemHealth(
            uptime_seconds=round(uptime, 2),
            active_scans=active,
            completed_scans=completed,
            total_templates=templates,
            total_scans_recorded=len(scans),
            engine_status="OK",
            version="0.1.0",
        )

    @app.get("/api/scans")
    async def list_scans() -> dict[str, Any]:
        """List all tracked historical and active scan summaries."""
        scans = await scan_storage.list_scans()
        return {"scans": [s.model_dump(mode="json") for s in scans]}

    @app.post("/api/scans/start", status_code=200)
    async def start_scan(request: ScanRequest) -> dict[str, str]:
        """Initiate a new background security audit task."""
        scan_id = await scan_manager.start_scan(request)
        return {"scan_id": scan_id, "target": request.target, "status": "RUNNING"}

    @app.get("/api/scans/{scan_id}", response_model=ScanDetail)
    async def get_scan_details(scan_id: str) -> ScanDetail:
        """Fetch full details, findings, logs, and graph topology for a specific scan."""
        detail = await scan_storage.get_scan(scan_id)
        if not detail:
            raise HTTPException(status_code=404, detail=f"Scan with ID '{scan_id}' not found")
        return detail

    @app.get("/api/scans/{scan_id}/topology")
    async def get_scan_topology(scan_id: str) -> dict[str, Any]:
        """Fetch visual attack surface graph topology for a scan."""
        detail = await scan_storage.get_scan(scan_id)
        if not detail:
            raise HTTPException(status_code=404, detail=f"Scan with ID '{scan_id}' not found")
        if detail.topology:
            return detail.topology.model_dump(mode="json")
        return {"nodes": [], "edges": []}

    @app.get("/api/scans/{scan_id}/attack-graph")
    async def get_scan_attack_graph(scan_id: str) -> dict[str, Any]:
        """Fetch dynamic multi-hop attack graph, choke points, and simulation metrics."""
        detail = await scan_storage.get_scan(scan_id)
        if not detail or not detail.report_data:
            raise HTTPException(
                status_code=404, detail="Scan not found or has no completed report data"
            )

        try:
            report = NetSpecterReport.model_validate(detail.report_data)
        except Exception as exc:
            raise HTTPException(
                status_code=500, detail=f"Failed to reconstitute report: {exc}"
            ) from exc

        graph = AttackGraph.compile_from_report(report)
        sim_report = AttackSimulator.run_simulation(graph, target=report.target)
        return {
            "scan_id": scan_id,
            "target": report.target,
            "graph": graph.to_dict(),
            "simulation": sim_report.to_dict(),
            "mermaid": graph.to_mermaid(),
        }

    @app.get("/api/scans/{scan_id}/findings/{finding_id}/deep-analysis")
    async def get_finding_deep_analysis(scan_id: str, finding_id: str) -> dict[str, Any]:
        """Fetch exhaustive component-level root cause, attack scenario, and multi-language remediation."""
        detail = await scan_storage.get_scan(scan_id)
        if not detail:
            raise HTTPException(status_code=404, detail=f"Scan with ID '{scan_id}' not found")

        target_finding = next((f for f in detail.findings if f.id == finding_id), None)
        if not target_finding and finding_id.isdigit():
            idx = int(finding_id)
            if 0 <= idx < len(detail.findings):
                target_finding = detail.findings[idx]

        if not target_finding:
            raise HTTPException(
                status_code=404, detail=f"Finding '{finding_id}' not found in scan '{scan_id}'"
            )

        diag = target_finding.get_deep_analysis()
        return diag.to_dict() if hasattr(diag, "to_dict") else dict(diag)

    @app.post("/api/findings/analyze")
    async def analyze_custom_finding(finding_data: dict[str, Any]) -> dict[str, Any]:
        """Generate deep component breakdown, root cause, attack reproduction and multi-language patches."""
        from netspecter.audit.deep_analyzer import DeepFindingAnalyzer

        diag = DeepFindingAnalyzer.analyze(finding_data)
        return diag.to_dict()

    @app.post("/api/demo/activate")
    async def activate_demo_simulation() -> dict[str, Any]:
        """Load turnkey enterprise assessment data and activate all SOC modules."""
        from netspecter.dashboard.demo_data import create_enterprise_demo_scan

        detail, _report = create_enterprise_demo_scan()
        await scan_storage.save_scan(detail)

        return {
            "status": "success",
            "message": "Enterprise demo simulation activated successfully",
            "scan_id": detail.summary.id,
            "target": detail.summary.target,
            "total_findings": detail.summary.total_findings,
            "hosts_count": detail.summary.hosts_count,
            "risk_score": detail.summary.risk_score,
            "scan": detail.model_dump(mode="json"),
        }

    @app.post("/api/scans/{scan_id}/cancel")
    async def cancel_scan(scan_id: str) -> dict[str, Any]:
        """Halt execution of an active audit task."""
        success = await scan_manager.cancel_scan(scan_id)
        if not success:
            raise HTTPException(
                status_code=400, detail=f"Scan '{scan_id}' is not running or already completed"
            )
        return {"scan_id": scan_id, "status": "CANCELLED"}

    @app.delete("/api/scans/{scan_id}")
    async def delete_scan(scan_id: str) -> dict[str, Any]:
        """Remove a scan record from memory."""
        success = await scan_storage.delete_scan(scan_id)
        if not success:
            raise HTTPException(status_code=404, detail=f"Scan with ID '{scan_id}' not found")
        return {"scan_id": scan_id, "deleted": True}

    @app.get("/api/scans/{scan_id}/export/{format_type}", response_model=None)
    async def export_scan_report(scan_id: str, format_type: str) -> Response:
        """Export completed audit report as standalone HTML, JSON, or SARIF."""
        detail = await scan_storage.get_scan(scan_id)
        if not detail or not detail.report_data:
            raise HTTPException(
                status_code=404, detail="Scan not found or has no completed report data to export"
            )

        try:
            report = NetSpecterReport.model_validate(detail.report_data)
        except Exception as exc:
            raise HTTPException(
                status_code=500, detail=f"Failed to reconstitute report: {exc}"
            ) from exc

        fmt = format_type.lower()
        if fmt == "html":
            html_content = generate_html_report(report)
            return HTMLResponse(
                content=html_content,
                headers={
                    "Content-Disposition": f'attachment; filename="netspecter-report-{scan_id}.html"'
                },
            )
        elif fmt == "json":
            json_str = generate_json_report(report)
            return Response(
                content=json_str,
                media_type="application/json",
                headers={
                    "Content-Disposition": f'attachment; filename="netspecter-report-{scan_id}.json"'
                },
            )
        elif fmt == "sarif":
            sarif_str = generate_sarif_report(report)
            return Response(
                content=sarif_str,
                media_type="application/sarif+json",
                headers={
                    "Content-Disposition": f'attachment; filename="netspecter-report-{scan_id}.sarif"'
                },
            )
        elif fmt in ("executive", "executive-html"):
            html_content = generate_executive_report(report)
            return HTMLResponse(
                content=html_content,
                headers={
                    "Content-Disposition": f'attachment; filename="netspecter-executive-report-{scan_id}.html"'
                },
            )
        elif fmt in ("executive-json", "summary-json"):
            sum_data = generate_executive_summary_dict(report)
            return JSONResponse(
                content=sum_data,
                headers={
                    "Content-Disposition": f'attachment; filename="netspecter-executive-summary-{scan_id}.json"'
                },
            )
        else:
            raise HTTPException(
                status_code=400,
                detail="Invalid format. Supported formats: html, json, sarif, executive, executive-json",
            )

    @app.get("/api/templates")
    async def list_templates() -> dict[str, Any]:
        """List all available built-in security audit and CVE detection templates."""
        templates = TemplateLoader.load_builtin_templates()
        items = [
            {
                "id": t.id,
                "name": t.info.name,
                "severity": t.info.severity.value,
                "tags": t.info.tags,
                "author": t.info.author,
                "description": t.info.description,
                "cwe_id": t.info.cwe_id,
                "cve_id": t.info.metadata.get("cve_id"),
            }
            for t in templates
        ]
        return {"templates": items}

    # -------------------------------------------------------------------------
    # WebSocket Real-Time Telemetry
    # -------------------------------------------------------------------------

    @app.websocket("/ws/scans/{scan_id}")
    async def websocket_scan_endpoint(websocket: WebSocket, scan_id: str) -> None:
        """Stream real-time progress, logs, and findings for a specific scan."""
        await websocket.accept()
        await scan_manager.register_listener(websocket, scan_id)

        # Send existing logs on initial connection
        scan = await scan_storage.get_scan(scan_id)
        if scan:
            for log in scan.logs:
                await websocket.send_json(
                    {
                        "scan_id": scan_id,
                        "event": "log",
                        "data": log.model_dump(mode="json"),
                    }
                )
            await websocket.send_json(
                {
                    "scan_id": scan_id,
                    "event": "progress",
                    "data": {
                        "progress_percent": scan.summary.progress_percent,
                        "phase": scan.summary.current_phase,
                    },
                }
            )

        try:
            while True:
                # Keepalive ping/pong
                msg = await websocket.receive_text()
                if msg == "ping":
                    await websocket.send_text("pong")
        except WebSocketDisconnect:
            pass
        finally:
            await scan_manager.unregister_listener(websocket, scan_id)

    @app.websocket("/ws/dashboard")
    async def websocket_dashboard_endpoint(websocket: WebSocket) -> None:
        """Stream global scan lifecycle updates to executive dashboard."""
        await websocket.accept()
        await scan_manager.register_listener(websocket)
        try:
            while True:
                msg = await websocket.receive_text()
                if msg == "ping":
                    await websocket.send_text("pong")
        except WebSocketDisconnect:
            pass
        finally:
            await scan_manager.unregister_listener(websocket)

    # -------------------------------------------------------------------------
    # Static Assets & SPA Fallback
    # -------------------------------------------------------------------------

    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/{full_path:path}", response_model=None)
    async def serve_spa(full_path: str) -> Response:
        """Serve the dashboard SPA frontend."""
        if full_path:
            candidate = STATIC_DIR / full_path
            if candidate.is_file():
                return FileResponse(candidate)
        index_file = STATIC_DIR / "index.html"
        if index_file.is_file():
            return FileResponse(index_file)
        return HTMLResponse("<h1>NetSpecter Dashboard Initializing...</h1>")

    return app


# Default application instance
app = create_app()
create_dashboard_app = create_app
