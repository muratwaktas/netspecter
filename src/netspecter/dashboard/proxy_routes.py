"""
NetSpecter Web Dashboard MITM Proxy & Repeater API Router.
Hosts REST management endpoints, WebSocket telemetry streams for real-time flow capture,
live manual interception queues, and Burp Suite-style Repeater workbench execution.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from netspecter.proxy.engine import ProxyEngine
from netspecter.proxy.models import (
    InterceptDecision,
    ProxyFlow,
    ProxyRequest,
)

logger = logging.getLogger("netspecter.dashboard.proxy")

proxy_router = APIRouter(prefix="/api/proxy", tags=["proxy"])

# Shared singleton ProxyEngine instance for dashboard
dashboard_proxy_engine = ProxyEngine()
_proxy_server_task: asyncio.Task[None] | None = None
_proxy_host: str = "127.0.0.1"
_proxy_port: int = 8080

# Active WebSocket connections for real-time traffic and intercept alerts
traffic_subscribers: set[WebSocket] = set()
intercept_subscribers: set[WebSocket] = set()
repeater_history: list[dict[str, Any]] = []


# -----------------------------------------------------------------------------
# Pydantic Schemas
# -----------------------------------------------------------------------------


class ProxyStartRequest(BaseModel):
    host: str = "127.0.0.1"
    port: int = 8080
    strip_security_headers: bool = False
    spoof_ip: str | None = None


class InterceptToggleRequest(BaseModel):
    enabled: bool


class InterceptActionRequest(BaseModel):
    flow_id: str
    action: str  # "FORWARD", "FORWARD_EDITED", "DROP"
    modified_method: str | None = None
    modified_url: str | None = None
    modified_headers: dict[str, str] | None = None
    modified_body: str | None = None


class RepeaterSendRequest(BaseModel):
    method: str = "GET"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    follow_redirects: bool = True
    timeout: float = 10.0


class RepeaterResponse(BaseModel):
    status_code: int
    reason_phrase: str
    headers: dict[str, str]
    body: str
    elapsed_ms: float
    bytes_received: int


# -----------------------------------------------------------------------------
# Event Broadcasting Helpers
# -----------------------------------------------------------------------------


async def broadcast_flow(flow: ProxyFlow) -> None:
    """Dispatches a newly processed flow event to all connected dashboard websockets."""
    flow_data = flow.model_dump(mode="json")
    dead_sockets = set()
    for ws in list(traffic_subscribers):
        try:
            await ws.send_json({"event": "flow", "data": flow_data})
        except Exception:
            dead_sockets.add(ws)
    for dead in dead_sockets:
        traffic_subscribers.discard(dead)


async def broadcast_intercept(flow: ProxyFlow) -> None:
    """Notifies dashboard that a request has been caught in the intercept breakpoint."""
    flow_data = flow.model_dump(mode="json")
    dead_sockets = set()
    for ws in list(intercept_subscribers):
        try:
            await ws.send_json({"event": "intercept_hold", "data": flow_data})
        except Exception:
            dead_sockets.add(ws)
    for dead in dead_sockets:
        intercept_subscribers.discard(dead)


# Register hooks on dashboard_proxy_engine
def _on_flow_completed(flow: ProxyFlow) -> None:
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(broadcast_flow(flow))
    except RuntimeError:
        pass


dashboard_proxy_engine.server.add_flow_listener(_on_flow_completed)


# -----------------------------------------------------------------------------
# REST Endpoints: Proxy Lifecycle
# -----------------------------------------------------------------------------


@proxy_router.get("/status")
async def get_proxy_status() -> dict[str, Any]:
    """Returns proxy server operational state, listen address, and flow statistics."""
    stats = dashboard_proxy_engine.get_session_stats()
    is_running = _proxy_server_task is not None and not _proxy_server_task.done()
    return {
        "is_running": is_running,
        "host": _proxy_host,
        "port": _proxy_port,
        "intercept_enabled": dashboard_proxy_engine.tamper.intercept_enabled,
        "intercept_queue_size": len(dashboard_proxy_engine.tamper.get_pending_intercepts()),
        "stats": stats.model_dump(mode="json"),
    }


@proxy_router.post("/start")
async def start_proxy_server(req: ProxyStartRequest) -> dict[str, Any]:
    """Starts the background MITM proxy TCP server."""
    global _proxy_server_task, _proxy_host, _proxy_port

    if _proxy_server_task and not _proxy_server_task.done():
        return {
            "status": "ALREADY_RUNNING",
            "message": f"Proxy is already active on {_proxy_host}:{_proxy_port}",
        }

    _proxy_host = req.host
    _proxy_port = req.port

    if req.strip_security_headers:
        dashboard_proxy_engine.tamper.preset_strip_security_headers()

    if req.spoof_ip:
        dashboard_proxy_engine.tamper.preset_spoof_client_ip(req.spoof_ip)

    # Launch server as asyncio task
    _proxy_server_task = asyncio.create_task(
        dashboard_proxy_engine.start(host=_proxy_host, port=_proxy_port)
    )

    # Yield control momentarily so server binds
    await asyncio.sleep(0.1)

    return {
        "status": "STARTED",
        "host": _proxy_host,
        "port": _proxy_port,
    }


@proxy_router.post("/stop")
async def stop_proxy_server() -> dict[str, Any]:
    """Halts the background MITM proxy TCP server."""
    global _proxy_server_task
    await dashboard_proxy_engine.stop()
    if _proxy_server_task:
        _proxy_server_task.cancel()
        _proxy_server_task = None
    return {"status": "STOPPED"}


# -----------------------------------------------------------------------------
# REST Endpoints: Flows & History
# -----------------------------------------------------------------------------


@proxy_router.get("/flows")
async def list_proxy_flows(
    query: str | None = None,
    method: str | None = None,
    status_code: int | None = None,
    intercepted_only: bool = False,
    limit: int = 200,
) -> dict[str, Any]:
    """Lists recent captured HTTP/HTTPS traffic flows with search filters."""
    flows = dashboard_proxy_engine.search_flows(
        keyword=query,
        method=method,
        status_code=status_code,
        tampered_only=intercepted_only,
    )
    trimmed_flows = flows[:limit]
    return {
        "total": len(trimmed_flows),
        "flows": [f.model_dump(mode="json") for f in trimmed_flows],
    }


@proxy_router.get("/flows/{flow_id}")
async def get_proxy_flow_detail(flow_id: str) -> dict[str, Any]:
    """Returns complete header, body, timing, and tamper metadata for a flow."""
    flow = dashboard_proxy_engine.get_flow(flow_id)
    if not flow:
        raise HTTPException(status_code=404, detail=f"Flow '{flow_id}' not found")
    return flow.model_dump(mode="json")


@proxy_router.delete("/flows")
async def clear_proxy_flows() -> dict[str, Any]:
    """Flushes captured flow buffer and resets metrics."""
    dashboard_proxy_engine.clear_history()
    return {"status": "CLEARED"}


# -----------------------------------------------------------------------------
# REST Endpoints: Interception & Tamper Breakpoint
# -----------------------------------------------------------------------------


@proxy_router.post("/intercept/toggle")
async def toggle_intercept(req: InterceptToggleRequest) -> dict[str, Any]:
    """Toggles manual traffic interception breakpoint mode ON/OFF."""
    dashboard_proxy_engine.tamper.enable_manual_intercept(req.enabled)
    return {"intercept_enabled": dashboard_proxy_engine.tamper.intercept_enabled}


@proxy_router.get("/intercept/queue")
async def get_intercept_queue() -> dict[str, Any]:
    """Returns currently paused requests waiting for user decision."""
    pending_reqs = dashboard_proxy_engine.tamper.get_pending_intercepts()
    return {
        "pending_count": len(pending_reqs),
        "queue": [{"flow_id": r.id, "request": r.model_dump(mode="json")} for r in pending_reqs],
    }


@proxy_router.post("/intercept/decision")
async def resolve_intercept_decision(req: InterceptActionRequest) -> dict[str, Any]:
    """Submits user decision to FORWARD, FORWARD_EDITED, or DROP an intercepted request."""
    action_upper = req.action.upper()
    modified_req: ProxyRequest | None = None

    if action_upper == "FORWARD_EDITED":
        decision_enum = InterceptDecision.EDIT_AND_FORWARD
        original_flow = dashboard_proxy_engine.get_flow(req.flow_id)
        if not original_flow:
            raise HTTPException(status_code=404, detail="Flow not found in engine")

        raw_req = original_flow.request
        body_bytes = (
            req.modified_body.encode("utf-8") if req.modified_body is not None else raw_req.body
        )

        modified_req = ProxyRequest(
            id=raw_req.id,
            client_ip=raw_req.client_ip,
            method=req.modified_method or raw_req.method,
            url=req.modified_url or raw_req.url,
            scheme=raw_req.scheme,
            host=raw_req.host,
            port=raw_req.port,
            path=raw_req.path,
            headers=req.modified_headers if req.modified_headers is not None else raw_req.headers,
            body=body_bytes,
        )
    elif action_upper == "DROP":
        decision_enum = InterceptDecision.DROP
    else:
        decision_enum = InterceptDecision.FORWARD

    success = dashboard_proxy_engine.tamper.resolve_intercept(
        request_id=req.flow_id,
        decision=decision_enum,
        modified_req=modified_req,
    )

    if not success:
        raise HTTPException(
            status_code=400, detail=f"Flow '{req.flow_id}' was not found in pending intercept queue"
        )

    return {"flow_id": req.flow_id, "action": action_upper, "resolved": True}


# -----------------------------------------------------------------------------
# REST Endpoints: Repeater Workbench
# -----------------------------------------------------------------------------


@proxy_router.post("/repeater/send", response_model=RepeaterResponse)
async def send_repeater_request(req: RepeaterSendRequest) -> RepeaterResponse:
    """
    Burp Suite-style Repeater executor.
    Sends arbitrary HTTP/HTTPS request, measures exact roundtrip latency, and returns raw response.
    """
    t_start = time.perf_counter()
    async with httpx.AsyncClient(verify=False, follow_redirects=req.follow_redirects) as client:
        try:
            resp = await client.request(
                method=req.method.upper(),
                url=req.url,
                headers=req.headers,
                content=req.body.encode("utf-8") if req.body else None,
                timeout=req.timeout,
            )
            elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

            res_headers = dict(resp.headers)
            body_text = resp.text

            repeater_record = {
                "timestamp": time.time(),
                "request": req.model_dump(),
                "status_code": resp.status_code,
                "elapsed_ms": elapsed_ms,
                "size_bytes": len(resp.content),
            }
            repeater_history.insert(0, repeater_record)
            if len(repeater_history) > 50:
                repeater_history.pop()

            return RepeaterResponse(
                status_code=resp.status_code,
                reason_phrase=resp.reason_phrase or "OK",
                headers=res_headers,
                body=body_text,
                elapsed_ms=elapsed_ms,
                bytes_received=len(resp.content),
            )
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            raise HTTPException(
                status_code=502,
                detail=f"Repeater request failed ({elapsed_ms}ms): {exc}",
            ) from exc


@proxy_router.get("/repeater/history")
async def get_repeater_history() -> dict[str, Any]:
    """Returns recent requests sent through the Repeater workbench."""
    return {"history": repeater_history}


# -----------------------------------------------------------------------------
# WebSockets: Real-time Traffic and Intercept Streams
# -----------------------------------------------------------------------------


@proxy_router.websocket("/ws/traffic")
async def websocket_proxy_traffic(websocket: WebSocket) -> None:
    """Streams live captured HTTP/HTTPS flows to dashboard."""
    await websocket.accept()
    traffic_subscribers.add(websocket)
    try:
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        pass
    finally:
        traffic_subscribers.discard(websocket)


@proxy_router.websocket("/ws/intercept")
async def websocket_proxy_intercept(websocket: WebSocket) -> None:
    """Streams real-time alerts when a request is caught at the interceptor breakpoint."""
    await websocket.accept()
    intercept_subscribers.add(websocket)
    try:
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        pass
    finally:
        intercept_subscribers.discard(websocket)
