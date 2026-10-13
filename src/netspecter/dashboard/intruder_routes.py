"""
NetSpecter Dashboard REST API: Web Intruder & Fuzzing Workbench Endpoints.
Allows initiating, inspecting, streaming, and managing high-throughput intruder jobs.
"""

from __future__ import annotations

import asyncio
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from netspecter.fuzzer.intruder.engine import IntruderEngine
from netspecter.fuzzer.intruder.models import (
    IntruderAttackMode,
    IntruderConfig,
    IntruderJobStatus,
    PayloadSetConfig,
    PayloadType,
)
from netspecter.fuzzer.intruder.payload_engine import BUILTIN_WORDLISTS

intruder_router = APIRouter(prefix="/api/intruder", tags=["Intruder"])

# In-memory tracking of intruder jobs and engines
ACTIVE_INTRUDER_JOBS: dict[str, dict[str, Any]] = {}


class StartIntruderRequest(BaseModel):
    """Payload to launch a web intruder session."""

    template_raw: str
    target_url: str = ""
    attack_mode: IntruderAttackMode = IntruderAttackMode.SNIPER
    payloads: list[str] = Field(default_factory=list)
    wordlist_id: str | None = None
    range_min: int | None = None
    range_max: int | None = None
    range_step: int = 1
    concurrency: int = 10
    rate_limit_rps: float = 0.0
    jitter_ms: int = 0
    timeout_sec: float = 10.0


@intruder_router.get("/wordlists")
async def get_builtin_wordlists() -> dict[str, Any]:
    """Retrieve available built-in offensive payload dictionaries."""
    return {
        "wordlists": [
            {
                "id": k,
                "count": len(v),
                "preview": v[:3],
            }
            for k, v in BUILTIN_WORDLISTS.items()
        ]
    }


@intruder_router.post("/start")
async def start_intruder_job(req: StartIntruderRequest) -> dict[str, Any]:
    """Initiates an asynchronous intruder fuzzing job in the background."""
    payload_sets: list[PayloadSetConfig] = []

    if req.range_min is not None and req.range_max is not None:
        payload_sets.append(
            PayloadSetConfig(
                set_id=1,
                payload_type=PayloadType.NUMBERS,
                range_min=req.range_min,
                range_max=req.range_max,
                range_step=req.range_step,
            )
        )
    elif req.wordlist_id:
        payload_sets.append(
            PayloadSetConfig(
                set_id=1,
                payload_type=PayloadType.WORDLIST,
                wordlist_path=req.wordlist_id,
            )
        )
    elif req.payloads:
        payload_sets.append(
            PayloadSetConfig(
                set_id=1,
                payload_type=PayloadType.CUSTOM_LIST,
                items=req.payloads,
            )
        )
    else:
        payload_sets.append(
            PayloadSetConfig(
                set_id=1,
                payload_type=PayloadType.WORDLIST,
                wordlist_path="sqli_auth_bypass",
            )
        )

    config = IntruderConfig(
        attack_mode=req.attack_mode,
        template_raw=req.template_raw,
        target_url=req.target_url,
        payload_sets=payload_sets,
        concurrency=req.concurrency,
        rate_limit_rps=req.rate_limit_rps,
        jitter_ms=req.jitter_ms,
        timeout_sec=req.timeout_sec,
    )

    engine = IntruderEngine(config)
    job_id = f"job-{uuid4().hex[:8]}"
    engine.summary.job_id = job_id

    # Store job context
    job_data = {
        "job_id": job_id,
        "engine": engine,
        "results": engine.results,
        "task": asyncio.create_task(engine.run()),
    }
    ACTIVE_INTRUDER_JOBS[job_id] = job_data

    return {
        "job_id": job_id,
        "status": IntruderJobStatus.RUNNING.value,
        "attack_mode": req.attack_mode.value,
        "total_payloads": engine.summary.total_payloads,
    }


@intruder_router.get("/jobs")
async def list_intruder_jobs() -> dict[str, Any]:
    """Lists all active and completed intruder jobs."""
    jobs: list[dict[str, Any]] = []
    for data in ACTIVE_INTRUDER_JOBS.values():
        eng: IntruderEngine = data["engine"]
        jobs.append(eng.summary.model_dump(mode="json"))
    return {"jobs": jobs}


@intruder_router.get("/jobs/{job_id}")
async def get_intruder_job_status(job_id: str) -> dict[str, Any]:
    """Retrieves real-time status and metrics of a specific intruder job."""
    if job_id not in ACTIVE_INTRUDER_JOBS:
        raise HTTPException(status_code=404, detail="Intruder job not found")

    eng: IntruderEngine = ACTIVE_INTRUDER_JOBS[job_id]["engine"]
    return {
        "summary": eng.summary.model_dump(mode="json"),
        "results_count": len(eng.results),
        "anomalies_count": eng.summary.anomalies_count,
    }


@intruder_router.get("/jobs/{job_id}/results")
async def get_intruder_job_results(
    job_id: str,
    anomalies_only: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Retrieves paginated results for an intruder job."""
    if job_id not in ACTIVE_INTRUDER_JOBS:
        raise HTTPException(status_code=404, detail="Intruder job not found")

    eng: IntruderEngine = ACTIVE_INTRUDER_JOBS[job_id]["engine"]
    results = eng.results

    if anomalies_only:
        results = [r for r in results if r.is_anomaly]

    total_matched = len(results)
    sliced = results[offset : offset + limit]

    return {
        "job_id": job_id,
        "total": total_matched,
        "limit": limit,
        "offset": offset,
        "results": [r.model_dump(mode="json") for r in sliced],
    }


@intruder_router.post("/jobs/{job_id}/stop")
async def stop_intruder_job(job_id: str) -> dict[str, Any]:
    """Halts execution of a running intruder job."""
    if job_id not in ACTIVE_INTRUDER_JOBS:
        raise HTTPException(status_code=404, detail="Intruder job not found")

    eng: IntruderEngine = ACTIVE_INTRUDER_JOBS[job_id]["engine"]
    eng.stop()
    return {"job_id": job_id, "status": "cancelled"}
