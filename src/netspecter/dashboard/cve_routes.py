"""
NetSpecter Dashboard REST Endpoints: Threat Intelligence & CVE Catalog.
Exposes endpoints for catalog search, CPE version evaluation, CISA KEV filters,
and EPSS scoring to the Web SOC Dashboard.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from netspecter.cve.database import CveDatabase
from netspecter.cve.feed_sync import FeedSyncEngine

cve_router = APIRouter(prefix="/api/cve", tags=["Threat Intelligence & CVE Engine"])


class CveLookupApiRequest(BaseModel):
    """Payload to evaluate software version and banner telemetry."""

    product: str | None = Field(
        default=None, description="Software product token (e.g. nginx, openssh)"
    )
    version: str | None = Field(
        default=None, description="Software version string (e.g. 1.20.0, 9.2p1)"
    )
    banner: str | None = Field(default=None, description="Raw HTTP or protocol banner string")
    service: str = Field(default="http", description="Network service name (e.g. http, ssh)")
    target: str = Field(default="127.0.0.1", description="Target IP or hostname")
    port: int = Field(default=80, description="Target port number")


class CveSyncApiRequest(BaseModel):
    """Payload to initiate threat feed synchronization."""

    offline: bool = Field(
        default=False, description="Use local offline cache without contacting external endpoints"
    )
    timeout_sec: float = Field(default=10.0, description="Socket timeout for external feeds")


@cve_router.get("/stats")
async def get_cve_catalog_stats() -> dict[str, Any]:
    """Returns coverage and weaponization statistics for the threat intelligence catalog."""
    db = CveDatabase.get_instance()
    stats = db.get_stats()
    return stats.model_dump()


@cve_router.get("/search")
async def search_cves(
    q: str | None = Query(default=None, description="Search keyword across CVEs"),
    min_cvss: float = Query(
        default=0.0, ge=0.0, le=10.0, description="Minimum CVSS v3.1 base score"
    ),
    cisa_kev: bool = Query(
        default=False, description="Filter for CISA KEV actively exploited vulnerabilities"
    ),
    vendor: str | None = Query(default=None, description="Filter by vendor"),
    product: str | None = Query(default=None, description="Filter by product"),
    limit: int = Query(default=50, ge=1, le=200, description="Max results to return"),
) -> dict[str, Any]:
    """Searches the threat intelligence catalog."""
    db = CveDatabase.get_instance()
    records = db.search(
        query=q,
        min_cvss=min_cvss,
        cisa_kev_only=cisa_kev,
        vendor=vendor,
        product=product,
        limit=limit,
    )
    return {
        "count": len(records),
        "query": q,
        "results": [r.model_dump() for r in records],
    }


@cve_router.get("/{cve_id}")
async def get_cve_detail(cve_id: str) -> dict[str, Any]:
    """Retrieves full intelligence dossier for a specific CVE identifier."""
    db = CveDatabase.get_instance()
    record = db.get_cve(cve_id)
    if not record:
        raise HTTPException(
            status_code=404, detail=f"CVE {cve_id.upper()} not found in intelligence catalog."
        )
    return record.model_dump()


@cve_router.post("/lookup")
async def lookup_service_cves(payload: CveLookupApiRequest) -> dict[str, Any]:
    """Evaluates service telemetry against known vulnerability expressions."""
    db = CveDatabase.get_instance()
    result = db.evaluate_service(
        target_endpoint=payload.target,
        port=payload.port,
        service_name=payload.service,
        product=payload.product,
        version=payload.version,
        banner=payload.banner,
    )
    return result.model_dump()


@cve_router.post("/sync")
async def trigger_feed_sync(payload: CveSyncApiRequest) -> dict[str, Any]:
    """Triggers CISA KEV and EPSS threat feed synchronization."""
    engine = FeedSyncEngine()
    db = CveDatabase.get_instance()
    stats = await engine.sync_all(db=db, offline=payload.offline)
    return {
        "status": "success",
        "mode": stats.last_synced,
        "cisa_kev_count": stats.cisa_kev_count,
        "high_epss_count": stats.high_epss_count,
        "total_cves": stats.total_cves,
    }
