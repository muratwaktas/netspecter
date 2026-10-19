"""
NetSpecter Dashboard REST API: C2 Beaconing & Lateral Movement Simulation Endpoints.
Allows evaluating adversary emulation profiles, executing lateral movement simulations,
and generating defensive EDR/SOC telemetry footprints.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel

from netspecter.c2.lateral_engine import TECHNIQUE_FOOTPRINTS
from netspecter.c2.malleable import BUILTIN_MALLEABLE_PROFILES, MalleableEngine
from netspecter.c2.models import BeaconInstance, HostZone
from netspecter.c2.simulator import C2Simulator

c2_router = APIRouter(prefix="/api/c2", tags=["C2 & Lateral Simulation"])


class SimulateC2Request(BaseModel):
    """Payload to launch a C2 & lateral movement simulation."""

    target_org: str = "Enterprise Target Corp"
    profile_name: str = "apt29_cozy_bear"
    entry_ip: str = "10.100.4.15"
    target_objective: str = "Active Directory Domain Controller (DC01)"


class BeaconTestRequest(BaseModel):
    """Payload to test C2 beacon check-in timing and headers."""

    profile_name: str = "apt29_cozy_bear"
    host_ip: str = "10.100.4.15"


@c2_router.get("/profiles")
async def get_c2_profiles() -> dict[str, Any]:
    """Retrieves all embedded malleable C2 adversary profiles."""
    profiles = []
    for key, p in BUILTIN_MALLEABLE_PROFILES.items():
        profiles.append(
            {
                "id": key,
                "adversary_group": p.adversary_group,
                "protocol": p.protocol.value,
                "sleep_interval_sec": p.sleep_interval_sec,
                "jitter_percent": p.jitter_percent,
                "uri_paths": p.uri_paths,
                "headers": p.http_headers,
                "user_agent": p.user_agent,
            }
        )
    return {"profiles": profiles}


@c2_router.post("/beacon-test")
async def test_beacon_telemetry(req: BeaconTestRequest) -> dict[str, Any]:
    """Generates simulated telemetry for a beacon heartbeat check-in."""
    profile = MalleableEngine.get_profile(req.profile_name)
    beacon = BeaconInstance(
        host_ip=req.host_ip,
        hostname=f"endpoint-{req.host_ip.replace('.', '-')}.internal",
        zone=HostZone.PERIMETER_DMZ,
        username="www-data",
        is_elevated=False,
        profile_name=profile.name,
    )
    checkin = MalleableEngine.synthesize_beacon_checkin(beacon, profile)
    checkin["adversary_group"] = profile.adversary_group
    checkin["status"] = "ACTIVE"
    checkin["payload_mask"] = f"{profile.protocol.value} Encapsulated"
    checkin["sleep_jitter_sec"] = checkin.get("sleep_interval_seconds", 30.0)
    checkin["uri"] = checkin.get("uri_endpoint", "/telemetry")
    return {"checkin": checkin}


@c2_router.post("/simulate")
async def simulate_adversary_lateral_movement(req: SimulateC2Request) -> dict[str, Any]:
    """Executes multi-hop adversary lateral movement simulation and returns complete report."""
    report = C2Simulator.run_simulation(
        target_org=req.target_org,
        profile_name=req.profile_name,
        entry_ip=req.entry_ip,
        target_objective=req.target_objective,
    )
    return report.model_dump(mode="json")


@c2_router.get("/ttps")
async def get_lateral_ttps_catalog() -> dict[str, Any]:
    """Retrieves supported MITRE ATT&CK lateral movement techniques and EDR footprints."""
    techniques = []
    for tech, data in TECHNIQUE_FOOTPRINTS.items():
        techniques.append(
            {
                "technique_id": tech.value,
                "technique_name": data["name"],
                "mitre_id": data["mitre_id"],
                "process": data["process"],
                "network": data["network"],
                "detection_risk": data["risk"],
                "probability": data["prob"],
                "sysmon_events": data["sysmon_ids"],
                "windows_events": data["windows_ids"],
            }
        )
    return {"techniques": techniques}
