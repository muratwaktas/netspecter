"""
NetSpecter C2 Beaconing & Lateral Movement Simulation Models.
Defines strongly typed schemas for malleable C2 egress profiles, beacon telemetry,
MITRE ATT&CK TTP mapping, lateral pivoting techniques, and SOC/EDR detection footprints.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class BeaconProtocol(StrEnum):
    """Network transport protocols used by adversary C2 beacons."""

    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"
    SMB_NAMED_PIPE = "SMB_NAMED_PIPE"


class LateralTechnique(StrEnum):
    """MITRE ATT&CK categorized lateral movement techniques."""

    SSH_KEY_HOP = "T1021.004"  # Remote Services: SSH
    WINRM_EXEC = "T1021.006"  # Remote Services: Windows Remote Management
    WMI_EXEC = "T1047"  # Windows Management Instrumentation
    SMB_PSEXEC = "T1021.002"  # Remote Services: SMB/Windows Admin Shares
    PASS_THE_HASH = "T1550.002"  # Use Alternate Authentication Material: Pass the Hash
    PASS_THE_TICKET = "T1550.003"  # Use Alternate Authentication Material: Pass the Ticket
    SOCKS_TUNNEL = "T1090.002"  # Proxy: External/Internal Network SOCKS Tunnel


class HostZone(StrEnum):
    """Enterprise network segmentation classification."""

    PERIMETER_DMZ = "PERIMETER_DMZ"
    CORPORATE_WORKSTATION = "CORPORATE_WORKSTATION"
    INTERNAL_APP_SERVER = "INTERNAL_APP_SERVER"
    DATA_CLUSTER = "DATA_CLUSTER"
    ACTIVE_DIRECTORY_CORE = "ACTIVE_DIRECTORY_CORE"
    CLOUD_PROD_VPC = "CLOUD_PROD_VPC"


class MalleableProfile(BaseModel):
    """Malleable C2 communication profile simulating known adversary tradecraft."""

    name: str
    adversary_group: str  # e.g., "APT29 (Cozy Bear)", "APT28 (Fancy Bear)", "FIN7"
    protocol: BeaconProtocol = BeaconProtocol.HTTPS
    user_agent: str
    sleep_interval_sec: float = 5.0
    jitter_percent: float = 20.0  # 0% - 100%
    uri_paths: list[str] = Field(default_factory=list)
    http_headers: dict[str, str] = Field(default_factory=dict)
    dns_subdomain: str = "cdn.corp-telemetry.internal"
    dns_record_type: str = "TXT"


class BeaconInstance(BaseModel):
    """Simulated active implant / agent running on a compromised host."""

    beacon_id: str = Field(default_factory=lambda: f"b-{uuid4().hex[:6]}")
    host_ip: str
    hostname: str
    zone: HostZone = HostZone.PERIMETER_DMZ
    username: str = "www-data"
    is_elevated: bool = False  # True if root / NT AUTHORITY\\SYSTEM
    os_family: str = "Linux"  # "Linux" or "Windows"
    profile_name: str = "apt29_cozy_bear"
    last_checkin: datetime = Field(default_factory=lambda: datetime.now(UTC))
    total_checkins: int = 0


class EdrTelemetryFootprint(BaseModel):
    """Expected endpoint detection (EDR/SIEM/Zeek) signals triggered by an offensive action."""

    sysmon_event_ids: list[int] = Field(default_factory=list)  # e.g., [1, 3, 10]
    windows_event_ids: list[int] = Field(default_factory=list)  # e.g., [4624, 4672]
    process_spawned: str = ""
    network_indicator: str = ""
    detection_risk: str = "Low"  # "Low", "Medium", "High (Noisy)"
    mitre_technique_id: str = ""
    mitre_technique_name: str = ""


class LateralHopStep(BaseModel):
    """An individual hop in a lateral movement chain from source to destination."""

    step_number: int
    source_host: str
    target_host: str
    source_zone: HostZone
    target_zone: HostZone
    technique: LateralTechnique
    technique_name: str
    required_credentials: str
    edr_footprint: EdrTelemetryFootprint
    success_probability: float  # 0.0 - 1.0
    estimated_noise_level: str  # "Stealthy", "Detectable", "High Alarm"
    notes: str = ""


class LateralMovementPlan(BaseModel):
    """End-to-end multi-hop lateral movement trajectory to target crown jewels."""

    plan_id: str = Field(default_factory=lambda: f"lat-{uuid4().hex[:6]}")
    target_objective: str  # e.g., "Active Directory Domain Controller (DC01)"
    entry_beacon: BeaconInstance
    hops: list[LateralHopStep] = Field(default_factory=list)
    total_hops: int = 0
    cumulative_stealth_score: float = 0.85  # 0.0 to 1.0
    detection_probability: float = 0.25
    anticipated_soc_alerts: list[str] = Field(default_factory=list)
    narrative: str = ""


class C2SimulationReport(BaseModel):
    """Comprehensive adversary emulation and lateral movement simulation assessment report."""

    simulation_id: str = Field(default_factory=lambda: f"c2-sim-{uuid4().hex[:8]}")
    target_organization: str
    adversary_profile: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    active_beacons: list[BeaconInstance] = Field(default_factory=list)
    lateral_plans: list[LateralMovementPlan] = Field(default_factory=list)
    mitre_ttps_covered: list[str] = Field(default_factory=list)
    edr_detection_matrix: list[dict[str, Any]] = Field(default_factory=list)
    overall_resilience_rating: str = "MODERATE"  # HIGH, MODERATE, CRITICAL_EXPOSURE
    choke_point_isolation_recommendation: str = ""
