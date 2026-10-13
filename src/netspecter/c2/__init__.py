"""
NetSpecter C2 Beaconing & Lateral Movement Simulation Module.
Provides malleable C2 communication profiles, beacon timing and jitter models,
multi-hop lateral movement trajectory calculations, and EDR detection footprint analysis.
"""

from __future__ import annotations

from netspecter.c2.lateral_engine import LateralEngine
from netspecter.c2.malleable import BUILTIN_MALLEABLE_PROFILES, MalleableEngine
from netspecter.c2.models import (
    BeaconInstance,
    BeaconProtocol,
    C2SimulationReport,
    EdrTelemetryFootprint,
    HostZone,
    LateralHopStep,
    LateralMovementPlan,
    LateralTechnique,
    MalleableProfile,
)
from netspecter.c2.simulator import C2Simulator

__all__ = [
    "BeaconProtocol",
    "LateralTechnique",
    "HostZone",
    "MalleableProfile",
    "BeaconInstance",
    "EdrTelemetryFootprint",
    "LateralHopStep",
    "LateralMovementPlan",
    "C2SimulationReport",
    "BUILTIN_MALLEABLE_PROFILES",
    "MalleableEngine",
    "LateralEngine",
    "C2Simulator",
]
