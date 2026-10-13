"""
NetSpecter Autonomous Security Assessment Engine.
Drives adaptive threat modeling, multi-protocol service correlation,
intelligent decision trees, and targeted vulnerability exploitation.
"""

from __future__ import annotations

from netspecter.autonomous.attack_simulator import (
    AttackSimulationReport,
    AttackSimulator,
    SimulatedHopResult,
    SimulatedPathResult,
)
from netspecter.autonomous.decision_engine import DecisionEngine
from netspecter.autonomous.models import (
    AutonomousDecision,
    AutonomousPhase,
    DecisionSeverity,
    TargetContext,
)
from netspecter.autonomous.orchestrator import AutonomousOrchestrator

__all__ = [
    "AutonomousPhase",
    "DecisionSeverity",
    "AutonomousDecision",
    "TargetContext",
    "DecisionEngine",
    "AutonomousOrchestrator",
    "AttackSimulator",
    "AttackSimulationReport",
    "SimulatedHopResult",
    "SimulatedPathResult",
]
