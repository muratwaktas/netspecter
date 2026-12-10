"""
NetSpecter SOAR (Security Orchestration, Automation, and Response) & Purple Team Suite ("SpecterSOAR").
Provides universal enterprise SIEM/XDR streaming (ECS, Splunk HEC, Sentinel CEF, Syslog),
automated incident containment playbooks, MITRE D3FEND defensive countermeasures,
and collaborative Purple Team posture scoring (MTTD, MTTR, detection coverage).
"""

from __future__ import annotations

from netspecter.soar.d3fend_matrix import D3fendCatalog, D3fendMatrixEngine
from netspecter.soar.models import (
    ContainmentActionType,
    D3fendCountermeasure,
    D3fendMatrixResult,
    D3fendTactic,
    IncidentPlaybook,
    PlaybookExecutionResult,
    PlaybookExecutionStatus,
    PlaybookStep,
    PlaybookTriggerType,
    PurpleTeamReport,
    PurpleTeamSimulation,
    PurpleTeamVerdict,
    SiemFormat,
    SiemStreamLog,
    SoarReport,
)
from netspecter.soar.playbook_engine import PlaybookCatalog, PlaybookEngine
from netspecter.soar.purple_evaluator import PurpleTeamEvaluator
from netspecter.soar.siem_streamer import SiemStreamer
from netspecter.soar.soar_engine import SpecterSoarEngine

__all__ = [
    "ContainmentActionType",
    "D3fendCatalog",
    "D3fendCountermeasure",
    "D3fendMatrixEngine",
    "D3fendMatrixResult",
    "D3fendTactic",
    "IncidentPlaybook",
    "PlaybookCatalog",
    "PlaybookEngine",
    "PlaybookExecutionResult",
    "PlaybookExecutionStatus",
    "PlaybookStep",
    "PlaybookTriggerType",
    "PurpleTeamEvaluator",
    "PurpleTeamReport",
    "PurpleTeamSimulation",
    "PurpleTeamVerdict",
    "SiemFormat",
    "SiemStreamLog",
    "SiemStreamer",
    "SoarReport",
    "SpecterSoarEngine",
]
