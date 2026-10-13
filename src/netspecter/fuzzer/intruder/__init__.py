"""
NetSpecter Advanced Web Intruder & Fuzzing Workbench.
Enterprise HTTP fuzzing engine supporting Sniper, Battering Ram, Pitchfork,
and Cluster Bomb attack modes with real-time anomaly discovery.
"""

from __future__ import annotations

from netspecter.fuzzer.intruder.anomaly_detector import AnomalyDetector, BaselineProfile
from netspecter.fuzzer.intruder.engine import IntruderEngine
from netspecter.fuzzer.intruder.models import (
    GrepMatchRule,
    GrepRule,
    IntruderAttackMode,
    IntruderConfig,
    IntruderJobStatus,
    IntruderJobSummary,
    IntruderResult,
    ParsedTemplateRequest,
    PayloadProcessorConfig,
    PayloadProcessorType,
    PayloadSetConfig,
    PayloadType,
    RequestPositionMarker,
)
from netspecter.fuzzer.intruder.payload_engine import BUILTIN_WORDLISTS, PayloadEngine
from netspecter.fuzzer.intruder.template_parser import TemplateParser

__all__ = [
    "IntruderAttackMode",
    "PayloadType",
    "PayloadProcessorType",
    "PayloadProcessorConfig",
    "PayloadSetConfig",
    "GrepRule",
    "GrepMatchRule",
    "RequestPositionMarker",
    "ParsedTemplateRequest",
    "IntruderConfig",
    "IntruderResult",
    "IntruderJobStatus",
    "IntruderJobSummary",
    "TemplateParser",
    "PayloadEngine",
    "BUILTIN_WORDLISTS",
    "BaselineProfile",
    "AnomalyDetector",
    "IntruderEngine",
]
