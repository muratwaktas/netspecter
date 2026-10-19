"""
NetSpecter Enterprise Threat Intelligence, Brand Protection & Dark Web Breach Suite.
"""

from netspecter.intel.breach import (
    BreachIntelligenceEngine,
    CURATED_BREACH_DATABASE,
)
from netspecter.intel.models import (
    BreachRecord,
    EmailBreachResult,
    KAnonymityPasswordResult,
    PermutationRisk,
    PermutedDomain,
    RansomwareCampaign,
    ThreatIntelCorrelation,
    TyposquatReport,
    TyposquatType,
)
from netspecter.intel.ransomware import (
    RANSOMWARE_CAMPAIGNS,
    RansomwareThreatEngine,
)
from netspecter.intel.typosquat import TyposquatEngine

__all__ = [
    "BreachIntelligenceEngine",
    "BreachRecord",
    "CURATED_BREACH_DATABASE",
    "EmailBreachResult",
    "KAnonymityPasswordResult",
    "PermutationRisk",
    "PermutedDomain",
    "RANSOMWARE_CAMPAIGNS",
    "RansomwareCampaign",
    "RansomwareThreatEngine",
    "ThreatIntelCorrelation",
    "TyposquatEngine",
    "TyposquatReport",
    "TyposquatType",
]
