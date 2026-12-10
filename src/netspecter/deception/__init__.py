"""
NetSpecter Cyber Deception Grid & Canary Defense Engine ("DeceptionSpecter").
Provides active canary token synthesis, endpoint breadcrumb seeding, honeypot listeners,
and zero-false-positive intrusion alerts with automated SOAR containment.
"""

from __future__ import annotations

from netspecter.deception.breadcrumb_engine import BreadcrumbEngine
from netspecter.deception.engine import DeceptionSpecterEngine
from netspecter.deception.honeypot_listener import HoneypotListener
from netspecter.deception.models import (
    Breadcrumb,
    BreadcrumbType,
    CanaryToken,
    CanaryTriggerEvent,
    CanaryType,
    DeceptionReport,
    HoneypotServiceConfig,
)
from netspecter.deception.token_generator import CanaryTokenGenerator

__all__ = [
    "Breadcrumb",
    "BreadcrumbEngine",
    "BreadcrumbType",
    "CanaryToken",
    "CanaryTokenGenerator",
    "CanaryTriggerEvent",
    "CanaryType",
    "DeceptionReport",
    "DeceptionSpecterEngine",
    "HoneypotListener",
    "HoneypotServiceConfig",
]
