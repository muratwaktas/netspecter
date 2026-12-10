"""
NetSpecter Autonomous Threat Modeling & Adaptive Recon Data Models.
Defines execution phases, contextual target knowledge, and intelligent decision telemetry.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from netspecter.core.models import HostFinding, PortFinding, ServiceInfo, WebFinding
from netspecter.secrets.models import SecretFinding


class AutonomousPhase(StrEnum):
    """Phases of the autonomous security scanning pipeline."""

    RECON_IP_DISCOVERY = "recon_ip_discovery"
    PORT_SERVICE_ENUM = "port_service_enum"
    OT_SCADA_AUDIT = "ot_scada_audit"
    AI_MODEL_REDTEAM = "ai_model_redteam"
    PERIMETER_WAF_TLS = "perimeter_waf_tls"
    ATTACK_SURFACE_CRAWL = "attack_surface_crawl"
    TECH_STACK_IDENT = "tech_stack_ident"
    TARGETED_VULN_AUDIT = "targeted_vuln_audit"
    SECRET_LIVE_VERIFY = "secret_live_verify"
    CLOUD_BUCKET_AUDIT = "cloud_bucket_audit"
    CONSOLIDATION = "consolidation"


class DecisionSeverity(StrEnum):
    """Significance level of an autonomous orchestrator decision."""

    INFO = "INFO"
    NOTICE = "NOTICE"
    TRIGGER = "TRIGGER"
    CRITICAL = "CRITICAL"


class AutonomousDecision(BaseModel):
    """Represents an intelligent deductive action chosen by the security engine."""

    model_config = ConfigDict(extra="allow")

    phase: AutonomousPhase
    trigger: str
    action: str
    reason: str
    severity: DecisionSeverity = DecisionSeverity.TRIGGER
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def format_cli(self) -> str:
        """Formatted decision log for terminal output."""
        return f"[bold yellow]🧠 [{self.phase.value}][/bold yellow] [bold cyan]{self.trigger}[/bold cyan] ➔ [bold green]{self.action}[/bold green] ([dim]{self.reason}[/dim])"


class TargetContext(BaseModel):
    """Dynamic, evolving knowledge base compiled for the target host."""

    model_config = ConfigDict(extra="allow", arbitrary_types_allowed=True)

    raw_target: str
    resolved_ip: str = ""
    resolved_hostname: str | None = None
    is_ip_input: bool = False

    # Discovered Attack Surface
    discovered_domains: list[str] = Field(default_factory=list)
    host_finding: HostFinding | None = None
    open_ports: list[PortFinding] = Field(default_factory=list)
    services: dict[int, ServiceInfo] = Field(default_factory=dict)
    detected_technologies: list[str] = Field(default_factory=list)
    detected_waf: str | None = None
    primary_web_url: str | None = None
    web_candidates: list[str] = Field(default_factory=list)
    ot_ports: list[int] = Field(default_factory=list)
    ai_endpoints: list[str] = Field(default_factory=list)

    # Crawling & Sensitive Artefacts
    crawled_urls: list[str] = Field(default_factory=list)
    disclosed_files: list[str] = Field(default_factory=list)
    discovered_secrets: list[SecretFinding] = Field(default_factory=list)
    verified_secrets: list[SecretFinding] = Field(default_factory=list)
    bucket_findings: list[Any] = Field(default_factory=list)

    # Autonomous Decisions & Findings
    decisions: list[AutonomousDecision] = Field(default_factory=list)
    all_findings: list[WebFinding] = Field(default_factory=list)

    def add_decision(
        self,
        phase: AutonomousPhase,
        trigger: str,
        action: str,
        reason: str,
        severity: DecisionSeverity = DecisionSeverity.TRIGGER,
    ) -> AutonomousDecision:
        """Appends and returns an orchestrator decision."""
        decision = AutonomousDecision(
            phase=phase,
            trigger=trigger,
            action=action,
            reason=reason,
            severity=severity,
        )
        self.decisions.append(decision)
        return decision
