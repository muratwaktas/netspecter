"""
NetSpecter SOAR (Security Orchestration, Automation, and Response) & Purple Team Data Models.
Defines SIEM formats, incident response containment playbooks, MITRE D3FEND defensive countermeasures,
and collaborative Purple Team metrics (MTTD/MTTR, detection coverage, blindspots).
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from netspecter.core.models import RiskSeverity, WebFinding


class SiemFormat(StrEnum):
    """Supported SIEM & XDR log export and streaming formats."""

    ECS = "ECS"  # Elastic Common Schema v8.x
    SPLUNK_HEC = "SPLUNK_HEC"  # Splunk HTTP Event Collector JSON/Raw
    SENTINEL_CEF = "SENTINEL_CEF"  # Microsoft Sentinel / ArcSight Common Event Format
    SYSLOG_RFC5424 = "SYSLOG_RFC5424"  # RFC 5424 Standard Syslog
    WEBHOOK_GENERIC = "WEBHOOK_GENERIC"  # Generic JSON Webhook (Slack, Teams, PagerDuty)


class ContainmentActionType(StrEnum):
    """Automated and human-in-the-loop incident containment action types."""

    HOST_NETWORK_ISOLATION = "HOST_NETWORK_ISOLATION"
    AWS_TOKEN_REVOCATION = "AWS_TOKEN_REVOCATION"
    AZURE_ACCOUNT_DISABLE = "AZURE_ACCOUNT_DISABLE"
    GCP_KEY_REVOCATION = "GCP_KEY_REVOCATION"
    AD_USER_LOCKOUT = "AD_USER_LOCKOUT"
    WAF_IP_BLOCK = "WAF_IP_BLOCK"
    K8S_POD_QUARANTINE = "K8S_POD_QUARANTINE"
    DNS_SINKHOLE_DOMAIN = "DNS_SINKHOLE_DOMAIN"


class PlaybookTriggerType(StrEnum):
    """Triggers that activate automated SOAR playbooks."""

    MANUAL = "MANUAL"
    SEVERITY_THRESHOLD = "SEVERITY_THRESHOLD"
    CVE_MATCH = "CVE_MATCH"
    RANSOMWARE_INDICATOR = "RANSOMWARE_INDICATOR"
    BOLA_EXPLOITATION = "BOLA_EXPLOITATION"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"


class PlaybookExecutionStatus(StrEnum):
    """Lifecycle status for a SOAR containment playbook execution."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    EXECUTING = "EXECUTING"
    CONTAINED = "CONTAINED"
    FAILED = "FAILED"
    ROLLED_BACK = "ROLLED_BACK"
    SIMULATED_SUCCESS = "SIMULATED_SUCCESS"


class PlaybookStep(BaseModel):
    """Atomic step within a SOAR incident containment workflow."""

    model_config = ConfigDict(extra="allow")

    step_id: str = Field(default_factory=lambda: f"step-{uuid4().hex[:6]}")
    name: str
    action_type: ContainmentActionType
    target_param_key: str = "target_host"
    command_template: str
    rollback_template: str = ""
    timeout_seconds: int = 30
    requires_approval: bool = False
    is_critical_path: bool = True
    description: str = ""


class IncidentPlaybook(BaseModel):
    """Turnkey automated or manual incident containment playbook."""

    model_config = ConfigDict(extra="allow")

    playbook_id: str
    name: str
    description: str
    category: str
    trigger_type: PlaybookTriggerType = PlaybookTriggerType.MANUAL
    trigger_condition: dict[str, Any] = Field(default_factory=dict)
    steps: list[PlaybookStep] = Field(default_factory=list)
    auto_executable: bool = True
    estimated_containment_time_seconds: int = 15
    mitre_attack_mapped: list[str] = Field(default_factory=list)
    d3fend_countermeasures: list[str] = Field(default_factory=list)


class PlaybookExecutionResult(BaseModel):
    """Detailed telemetry and audit log resulting from executing a containment playbook."""

    model_config = ConfigDict(extra="allow")

    execution_id: str = Field(default_factory=lambda: f"exec-{uuid4().hex[:8]}")
    playbook_id: str
    playbook_name: str
    status: PlaybookExecutionStatus = PlaybookExecutionStatus.SIMULATED_SUCCESS
    target_params: dict[str, str] = Field(default_factory=dict)
    dry_run: bool = True
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    duration_seconds: float = 0.0
    executed_commands: list[str] = Field(default_factory=list)
    rollback_commands: list[str] = Field(default_factory=list)
    forensic_artifacts_collected: list[str] = Field(default_factory=list)
    step_logs: list[dict[str, Any]] = Field(default_factory=list)
    error_message: str | None = None


class D3fendTactic(StrEnum):
    """The 6 Core MITRE D3FEND Tactics."""

    MODEL = "Model"
    HARDEN = "Harden"
    DETECT = "Detect"
    ISOLATE = "Isolate"
    DECEIVE = "Deceive"
    EVICT = "Evict"


class D3fendCountermeasure(BaseModel):
    """Specific MITRE D3FEND defensive countermeasure mapped to offensive tactics."""

    model_config = ConfigDict(extra="allow")

    d3fend_id: str
    name: str
    tactic: D3fendTactic
    description: str
    mitre_attack_techniques: list[str] = Field(default_factory=list)
    technical_implementation: str = ""
    verification_rule: str = ""


class D3fendMatrixResult(BaseModel):
    """Evaluation of defensive countermeasures against discovered attack techniques."""

    model_config = ConfigDict(extra="allow")

    total_attack_techniques_analyzed: int = 0
    total_countermeasures_available: int = 0
    covered_techniques: list[str] = Field(default_factory=list)
    uncovered_techniques: list[str] = Field(default_factory=list)
    coverage_score: float = 0.0  # 0 - 100 percentage
    tactic_coverage_distribution: dict[str, int] = Field(default_factory=dict)
    countermeasures: list[D3fendCountermeasure] = Field(default_factory=list)
    high_priority_gaps: list[dict[str, Any]] = Field(default_factory=list)


class PurpleTeamVerdict(StrEnum):
    """Collaboration verdict between Red Team offensive action and Blue Team detection/response."""

    PREVENTED = "PREVENTED"  # Blocked inline by EDR, IPS, or WAF
    DETECTED_ALERTED = (
        "DETECTED_ALERTED"  # Telemetry captured and high-fidelity alert fired in SIEM
    )
    LOGGED_SILENT = "LOGGED_SILENT"  # Telemetry logged in event streams but no SOC alert triggered
    UNNOTICED_BLINDSPOT = "UNNOTICED_BLINDSPOT"  # Zero telemetry or alert; total attacker stealth


class PurpleTeamSimulation(BaseModel):
    """Simulation unit pairing an offensive attack technique with defensive detection/response."""

    model_config = ConfigDict(extra="allow")

    simulation_id: str = Field(default_factory=lambda: f"sim-{uuid4().hex[:6]}")
    technique_id: str
    technique_name: str
    tactic: str
    verdict: PurpleTeamVerdict
    mttd_seconds: float = 0.0  # Mean Time to Detect
    mttr_seconds: float = 0.0  # Mean Time to Respond (Contain)
    matched_siem_rule: str | None = None
    containment_playbook_id: str | None = None
    gap_analysis: str = ""


class PurpleTeamReport(BaseModel):
    """Purple Team collaborative gap assessment report."""

    model_config = ConfigDict(extra="allow")

    target: str = ""
    assessment_timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    overall_detection_coverage_percent: float = 0.0
    overall_response_efficiency_percent: float = 0.0
    average_mttd_seconds: float = 0.0
    average_mttr_seconds: float = 0.0
    total_tests_conducted: int = 0
    prevented_count: int = 0
    detected_count: int = 0
    logged_count: int = 0
    blindspot_count: int = 0
    simulations: list[PurpleTeamSimulation] = Field(default_factory=list)
    critical_blindspots: list[str] = Field(default_factory=list)
    executive_summary: str = ""


class SiemStreamLog(BaseModel):
    """Log record of SIEM event serialization or transmission."""

    model_config = ConfigDict(extra="allow")

    event_id: str = Field(default_factory=lambda: f"siem-{uuid4().hex[:8]}")
    format: SiemFormat
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    destination_endpoint: str
    payload_preview: str
    status: str = "SIMULATED"


class SoarReport(BaseModel):
    """Consolidated NetSpecter SOAR & Purple Team Orchestration Report."""

    model_config = ConfigDict(extra="allow")

    target: str = ""
    report_id: str = Field(default_factory=lambda: f"soar-rep-{uuid4().hex[:8]}")
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    siem_events_generated: int = 0
    siem_stream_logs: list[SiemStreamLog] = Field(default_factory=list)
    available_playbooks: list[IncidentPlaybook] = Field(default_factory=list)
    executed_playbooks: list[PlaybookExecutionResult] = Field(default_factory=list)
    d3fend_matrix: D3fendMatrixResult | None = None
    purple_team_report: PurpleTeamReport | None = None

    def to_web_findings(self) -> list[WebFinding]:
        """Convert critical defensive gaps and uncontained threats into standardized WebFindings."""
        findings: list[WebFinding] = []

        # 1. Elevate Critical Purple Team Blind Spots
        if self.purple_team_report:
            for sim in self.purple_team_report.simulations:
                if sim.verdict == PurpleTeamVerdict.UNNOTICED_BLINDSPOT:
                    findings.append(
                        WebFinding(
                            id=f"SOAR-BLINDSPOT-{sim.technique_id.replace('.', '-')}",
                            title=f"[DEFENSE BLINDSPOT] Undetected Attack Technique: {sim.technique_name} ({sim.technique_id})",
                            severity=RiskSeverity.HIGH,
                            category="Defense Engineering - Detection Blindspot",
                            url=f"soar://{self.target or 'soc.corp'}/purple/blindspots/{sim.technique_id}",
                            endpoint=f"ATT&CK {sim.technique_id}",
                            description=(
                                f"During Purple Team simulation on '{self.target}', offensive execution of "
                                f"{sim.technique_name} ({sim.technique_id}) went completely unnoticed by SIEM/EDR telemetry. "
                                f"Gap Analysis: {sim.gap_analysis}"
                            ),
                            impact="Adversaries can execute this technique with total stealth without triggering SOC alarms or automated playbooks.",
                            remediation=(
                                "Deploy dedicated Sigma rule, enable process command-line logging (Sysmon EID 1 / Linux auditd), "
                                "and implement MITRE D3FEND countermeasure."
                            ),
                            owasp_tag="A09: Security Logging and Monitoring Failures",
                        )
                    )

        # 2. Elevate Uncovered D3FEND Countermeasures on high-risk vectors
        if self.d3fend_matrix and self.d3fend_matrix.high_priority_gaps:
            for gap in self.d3fend_matrix.high_priority_gaps[:3]:
                tech = gap.get("technique_id", "UNKNOWN")
                name = gap.get("technique_name", "Attack Vector")
                cm = gap.get("recommended_countermeasure", "D3-NI")
                findings.append(
                    WebFinding(
                        id=f"SOAR-D3FEND-GAP-{tech.replace('.', '-')}",
                        title=f"[D3FEND GAP] Missing Defensive Countermeasure for {name} ({tech})",
                        severity=RiskSeverity.MEDIUM,
                        category="Defensive Architecture - MITRE D3FEND Gap",
                        url=f"soar://{self.target or 'soc.corp'}/d3fend/gaps/{tech}",
                        endpoint=f"D3FEND {cm}",
                        description=(
                            f"Target perimeter has no active D3FEND defensive countermeasure ({cm}) deployed for technique {tech} ({name}). "
                            f"Implementation recommendation: {gap.get('implementation', 'Deploy host-level protection')}"
                        ),
                        impact="Lacking hardened technical controls leaves the asset vulnerable to rapid lateral movement and privilege abuse.",
                        remediation=f"Implement MITRE D3FEND countermeasure {cm} according to enterprise baseline architecture.",
                        owasp_tag="A05: Security Misconfiguration",
                    )
                )

        return findings
