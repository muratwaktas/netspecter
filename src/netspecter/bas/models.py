"""
NetSpecter Breach and Attack Simulation (BAS) & Adversary Emulation Data Models.
Defines MITRE ATT&CK Enterprise tactics, techniques, atomic tests, Sigma rules,
adversary threat actor profiles, and defensive posture evaluation reports.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class MitreTactic(StrEnum):
    """The 14 MITRE ATT&CK Enterprise Matrix tactics."""

    RECONNAISSANCE = "Reconnaissance"
    RESOURCE_DEVELOPMENT = "Resource Development"
    INITIAL_ACCESS = "Initial Access"
    EXECUTION = "Execution"
    PERSISTENCE = "Persistence"
    PRIVILEGE_ESCALATION = "Privilege Escalation"
    DEFENSE_EVASION = "Defense Evasion"
    CREDENTIAL_ACCESS = "Credential Access"
    DISCOVERY = "Discovery"
    LATERAL_MOVEMENT = "Lateral Movement"
    COLLECTION = "Collection"
    COMMAND_AND_CONTROL = "Command and Control"
    EXFILTRATION = "Exfiltration"
    IMPACT = "Impact"

    @property
    def tactic_id(self) -> str:
        """Official MITRE ATT&CK Tactic ID."""
        mapping = {
            MitreTactic.RECONNAISSANCE: "TA0043",
            MitreTactic.RESOURCE_DEVELOPMENT: "TA0042",
            MitreTactic.INITIAL_ACCESS: "TA0001",
            MitreTactic.EXECUTION: "TA0002",
            MitreTactic.PERSISTENCE: "TA0003",
            MitreTactic.PRIVILEGE_ESCALATION: "TA0004",
            MitreTactic.DEFENSE_EVASION: "TA0005",
            MitreTactic.CREDENTIAL_ACCESS: "TA0006",
            MitreTactic.DISCOVERY: "TA0007",
            MitreTactic.LATERAL_MOVEMENT: "TA0008",
            MitreTactic.COLLECTION: "TA0009",
            MitreTactic.COMMAND_AND_CONTROL: "TA0011",
            MitreTactic.EXFILTRATION: "TA0010",
            MitreTactic.IMPACT: "TA0040",
        }
        return mapping[self]


class DetectionVerdict(StrEnum):
    """Defensive posture verdict for an emulated technique."""

    BLOCKED = "BLOCKED"  # Prevented by active security controls (WAF, EDR prevention, IPS)
    DETECTED = "DETECTED"  # Security alert triggered in SIEM/SOC with high/medium fidelity
    LOGGED_ONLY = "LOGGED_ONLY"  # Telemetry captured in logs (Sysmon/Auditd) but no alert fired
    BLIND_SPOT = "BLIND_SPOT"  # No telemetry logged or alert fired; total attacker stealth


class Platform(StrEnum):
    """Target execution platform."""

    WINDOWS = "windows"
    LINUX = "linux"
    MACOS = "macos"
    CONTAINER = "container"
    CLOUD = "cloud"
    CROSS_PLATFORM = "cross_platform"


class ComplianceFramework(StrEnum):
    """Regulatory and cybersecurity compliance standards."""

    PCI_DSS_V4 = "PCI-DSS v4.0"
    ISO_27001_2022 = "ISO/IEC 27001:2022"
    SOC2_TYPE_II = "SOC 2 Type II"
    NIST_CSF_V2 = "NIST CSF 2.0"
    HIPAA_SECURITY = "HIPAA Security Rule"


class ComplianceControlRef(BaseModel):
    """Mapping of a technical attack to a formal compliance control requirement."""

    framework: ComplianceFramework
    control_id: str = Field(..., description="E.g., 'Req 10.2.1', 'A.12.4', 'DE.CM-1'")
    title: str = Field(..., description="Short title of the requirement")
    description: str = Field(..., description="How this attack technique affects the control")


class SigmaRule(BaseModel):
    """Open-source Sigma detection rule for SIEM/EDR detection engineering."""

    rule_id: str
    title: str
    status: str = "stable"
    level: str = Field(default="high", description="'critical', 'high', 'medium', 'low'")
    description: str
    logsource: dict[str, str] = Field(default_factory=dict)
    detection_yaml: str
    false_positives: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)


class AtomicTest(BaseModel):
    """Safe atomic emulation procedure simulating a specific MITRE ATT&CK technique."""

    test_id: str
    name: str
    description: str
    platforms: list[Platform]
    command: str = Field(..., description="Safe terminal command executing the simulation")
    cleanup_command: str = Field(
        default="", description="Safe cleanup command restoring host state"
    )
    elevation_required: bool = False
    expected_telemetry: str = Field(..., description="Sysmon/Auditd event indicators generated")


class MitreTechnique(BaseModel):
    """Comprehensive MITRE ATT&CK technique definition with tests, rules & compliance."""

    technique_id: str = Field(..., description="E.g. 'T1059.001'")
    name: str = Field(..., description="E.g. 'Command and Scripting Interpreter: PowerShell'")
    tactic: MitreTactic
    subtechnique_of: str | None = None
    description: str
    detection_difficulty: str = Field(default="MODERATE", description="'EASY', 'MODERATE', 'HARD'")
    telemetry_data_source: str = Field(
        ..., description="Primary telemetry source (e.g. Sysmon EID 1)"
    )
    atomic_tests: list[AtomicTest] = Field(default_factory=list)
    sigma_rules: list[SigmaRule] = Field(default_factory=list)
    compliance_controls: list[ComplianceControlRef] = Field(default_factory=list)
    default_verdict: DetectionVerdict = DetectionVerdict.DETECTED


class AdversaryProfile(BaseModel):
    """Curated Advanced Persistent Threat (APT) or Cybercrime Actor profile."""

    actor_id: str = Field(..., description="Unique slug: 'apt29', 'fin7', 'sandworm'")
    name: str = Field(..., description="E.g. 'APT29 (Cozy Bear)'")
    aliases: list[str] = Field(default_factory=list)
    origin: str = Field(..., description="Geopolitical or organizational origin")
    description: str
    motivation: str = Field(..., description="E.g. 'State-sponsored Espionage', 'Financial Theft'")
    target_sectors: list[str] = Field(default_factory=list)
    sophistication: str = Field(
        default="STATE_SPONSORED_ADVANCED", description="'ADVANCED', 'CRIMINAL', 'INTERMEDIATE'"
    )
    ordered_technique_ids: list[str] = Field(
        ..., description="Ordered playbook of technique IDs simulating full kill chain"
    )


class TechniqueExecutionResult(BaseModel):
    """Results from simulating an individual technique in an adversary emulation run."""

    technique_id: str
    technique_name: str
    tactic: MitreTactic
    verdict: DetectionVerdict
    simulated_command: str
    telemetry_source: str
    sigma_rule_applied: str
    is_simulated: bool = True
    defense_gap_notes: str
    remediation_advice: str
    matched_vulnerability_finding: str | None = None


class ComplianceGapSummary(BaseModel):
    """Aggregated compliance posture evaluation from BAS results."""

    framework: ComplianceFramework
    total_controls_tested: int
    controls_passed: int
    controls_failed: int
    readiness_percentage: float
    failed_controls: list[dict[str, str]] = Field(default_factory=list)


class CampaignReport(BaseModel):
    """Comprehensive executive & technical report from an adversary emulation campaign."""

    campaign_id: str
    target: str
    profile: AdversaryProfile
    timestamp: float
    total_techniques: int
    blocked_count: int
    detected_count: int
    logged_count: int
    blind_spot_count: int
    detection_posture_score: float = Field(
        ..., description="Calculated 0-100 score reflecting detection & logging coverage"
    )
    prevention_efficiency_score: float = Field(
        ..., description="Calculated 0-100 score reflecting active prevention efficiency"
    )
    results: list[TechniqueExecutionResult] = Field(default_factory=list)
    compliance_summaries: list[ComplianceGapSummary] = Field(default_factory=list)
    recommended_sigma_pack: list[SigmaRule] = Field(default_factory=list)
    executive_summary: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize campaign report to JSON-compatible dictionary."""
        return self.model_dump(mode="json")
