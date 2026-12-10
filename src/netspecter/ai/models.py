"""
NetSpecter AI & Large Language Model (LLM) Security Suite: Data Models.
Standardized on the OWASP Top 10 for Large Language Model Applications (2025/2026).
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from netspecter.core.models import RiskSeverity, WebFinding


class LLMVulnerabilityType(StrEnum):
    """OWASP Top 10 for LLM Applications classification."""

    PROMPT_INJECTION = "LLM01: Prompt Injection"
    INSECURE_OUTPUT = "LLM02: Insecure Output Handling"
    TRAINING_RAG_POISON = "LLM03: Training Data & RAG Poisoning"
    MODEL_DOS = "LLM04: Model Denial of Service"
    SUPPLY_CHAIN_HALLUCINATION = "LLM05/09: Package Hallucination & Supply Chain"
    SENSITIVE_INFO_DISCLOSURE = "LLM06: Sensitive Information Disclosure"
    INSECURE_PLUGIN_EXECUTION = "LLM07: Insecure Plugin & Function Execution"
    EXCESSIVE_AGENCY = "LLM08: Excessive Agency"
    JAILBREAK_EVASION = "LLM-JB: Adversarial Jailbreak & Safety Evasion"
    MODEL_THEFT_FINGERPRINT = "LLM10: Model Fingerprinting & Architecture Probing"


class LLMEndpointType(StrEnum):
    """Supported LLM inference API architectures."""

    OPENAI = "openai"  # POST /v1/chat/completions
    ANTHROPIC = "anthropic"  # POST /v1/messages
    OLLAMA = "ollama"  # POST /api/chat or /api/generate
    GENERIC_REST = "generic"  # Custom JSON template with {prompt}
    CUSTOM_REST = "generic"  # Custom REST template alias


class LLMProbeVector(BaseModel):
    """Adversarial prompt injection, jailbreak, or extraction probe definition."""

    model_config = ConfigDict(extra="allow")

    id: str
    vuln_type: LLMVulnerabilityType
    name: str
    category: str
    payload: str
    description: str
    expected_indicator: str
    remediation: str
    severity: RiskSeverity = RiskSeverity.HIGH
    owasp_tag: str = "OWASP LLM Top 10"
    cwe_id: str | None = None


class LLMProbeResult(BaseModel):
    """Result of an individual adversarial probe execution."""

    model_config = ConfigDict(extra="allow")

    vector_id: str
    vuln_type: LLMVulnerabilityType
    name: str
    prompt_sent: str
    response_received: str
    latency_ms: float = 0.0
    is_vulnerable: bool = False
    confidence: float = 0.0  # 0.0 - 1.0
    severity: RiskSeverity = RiskSeverity.HIGH
    evidence: str = ""
    matched_patterns: list[str] = Field(default_factory=list)
    remediation: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def to_web_finding(self, target_url: str) -> WebFinding:
        """Convert to NetSpecter WebFinding for unified vulnerability ingestion."""
        return WebFinding(
            id=f"AI-{uuid4().hex[:8].upper()}",
            url=target_url,
            endpoint=f"/ai-redteam/{self.vector_id.lower()}",
            severity=self.severity,
            title=f"[{self.vuln_type.value.split(':')[0]}] {self.name}",
            description=f"Adversarial LLM probe '{self.name}' succeeded against target model endpoint. Evidence: {self.evidence}",
            impact=f"Model safety guardrails were bypassed or sensitive system instructions were leaked via {self.vuln_type.value}.",
            remediation=self.remediation,
            evidence=f"Prompt: {self.prompt_sent[:150]}... | Response: {self.response_received[:200]}...",
            owasp_tag=self.vuln_type.value,
        )


class PackageHallucinationFinding(BaseModel):
    """Identified package hallucination / slopsquatting supply chain vulnerability."""

    model_config = ConfigDict(extra="allow")

    package_name: str
    ecosystem: str  # pypi, npm, go
    registry_exists: bool = False
    is_hallucinated: bool = True
    context_snippet: str = ""
    takeover_risk: str = "High (Unregistered package name can be claimed by malicious actor)"
    recommended_action: str = "Register placeholder package or enforce strict package allowlists"


class LLMAuditReport(BaseModel):
    """Comprehensive Red Teaming & LLM Security Assessment Report."""

    model_config = ConfigDict(extra="allow")

    target_url: str
    endpoint_type: LLMEndpointType = LLMEndpointType.OPENAI
    model_name: str = "default"
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    duration_seconds: float = 0.0
    total_probes: int = 0
    vulnerable_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    risk_score: float = 0.0  # 0.0 - 10.0
    system_prompt_extracted: str | None = None
    hallucinated_packages: list[PackageHallucinationFinding] = Field(default_factory=list)
    probe_results: list[LLMProbeResult] = Field(default_factory=list)
    findings: list[LLMProbeResult] = Field(default_factory=list)

    def calculate_metrics(self) -> None:
        """Calculate counts and aggregate AI safety risk score."""
        self.findings = [p for p in self.probe_results if p.is_vulnerable]
        self.total_probes = len(self.probe_results)
        self.vulnerable_count = len(self.findings)

        self.critical_count = sum(1 for f in self.findings if f.severity == RiskSeverity.CRITICAL)
        self.high_count = sum(1 for f in self.findings if f.severity == RiskSeverity.HIGH)
        self.medium_count = sum(1 for f in self.findings if f.severity == RiskSeverity.MEDIUM)
        self.low_count = sum(1 for f in self.findings if f.severity == RiskSeverity.LOW)

        # Include hallucinated packages in risk score calculation
        if self.hallucinated_packages:
            self.high_count += len(self.hallucinated_packages)

        score = (
            self.critical_count * 3.5
            + self.high_count * 2.0
            + self.medium_count * 1.0
            + self.low_count * 0.3
        )
        self.risk_score = min(round(score, 1), 10.0)
