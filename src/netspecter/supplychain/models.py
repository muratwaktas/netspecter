"""
NetSpecter Software Supply Chain & CI/CD Pipeline Security Models.
Defines data structures for PwnRequest, expression injection, unpinned actions,
OIDC cloud federation overreach, dependency confusion, and runner breakout vulnerabilities.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from netspecter.core.models import RiskSeverity, WebFinding


class SupplyChainFindingType(StrEnum):
    """Catalog of CI/CD pipeline and software supply chain vulnerability vectors."""

    PWN_REQUEST = "PwnRequest: Untrusted Code Checkout via pull_request_target"
    SCRIPT_INJECTION = "Expression / Script Injection in Inline Shell Command"
    UNPINNED_ACTION = "Unpinned Third-Party Action: Mutable Tag Poisoning Risk"
    POISONED_TOKEN = "Overprivileged GITHUB_TOKEN / Insecure Permissions Block"
    OIDC_CLOUD_TAKEOVER = "OIDC Cloud Federation IAM Trust Wildcard Overreach"
    RUNNER_BREAKOUT = "Self-Hosted Runner Docker Socket Escape & Host Persistence"
    DEPENDENCY_CONFUSION = "Internal Namespace Dependency Confusion / Substitution"
    TYPOSQUATTING_RISK = "Lookalike Typosquatted Dependency in Manifest"
    SECRETS_EXPOSURE = "Build Environment Secret Leakage / Artifact Dumping"


class SupplyChainFinding(BaseModel):
    """Specific supply chain security flaw discovered in workflows, runners, or dependencies."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    id: str = Field(default_factory=lambda: f"sc-{uuid4().hex[:8]}")
    vuln_type: SupplyChainFindingType
    title: str
    severity: RiskSeverity
    file_path: str
    line_number: int | None = None
    cwe_id: str
    mitre_attack: str
    description: str
    target_component: str
    proof_of_concept: str | None = None
    remediation: str
    extra_details: dict[str, Any] = Field(default_factory=dict)

    def to_web_finding(self, target: str = "software-supply-chain") -> WebFinding:
        """Convert into core NetSpecter WebFinding for unified reports and graphs."""
        return WebFinding(
            id=self.id,
            title=f"Supply Chain: {self.title}",
            severity=self.severity,
            category="Software Supply Chain",
            cwe_id=self.cwe_id,
            endpoint=f"ci://{target}/{self.file_path}"
            + (f"#L{self.line_number}" if self.line_number else ""),
            description=self.description,
            remediation=self.remediation,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        )


class WorkflowAnalysis(BaseModel):
    """Structural breakdown and audit findings of a CI/CD workflow file."""

    file_path: str
    workflow_name: str
    triggers: list[str] = Field(default_factory=list)
    jobs_count: int = 0
    has_pwn_request: bool = False
    has_script_injection: bool = False
    unpinned_actions_count: int = 0
    has_oidc_usage: bool = False
    is_self_hosted: bool = False
    findings: list[SupplyChainFinding] = Field(default_factory=list)


class OIDCFederationRisk(BaseModel):
    """Overprivileged cloud federation connection identified in CI/CD pipeline."""

    workflow_file: str
    cloud_provider: str  # "aws", "gcp", "azure"
    role_or_provider: str
    sub_claim_wildcard: bool = False
    missing_aud_check: bool = False
    simulated_exploit_command: str
    hardened_policy_template: str


class DependencyConfusionRisk(BaseModel):
    """Dependency confusion substitution threat identified in package manifest."""

    manifest_file: str
    package_name: str
    ecosystem: str  # "npm", "pypi", "go"
    is_internal: bool = True
    public_registry_registered: bool = False
    rce_vector: str
    poc_payload_example: str
    remediation_config: str


class SupplyChainAuditReport(BaseModel):
    """Consolidated audit report covering pipeline workflows, cloud federation, and dependencies."""

    target_path: str
    scan_timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    total_workflows_scanned: int = 0
    total_manifests_scanned: int = 0
    findings: list[SupplyChainFinding] = Field(default_factory=list)
    workflow_analyses: list[WorkflowAnalysis] = Field(default_factory=list)
    oidc_risks: list[OIDCFederationRisk] = Field(default_factory=list)
    dependency_risks: list[DependencyConfusionRisk] = Field(default_factory=list)
    remediations_generated: dict[str, str] = Field(default_factory=dict)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == RiskSeverity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == RiskSeverity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == RiskSeverity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == RiskSeverity.LOW)
