"""
NetSpecter NIST SP 800-207 Zero Trust Architecture (ZTA) & Microsegmentation Models.
Defines schemas for the 5 CISA Zero Trust Pillars, NIST SP 800-207 Tenets,
Microsegmentation Blast Radius graph traversal, Service Mesh mTLS audits, and ZTNA policies.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from netspecter.core.models import RiskSeverity, WebFinding


class ZtaPillar(StrEnum):
    """The 5 CISA Zero Trust Maturity Model Pillars."""

    IDENTITY = "Identity"
    DEVICE = "Device"
    NETWORK = "Network & Environment"
    APPLICATION_WORKLOAD = "Application & Workload"
    DATA = "Data"


class ZtaMaturityLevel(StrEnum):
    """CISA Zero Trust Maturity Stages."""

    TRADITIONAL = "TRADITIONAL"  # Perimeter-based, static passwords, flat unsegmented network
    INITIAL = "INITIAL"  # Basic MFA, preliminary microsegmentation, isolated inventories
    ADVANCED = "ADVANCED"  # Automated lifecycle, cross-pillar context, mTLS, dynamic policy
    OPTIMAL = (
        "OPTIMAL"  # Fully automated, continuous risk-adaptive auth, self-healing blast containment
    )


class ZtaControlCriterion(BaseModel):
    """Formal audit control mapping to NIST SP 800-207 tenets and CISA pillars."""

    model_config = ConfigDict(extra="allow")

    control_id: str
    pillar: ZtaPillar
    title: str
    nist_tenet_ref: str = Field(
        ..., description="E.g. 'Tenet 1: Resources as Services', 'Tenet 4: Dynamic Policy'"
    )
    description: str
    evaluation_method: str
    remediation_guidance: str
    required_maturity: ZtaMaturityLevel = ZtaMaturityLevel.ADVANCED


class ZtaCriterionResult(BaseModel):
    """Outcome of evaluating an individual Zero Trust control criterion."""

    model_config = ConfigDict(extra="allow")

    control_id: str
    pillar: ZtaPillar
    title: str
    nist_tenet_ref: str
    passed: bool
    observed_level: ZtaMaturityLevel
    score: float = Field(..., ge=0.0, le=100.0)
    evidence: str
    gap_details: str
    remediation_guidance: str


class WorkloadNode(BaseModel):
    """Logical node representing a microservice, database, host, or cloud workload."""

    model_config = ConfigDict(extra="allow")

    workload_id: str
    name: str
    network_zone: str = "Internal"  # DMZ, Internal, Database, PCI-Cardholder, CrownJewel
    ip_address: str = "10.0.0.1"
    is_crown_jewel: bool = False
    has_mtls: bool = False
    pep_enforced: bool = False  # Policy Enforcement Point verified
    allowed_ingress_nodes: list[str] = Field(default_factory=list)
    tags: dict[str, str] = Field(default_factory=dict)


class BlastRadiusPath(BaseModel):
    """Lateral movement trajectory between workloads in an unsegmented network."""

    model_config = ConfigDict(extra="allow")

    source_node: str
    target_node: str
    hops: int = 1
    reaches_crown_jewel: bool = False
    bypassed_pep: bool = False
    path_nodes: list[str] = Field(default_factory=list)


class BlastRadiusAnalysis(BaseModel):
    """Quantitative blast radius and microsegmentation containment metrics."""

    model_config = ConfigDict(extra="allow")

    entrypoint_node: str
    total_network_workloads: int = 0
    total_reachable_workloads: int = 0
    crown_jewels_compromised: list[str] = Field(default_factory=list)
    blast_radius_index: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="0.0 = perfect zero-trust isolation, 1.0 = total flat network exposure",
    )
    critical_choke_points: list[str] = Field(
        default_factory=list, description="Key bridge nodes where adding PEP cuts >75% blast radius"
    )
    lateral_paths: list[BlastRadiusPath] = Field(default_factory=list)
    containment_verdict: str = (
        "HIGH_BLAST_RISK"  # ISOLATED, CONTROLLED, HIGH_BLAST_RISK, UNCONTAINED_FLAT_NETWORK
    )


class ServiceMeshPolicyAudit(BaseModel):
    """Evaluation of service mesh mTLS and Layer 7 authorization policies (Istio/Envoy/Consul)."""

    model_config = ConfigDict(extra="allow")

    target_mesh: str = "Istio"
    mtls_mode: str = "PERMISSIVE"  # STRICT, PERMISSIVE, DISABLED
    has_default_deny_auth: bool = False
    spiffe_identity_validated: bool = False
    total_policies_audited: int = 0
    flaws_detected: list[dict[str, str]] = Field(default_factory=list)
    hardened_policy_snippet: str = ""


class ZeroTrustReport(BaseModel):
    """Consolidated NIST SP 800-207 Zero Trust Architecture & Microsegmentation Report."""

    model_config = ConfigDict(extra="allow")

    target: str = ""
    report_id: str = Field(default_factory=lambda: f"zta-{uuid4().hex[:8]}")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    overall_maturity_level: ZtaMaturityLevel = ZtaMaturityLevel.INITIAL
    overall_score: float = 0.0  # 0.0 to 100.0
    pillar_scores: dict[str, float] = Field(default_factory=dict)
    tenet_coverage: dict[str, float] = Field(default_factory=dict)
    criteria_results: list[ZtaCriterionResult] = Field(default_factory=list)
    blast_radius_summary: BlastRadiusAnalysis | None = None
    service_mesh_audit: ServiceMeshPolicyAudit | None = None
    generated_remediation_artifacts: dict[str, str] = Field(
        default_factory=dict,
        description="Generated Istio, Kubernetes NetworkPolicy, or Envoy YAML configs",
    )
    executive_summary: str = ""

    def to_web_findings(self) -> list[WebFinding]:
        """Convert critical Zero Trust gaps and blast radius risks into standardized WebFindings."""
        findings: list[WebFinding] = []

        # 1. Elevate Critical Blast Radius Exposure (Crown Jewels Reachable from Untrusted Entry)
        if self.blast_radius_summary and self.blast_radius_summary.blast_radius_index >= 0.4:
            c_jewels = (
                ", ".join(self.blast_radius_summary.crown_jewels_compromised)
                or "High-Value Databases"
            )
            findings.append(
                WebFinding(
                    id=f"ZTA-BLAST-RADIUS-{uuid4().hex[:6].upper()}",
                    title=f"[ZERO TRUST GAP] Critical Microsegmentation Blast Radius (Index: {self.blast_radius_summary.blast_radius_index})",
                    severity=RiskSeverity.CRITICAL
                    if self.blast_radius_summary.crown_jewels_compromised
                    else RiskSeverity.HIGH,
                    category="Zero Trust Architecture - Network Microsegmentation",
                    url=f"zta://{self.target or 'enterprise.corp'}/blast-radius/{self.blast_radius_summary.entrypoint_node}",
                    endpoint=f"Entrypoint: {self.blast_radius_summary.entrypoint_node}",
                    description=(
                        f"Microsegmentation simulation from entrypoint '{self.blast_radius_summary.entrypoint_node}' reveals "
                        f"an uncontained blast radius index of {self.blast_radius_summary.blast_radius_index:.2f}. An attacker "
                        f"can traverse unsegmented lateral paths and directly reach crown jewels ({c_jewels}) without encountering "
                        f"a Policy Enforcement Point (PEP)."
                    ),
                    impact=(
                        "Compromise of a single perimeter workload leads to instantaneous lateral movement across internal subnets, "
                        "enabling unauthenticated exfiltration of payment and database assets."
                    ),
                    remediation=(
                        f"Implement strict microsegmentation at identified choke points ({', '.join(self.blast_radius_summary.critical_choke_points or ['internal-router'])}). "
                        f"Deploy default-deny Kubernetes NetworkPolicies and enforce Layer 7 authorization."
                    ),
                    owasp_tag="A05: Security Misconfiguration",
                )
            )

        # 2. Elevate Permissive Service Mesh mTLS
        if self.service_mesh_audit and self.service_mesh_audit.mtls_mode == "PERMISSIVE":
            findings.append(
                WebFinding(
                    id="ZTA-MESH-PERMISSIVE-MTLS",
                    title="[ZERO TRUST GAP] Service Mesh mTLS in Permissive Mode (Plaintext Fallback Permitted)",
                    severity=RiskSeverity.HIGH,
                    category="Zero Trust Architecture - Transport Encryption",
                    url=f"zta://{self.target or 'mesh.corp'}/istio/peerauthentication",
                    endpoint="Service Mesh Transport Layer",
                    description=(
                        "Service mesh PeerAuthentication is set to 'PERMISSIVE' rather than 'STRICT'. "
                        "This violates NIST SP 800-207 Tenet 2 (secure all communication regardless of network location) "
                        "by allowing unauthenticated plain-text TCP connections inside the cluster."
                    ),
                    impact="Internal adversaries and rogue pods can sniff inter-service API traffic, forge service tokens, and spoof RPCs.",
                    remediation="Update PeerAuthentication to 'STRICT' mode across all cluster namespaces and deploy SPIFFE mTLS certificates.",
                    owasp_tag="A02: Cryptographic Failures",
                )
            )

        # 3. Elevate Failed Core NIST SP 800-207 Tenets
        for res in self.criteria_results:
            if not res.passed and res.observed_level == ZtaMaturityLevel.TRADITIONAL:
                findings.append(
                    WebFinding(
                        id=f"ZTA-FAIL-{res.control_id}",
                        title=f"[NIST SP 800-207 GAP] {res.title} ({res.control_id})",
                        severity=RiskSeverity.HIGH
                        if res.pillar in (ZtaPillar.IDENTITY, ZtaPillar.NETWORK)
                        else RiskSeverity.MEDIUM,
                        category=f"Zero Trust Architecture - {res.pillar.value}",
                        url=f"zta://{self.target or 'enterprise.corp'}/controls/{res.control_id}",
                        endpoint=res.nist_tenet_ref,
                        description=f"{res.gap_details} Evidence: {res.evidence}",
                        impact="Operating under traditional perimeter trust creates critical security blind spots and violates federal Zero Trust mandates.",
                        remediation=res.remediation_guidance,
                        owasp_tag="A05: Security Misconfiguration",
                    )
                )

        return findings
