"""
NetSpecter Cloud Security Posture Management (CSPM) & Cloud Infrastructure Entitlement Management (CIEM) Models.
Defines strongly-typed Pydantic v2 schemas for multi-cloud resources (AWS, Azure, GCP),
IAM principals, privilege escalation vectors, attack graphs, and CIS Cloud Benchmarks.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from netspecter.cloud.models import CloudFinding, CloudFindingType, CloudProvider
from netspecter.core.models import RiskSeverity, WebFinding


class CloudResourceType(StrEnum):
    """Categorization of managed cloud resources across hyperscalers."""

    # Storage
    S3_BUCKET = "aws:s3:bucket"
    AZURE_STORAGE_CONTAINER = "azure:storage:container"
    GCS_BUCKET = "gcp:storage:bucket"

    # Compute
    EC2_INSTANCE = "aws:ec2:instance"
    AZURE_VM = "azure:compute:virtual_machine"
    GCP_COMPUTE_INSTANCE = "gcp:compute:instance"

    # Database
    RDS_INSTANCE = "aws:rds:instance"
    AZURE_SQL_DATABASE = "azure:sql:database"
    GCP_CLOUD_SQL = "gcp:sql:instance"

    # Identity & Access
    IAM_USER = "aws:iam:user"
    IAM_ROLE = "aws:iam:role"
    IAM_GROUP = "aws:iam:group"
    AZURE_ENTRA_USER = "azure:entra:user"
    AZURE_MANAGED_IDENTITY = "azure:identity:managed_identity"
    GCP_SERVICE_ACCOUNT = "gcp:iam:service_account"

    # Security & Key Management
    KMS_KEY = "aws:kms:key"
    AZURE_KEY_VAULT = "azure:keyvault:vault"
    GCP_KMS_KEY = "gcp:kms:key"

    # Logging & Network
    CLOUDTRAIL = "aws:cloudtrail:trail"
    AZURE_NETWORK_SECURITY_GROUP = "azure:network:nsg"
    GCP_FIREWALL_RULE = "gcp:compute:firewall"


class IAMPrincipalType(StrEnum):
    """Types of cloud identity principals."""

    USER = "user"
    ROLE = "role"
    GROUP = "group"
    SERVICE_ACCOUNT = "service_account"
    MANAGED_IDENTITY = "managed_identity"
    SERVICE_PRINCIPAL = "service_principal"


class IAMPolicyStatement(BaseModel):
    """Individual permission statement in a cloud IAM policy."""

    model_config = ConfigDict(extra="allow")

    effect: str = "Allow"  # Allow or Deny
    actions: list[str] = Field(default_factory=list)
    not_actions: list[str] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)
    conditions: dict[str, Any] = Field(default_factory=dict)

    def matches_action(self, action_pattern: str) -> bool:
        """Check if any granted action matches the required permission pattern."""
        if self.effect.lower() != "allow":
            return False
        action_pattern_lower = action_pattern.lower()
        for act in self.actions:
            act_lower = act.lower()
            if act_lower == "*" or act_lower == "*:*":
                return True
            if act_lower.endswith("*"):
                prefix = act_lower[:-1]
                if action_pattern_lower.startswith(prefix):
                    return True
            if act_lower == action_pattern_lower:
                return True
        return False


class IAMPrincipal(BaseModel):
    """Cloud identity entity (User, Role, Service Account) with attached privileges."""

    model_config = ConfigDict(extra="allow")

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    name: str
    arn_or_id: str
    principal_type: IAMPrincipalType
    provider: CloudProvider
    attached_policies: list[str] = Field(default_factory=list)
    statements: list[IAMPolicyStatement] = Field(default_factory=list)
    assumable_roles: list[str] = Field(default_factory=list)
    trust_policy: dict[str, Any] = Field(default_factory=dict)
    is_admin: bool = False
    mfa_enabled: bool = True
    tags: dict[str, str] = Field(default_factory=dict)

    def has_permission(self, action: str) -> bool:
        """Evaluate whether this principal holds a specific action permission."""
        if self.is_admin:
            return True
        # Explicit denies take precedence
        for stmt in self.statements:
            if stmt.effect.lower() == "deny" and stmt.matches_action(action):
                return False
        # Check allows
        for stmt in self.statements:
            if stmt.matches_action(action):
                return True
        return False

    def has_all_permissions(self, actions: list[str]) -> bool:
        """Verify whether principal satisfies all actions in requirement list."""
        return all(self.has_permission(act) for act in actions)


class CloudResource(BaseModel):
    """Generic representation of a cloud infrastructure asset."""

    model_config = ConfigDict(extra="allow")

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    name: str
    arn_or_uri: str
    resource_type: CloudResourceType
    provider: CloudProvider
    region: str = "us-east-1"
    public_access: bool = False
    encrypted: bool = True
    logging_enabled: bool = True
    tls_enforced: bool = True
    imds_v2_required: bool = True
    configuration: dict[str, Any] = Field(default_factory=dict)
    tags: dict[str, str] = Field(default_factory=dict)


class PrivilegeEscalationVector(BaseModel):
    """Identified CIEM privilege escalation path from principal to elevated rights."""

    model_config = ConfigDict(extra="allow")

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    title: str
    provider: CloudProvider
    source_principal: str
    target_role_or_privilege: str
    required_permissions: list[str]
    abuse_vector: str
    severity: RiskSeverity = RiskSeverity.HIGH
    mitre_attack_id: str = "T1078.004"
    remediation_steps: str = ""

    def to_cloud_finding(self) -> CloudFinding:
        """Convert escalation vector to CloudFinding."""
        return CloudFinding(
            id=f"CIEM-{self.id}",
            finding_type=CloudFindingType.EXPOSED_DEVOPS_CONTROL_PLANE,
            provider=self.provider,
            title=f"[CIEM] Privilege Escalation: {self.title} on {self.source_principal}",
            severity=self.severity,
            target_asset=self.source_principal,
            description=(
                f"Principal '{self.source_principal}' can escalate to '{self.target_role_or_privilege}' "
                f"via permissions {', '.join(self.required_permissions)}.\n"
                f"Abuse vector: {self.abuse_vector}"
            ),
            evidence=f"Required permissions held: {', '.join(self.required_permissions)}",
            remediation=self.remediation_steps
            or "Restrict IAM permission boundary and enforce Least Privilege.",
            cwe_id="CWE-269",
        )


class EscalationChain(BaseModel):
    """Multi-step privilege escalation path traversable in cloud environment."""

    chain_id: str = Field(default_factory=lambda: str(uuid4())[:8])
    source_principal: str
    target_destination: str
    steps: list[str] = Field(default_factory=list)
    vectors: list[PrivilegeEscalationVector] = Field(default_factory=list)
    max_severity: RiskSeverity = RiskSeverity.HIGH
    description: str = ""


class CloudGraphNode(BaseModel):
    """Node in cross-cloud identity and asset attack graph."""

    id: str
    label: str
    node_type: str  # PRINCIPAL, RESOURCE, POLICY, EXPOSURE, INTERNET
    provider: str
    risk_level: RiskSeverity = RiskSeverity.MEDIUM
    metadata: dict[str, Any] = Field(default_factory=dict)


class CloudGraphEdge(BaseModel):
    """Directed edge in cross-cloud attack graph."""

    source: str
    target: str
    relationship: str  # CAN_ASSUME, CAN_ATTACH, CAN_PASS_ROLE, CAN_IMPERSONATE, EXPOSES, OWNS
    action: str = ""
    is_escalation: bool = False
    weight: float = 1.0


class CloudAttackGraph(BaseModel):
    """Graph model capturing cloud assets, permissions, and lateral movement paths."""

    nodes: list[CloudGraphNode] = Field(default_factory=list)
    edges: list[CloudGraphEdge] = Field(default_factory=list)
    critical_paths: list[list[str]] = Field(default_factory=list)

    def to_cytoscape_json(self) -> dict[str, Any]:
        """Export graph formatted for Cytoscape.js canvas rendering."""
        elements: dict[str, list[dict[str, Any]]] = {"nodes": [], "edges": []}
        for n in self.nodes:
            elements["nodes"].append(
                {
                    "data": {
                        "id": n.id,
                        "label": n.label,
                        "node_type": n.node_type,
                        "provider": n.provider,
                        "risk_level": n.risk_level.value,
                        **n.metadata,
                    }
                }
            )
        for idx, e in enumerate(self.edges):
            elements["edges"].append(
                {
                    "data": {
                        "id": f"e{idx}_{e.source}_{e.target}",
                        "source": e.source,
                        "target": e.target,
                        "relationship": e.relationship,
                        "action": e.action,
                        "is_escalation": e.is_escalation,
                    }
                }
            )
        return {"elements": elements}


class CISBenchmarkStatus(StrEnum):
    """Compliance outcome for CIS Benchmark recommendation."""

    PASS = "PASS"
    FAIL = "FAIL"
    MANUAL_REVIEW = "MANUAL_REVIEW"


class CISBenchmarkItem(BaseModel):
    """Evaluation result for an individual CIS Cloud Benchmark rule."""

    id: str  # e.g., "CIS-AWS-1.1", "CIS-AZURE-2.1"
    benchmark_name: str
    section: str
    title: str
    status: CISBenchmarkStatus
    severity: RiskSeverity
    scored: bool = True
    description: str
    rationale: str = ""
    audit_procedure: str = ""
    remediation_procedure: str = ""
    resource_id: str | None = None

    def to_cloud_finding(self) -> CloudFinding | None:
        """Convert a failed CIS benchmark test to CloudFinding."""
        if self.status != CISBenchmarkStatus.FAIL:
            return None
        return CloudFinding(
            id=f"CIS-{self.id.replace('.', '-')}",
            finding_type=CloudFindingType.EXPOSED_DEVOPS_CONTROL_PLANE,
            provider=CloudProvider.AWS
            if "AWS" in self.benchmark_name
            else (CloudProvider.AZURE if "AZURE" in self.benchmark_name else CloudProvider.GCP),
            title=f"[{self.benchmark_name}] {self.id}: {self.title}",
            severity=self.severity,
            target_asset=self.resource_id or self.section,
            description=f"{self.description}\nRationale: {self.rationale}",
            evidence=f"Audit check '{self.id}' failed on target asset.",
            remediation=self.remediation_procedure or "Follow CIS hardening recommendations.",
            cwe_id="CWE-16",
        )


class CISComplianceReport(BaseModel):
    """Aggregate benchmark compliance evaluation scorecard."""

    benchmark_name: str
    version: str
    total_rules: int = 0
    passed_rules: int = 0
    failed_rules: int = 0
    manual_rules: int = 0
    compliance_percentage: float = 0.0
    items: list[CISBenchmarkItem] = Field(default_factory=list)

    def calculate_score(self) -> None:
        """Recalculate summary metrics and pass percentages."""
        self.total_rules = len(self.items)
        self.passed_rules = sum(1 for it in self.items if it.status == CISBenchmarkStatus.PASS)
        self.failed_rules = sum(1 for it in self.items if it.status == CISBenchmarkStatus.FAIL)
        self.manual_rules = sum(
            1 for it in self.items if it.status == CISBenchmarkStatus.MANUAL_REVIEW
        )
        if self.total_rules > 0:
            self.compliance_percentage = round((self.passed_rules / self.total_rules) * 100.0, 2)
        else:
            self.compliance_percentage = 100.0


class CloudSecurityReport(BaseModel):
    """Master Multi-Cloud CSPM & CIEM Security Assessment Report."""

    model_config = ConfigDict(extra="allow")

    target: str = "Cloud Infrastructure"
    provider: CloudProvider = CloudProvider.AWS
    scanned_resources_count: int = 0
    scanned_principals_count: int = 0
    cspm_findings: list[CloudFinding] = Field(default_factory=list)
    ciem_escalations: list[PrivilegeEscalationVector] = Field(default_factory=list)
    ciem_chains: list[EscalationChain] = Field(default_factory=list)
    cis_reports: dict[str, CISComplianceReport] = Field(default_factory=dict)
    attack_graph: CloudAttackGraph = Field(default_factory=CloudAttackGraph)
    terraform_remediations: dict[str, str] = Field(default_factory=dict)
    duration_seconds: float = 0.0

    @property
    def total_findings_count(self) -> int:
        """Total issues found across CSPM and CIEM analyzers."""
        return len(self.cspm_findings) + len(self.ciem_escalations)

    @property
    def escalation_chains(self) -> list[EscalationChain]:
        """Convenience accessor for multi-hop privilege escalation chains."""
        return self.ciem_chains

    @property
    def cis_compliance_score(self) -> float:
        """Compute aggregate CIS compliance percentage across all evaluated benchmarks."""
        if not self.cis_reports:
            return 100.0
        return sum(r.compliance_percentage for r in self.cis_reports.values()) / len(
            self.cis_reports
        )

    def to_web_findings(self) -> list[WebFinding]:
        """Convert all CSPM and CIEM findings into NetSpecter WebFindings."""
        findings: list[WebFinding] = []
        for cf in self.cspm_findings:
            findings.append(cf.to_web_finding())
        for vector in self.ciem_escalations:
            findings.append(vector.to_cloud_finding().to_web_finding())
        return findings
