"""
NetSpecter Cloud, Container & Identity Security Models.
Defines strongly-typed Pydantic v2 schemas for cloud storage buckets,
exposed Kubernetes/Docker daemons, IMDS metadata, and JWT integrity assessments.
"""

from __future__ import annotations

from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, Field

from netspecter.core.models import RiskSeverity, WebFinding


class CloudProvider(StrEnum):
    """Cloud infrastructure and container technology providers."""

    AWS = "Amazon Web Services (AWS)"
    GCP = "Google Cloud Platform (GCP)"
    AZURE = "Microsoft Azure"
    KUBERNETES = "Kubernetes"
    DOCKER = "Docker Engine"
    HASHICORP = "HashiCorp Stack"
    JENKINS = "Jenkins CI/CD"
    SONARQUBE = "SonarQube"
    PROMETHEUS = "Prometheus / Grafana"
    ARGOCD = "ArgoCD / GitOps"
    SPRING_BOOT = "Spring Boot Actuator"
    SERVERLESS = "Cloud Serverless Functions"
    GENERIC = "Cloud / Identity"


class CloudFindingType(StrEnum):
    """Categorization for discovered cloud and container risks."""

    PUBLIC_STORAGE_BUCKET = "Public Cloud Storage Bucket"
    EXPOSED_CONTAINER_API = "Exposed Container / Orchestrator API"
    EXPOSED_DEVOPS_CONTROL_PLANE = "Exposed DevOps & CI/CD Control Plane"
    SERVERLESS_FUNCTION_MISCONFIG = "Serverless Function Public Misconfiguration"
    IMDS_METADATA_EXPOSURE = "Cloud Metadata Service (IMDS) Exposure"
    JWT_SECURITY_FLAW = "Insecure JSON Web Token (JWT)"


class BucketStatus(StrEnum):
    """Public accessibility status of a cloud storage bucket."""

    OPEN_LISTABLE = "Publicly Listable (200 OK)"
    PROTECTED_FORBIDDEN = "Protected Access (403 Forbidden)"
    NOT_FOUND = "Non-Existent (404 Not Found)"
    ERROR = "Connection Error"


class BucketFinding(BaseModel):
    """Audit result for a candidate cloud object storage bucket."""

    name: str
    provider: CloudProvider
    url: str
    status: BucketStatus
    is_public: bool = False
    details: str = ""


class CloudFinding(BaseModel):
    """Individual cloud, container, or identity vulnerability finding."""

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    finding_type: CloudFindingType
    provider: CloudProvider
    title: str
    severity: RiskSeverity
    target_asset: str
    description: str
    evidence: str
    remediation: str
    cwe_id: str = "CWE-200"

    def to_web_finding(self) -> WebFinding:
        """Convert cloud security finding into core NetSpecter WebFinding."""
        return WebFinding(
            id=self.id,
            category=f"Cloud & Infrastructure - {self.finding_type.value}",
            title=self.title,
            severity=self.severity,
            endpoint=self.target_asset,
            description=self.description,
            evidence=self.evidence,
            remediation=self.remediation,
            owasp_tag="A05:2021-Security Misconfiguration",
            cwe_id=self.cwe_id,
        )


class CloudAuditReport(BaseModel):
    """Aggregated assessment report for cloud, container, and token security."""

    target: str
    probed_buckets_count: int = 0
    public_buckets: list[BucketFinding] = Field(default_factory=list)
    container_findings: list[CloudFinding] = Field(default_factory=list)
    devops_findings: list[CloudFinding] = Field(default_factory=list)
    serverless_findings: list[CloudFinding] = Field(default_factory=list)
    imds_findings: list[CloudFinding] = Field(default_factory=list)
    jwt_findings: list[CloudFinding] = Field(default_factory=list)
    all_findings: list[CloudFinding] = Field(default_factory=list)
    duration_seconds: float = 0.0

    @property
    def total_findings_count(self) -> int:
        """Total count of identified cloud and container security findings."""
        return len(self.all_findings)
