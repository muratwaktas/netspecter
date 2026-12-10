"""
NetSpecter Web Dashboard & Real-Time API Data Models.
Defines strongly-typed Pydantic schemas for scan orchestration, real-time WebSocket
telemetry, attack surface graph serialization, and executive risk metrics.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from netspecter.core.models import HostFinding, RiskSeverity, WebFinding


class ScanStatus(StrEnum):
    """Lifecycle state of an orchestrated security audit task."""

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class ScanProfile(StrEnum):
    """Operational profile determining execution depth and module coverage."""

    FULL = "full"
    QUICK = "quick"
    PORT_ONLY = "port_only"
    TEMPLATES_CVE = "templates_cve"
    SECRETS_ONLY = "secrets_only"
    SURFACE_RECON = "surface_recon"


class ScanRequest(BaseModel):
    """Client configuration payload submitted to initiate a security audit."""

    target: str = Field(
        ..., description="Target hostname, IP, or base URL (e.g. https://example.com)"
    )
    profile: ScanProfile = Field(
        default=ScanProfile.FULL, description="Scanning scope and depth preset"
    )
    ports: str | None = Field(
        default="top20", description="Port range specifier ('top20', 'top100', '1-1024', etc.)"
    )
    concurrency: int = Field(
        default=10, ge=1, le=50, description="Concurrent socket and HTTP worker count"
    )
    template_tags: list[str] = Field(
        default_factory=list, description="Filter Nuclei/community template tags"
    )
    template_ids: list[str] = Field(
        default_factory=list, description="Explicit template IDs to execute"
    )
    include_secrets: bool = Field(
        default=True, description="Enable credential and secret leak discovery"
    )
    include_surface: bool = Field(
        default=True, description="Enable subdomain and attack surface reconnaissance"
    )
    include_api_specter: bool = Field(
        default=False, description="Enable simulated OWASP API Security Top 10 stateful lab audit"
    )
    include_cloud_cspm: bool = Field(
        default=False,
        description="Enable simulated Multi-Cloud CSPM & CIEM attack graph assessment",
    )
    include_supplychain: bool = Field(
        default=False, description="Enable local Software Supply Chain and CI/CD security audit"
    )
    include_k8s: bool = Field(
        default=True, description="Enable Kubernetes cluster and container live security audit"
    )
    include_evasion: bool = Field(
        default=False, description="Enable simulated EDR/AV defense evasion posture assessment"
    )
    include_zta: bool = Field(
        default=False, description="Enable simulated NIST SP 800-207 Zero Trust evaluation"
    )
    include_deception: bool = Field(
        default=False, description="Synthesize active cyber deception grid and canary tokens"
    )
    include_soar: bool = Field(
        default=True, description="Enable enterprise SIEM/SOAR incident containment and purple team"
    )
    include_traffic: bool = Field(
        default=True,
        description="Enable Layer 7 web & API traffic testing (TTFB, concurrency, rate-limit, HTTP/2)",
    )
    subdomains: list[str] = Field(
        default_factory=list, description="Optional seed subdomains for surface analysis"
    )


class LogMessage(BaseModel):
    """Terminal log message emitted during audit execution."""

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    level: str = "INFO"  # INFO, SUCCESS, WARNING, ERROR
    message: str
    phase: str = "general"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class GraphNode(BaseModel):
    """Attack surface graph visual node."""

    model_config = ConfigDict(extra="allow")

    id: str
    label: str
    type: str  # domain, subdomain, ip, port, service, vuln
    severity: RiskSeverity | None = None
    status: str | None = None
    risk_weight: float | None = None
    data: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """Attack surface graph visual connection edge."""

    model_config = ConfigDict(extra="allow")

    source: str
    target: str
    relationship: str = "connects_to"
    label: str | None = None
    risk_level: str | None = None

    @model_validator(mode="before")
    @classmethod
    def normalize_edge(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "label" in data and ("relationship" not in data or not data["relationship"]):
                data["relationship"] = data["label"]
            elif "relationship" in data and ("label" not in data or not data["label"]):
                data["label"] = data["relationship"]
        return data


class AttackSurfaceTopology(BaseModel):
    """Complete serialized network topology graph for interactive canvas rendering."""

    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)


class ScanSummaryItem(BaseModel):
    """Compact scan summary representation for listing and history tables."""

    id: str
    scan_id: str | None = None
    target: str
    profile: ScanProfile
    status: ScanStatus
    created_at: datetime
    completed_at: datetime | None = None
    duration_seconds: float = 0.0
    progress_percent: int = 0
    current_phase: str = "Initialized"
    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    hosts_count: int = 0
    risk_score: float = 0.0

    @model_validator(mode="before")
    @classmethod
    def normalize_summary(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "id" in data and not data.get("scan_id"):
                data["scan_id"] = data["id"]
            elif "scan_id" in data and not data.get("id"):
                data["id"] = data["scan_id"]
        return data


class ScanDetail(BaseModel):
    """Comprehensive scan record containing full report, logs, and graph topology."""

    summary: ScanSummaryItem
    request: ScanRequest
    logs: list[LogMessage] = Field(default_factory=list)
    findings: list[WebFinding] = Field(default_factory=list)
    hosts: list[HostFinding] = Field(default_factory=list)
    topology: AttackSurfaceTopology = Field(default_factory=AttackSurfaceTopology)
    report_data: dict[str, Any] = Field(default_factory=dict)
    error_message: str | None = None

    target: str = ""
    status: ScanStatus = ScanStatus.PENDING
    scan_id: str = ""

    @model_validator(mode="before")
    @classmethod
    def populate_derived_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            summary = data.get("summary")
            if summary:
                if isinstance(summary, dict):
                    data.setdefault("target", summary.get("target", ""))
                    data.setdefault("status", summary.get("status", ScanStatus.PENDING))
                    data.setdefault("scan_id", summary.get("id", "") or summary.get("scan_id", ""))
                else:
                    data.setdefault("target", getattr(summary, "target", ""))
                    data.setdefault("status", getattr(summary, "status", ScanStatus.PENDING))
                    data.setdefault(
                        "scan_id", getattr(summary, "id", "") or getattr(summary, "scan_id", "")
                    )
        return data


class SystemHealth(BaseModel):
    """Operational telemetry of the NetSpecter dashboard server."""

    uptime_seconds: float
    active_scans: int
    completed_scans: int = 0
    total_templates: int = 0
    total_scans_recorded: int = 0
    engine_status: str = "OK"
    version: str = "0.1.0"
    cpu_percent: float = 0.0
    memory_mb: float = 0.0
