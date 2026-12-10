"""Data models for External Attack Surface Management (EASM),
Subdomain Takeover, and Attack Graph intelligence.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from netspecter.core.models import RiskSeverity, WebFinding


class AssetType(StrEnum):
    ORGANIZATION = "organization"
    ASN = "asn"
    CIDR_BLOCK = "cidr_block"
    IP_ADDRESS = "ip_address"
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    PORT = "port"
    SERVICE = "service"
    WEB_APPLICATION = "web_application"
    CLOUD_BUCKET = "cloud_bucket"
    VULNERABILITY = "vulnerability"
    OT_SCADA = "ot_scada"
    AI_MODEL = "ai_model"
    THREAT_ACTOR = "threat_actor"
    LOOKALIKE_DOMAIN = "lookalike_domain"


class TakeoverStatus(StrEnum):
    VULNERABLE = "vulnerable"
    POTENTIAL = "potential"
    NXDOMAIN = "nxdomain"
    SAFE = "safe"
    UNKNOWN = "unknown"


class AsnRecord(BaseModel):
    """Autonomous System Number details and BGP network block."""

    model_config = ConfigDict(extra="allow")

    asn: int
    org_name: str = "Unknown Organization"
    org: str = ""
    country: str = "XX"
    allocated_cidr: list[str] = Field(default_factory=list)
    cidr: str = ""
    registry: str = "ARIN"
    rir: str = ""
    ip: str = ""

    @model_validator(mode="before")
    @classmethod
    def normalize_asn(cls, data: Any) -> Any:
        if isinstance(data, dict):
            org = data.get("org") or data.get("org_name")
            if org:
                data["org"] = org
                data["org_name"] = org
            cidr = data.get("cidr")
            alloc = data.get("allocated_cidr")
            if cidr and not alloc:
                data["allocated_cidr"] = [cidr]
            elif alloc and not cidr:
                data["cidr"] = alloc[0] if alloc else ""
            rir = data.get("rir") or data.get("registry")
            if rir:
                data["rir"] = rir
                data["registry"] = rir
        return data


class CertificateTransparencyRecord(BaseModel):
    """A Certificate Transparency (CT) log entry for asset discovery."""

    model_config = ConfigDict(extra="allow")

    id: int | None = None
    domain: str = ""
    common_name: str = ""
    san_entries: list[str] = Field(default_factory=list)
    san_names: list[str] = Field(default_factory=list)
    issuer_name: str = ""
    not_before: str | None = None
    not_after: str | None = None
    serial_number: str = ""

    @model_validator(mode="before")
    @classmethod
    def normalize_ct_record(cls, data: Any) -> Any:
        if isinstance(data, dict):
            name = data.get("common_name") or data.get("domain") or ""
            data["domain"] = name
            data["common_name"] = name
            sans = data.get("san_names") or data.get("san_entries") or []
            data["san_names"] = list(sans)
            data["san_entries"] = list(sans)
        return data


class TakeoverFingerprint(BaseModel):
    """Signatures used to detect dangling cloud DNS pointers."""

    model_config = ConfigDict(extra="allow")

    service_name: str = ""
    name: str = ""
    cname_patterns: list[str] = Field(default_factory=list)
    cname_signatures: list[str] = Field(default_factory=list)
    response_fingerprints: list[str] = Field(default_factory=list)
    expected_status_codes: list[int] = Field(default_factory=lambda: [404, 200, 502, 503])
    documentation_url: str = ""
    severity: RiskSeverity = RiskSeverity.HIGH

    @model_validator(mode="before")
    @classmethod
    def normalize_fingerprint(cls, data: Any) -> Any:
        if isinstance(data, dict):
            name = data.get("name") or data.get("service_name") or ""
            data["name"] = name
            data["service_name"] = name
            sigs = data.get("cname_signatures") or data.get("cname_patterns") or []
            data["cname_signatures"] = list(sigs)
            data["cname_patterns"] = list(sigs)
        return data


class TakeoverFinding(BaseModel):
    """A verified or potential Subdomain Takeover vulnerability."""

    model_config = ConfigDict(extra="allow")

    finding_id: str = Field(default_factory=lambda: str(uuid4())[:8])
    subdomain: str = ""
    domain: str = ""
    cname_target: str | None = None
    cname: str | None = None
    service_name: str = "Unknown Service"
    status: TakeoverStatus = TakeoverStatus.POTENTIAL
    matched_fingerprint: str = ""
    fingerprint: TakeoverFingerprint | None = None
    evidence: str = ""
    severity: RiskSeverity = RiskSeverity.HIGH
    confidence: float = 0.95
    remediation: str = (
        "Remove the dangling CNAME record from DNS or reclaim the third-party resource."
    )

    @model_validator(mode="before")
    @classmethod
    def normalize_finding(cls, data: Any) -> Any:
        if isinstance(data, dict):
            dom = data.get("domain") or data.get("subdomain") or ""
            data["domain"] = dom
            data["subdomain"] = dom
            cn = data.get("cname") if "cname" in data else data.get("cname_target")
            data["cname"] = cn
            data["cname_target"] = cn
            fp = data.get("fingerprint")
            if fp is not None:
                if isinstance(fp, TakeoverFingerprint):
                    data["service_name"] = fp.name or fp.service_name
                    data["matched_fingerprint"] = fp.name or fp.service_name
                elif isinstance(fp, dict):
                    fp_name = fp.get("name") or fp.get("service_name") or ""
                    data["service_name"] = fp_name
                    data["matched_fingerprint"] = fp_name
            if not data.get("service_name") or data.get("service_name") == "Unknown Service":
                if data.get("matched_fingerprint"):
                    data["service_name"] = data["matched_fingerprint"]
            if not data.get("matched_fingerprint"):
                data["matched_fingerprint"] = data.get("service_name") or ""
            if not data.get("fingerprint") and data.get("service_name"):
                data["fingerprint"] = TakeoverFingerprint(name=data["service_name"])
        return data

    def to_web_finding(self) -> WebFinding:
        """Converts takeover finding to unified WebFinding model."""
        target_domain = self.domain or self.subdomain or "subdomain"
        status_label = (
            "Confirmed Vulnerable"
            if self.status == TakeoverStatus.VULNERABLE
            else "Potential Takeover Risk"
        )
        return WebFinding(
            id=f"takeover-{self.finding_id}",
            title=f"Subdomain Takeover ({status_label}): {target_domain}",
            severity=self.severity,
            endpoint=target_domain,
            category="Subdomain Takeover",
            cwe_id="CWE-284",
            description=(
                f"Subdomain '{target_domain}' points via CNAME to unallocated cloud/SaaS resource "
                f"'{self.cname_target or self.cname}' at provider '{self.service_name}'."
            ),
            evidence=self.evidence or f"CNAME: {self.cname_target or self.cname}",
            remediation=self.remediation,
        )


class GraphNode(BaseModel):
    """A node inside the Cyber Attack Graph."""

    model_config = ConfigDict(extra="allow")

    id: str
    label: str
    type: AssetType = AssetType.DOMAIN
    asset_type: AssetType = AssetType.DOMAIN
    risk_level: RiskSeverity = RiskSeverity.INFO
    properties: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def normalize_node(cls, data: Any) -> Any:
        if isinstance(data, dict):
            atype = data.get("asset_type") or data.get("type") or AssetType.DOMAIN
            data["type"] = atype
            data["asset_type"] = atype
        return data


class GraphEdge(BaseModel):
    """A directed edge representing a relationship between two assets."""

    model_config = ConfigDict(extra="allow")

    source_id: str = ""
    target_id: str = ""
    source: str = ""
    target: str = ""
    relation: str = "RELATED_TO"
    weight: float = 1.0

    @model_validator(mode="before")
    @classmethod
    def normalize_edge(cls, data: Any) -> Any:
        if isinstance(data, dict):
            src = data.get("source") or data.get("source_id") or ""
            tgt = data.get("target") or data.get("target_id") or ""
            data["source"] = src
            data["source_id"] = src
            data["target"] = tgt
            data["target_id"] = tgt
        return data


class AttackSurfaceGraph(BaseModel):
    """Full Attack Surface Topology Graph and Critical Path analysis."""

    model_config = ConfigDict(extra="allow")

    target: str = ""
    root_asset: str = ""
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    critical_attack_paths: list[list[str]] = Field(default_factory=list)
    critical_paths: list[list[str]] = Field(default_factory=list)
    high_value_targets: list[str] = Field(default_factory=list)
    total_assets: int = 0
    asset_breakdown: dict[str, int] = Field(default_factory=dict)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="before")
    @classmethod
    def normalize_graph(cls, data: Any) -> Any:
        if isinstance(data, dict):
            root = data.get("root_asset") or data.get("target") or ""
            data["target"] = root
            data["root_asset"] = root
            paths = data.get("critical_paths") or data.get("critical_attack_paths") or []
            data["critical_paths"] = list(paths)
            data["critical_attack_paths"] = list(paths)
        return data

    def to_dict(self) -> dict[str, Any]:
        """Serializes graph and paths to JSON-compatible dictionary."""
        return self.model_dump(mode="json")


class SurfaceDriftReport(BaseModel):
    """Analysis of changes in attack surface between two scans."""

    model_config = ConfigDict(extra="allow")

    target: str
    baseline_time: datetime
    current_time: datetime
    added_subdomains: list[str] = Field(default_factory=list)
    removed_subdomains: list[str] = Field(default_factory=list)
    added_ports: list[str] = Field(default_factory=list)
    closed_ports: list[str] = Field(default_factory=list)
    new_vulnerabilities: list[str] = Field(default_factory=list)
    resolved_vulnerabilities: list[str] = Field(default_factory=list)
    net_risk_summary: str = "Neutral"
