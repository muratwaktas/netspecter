"""
NetSpecter Cyber Deception & Distributed Canary Defense Grid Models.
Defines schemas for active canary tokens (AWS keys, DNS tripwires, HoneyUsers, DB records),
decoy endpoint breadcrumbs, honeypot listeners, and zero-false-positive intrusion alerts.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from netspecter.core.models import RiskSeverity, WebFinding


class CanaryType(StrEnum):
    """Categorization of active canary trap tokens."""

    AWS_KEY = "AWS_KEY"  # Decoy AWS IAM Access Key & Secret
    WEB_ENDPOINT = "WEB_ENDPOINT"  # Sensitive decoy URL (/admin/backup.tar.gz)
    DNS_TOKEN = "DNS_TOKEN"  # Unique canary DNS subdomain
    DATABASE_ROW = "DATABASE_ROW"  # Decoy customer/admin row in SQL table
    AD_USER = "AD_USER"  # Active Directory honey account with Kerberos SPN
    FILE_DOCUMENT = "FILE_DOCUMENT"  # Beaconing document (.xlsx, .env, id_rsa)
    SSH_KEY = "SSH_KEY"  # Trap private key pointing to decoy jumpbox


class CanaryToken(BaseModel):
    """Machine-generated decoy credential or artifact equipped with an alert trigger."""

    model_config = ConfigDict(extra="allow")

    token_id: str = Field(default_factory=lambda: f"canary-{uuid4().hex[:8]}")
    canary_type: CanaryType
    name: str
    decoy_value: str
    secret_value: str | None = None
    intended_location: str = "Host File System / Configuration"
    callback_url: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    is_triggered: bool = False
    trigger_count: int = 0
    description: str = ""


class CanaryTriggerEvent(BaseModel):
    """Zero-false-positive intrusion alert fired when an attacker accesses a canary token."""

    model_config = ConfigDict(extra="allow")

    event_id: str = Field(default_factory=lambda: f"trig-{uuid4().hex[:8]}")
    token_id: str
    token_name: str
    canary_type: CanaryType
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    source_ip: str = "198.51.100.77"
    user_agent: str | None = None
    request_data: str | None = None
    severity: RiskSeverity = RiskSeverity.CRITICAL
    containment_dispatched: bool = False
    containment_playbook_id: str | None = None


class BreadcrumbType(StrEnum):
    """Categorization of planted forensic lures guiding attackers into deception traps."""

    AWS_CREDENTIALS_FILE = "AWS_CREDENTIALS_FILE"
    SSH_CONFIG_ENTRY = "SSH_CONFIG_ENTRY"
    ENV_FILE_SECRET = "ENV_FILE_SECRET"
    GIT_LEAKED_SECRET = "GIT_LEAKED_SECRET"
    BROWSER_BOOKMARK = "BROWSER_BOOKMARK"
    BASH_HISTORY_ENTRY = "BASH_HISTORY_ENTRY"


class Breadcrumb(BaseModel):
    """Specific decoy breadcrumb placed in internal environments to divert adversaries."""

    model_config = ConfigDict(extra="allow")

    breadcrumb_id: str = Field(default_factory=lambda: f"crumb-{uuid4().hex[:6]}")
    breadcrumb_type: BreadcrumbType
    target_path: str
    injected_content: str
    associated_token_id: str
    description: str


class HoneypotServiceConfig(BaseModel):
    """Configuration for an active or simulated low-interaction honeypot listener."""

    model_config = ConfigDict(extra="allow")

    service_id: str
    name: str
    port: int
    protocol: str = "HTTP"  # HTTP, REDIS, SSH, SMB, KUBELET
    fake_banner: str
    is_active: bool = True
    trapped_requests_count: int = 0


class DeceptionReport(BaseModel):
    """Comprehensive Cyber Deception Grid Deployment and Interaction Report."""

    model_config = ConfigDict(extra="allow")

    target: str = ""
    report_id: str = Field(default_factory=lambda: f"dec-rep-{uuid4().hex[:8]}")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    total_canary_tokens: int = 0
    total_breadcrumbs: int = 0
    total_honeypots: int = 0
    total_triggers: int = 0
    tokens: list[CanaryToken] = Field(default_factory=list)
    breadcrumbs: list[Breadcrumb] = Field(default_factory=list)
    honeypot_services: list[HoneypotServiceConfig] = Field(default_factory=list)
    triggers: list[CanaryTriggerEvent] = Field(default_factory=list)
    deployment_script: str = ""
    executive_summary: str = ""

    def to_web_findings(self) -> list[WebFinding]:
        """Elevate triggered canary intrusions into standardized critical security findings."""
        findings: list[WebFinding] = []

        for trig in self.triggers:
            findings.append(
                WebFinding(
                    id=f"DECEPTION-CANARY-{trig.token_id.upper()}",
                    title=f"[ACTIVE INTRUSION] Canary Token Compromised: {trig.token_name} ({trig.canary_type.value})",
                    severity=RiskSeverity.CRITICAL,
                    category="Active Intrusion Detection - Deception Grid Tripwire",
                    url=f"deception://{self.target or 'traps.corp'}/tokens/{trig.token_id}",
                    endpoint=f"Source IP: {trig.source_ip}",
                    description=(
                        f"Zero-False-Positive Canary Tripwire Triggered! Attacker at IP '{trig.source_ip}' accessed decoy "
                        f"{trig.canary_type.value} token '{trig.token_name}'. "
                        f"Request Data: {trig.request_data or 'N/A'}. User-Agent: {trig.user_agent or 'Unknown'}."
                    ),
                    impact=(
                        "Confirmed active unauthorized adversary presence on the target perimeter or internal network. "
                        "Because canary tokens are unannounced decoys with zero legitimate operational use, this alert "
                        "represents a verified high-confidence breach with 0.0% false positive probability."
                    ),
                    remediation=(
                        f"Immediately execute automated host network isolation on source IP '{trig.source_ip}'. "
                        f"Dispatch incident response playbook '{trig.containment_playbook_id or 'PLAYBOOK-HOST-ISO-01'}'. "
                        "Preserve volatile forensic triage memory and review network egress logs."
                    ),
                    owasp_tag="A09: Security Logging and Monitoring Failures",
                )
            )

        return findings
