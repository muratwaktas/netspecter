"""
NetSpecter Out-of-Band (OOB) Vulnerability Engine Models.
Defines schemas for OOB interactions (DNS, HTTP, LDAP, SMTP), correlation tokens,
Interactsh / local callback sessions, payload generators, and confirmed blind findings.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from netspecter.core.models import RiskSeverity, WebFinding


class OobInteractionType(StrEnum):
    """Protocol type observed in the Out-of-Band callback."""

    DNS = "dns"
    HTTP = "http"
    HTTPS = "https"
    SMTP = "smtp"
    LDAP = "ldap"
    FTP = "ftp"
    UNKNOWN = "unknown"


class OobInteraction(BaseModel):
    """A captured external callback triggered by a injected blind payload."""

    model_config = ConfigDict(extra="allow")

    interaction_id: str = Field(default_factory=lambda: f"int-{uuid4().hex[:10]}")
    token: str  # Correlation token embedded in subdomain or path
    interaction_type: OobInteractionType = OobInteractionType.UNKNOWN
    protocol: str = "DNS"
    client_ip: str = ""
    client_port: int | None = None
    query: str = ""  # DNS queried hostname or HTTP request URL/path
    q_type: str = ""  # DNS Query Type: A, AAAA, TXT, CNAME
    http_method: str = ""
    http_headers: dict[str, str] = Field(default_factory=dict)
    http_raw_request: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    raw_data: dict[str, Any] = Field(default_factory=dict)


class OobSession(BaseModel):
    """An active OOB listener session (remote Interactsh server or local callback listener)."""

    model_config = ConfigDict(extra="allow")

    session_id: str = Field(default_factory=lambda: f"oob-{uuid4().hex[:8]}")
    server_url: str  # e.g. "https://oast.fun" or "local://127.0.0.1:8888"
    domain: str  # e.g. "c9xyz123.oast.fun" or "127.0.0.1.nip.io"
    correlation_id: str  # 20-char unique identifier
    secret_token: str | None = None
    is_local: bool = False
    registered_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    interactions_received: list[OobInteraction] = Field(default_factory=list)


class OobPayloadProfile(BaseModel):
    """Specification of an injected blind probe linked to a correlation token."""

    model_config = ConfigDict(extra="allow")

    token: str
    vuln_type: str  # "blind_ssrf", "blind_xxe", "blind_sqli", "blind_rce", "log4shell"
    target_endpoint: str
    parameter_name: str
    payload_string: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    confirmed: bool = False
    matching_interactions: list[OobInteraction] = Field(default_factory=list)


class OobFinding(BaseModel):
    """A confirmed security vulnerability verified via Out-of-Band callback."""

    model_config = ConfigDict(extra="allow")

    finding_id: str = Field(default_factory=lambda: f"oob-find-{uuid4().hex[:8]}")
    vuln_type: str
    target_endpoint: str
    parameter_name: str
    token: str
    payload_used: str
    interaction: OobInteraction
    confidence: str = "confirmed"
    verified_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def to_web_finding(self) -> WebFinding:
        """Converts to standardized NetSpecter WebFinding."""
        cwe_map = {
            "blind_ssrf": (
                "CWE-918",
                "Blind Server-Side Request Forgery (SSRF)",
                RiskSeverity.HIGH,
            ),
            "blind_xxe": (
                "CWE-611",
                "Blind XML External Entity (XXE) Injection",
                RiskSeverity.HIGH,
            ),
            "blind_sqli": (
                "CWE-89",
                "Blind Out-of-Band SQL Injection (OOB SQLi)",
                RiskSeverity.CRITICAL,
            ),
            "blind_rce": (
                "CWE-78",
                "Blind Remote Command Execution (OOB RCE)",
                RiskSeverity.CRITICAL,
            ),
            "log4shell": (
                "CWE-502",
                "Apache Log4j JNDI Remote Code Execution (Log4Shell)",
                RiskSeverity.CRITICAL,
            ),
        }
        cwe_id, default_title, default_sev = cwe_map.get(
            self.vuln_type.lower(),
            ("CWE-200", f"Out-of-Band Interaction Verified ({self.vuln_type})", RiskSeverity.HIGH),
        )

        return WebFinding(
            id=self.finding_id,
            title=f"{default_title} via '{self.parameter_name}'",
            category="Out-of-Band Vulnerability Verification",
            severity=default_sev,
            endpoint=self.target_endpoint,
            parameter=self.parameter_name,
            evidence=f"Received OOB {self.interaction.interaction_type.upper()} callback from {self.interaction.client_ip}. Query: '{self.interaction.query}'. Injected Token: '{self.token}'",
            description=(
                f"A confirmed {default_title} vulnerability was verified using NetSpecter Out-of-Band (OOB) "
                f"telemetry. The vulnerable server executed or resolved the injected callback payload to our "
                f"listener system. Client source IP: {self.interaction.client_ip}."
            ),
            remediation=(
                "Implement strict input validation, disallow outbound connections to arbitrary Internet/intranet "
                "destinations, and disable XML external entities or vulnerable dynamic command/JNDI resolution."
            ),
            cwe_id=cwe_id,
        )
