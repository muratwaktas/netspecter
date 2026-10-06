"""
NetSpecter API Security & Contract Auditing Models.
Defines strongly-typed Pydantic schemas for OpenAPI (Swagger), GraphQL schemas,
API endpoints, parameters, security schemes, and OWASP API Top 10 vulnerabilities.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from netspecter.core.models import RiskSeverity, WebFinding


class ApiProtocol(StrEnum):
    """Supported API architectures and specification formats."""

    REST_OPENAPI = "OpenAPI / REST"
    GRAPHQL = "GraphQL"
    SOAP = "SOAP / XML"


class ApiSecurityScheme(BaseModel):
    """Declared API authentication mechanism."""

    name: str
    scheme_type: str  # http, apiKey, oauth2, openIdConnect
    in_location: str | None = None  # header, query, cookie
    scheme: str | None = None  # bearer, basic
    bearer_format: str | None = None


class ApiParameter(BaseModel):
    """Individual parameter accepted by an API operation."""

    name: str
    in_location: str  # path, query, header, cookie
    required: bool = False
    schema_type: str = "string"
    sensitive: bool = False
    description: str | None = None


class ApiEndpoint(BaseModel):
    """Specification metadata for a single API endpoint operation."""

    path: str
    method: str
    summary: str | None = None
    description: str | None = None
    operation_id: str | None = None
    tags: list[str] = Field(default_factory=list)
    authenticated: bool = False
    security_schemes: list[str] = Field(default_factory=list)
    parameters: list[ApiParameter] = Field(default_factory=list)
    request_body_properties: list[str] = Field(default_factory=list)
    response_codes: list[str] = Field(default_factory=list)
    is_deprecated: bool = False


class ApiSecurityFinding(BaseModel):
    """OWASP API Security Top 10 vulnerability identified in an API specification."""

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    category: str
    owasp_api_tag: str
    cwe_id: str
    title: str
    severity: RiskSeverity
    endpoint: str
    method: str
    description: str
    evidence: str
    remediation: str

    def to_web_finding(self) -> WebFinding:
        """Convert API security finding into standard NetSpecter WebFinding."""
        return WebFinding(
            id=self.id,
            category=f"API Security - {self.owasp_api_tag}",
            title=f"[{self.method}] {self.title}",
            severity=self.severity,
            endpoint=self.endpoint,
            description=self.description,
            evidence=self.evidence,
            remediation=self.remediation,
            owasp_tag=self.owasp_api_tag,
            cwe_id=self.cwe_id,
        )


class ApiAuditReport(BaseModel):
    """Aggregated assessment results for an API specification."""

    spec_source: str
    api_title: str = "Unknown API"
    api_version: str = "1.0.0"
    protocol: ApiProtocol = ApiProtocol.REST_OPENAPI
    base_url: str | None = None
    total_endpoints: int = 0
    unauthenticated_endpoints: int = 0
    deprecated_endpoints: int = 0
    security_schemes: list[ApiSecurityScheme] = Field(default_factory=list)
    endpoints: list[ApiEndpoint] = Field(default_factory=list)
    api_findings: list[ApiSecurityFinding] = Field(default_factory=list)
    findings: list[WebFinding] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)
