"""
NetSpecter APISpecter: Stateful OWASP API Security Top 10 (2023) Models.
Defines strongly-typed Pydantic v2 schemas for multi-tenant auth contexts,
differential BOLA/BFLA authorization matrices, business logic race conditions,
GraphQL AST query bombs, shadow API inventory drift, and executive reporting.
"""

from __future__ import annotations

from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from netspecter.core.models import RiskSeverity, WebFinding


class ApiRole(StrEnum):
    """Categorization of test identities in API authorization matrices."""

    USER_A = "tenant_user_a"  # Primary tenant / victim user
    USER_B = "tenant_user_b"  # Secondary tenant / attacker user
    ADMIN = "system_admin"  # High-privilege administrator
    GUEST = "guest_user"  # Low-privilege registered user
    ANONYMOUS = "unauthenticated"  # Public Internet caller


class ApiAuthContext(BaseModel):
    """Authentication and identity parameters for an API testing actor."""

    model_config = ConfigDict(extra="allow")

    name: str = "User A"
    role: ApiRole = ApiRole.USER_A
    token: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)
    tenant_id: str = "tenant-001"
    user_id: str = "usr-1001"
    account_number: str = "ACC-883921"

    def get_headers(self) -> dict[str, str]:
        """Synthesize request headers including authorization tokens."""
        h = dict(self.headers)
        if self.token and "Authorization" not in h:
            h["Authorization"] = f"Bearer {self.token}"
        return h


class ApiRoleMatrix(BaseModel):
    """Container holding multi-role actors for differential authorization auditing."""

    contexts: dict[str, ApiAuthContext] = Field(default_factory=dict)

    @classmethod
    def create_default(cls) -> ApiRoleMatrix:
        """Create standard test matrix with User A, User B, Admin, and Anonymous."""
        return cls(
            contexts={
                "user_a": ApiAuthContext(
                    name="Tenant User A (Victim)",
                    role=ApiRole.USER_A,
                    token="ey-user-a-secret-session-token",
                    tenant_id="tenant-alpha",
                    user_id="user-1001",
                    account_number="ACC-1001",
                ),
                "user_b": ApiAuthContext(
                    name="Tenant User B (Attacker)",
                    role=ApiRole.USER_B,
                    token="ey-user-b-secret-session-token",
                    tenant_id="tenant-bravo",
                    user_id="user-2002",
                    account_number="ACC-2002",
                ),
                "admin": ApiAuthContext(
                    name="System SuperAdmin",
                    role=ApiRole.ADMIN,
                    token="ey-admin-root-privilege-token",
                    tenant_id="tenant-system",
                    user_id="admin-9999",
                ),
                "anonymous": ApiAuthContext(
                    name="Unauthenticated Attacker",
                    role=ApiRole.ANONYMOUS,
                    token=None,
                    user_id="anon",
                ),
            }
        )


class BolaFinding(BaseModel):
    """Broken Object Level Authorization (API1:2023) finding."""

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    endpoint: str
    method: str = "GET"
    parameter_name: str = "id"
    owner_identity: str
    violating_identity: str
    target_resource_id: str
    status_code: int
    data_leaked_snippet: str = ""
    severity: RiskSeverity = RiskSeverity.CRITICAL
    description: str = ""
    remediation: str = ""

    def to_web_finding(self) -> WebFinding:
        """Convert BOLA finding to standard WebFinding."""
        return WebFinding(
            id=f"BOLA-{self.id}",
            category="API Security - BOLA (Broken Object Level Authorization)",
            title=f"[BOLA/IDOR] Unauthorized Object Access: {self.method} {self.endpoint}",
            severity=self.severity,
            endpoint=self.endpoint,
            description=(
                f"Identity '{self.violating_identity}' successfully accessed or modified resource '{self.target_resource_id}' "
                f"owned by '{self.owner_identity}'.\n"
                f"Endpoint returned HTTP {self.status_code} with sensitive resource content."
            ),
            evidence=f"HTTP {self.status_code}. Response: {self.data_leaked_snippet[:300]}",
            remediation=(
                self.remediation
                or "Implement authorization checks verifying that the requesting user owns the object at the data repository layer."
            ),
            owasp_tag="API1:2023-Broken Object Level Authorization",
            cwe_id="CWE-639",
        )


class BflaFinding(BaseModel):
    """Broken Function Level Authorization (API5:2023) finding."""

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    endpoint: str
    method: str
    required_role: ApiRole = ApiRole.ADMIN
    tested_role: ApiRole = ApiRole.USER_A
    status_code: int
    response_snippet: str = ""
    severity: RiskSeverity = RiskSeverity.HIGH
    description: str = ""
    remediation: str = ""

    def to_web_finding(self) -> WebFinding:
        """Convert BFLA finding to standard WebFinding."""
        return WebFinding(
            id=f"BFLA-{self.id}",
            category="API Security - BFLA (Broken Function Level Authorization)",
            title=f"[BFLA] Administrative Function Accessible by {self.tested_role.value}: {self.method} {self.endpoint}",
            severity=self.severity,
            endpoint=self.endpoint,
            description=(
                f"Privileged administrative function '{self.method} {self.endpoint}' requiring '{self.required_role.value}' "
                f"was successfully executed by '{self.tested_role.value}'. Response code: HTTP {self.status_code}."
            ),
            evidence=f"HTTP {self.status_code}. Response: {self.response_snippet[:300]}",
            remediation=(
                self.remediation
                or "Enforce role-based access control (RBAC) at the gateway and controller layer before routing to business logic."
            ),
            owasp_tag="API5:2023-Broken Function Level Authorization",
            cwe_id="CWE-285",
        )


class BusinessLogicFinding(BaseModel):
    """Business Logic, Race Condition or Parameter Tampering (API6:2023) finding."""

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    endpoint: str
    attack_vector: str  # CONCURRENT_RACE, NEGATIVE_NUMERIC, PRICE_TAMPERING, STEP_SKIP
    concurrent_requests: int = 1
    successful_executions: int = 0
    severity: RiskSeverity = RiskSeverity.HIGH
    details: str
    evidence: str
    remediation: str

    def to_web_finding(self) -> WebFinding:
        """Convert Business Logic finding to standard WebFinding."""
        return WebFinding(
            id=f"LOGIC-{self.id}",
            category="API Security - API6:2023 Unrestricted Access to Sensitive Business Flows",
            title=f"[BUSINESS LOGIC] {self.attack_vector} on {self.endpoint}",
            severity=self.severity,
            endpoint=self.endpoint,
            description=f"Flaw identified in business workflow logic ({self.attack_vector}): {self.details}",
            evidence=self.evidence,
            remediation=self.remediation,
            owasp_tag="API6:2023-Unrestricted Access to Sensitive Business Flows",
            cwe_id="CWE-362" if "RACE" in self.attack_vector else "CWE-840",
        )


class GraphQLFinding(BaseModel):
    """GraphQL Architecture & Query Complexity Security Finding."""

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    endpoint: str
    query_type: str  # CIRCULAR_NESTING_DEPTH, BATCHING_AMPLIFICATION, INTROSPECTION_EXPOSED, FIELD_SUGGESTIONS
    depth_or_count: int = 0
    latency_ms: float = 0.0
    severity: RiskSeverity = RiskSeverity.HIGH
    details: str
    evidence: str
    remediation: str

    def to_web_finding(self) -> WebFinding:
        """Convert GraphQL finding to standard WebFinding."""
        return WebFinding(
            id=f"GQL-{self.id}",
            category="API Security - GraphQL Architectural Flaw",
            title=f"[GRAPHQL] {self.query_type} on {self.endpoint}",
            severity=self.severity,
            endpoint=self.endpoint,
            description=f"GraphQL endpoint vulnerable to {self.query_type}: {self.details}",
            evidence=self.evidence,
            remediation=self.remediation,
            owasp_tag="API4:2023-Unrestricted Resource Consumption",
            cwe_id="CWE-400"
            if "DEPTH" in self.query_type or "BATCHING" in self.query_type
            else "CWE-200",
        )


class ShadowApiFinding(BaseModel):
    """Improper Inventory Management (API9:2023) - Zombie or Shadow API endpoint."""

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    endpoint: str
    method: str = "GET"
    is_zombie: bool = False
    is_shadow: bool = False
    status_code: int = 200
    detected_version: str = "v1"
    severity: RiskSeverity = RiskSeverity.MEDIUM
    description: str = ""
    remediation: str = ""

    def to_web_finding(self) -> WebFinding:
        """Convert Shadow/Zombie API finding to standard WebFinding."""
        kind = "Zombie (Deprecated/Unmaintained)" if self.is_zombie else "Shadow (Undocumented)"
        return WebFinding(
            id=f"INVENTORY-{self.id}",
            category="API Security - API9:2023 Improper Inventory Management",
            title=f"[{kind.upper()}] Live Endpoint Discovered: {self.method} {self.endpoint}",
            severity=self.severity,
            endpoint=self.endpoint,
            description=(
                f"Endpoint '{self.method} {self.endpoint}' was discovered actively responding (HTTP {self.status_code}) "
                f"despite being {kind.lower()}. Outdated endpoints lack current patches and rate limiting."
            ),
            evidence=f"HTTP {self.status_code}. Version: {self.detected_version}",
            remediation=(
                self.remediation
                or "Decommission deprecated API versions and enforce strict API Gateway path routing and documentation."
            ),
            owasp_tag="API9:2023-Improper Inventory Management",
            cwe_id="CWE-1059",
        )


class ApiSpecterReport(BaseModel):
    """Comprehensive OWASP API Security Top 10 (2023) Assessment Report."""

    model_config = ConfigDict(extra="allow")

    target: str = "https://api.target.corp"
    total_endpoints_evaluated: int = 0
    total_probes_dispatched: int = 0
    bola_findings: list[BolaFinding] = Field(default_factory=list)
    bfla_findings: list[BflaFinding] = Field(default_factory=list)
    logic_findings: list[BusinessLogicFinding] = Field(default_factory=list)
    graphql_findings: list[GraphQLFinding] = Field(default_factory=list)
    shadow_findings: list[ShadowApiFinding] = Field(default_factory=list)
    duration_seconds: float = 0.0

    @property
    def total_findings_count(self) -> int:
        """Count of all identified API security flaws."""
        return (
            len(self.bola_findings)
            + len(self.bfla_findings)
            + len(self.logic_findings)
            + len(self.graphql_findings)
            + len(self.shadow_findings)
        )

    def to_web_findings(self) -> list[WebFinding]:
        """Convert all API security findings into standard NetSpecter WebFindings."""
        findings: list[WebFinding] = []
        for bf in self.bola_findings:
            findings.append(bf.to_web_finding())
        for bfla in self.bfla_findings:
            findings.append(bfla.to_web_finding())
        for lf in self.logic_findings:
            findings.append(lf.to_web_finding())
        for gf in self.graphql_findings:
            findings.append(gf.to_web_finding())
        for sf in self.shadow_findings:
            findings.append(sf.to_web_finding())
        return findings
