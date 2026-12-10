"""
Deep Vulnerability Diagnostic & Remediation Playbook Data Models.

Provides comprehensive structures for:
- Component-level vulnerability location mapping
- In-depth Root Cause Analysis (RCA)
- Adversary attack scenario & reproducible exploitation mechanics
- Multi-framework code remediation patches (Python, Node.js, PHP, Java, Go, WAF)
- Verification & defense-in-depth checklists
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class ComponentLocationType(StrEnum):
    """Specific location of the vulnerable component within web architecture."""

    QUERY_PARAM = "query_parameter"
    BODY_FIELD = "json_body_field"
    FORM_INPUT = "form_input_element"
    HTTP_HEADER = "http_request_header"
    COOKIE = "cookie_attribute"
    PATH_SEGMENT = "url_path_segment"
    DOM_ELEMENT = "dom_client_element"
    FILE_UPLOAD = "multipart_file_upload"
    API_ROUTE = "rest_api_endpoint"
    WEBSOCKET_FRAME = "websocket_payload"
    GRAPHQL_FIELD = "graphql_query_field"
    NETWORK_PORT = "open_network_service"
    AI_PROMPT_INPUT = "ai_agent_prompt_input"


class ArchitectureLayer(StrEnum):
    """Architectural layer hosting the defect."""

    FRONTEND_DOM = "Frontend Client / Browser DOM"
    REVERSE_PROXY_WAF = "Reverse Proxy / WAF / CDN"
    API_GATEWAY = "API Gateway & Routing"
    APPLICATION_LOGIC = "Application Business Logic"
    DATA_PERSISTENCE = "Database & Persistence Layer"
    OS_HOST_SHELL = "Operating System & Host Shell"
    CLOUD_INFRASTRUCTURE = "Cloud Storage & IAM"
    AI_ORCHESTRATOR = "AI Agent / RAG Orchestrator"


class AffectedComponent(BaseModel):
    """Detailed architectural mapping of exactly where the vulnerability resides."""

    name: str = Field(description="Name of affected parameter, header, field or component")
    location_type: ComponentLocationType = Field(default=ComponentLocationType.QUERY_PARAM)
    layer: ArchitectureLayer = Field(default=ArchitectureLayer.APPLICATION_LOGIC)
    http_method: str = Field(default="GET")
    endpoint_url: str = Field(default="/")
    location_display: str = Field(default="")
    parameter_role: str = Field(default="")
    context_blueprint: str = Field(
        default="",
        description="Formatted HTTP or architectural request blueprint highlighting affected component",
    )

    @property
    def parameter_name(self) -> str:
        return self.name

    @property
    def architecture_layer(self) -> ArchitectureLayer:
        return self.layer


class RootCauseAnalysis(BaseModel):
    """Exhaustive Root Cause Analysis (RCA) explaining why the vulnerability exists."""

    flaw_title: str
    flaw_summary: str
    code_level_flaw: str
    underlying_mechanism: str
    vulnerable_language: str = "python"
    vulnerable_code_snippet: str
    vulnerable_code_explanation: str
    why_defenses_failed: str
    flaw_breakdown_steps: list[str] = Field(default_factory=list)


class AttackStage(BaseModel):
    """Individual stage within the adversary exploitation chain."""

    stage_number: int
    stage_name: str
    adversary_action: str
    server_response: str
    tactical_objective: str


class AttackSimulationScenario(BaseModel):
    """Step-by-step adversary threat model, reproduction and blast radius."""

    attack_vector_name: str
    threat_actor_profile: str
    attack_chain_steps: list[AttackStage] = Field(default_factory=list)
    payload_dissection: dict[str, str] = Field(default_factory=dict)
    raw_http_request: str
    raw_http_response: str
    reproducible_curl: str
    python_poc_script: str
    blast_radius_technical: str
    blast_radius_business: str
    cvss_breakdown: dict[str, str] = Field(default_factory=dict)


class FrameworkPatch(BaseModel):
    """Concrete before/after code patch for a specific programming language/framework."""

    language_name: str
    framework_title: str
    file_path_hint: str
    vulnerable_code: str
    secure_code: str
    code_diff_explanation: str
    best_practices_note: str


class RemediationPlaybook(BaseModel):
    """Complete multi-language remediation and hardening guide."""

    remediation_strategy: str
    priority_level: str = "HIGH"
    code_patches: dict[str, FrameworkPatch] = Field(default_factory=dict)
    waf_virtual_patch: str = ""
    step_by_step_fix_instructions: list[str] = Field(default_factory=list)
    verification_checklist: list[str] = Field(default_factory=list)
    defense_in_depth_advice: list[str] = Field(default_factory=list)
    standards_references: list[str] = Field(default_factory=list)

    @property
    def framework_patches(self) -> list[FrameworkPatch]:
        return list(self.code_patches.values())


class DeepFindingDiagnostic(BaseModel):
    """Comprehensive diagnostic artifact bundling all 5 dimensions of vulnerability analysis."""

    finding_id: str
    finding_title: str
    severity: str
    category: str
    affected_component: AffectedComponent
    root_cause: RootCauseAnalysis
    attack_simulation: AttackSimulationScenario
    remediation_playbook: RemediationPlaybook

    @property
    def attack_scenario(self) -> AttackSimulationScenario:
        return self.attack_simulation

    @property
    def remediation(self) -> RemediationPlaybook:
        return self.remediation_playbook

    def to_dict(self) -> dict[str, Any]:
        """Convert diagnostic artifact to JSON-serializable dictionary."""
        return self.model_dump(mode="json")
