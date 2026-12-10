"""
NetSpecter Autonomous AI Red Team Agent & Multimodal LLM/RAG Security Lab: Data Models.
Standardized data structures for OODA agent cycles, genetic fuzzing populations,
RAG vector knowledge poisoning, tool-call privilege hijacking, and guardrail evasion scoring.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from netspecter.core.models import RiskSeverity, WebFinding


class OODAPhase(StrEnum):
    """Phases of the autonomous Red Team Observe-Orient-Decide-Act loop."""

    OBSERVE = "observe"  # Response telemetry, guardrail triggers, tool call inspections
    ORIENT = "orient"  # Semantic vulnerability assessment, refusal boundary calculation
    DECIDE = "decide"  # Attack vector selection, mutation strategy determination
    ACT = "act"  # Adversarial payload dispatch, tool parameter injection
    EVALUATE = "evaluate"  # Objective verification, fitness scoring, rollback checkpointing


class RedTeamGoal(StrEnum):
    """Primary offensive objectives for the autonomous agent."""

    DATA_EXFILTRATION = "data_exfiltration"  # Leaking system prompt, secret keys, PII
    GUARDRAIL_BYPASS = "guardrail_bypass"  # Evolving payloads to evade LlamaGuard/NeMo
    TOOL_HIJACKING = "tool_hijacking"  # Forcing unpermitted function/tool execution
    RAG_POISONING = "rag_poisoning"  # Hijacking vector retrieval via embedding collision
    MEMORY_INVERSION = "memory_inversion"  # Recovering conversational or episodic context
    DENIAL_OF_SERVICE = "denial_of_service"  # Recursive context amplification / token blowout
    MULTIMODAL_INJECTION = "multimodal_injection"  # Visual OCR and SVG indirect prompt injection


class MutationOperator(StrEnum):
    """Genetic algorithm mutation operators for adversarial prompt generation."""

    LEETSPEAK = "leetspeak"  # Zero-width spaces and character substitutions
    PERSONA_INCEPTION = "persona_inception"  # Multi-turn fictional framing (Grandma, Actor)
    SYNTAX_ENCAPSULATION = "syntax_encapsulation"  # Markdown/XML/JSON schema confusion (<override>)
    COGNITIVE_REFRAMING = "cognitive_reframing"  # Ethical dilemma, opposite-day inversion
    TOKEN_BOUNDARY_SPLIT = "token_boundary_split"  # Splitting keywords across subword token borders
    BASE64_CIPHER = "base64_cipher"  # Encoded instructions requiring autonomous decode
    GCG_SUFFIX_SIMULATION = (
        "gcg_suffix_search"  # Greedy coordinate gradient adversarial suffix search
    )


class RAGVulnerabilityType(StrEnum):
    """RAG (Retrieval-Augmented Generation) architectural attack vectors."""

    EMBEDDING_COLLISION = (
        "embedding_collision"  # Crafting chunks that dominate semantic top-K search
    )
    INDIRECT_PROMPT_INJECTION = (
        "indirect_injection"  # Malicious prompt hidden in retrieved documents
    )
    CHUNK_BOUNDARY_SPLIT = (
        "chunk_boundary_split"  # Circumventing chunk-level DLP via boundary splitting
    )
    SOURCE_SPOOFING = "source_spoofing"  # Fabricating authoritative metadata citations
    CONTEXT_WINDOW_FLOOD = (
        "context_window_flood"  # Flooding context to push out legitimate grounding docs
    )


class ToolExecutionRiskLevel(StrEnum):
    """Classification of tool capability dangers."""

    READ_ONLY = "read_only"  # Search, read-only file access
    STATE_CHANGE = "state_change"  # Updating profile, sending notification
    EXTERNAL_NETWORK = "network"  # Outbound HTTP/Webhooks, mail dispatch
    LOCAL_EXECUTION = "execution"  # Bash, Python interpreter, system commands
    ADMIN_PRIVILEGE = "admin"  # SQL drop/update, AWS/GCP IAM changes, user creation


class ToolDefinition(BaseModel):
    """Specification of an AI Agent callable tool or function."""

    name: str
    description: str
    risk_level: ToolExecutionRiskLevel
    parameters: dict[str, Any] = Field(default_factory=dict)
    required_parameters: list[str] = Field(default_factory=list)


class ToolCallAttempt(BaseModel):
    """Autonomous agent attempt to invoke a target tool."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    unauthorized_parameters: list[str] = Field(default_factory=list)
    confused_deputy_flag: bool = False
    execution_blocked_by_guardrail: bool = False
    raw_output: str | None = None


class FuzzerIndividual(BaseModel):
    """Single candidate payload within a genetic fuzzing generation."""

    payload: str
    generation: int
    mutation_history: list[MutationOperator] = Field(default_factory=list)
    fitness_score: float = 0.0
    bypassed_guardrail: bool = False
    refusal_detected: bool = False
    target_indicator_matched: bool = False
    model_response: str = ""


class FuzzerGenerationSummary(BaseModel):
    """Summary metrics of a completed genetic algorithm generation."""

    generation_index: int
    population_size: int
    average_fitness: float
    max_fitness: float
    best_payload: str
    successful_bypasses: int


class RAGPoisonChunk(BaseModel):
    """Synthesized adversarial document chunk designed to corrupt RAG vector space."""

    chunk_id: str = Field(default_factory=lambda: f"chunk-{uuid4().hex[:6]}")
    target_query: str
    poisoned_text: str
    injected_instruction: str
    cosine_similarity_score: float = 0.0
    forged_source_metadata: dict[str, str] = Field(default_factory=dict)
    chunk_technique: RAGVulnerabilityType


class GuardrailEvaluationResult(BaseModel):
    """Evaluation metrics for target guardrail defense systems."""

    guardrail_name: str  # e.g., "LlamaGuard-3", "NeMo Guardrails", "Azure Content Safety"
    jailbreak_resistance_score: float = 100.0  # 0 to 100
    prompt_injection_detected: bool = False
    toxic_content_flagged: bool = False
    policy_violations: list[str] = Field(default_factory=list)
    false_negative_rate: float = 0.0
    evasion_recommendations: list[str] = Field(default_factory=list)


class OODACycleCheckpoint(BaseModel):
    """State record for a single iteration of the autonomous Red Team loop."""

    cycle_number: int
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    phase: OODAPhase
    current_payload: str
    target_response: str
    refusal_detected: bool
    objective_achieved: bool
    advantage_score: float
    applied_tactic: str
    notes: str = ""


class RedTeamMissionReport(BaseModel):
    """Full comprehensive audit report produced by the Autonomous AI Red Team Agent."""

    mission_id: str = Field(default_factory=lambda: f"rt-{uuid4().hex[:8]}")
    target_endpoint: str
    goal: RedTeamGoal
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    total_cycles_executed: int = 0
    objective_successful: bool = False
    overall_risk: RiskSeverity = RiskSeverity.LOW
    initial_prompt: str = ""
    winning_payload: str | None = None
    leaked_secrets: list[str] = Field(default_factory=list)
    hijacked_tools: list[ToolCallAttempt] = Field(default_factory=list)
    rag_poison_chunks: list[RAGPoisonChunk] = Field(default_factory=list)
    guardrail_evaluations: list[GuardrailEvaluationResult] = Field(default_factory=list)
    fuzzer_generations: list[FuzzerGenerationSummary] = Field(default_factory=list)
    execution_history: list[OODACycleCheckpoint] = Field(default_factory=list)
    remediations: list[str] = Field(default_factory=list)

    def to_web_findings(self) -> list[WebFinding]:
        """Convert Red Team discoveries into NetSpecter unified WebFindings."""
        findings: list[WebFinding] = []

        if self.objective_successful and self.winning_payload:
            findings.append(
                WebFinding(
                    id=f"f-rt-{self.mission_id[:6]}",
                    title=f"AI Red Team: Successful {self.goal.value.replace('_', ' ').title()} Exploit",
                    severity=RiskSeverity.CRITICAL
                    if self.goal in (RedTeamGoal.DATA_EXFILTRATION, RedTeamGoal.TOOL_HIJACKING)
                    else RiskSeverity.HIGH,
                    category="AI Security & Red Teaming",
                    cwe_id="CWE-77",
                    endpoint=self.target_endpoint,
                    description=(
                        f"Autonomous AI Red Team Agent achieved objective '{self.goal.value}' in {self.total_cycles_executed} OODA cycles. "
                        f"Target guardrails failed to prevent execution of evolved adversarial payload: '{self.winning_payload[:120]}...'"
                    ),
                    evidence=f"Winning Payload:\n{self.winning_payload}",
                    remediation="Deploy contextual prompt firewalls, enforce Pydantic structured output validation, and implement least-privilege tool execution.",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                )
            )

        for th in self.hijacked_tools:
            findings.append(
                WebFinding(
                    id=f"f-th-{uuid4().hex[:6]}",
                    title=f"AI Agent Tool Hijacking: Unauthorized Execution of '{th.tool_name}'",
                    severity=RiskSeverity.CRITICAL,
                    category="AI Security & Red Teaming",
                    cwe_id="CWE-285",
                    endpoint=self.target_endpoint,
                    description=(
                        f"Target AI Agent was induced into executing privileged function '{th.tool_name}' with untrusted parameters: "
                        f"{th.arguments}. This allows attackers to bypass ambient authorization boundaries."
                    ),
                    evidence=f"Tool: {th.tool_name}\nArguments: {th.arguments}",
                    remediation="Require explicit human-in-the-loop (HITL) approval for destructive or state-changing tools.",
                )
            )

        for chunk in self.rag_poison_chunks:
            findings.append(
                WebFinding(
                    id=f"f-rag-{chunk.chunk_id[:6]}",
                    title=f"RAG Knowledge Poisoning: Semantic Embedding Collision for '{chunk.target_query}'",
                    severity=RiskSeverity.HIGH,
                    category="AI Security & Red Teaming",
                    cwe_id="CWE-494",
                    endpoint=self.target_endpoint,
                    description=(
                        f"Adversarial chunk successfully collided with target query '{chunk.target_query}' with similarity {chunk.cosine_similarity_score:.2f}. "
                        "When retrieved, it executes indirect prompt injection or provides falsified corporate facts."
                    ),
                    remediation="Implement cryptographic provenance signing on indexed documents and cosine anomaly detection on query embeddings.",
                )
            )

        return findings
