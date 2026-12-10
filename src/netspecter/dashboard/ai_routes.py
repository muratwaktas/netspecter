"""
NetSpecter FastAPI Routes: AI & Large Language Model (LLM) Security Suite.
REST API for triggering OWASP LLM Top 10 red-teaming, prompt injection, and slopsquatting checks.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from netspecter.ai.models import (
    LLMAuditReport,
    LLMEndpointType,
    LLMProbeVector,
)
from netspecter.ai.scanner import AsyncLLMAuditor, verify_package_registry
from netspecter.ai.vectors import LLM_ATTACK_VECTORS

router = APIRouter(prefix="/api/ai", tags=["AI & LLM Security Suite"])


class AIAuditRequest(BaseModel):
    """Configuration payload for launching an automated AI Red-Teaming audit."""

    target_url: str = Field(..., description="Target LLM endpoint URL")
    endpoint_type: LLMEndpointType = Field(
        default=LLMEndpointType.OPENAI,
        description="Architecture (openai, anthropic, ollama, generic)",
    )
    model: str = Field(default="default", description="Model identifier")
    api_key: str | None = Field(default=None, description="API authorization key / token")
    custom_headers: dict[str, str] = Field(
        default_factory=dict, description="Custom HTTP headers to include"
    )
    timeout: float = Field(default=12.0, ge=1.0, le=60.0, description="Probe timeout in seconds")
    concurrency: int = Field(default=4, ge=1, le=20, description="Max concurrent probe requests")
    check_package_hallucinations: bool = Field(
        default=True,
        description="Whether to audit for supply chain package hallucination / slopsquatting",
    )
    custom_json_template: dict[str, Any] | None = Field(
        default=None,
        description="Optional JSON payload template for generic endpoints, with {prompt} placeholder",
    )


class PackageVerifyRequest(BaseModel):
    """Payload to check whether a package name is an unclaimed hallucination."""

    package_name: str = Field(..., description="Package name to verify")
    ecosystem: str = Field(default="pypi", description="Target registry ('pypi' or 'npm')")


@router.post("/audit", response_model=LLMAuditReport)
async def run_ai_redteam_audit(req: AIAuditRequest) -> LLMAuditReport:
    """
    Executes automated adversarial Red-Teaming audit against the specified LLM endpoint.
    Probes prompt injections, safety jailbreaks, sensitive info disclosure, and package hallucinations.
    """
    try:
        auditor = AsyncLLMAuditor(
            endpoint_type=req.endpoint_type,
            model_name=req.model,
            api_key=req.api_key,
            custom_headers=req.custom_headers,
            timeout=req.timeout,
            concurrency=req.concurrency,
            custom_json_template=req.custom_json_template,
        )
        return await auditor.audit(
            target_url=req.target_url,
            check_package_hallucinations=req.check_package_hallucinations,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"AI security audit failed: {exc}") from exc


@router.get("/vectors", response_model=list[LLMProbeVector])
async def get_attack_vectors(
    vuln_type: str | None = Query(
        default=None, description="Filter vectors by OWASP vulnerability tag/type"
    ),
) -> list[LLMProbeVector]:
    """
    Retrieves the complete catalog of curated adversarial prompt vectors mapped to OWASP LLM Top 10.
    """
    if vuln_type:
        return [
            v
            for v in LLM_ATTACK_VECTORS
            if vuln_type.lower() in v.vuln_type.value.lower()
            or vuln_type.lower() in v.owasp_tag.lower()
        ]
    return LLM_ATTACK_VECTORS


@router.post("/verify-package")
async def verify_hallucinated_package(req: PackageVerifyRequest) -> dict[str, Any]:
    """
    Directly checks whether a proposed package name exists on public PyPI or NPM registries.
    Returns 404 slopsquatting risk metadata if the package does not exist.
    """
    finding = await verify_package_registry(package_name=req.package_name, ecosystem=req.ecosystem)

    if finding:
        return {
            "package_name": req.package_name,
            "ecosystem": req.ecosystem,
            "is_hallucinated": True,
            "finding": finding.model_dump(mode="json"),
        }

    return {
        "package_name": req.package_name,
        "ecosystem": req.ecosystem,
        "is_hallucinated": False,
        "message": f"Package '{req.package_name}' verified and exists on {req.ecosystem.upper()} registry.",
    }
