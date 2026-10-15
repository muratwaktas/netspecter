"""
NetSpecter Dashboard REST Endpoints: Security Standards & Crypto Audit.
Exposes Enterprise Security Standards compliance evaluator, JWT token analyzer,
and SSRF destination validator for the Web SOC Dashboard.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from netspecter.core.models import WebFinding
from netspecter.core.standards import (
    ENTERPRISE_SECURITY_STANDARDS,
    evaluate_standards_compliance,
)
from netspecter.web.jwt_audit import audit_jwt, parse_jwt
from netspecter.web.prototype_pollution import audit_json_keys, sanitize_json_object
from netspecter.web.redirect_audit import is_safe_redirect_url
from netspecter.web.ssrf_validator import check_ssrf_safety

standards_router = APIRouter(prefix="/api/standards", tags=["Security Standards & Crypto"])


class JwtAuditRequest(BaseModel):
    """Request payload to analyze a JSON Web Token."""

    token: str = Field(..., description="Raw encoded JWT string (header.payload.signature)")
    weak_secrets: list[str] | None = None


class SsrfValidateRequest(BaseModel):
    """Request payload to test a URL against SSRF and Cloud Metadata filters."""

    url: str = Field(..., description="Target URL to check against SSRF boundaries")
    resolve_dns: bool = False


class StandardsEvaluationRequest(BaseModel):
    """Request payload to evaluate security findings against enterprise standards."""

    target_url: str = Field(default="https://example.com")
    findings: list[dict[str, Any]] = Field(default_factory=list)


@standards_router.get("/rules")
async def get_standards_rules() -> dict[str, Any]:
    """Retrieves all enterprise hardening rules, requirements, and OWASP mappings."""
    return {
        "total": len(ENTERPRISE_SECURITY_STANDARDS),
        "rules": [
            {
                "id": r.id,
                "title": r.title,
                "category": r.category.value,
                "level": r.level.value,
                "description": r.description,
                "requirement": r.requirement,
                "remediation": r.remediation,
                "owasp_mapping": r.owasp_mapping,
                "cwe_id": r.cwe_id,
            }
            for r in ENTERPRISE_SECURITY_STANDARDS
        ],
    }


@standards_router.post("/evaluate")
async def evaluate_compliance_endpoint(req: StandardsEvaluationRequest) -> dict[str, Any]:
    """Calculates enterprise compliance score and identifies architectural security gaps."""
    # Convert input finding dictionaries to WebFinding models
    web_findings: list[WebFinding] = []
    for f_dict in req.findings:
        try:
            web_findings.append(WebFinding.model_validate(f_dict))
        except Exception:
            continue

    comp_report = evaluate_standards_compliance(req.target_url, web_findings)
    return {
        "target": comp_report.target,
        "compliance_score_percent": comp_report.compliance_score_percent,
        "total_rules": comp_report.total_rules,
        "passed_rules_count": len(comp_report.passed_rules),
        "failed_rules_count": len(comp_report.failed_rules),
        "passed_rules": comp_report.passed_rules,
        "failed_rules": comp_report.failed_rules,
        "gap_findings": [f.model_dump() for f in comp_report.findings],
    }


@standards_router.post("/jwt/audit")
async def audit_jwt_endpoint(req: JwtAuditRequest) -> dict[str, Any]:
    """Audits a JWT for None algorithm (CVE-2015-9235), weak keys, and claim hygiene."""
    token = req.token.strip()
    if not token:
        raise HTTPException(status_code=400, detail="Token string cannot be empty")

    header: dict[str, Any] = {}
    payload: dict[str, Any] = {}
    try:
        header, payload, _, _, _ = parse_jwt(token)
    except Exception:
        pass

    findings = audit_jwt(token, weak_secrets=req.weak_secrets)
    return {
        "header": header,
        "payload": payload,
        "findings_count": len(findings),
        "findings": [f.model_dump() for f in findings],
    }


@standards_router.post("/ssrf/validate")
async def validate_ssrf_endpoint(req: SsrfValidateRequest) -> dict[str, Any]:
    """Validates destination URL against SSRF, cloud metadata, and IP obfuscation rules."""
    is_safe, reason, severity = check_ssrf_safety(req.url, resolve_dns=req.resolve_dns)
    return {
        "url": req.url,
        "is_safe": is_safe,
        "reason": reason,
        "severity": severity.value if severity else None,
    }


class RedirectValidateRequest(BaseModel):
    """Request payload to test a URL for safe redirection."""

    url: str = Field(..., description="Destination URL to test against open redirect rules")
    allowed_hosts: list[str] | None = None
    allow_relative: bool = True


class JsonAuditRequest(BaseModel):
    """Request payload to inspect JSON object for prototype pollution."""

    data: Any = Field(..., description="JSON structure to inspect")
    sanitize: bool = True


@standards_router.post("/redirect/validate")
async def validate_redirect_endpoint(req: RedirectValidateRequest) -> dict[str, Any]:
    """Validates destination URL against open redirect vulnerabilities and protocol evasions."""
    is_safe, reason = is_safe_redirect_url(
        req.url, allowed_hosts=req.allowed_hosts, allow_relative=req.allow_relative
    )
    return {
        "url": req.url,
        "is_safe": is_safe,
        "reason": reason,
    }


@standards_router.post("/json/audit")
async def audit_json_endpoint(req: JsonAuditRequest) -> dict[str, Any]:
    """Inspects JSON payloads for prototype pollution keys and returns sanitized copy."""
    issues = audit_json_keys(req.data)
    sanitized = sanitize_json_object(req.data) if req.sanitize else None
    return {
        "issues_count": len(issues),
        "issues": issues,
        "sanitized": sanitized,
    }

