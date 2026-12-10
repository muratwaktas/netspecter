"""
NetSpecter Dashboard REST API Routes for Software Supply Chain & CI/CD Security.
Exposes endpoints for auditing GitHub Actions workflows, OIDC cloud federation policies,
dependency confusion vectors, and auto-generated DevSecOps remediations.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from netspecter.supplychain.engine import SupplyChainEngine
from netspecter.supplychain.models import SupplyChainAuditReport

logger = logging.getLogger("netspecter.dashboard.supplychain_routes")

supplychain_router = APIRouter(prefix="/api/supplychain", tags=["Supply Chain & CI/CD Security"])

# Global cache for latest audit report
_LATEST_REPORT: SupplyChainAuditReport | None = None


class WorkflowScanRequest(BaseModel):
    """Request payload to scan workflow or manifest content."""

    content: str
    filename: str = Field(default=".github/workflows/ci.yml")
    repo_name: str = Field(default="org/repo")


class HardenWorkflowRequest(BaseModel):
    """Request payload to harden a GitHub Actions workflow YAML."""

    workflow_content: str


@supplychain_router.get("/status")
def get_supplychain_status() -> dict[str, Any]:
    """Retrieve software supply chain engine status and feature matrix."""
    return {
        "status": "active",
        "engine": "NetSpecter SupplyChain & CI/CD Security Engine",
        "supported_vectors": [
            "PwnRequest (pull_request_target untrusted checkout)",
            "Inline Expression / Script Injection",
            "Unpinned Third-Party Actions (Mutable Tags)",
            "Overprivileged GITHUB_TOKEN & Poisoned Permissions",
            "OIDC Cloud Federation IAM Trust Wildcards (AWS / GCP / Azure)",
            "Self-Hosted Runner Docker Socket Escapes",
            "Node.js & Python Dependency Confusion Namespace Shadowing",
            "Automated Hardened YAML & Registry Config Synthesis",
        ],
        "has_cached_report": _LATEST_REPORT is not None,
    }


@supplychain_router.get("/audit")
def get_supplychain_audit() -> dict[str, Any]:
    """Return latest software supply chain audit report or perform workspace scan."""
    global _LATEST_REPORT
    if _LATEST_REPORT is None:
        # Scan local repository workspace
        _LATEST_REPORT = SupplyChainEngine.audit_repository(".")

    return {
        "target_path": _LATEST_REPORT.target_path,
        "scan_timestamp": _LATEST_REPORT.scan_timestamp.isoformat(),
        "total_workflows_scanned": _LATEST_REPORT.total_workflows_scanned,
        "total_manifests_scanned": _LATEST_REPORT.total_manifests_scanned,
        "critical_count": _LATEST_REPORT.critical_count,
        "high_count": _LATEST_REPORT.high_count,
        "medium_count": _LATEST_REPORT.medium_count,
        "low_count": _LATEST_REPORT.low_count,
        "findings": [f.model_dump() for f in _LATEST_REPORT.findings],
        "workflow_analyses": [w.model_dump() for w in _LATEST_REPORT.workflow_analyses],
        "oidc_risks": [o.model_dump() for o in _LATEST_REPORT.oidc_risks],
        "dependency_risks": [d.model_dump() for d in _LATEST_REPORT.dependency_risks],
    }


@supplychain_router.post("/scan")
def scan_custom_artifact(request: WorkflowScanRequest) -> dict[str, Any]:
    """Directly scan workflow YAML or dependency manifest content sent via API."""
    content = request.content
    filename = request.filename

    if filename.endswith((".yml", ".yaml")):
        report = SupplyChainEngine.audit_workflow_content(
            content=content, filename=filename, repo_name=request.repo_name
        )
    elif (
        filename.endswith(("package.json", "requirements.txt", "pyproject.toml"))
        or "package" in filename
    ):
        report = SupplyChainEngine.audit_manifest_content(content=content, filename=filename)
    else:
        raise HTTPException(
            status_code=400,
            detail="Unsupported file format. Provide .yml, .yaml, package.json, or requirements.txt",
        )

    return {
        "filename": filename,
        "total_findings": len(report.findings),
        "critical_count": report.critical_count,
        "high_count": report.high_count,
        "findings": [f.model_dump() for f in report.findings],
        "remediations": report.remediations_generated,
    }


@supplychain_router.post("/harden")
def harden_workflow_yaml(request: HardenWorkflowRequest) -> dict[str, Any]:
    """Automatically synthesize a hardened GitHub Actions workflow with SHA pinning and safe inputs."""
    hardened_content = SupplyChainEngine.generate_hardened_workflow(request.workflow_content)
    return {
        "status": "hardened",
        "hardened_workflow": hardened_content,
    }


@supplychain_router.get("/remediations")
def get_remediations() -> dict[str, Any]:
    """Retrieve auto-generated DevSecOps remediation configs (.npmrc, pip.conf, IAM Trust Policies)."""
    global _LATEST_REPORT
    if _LATEST_REPORT is None:
        _LATEST_REPORT = SupplyChainEngine.audit_repository(".")

    return {
        "remediations": _LATEST_REPORT.remediations_generated,
    }
