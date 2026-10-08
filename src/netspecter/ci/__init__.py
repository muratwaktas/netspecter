"""
NetSpecter CI/CD & DevSecOps Security Gate Module.
Automates security checks, break-build gating policies, SARIF reporting,
and pull request decorations in CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins, Azure DevOps).
"""

from __future__ import annotations

from netspecter.ci.context import CIContext, CIPlatform, detect_ci_context
from netspecter.ci.evaluator import SecurityGateEvaluator
from netspecter.ci.formatters import GitHubFormatter, GitLabFormatter
from netspecter.ci.models import (
    GateEvaluationResult,
    GatePolicy,
    GateViolation,
    PipelineAction,
)
from netspecter.ci.precommit import (
    PrecommitScanResult,
    PrecommitViolation,
    run_precommit_scan,
)

__all__ = [
    "CIPlatform",
    "CIContext",
    "detect_ci_context",
    "GatePolicy",
    "GateViolation",
    "GateEvaluationResult",
    "PipelineAction",
    "SecurityGateEvaluator",
    "GitHubFormatter",
    "GitLabFormatter",
    "PrecommitScanResult",
    "PrecommitViolation",
    "run_precommit_scan",
]
