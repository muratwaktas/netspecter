"""
NetSpecter Supply Chain & CI/CD Security Engine.
High-level orchestrator scanning repositories, analyzing workflows, evaluating OIDC trust policies,
detecting dependency confusion, and generating automated DevSecOps remediation artifacts.
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from pathlib import Path

from netspecter.core.models import WebFinding
from netspecter.supplychain.dependency_confusion import DependencyConfusionAuditor
from netspecter.supplychain.models import (
    SupplyChainAuditReport,
)
from netspecter.supplychain.oidc_auditor import OIDCAuditor
from netspecter.supplychain.workflow_auditor import (
    UNTRUSTED_GITHUB_EXPRESSIONS,
    WorkflowAuditor,
)

logger = logging.getLogger("netspecter.supplychain.engine")

# Known official commit SHAs for standard GitHub actions
POPULAR_ACTION_PIN_MAP = {
    "actions/checkout@v2": "actions/checkout@1e204e9a9253d643386038d443f96446fa156a97 # v2.4.2",
    "actions/checkout@v3": "actions/checkout@ac593985615ec2ede58e132d2e21d2b1cbd6127c # v3.3.0",
    "actions/checkout@v4": "actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1",
    "actions/setup-python@v4": "actions/setup-python@65d7f2d534ac1bc67fcd62888c5f4f3d2cb2b236 # v4.7.1",
    "actions/setup-python@v5": "actions/setup-python@0a5c61591373683505ea898e09a3ea4f39ef2b9c # v5.0.0",
    "actions/setup-node@v3": "actions/setup-node@64ed1c7eab4cce3362f8c340dee64e5eaeef8f7c # v3.6.0",
    "actions/setup-node@v4": "actions/setup-node@60edb5dd545a775178f52524783378180af0d1f8 # v4.0.2",
}


class SupplyChainEngine:
    """Master engine orchestrating software supply chain and CI/CD security audits."""

    @classmethod
    def audit_repository(cls, repo_path: str | Path) -> SupplyChainAuditReport:
        """Scan an entire repository folder for CI/CD workflows and package manifests."""
        path = Path(repo_path)
        report = SupplyChainAuditReport(
            target_path=str(path),
            scan_timestamp=datetime.now(UTC),
        )

        if not path.exists():
            return report

        # 1. Discover and audit GitHub Actions workflows
        workflow_dirs = [
            path / ".github" / "workflows",
            path / ".gitlab",
        ]
        workflow_files: list[Path] = []
        for wd in workflow_dirs:
            if wd.is_dir():
                for ext in ("*.yml", "*.yaml"):
                    workflow_files.extend(wd.glob(ext))

        # Direct search if root path itself is a workflow directory
        if path.is_dir() and (path.name == "workflows" or (path / "ci.yml").exists()):
            for ext in ("*.yml", "*.yaml"):
                workflow_files.extend(path.glob(ext))

        report.total_workflows_scanned = len(workflow_files)
        for wf in workflow_files:
            try:
                analysis = WorkflowAuditor.audit_file(wf)
                report.workflow_analyses.append(analysis)
                report.findings.extend(analysis.findings)

                # Check OIDC in workflow
                content = wf.read_text(encoding="utf-8")
                oidc_findings, oidc_risks = OIDCAuditor.audit_workflow_oidc(
                    content, filename=str(wf), repo_name=path.name
                )
                report.findings.extend(oidc_findings)
                report.oidc_risks.extend(oidc_risks)
            except Exception as exc:
                logger.warning("Error auditing workflow %s: %s", wf, exc)

        # 2. Discover and audit package manifests (package.json, requirements.txt, pyproject.toml)
        manifest_patterns = ["package.json", "requirements.txt", "pyproject.toml"]
        manifest_files: list[Path] = []
        for pat in manifest_patterns:
            manifest_files.extend(path.glob(f"**/{pat}"))

        report.total_manifests_scanned = len(manifest_files)
        npmrc_path = path / ".npmrc" if (path / ".npmrc").is_file() else None
        pip_conf_path = path / "pip.conf" if (path / "pip.conf").is_file() else None

        for mf in manifest_files:
            try:
                dep_findings, dep_risks = DependencyConfusionAuditor.audit_manifest(
                    mf, npmrc_path=npmrc_path, pip_conf_path=pip_conf_path
                )
                report.findings.extend(dep_findings)
                report.dependency_risks.extend(dep_risks)
            except Exception as exc:
                logger.warning("Error auditing manifest %s: %s", mf, exc)

        # 3. Generate remediation artifacts
        report.remediations_generated = cls.synthesize_remediations(report)
        return report

    @classmethod
    def audit_workflow_content(
        cls, content: str, filename: str = ".github/workflows/ci.yml", repo_name: str = "org/repo"
    ) -> SupplyChainAuditReport:
        """Audit single workflow content in-memory."""
        report = SupplyChainAuditReport(
            target_path=filename,
            scan_timestamp=datetime.now(UTC),
            total_workflows_scanned=1,
        )

        analysis = WorkflowAuditor.audit_content(content, filename=filename)
        report.workflow_analyses.append(analysis)
        report.findings.extend(analysis.findings)

        oidc_findings, oidc_risks = OIDCAuditor.audit_workflow_oidc(
            content, filename=filename, repo_name=repo_name
        )
        report.findings.extend(oidc_findings)
        report.oidc_risks.extend(oidc_risks)

        report.remediations_generated = cls.synthesize_remediations(report)
        return report

    @classmethod
    def audit_manifest_content(
        cls, content: str, filename: str = "package.json", npmrc_content: str | None = None
    ) -> SupplyChainAuditReport:
        """Audit single dependency manifest in-memory."""
        report = SupplyChainAuditReport(
            target_path=filename,
            scan_timestamp=datetime.now(UTC),
            total_manifests_scanned=1,
        )

        if filename.endswith("package.json"):
            findings, risks = DependencyConfusionAuditor.audit_package_json(
                content, filename=filename, npmrc_content=npmrc_content
            )
        else:
            findings, risks = DependencyConfusionAuditor.audit_python_dependencies(
                content, filename=filename
            )

        report.findings.extend(findings)
        report.dependency_risks.extend(risks)
        report.remediations_generated = cls.synthesize_remediations(report)
        return report

    @classmethod
    def generate_hardened_workflow(cls, workflow_content: str) -> str:
        """
        Synthesizes a hardened version of the workflow YAML:
        1. Pins mutable third-party actions to full commit SHAs.
        2. Injects least-privilege permissions block (contents: read).
        3. Wraps inline script expression injections into safe environment variables.
        """
        hardened = workflow_content

        # 1. Pin popular actions
        for mutable_ref, pinned_ref in POPULAR_ACTION_PIN_MAP.items():
            hardened = re.sub(rf"uses:\s*{re.escape(mutable_ref)}", f"uses: {pinned_ref}", hardened)

        # 2. Add permissions: contents: read if missing
        if "permissions:" not in hardened:
            lines = hardened.splitlines()
            insert_idx = 0
            for idx, line in enumerate(lines):
                if line.startswith("on:") or line.startswith("name:"):
                    insert_idx = idx + 1
            permissions_block = "\npermissions:\n  contents: read\n"
            lines.insert(insert_idx, permissions_block)
            hardened = "\n".join(lines)
        elif "permissions: write-all" in hardened:
            hardened = hardened.replace("permissions: write-all", "permissions:\n  contents: read")

        # 3. Replace inline expression injections with environment variable references
        for untrusted in UNTRUSTED_GITHUB_EXPRESSIONS:
            pattern = rf"\$\{{\{{\s*({untrusted}.*?)\s*\}}\}}"
            matches = list(re.finditer(pattern, hardened))
            for m in matches:
                expr = m.group(1)
                safe_var_name = "SAFE_INPUT_" + re.sub(r"[^a-zA-Z0-9_]", "_", expr).upper()[:20]
                hardened = hardened.replace(f"${{{{ {expr} }}}}", f"${safe_var_name}")

        return hardened

    @classmethod
    def synthesize_remediations(cls, report: SupplyChainAuditReport) -> dict[str, str]:
        """Produce concrete remediation artifacts for the findings."""
        remediations: dict[str, str] = {}

        # 1. Scoped .npmrc
        for dep in report.dependency_risks:
            if dep.ecosystem == "npm" and dep.remediation_config:
                remediations[".npmrc"] = dep.remediation_config
            elif dep.ecosystem == "pypi" and dep.remediation_config:
                remediations["pip.conf"] = dep.remediation_config

        # 2. Hardened AWS IAM Trust Policy
        for oidc in report.oidc_risks:
            if oidc.cloud_provider == "aws" and oidc.hardened_policy_template:
                remediations["aws_iam_trust_policy.json"] = oidc.hardened_policy_template
            elif oidc.cloud_provider == "gcp" and oidc.hardened_policy_template:
                remediations["gcp_attribute_condition.cel"] = oidc.hardened_policy_template

        return remediations

    @classmethod
    def to_web_findings(
        cls, report: SupplyChainAuditReport, target: str = "software-supply-chain"
    ) -> list[WebFinding]:
        """Convert all supply chain findings into standard WebFinding models."""
        return [f.to_web_finding(target=target) for f in report.findings]
