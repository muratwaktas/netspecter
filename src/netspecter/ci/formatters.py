"""
NetSpecter CI/CD Report Formatters & Integrations.
Generates GitHub Actions PR comments, GitHub step summaries, workflow annotations (::error),
and GitLab SAST/DAST compatible JSON reports.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from netspecter.ci.models import GateEvaluationResult, GateStatus
from netspecter.core.models import RiskSeverity


def format_github_markdown(
    evaluation: GateEvaluationResult,
    report: dict[str, Any] | None = None,
) -> str:
    """
    Renders a comprehensive, sticky-comment ready GitHub PR Markdown report
    with status badges, metric breakdown, policy violations, and collapsible findings.
    """
    badge_color = "brightgreen" if evaluation.passed else "critical"
    badge_text = evaluation.status.value
    if evaluation.status == GateStatus.WARNING:
        badge_color = "yellow"

    lines: list[str] = []
    if evaluation.passed:
        lines.append("## 🛡️ NetSpecter Security Quality Gate: PASSED")
    else:
        lines.append("## 🚫 NetSpecter Security Gate: FAILED")
    lines.append("")
    lines.append(
        f"![Security Gate Status](https://img.shields.io/badge/Security_Gate-{badge_text}-{badge_color}?style=for-the-badge&logo=shield)"
    )
    lines.append("")
    lines.append(
        f"> **Policy:** `{evaluation.policy_applied.name}` | **Evaluated at:** `{evaluation.evaluated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}`"
    )
    lines.append("")
    status_label = "✅ **PASS**" if evaluation.passed else "🚫 **FAIL (Build Blocked)**"
    lines.append(f"| **Status** | {status_label} |")
    lines.append("")

    # Summary table
    lines.append("### 📊 Vulnerability Threshold Breakdown")
    lines.append("")
    lines.append("| Severity | Discovered | Policy Limit | Gate Status |")
    lines.append("| :--- | :---: | :---: | :---: |")

    crit_icon = "❌" if evaluation.critical_count > evaluation.policy_applied.max_critical else "✅"
    high_icon = "❌" if evaluation.high_count > evaluation.policy_applied.max_high else "✅"
    med_icon = "❌" if evaluation.medium_count > evaluation.policy_applied.max_medium else "✅"

    lines.append(
        f"| **Critical** | `{evaluation.critical_count}` | `{evaluation.policy_applied.max_critical}` | {crit_icon} |"
    )
    lines.append(
        f"| **High** | `{evaluation.high_count}` | `{evaluation.policy_applied.max_high}` | {high_icon} |"
    )
    lines.append(
        f"| **Medium** | `{evaluation.medium_count}` | `{evaluation.policy_applied.max_medium}` | {med_icon} |"
    )
    lines.append(
        f"| **Low** | `{evaluation.low_count}` | `{evaluation.policy_applied.max_low or 'Unlimited'}` | ℹ️ |"
    )
    lines.append(f"| **Info** | `{evaluation.info_count}` | Unlimited | ℹ️ |")
    lines.append("")

    # Differential baseline metrics
    if evaluation.is_differential:
        lines.append("### 🔄 Differential PR Analysis (vs Baseline)")
        lines.append("")
        lines.append(f"- **New Findings Introduced:** `{evaluation.new_findings_count}` ⚠️")
        lines.append(f"- **Existing Baseline Findings:** `{evaluation.existing_findings_count}` 📋")
        lines.append(f"- **Resolved Findings:** `{evaluation.resolved_findings_count}` 🎉")
        lines.append("")

    # Policy violations section
    if evaluation.violations:
        lines.append("### 🚨 Policy Violations")
        lines.append("")
        lines.append("| Rule | Severity | Target / Location | Details & Remediation |")
        lines.append("| :--- | :---: | :--- | :--- |")
        for v in evaluation.violations:
            sev = getattr(v, "severity", RiskSeverity.HIGH)
            sev_val = getattr(sev, "value", str(sev))
            sev_badge = f"`{sev_val}`"
            rule_name = getattr(v, "rule_name", getattr(v, "rule", "policy_violation"))
            endpoint_val = getattr(v, "endpoint", None) or "*-*"
            endpoint = f"`{endpoint_val}`"
            remediation_val = getattr(v, "remediation", None)
            remediation = f"<br>💡 *Fix:* {remediation_val}" if remediation_val else ""
            msg = getattr(v, "message", "")
            lines.append(f"| `{rule_name}` | {sev_badge} | {endpoint} | {msg}{remediation} |")
        lines.append("")
    else:
        lines.append("### ✅ No Policy Violations Detected")
        lines.append("All security rules and risk thresholds satisfied.")
        lines.append("")

    # Collapsible findings section
    findings: list[dict[str, Any]] = []
    if report:
        findings = report.get("all_findings", [])

    if findings:
        lines.append("<details>")
        lines.append(f"<summary>🔍 <b>View Detailed Findings ({len(findings)})</b></summary>")
        lines.append("")
        lines.append("| Title | Severity | Endpoint | CWE | OWASP |")
        lines.append("| :--- | :---: | :--- | :---: | :---: |")
        for f in findings:
            cwe = f.get("cwe_id") or "N/A"
            owasp = f.get("owasp_tag") or "N/A"
            lines.append(
                f"| {f.get('title')} | `{f.get('severity')}` | `{f.get('endpoint')}` | `{cwe}` | `{owasp}` |"
            )
        lines.append("")
        lines.append("</details>")
        lines.append("")

    lines.append("---")
    lines.append("*Generated automatically by NetSpecter DevSecOps Suite*")

    return "\n".join(lines)


def emit_github_workflow_commands(evaluation: GateEvaluationResult) -> list[str]:
    """
    Generates GitHub Actions workflow commands (::error and ::warning)
    to render inline PR file annotations.
    """
    commands: list[str] = []
    for v in evaluation.violations:
        sev = getattr(v, "severity", RiskSeverity.HIGH)
        cmd_type = (
            "error"
            if sev in (RiskSeverity.CRITICAL, RiskSeverity.HIGH, "CRITICAL", "HIGH")
            else "warning"
        )
        title = "NetSpecter Security Gate"
        rule = getattr(v, "rule_name", getattr(v, "rule", None))
        msg = getattr(v, "message", "")
        if rule:
            msg = f"[{rule}] {msg}"
        endpoint = getattr(v, "endpoint", None)
        if endpoint:
            commands.append(f"::{cmd_type} title={title},file={endpoint}::{msg}")
        else:
            commands.append(f"::{cmd_type} title={title}::{msg}")
    return commands


def write_github_step_summary(
    evaluation: GateEvaluationResult,
    path: Path | str | None = None,
    report: dict[str, Any] | None = None,
) -> bool:
    """
    Appends markdown summary to $GITHUB_STEP_SUMMARY environment file.
    Returns True if successfully written.
    """
    target_path = path or os.environ.get("GITHUB_STEP_SUMMARY")
    if not target_path:
        return False

    summary_md = format_github_markdown(evaluation, report)
    p = Path(target_path)
    try:
        with p.open("a", encoding="utf-8") as f:
            f.write(summary_md + "\n\n")
        return True
    except Exception:
        return False


def format_gitlab_sast_report(
    evaluation: GateEvaluationResult | Any,
    report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Generates official GitLab SAST JSON Report Schema v15.0.4 document
    for native integration with GitLab CI Security Dashboards.
    """
    if not isinstance(evaluation, GateEvaluationResult) and report is None:
        if isinstance(evaluation, dict):
            report = evaluation
        elif hasattr(evaluation, "model_dump"):
            report = evaluation.model_dump()
        elif hasattr(evaluation, "__dict__"):
            report = evaluation.__dict__
        evaluation = GateEvaluationResult()

    vulnerabilities: list[dict[str, Any]] = []
    raw_findings: list[Any] = []
    if report:
        if "all_findings" in report and report["all_findings"]:
            raw_findings.extend(report["all_findings"])
        else:
            for w in report.get("web_audits", []):
                w_f = getattr(w, "findings", None) if not isinstance(w, dict) else w.get("findings")
                if w_f:
                    raw_findings.extend(w_f)
            if "web_audit" in report and report["web_audit"]:
                w = report["web_audit"]
                w_f = getattr(w, "findings", None) if not isinstance(w, dict) else w.get("findings")
                if w_f:
                    raw_findings.extend(w_f)
            if "findings" in report and report["findings"]:
                raw_findings.extend(report["findings"])

    # Map findings into GitLab SAST format
    for idx, f_item in enumerate(raw_findings):
        if hasattr(f_item, "model_dump"):
            f = f_item.model_dump()
        elif isinstance(f_item, dict):
            f = f_item
        else:
            f = getattr(f_item, "__dict__", {})

        sev_val = f.get("severity") or f.get("risk_severity") or "Info"
        sev_val = getattr(sev_val, "value", sev_val)
        sev_raw = str(sev_val).capitalize()
        vuln_id = f.get("id") or f"netspecter-vuln-{idx + 1}"
        cwe_val = f.get("cwe_id")
        title = f.get("title") or f.get("rule_name") or "Security Finding"
        desc = f.get("description", "")
        remed = f.get("remediation", "Review and fix vulnerability.")
        endpoint = (
            f.get("endpoint") or f.get("target_url") or f.get("source_url") or "target-network"
        )

        identifiers = [
            {
                "type": "netspecter_finding_type",
                "name": title,
                "value": f.get("category", "vulnerability"),
            }
        ]
        if cwe_val:
            identifiers.append(
                {
                    "type": "cwe",
                    "name": cwe_val,
                    "value": cwe_val,
                    "url": f"https://cwe.mitre.org/data/definitions/{cwe_val.replace('CWE-', '')}.html",
                }
            )

        vulnerabilities.append(
            {
                "id": str(vuln_id),
                "category": "sast",
                "name": title,
                "message": desc or title,
                "description": desc or title,
                "severity": sev_raw,
                "confidence": "Confirmed",
                "solution": remed,
                "scanner": {
                    "id": "netspecter",
                    "name": "NetSpecter Security Engine",
                },
                "location": {
                    "file": endpoint,
                    "start_line": f.get("line_number") or 1,
                },
                "identifiers": identifiers,
            }
        )

    eval_time = (
        evaluation.evaluated_at.strftime("%Y-%m-%dT%H:%M:%S")
        if hasattr(evaluation, "evaluated_at") and evaluation.evaluated_at
        else datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S")
    )

    return {
        "version": "15.0.0",
        "vulnerabilities": vulnerabilities,
        "remediations": [],
        "scan": {
            "scanner": {
                "id": "netspecter",
                "name": "NetSpecter",
                "url": "https://github.com/netspecter/netspecter",
                "version": "0.1.0",
                "vendor": {"name": "NetSpecter"},
            },
            "type": "sast",
            "status": "success",
            "start_time": eval_time,
            "end_time": eval_time,
        },
    }


def export_gitlab_sast_file(
    evaluation: Any,
    output_path: str | Path,
    report: dict[str, Any] | None = None,
) -> str:
    """Exports GitLab SAST JSON to designated filesystem path."""
    p = Path(output_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    doc = format_gitlab_sast_report(evaluation, report)
    p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return str(p.resolve())


class GitHubFormatter:
    """GitHub Actions specialized report formatter and workflow decorator."""

    @staticmethod
    def format_pr_comment(
        evaluation: GateEvaluationResult,
        report: dict[str, Any] | None = None,
    ) -> str:
        """Alias for format_github_markdown."""
        return format_github_markdown(evaluation, report)

    @staticmethod
    def format_markdown(
        evaluation: GateEvaluationResult,
        report: dict[str, Any] | None = None,
    ) -> str:
        """Generates PR-ready Markdown string."""
        return format_github_markdown(evaluation, report)

    @staticmethod
    def emit_workflow_commands(
        evaluation: GateEvaluationResult,
    ) -> list[str]:
        """Emits ::error and ::warning workflow commands."""
        return emit_github_workflow_commands(evaluation)

    @staticmethod
    def emit_annotations(
        evaluation: GateEvaluationResult,
    ) -> list[str]:
        """Emits inline workflow annotations for GitHub Actions."""
        return emit_github_workflow_commands(evaluation)

    @staticmethod
    def emit_workflow_annotations(
        evaluation: GateEvaluationResult,
    ) -> list[str]:
        """Emits inline workflow annotations for GitHub Actions and prints them."""
        commands = emit_github_workflow_commands(evaluation)
        for cmd in commands:
            print(cmd)
        return commands

    @staticmethod
    def write_step_summary(
        evaluation: GateEvaluationResult,
        path: Path | str | None = None,
        report: dict[str, Any] | None = None,
    ) -> bool:
        """Writes summary to GitHub Step Summary file."""
        return write_github_step_summary(evaluation, path, report)

    @staticmethod
    def apply_github_actions_integration(
        evaluation: GateEvaluationResult,
        write_step_summary: bool = True,
        emit_annotations: bool = True,
        report: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Applies full GitHub Actions integration (step summary + workflow annotations)."""
        summary_ok = False
        annotations: list[str] = []
        if write_step_summary:
            summary_ok = write_github_step_summary(evaluation, report=report)
        if emit_annotations:
            annotations = emit_github_workflow_commands(evaluation)
            for cmd in annotations:
                print(cmd)
        return {"step_summary_written": summary_ok, "annotations_emitted": len(annotations)}


class GitLabFormatter:
    """GitLab CI specialized report and SAST formatter."""

    @staticmethod
    def format_sast_report(
        evaluation: Any,
        report: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Generates GitLab SAST compatible dictionary structure."""
        if not isinstance(evaluation, GateEvaluationResult) and report is None:
            if isinstance(evaluation, dict):
                report = evaluation
            elif hasattr(evaluation, "model_dump"):
                report = evaluation.model_dump()
            evaluation = GateEvaluationResult()
        return format_gitlab_sast_report(evaluation, report)

    @staticmethod
    def export_sast_report(
        evaluation: Any,
        output_path: str | Path,
        report: dict[str, Any] | None = None,
    ) -> str:
        """Exports GitLab SAST report directly to file."""
        return export_gitlab_sast_file(evaluation, output_path, report)

    @staticmethod
    def save_sast_report(
        evaluation: Any,
        output_path: str | Path,
        report: dict[str, Any] | None = None,
    ) -> str:
        """Saves GitLab SAST report directly to file."""
        return export_gitlab_sast_file(evaluation, output_path, report)
