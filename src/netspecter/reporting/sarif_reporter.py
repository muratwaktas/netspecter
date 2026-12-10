"""
NetSpecter SARIF (Static Analysis Results Interchange Format) Reporter.
Generates OASIS SARIF v2.1.0 JSON reports compatible with GitHub Advanced Security
and code-scanning alert workflows.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from netspecter.core.models import NetSpecterReport, RiskSeverity


def severity_to_sarif_level(severity: RiskSeverity | str) -> str:
    """Maps NetSpecter RiskSeverity or string to SARIF standard level strings."""
    sev_str = getattr(severity, "value", str(severity)).upper()
    mapping = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "none",
    }
    return mapping.get(sev_str, "note")


def _get_severity_score(severity: RiskSeverity | str) -> float:
    """Returns numerical security severity (0.0 - 10.0) for SARIF properties."""
    if isinstance(severity, RiskSeverity):
        return round(severity.numeric_weight * 2.5, 1)
    sev_str = getattr(severity, "value", str(severity)).upper()
    weight_map = {
        "CRITICAL": 10.0,
        "HIGH": 8.0,
        "MEDIUM": 5.0,
        "LOW": 2.5,
        "INFO": 0.0,
    }
    return weight_map.get(sev_str, 5.0)


def generate_sarif_dict(report: NetSpecterReport) -> dict[str, Any]:
    """
    Generates OASIS SARIF v2.1.0 JSON-compatible dictionary.
    Includes rules, results, multi-vector findings, and step-by-step
    threadFlow/codeFlow representations for multi-stage exploit chains.
    """
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    seen_rules: set[str] = set()

    # Consolidate findings from web, OT/SCADA, and AI red-teaming
    all_findings = list(report.all_findings)

    if report.iot_report and getattr(report.iot_report, "findings", None):
        for iot_f in report.iot_report.findings:
            if hasattr(iot_f, "to_web_finding"):
                wf = iot_f.to_web_finding()
                if not any(f.id == wf.id or f.title == wf.title for f in all_findings):
                    all_findings.append(wf)

    if report.ai_report and getattr(report.ai_report, "findings", None):
        for ai_f in report.ai_report.findings:
            if hasattr(ai_f, "to_web_finding"):
                wf = ai_f.to_web_finding(report.target)
                if not any(f.id == wf.id or f.title == wf.title for f in all_findings):
                    all_findings.append(wf)

    for finding in all_findings:
        cat_str = finding.category or "Vulnerability"
        rule_id = finding.cwe_id or f"NETSPECTER-{cat_str.upper().replace(' ', '-')}"

        if rule_id not in seen_rules:
            diag = finding.get_deep_analysis() if hasattr(finding, "get_deep_analysis") else None
            help_text = f"Remediation: {finding.remediation or 'N/A'}\nOWASP Tag: {finding.owasp_tag or 'N/A'}"
            help_obj: dict[str, str] = {"text": help_text}

            if diag:
                patch_md = ""
                if diag.remediation_playbook.code_patches:
                    first_p = next(iter(diag.remediation_playbook.code_patches.values()))
                    patch_md = f"\n\n### Certified Safe Code Patch ({first_p.framework_title})\n```\n{first_p.secure_code}\n```"
                help_obj["markdown"] = (
                    f"## NetSpecter Root Cause Analysis (RCA)\n"
                    f"**Flaw:** {diag.root_cause.flaw_title}\n\n"
                    f"{diag.root_cause.flaw_summary}\n\n"
                    f"**Architecture Layer:** `{diag.affected_component.location_display}` ({diag.affected_component.layer.value})\n\n"
                    f"### Remediation Strategy\n{finding.remediation or 'Follow OWASP secure development practices'}"
                    f"{patch_md}"
                )

            rules.append(
                {
                    "id": rule_id,
                    "name": "".join(c for c in finding.title if c.isalnum()) or "VulnerabilityRule",
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.description or finding.title},
                    "help": help_obj,
                    "properties": {
                        "security-severity": str(_get_severity_score(finding.severity)),
                        "tags": ["security", cat_str.lower().replace(" ", "-")],
                    },
                }
            )
            seen_rules.add(rule_id)

        target_uri = finding.endpoint or report.target or "https://target.corp"
        results.append(
            {
                "ruleId": rule_id,
                "level": severity_to_sarif_level(finding.severity),
                "message": {
                    "text": f"{finding.title} on {target_uri}. {finding.description or ''}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target_uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )

    # Correlated Multi-Stage Exploit Chains as OASIS SARIF v2.1.0 codeFlows
    if getattr(report, "vulnerability_chains", None):
        chain_rule_id = "NETSPECTER-EXPLOIT-CHAIN"
        if chain_rule_id not in seen_rules:
            rules.append(
                {
                    "id": chain_rule_id,
                    "name": "CorrelatedMultiStageExploitChain",
                    "shortDescription": {"text": "Correlated Multi-Stage Exploit Chain"},
                    "fullDescription": {
                        "text": "NetSpecter heuristic red-team correlation identified synergistic attack paths where multiple findings combine to achieve critical compromise."
                    },
                    "help": {
                        "text": "Review the full SARIF codeFlow to observe each step of the exploit path and apply the corresponding remediation bundle."
                    },
                    "properties": {
                        "security-severity": "9.5",
                        "tags": ["security", "attack-chain", "exploit-path", "red-team"],
                    },
                }
            )
            seen_rules.add(chain_rule_id)

        for chain in report.vulnerability_chains:
            thread_flow_locations: list[dict[str, Any]] = []
            for step in getattr(chain, "chain_steps", []):
                step_num = getattr(step, "step_number", 1)
                step_title = getattr(step, "finding_title", "Attack Step")
                step_action = getattr(step, "action", "Execute Exploit Vector")
                step_tech = getattr(step, "technique", "TTP")
                step_fid = getattr(step, "finding_id", "")

                step_uri = report.target or "https://target.corp"
                matching_find = next(
                    (
                        f
                        for f in all_findings
                        if f.title == step_title or (step_fid and f.id == step_fid)
                    ),
                    None,
                )
                if matching_find and matching_find.endpoint:
                    step_uri = matching_find.endpoint

                thread_flow_locations.append(
                    {
                        "location": {
                            "physicalLocation": {
                                "artifactLocation": {"uri": step_uri},
                                "region": {"startLine": step_num},
                            },
                            "message": {
                                "text": f"Step {step_num}: {step_title} - {step_action} [{step_tech}]"
                            },
                        },
                        "executionOrder": step_num,
                        "importance": "essential",
                    }
                )

            results.append(
                {
                    "ruleId": chain_rule_id,
                    "level": severity_to_sarif_level(chain.severity),
                    "message": {
                        "text": f"Multi-Stage Exploit Chain: {chain.title}. {chain.attack_narrative}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": report.target or "https://target.corp"},
                                "region": {"startLine": 1},
                            },
                            "message": {"text": chain.title},
                        }
                    ],
                    "codeFlows": [
                        {
                            "message": {
                                "text": f"Attack Narrative ({len(thread_flow_locations)} steps): {chain.combined_impact}"
                            },
                            "threadFlows": [
                                {
                                    "locations": thread_flow_locations,
                                }
                            ],
                        }
                    ],
                    "properties": {
                        "security-severity": str(chain.combined_cvss),
                        "chainId": chain.chain_id,
                        "combinedImpact": chain.combined_impact,
                        "remediationPriority": chain.remediation_priority,
                    },
                }
            )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "NetSpecter",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/netspecter/netspecter",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def render_sarif_report(report: NetSpecterReport) -> str:
    """Renders findings to a SARIF v2.1.0 formatted JSON string."""
    sarif_doc = generate_sarif_dict(report)
    return json.dumps(sarif_doc, indent=2)


generate_sarif_report = render_sarif_report


def export_sarif_report(report: NetSpecterReport, output_path: str | Path) -> str:
    """Exports findings to a SARIF v2.1.0 JSON document on disk."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    sarif_str = render_sarif_report(report)
    path.write_text(sarif_str, encoding="utf-8")
    return str(path.resolve())
