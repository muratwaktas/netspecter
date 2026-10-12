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


def severity_to_sarif_level(severity: RiskSeverity) -> str:
    """Maps NetSpecter RiskSeverity to SARIF standard level strings."""
    mapping = {
        RiskSeverity.CRITICAL: "error",
        RiskSeverity.HIGH: "error",
        RiskSeverity.MEDIUM: "warning",
        RiskSeverity.LOW: "note",
        RiskSeverity.INFO: "none",
    }
    return mapping.get(severity, "note")


def generate_sarif_dict(report: NetSpecterReport) -> dict[str, Any]:
    """Generates the SARIF v2.1.0 JSON-compatible dictionary."""
    rules = []
    results = []
    seen_rules = set()

    for finding in report.all_findings:
        rule_id = finding.cwe_id or f"NETSPECTER-{finding.category.upper().replace(' ', '-')}"

        if rule_id not in seen_rules:
            rules.append(
                {
                    "id": rule_id,
                    "name": finding.title.replace(" ", ""),
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.description},
                    "help": {
                        "text": f"Remediation: {finding.remediation}\nOWASP Tag: {finding.owasp_tag or 'N/A'}"
                    },
                    "properties": {
                        "security-severity": str(finding.severity.numeric_weight * 2.5),
                        "tags": ["security", finding.category.lower().replace(" ", "-")],
                    },
                }
            )
            seen_rules.add(rule_id)

        results.append(
            {
                "ruleId": rule_id,
                "level": severity_to_sarif_level(finding.severity),
                "message": {
                    "text": f"{finding.title} on {finding.endpoint}. {finding.description}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.endpoint},
                            "region": {"startLine": 1},
                        }
                    }
                ],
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
