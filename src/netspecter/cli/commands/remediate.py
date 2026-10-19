"""
NetSpecter CLI Command: remediate.
Autonomous Remediation & Patch Synthesizer: IaC playbooks, drop-in Nginx/Apache configs,
and hardened bash scripts for detected vulnerabilities and misconfigurations.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Annotated, Any

import typer

from netspecter.cli.ui import console, print_banner, render_remediation_bundle_table
from netspecter.core.models import NetSpecterReport, RiskSeverity, WebFinding
from netspecter.remediation.engine import AutonomousRemediationEngine
from netspecter.remediation.models import RemediationBundle

app = typer.Typer(
    name="remediate",
    help="Autonomous Remediation & Patch Synthesizer: IaC playbooks, drop-in configs & hardened bash scripts.",
)


def _sanitize_filename_target(target: str) -> str:
    """Sanitizes target string for directory naming."""
    clean = re.sub(r"[^a-zA-Z0-9_\.-]", "_", target)
    return clean.strip("._") or "target"


def _extract_findings_from_report(report_path: Path) -> tuple[str, list[WebFinding]]:
    """Loads a NetSpecter report from disk and extracts findings and target scope."""
    raw_text = report_path.read_text(encoding="utf-8")
    try:
        rep = NetSpecterReport.model_validate_json(raw_text)
        target = rep.target or "assessment_target"
        findings = list(rep.all_findings) if rep.all_findings else list(rep.web_findings)
        return target, findings
    except Exception:
        # Fallback to loose JSON parser
        data: dict[str, Any] = json.loads(raw_text)
        target = str(data.get("target") or "assessment_target")
        raw_findings = (
            data.get("all_findings") or data.get("findings") or data.get("web_findings") or []
        )
        parsed_findings: list[WebFinding] = []
        for rf in raw_findings:
            if isinstance(rf, dict):
                try:
                    parsed_findings.append(WebFinding.model_validate(rf))
                except Exception:
                    parsed_findings.append(
                        WebFinding(
                            id=str(rf.get("id") or "find-auto"),
                            title=str(rf.get("title") or "Generic Finding"),
                            severity=RiskSeverity(rf.get("severity", "medium").lower())
                            if rf.get("severity") in [s.value for s in RiskSeverity]
                            else RiskSeverity.MEDIUM,
                            endpoint=str(rf.get("endpoint") or target),
                            cve_id=rf.get("cve_id") or rf.get("cve"),
                        )
                    )
        return target, parsed_findings


@app.command()
def run_remediate_command(
    target_or_report: Annotated[
        str,
        typer.Argument(
            metavar="TARGET_OR_REPORT",
            help="Target domain/IP, or path to a saved NetSpecter JSON audit report file.",
        ),
    ],
    from_report: Annotated[
        str | None,
        typer.Option(
            "--from-report",
            "-f",
            help="Explicit path to a NetSpecter JSON audit report file.",
        ),
    ] = None,
    cve: Annotated[
        list[str] | None,
        typer.Option(
            "--cve",
            help="Synthesize remediation for specific CVE(s) (e.g. --cve CVE-2024-6387). Can be repeated.",
        ),
    ] = None,
    output_dir: Annotated[
        str | None,
        typer.Option(
            "--out",
            "-o",
            help="Directory to save generated scripts, configuration templates, and Ansible playbook.",
        ),
    ] = None,
    playbook: Annotated[
        bool,
        typer.Option(
            "--playbook/--no-playbook",
            help="Include unified site_remediation.yml Ansible playbook.",
        ),
    ] = True,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Output RemediationBundle structure as JSON to stdout.",
        ),
    ] = False,
) -> RemediationBundle:
    """Synthesize autonomous machine-executable remediation patches and Ansible playbooks."""
    report_file: Path | None = None
    if from_report:
        report_file = Path(from_report)
    elif Path(target_or_report).is_file():
        report_file = Path(target_or_report)

    findings: list[WebFinding] = []
    if report_file and report_file.exists():
        try:
            target, findings = _extract_findings_from_report(report_file)
        except Exception as exc:
            console.print(f"[bold red]Error loading report file '{report_file}': {exc}[/bold red]")
            raise typer.Exit(code=1) from exc
    else:
        target = target_or_report

    # Append direct CVE findings if specified
    if cve:
        for idx, c in enumerate(cve):
            findings.append(
                WebFinding(
                    id=f"cli-cve-{idx}",
                    title=f"Target Vulnerability ({c})",
                    severity=RiskSeverity.HIGH,
                    endpoint=target,
                    cve_id=c,
                )
            )

    # If no findings found at all, generate baseline hardening rules for target
    if not findings:
        findings = [
            WebFinding(
                id="sec-headers-baseline",
                title="Missing HTTP Security Headers and CSP Policy",
                severity=RiskSeverity.LOW,
                endpoint=target,
            ),
            WebFinding(
                id="backup-exposure-baseline",
                title="Potential Sensitive Dotfiles and Backup Archive Exposure",
                severity=RiskSeverity.MEDIUM,
                endpoint=target,
            ),
            WebFinding(
                id="cors-wildcard-baseline",
                title="Permissive Wildcard Access-Control-Allow-Origin CORS Policy",
                severity=RiskSeverity.MEDIUM,
                endpoint=target,
            ),
        ]

    effective_out_dir = output_dir or f"./remediations_{_sanitize_filename_target(target)}"

    bundle = AutonomousRemediationEngine.synthesize_patches(
        findings=findings,
        target=target,
        output_dir=effective_out_dir,
    )

    if not playbook:
        bundle.ansible_playbook = None
        ansible_file = Path(effective_out_dir) / "site_remediation.yml"
        if ansible_file.exists():
            ansible_file.unlink(missing_ok=True)

    if json_output:
        typer.echo(bundle.model_dump_json(indent=2))
        return bundle

    print_banner()
    render_remediation_bundle_table(bundle, output_dir=effective_out_dir)

    console.print(
        f"\n[bold green]✓[/bold green] [bold white]Remediation bundle synthesized successfully in:[/bold white] "
        f"[bold yellow]{effective_out_dir}[/bold yellow]"
    )
    if bundle.ansible_playbook:
        console.print(
            f"[dim]To apply automated Ansible playbook: ansible-playbook -i '{target},' "
            f"{effective_out_dir}/site_remediation.yml[/dim]\n"
        )

    return bundle
