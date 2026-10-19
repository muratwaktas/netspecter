"""
NetSpecter CLI Command: ci.
Integrates NetSpecter security auditing and break-build security gates directly
into modern CI/CD pipelines (GitHub Actions, GitLab CI, Azure DevOps, Jenkins)
and git pre-commit hooks.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated

import typer

from netspecter.ci.context import CIPlatform, detect_ci_context
from netspecter.ci.evaluator import SecurityGateEvaluator
from netspecter.ci.formatters import GitHubFormatter, GitLabFormatter
from netspecter.ci.models import GatePolicy
from netspecter.ci.precommit import run_precommit_scan
from netspecter.cli.ui import (
    console,
    print_banner,
    render_gate_evaluation_table,
    render_precommit_results_table,
)
from netspecter.core.models import NetSpecterReport, RiskSeverity
from netspecter.reporting.sarif_reporter import export_sarif_report

app = typer.Typer(
    name="ci",
    help="CI/CD DevSecOps automation: Security Gates, PR comments, SARIF, GitLab SAST, & Pre-commit.",
    no_args_is_help=True,
)


DEFAULT_GATE_YAML = """# NetSpecter CI/CD Security Gate Policy
version: "1.0"
name: "Standard Enterprise Security Gate"
description: "Blocks builds on critical or high vulnerabilities, active secrets, or insecure TLS."

fail_on_severity: "high"
warn_on_severity: "medium"

max_critical: 0
max_high: 0
max_medium: 10
max_low: 50

block_on_secrets: true
block_on_broken_tls: true
block_on_cleartext_traffic: true

prohibited_cwe_ids:
  - "CWE-89"   # SQL Injection
  - "CWE-79"   # Cross-Site Scripting (XSS)
  - "CWE-798"  # Hard-coded Credentials
  - "CWE-918"  # Server-Side Request Forgery (SSRF)
  - "CWE-22"   # Path Traversal

prohibited_ports:
  - 21   # FTP (cleartext)
  - 23   # Telnet (cleartext)
  - 3389 # RDP (insecure exposure)
"""

DEFAULT_GITHUB_ACTION_YML = """name: NetSpecter Security Audit

on:
  push:
    branches: [ main, master, develop ]
  pull_request:
    branches: [ main, master ]

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  security-gate:
    name: NetSpecter Shift-Left Audit
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Code
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Install NetSpecter
        run: |
          pip install --upgrade pip
          pip install .

      - name: Run Staged & Local Secret Audit
        run: |
          netspecter ci pre-commit

      - name: NetSpecter CI Security Gate
        run: |
          # Audit target or evaluate generated report against policy
          netspecter ci gate --report netspecter-report.json --sarif netspecter.sarif

      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: netspecter.sarif
"""

DEFAULT_GITLAB_CI_YML = """# NetSpecter GitLab CI Security Gate Template
netspecter-security-audit:
  stage: test
  image: python:3.11-slim
  script:
    - pip install --upgrade pip
    - pip install .
    - netspecter ci gate --report netspecter-report.json --gitlab-sast gl-sast-report.json
  artifacts:
    reports:
      sast: gl-sast-report.json
    paths:
      - gl-sast-report.json
"""

DEFAULT_PRECOMMIT_CONFIG_YML = """# NetSpecter Pre-commit Hook Configuration
repos:
  - repo: local
    hooks:
      - id: netspecter-secrets
        name: NetSpecter Secret & Credential Guard
        entry: netspecter ci pre-commit
        language: python
        types: [text]
        stages: [commit]
"""


@app.command("gate")
def evaluate_gate_command(
    report_path: Annotated[
        Path,
        typer.Option(
            "--report",
            "-r",
            help="Path to current NetSpecter audit report JSON file.",
        ),
    ] = Path("netspecter-report.json"),
    baseline_path: Annotated[
        Path | None,
        typer.Option(
            "--baseline",
            "-b",
            help="Path to baseline NetSpecter audit report JSON file for delta gating.",
        ),
    ] = None,
    policy_path: Annotated[
        Path | None,
        typer.Option(
            "--policy",
            "-p",
            help="Path to YAML/JSON GatePolicy definition file.",
        ),
    ] = None,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help="Override break-build threshold severity ('critical', 'high', 'medium', 'low').",
        ),
    ] = None,
    max_critical: Annotated[
        int | None,
        typer.Option("--max-critical", help="Override max allowed critical findings."),
    ] = None,
    max_high: Annotated[
        int | None,
        typer.Option("--max-high", help="Override max allowed high findings."),
    ] = None,
    sarif_out: Annotated[
        Path | None,
        typer.Option("--sarif", help="Export evaluation findings into SARIF v2.1.0 format."),
    ] = None,
    gitlab_sast_out: Annotated[
        Path | None,
        typer.Option(
            "--gitlab-sast", help="Export evaluation findings into GitLab SAST JSON format."
        ),
    ] = None,
    pr_comment_out: Annotated[
        Path | None,
        typer.Option("--pr-comment-out", help="Write formatted PR markdown comment to a file."),
    ] = None,
    step_summary: Annotated[
        bool,
        typer.Option(
            "--github-summary/--no-github-summary",
            help="Write gate results to $GITHUB_STEP_SUMMARY when in GitHub Actions.",
        ),
    ] = True,
    workflow_annotations: Annotated[
        bool,
        typer.Option(
            "--annotations/--no-annotations",
            help="Emit GitHub Actions ::error and ::warning workflow log annotations.",
        ),
    ] = True,
):
    """
    Evaluates a NetSpecter audit report against CI/CD Security Gate policies.
    Returns exit code 0 on PASS, 1 on FAIL to break the pipeline on security regressions.
    """
    print_banner()

    if not report_path.exists():
        console.print(f"[bold red]Error:[/bold red] Report file '{report_path}' not found.")
        raise typer.Exit(code=2)

    try:
        report_data = report_path.read_text(encoding="utf-8")
        current_report = NetSpecterReport.model_validate_json(report_data)
    except Exception as e:
        console.print(f"[bold red]Failed to parse report JSON:[/bold red] {e}")
        raise typer.Exit(code=2) from e

    baseline_report: NetSpecterReport | None = None
    if baseline_path and baseline_path.exists():
        try:
            baseline_data = baseline_path.read_text(encoding="utf-8")
            baseline_report = NetSpecterReport.model_validate_json(baseline_data)
        except Exception as e:
            console.print(
                f"[bold yellow]Warning: Failed to parse baseline report:[/bold yellow] {e}"
            )

    # Build GatePolicy
    if policy_path and policy_path.exists():
        try:
            policy_content = policy_path.read_text(encoding="utf-8")
            if policy_path.suffix.lower() in [".yaml", ".yml"]:
                policy = GatePolicy.from_yaml(policy_content)
            else:
                policy = GatePolicy.model_validate_json(policy_content)
        except Exception as e:
            console.print(
                f"[bold yellow]Failed to load policy file, using default policy:[/bold yellow] {e}"
            )
            policy = GatePolicy()
    else:
        policy = GatePolicy()

    # Apply overrides
    if fail_on:
        try:
            policy.fail_on_severity = RiskSeverity(fail_on.lower())
        except ValueError:
            console.print(
                f"[bold yellow]Invalid fail-on severity '{fail_on}', keeping '{policy.fail_on_severity.value}'.[/bold yellow]"
            )
    if max_critical is not None:
        policy.max_critical = max_critical
    if max_high is not None:
        policy.max_high = max_high

    # Evaluate
    evaluator = SecurityGateEvaluator(policy=policy)
    result = evaluator.evaluate(current_report, baseline_report)

    # Detect CI Context
    ci_ctx = detect_ci_context()

    # Render Terminal UI
    render_gate_evaluation_table(result)

    # Export SARIF
    if sarif_out:
        export_sarif_report(current_report, sarif_out)
        console.print(f"[green]✓ SARIF report exported to:[/green] [cyan]{sarif_out}[/cyan]")

    # Export GitLab SAST
    if gitlab_sast_out:
        gl_formatter = GitLabFormatter()
        gl_formatter.save_sast_report(current_report, gitlab_sast_out)
        console.print(
            f"[green]✓ GitLab SAST report exported to:[/green] [cyan]{gitlab_sast_out}[/cyan]"
        )

    # GitHub Actions Integration
    if ci_ctx.platform == CIPlatform.GITHUB_ACTIONS:
        gh_formatter = GitHubFormatter()
        gh_formatter.apply_github_actions_integration(
            result,
            write_step_summary=step_summary,
            emit_annotations=workflow_annotations,
        )

    # Save PR Comment
    if pr_comment_out:
        gh_formatter = GitHubFormatter()
        comment_md = gh_formatter.format_pr_comment(result)
        pr_comment_out.write_text(comment_md, encoding="utf-8")
        console.print(
            f"[green]✓ PR markdown comment written to:[/green] [cyan]{pr_comment_out}[/cyan]"
        )

    raise typer.Exit(code=result.exit_code)


@app.command("pre-commit")
def run_precommit_command(
    files: Annotated[
        list[str] | None,
        typer.Argument(help="Optional list of specific files to scan."),
    ] = None,
    repo_path: Annotated[
        Path,
        typer.Option("--repo", help="Path to git repository root."),
    ] = Path("."),
    max_size_kb: Annotated[
        int,
        typer.Option("--max-size", help="Maximum file size in KB to inspect.", min=1),
    ] = 1024,
):
    """
    Scans staged git changes or files for hardcoded secrets, private keys, and forbidden credentials.
    Designed to run seamlessly as a git pre-commit hook.
    """
    scan_files = [Path(f) for f in files] if files else None
    result = run_precommit_scan(
        files=scan_files,
        repo_path=repo_path,
        max_file_size_kb=max_size_kb,
    )

    render_precommit_results_table(result)

    if not result.passed:
        console.print(
            "\n[bold red]🚫 COMMIT BLOCKED:[/bold red] Sensitive secrets detected in staged changes.\n"
            "[yellow]To unstage and fix before committing:[/yellow]\n"
            "  1. Remove or replace the hardcoded credentials with environment variables.\n"
            "  2. Unstage files: [bold cyan]git reset HEAD <file>[/bold cyan]\n"
            "  3. Rotate any tokens that were previously exposed.\n"
        )
    else:
        console.print(f"[bold green]✓ {result.summary}[/bold green]")

    raise typer.Exit(code=result.exit_code)


@app.command("init")
def init_ci_command(
    provider: Annotated[
        str,
        typer.Option(
            "--provider",
            "-p",
            help="CI/CD Provider to configure ('github', 'gitlab', 'all').",
        ),
    ] = "all",
    output_dir: Annotated[
        Path,
        typer.Option("--dir", "-d", help="Directory where configurations will be created."),
    ] = Path("."),
):
    """
    Generates turnkey CI/CD workflow templates and security gate policy files.
    """
    print_banner()
    console.print(
        "[bold cyan]Initializing NetSpecter CI/CD Security Gate configurations...[/bold cyan]\n"
    )

    prov = provider.lower()

    # 1. Gate Policy
    policy_file = output_dir / ".netspecter-gate.yaml"
    if not policy_file.exists():
        policy_file.write_text(DEFAULT_GATE_YAML, encoding="utf-8")
        console.print(f"[green]✓ Created Gate Policy:[/green] [cyan]{policy_file}[/cyan]")
    else:
        console.print(f"[yellow]• Existing policy preserved:[/yellow] [cyan]{policy_file}[/cyan]")

    # 2. Pre-commit Config
    precommit_file = output_dir / ".pre-commit-config.yaml"
    if not precommit_file.exists():
        precommit_file.write_text(DEFAULT_PRECOMMIT_CONFIG_YML, encoding="utf-8")
        console.print(f"[green]✓ Created Pre-commit config:[/green] [cyan]{precommit_file}[/cyan]")
    else:
        console.print(
            f"[yellow]• Existing pre-commit config preserved:[/yellow] [cyan]{precommit_file}[/cyan]"
        )

    # 3. GitHub Actions
    if prov in ["github", "all"]:
        gh_dir = output_dir / ".github" / "workflows"
        gh_dir.mkdir(parents=True, exist_ok=True)
        gh_file = gh_dir / "netspecter-security.yml"
        if not gh_file.exists():
            gh_file.write_text(DEFAULT_GITHUB_ACTION_YML, encoding="utf-8")
            console.print(
                f"[green]✓ Created GitHub Action Workflow:[/green] [cyan]{gh_file}[/cyan]"
            )
        else:
            console.print(
                f"[yellow]• Existing GitHub Action preserved:[/yellow] [cyan]{gh_file}[/cyan]"
            )

    # 4. GitLab CI
    if prov in ["gitlab", "all"]:
        gitlab_file = output_dir / ".gitlab-ci-netspecter.yml"
        if not gitlab_file.exists():
            gitlab_file.write_text(DEFAULT_GITLAB_CI_YML, encoding="utf-8")
            console.print(f"[green]✓ Created GitLab CI snippet:[/green] [cyan]{gitlab_file}[/cyan]")
        else:
            console.print(
                f"[yellow]• Existing GitLab CI config preserved:[/yellow] [cyan]{gitlab_file}[/cyan]"
            )

    console.print(
        "\n[bold green]✨ NetSpecter CI/CD integration files initialized successfully![/bold green]\n"
        "[dim]Commit these configuration files to your repository to activate automated security gating.[/dim]"
    )


@app.command("scan")
def run_ci_scan_command(
    target: Annotated[str, typer.Argument(help="Target URL to audit inside CI pipeline.")],
    policy_path: Annotated[
        Path | None,
        typer.Option("--policy", "-p", help="Path to GatePolicy file."),
    ] = None,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on", help="Break-build threshold ('critical', 'high', 'medium', 'low')."
        ),
    ] = None,
    output_report: Annotated[
        Path,
        typer.Option("--output", "-o", help="Path to save NetSpecter JSON report."),
    ] = Path("netspecter-report.json"),
    sarif_out: Annotated[
        Path | None,
        typer.Option("--sarif", help="Path to export SARIF report."),
    ] = Path("netspecter.sarif"),
    step_summary: Annotated[
        bool,
        typer.Option(
            "--github-summary/--no-github-summary", help="Publish summary to GitHub Actions."
        ),
    ] = True,
):
    """
    Executes a fast headless web security audit on target URL and evaluates the CI Security Gate.
    Combines scanning and break-build gating in a single CI-native command.
    """
    print_banner()
    console.print(
        f"[bold cyan]NetSpecter CI Auditor starting against target:[/bold cyan] [bold white]{target}[/bold white]\n"
    )

    from netspecter.crawler.engine import AsyncCrawlerEngine
    from netspecter.reporting.json_reporter import export_json_report
    from netspecter.secrets.engine import AsyncSecretScanner
    from netspecter.web.engine import audit_web_target

    async def _execute_audit() -> NetSpecterReport:
        # 1. Crawl
        crawler = AsyncCrawlerEngine(target_url=target, max_depth=1, max_urls=10)
        crawl_rep = await crawler.crawl()

        # 2. Web Audit
        web_rep = await audit_web_target(target_url=target)

        # 3. Secret Audit
        sec_scanner = AsyncSecretScanner(target=target, crawl_report=crawl_rep)
        sec_rep = await sec_scanner.run()

        rep = NetSpecterReport(
            target=target,
            crawl_audit=crawl_rep,
            web_audits=[web_rep],
            secret_report=sec_rep,
        )
        return rep

    try:
        report = asyncio.run(_execute_audit())
    except Exception as e:
        console.print(f"[bold red]Scan failed:[/bold red] {e}")
        raise typer.Exit(code=2) from e

    # Save report
    export_json_report(report, output_report)
    console.print(f"[green]✓ Audit report saved to:[/green] [cyan]{output_report}[/cyan]")

    if sarif_out:
        export_sarif_report(report, sarif_out)
        console.print(f"[green]✓ SARIF report saved to:[/green] [cyan]{sarif_out}[/cyan]")

    # Policy evaluation
    policy = GatePolicy()
    if policy_path and policy_path.exists():
        try:
            policy = GatePolicy.from_yaml(policy_path.read_text(encoding="utf-8"))
        except Exception:
            pass
    if fail_on:
        try:
            policy.fail_on_severity = RiskSeverity(fail_on.lower())
        except ValueError:
            pass

    evaluator = SecurityGateEvaluator(policy=policy)
    result = evaluator.evaluate(report)

    ci_ctx = detect_ci_context()
    render_gate_evaluation_table(result)

    if ci_ctx.platform == CIPlatform.GITHUB_ACTIONS:
        gh_formatter = GitHubFormatter()
        gh_formatter.apply_github_actions_integration(
            result,
            write_step_summary=step_summary,
            emit_annotations=True,
        )

    raise typer.Exit(code=result.exit_code)
