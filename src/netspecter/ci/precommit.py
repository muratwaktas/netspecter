"""
NetSpecter Git Pre-commit Hook & Incremental Staged Changes Scanner.
Detects hardcoded secrets, private keys, database credentials, and prohibited sensitive files
before changes are committed to source control.
"""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from pathlib import Path

from pydantic import BaseModel, Field

from netspecter.core.models import RiskSeverity
from netspecter.secrets.engine import AsyncSecretScanner

IGNORED_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".svg",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".7z",
    ".rar",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".bin",
    ".pyc",
    ".pyo",
    ".pyd",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".lock",
    ".sum",
    ".map",
}

SENSITIVE_FILENAMES = {
    ".env",
    ".env.local",
    ".env.prod",
    ".env.production",
    ".env.staging",
    "id_rsa",
    "id_ed25519",
    "id_dsa",
    "id_ecdsa",
    "credentials.json",
    "service_account.json",
    "service-account.json",
    "secret.key",
    "private.key",
    "server.key",
    "client.key",
}

SENSITIVE_EXTENSIONS = {
    ".pem",
    ".key",
    ".pkcs12",
    ".pfx",
    ".p12",
    ".keystore",
}


class PrecommitViolation(BaseModel):
    """A sensitive credential or file discovered in staged git changes."""

    file_path: str
    line_number: int = 1
    rule_name: str
    severity: RiskSeverity = RiskSeverity.CRITICAL
    masked_secret: str = ""
    snippet: str = ""
    message: str = ""


class PrecommitScanResult(BaseModel):
    """Aggregate result of a pre-commit security check."""

    passed: bool = True
    exit_code: int = 0
    files_scanned: int = 0
    violations: list[PrecommitViolation] = Field(default_factory=list)
    summary: str = ""


def get_staged_git_files(repo_path: Path | str | None = None) -> list[Path]:
    """
    Retrieves the list of git staged files using 'git diff --cached --name-only'.
    Returns empty list if not inside a git repository or no files staged.
    """
    cwd = Path(repo_path) if repo_path else Path.cwd()
    try:
        proc = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return []
        lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        return [cwd / line for line in lines]
    except (FileNotFoundError, PermissionError):
        return []


def run_precommit_scan(
    files: Sequence[str | Path] | None = None,
    repo_path: Path | str | None = None,
    max_file_size_kb: int = 1024,
) -> PrecommitScanResult:
    """
    Scans staged git changes or explicitly provided files for secrets and dangerous assets.
    Returns PrecommitScanResult with exit_code 1 if violations are detected.
    """
    target_files: list[Path] = []
    if files is not None:
        target_files = [Path(f) for f in files]
    else:
        target_files = get_staged_git_files(repo_path)

    result = PrecommitScanResult()
    scanner = AsyncSecretScanner(target="pre-commit-local")

    for file_path in target_files:
        if not file_path.exists() or not file_path.is_file():
            continue

        filename_lower = file_path.name.lower()
        suffix_lower = file_path.suffix.lower()

        # 1. Skip non-text binaries and lockfiles
        if suffix_lower in IGNORED_EXTENSIONS:
            continue

        # 2. Skip files exceeding maximum size threshold
        try:
            if file_path.stat().st_size > (max_file_size_kb * 1024):
                continue
        except OSError:
            continue

        result.files_scanned += 1

        # 3. Check for dangerous sensitive filenames directly
        if filename_lower in SENSITIVE_FILENAMES or suffix_lower in SENSITIVE_EXTENSIONS:
            result.violations.append(
                PrecommitViolation(
                    file_path=str(file_path),
                    line_number=1,
                    rule_name="prohibited_sensitive_file",
                    severity=RiskSeverity.CRITICAL,
                    masked_secret="[PROHIBITED_FILE]",
                    snippet=file_path.name,
                    message=f"Attempting to commit prohibited sensitive file '{file_path.name}'.",
                )
            )

        # 4. Content scanning for credentials & tokens
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        findings = scanner.scan_text(content, str(file_path))
        for f in findings:
            result.violations.append(
                PrecommitViolation(
                    file_path=str(file_path),
                    line_number=f.line_number or 1,
                    rule_name=f.rule_name,
                    severity=f.severity,
                    masked_secret=f.masked_secret,
                    snippet=f.context_snippet,
                    message=f"Exposed {f.rule_name} detected ({f.masked_secret}).",
                )
            )

    if result.violations:
        result.passed = False
        result.exit_code = 1
        result.summary = (
            f"Pre-commit security check FAILED! "
            f"Detected {len(result.violations)} secret violation(s) across staged files."
        )
    else:
        result.passed = True
        result.exit_code = 0
        result.summary = (
            f"Pre-commit security check PASSED. "
            f"Scanned {result.files_scanned} staged file(s) with zero secret leaks."
        )

    return result
