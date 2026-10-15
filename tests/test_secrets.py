"""
Unit tests for NetSpecter Secret & Credential Hunter Layer (netspecter.secrets).
Tests Shannon entropy calculations, Luhn Mod-10 algorithm, signature matching,
context extraction, masking, mock network transport scanning, and CLI execution.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from netspecter.cli.main import app
from netspecter.core.models import CrawlAuditReport, DiscoveredEndpoint, RiskSeverity
from netspecter.secrets.engine import AsyncSecretScanner
from netspecter.secrets.entropy import (
    calculate_shannon_entropy,
    is_high_entropy,
    luhn_checksum,
    mask_secret,
)
from netspecter.secrets.models import SecretCategory

runner = CliRunner()

SAMPLE_JS_BUNDLE = """
// Production Webpack Bundle v4.12
const config = {
    env: "production",
    version: "1.0.4",
    awsKey: "AKIAIOSFODNN7EXAMPLE", // Should be ignored as dummy blocklist
    realAwsKey: "AKIA3F4H5J6K7L8M9N0P",
    gcpKey: "AIzaSyD-TEST1234567890abcdef1234567890a",
    githubToken: "ghp_1234567890abcdefghijklmnopqrstuv1234",
    stripeKey: "sk_live_1234567890abcdefghijklmn",
    slackHook: "https://hooks.slack.com/services/T12345678/B12345678/1234567890abcdef12345678",
    databaseUrl: "postgres://db_admin:P@ssw0rd9988@postgres.internal.net:5432/finance_db",
    jwtSession: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    testCard: "4532-0150-1234-5671"
};
"""

SAMPLE_PRIVATE_KEY = """
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Y1u5Wk2V4k8l1m7p9q0r1s2t3u4v5w6x7y8z9a0b1c2d3e4
f5g6h7i8j9k0l1m2n3o4p5q6r7s8t9u0v1w2x3y4z5a6b7c8d9e0f1g2h3i4j5k6
-----END RSA PRIVATE KEY-----
"""


# ==============================================================================
# 1. ENTROPY & SANITIZATION TESTS
# ==============================================================================


def test_shannon_entropy_calculation() -> None:
    """Test mathematical Shannon entropy calculation on varied strings."""
    assert calculate_shannon_entropy("") == 0.0

    # Low entropy: repetitive character
    low_ent = calculate_shannon_entropy("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    assert low_ent == 0.0

    # Normal English word
    word_ent = calculate_shannon_entropy("configuration")
    assert 2.0 < word_ent < 3.5

    # High entropy random base64 secret
    high_ent = calculate_shannon_entropy("4f9b8c2e1d7a3f0b6e5d8c1a9f4b7e2d")
    assert high_ent >= 3.5
    assert is_high_entropy("4f9b8c2e1d7a3f0b6e5d8c1a9f4b7e2d", threshold=3.5)


def test_secret_masking() -> None:
    """Test that mask_secret masks secrets while retaining audit prefixes and suffixes."""
    assert mask_secret("short") == "*****"
    assert mask_secret("12345678") == "********"

    masked_aws = mask_secret("AKIA3F4H5J6K7L8M9N0P")
    assert masked_aws.startswith("AKIA")
    assert masked_aws.endswith("N0P")
    assert "*" in masked_aws
    assert len(masked_aws) == len("AKIA3F4H5J6K7L8M9N0P")


def test_luhn_algorithm_validation() -> None:
    """Test Luhn Mod-10 checksum validation on valid and invalid card numbers."""
    # Standard valid test Visa card number: 4532 0150 1234 5671
    assert luhn_checksum("4532015012345671") is True
    assert luhn_checksum("4532-0150-1234-5671") is True

    # Invalid digit sequence
    assert luhn_checksum("4532015012345679") is False
    assert luhn_checksum("1234567812345678") is False

    # Out of range lengths
    assert luhn_checksum("12345") is False
    assert luhn_checksum("1234567890123456789012345") is False


# ==============================================================================
# 2. SIGNATURE & ENGINE SCANNING TESTS
# ==============================================================================


def test_scan_text_detects_multiple_secrets() -> None:
    """Test AsyncSecretScanner scanning a JavaScript bundle and identifying varied secret categories."""
    scanner = AsyncSecretScanner(target="https://example.com/bundle.js")
    findings = scanner.scan_text(SAMPLE_JS_BUNDLE, "https://example.com/bundle.js")

    assert len(findings) >= 7

    rule_names = {f.rule_name for f in findings}
    assert "AWS Access Key ID" in rule_names
    assert "Google Cloud / Firebase API Key" in rule_names
    assert "GitHub Personal Access Token (Classic)" in rule_names
    assert "Stripe Live Secret Key" in rule_names
    assert "Slack Incoming Webhook" in rule_names
    assert "Database Connection String with Credentials" in rule_names
    assert "JSON Web Token (JWT)" in rule_names

    # Check dummy blocklist filtered out AKIAIOSFODNN7EXAMPLE
    aws_findings = [f for f in findings if f.rule_name == "AWS Access Key ID"]
    assert len(aws_findings) == 1
    assert "AKIAIOSFODNN7EXAMPLE" not in aws_findings[0].raw_secret
    assert aws_findings[0].raw_secret == "AKIA3F4H5J6K7L8M9N0P"
    assert aws_findings[0].severity == RiskSeverity.CRITICAL

    # Verify Database URI finding
    db_finding = next(f for f in findings if f.category == SecretCategory.DATABASE_URI)
    assert "postgres://" in db_finding.raw_secret
    assert db_finding.severity == RiskSeverity.CRITICAL

    # Check line number is assigned
    assert all(f.line_number is not None and f.line_number > 0 for f in findings)


def test_scan_text_private_key() -> None:
    """Test detecting multiline cryptographic private keys."""
    scanner = AsyncSecretScanner(target="https://example.com/key.pem")
    findings = scanner.scan_text(SAMPLE_PRIVATE_KEY, "https://example.com/key.pem")

    assert len(findings) == 1
    f = findings[0]
    assert f.rule_name == "RSA / EC / OpenSSH Private Key"
    assert f.category == SecretCategory.PRIVATE_KEY
    assert f.severity == RiskSeverity.CRITICAL
    assert "-----BEGIN RSA PRIVATE KEY-----" in f.raw_secret


def test_to_web_finding_conversion() -> None:
    """Test that SecretFinding correctly converts into core NetSpecter WebFinding."""
    scanner = AsyncSecretScanner(target="https://example.com")
    findings = scanner.scan_text(
        "const key = 'ghp_1234567890abcdefghijklmnopqrstuv1234';", "https://example.com/app.js"
    )

    assert len(findings) == 1
    wf = findings[0].to_web_finding()

    assert "Exposed GitHub Personal Access Token (Classic)" in wf.title
    assert wf.severity == RiskSeverity.CRITICAL
    assert "Secret Leak" in wf.category
    assert wf.evidence is not None and "Shannon Entropy" in wf.evidence
    assert wf.cwe_id == "CWE-798"


# ==============================================================================
# 3. MOCK TRANSPORT & CRAWL ASSET TESTS
# ==============================================================================


@pytest.mark.asyncio
async def test_scan_url_mock_transport() -> None:
    """Test AsyncSecretScanner fetching and analyzing a remote web URL via MockTransport."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/app.js":
            return httpx.Response(200, text=SAMPLE_JS_BUNDLE)
        return httpx.Response(404)

    mock_transport = httpx.MockTransport(handler)

    scanner = AsyncSecretScanner(
        target="https://example.com/app.js",
        transport=mock_transport,
    )
    report = await scanner.run()

    assert report.total_scanned_items == 1
    assert report.total_findings >= 7
    assert report.duration_seconds >= 0.0


@pytest.mark.asyncio
async def test_scan_crawl_assets_mock_transport() -> None:
    """Test AsyncSecretScanner evaluating endpoints and assets discovered by web crawler."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(200, text="<html><body>Home Page</body></html>")
        if request.url.path == "/static/auth.js":
            return httpx.Response(
                200,
                text="const stripe = Stripe('sk_live_1234567890abcdefghijklmn');",
            )
        return httpx.Response(404)

    mock_transport = httpx.MockTransport(handler)

    crawl_report = CrawlAuditReport(
        target_url="https://example.com",
        base_domain="example.com",
        endpoints=[
            DiscoveredEndpoint(url="https://example.com/"),
            DiscoveredEndpoint(url="https://example.com/static/auth.js"),
        ],
    )

    scanner = AsyncSecretScanner(
        target="https://example.com",
        crawl_report=crawl_report,
        transport=mock_transport,
    )
    report = await scanner.run()

    assert report.total_scanned_items == 3  # Target + 2 crawl endpoints
    stripe_findings = [f for f in report.findings if f.rule_name == "Stripe Live Secret Key"]
    assert len(stripe_findings) == 1
    assert stripe_findings[0].source_url == "https://example.com/static/auth.js"


# ==============================================================================
# 4. LOCAL FILE SCAN TESTS
# ==============================================================================


@pytest.mark.asyncio
async def test_scan_local_file(tmp_path: Path) -> None:
    """Test AsyncSecretScanner scanning a local file directly."""
    secret_file = tmp_path / "secrets.env"
    secret_file.write_text(
        "OPENAI_KEY=sk-1234567890abcdefghijklmnopqrstuvwxyz1234\n"
        "TELEGRAM_BOT=123456789:ABCdefGHIjklMNOpqrSTUvwxYZ123456789\n",
        encoding="utf-8",
    )

    scanner = AsyncSecretScanner(target=str(secret_file))
    report = await scanner.run()

    assert report.total_scanned_items == 1
    assert report.total_findings == 2
    rule_names = {f.rule_name for f in report.findings}
    assert "OpenAI API Key" in rule_names
    assert "Telegram Bot Token" in rule_names


# ==============================================================================
# 5. CLI EXECUTION TESTS
# ==============================================================================


def test_cli_secret_help() -> None:
    """Test CLI secret help subcommand."""
    result = runner.invoke(app, ["secret", "--help"])
    assert result.exit_code == 0
    assert "scan" in result.stdout


def test_cli_secret_scan_local_file(tmp_path: Path) -> None:
    """Test running netspecter secret scan command on a local file."""
    secret_file = tmp_path / "app_config.js"
    secret_file.write_text(SAMPLE_JS_BUNDLE, encoding="utf-8")

    out_json = tmp_path / "secret_report.json"

    result = runner.invoke(
        app,
        [
            "secret",
            "scan",
            str(secret_file),
            "--json",
            str(out_json),
        ],
    )
    assert result.exit_code == 0
    assert "Exposed Secrets & Credentials" in result.stdout
    assert out_json.exists()

    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["target"] == str(secret_file)
    assert len(data["all_findings"]) >= 7
